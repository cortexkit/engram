//! R2 ciphertext object plane. Publication PUTs authenticate a server-issued
//! claim receipt at the edge and never enter the account Durable Object.

use engram_core::cloud::gateway::retired_object_tombstone_token;

use crate::auth;
use std::cell::Cell;
use std::rc::Rc;
use worker::*;

// Workers allow six simultaneous outbound operations, including R2 binding
// head() calls, while waiting for response headers. Use the same bound in the
// account Durable Object: https://developers.cloudflare.com/workers/platform/limits/#simultaneous-open-connections
pub(crate) const R2_HEAD_CONCURRENCY: usize = 6;

#[derive(Clone, Default)]
pub(crate) struct TestHeadConcurrency {
    in_flight: Rc<Cell<usize>>,
    maximum: Rc<Cell<usize>>,
}

impl TestHeadConcurrency {
    pub(crate) fn maximum(&self) -> usize {
        self.maximum.get()
    }

    fn start(&self) -> TestHeadInFlight {
        let current = self.in_flight.get() + 1;
        self.in_flight.set(current);
        self.maximum.set(self.maximum.get().max(current));
        TestHeadInFlight(self.clone())
    }
}

struct TestHeadInFlight(TestHeadConcurrency);

impl Drop for TestHeadInFlight {
    fn drop(&mut self) {
        self.0.in_flight.set(self.0.in_flight.get() - 1);
    }
}

fn bucket(env: &Env) -> Result<Bucket> {
    env.bucket("ENGRAM_OBJECTS")
}

pub(crate) fn object_key(account: &str, object_id: &[u8; 16]) -> String {
    format!("{account}/{}", hex(object_id))
}

struct ObjectPath {
    object_id: [u8; 16],
    r2_key: String,
}

fn canonical_object_path(account: &str, value: &str) -> Option<ObjectPath> {
    let object_id = parse_hex::<16>(value).ok()?;
    (hex(&object_id) == value).then(|| ObjectPath {
        object_id,
        r2_key: object_key(account, &object_id),
    })
}

fn bytes_match_binding(body: &[u8], object_type: u8, bytes: u64, wire_b3: &[u8; 32]) -> bool {
    let header_type = engram_core::envelope::parse_header(body)
        .ok()
        .map(|header| header.object_type as u8);
    header_type == Some(object_type)
        && body.len() as u64 == bytes
        && blake3::hash(body).as_bytes() == wire_b3
}

async fn exact_r2_binding(
    bucket: &Bucket,
    key: &str,
    bytes: u64,
    wire_b3: &[u8; 32],
    reservation_digest: &[u8; 32],
) -> Result<bool> {
    Ok(
        existing_r2_binding(bucket, key, bytes, wire_b3, reservation_digest)
            .await?
            .unwrap_or(false),
    )
}

/// `None` when no object is stored under `key`; otherwise whether the stored
/// object's size and metadata match this binding exactly.
async fn existing_r2_binding(
    bucket: &Bucket,
    key: &str,
    bytes: u64,
    wire_b3: &[u8; 32],
    reservation_digest: &[u8; 32],
) -> Result<Option<bool>> {
    let Some(object) = bucket.head(key).await? else {
        return Ok(None);
    };
    let metadata = object.custom_metadata()?;
    Ok(Some(
        object.size() == bytes
            && metadata
                .get("len")
                .is_some_and(|value| value == &bytes.to_string())
            && metadata
                .get("b3")
                .is_some_and(|value| value == &hex(wire_b3))
            && metadata
                .get("res")
                .is_some_and(|value| value == &hex(reservation_digest)),
    ))
}

/// Test-only response header naming whether the edge attempted the R2 write
/// (`attempted`) or answered from the object already stored (`skipped`). Set
/// only when the row-counter test binding is present.
const HEADER_TEST_R2_PUT: &str = "x-engram-test-r2-put";

/// Whether R2 holds `object_id` with exactly this size and `b3` digest
/// metadata, read with one HEAD so the object body never enters the Durable
/// Object. The edge writes `b3` at PUT after hashing the body, so a match
/// means the claimed bytes landed. This is the one check before anything
/// becomes `Live`: publish admission, session settlement and session roots
/// attestation all call it.
pub(crate) async fn r2_object_matches_binding(
    env: &Env,
    account: &str,
    object_id: &[u8; 16],
    bytes: u64,
    wire_b3: &[u8; 32],
    test_concurrency: TestHeadConcurrency,
) -> Result<bool> {
    // Test counters measure actual concurrent HEADs without adding latency.
    let _test_in_flight = if crate::test_hooks_enabled(env) {
        let tracker = test_concurrency.start();
        Some(tracker)
    } else {
        None
    };
    let key = object_key(account, object_id);
    let Some(object) = bucket(env)?.head(key).await? else {
        return Ok(false);
    };
    let metadata = object.custom_metadata()?;
    Ok(object.size() == bytes
        && metadata
            .get("b3")
            .is_some_and(|value| value == &hex(wire_b3)))
}

fn typed_upload_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({ "code": code }))?.with_status(status))
}

// Authenticated production uploads succeed at 1,310,763 bytes and disconnect
// at 6,291,499 bytes. A legal raw MAX_CHUNK seals to the 5 MiB guard bucket
// plus its header, inside that unmeasured gap. Admit the legal producer maximum:
// it may see retryable transport loss, but must not receive a deterministic 413.
const MAX_BUFFERED_OBJECT_WIRE_BYTES: u64 = engram_core::envelope::EDGE_OBJECT_WIRE_LIMIT;

fn exceeds_edge_buffer_limit(bytes: u64) -> bool {
    bytes > MAX_BUFFERED_OBJECT_WIRE_BYTES
}

pub async fn put_object(mut req: Request, env: &Env, object_id: &str) -> Result<Response> {
    use engram_core::client_ops::{
        publish_claims_digest, ClaimReceipt, PublishClaim, ReceiptDomain,
    };
    use futures_util::StreamExt;

    let credentials = match auth::verify_request_jwt(&req, env).await {
        Ok(credentials) => credentials,
        Err(response) => return response,
    };
    if !credentials.is_worker_token() {
        return typed_upload_error(403, "device_token_required");
    }
    let account_hex = match auth::account_hex_from_sub(&credentials.sub) {
        Some(hex) => hex,
        None => return typed_upload_error(401, "malformed_account_identity"),
    };
    let account_id = match parse_hex::<16>(&account_hex) {
        Ok(account_id) => account_id,
        Err(_) => return typed_upload_error(401, "malformed_account_identity"),
    };
    let Some(object_path) = canonical_object_path(&account_hex, object_id) else {
        return typed_upload_error(400, "malformed_object_id");
    };
    let declared_length = match req
        .headers()
        .get("content-length")?
        .and_then(|value| value.parse::<u64>().ok())
    {
        Some(length) => length,
        None => return typed_upload_error(411, "content_length_required"),
    };
    if exceeds_edge_buffer_limit(declared_length) {
        return typed_upload_error(413, "object_exceeds_edge_buffer_limit");
    }

    let expected_domain = match req.headers().get(crate::CLAIM_DOMAIN_HEADER)?.as_deref() {
        Some("publish") => ReceiptDomain::Publish,
        Some("session") => ReceiptDomain::Session,
        Some(_) => return typed_upload_error(400, "claim_domain_invalid"),
        None => return typed_upload_error(400, "claim_domain_required"),
    };
    let receipt = match req.headers().get(crate::CLAIM_RECEIPT_HEADER)? {
        Some(value) => match decode_publish_header::<ClaimReceipt>(&value) {
            Ok(receipt) => receipt,
            Err(code) => return typed_upload_error(400, code),
        },
        None => None,
    };
    let Some(receipt) = receipt else {
        return typed_upload_error(403, "claim_receipt_required");
    };
    let claim_batch = match req.headers().get(crate::CLAIM_BATCH_HEADER)? {
        Some(value) => match decode_publish_header::<Vec<PublishClaim>>(&value) {
            Ok(batch) => batch,
            Err(code) => return typed_upload_error(400, code),
        },
        None => None,
    };
    let Some(claim_batch) = claim_batch else {
        return typed_upload_error(400, "claim_batch_required");
    };
    let batch_cap = match expected_domain {
        ReceiptDomain::Publish => crate::account_do::rows_sql::PUBLISH_BATCH_CAP,
        ReceiptDomain::Session => engram_core::cloud::token::MAX_SESSION_CLAIM_BATCH,
    };
    if claim_batch.is_empty() || claim_batch.len() > batch_cap {
        return typed_upload_error(400, "claim_batch_size_invalid");
    }

    let receipt_key = crate::receipt_key(env)?;
    if receipt.domain != expected_domain {
        return typed_upload_error(403, "claim_receipt_domain_mismatch");
    }
    if !receipt.verify(&receipt_key)
        || receipt.account_id != account_id
        || receipt.claims_b3 != publish_claims_digest(&claim_batch)
    {
        return typed_upload_error(403, "claim_receipt_invalid");
    }
    let now = crate::request_now(&req, env)?;
    let clock_override = req.headers().get(crate::TEST_CLOCK_HEADER)?.is_some();
    if receipt_deadline_elapsed(receipt.expires_at, now) {
        return typed_upload_error(409, "claim_receipt_expired");
    }

    let mut matching = claim_batch
        .iter()
        .filter(|claim| claim.object_id == object_path.object_id);
    let Some(claim) = matching.next() else {
        return typed_upload_error(403, "object_not_in_claim_batch");
    };
    if matching.next().is_some() {
        return typed_upload_error(400, "duplicate_object_claim");
    }
    let admitted_type = match expected_domain {
        ReceiptDomain::Publish => {
            engram_core::cloud::gateway::is_publication_object_type(claim.object_type)
        }
        ReceiptDomain::Session => matches!(
            engram_core::envelope::ObjectType::from_u8(claim.object_type),
            Some(
                engram_core::envelope::ObjectType::Slab
                    | engram_core::envelope::ObjectType::Token
                    | engram_core::envelope::ObjectType::TokenHeaderArchive
            )
        ),
    };
    if !admitted_type {
        return typed_upload_error(400, "object_type_not_admitted_for_receipt_domain");
    }

    if declared_length != claim.wire_len {
        return typed_upload_error(400, "content_length_mismatch");
    }
    let cap = crate::wire_cap_for_type(claim.object_type)
        .ok_or_else(|| Error::RustError("claim carried an unknown object type".into()))?;
    if claim.wire_len > cap {
        return typed_upload_error(413, "object_exceeds_type_cap");
    }

    let body_capacity = usize::try_from(claim.wire_len)
        .map_err(|_| Error::RustError("object length does not fit this runtime".into()))?;
    let mut body = Vec::with_capacity(body_capacity);
    let mut stream = req.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > body_capacity {
            return typed_upload_error(400, "content_length_mismatch");
        }
        body.extend_from_slice(&chunk);
        if receipt_deadline_elapsed(
            receipt.expires_at,
            if clock_override {
                now
            } else {
                Date::now().as_millis()
            },
        ) {
            return typed_upload_error(409, "claim_receipt_expired");
        }
    }
    if body.len() != body_capacity {
        return typed_upload_error(400, "content_length_mismatch");
    }
    if !bytes_match_binding(&body, claim.object_type, claim.wire_len, &claim.wire_b3) {
        return typed_upload_error(409, "object_binding_mismatch");
    }

    let reservation_digest = receipt.reservation_token_digest;
    let key = object_path.r2_key;
    let metadata: std::collections::HashMap<String, String> = [
        ("b3".to_string(), hex(&claim.wire_b3)),
        ("len".to_string(), claim.wire_len.to_string()),
        ("res".to_string(), hex(&reservation_digest)),
    ]
    .into();
    // Answer a re-sent object from what R2 already holds instead of writing it
    // again. A conditional put against an existing key does not fail cleanly
    // for larger bodies: measured in production, re-sending an object already
    // stored at 1,835,051 bytes threw "Network connection lost" on every
    // attempt, while the same object's first put and re-sends of 1,310,763-byte
    // objects succeeded. A resumed publish re-sends objects routinely, so one
    // such object blocked the whole publication. The body above was already
    // verified against the claim, so a matching stored binding is the same
    // object; the conditional put below still guards a key that appears
    // between this check and the write.
    let objects = bucket(env)?;
    let put_attempted = match existing_r2_binding(
        &objects,
        &key,
        claim.wire_len,
        &claim.wire_b3,
        &reservation_digest,
    )
    .await?
    {
        Some(true) => false,
        Some(false) => return typed_upload_error(409, "object_id_bound_differently"),
        None => {
            // A write may start only before the signed deadline. Deletion waits
            // an additional upload window for an already-started R2 PUT to land.
            if receipt_deadline_elapsed(
                receipt.expires_at,
                if clock_override {
                    now
                } else {
                    Date::now().as_millis()
                },
            ) {
                return typed_upload_error(409, "claim_receipt_expired");
            }
            // Object PUTs stay edge-only during purge: the row wipe removes
            // their claims and reservations, so late bytes cannot be committed
            // into a live account. The deferred sweep reclaims those bytes.
            let written = objects
                .put(&key, body)
                .only_if(Conditional {
                    etag_does_not_match: Some("*".to_string()),
                    ..Default::default()
                })
                .custom_metadata(metadata)
                .execute()
                .await?;
            if written.is_none()
                && !exact_r2_binding(
                    &objects,
                    &key,
                    claim.wire_len,
                    &claim.wire_b3,
                    &reservation_digest,
                )
                .await?
            {
                return typed_upload_error(409, "object_id_bound_differently");
            }
            true
        }
    };

    let mut response = Response::ok("stored")?;
    if crate::test_hooks_enabled(env) {
        for (name, value) in [
            (crate::account_do::rows_sql::HEADER_ROWS_READ, "0"),
            (crate::account_do::rows_sql::HEADER_ROWS_WRITTEN, "0"),
            (crate::account_do::rows_sql::HEADER_PEAK_ROWS, "0"),
            (crate::account_do::rows_sql::HEADER_RESIDUAL_ROWS, "0"),
            (
                crate::account_do::rows_sql::HEADER_INSTANCE_NONCE,
                "edge-only",
            ),
        ] {
            response.headers_mut().set(name, value)?;
        }
        response.headers_mut().set(
            HEADER_TEST_R2_PUT,
            if put_attempted {
                "attempted"
            } else {
                "skipped"
            },
        )?;
    }
    Ok(response)
}

/// Authenticate the single-object claim before reading any ciphertext. A bind
/// identifies one admission, not just bytes, so another claim cannot overwrite it.
pub(crate) async fn put_object_v3(
    mut req: Request,
    env: &Env,
    object_id: &str,
) -> Result<Response> {
    use engram_core::cloud::v3::{claim::*, publish_wire::Stored, session::Hex};
    use futures_util::StreamExt;

    let credentials = match auth::verify_request_jwt(&req, env).await {
        Ok(credentials) => credentials,
        Err(response) => return response,
    };
    let Some(token) = credentials.worker.as_ref() else {
        return typed_upload_error(403, "device_token_required");
    };
    let context = match ReceiptContext::from_verified_token(token) {
        Ok(context) => context,
        Err(_) => return typed_upload_error(403, "receipt_invalid"),
    };
    let Some(account) = auth::account_hex_from_sub(&credentials.sub) else {
        return typed_upload_error(401, "malformed_account_identity");
    };
    let account_id = parse_hex::<16>(&account)?;
    let Some(path) = canonical_object_path(&account, object_id) else {
        return typed_upload_error(400, "malformed_object_id");
    };
    let header = match req
        .headers()
        .get(CLAIM_HEADER)?
        .and_then(|s| ClaimHeader::decode(&s).ok())
    {
        Some(header) => header,
        None => return typed_upload_error(403, "receipt_invalid"),
    };
    let keys = ReceiptKeys::derive(&crate::receipt_key(env)?);
    if !header.verify(context, path.object_id, &keys.claim) {
        return typed_upload_error(403, "receipt_invalid");
    }
    let now = crate::request_now(&req, env)?;
    let clock_override = req.headers().get(crate::TEST_CLOCK_HEADER)?.is_some();
    let expired = || {
        receipt_deadline_elapsed(
            header.expires_at,
            if clock_override {
                now
            } else {
                Date::now().as_millis()
            },
        )
    };
    if expired() {
        return typed_upload_error(409, "claim_expired");
    }
    let length = match req
        .headers()
        .get("content-length")?
        .and_then(|s| s.parse::<u64>().ok())
    {
        Some(length) => length,
        None => return typed_upload_error(411, "content_length_required"),
    };
    if length != header.wire_len {
        return typed_upload_error(400, "content_length_mismatch");
    }
    let Some(cap) = crate::wire_cap_for_type(header.object_type) else {
        return typed_upload_error(400, "invalid_request");
    };
    if length > cap || exceeds_edge_buffer_limit(length) {
        return typed_upload_error(413, "object_exceeds_type_cap");
    }
    let mut body = Vec::with_capacity(length as usize);
    let mut stream = req.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) as u64 > length {
            return typed_upload_error(400, "content_length_mismatch");
        }
        body.extend(chunk);
        if expired() {
            return typed_upload_error(409, "claim_expired");
        }
    }
    if !bytes_match_binding(&body, header.object_type, length, &header.wire_b3) {
        return typed_upload_error(409, "object_binding_mismatch");
    }
    let metadata: std::collections::HashMap<String, String> = [
        ("b3".into(), hex(&header.wire_b3)),
        ("len".into(), length.to_string()),
        ("bind".into(), hex(&bind(account_id, header.batch_id))),
    ]
    .into();
    let objects = bucket(env)?;
    let matching = |object: &Object| -> Result<bool> {
        let stored = object.custom_metadata()?;
        Ok(object.size() == length && metadata.iter().all(|(k, v)| stored.get(k) == Some(v)))
    };
    let attempted = match objects.head(&path.r2_key).await? {
        Some(object) if matching(&object)? => false,
        Some(_) => return typed_upload_error(409, "object_exists"),
        None => {
            if expired() {
                return typed_upload_error(409, "claim_expired");
            }
            let written = objects
                .put(&path.r2_key, body)
                .only_if(Conditional {
                    etag_does_not_match: Some("*".into()),
                    ..Default::default()
                })
                .custom_metadata(metadata.clone())
                .execute()
                .await?;
            if written.is_none() {
                match objects.head(&path.r2_key).await? {
                    Some(object) if matching(&object)? => {}
                    _ => return typed_upload_error(409, "object_exists"),
                }
            }
            true
        }
    };
    let mut response = Response::from_json(&Stored {
        stored: true,
        receipt: Hex(mac(
            &keys.upload,
            &upload_mac_input(account_id, header.batch_id, &header.claim(path.object_id)),
        )),
    })?;
    if crate::test_hooks_enabled(env) {
        response.headers_mut().set(
            HEADER_TEST_R2_PUT,
            if attempted { "attempted" } else { "skipped" },
        )?;
    }
    Ok(response)
}

pub async fn get_object(
    req: Request,
    env: &Env,
    ctx: &Context,
    object_id: &str,
) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(claims) => claims,
        Err(response) => return response,
    };
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    let Some(object_path) = canonical_object_path(&account_hex, object_id) else {
        return Response::error("object id must be 32 lowercase hex chars", 400);
    };
    let object = bucket(env)?.get(&object_path.r2_key).execute().await?;
    let mut egress_bytes = 0;
    let mut response = match object {
        Some(object) => {
            let size = object.size();
            let body = object
                .body()
                .ok_or_else(|| Error::RustError("R2 object has no body".into()))?;
            // Only the fixed-size retirement fence needs inspection. Ordinary
            // encrypted objects are handed directly to the runtime's stream.
            let tombstone_size =
                engram_core::cloud::gateway::retired_object_tombstone([0; 16]).len() as u64;
            if size == tombstone_size {
                let bytes = body.bytes().await?;
                if retired_object_tombstone_token(&bytes).is_some() {
                    Response::error("not found", 404)?
                } else {
                    egress_bytes = size;
                    Response::from_bytes(bytes)?
                }
            } else {
                egress_bytes = size;
                Response::from_body(body.response_body()?)?
            }
        }
        None => Response::error("not found", 404)?,
    };
    let restore_pin = req.headers().get(crate::metering::RESTORE_PIN_HEADER)?;
    let mut restore_reads = std::collections::BTreeMap::new();
    if egress_bytes > 0 {
        if let Some(pin) = restore_pin.as_ref() {
            if parse_hex::<16>(pin).is_ok() && *pin == pin.to_ascii_lowercase() {
                restore_reads.insert(pin.clone(), egress_bytes);
            }
        }
    }
    // The edge does not check the pin here. It reports this GET's usage to
    // the account object through the internal meter request, which callers
    // cannot reach, and the account object counts the bytes as restored only
    // if the pin is one of its own unexpired pins. The report is sent once and
    // never retried: a lost report undercounts the user's usage, and no
    // retry can ever count the same GET twice.
    if restore_pin.is_some() {
        crate::defer_edge_read_meter(
            ctx,
            env,
            &account_hex,
            crate::metering::EdgeMeterReport {
                costs: crate::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    worker_requests: 1,
                    egress_bytes,
                    ..Default::default()
                },
                restore_reads,
            },
        );
        if crate::test_hooks_enabled(env) {
            response
                .headers_mut()
                .set("x-engram-test-meter-scheduled", "1")?;
        }
    }
    Ok(response)
}

/// Decode a base64url JSON publish header. `Ok(None)` for a value that is not
/// a publish header at all (the caller's existing "required" refusal), and
/// `Err` naming the retired number-array byte encoding when a client still
/// sends it, so version skew is refused by name.
fn decode_publish_header<T: serde::de::DeserializeOwned>(
    value: &str,
) -> std::result::Result<Option<T>, &'static str> {
    let Some(wire) = engram_core::jwt::b64url_decode(value) else {
        return Ok(None);
    };
    match serde_json::from_slice::<T>(&wire) {
        Ok(decoded) => Ok(Some(decoded)),
        Err(error) if engram_core::wire_hex::is_legacy_encoding_error(&error.to_string()) => {
            Err(engram_core::wire_hex::LEGACY_ENCODING)
        }
        Err(_) => Ok(None),
    }
}

use crate::hex;

fn parse_hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        return Err(Error::RustError("hex value has the wrong length".into()));
    }
    crate::decode_hex(value).ok_or_else(|| Error::RustError("hex value is malformed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::gateway::retired_object_tombstone;

    #[test]
    fn canonical_retirement_fence_cannot_match_an_object_binding() {
        let body = retired_object_tombstone([0xA5; 16]);
        let digest = *blake3::hash(&body).as_bytes();
        assert!(!bytes_match_binding(
            &body,
            engram_core::envelope::ObjectType::Chunk as u8,
            body.len() as u64,
            &digest,
        ));
        assert_eq!(retired_object_tombstone_token(&body), Some([0xA5; 16]));
    }

    #[test]
    fn uppercase_put_is_refused_before_lowercase_get_can_miss_its_bytes() {
        let account = "11".repeat(16);
        let uppercase = "AB".repeat(16);
        let lowercase = "ab".repeat(16);
        let body = b"ciphertext".to_vec();
        let mut blobs = std::collections::BTreeMap::new();
        let upload_path = canonical_object_path(&account, &uppercase);
        assert!(upload_path.is_none());

        if let Some(path) = upload_path {
            blobs.insert(path.r2_key, body);
        }

        let read_path = canonical_object_path(&account, &lowercase).unwrap();
        assert_eq!(blobs.get(&read_path.r2_key), None);
    }

    #[test]
    fn durable_id_and_r2_key_use_the_same_canonical_spelling() {
        let account = "11".repeat(16);
        let object_id = "ab".repeat(16);
        let path = canonical_object_path(&account, &object_id).unwrap();

        assert_eq!(hex(&path.object_id), object_id);
        assert_eq!(path.r2_key, format!("{account}/{object_id}"));
    }

    #[test]
    fn gc_key_removes_the_bytes_stored_by_the_edge() {
        let account = "11".repeat(16);
        let object_id = "ab".repeat(16);
        let body = b"ciphertext".to_vec();
        let path = canonical_object_path(&account, &object_id).unwrap();
        let gc_key = object_key(&account, &path.object_id);
        let mut blobs = std::collections::BTreeMap::from([(path.r2_key, body.clone())]);

        assert_eq!(blobs.remove(&gc_key), Some(body));
        assert!(!blobs.contains_key(&gc_key));
    }

    #[test]
    fn ordinary_lowercase_object_paths_are_unchanged() {
        let account = "11".repeat(16);
        let object_id = "ab".repeat(16);
        let path = canonical_object_path(&account, &object_id).unwrap();

        assert_eq!(path.object_id, [0xab; 16]);
        assert_eq!(path.r2_key, format!("{account}/{object_id}"));
    }

    #[test]
    fn edge_buffer_limit_admits_the_largest_legal_chunk_wire() {
        assert_eq!(MAX_BUFFERED_OBJECT_WIRE_BYTES, 5_242_923);
        assert!(!exceeds_edge_buffer_limit(engram_core::envelope::wire_cap(
            engram_core::envelope::ObjectType::Chunk
        )));
        assert!(exceeds_edge_buffer_limit(5_242_924));
    }
}

fn receipt_deadline_elapsed(expiry: u64, now: u64) -> bool {
    now >= expiry
}

#[cfg(test)]
mod deadline_tests {
    #[test]
    fn receipt_deadline_disallows_writes_at_or_after_expiry() {
        assert!(!super::receipt_deadline_elapsed(1000, 999));
        assert!(super::receipt_deadline_elapsed(1000, 1000));
        assert!(super::receipt_deadline_elapsed(1000, 1001));
    }
}
