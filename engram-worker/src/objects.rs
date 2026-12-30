//! R2 ciphertext object plane. Publication PUTs authenticate a server-issued
//! claim receipt at the edge and never enter the account Durable Object.

use crate::auth;
use engram_core::backup_source;
use worker::*;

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

const HEADER_TEST_R2_PUT: &str = "x-engram-test-r2-put";

fn typed_upload_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({ "code": code }))?.with_status(status))
}

pub(crate) fn attach_edge_operations(
    response: &mut Response,
    env: &Env,
    operations: crate::metering::MeterDelta,
) -> Result<()> {
    if crate::test_hooks_enabled(env) {
        for (name, value) in [
            (
                "x-engram-test-edge-worker-requests",
                operations.worker_requests,
            ),
            ("x-engram-test-edge-r2-class-a", operations.r2_class_a_ops),
            ("x-engram-test-edge-r2-class-b", operations.r2_class_b_ops),
        ] {
            response.headers_mut().set(name, &value.to_string())?;
        }
    }
    Ok(())
}

// Authenticated production uploads succeed at 1,310,763 bytes and disconnect
// at 6,291,499 bytes. A legal raw MAX_CHUNK seals to the 5 MiB guard bucket
// plus its header, inside that unmeasured gap. Admit the legal producer maximum:
// it may see retryable transport loss, but must not receive a deterministic 413.
const MAX_BUFFERED_OBJECT_WIRE_BYTES: u64 = engram_core::envelope::EDGE_OBJECT_WIRE_LIMIT;

fn exceeds_edge_buffer_limit(bytes: u64) -> bool {
    bytes > MAX_BUFFERED_OBJECT_WIRE_BYTES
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
    let length = match req
        .headers()
        .get("content-length")?
        .and_then(|s| s.parse::<u64>().ok())
    {
        Some(length) => length,
        None => return typed_upload_error(411, "content_length_required"),
    };
    if exceeds_edge_buffer_limit(length) {
        return typed_upload_error(413, "object_exceeds_edge_buffer_limit");
    }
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
    if length != header.wire_len {
        return typed_upload_error(400, "content_length_mismatch");
    }
    use engram_core::envelope::{check_upload_wire_length, ObjectType, UploadWireLengthError};
    if let Err(error) = check_upload_wire_length(header.object_type, length) {
        return match error {
            UploadWireLengthError::UnknownType => typed_upload_error(400, "invalid_request"),
            UploadWireLengthError::Empty => typed_upload_error(409, "object_binding_mismatch"),
            UploadWireLengthError::TypeLimit => typed_upload_error(413, "object_exceeds_type_cap"),
            UploadWireLengthError::EdgeLimit => {
                typed_upload_error(413, "object_exceeds_edge_buffer_limit")
            }
        };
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
    let binding_metadata: std::collections::HashMap<String, String> = [
        ("b3".into(), hex(&header.wire_b3)),
        ("len".into(), length.to_string()),
        ("bind".into(), hex(&bind(account_id, header.batch_id))),
    ]
    .into();
    let objects = bucket(env)?;
    let mut operations = crate::metering::MeterDelta {
        worker_requests: 1,
        ..Default::default()
    };
    let matching = |object: &Object| -> Result<bool> {
        let stored = object.custom_metadata()?;
        Ok(object.size() == length
            && binding_metadata
                .iter()
                .all(|(k, v)| stored.get(k) == Some(v)))
    };
    let response = async {
        // Keep this HEAD before the PUT, although the conditional PUT alone
        // already refuses to overwrite an object. In production, a conditional
        // PUT onto a stored object of about 1.8 MB threw "Network connection
        // lost" on every attempt, so a resumed backup could never re-send what
        // it had already uploaded. The local runtime does not reproduce that.
        // `resent_stored_object_is_answered_without_writing_r2_again` in
        // tests/real_worker_e2e.rs checks that a re-send never reaches the PUT.
        operations.r2_class_b_ops += 1;
        match objects.head(&path.r2_key).await? {
            Some(object) if matching(&object)? => {}
            Some(_) => return typed_upload_error(409, "object_exists"),
            None => {
                if expired() {
                    return typed_upload_error(409, "claim_expired");
                }
                // The optional source belongs to the first write, not to the
                // binding used to recognize an already-stored upload.
                let mut metadata = binding_metadata.clone();
                if header.object_type == ObjectType::Manifest as u8 {
                    if let Some(value) = req
                        .headers()
                        .get(backup_source::HEADER_NAME)
                        .ok()
                        .flatten()
                        .filter(|value| backup_source::is_valid_transport(value))
                    {
                        metadata.insert(backup_source::METADATA_KEY.into(), value);
                    }
                }
                operations.r2_class_a_ops += 1;
                let written = objects
                    .put(&path.r2_key, body)
                    .only_if(Conditional {
                        etag_does_not_match: Some("*".into()),
                        ..Default::default()
                    })
                    .custom_metadata(metadata)
                    .execute()
                    .await?;
                if written.is_none() {
                    operations.r2_class_b_ops += 1;
                    match objects.head(&path.r2_key).await? {
                        Some(object) if matching(&object)? => {}
                        _ => return typed_upload_error(409, "object_exists"),
                    }
                }
            }
        }
        Response::from_json(&Stored {
            stored: true,
            receipt: Hex(mac(
                &keys.upload,
                &upload_mac_input(account_id, header.batch_id, &header.claim(path.object_id)),
            )),
        })
    }
    .await;
    // R2 calls already made still count if the request fails or loses a race.
    crate::read_analytics::write_put_point(env, &account, operations);
    let mut response = response?;
    if crate::test_hooks_enabled(env) {
        for (name, value) in [
            (crate::rows_sql::HEADER_ROWS_READ, "0"),
            (crate::rows_sql::HEADER_ROWS_WRITTEN, "0"),
            (crate::rows_sql::HEADER_PEAK_ROWS, "0"),
            (crate::rows_sql::HEADER_RESIDUAL_ROWS, "0"),
            (crate::rows_sql::HEADER_INSTANCE_NONCE, "edge-only"),
        ] {
            response.headers_mut().set(name, value)?;
        }
        response.headers_mut().set(
            HEADER_TEST_R2_PUT,
            if operations.r2_class_a_ops > 0 {
                "attempted"
            } else {
                "skipped"
            },
        )?;
    }
    attach_edge_operations(&mut response, env, operations)?;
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
    // Backup reads need a device: the account sign-in is refused here as it
    // is on generations, restore and every other route that names objects.
    if claims.worker.is_none() {
        return typed_upload_error(403, "device_token_required");
    }
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    let Some(object_path) = canonical_object_path(&account_hex, object_id) else {
        return Response::error("object id must be 32 lowercase hex chars", 400);
    };
    let operations = crate::metering::MeterDelta {
        worker_requests: 1,
        r2_class_b_ops: 1,
        ..Default::default()
    };
    let object = bucket(env)?.get(&object_path.r2_key).execute().await?;
    let mut egress_bytes = 0;
    let mut response = match object {
        Some(object) => {
            let size = object.size();
            let body = object
                .body()
                .ok_or_else(|| Error::RustError("R2 object has no body".into()))?;
            egress_bytes = size;
            let mut response = Response::from_body(body.response_body()?)?;
            if let Some(value) = object
                .custom_metadata()
                .ok()
                .and_then(|mut metadata| metadata.remove(backup_source::METADATA_KEY))
                .filter(|value| backup_source::is_valid_transport(value))
            {
                response
                    .headers_mut()
                    .set(backup_source::HEADER_NAME, &value)?;
            }
            response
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
    attach_edge_operations(&mut response, env, operations)?;
    if restore_pin.is_none() {
        crate::read_analytics::write_point(env, &account_hex, egress_bytes);
    }
    Ok(response)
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
