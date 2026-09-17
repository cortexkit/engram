//! R2 ciphertext object plane. Every PUT is linearized through an
//! immutable account-DO claim before a create-only write, then finalized
//! in the same DO before success is returned.

use engram_core::cloud::gateway::retired_object_tombstone_token;

use crate::auth;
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

/// Forward a mutation to the account Durable Object.
///
/// This is a THIRD request-rebuild site alongside the two in `lib.rs`, and it
/// deliberately does NOT copy headers. The object routes carry their own
/// authorization: the caller's JWT is verified at the edge before any of this
/// runs, and the DO re-derives account identity from the request path. Nothing
/// on this path is gated on a client header, so there is no authorization for a
/// rebuild to lose.
///
/// Metering is likewise not header-borne here. The two `lib.rs` sites set
/// `x-engram-edge-request` so the DO can count the hop, but these mutations
/// carry their counts IN THE BODY (`workerRequests`, `r2ClassBOps`) because the
/// edge does R2 work whose cost the DO cannot observe. Adding the header would
/// double-count the same hop.
async fn do_mutation(
    env: &Env,
    account: &str,
    route: &str,
    payload: &serde_json::Value,
) -> Result<std::result::Result<serde_json::Value, (u16, String)>> {
    let namespace = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = namespace.id_from_name(account)?.get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(serde_json::to_string(payload)?.into()));
    let request = Request::new_with_init(&format!("https://do/account/{account}/{route}"), &init)?;
    let mut response = stub.fetch_with_request(request).await?;
    let status = response.status_code();
    if status != 200 {
        return Ok(Err((status, response.text().await.unwrap_or_default())));
    }
    Ok(Ok(response.json().await?))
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
    object_type: u8,
    bytes: u64,
    wire_b3: &[u8; 32],
) -> Result<bool> {
    let Some(object) = bucket.get(key).execute().await? else {
        return Ok(false);
    };
    let body = object
        .body()
        .ok_or_else(|| Error::RustError("R2 object has no body".into()))?
        .bytes()
        .await?;
    Ok(bytes_match_binding(&body, object_type, bytes, wire_b3))
}

/// Verify one staged publication upload using R2's own metadata without
/// materialising the object body in the Durable Object.
pub(crate) async fn publication_head_matches(
    env: &Env,
    account: &str,
    object_id: &[u8; 16],
    object_type: u8,
    bytes: u64,
    wire_b3: &[u8; 32],
) -> Result<bool> {
    let key = object_key(account, object_id);
    let Some(object) = bucket(env)?.head(key).await? else {
        return Ok(false);
    };
    let metadata = object.custom_metadata()?;
    Ok(object.size() == bytes
        && metadata
            .get("object_type")
            .is_some_and(|value| value == &object_type.to_string())
        && metadata
            .get("wire_b3")
            .is_some_and(|value| value == &hex(wire_b3)))
}

pub async fn put_object(mut req: Request, env: &Env, object_id: &str) -> Result<Response> {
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
    if let Some(response) = crate::precheck_content_length(&req, crate::MAX_PUT_BYTES) {
        return response;
    }
    let account_generation = match req
        .headers()
        .get("x-engram-generation")?
        .and_then(|value| value.parse::<u32>().ok())
    {
        Some(generation) => generation,
        None => return Response::error("x-engram-generation required", 400),
    };
    let pub_id = req.headers().get("x-engram-pub-id")?;
    let attempt = req
        .headers()
        .get("x-engram-attempt")?
        .and_then(|value| value.parse::<u32>().ok());
    if pub_id.is_some() != attempt.is_some() {
        return Response::error("publication id and attempt must be supplied together", 400);
    }
    let session_ref = req
        .headers()
        .get("x-engram-session-ref")?
        .map(|value| parse_hex::<16>(&value))
        .transpose()?;
    let claim_seq = req
        .headers()
        .get("x-engram-claim-seq")?
        .map(|value| value.parse::<u64>())
        .transpose()
        .map_err(|_| Error::RustError("x-engram-claim-seq is malformed".into()))?;
    if session_ref.is_some() != claim_seq.is_some() || (session_ref.is_some() && pub_id.is_some()) {
        return Response::error("session tail binding is malformed", 400);
    }

    let body = req.bytes().await?;
    let header = match engram_core::envelope::parse_header(&body) {
        Ok(header) => header,
        Err(_) => return Response::error("malformed object header", 400),
    };
    let object_type = header.object_type as u8;
    let cap = crate::wire_cap_for_type(object_type).expect("parsed object type is known");
    if body.len() as u64 > cap {
        return Response::error("object exceeds wire cap for its type", 413);
    }
    use engram_core::envelope::ObjectType;
    if matches!(
        header.object_type,
        ObjectType::StagingJournal | ObjectType::DedupMap
    ) {
        return Response::error("local-only object type", 400);
    }
    let publication_class = matches!(
        header.object_type,
        ObjectType::Chunk
            | ObjectType::Slab
            | ObjectType::Manifest
            | ObjectType::HeaderArchive
            | ObjectType::PageMap
    );
    if publication_class && pub_id.is_none() && session_ref.is_none() {
        return Response::error("publication upload requires reservation binding", 403);
    }
    if !publication_class && pub_id.is_some() {
        return Response::error("non-publication upload cannot claim a reservation", 400);
    }

    let digest = *blake3::hash(&body).as_bytes();
    let body_len = body.len() as u64;
    let binding = serde_json::json!({
        "accountGeneration": account_generation,
        "objectId": hex(&object_path.object_id),
        "pubId": pub_id,
        "attempt": attempt.unwrap_or(0),
        "objectType": object_type,
        "bytes": body_len,
        "wireB3": hex(&digest),
        "nowDoMs": worker::Date::now().as_millis(),
        "sessionRef": session_ref.map(|value| hex(&value)),
        "claimSeq": claim_seq,
    });
    let claim = match do_mutation(env, &account_hex, "put-claim", &binding).await? {
        Ok(value) => value,
        Err((status, message)) => return Response::error(message, status),
    };
    let claim_state = claim["ok"].as_str().unwrap_or_default();
    let key = object_path.r2_key;
    let mut r2_class_b_ops: u64 = 0;
    if claim_state == "already_live" {
        r2_class_b_ops = 1;
        if !exact_r2_binding(&bucket(env)?, &key, object_type, body_len, &digest).await? {
            return Response::error("registered object does not match R2 bytes", 409);
        }
    } else if matches!(claim_state, "claimed" | "retry_pending") {
        let mut metadata: std::collections::HashMap<String, String> = [
            ("object_type".to_string(), object_type.to_string()),
            ("wire_b3".to_string(), hex(&digest)),
            (
                "account_generation".to_string(),
                account_generation.to_string(),
            ),
        ]
        .into();
        if let Some(publication) = &pub_id {
            metadata.insert("pub_id".to_string(), publication.clone());
            metadata.insert("attempt".to_string(), attempt.unwrap().to_string());
        }
        let written = bucket(env)?
            .put(&key, body)
            .only_if(Conditional {
                etag_does_not_match: Some("*".to_string()),
                ..Default::default()
            })
            .custom_metadata(metadata)
            .execute()
            .await?;
        if written.is_none() {
            r2_class_b_ops = r2_class_b_ops.saturating_add(1);
            if !exact_r2_binding(&bucket(env)?, &key, object_type, body_len, &digest).await? {
                return Response::error("object id already bound to different bytes", 409);
            }
        }
    } else {
        return Response::error("malformed claim response", 502);
    }

    let mut finalize_binding = binding.clone();
    if let serde_json::Value::Object(fields) = &mut finalize_binding {
        fields.insert("workerRequests".to_string(), serde_json::Value::from(1u64));
        fields.insert(
            "r2ClassBOps".to_string(),
            serde_json::Value::from(r2_class_b_ops),
        );
    }
    match do_mutation(env, &account_hex, "put-finalize", &finalize_binding).await? {
        Ok(_) => Response::ok("stored"),
        Err((status, message)) => Response::error(message, status),
    }
}

pub async fn get_gc_plan(
    req: Request,
    env: &Env,
    account_id: &str,
    plan_digest: &str,
) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(claims) => claims,
        Err(response) => return response,
    };
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    if account_hex != account_id {
        return Response::error("account mismatch", 403);
    }
    if plan_digest.len() != 64 || !plan_digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Response::error("plan digest must be 64 hex chars", 400);
    }
    let key = format!("{account_id}/gc-plan/{plan_digest}");
    match bucket(env)?.get(&key).execute().await? {
        Some(object) => {
            let body = object
                .body()
                .ok_or_else(|| Error::RustError("GC plan object has no body".into()))?
                .bytes()
                .await?;
            if let Err(error) = crate::record_edge_meter(
                env,
                &account_hex,
                crate::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    worker_requests: 1,
                    egress_bytes: body.len() as u64,
                    ..Default::default()
                },
            )
            .await
            {
                console_error!("GC plan GET measurement skipped: {error}");
            }
            Response::from_bytes(body)
        }
        None => Response::error("not found", 404),
    }
}

pub async fn get_object(req: Request, env: &Env, object_id: &str) -> Result<Response> {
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
    let key = object_path.r2_key;
    match bucket(env)?.get(&key).execute().await? {
        Some(object) => {
            let body = object
                .body()
                .ok_or_else(|| Error::RustError("R2 object has no body".into()))?
                .bytes()
                .await?;
            let retired = retired_object_tombstone_token(&body).is_some();
            if let Err(error) = crate::record_edge_meter(
                env,
                &account_hex,
                crate::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    worker_requests: 1,
                    egress_bytes: if retired { 0 } else { body.len() as u64 },
                    ..Default::default()
                },
            )
            .await
            {
                console_error!("object GET measurement skipped: {error}");
            }
            if retired {
                Response::error("not found", 404)
            } else {
                Response::from_bytes(body)
            }
        }
        None => Response::error("not found", 404),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        return Err(Error::RustError("hex value has the wrong length".into()));
    }
    let mut out = [0u8; N];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| Error::RustError("hex value is malformed".into()))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| Error::RustError("hex value is malformed".into()))?;
        out[index] = ((high << 4) | low) as u8;
    }
    Ok(out)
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
}
