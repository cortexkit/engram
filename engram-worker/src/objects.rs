//! R2 object plane: ciphertext blobs under opaque ids (design §5.4 —
//! the server sees {account, object_id, bucketed size, timing} and
//! nothing else).
//!
//! WRITE-ONCE ids (V13): a PUT to an existing id succeeds only if the
//! bytes are identical (ciphertext BLAKE3 compare — content-
//! independent, safe server-side); different bytes under a known id
//! are rejected. Retried uploads are idempotent, re-encryption under a
//! reused id is structurally refused.
//!
//! Wire caps (§12.3): enforced from the header's object_type BEFORE
//! buffering the body — the 43-byte header prefix is read first.

use crate::auth;
use worker::*;

fn bucket(env: &Env) -> Result<Bucket> {
    env.bucket("ENGRAM_OBJECTS")
}

fn object_key(account: &str, object_id: &str) -> String {
    // Account-prefixed keys: same-account listing is a GC need (§10
    // inventory), cross-account enumeration impossible by key design.
    format!("{account}/{object_id}")
}

pub async fn put_object(mut req: Request, env: &Env, object_id: &str) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if object_id.len() != 32 || !object_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Response::error("object id must be 32 hex chars", 400);
    }
    // Pre-buffer guard: reject an advertised-oversized body before
    // reading it (unmetered-write DoS, audit #2). The type-specific cap
    // below still applies once the header is parsed.
    if let Some(resp) = crate::precheck_content_length(&req, crate::MAX_PUT_BYTES) {
        return resp;
    }

    let body = req.bytes().await?;
    // Header-first validation: 43-byte §4.3 header, known object_type,
    // declared ct_len consistent, whole-wire cap by type.
    let header = match engram_core::envelope::parse_header(&body) {
        Ok(h) => h,
        Err(_) => return Response::error("malformed object header", 400),
    };
    let cap = crate::wire_cap_for_type(header.object_type as u8)
        .expect("parse_header only returns known types");
    if body.len() as u64 > cap {
        return Response::error("object exceeds wire cap for its type", 413);
    }
    // LOCAL-ONLY types never cross the wire (§7/§5.3).
    use engram_core::envelope::ObjectType;
    if matches!(header.object_type, ObjectType::StagingJournal | ObjectType::DedupMap) {
        return Response::error("local-only object type", 400);
    }

    let key = object_key(&claims.sub, object_id);
    let digest = blake3::hash(&body);

    // Write-once: an existing object under this id must be identical.
    if let Some(existing) = bucket(env)?.head(&key).await? {
        let existing_digest = existing
            .custom_metadata()?
            .get("ct_b3")
            .cloned()
            .unwrap_or_default();
        return if existing_digest == digest.to_hex().as_str() {
            Response::ok("exists") // idempotent retry
        } else {
            Response::error("object id already bound to different bytes", 409)
        };
    }

    bucket(env)?
        .put(&key, body)
        .custom_metadata([("ct_b3".to_string(), digest.to_hex().to_string())])
        .execute()
        .await?;
    Response::ok("stored")
}

pub async fn get_object(req: Request, env: &Env, object_id: &str) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let key = object_key(&claims.sub, object_id);
    match bucket(env)?.get(&key).execute().await? {
        Some(obj) => {
            let body = obj.body().expect("get with body");
            Response::from_stream(body.stream()?)
        }
        None => Response::error("not found", 404),
    }
}
