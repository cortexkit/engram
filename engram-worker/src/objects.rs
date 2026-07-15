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

/// Ask the account DO whether an OPEN reservation authorizes this
/// publication-class object PUT (audit #2b). One round-trip per PUT;
/// chunk uploads are bulk/async so it amortizes across the batch. A
/// non-200 or malformed answer fails CLOSED (unauthorized).
async fn upload_authorized(env: &Env, account: &str, object_id: &str) -> Result<bool> {
    let ns = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = ns.id_from_name(account)?.get_stub()?;
    let url = format!("https://do/account/{account}/authorize-upload/{object_id}");
    let mut resp = match stub.fetch_with_str(&url).await {
        Ok(r) => r,
        Err(_) => return Ok(false),
    };
    if resp.status_code() != 200 {
        return Ok(false);
    }
    let v: serde_json::Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    Ok(v["authorized"].as_bool().unwrap_or(false))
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

    // §2b RESERVATION GATE: publication-class objects (chunk, slab,
    // manifest, header-archive) require an OPEN reservation authorizing
    // this exact object-id — an attacker with only a JWT cannot spend
    // R2 storage. Token / journal-intent / token-header-archive objects
    // are small, capped, and separately accounted, so they are NOT
    // reservation-gated (they have no reservation to belong to).
    let publication_class = matches!(
        header.object_type,
        ObjectType::Chunk | ObjectType::Slab | ObjectType::Manifest | ObjectType::HeaderArchive
    );
    if publication_class && !upload_authorized(env, &claims.sub, object_id).await? {
        return Response::error("object not authorized by any open reservation", 403);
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
