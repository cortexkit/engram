//! Recovery-wrapper storage: PUT at enroll/rotation, GET at total-loss
//! recovery. The wrapper has its own frame (not a §4.3 object) and its
//! own R2 keyspace under the account. Write-once per locator — a
//! rotation writes a NEW locator (the chain names the current one);
//! overwriting in place is structurally refused, same digest-compare
//! discipline as the object plane.
//!
//! GET requires only the account JWT: the wrapper is USELESS without
//! the recovery code (Argon2id + AEAD), and total-loss recovery is
//! exactly the state where no device key exists to sign anything.

use crate::auth;
use worker::*;

fn key(account: &str, locator: &str) -> String {
    format!("{account}/wrapper/{locator}")
}

fn locator_ok(l: &str) -> bool {
    l.len() == 64 && l.bytes().all(|b| b.is_ascii_hexdigit())
}

pub async fn put_wrapper(mut req: Request, env: &Env, locator: &str) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !locator_ok(locator) {
        return Response::error("locator must be 64 hex chars", 400);
    }
    // Pre-buffer guard: the wrapper caps at 1 MiB, so refuse an
    // advertised-larger body before reading it (audit #2).
    if let Some(resp) = crate::precheck_content_length(&req, 1024 * 1024) {
        return resp;
    }
    let body = req.bytes().await?;
    // The ENGW frame is at least 62 bytes + AEAD tag; cap at 1 MiB
    // whole-wire (§12.3).
    if body.len() < 78 || body.len() > 1024 * 1024 {
        return Response::error("implausible wrapper size", 400);
    }
    if body[0..4] != *b"ENGW" {
        return Response::error("not a wrapper frame", 400);
    }

    let bucket = env.bucket("ENGRAM_OBJECTS")?;
    let k = key(&claims.sub, locator);
    let digest = blake3::hash(&body);
    if let Some(existing) = bucket.head(&k).await? {
        let existing_digest = existing
            .custom_metadata()?
            .get("ct_b3")
            .cloned()
            .unwrap_or_default();
        return if existing_digest == digest.to_hex().as_str() {
            Response::ok("exists")
        } else {
            Response::error("locator already bound to different bytes", 409)
        };
    }
    bucket
        .put(&k, body)
        .custom_metadata([("ct_b3".to_string(), digest.to_hex().to_string())])
        .execute()
        .await?;
    Response::ok("stored")
}

pub async fn get_wrapper(req: Request, env: &Env, locator: &str) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if !locator_ok(locator) {
        return Response::error("locator must be 64 hex chars", 400);
    }
    match env
        .bucket("ENGRAM_OBJECTS")?
        .get(key(&claims.sub, locator))
        .execute()
        .await?
    {
        Some(obj) => {
            let body = obj.body().expect("get with body");
            Response::from_stream(body.stream()?)
        }
        None => Response::error("not found", 404),
    }
}
