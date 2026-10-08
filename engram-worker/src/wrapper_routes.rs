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
    l.len() == 64
        && l.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Preserve SQL counters from the account object's wrapper admission.
fn attach_row_counters(mut response: Response, headers: &[(String, String)]) -> Result<Response> {
    for (name, value) in headers {
        response.headers_mut().set(name, value)?;
    }
    Ok(response)
}

pub(crate) const MAX_WRAPPER_BYTES: u64 = 1024 * 1024;
fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    crate::decode_hex(s)
}

pub async fn put_wrapper(mut req: Request, env: &Env, locator: &str) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if claims.is_worker_token() {
        return Ok(Response::from_json(&serde_json::json!({
            "code": "worker_token_forbidden"
        }))?
        .with_status(403));
    }
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    if !locator_ok(locator) {
        return Response::error("locator must be 64 lowercase hex chars", 400);
    }
    // Pre-buffer guard: the wrapper caps at 1 MiB, so refuse an
    // advertised-larger body before reading it (audit #2).
    if let Some(resp) = crate::precheck_content_length(&req, MAX_WRAPPER_BYTES) {
        return resp;
    }
    let Some(body) = crate::read_limited_body(&mut req, MAX_WRAPPER_BYTES).await? else {
        return crate::typed_error(413, "wrapper_body_too_large");
    };
    // The ENGW frame is at least 62 bytes + AEAD tag; cap at 1 MiB
    // whole-wire (§12.3).
    if body.len() < 78 || body.len() as u64 > MAX_WRAPPER_BYTES {
        return Response::error("implausible wrapper size", 400);
    }
    if body[0..4] != *b"ENGW" {
        return Response::error("not a wrapper frame", 400);
    }

    let digest = blake3::hash(&body);

    // §2A.5a bootstrap authorization: when enforcement is active, the
    // wrapper PUT requires an engram-enable attestation whose tuple
    // binds THIS wrapper (locator == path, wrapper_ct_hash == BLAKE3 of
    // the body). Off in the pre-prod fixture posture.
    if auth::attestation_enforced(env) {
        let att = match auth::verify_request_attestation(&req, env).await {
            Ok(Some(a)) => a,
            Ok(None) => {
                return Response::error("wrapper PUT requires an engram-enable attestation", 401)
            }
            Err(resp) => return resp,
        };
        let locator_bytes = hex_to_32(locator);
        if att.sub != claims.sub
            || locator_bytes != Some(att.wrapper_locator)
            || *digest.as_bytes() != att.wrapper_ct_hash
        {
            return Response::error("attestation does not bind this wrapper", 403);
        }
    }

    let namespace = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = namespace.id_from_name(&account_hex)?.get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(body.into()));
    let forwarded =
        Request::new_with_init(&format!("https://do/a/{account_hex}/wrapper-bind"), &init)?;
    forwarded
        .headers()
        .set("x-engram-wrapper-locator", locator)?;
    forwarded.headers().set("x-engram-edge-request", "1")?;
    if env
        .var(crate::account_do::rows_sql::TEST_ROW_COUNTERS_BINDING)
        .is_ok()
        && req
            .headers()
            .get("x-engram-test-wrapper-write-failure")?
            .is_some()
    {
        forwarded
            .headers()
            .set("x-engram-test-wrapper-write-failure", "1")?;
    }
    let mut response = stub.fetch_with_request(forwarded).await?;
    let status = response.status_code();
    let counter_headers = [
        crate::account_do::rows_sql::HEADER_ROWS_READ,
        crate::account_do::rows_sql::HEADER_ROWS_WRITTEN,
        crate::account_do::rows_sql::HEADER_PEAK_ROWS,
        crate::account_do::rows_sql::HEADER_RESIDUAL_ROWS,
        crate::account_do::rows_sql::HEADER_INSTANCE_NONCE,
    ]
    .into_iter()
    .filter_map(|name| {
        response
            .headers()
            .get(name)
            .ok()
            .flatten()
            .map(|value| (name.to_owned(), value))
    })
    .collect::<Vec<_>>();
    attach_row_counters(
        Response::from_bytes(response.bytes().await?)?.with_status(status),
        &counter_headers,
    )
}

pub async fn get_wrapper(
    req: Request,
    env: &Env,
    ctx: &Context,
    locator: &str,
) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    if !locator_ok(locator) {
        return Response::error("locator must be 64 lowercase hex chars", 400);
    }
    let object = env
        .bucket("ENGRAM_OBJECTS")?
        .get(key(&account_hex, locator))
        .execute()
        .await?;
    let (response, egress_bytes) = match object {
        Some(object) => {
            let size = object.size();
            let body = object
                .body()
                .ok_or_else(|| Error::RustError("wrapper R2 object has no body".into()))?;
            (Response::from_body(body.response_body()?)?, size)
        }
        None => (Response::error("not found", 404)?, 0),
    };
    crate::defer_edge_meter(
        ctx,
        env,
        &account_hex,
        crate::metering::MeterDelta {
            r2_class_b_ops: 1,
            worker_requests: 1,
            egress_bytes,
            ..Default::default()
        },
    );
    Ok(response)
}

#[cfg(test)]
mod locator_tests {
    #[test]
    fn wrapper_locator_requires_canonical_lowercase_hex() {
        assert!(super::locator_ok(&"ab".repeat(32)));
        for invalid in [
            "AB".repeat(32),
            "aB".repeat(32),
            "gh".repeat(32),
            "ab".repeat(31),
            "é".repeat(32),
        ] {
            assert!(!super::locator_ok(&invalid), "{invalid}");
        }
    }
}
