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

/// Decode a 64-hex string to 32 bytes (the wrapper locator).
fn attach_row_counters(mut response: Response, headers: &[(String, String)]) -> Result<Response> {
    for (name, value) in headers {
        response.headers_mut().set(name, value)?;
    }
    Ok(response)
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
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

    let locator_bytes = hex_to_32(locator).expect("validated wrapper locator");
    let namespace = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = namespace.id_from_name(&account_hex)?.get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(
        serde_json::to_string(&serde_json::json!({
            "locator": locator_bytes,
            "wire_b3": *digest.as_bytes(),
            "wire_len": body.len(),
        }))?
        .into(),
    ));
    let binding_request =
        Request::new_with_init(&format!("https://do/a/{account_hex}/wrapper-bind"), &init)?;
    let mut binding_response = stub.fetch_with_request(binding_request).await?;
    if binding_response.status_code() != 200 {
        let status = binding_response.status_code();
        return Response::error(binding_response.text().await.unwrap_or_default(), status);
    }
    let counter_headers = [
        crate::account_do::rows_sql::HEADER_ROWS_READ,
        crate::account_do::rows_sql::HEADER_ROWS_WRITTEN,
        crate::account_do::rows_sql::HEADER_PEAK_ROWS,
        crate::account_do::rows_sql::HEADER_RESIDUAL_ROWS,
        crate::account_do::rows_sql::HEADER_INSTANCE_NONCE,
    ]
    .into_iter()
    .filter_map(|name| {
        binding_response
            .headers()
            .get(name)
            .ok()
            .flatten()
            .map(|value| (name.to_owned(), value))
    })
    .collect::<Vec<_>>();

    let bucket = env.bucket("ENGRAM_OBJECTS")?;
    let k = key(&account_hex, locator);
    if let Some(existing) = bucket.head(&k).await? {
        let existing_digest = existing
            .custom_metadata()?
            .get("ct_b3")
            .cloned()
            .unwrap_or_default();
        if existing_digest == digest.to_hex().as_str() {
            if let Err(error) = crate::record_edge_meter(
                env,
                &account_hex,
                crate::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    worker_requests: 1,
                    ..Default::default()
                },
            )
            .await
            {
                console_error!("wrapper PUT measurement skipped: {error}");
            }
            return attach_row_counters(Response::ok("exists")?, &counter_headers);
        }
        return Response::error("locator already bound to different bytes", 409);
    }
    bucket
        .put(&k, body)
        .custom_metadata([("ct_b3".to_string(), digest.to_hex().to_string())])
        .execute()
        .await?;
    if let Err(error) = crate::record_edge_meter(
        env,
        &account_hex,
        // The HEAD that found no existing wrapper, then the PUT.
        crate::metering::MeterDelta {
            r2_class_a_ops: 1,
            r2_class_b_ops: 1,
            worker_requests: 1,
            ..Default::default()
        },
    )
    .await
    {
        console_error!("wrapper PUT measurement skipped: {error}");
    }
    attach_row_counters(Response::ok("stored")?, &counter_headers)
}

pub async fn get_wrapper(req: Request, env: &Env, locator: &str) -> Result<Response> {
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
    match env
        .bucket("ENGRAM_OBJECTS")?
        .get(key(&account_hex, locator))
        .execute()
        .await?
    {
        Some(obj) => {
            let body = obj
                .body()
                .ok_or_else(|| Error::RustError("wrapper R2 object has no body".into()))?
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
                console_error!("wrapper GET measurement skipped: {error}");
            }
            Response::from_bytes(body)
        }
        None => {
            // A miss is still a billed R2 GET.
            if let Err(error) = crate::record_edge_meter(
                env,
                &account_hex,
                crate::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    worker_requests: 1,
                    ..Default::default()
                },
            )
            .await
            {
                console_error!("wrapper GET measurement skipped: {error}");
            }
            Response::error("not found", 404)
        }
    }
}

#[cfg(test)]
mod locator_tests {
    #[test]
    fn audit_wrapper_locator_requires_canonical_lowercase_hex() {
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
