//! Recovery-wrapper storage: PUT at enroll/rotation, GET at total-loss
//! recovery. The wrapper has its own frame (not a sealed object envelope)
//! and its own R2 keyspace under the account. Write-once per locator — a
//! rotation writes a NEW locator (the chain names the current one);
//! overwriting in place is structurally refused, same digest-compare
//! discipline as the object plane.
//!
//! GET requires only the account JWT: the wrapper is USELESS without
//! the recovery code (Argon2id + AEAD), and total-loss recovery is
//! exactly the state where no device key exists to sign anything.

use crate::decode_hex as hex_to_32;
use crate::{auth, hex};
use engram_core::wrapper_put::{EPOCH_HEADER, SIGNATURE_HEADER};
use worker::*;

// The account object's generic device gate runs before wrapper admission.
// Forward a route-local identity so the wrapper can enforce its own order.
pub(crate) const SIGNER_HEADER: &str = "x-engram-wrapper-signer";

pub(crate) fn key(account: &str, locator: &str) -> String {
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

pub(crate) struct SignedHeaders {
    pub epoch: u64,
    pub signature: [u8; 64],
}

impl SignedHeaders {
    pub(crate) fn parse(headers: &Headers) -> Result<Option<Self>> {
        let epoch = headers.get(EPOCH_HEADER)?.and_then(|text| {
            if !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            text.parse::<u64>().ok()
        });
        let signature = headers
            .get(SIGNATURE_HEADER)?
            .and_then(|text| engram_core::jwt::b64url_decode(&text)?.try_into().ok());
        Ok(epoch
            .zip(signature)
            .map(|(epoch, signature)| Self { epoch, signature }))
    }
}

// Keep the existing wire-size floor: the format-1 frame plus the authentication tag.
pub(crate) const MIN_WRAPPER_BYTES: usize = 78;
pub(crate) const MAX_WRAPPER_BYTES: u64 = 1024 * 1024;

pub(crate) fn format_2_epoch(wire: &[u8]) -> Option<u32> {
    use engram_core::wrapper::{parse_wrapper_frame, WRAPPER_FORMAT_V2};
    let frame = parse_wrapper_frame(wire).ok()?;
    (frame.format == WRAPPER_FORMAT_V2).then_some(frame.wrapper_epoch)
}

pub async fn put_wrapper(
    mut req: Request,
    env: &Env,
    locator: &str,
    enable: Option<auth::AuthenticatedRequest>,
) -> Result<Response> {
    let claims = match enable {
        Some(enable) => enable,
        None => match auth::verify_request_jwt(&req, env).await {
            Ok(c) => c,
            Err(resp) => return resp,
        },
    };
    let (account_hex, signed) = if let Some(token) = &claims.worker {
        if engram_core::wire_hex::decode::<16>(&token.sub).is_none() {
            return Response::error("malformed account identity", 401);
        }
        let Some(headers) = SignedHeaders::parse(req.headers())? else {
            return crate::typed_error(400, "wrapper_header_invalid");
        };
        (token.sub.clone(), Some((token.device_pseudonym, headers)))
    } else {
        let Some(account) = auth::account_hex_from_sub(&claims.sub) else {
            return Response::error("malformed account identity", 401);
        };
        (account, None)
    };
    if !locator_ok(locator) {
        return Response::error("locator must be 64 lowercase hex chars", 400);
    }
    // Pre-buffer guard: the wrapper caps at 1 MiB, so refuse an
    // advertised-larger body before reading it.
    if let Some(resp) = crate::precheck_content_length(&req, MAX_WRAPPER_BYTES) {
        return resp;
    }
    let Some(body) = crate::read_limited_body(&mut req, MAX_WRAPPER_BYTES).await? else {
        return crate::typed_error(413, "wrapper_body_too_large");
    };
    if body.len() < MIN_WRAPPER_BYTES || body.len() as u64 > MAX_WRAPPER_BYTES {
        return Response::error("implausible wrapper size", 400);
    }
    if !body.starts_with(b"ENGW") {
        return Response::error("not a wrapper frame", 400);
    }

    // The standalone credential always binds both values. The setting
    // only says whether an unsigned upload with an account JWT needs it.
    let legacy_attestation;
    let attestation = if claims.attestation.is_some() {
        claims.attestation.as_ref()
    } else if signed.is_none() && auth::attestation_enforced(env) {
        legacy_attestation = match auth::verify_request_attestation(&req, env).await {
            Ok(Some(a)) => a,
            Ok(None) => {
                return Response::error("wrapper PUT requires an engram-enable attestation", 401)
            }
            Err(resp) => return resp,
        };
        Some(&legacy_attestation)
    } else {
        None
    };
    if let Some(att) = attestation {
        let locator_bytes = hex_to_32::<32>(locator);
        if att.sub != claims.sub
            || locator_bytes != Some(att.wrapper_locator)
            || *blake3::hash(&body).as_bytes() != att.wrapper_ct_hash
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
    if let Some(attestation) = &claims.attestation {
        forwarded.headers().set(
            auth::ENABLE_DEADLINE_HEADER,
            &attestation.expires_at_unix_s.to_string(),
        )?;
    }
    if let Some((device, headers)) = signed {
        // This header comes only from verified token claims, never from the
        // public request. The DO URL carries the account; the validated
        // locator is forwarded separately.
        forwarded.headers().set(SIGNER_HEADER, &hex(&device))?;
        forwarded
            .headers()
            .set(EPOCH_HEADER, &headers.epoch.to_string())?;
        forwarded.headers().set(
            SIGNATURE_HEADER,
            &engram_core::jwt::b64url_encode(&headers.signature),
        )?;
    }
    if crate::test_hooks_enabled(env)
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
    if claims.profile == auth::CredentialProfile::AccountJwt
        && crate::restore_preview::requires_restore_token(env)
    {
        return crate::typed_error(403, "restore_token_required");
    }
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    get_wrapper_for_account(env, ctx, &account_hex, locator).await
}

pub(crate) async fn get_wrapper_for_account(
    env: &Env,
    ctx: &Context,
    account_hex: &str,
    locator: &str,
) -> Result<Response> {
    if !locator_ok(locator) {
        return Response::error("locator must be 64 lowercase hex chars", 400);
    }
    let object = env
        .bucket("ENGRAM_OBJECTS")?
        .get(key(account_hex, locator))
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
        account_hex,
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
