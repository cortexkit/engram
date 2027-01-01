//! Edge-only dispatch for the restore credential. Do not copy incoming headers
//! wholesale: only this code can stamp the account object's restore marker.

use crate::{auth, typed_error};
use engram_core::backup_source;
use engram_core::envelope::{parse_header, wire_cap, ObjectType};
use engram_core::restore_preview::{RestoreToken, HEAD_HEADER, SIGNATURE_HEADER};
use futures_util::{stream, StreamExt};
use serde_json::json;
use std::net::IpAddr;
use worker::{Context, Env, Error, Headers, Method, Request, RequestInit, Response, Result};

pub(crate) const INTERNAL_TOKEN: &str = "x-engram-internal-restore-token";
pub(crate) const INTERNAL_SOURCE: &str = "x-engram-internal-restore-source";
pub(crate) const DO_BACKUPS: &str = "restore-preview/backups";
pub(crate) const DO_CHAIN: &str = "restore-preview/chain";
pub(crate) const DO_OBJECT_GATE: &str = "restore-preview/authorize-object";
pub(crate) const ACCOUNT_MISMATCH: &str = "restore_account_mismatch";
pub(crate) const INVALID_PROOF: &str = "restore_proof_invalid";
pub(crate) const UNAVAILABLE: &str = "restore_unavailable";
const SMALL_PAYLOAD_WIRE_LIMIT: u64 = 8_192 + engram_core::fmt::OBJECT_HEADER_LEN as u64;

pub(crate) fn enabled(env: &Env) -> bool {
    enabled_setting(env, "ENGRAM_RESTORE_PREVIEW")
}

pub(crate) fn requires_restore_token(env: &Env) -> bool {
    crate::test_hooks_enabled(env) && enabled_setting(env, "ENGRAM_TEST_RESTORE_TOKEN_REQUIRED")
}

fn enabled_setting(env: &Env, name: &str) -> bool {
    env.var(name).is_ok_and(|value| value.to_string() == "1")
}

pub(crate) fn no_store_path(req: &Request) -> bool {
    let path = req.path();
    let parts: Vec<_> = path.trim_matches('/').split('/').collect();
    matches!(parts.as_slice(), ["a", _, "restore-preview", ..])
        || matches!(
            (req.method(), parts.as_slice()),
            (Method::Get, ["wrapper", _]) | (Method::Post, ["a", _, "recovery"])
        )
        || (req.method() == Method::Get
            && matches!(parts.as_slice(), ["a", _, "chain"])
            && auth::restore_bearer(req)
                .as_deref()
                .is_some_and(engram_core::restore_preview::has_restore_type))
}

pub(crate) fn no_store(response: Result<Response>) -> Result<Response> {
    let response = response?;
    let headers = Headers::new();
    for (name, value) in response.headers().entries() {
        headers.append(&name, &value)?;
    }
    headers.set("cache-control", "no-store")?;
    Ok(response.with_headers(headers))
}

pub(crate) fn retry_after(ms: u64) -> Result<Response> {
    Ok(
        Response::from_json(&json!({"code":"restore_rate_limited","retry_after_ms":ms}))?
            .with_status(429),
    )
}

fn encode_internal_token(token: &RestoreToken) -> String {
    format!(
        "{}:{}:{}:{}",
        crate::hex(&token.account),
        crate::hex(&token.device),
        crate::hex(&token.jti),
        token.expires_at_unix_s
    )
}

pub(crate) fn internal_token(req: &Request) -> Result<Option<RestoreToken>> {
    let Some(header) = req.headers().get(INTERNAL_TOKEN)? else {
        return Ok(None);
    };
    let decode = || {
        let mut fields = header.split(':');
        let token = RestoreToken {
            account: canonical_hex(fields.next()?)?,
            device: canonical_hex(fields.next()?)?,
            jti: canonical_hex(fields.next()?)?,
            expires_at_unix_s: fields.next()?.parse().ok()?,
        };
        fields.next().is_none().then_some(token)
    };
    decode()
        .map(Some)
        .ok_or_else(|| Error::RustError("invalid internal restore marker".into()))
}

pub(crate) fn canonical_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let value = crate::decode_hex(text)?;
    (!text.bytes().any(|b| b.is_ascii_uppercase())).then_some(value)
}

pub(crate) fn token_matches_path(req: &Request, token: &RestoreToken) -> bool {
    req.path().split('/').nth(2).and_then(canonical_hex::<16>) == Some(token.account)
}

pub(crate) fn proof_headers(req: &Request) -> Result<Option<([u8; 32], [u8; 64])>> {
    let head = req
        .headers()
        .get(HEAD_HEADER)?
        .as_deref()
        .and_then(canonical_hex);
    let signature = req
        .headers()
        .get(SIGNATURE_HEADER)?
        .as_deref()
        .and_then(canonical_hex);
    Ok(head.zip(signature))
}

pub(crate) fn internal_source(req: &Request) -> Result<Option<IpAddr>> {
    Ok(req
        .headers()
        .get(INTERNAL_SOURCE)?
        .and_then(|ip| ip.parse().ok()))
}

#[derive(Clone, Copy)]
pub(crate) enum Read<'a> {
    Backups,
    Chain,
    Object(&'a str),
}

pub(crate) async fn preview(
    req: Request,
    env: &Env,
    account: &str,
    read: Read<'_>,
    bearer: Option<&str>,
) -> Result<Response> {
    if req.headers().has(auth::ATTESTATION_HEADER)? {
        return typed_error(401, "invalid_restore_token");
    }
    let now = crate::request_now(&req, env)?;
    let token = match auth::verify_restore_bearer(bearer, env, now / 1000).await {
        Ok(token) => token,
        Err(response) => return response,
    };
    if canonical_hex::<16>(account) != Some(token.account) {
        return typed_error(403, ACCOUNT_MISMATCH);
    }
    let route = match read {
        Read::Backups => DO_BACKUPS,
        Read::Chain => DO_CHAIN,
        Read::Object(_) => DO_OBJECT_GATE,
    };
    let query = req
        .url()?
        .query()
        .map(|value| format!("?{value}"))
        .unwrap_or_default();
    let mut forwarded = Request::new(
        &crate::account_do_url(account, route, None, &query),
        Method::Get,
    )?;
    let headers = forwarded.headers_mut()?;
    headers.set(INTERNAL_TOKEN, &encode_internal_token(&token))?;
    if let Some(source) = crate::sync_source(&req)? {
        headers.set(INTERNAL_SOURCE, &source.to_string())?;
    }
    // Let the account object count even missing/malformed proofs against the
    // signing device's budget, but forward no arbitrary inbound headers.
    if !matches!(read, Read::Chain) {
        if let Some((head, signature)) = proof_headers(&req)? {
            headers.set(HEAD_HEADER, &crate::hex(&head))?;
            headers.set(SIGNATURE_HEADER, &crate::hex(&signature))?;
        }
    }
    if !matches!(read, Read::Object(_)) {
        headers.set("x-engram-edge-request", "1")?;
    }
    forward_test_clock(&req, &mut forwarded, env)?;
    let response = call_account(env, account, forwarded).await?;
    match (read, response.status_code()) {
        (Read::Object(id), 204) => get_object(env, account, id).await,
        _ => Ok(response),
    }
}

pub(crate) async fn recover(
    mut req: Request,
    env: &Env,
    ctx: &Context,
    segments: &[&str],
    bearer: Option<&str>,
) -> Result<Response> {
    if req.headers().has(auth::ATTESTATION_HEADER)? {
        return typed_error(401, "invalid_restore_token");
    }
    let now = crate::request_now(&req, env)?;
    let token = match auth::verify_restore_bearer(bearer, env, now / 1000).await {
        Ok(token) => token,
        Err(response) => return response,
    };
    let account = crate::hex(&token.account);
    match segments {
        ["wrapper", locator] => {
            crate::wrapper_routes::get_wrapper_for_account(env, ctx, &account, locator).await
        }
        ["a", path_account, "recovery"] if *path_account == account => {
            let limit = crate::account_route_content_length_limit("recovery")
                .unwrap_or(crate::MAX_SIGNED_OP_BYTES);
            if let Some(response) = crate::precheck_content_length(&req, limit) {
                return response;
            }
            let Some(body) = crate::read_limited_body(&mut req, limit).await? else {
                return typed_error(413, "body_too_large");
            };
            let mut init = RequestInit::new();
            init.with_method(Method::Post).with_body(Some(body.into()));
            let mut forwarded = Request::new_with_init(
                &crate::account_do_url(&account, "recovery", None, ""),
                &init,
            )?;
            let headers = forwarded.headers_mut()?;
            headers.set(INTERNAL_TOKEN, &encode_internal_token(&token))?;
            headers.set("content-type", "application/json")?;
            headers.set("x-engram-edge-request", "1")?;
            forward_test_clock(&req, &mut forwarded, env)?;
            call_account(env, &account, forwarded).await
        }
        ["a", _, "recovery"] => typed_error(403, ACCOUNT_MISMATCH),
        _ => typed_error(403, "restore_token_forbidden"),
    }
}

fn forward_test_clock(req: &Request, forwarded: &mut Request, env: &Env) -> Result<()> {
    if crate::test_clock_enabled(env.var(crate::TEST_CLOCK_BINDING).is_ok()) {
        if let Some(value) = req.headers().get(crate::TEST_CLOCK_HEADER)? {
            forwarded
                .headers_mut()?
                .set(crate::TEST_CLOCK_HEADER, &value)?;
        }
    }
    Ok(())
}

async fn call_account(env: &Env, account: &str, forwarded: Request) -> Result<Response> {
    let ns = env.durable_object("ENGRAM_ACCOUNT")?;
    ns.id_from_name(account)?
        .get_stub()?
        .fetch_with_request(forwarded)
        .await
}

async fn get_object(env: &Env, account: &str, id: &str) -> Result<Response> {
    let Some(id) = canonical_hex::<16>(id) else {
        return typed_error(404, "not_found");
    };
    let bucket = env.bucket("ENGRAM_OBJECTS")?;
    let key = crate::objects::object_key(account, &id);
    let object = bucket.get(key).execute().await?;
    let mut egress = 0;
    let mut response = typed_error(404, "not_found")?;
    if let Some(object) = object {
        let max = wire_cap(ObjectType::Manifest).max(wire_cap(ObjectType::IndexPiece));
        if object.size() <= max {
            if let Some(body) = object.body() {
                let mut stream = body.stream()?;
                let mut prefix = Vec::new();
                // R2 may split the header across chunks. Retain the chunks
                // already read so the authorized response uses the same GET.
                while prefix.len() < engram_core::fmt::OBJECT_HEADER_LEN {
                    let Some(chunk) = stream.next().await else {
                        break;
                    };
                    prefix.extend(chunk?);
                }
                if let Some(header) = parse_header(&prefix).ok().filter(|header| {
                    let allowed = match header.object_type {
                        ObjectType::Manifest | ObjectType::IndexPiece => true,
                        // Small filetree data is stored in slabs; older filetrees used chunks.
                        ObjectType::Slab | ObjectType::Chunk => {
                            object.size() <= SMALL_PAYLOAD_WIRE_LIMIT
                        }
                        _ => false,
                    };
                    allowed
                        && header.ct_len + engram_core::fmt::OBJECT_HEADER_LEN as u64
                            == object.size()
                }) {
                    egress = object.size();
                    response = Response::from_stream(stream::iter([Ok(prefix)]).chain(stream))?;
                    if header.object_type == ObjectType::Manifest {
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
                    }
                }
            }
        }
    }
    // A preview never pins a backup. These are ordinary R2 read costs, not
    // product restore bytes, even if the client supplies a pin header.
    crate::read_analytics::write_point(env, account, egress);
    crate::objects::attach_edge_operations(
        &mut response,
        env,
        crate::metering::MeterDelta {
            worker_requests: 1,
            r2_class_b_ops: 1,
            ..Default::default()
        },
    )?;
    Ok(response)
}
