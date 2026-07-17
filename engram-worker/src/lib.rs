#![forbid(unsafe_code)]

//! The engram cloud plane (design §12): one Worker, two DO classes.
//!
//! STANDALONE Worker project (§12.1 deployment posture): shares only
//! the cortexkit-account identity contract (JWKS) with the rest of the
//! fleet; independent of fed's rendezvous Worker. Zero-knowledge is
//! structural here: this code stores ciphertext blobs, verifies
//! signatures over plaintext STRUCTURE (envelope headers, signed_req
//! canonical bytes, control records), and can never decrypt content —
//! there is no decryption code in the wasm binary at all (engram-core
//! builds without the `client` feature).
//!
//! Route surface (v1):
//!   GET  /health                    — liveness (no auth)
//!   PUT  /o/:object_id              — object upload (JWT + reservation)
//!   GET  /o/:object_id              — object read (JWT)
//!   POST /account/:account_id/op    — §2A signed mutating request →
//!                                     forwarded to the ACCOUNT DO (the
//!                                     single authorizer, REQ-2A-7)
//!   GET  /account/:account_id/state — read view (heads, quota, GC alerts; JWT)
//!   GET  /account/:account_id/inventory — lease-cut accounting inventory (JWT)
//!   GET  /account/:account_id/gc-plan/:digest — immutable plan preimage (JWT)
//!   POST /account/:account_id/gc-delete — resume fenced explicit-key deletes (JWT)
//!   DELETE /account/:account_id/purge — §13 purge job (JWT + purge
//!                                     flag set by the signed request)
//!
//! The ACCOUNT DO embeds the same `engram_core::cloud::account` model
//! the suite-4 schedules exhaustively verified, wrapped with durable
//! storage. Session DOs (stage 2) follow the same pattern when stage-2
//! code lands.

use worker::*;

mod account_do;
mod auth;
mod objects;
mod sql_state;
mod session_do;
mod session_sql_state;
mod wrapper_routes;

pub use account_do::EngramAccountDo;
pub use session_do::EngramSessionDo;

/// Wire caps re-exported for the fetch handler's early body-size
/// rejection (before any buffering) — same constants the clients pin.
pub(crate) fn wire_cap_for_type(object_type: u8) -> Option<u64> {
    engram_core::envelope::ObjectType::from_u8(object_type).map(engram_core::envelope::wire_cap)
}

/// The largest whole-wire cap any object type allows (manifest class,
/// 16 MiB + header). No PUT body can legitimately exceed this, whatever
/// its type — so a declared Content-Length above it is rejected BEFORE
/// buffering a single byte (unmetered-write DoS guard, audit #2).
pub(crate) const MAX_PUT_BYTES: u64 = 16 * 1024 * 1024 + 64;

/// Reject a PUT whose declared Content-Length exceeds `limit` before
/// the body is read. Returns Some(error response) to short-circuit, or
/// None to proceed to buffering. A missing/unparseable Content-Length
/// is allowed through (the post-buffer cap still bounds it); the guard
/// exists to refuse the ADVERTISED-huge upload cheaply.
pub(crate) fn precheck_content_length(req: &Request, limit: u64) -> Option<Result<Response>> {
    let declared = req
        .headers()
        .get("content-length")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u64>().ok());
    if content_length_exceeds(declared, limit) {
        Some(Response::error("body exceeds maximum object size", 413))
    } else {
        None
    }
}

/// Pure guard decision (testable without a Worker runtime): reject only
/// when a length is DECLARED and exceeds the limit. A missing length
/// (None) proceeds — the post-buffer type cap still bounds it.
pub(crate) fn content_length_exceeds(declared: Option<u64>, limit: u64) -> bool {
    matches!(declared, Some(n) if n > limit)
}

#[cfg(test)]
mod guard_tests {
    use super::{content_length_exceeds, MAX_PUT_BYTES};

    #[test]
    fn oversized_declared_length_is_rejected_before_buffering() {
        assert!(content_length_exceeds(
            Some(MAX_PUT_BYTES + 1),
            MAX_PUT_BYTES
        ));
        assert!(content_length_exceeds(Some(u64::MAX), MAX_PUT_BYTES));
    }

    #[test]
    fn at_or_below_limit_and_absent_length_proceed() {
        assert!(!content_length_exceeds(Some(MAX_PUT_BYTES), MAX_PUT_BYTES));
        assert!(!content_length_exceeds(Some(0), MAX_PUT_BYTES));
        // Absent length proceeds (post-buffer cap catches it).
        assert!(!content_length_exceeds(None, MAX_PUT_BYTES));
        // Wrapper's tighter limit.
        assert!(content_length_exceeds(Some(1024 * 1024 + 1), 1024 * 1024));
    }
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    let path = url.path().to_string();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();

    match (req.method(), segments.as_slice()) {
        (Method::Get, ["health"]) => Response::ok("engram-worker ok"),

        (Method::Put, ["o", object_id]) => objects::put_object(req, &env, object_id).await,
        (Method::Get, ["o", object_id]) => objects::get_object(req, &env, object_id).await,

        (Method::Put, ["wrapper", locator]) => {
            wrapper_routes::put_wrapper(req, &env, locator).await
        }
        (Method::Get, ["wrapper", locator]) => {
            wrapper_routes::get_wrapper(req, &env, locator).await
        }

        (Method::Post, ["account", account_id, "op"]) => {
            forward_to_account_do(req, &env, account_id, "op").await
        }
        (Method::Post, ["account", account_id, "authorize-session-op"]) => {
            forward_to_account_do(req, &env, account_id, "authorize-session-op").await
        }
        (Method::Post, ["account", account_id, "session-register"]) => {
            forward_to_account_do(req, &env, account_id, "session-register").await
        }
        (Method::Post, ["account", account_id, "session-retire"]) => {
            forward_to_account_do(req, &env, account_id, "session-retire").await
        }
        (Method::Post, ["account", account_id, "session-retirement"]) => {
            forward_to_account_do(req, &env, account_id, "session-retirement").await
        }
        (Method::Post, ["account", account_id, "put-abort"]) => {
            forward_to_account_do(req, &env, account_id, "put-abort").await
        }
        (Method::Post, ["session", account_id, session_ref, "op"]) => {
            forward_to_session_do(req, &env, account_id, session_ref, "op").await
        }
        (Method::Get, ["session", account_id, session_ref, "status"]) => {
            forward_to_session_do(req, &env, account_id, session_ref, "status").await
        }
        (Method::Get, ["session", account_id, session_ref, "token"]) => {
            forward_to_session_do(req, &env, account_id, session_ref, "token").await
        }
        (Method::Get, ["account", account_id, "state"]) => {
            forward_to_account_do(req, &env, account_id, "state").await
        }
        (Method::Get, ["account", account_id, "inventory"]) => {
            forward_to_account_do(req, &env, account_id, "inventory").await
        }
        (Method::Get, ["account", account_id, "gc-snapshot"]) => {
            forward_to_account_do(req, &env, account_id, "gc-snapshot").await
        }
        (Method::Get, ["account", account_id, "gc-preview"]) => {
            forward_to_account_do(req, &env, account_id, "gc-preview").await
        }
        (Method::Get, ["account", account_id, "gc-plan-status", _digest]) => {
            forward_to_account_do(req, &env, account_id, "gc-plan-status").await
        }
        (Method::Put, ["account", account_id, "gc-plan-preimage", _digest]) => {
            forward_to_account_do(req, &env, account_id, "gc-plan-preimage").await
        }
        (Method::Get, ["account", account_id, "chain"]) => {
            forward_to_account_do(req, &env, account_id, "chain").await
        }
        (Method::Get, ["account", account_id, "gc-plan", plan_digest]) => {
            objects::get_gc_plan(req, &env, account_id, plan_digest).await
        }
        (Method::Post, ["account", account_id, "gc-delete"]) => {
            forward_to_account_do(req, &env, account_id, "gc-delete").await
        }
        (Method::Delete, ["account", account_id, "purge"]) => {
            forward_to_account_do(req, &env, account_id, "purge").await
        }

        _ => Response::error("not found", 404),
    }
}

/// Route a request to the account's DO instance. The JWT gate runs
/// HERE (Worker edge) so the DO only ever sees authenticated traffic;
/// the DO then runs the §2A signed-request verification that actually
/// authorizes mutations (the JWT is transport-level identity, never
/// mutation authority).
async fn forward_to_account_do(
    req: Request,
    env: &Env,
    account_id: &str,
    _route: &str,
) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // The JWT's account (sub) must match the path — a valid token for
    // account A grants nothing on account B.
    if claims.sub != account_id {
        return Response::error("account mismatch", 403);
    }

    let ns = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = ns.id_from_name(account_id)?.get_stub()?;
    stub.fetch_with_request(req).await
}

async fn forward_to_session_do(
    req: Request,
    env: &Env,
    account_id: &str,
    session_ref: &str,
    _route: &str,
) -> Result<Response> {
    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if claims.sub != account_id {
        return Response::error("account mismatch", 403);
    }
    if session_ref.len() != 32 || !session_ref.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Response::error("malformed session reference", 400);
    }
    let ns = env.durable_object("ENGRAM_SESSION")?;
    let name = format!("{account_id}:{session_ref}");
    let stub = ns.id_from_name(&name)?.get_stub()?;
    stub.fetch_with_request(req).await
}
