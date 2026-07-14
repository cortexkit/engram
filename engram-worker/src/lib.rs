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
//!   GET  /account/:account_id/state — read view (heads, quota; JWT)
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
mod wrapper_routes;

pub use account_do::EngramAccountDo;

/// Wire caps re-exported for the fetch handler's early body-size
/// rejection (before any buffering) — same constants the clients pin.
pub(crate) fn wire_cap_for_type(object_type: u8) -> Option<u64> {
    engram_core::envelope::ObjectType::from_u8(object_type)
        .map(engram_core::envelope::wire_cap)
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
        (Method::Get, ["account", account_id, "state"]) => {
            forward_to_account_do(req, &env, account_id, "state").await
        }
        (Method::Get, ["account", account_id, "chain"]) => {
            forward_to_account_do(req, &env, account_id, "chain").await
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
