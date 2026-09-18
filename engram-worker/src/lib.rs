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

use crate::metering::MeterDelta;

mod account_do;
mod auth;
mod metering;
mod objects;
mod session_do;
mod session_sql_state;
mod sql_state;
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
/// Signed operations must fit within the same 16 MiB-plus-64-byte request
/// limit as the largest object PUT. Migration payloads reserve 266 bytes of
/// that limit for signed-request framing.
const MAX_SIGNED_OP_BYTES: u64 = MAX_PUT_BYTES;

/// Device identity authenticated at the edge. Forward it only from the Worker
/// to an internal Durable Object, never to an external recipient.
pub(crate) const DEVICE_PSEUDONYM_HEADER: &str = "x-engram-device-pseudonym";

/// Client headers that carry AUTHORIZATION the Durable Object re-verifies for
/// itself, and must therefore survive the edge's request rebuild.
///
/// The edge cannot forward the inbound request object (Workers requests are
/// immutable), so it constructs a fresh one and copies what the DO needs. That
/// rebuild is a SILENT DROP for anything not listed here: the header simply is
/// not present, the DO's check sees absence rather than a mismatch, and a
/// bootstrap that requires it refuses with a reason that names the missing
/// credential rather than the lost plumbing.
///
/// The attestation is the load-bearing case. It gates genesis and the wrapper
/// PUT, is minted per ceremony against one specific wrapper, and is verified
/// INSIDE the DO — so dropping it here makes account creation unreachable
/// while every individual component reads as correct.
pub(crate) const FORWARDED_AUTHZ_HEADERS: &[&str] = &[auth::ATTESTATION_HEADER];

/// Copy the authorization headers a rebuilt internal request must preserve.
///
/// One helper rather than a copy at each rebuild site: the account-JWT path and
/// the worker-token path build their forwarded request separately, so a header
/// added to one is silently absent from the other, and any rebuild site added
/// later inherits the omission by default.
fn forward_authz_headers(source: &Request, forwarded: &mut Request) -> Result<()> {
    for name in FORWARDED_AUTHZ_HEADERS {
        if let Ok(Some(value)) = source.headers().get(name) {
            forwarded.headers_mut()?.set(name, &value)?;
        }
    }
    Ok(())
}

/// Reject a request whose declared Content-Length exceeds `limit` before
/// the body is read. Returns Some(error response) to short-circuit, or
/// None to proceed to buffering. A missing or malformed Content-Length
/// proceeds to the route's mandatory post-buffer size check.
pub(crate) fn precheck_content_length(req: &Request, limit: u64) -> Option<Result<Response>> {
    let declared = req
        .headers()
        .get("content-length")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u64>().ok());
    if content_length_exceeds(declared, limit) {
        Some(Response::error("body exceeds maximum request size", 413))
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

fn account_route_content_length_limit(route: &str) -> Option<u64> {
    matches!(route, "op" | "publish").then_some(MAX_SIGNED_OP_BYTES)
}

#[cfg(test)]
mod guard_tests {
    use super::{
        account_do_url, account_route_content_length_limit, account_route_credential_denial,
        classify_edge_route, content_length_exceeds, is_unauthenticated_sync_route,
        operation_credential_denial, EdgeRoute, MAX_PUT_BYTES, MAX_SIGNED_OP_BYTES,
    };
    use crate::auth::CredentialProfile;
    use engram_core::signed_req::Operation;
    use worker::Method;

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

    #[test]
    fn signed_op_declared_length_is_capped_above_the_migration_body_budget() {
        const SIGNED_OP_ENVELOPE_BYTES: u64 = 266;
        let migration_body_budget = MAX_PUT_BYTES - SIGNED_OP_ENVELOPE_BYTES;
        assert_eq!(
            account_route_content_length_limit("op"),
            Some(MAX_SIGNED_OP_BYTES)
        );
        assert!(MAX_SIGNED_OP_BYTES > migration_body_budget);
        assert!(!content_length_exceeds(
            Some(migration_body_budget + SIGNED_OP_ENVELOPE_BYTES),
            MAX_SIGNED_OP_BYTES
        ));
        assert!(content_length_exceeds(
            Some(MAX_SIGNED_OP_BYTES + 1),
            MAX_SIGNED_OP_BYTES
        ));
        assert_eq!(account_route_content_length_limit("state"), None);
    }

    #[test]
    fn retirement_delivery_route_is_not_public() {
        let segments = ["account", "0123456789abcdef", "session-retirement"];
        assert_eq!(
            classify_edge_route(&Method::Post, &segments),
            EdgeRoute::NotFound
        );
        assert_eq!(
            classify_edge_route(&Method::Get, &segments),
            EdgeRoute::NotFound
        );
    }

    /// The denied set, written from the POLICY rather than from the
    /// implementation. The previous version of this test restated the
    /// implementation's `matches!` literal character for character, so it had
    /// exactly one possible verdict under every content change: it pinned the
    /// table's SHAPE and could never object to WHICH operations were in it.
    /// That is how ops 22-27 were swept into the destruction class in one
    /// keystroke while the suite stayed green, leaving retention unreachable
    /// by the only daemon that runs it. Each entry below names an operation
    /// and the reason it is denied, so changing the table forces a reviewer to
    /// change a stated decision rather than a range.
    const DENIED_TO_WORKER_TOKENS: &[(u8, &str)] = &[
        (0, "GenesisCreate: account bootstrap"),
        (12, "DoReseed: account lifecycle"),
        (13, "AccountPurgeRequest: destruction"),
        (16, "ReseedConfirm: §12.4 reopen authority"),
        (17, "ReseedOverride: §12.4 reopen authority"),
        (
            Operation::QuotaAdjust as u8,
            "QuotaAdjust: fleet management, human-gated",
        ),
        (
            24,
            "RetentionPolicySet: sets the bound ManifestRetire destroys to",
        ),
        (
            27,
            "MigrationExclude: recovery-authority escape hatch for unreachable devices",
        ),
    ];

    /// Operations a worker token MUST be able to carry. Asserting these
    /// explicitly is what makes the proof two-directional: without them a
    /// mutation that denies everything passes, and fail-open is not the only
    /// failure that matters here — fail-CLOSED is what broke retention.
    const ADMITTED_TO_WORKER_TOKENS: &[(u8, &str)] = &[
        (2, "ManifestHeadCas: every publish"),
        (3, "ObjectReserve: every publish"),
        (5, "GcPlanSubmit: scheduled sweep"),
        (7, "LeaseAcquire: scheduled sweep"),
        (14, "RestorePin: restore path"),
        (20, "DeviceAuth: the mint itself"),
        (22, "ManifestRetire: the scheduler calls it every tick"),
        (23, "ManifestRescue: un-quarantine only, safe direction"),
        (
            25,
            "RegisterHistorical: every publish adds protection to pre-upgrade history",
        ),
        (
            26,
            "RegistrationComplete: every publish finishes the local device's migration",
        ),
    ];

    #[test]
    fn worker_token_denials_catch_fail_open_policy_mutations() {
        for (operation, reason) in DENIED_TO_WORKER_TOKENS {
            assert_eq!(
                operation_credential_denial(CredentialProfile::WorkerToken, *operation),
                Some("worker_token_forbidden"),
                "fail-open policy mutation admitted operation {operation} ({reason})"
            );
        }
    }

    #[test]
    fn worker_token_admissions_catch_fail_closed_policy_mutations() {
        for (operation, reason) in ADMITTED_TO_WORKER_TOKENS {
            assert_eq!(
                operation_credential_denial(CredentialProfile::WorkerToken, *operation),
                None,
                "fail-closed policy mutation denied operation {operation} ({reason})"
            );
        }
    }

    #[test]
    fn every_operation_has_the_exact_worker_token_capability_split() {
        for (operation, reason) in DENIED_TO_WORKER_TOKENS {
            assert_eq!(
                operation_credential_denial(CredentialProfile::WorkerToken, *operation),
                Some("worker_token_forbidden"),
                "operation {operation} must be denied to worker tokens ({reason})"
            );
        }
        for (operation, reason) in ADMITTED_TO_WORKER_TOKENS {
            assert_eq!(
                operation_credential_denial(CredentialProfile::WorkerToken, *operation),
                None,
                "operation {operation} must be admitted to worker tokens ({reason})"
            );
        }
        // Exhaustive over the operation space: every byte is either named
        // above or admitted by default, and no byte may be both.
        for operation in 0..=27u8 {
            let named_denied = DENIED_TO_WORKER_TOKENS
                .iter()
                .any(|(byte, _)| *byte == operation);
            let named_admitted = ADMITTED_TO_WORKER_TOKENS
                .iter()
                .any(|(byte, _)| *byte == operation);
            assert!(
                !(named_denied && named_admitted),
                "operation {operation} is listed in both tables"
            );
            assert_eq!(
                operation_credential_denial(CredentialProfile::WorkerToken, operation).is_some(),
                named_denied,
                "operation {operation} denial must match the named policy"
            );
            assert_eq!(
                operation_credential_denial(CredentialProfile::AccountJwt, operation),
                None,
                "account-JWT policy for operation byte {operation}"
            );
        }
    }

    #[test]
    fn purge_execution_accepts_worker_tokens_while_lifecycle_authority_stays_denied() {
        let segments = ["account", "0123456789abcdef0123456789abcdef", "purge"];
        assert_eq!(
            classify_edge_route(&Method::Delete, &segments),
            EdgeRoute::AccountDo {
                account_id: "0123456789abcdef0123456789abcdef",
                route: "purge",
                trailing_segment: None,
            }
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::WorkerToken, "purge"),
            None,
            "the unattended daemon must be able to continue an authorized purge"
        );
        assert_eq!(
            operation_credential_denial(CredentialProfile::WorkerToken, 12),
            Some("worker_token_forbidden"),
            "DoReseed lifecycle authority must remain worker-token-refused"
        );
        assert_eq!(
            operation_credential_denial(CredentialProfile::WorkerToken, 13),
            Some("worker_token_forbidden"),
            "AccountPurgeRequest remains the denied authority that sets the purge flag"
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::WorkerToken, "gc-delete"),
            Some("worker_token_forbidden")
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::AccountJwt, "gc-delete"),
            None
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::AccountJwt, "publish"),
            Some("device_token_required")
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::WorkerToken, "publish"),
            None
        );

        let segments = [
            "account",
            "0123456789abcdef0123456789abcdef",
            "session-reseed-status",
        ];
        assert_eq!(
            classify_edge_route(&Method::Get, &segments),
            EdgeRoute::AccountDo {
                account_id: "0123456789abcdef0123456789abcdef",
                route: "session-reseed-status",
                trailing_segment: None,
            }
        );
        for route in [
            "op",
            "authorize-session-op",
            "session-register",
            "session-retire",
            "put-abort",
            "gc-plan-preimage",
            "manifest-retire-preimage",
            "state",
            "session-reseed-status",
            "chain",
            "registry-projection",
            "purge",
        ] {
            assert_eq!(
                account_route_credential_denial(CredentialProfile::WorkerToken, route),
                None,
                "worker token must stay admitted on {route}"
            );
        }
    }

    #[test]
    fn parameterized_account_routes_preserve_their_validated_trailing_segment() {
        const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
        const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        for (method, route) in [
            (Method::Get, "gc-plan-status"),
            (Method::Put, "gc-plan-preimage"),
            (Method::Put, "manifest-retire-preimage"),
        ] {
            let segments = ["account", ACCOUNT, route, DIGEST];
            assert_eq!(
                classify_edge_route(&method, &segments),
                EdgeRoute::AccountDo {
                    account_id: ACCOUNT,
                    route,
                    trailing_segment: Some(DIGEST),
                },
                "{route} must carry the digest selected by route classification"
            );
            assert_eq!(
                account_do_url(ACCOUNT, route, Some(DIGEST), ""),
                format!("https://do/account/{ACCOUNT}/{route}/{DIGEST}"),
                "{route} must forward the classified digest to the Durable Object"
            );
        }
    }

    #[test]
    fn account_routes_without_a_trailing_parameter_keep_their_exact_path() {
        const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
        let segments = ["account", ACCOUNT, "state"];
        assert_eq!(
            classify_edge_route(&Method::Get, &segments),
            EdgeRoute::AccountDo {
                account_id: ACCOUNT,
                route: "state",
                trailing_segment: None,
            }
        );
        assert_eq!(
            account_do_url(ACCOUNT, "state", None, "?detail=1"),
            format!("https://do/account/{ACCOUNT}/state?detail=1")
        );
    }

    #[test]
    fn parameterized_account_routes_refuse_an_absent_trailing_segment() {
        const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
        for (method, route) in [
            (Method::Get, "gc-plan-status"),
            (Method::Put, "gc-plan-preimage"),
            (Method::Put, "manifest-retire-preimage"),
        ] {
            let segments = ["account", ACCOUNT, route];
            assert_eq!(
                classify_edge_route(&method, &segments),
                EdgeRoute::NotFound,
                "{route} without its digest must not become a parameterless DO route"
            );
        }
    }

    #[test]
    fn jwt_bypass_is_exactly_sync_challenge_get_and_sync_post() {
        let methods = [Method::Get, Method::Post, Method::Put, Method::Delete];
        let routes = ["sync-challenge", "sync", "state", "publish", "reclamation"];
        let admitted = methods
            .iter()
            .flat_map(|method| routes.iter().map(move |route| (method, *route)))
            .filter(|(method, route)| is_unauthenticated_sync_route(method, route))
            .map(|(method, route)| (method.clone(), route))
            .collect::<Vec<_>>();
        assert_eq!(
            admitted,
            vec![(Method::Get, "sync-challenge"), (Method::Post, "sync")]
        );
    }

    #[test]
    fn device_auth_is_a_dedicated_bearerless_route() {
        let segments = ["account", "0123456789abcdef0123456789abcdef", "device-auth"];
        assert_eq!(
            classify_edge_route(&Method::Post, &segments),
            EdgeRoute::DeviceAuth {
                account_id: "0123456789abcdef0123456789abcdef"
            }
        );
        assert_eq!(
            classify_edge_route(&Method::Get, &segments),
            EdgeRoute::NotFound
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EdgeRoute<'a> {
    Health,
    Jwks,
    PutObject(&'a str),
    GetObject(&'a str),
    PutWrapper(&'a str),
    GetWrapper(&'a str),
    AccountDo {
        account_id: &'a str,
        route: &'a str,
        trailing_segment: Option<&'a str>,
    },
    DeviceAuth {
        account_id: &'a str,
    },
    SessionDo {
        account_id: &'a str,
        session_ref: &'a str,
        route: &'a str,
    },
    GcPlan {
        account_id: &'a str,
        digest: &'a str,
    },
    NotFound,
}

fn classify_edge_route<'a>(method: &Method, segments: &'a [&'a str]) -> EdgeRoute<'a> {
    match (method, segments) {
        (Method::Get, ["health"]) => EdgeRoute::Health,
        (Method::Get, [".well-known", "jwks.json"]) => EdgeRoute::Jwks,
        (Method::Get, ["a", account_id, route @ ("state" | "chain" | "generations")]) => {
            EdgeRoute::AccountDo {
                account_id,
                route,
                trailing_segment: None,
            }
        }
        (
            Method::Post,
            ["a", account_id, route @ ("lifecycle" | "roster" | "publish" | "restore" | "session")],
        ) => EdgeRoute::AccountDo {
            account_id,
            route,
            trailing_segment: None,
        },
        (Method::Post, ["a", account_id, "auth"]) => EdgeRoute::DeviceAuth { account_id },
        (Method::Delete, ["a", account_id, "purge"]) => EdgeRoute::AccountDo {
            account_id,
            route: "purge",
            trailing_segment: None,
        },
        (Method::Put, ["o", object_id]) => EdgeRoute::PutObject(object_id),
        (Method::Get, ["o", object_id]) => EdgeRoute::GetObject(object_id),
        (Method::Put, ["wrapper", locator]) => EdgeRoute::PutWrapper(locator),
        (Method::Get, ["wrapper", locator]) => EdgeRoute::GetWrapper(locator),
        (Method::Post, ["account", account_id, "device-auth"]) => {
            EdgeRoute::DeviceAuth { account_id }
        }
        (
            Method::Post,
            ["account", account_id, route @ ("op"
            | "publish"
            | "sync"
            | "reclamation"
            | "authorize-session-op"
            | "session-register"
            | "session-retire"
            | "put-abort"
            | "gc-delete")],
        ) => EdgeRoute::AccountDo {
            account_id,
            route,
            trailing_segment: None,
        },
        (
            Method::Get,
            ["account", account_id, route @ ("state"
            | "sync-challenge"
            | "session-reseed-status"
            | "inventory"
            | "gc-snapshot"
            | "gc-preview"
            | "chain"
            | "registry-projection"
            | "generations")],
        ) => EdgeRoute::AccountDo {
            account_id,
            route,
            trailing_segment: None,
        },
        (Method::Get, ["account", account_id, "gc-plan-status", digest]) => EdgeRoute::AccountDo {
            account_id,
            route: "gc-plan-status",
            trailing_segment: Some(digest),
        },
        (Method::Put, ["account", account_id, "gc-plan-preimage", digest]) => {
            EdgeRoute::AccountDo {
                account_id,
                route: "gc-plan-preimage",
                trailing_segment: Some(digest),
            }
        }
        (Method::Put, ["account", account_id, "manifest-retire-preimage", digest]) => {
            EdgeRoute::AccountDo {
                account_id,
                route: "manifest-retire-preimage",
                trailing_segment: Some(digest),
            }
        }
        (Method::Delete, ["account", account_id, "purge"]) => EdgeRoute::AccountDo {
            account_id,
            route: "purge",
            trailing_segment: None,
        },
        (Method::Get, ["account", account_id, "gc-plan", digest]) => {
            EdgeRoute::GcPlan { account_id, digest }
        }
        (Method::Post, ["session", account_id, session_ref, "op"]) => EdgeRoute::SessionDo {
            account_id,
            session_ref,
            route: "op",
        },
        (Method::Get, ["session", account_id, session_ref, route @ ("status" | "token")]) => {
            EdgeRoute::SessionDo {
                account_id,
                session_ref,
                route,
            }
        }
        _ => EdgeRoute::NotFound,
    }
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    let path = url.path().to_string();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();

    match classify_edge_route(&req.method(), &segments) {
        EdgeRoute::Health => Response::ok("engram-worker ok"),
        EdgeRoute::Jwks => match auth::jwks_json(&env) {
            Ok(body) => Response::from_json(&serde_json::from_str::<serde_json::Value>(&body)?),
            Err(why) => {
                console_error!("worker JWKS unavailable: {why}");
                Response::error("identity backend unavailable", 503)
            }
        },
        EdgeRoute::PutObject(object_id) => objects::put_object(req, &env, object_id).await,
        EdgeRoute::GetObject(object_id) => objects::get_object(req, &env, object_id).await,
        EdgeRoute::PutWrapper(locator) => wrapper_routes::put_wrapper(req, &env, locator).await,
        EdgeRoute::GetWrapper(locator) => wrapper_routes::get_wrapper(req, &env, locator).await,
        EdgeRoute::AccountDo {
            account_id,
            route,
            trailing_segment,
        } => forward_to_account_do(req, &env, account_id, route, trailing_segment).await,
        EdgeRoute::DeviceAuth { account_id } => forward_device_auth(req, &env, account_id).await,
        EdgeRoute::SessionDo {
            account_id,
            session_ref,
            route,
        } => forward_to_session_do(req, &env, account_id, session_ref, route).await,
        EdgeRoute::GcPlan { account_id, digest } => {
            objects::get_gc_plan(req, &env, account_id, digest).await
        }
        EdgeRoute::NotFound => Response::error("not found", 404),
    }
}

/// Return the credential-layer denial for an operation before the request is
/// sent to the account DO. The signed operation remains the DO's authority;
/// this only expresses the worker-token capability boundary.
///
/// THE DISCRIMINATOR: admit an operation the unattended scheduler must call on
/// a tick; deny an operation that sets the bounds the scheduler operates
/// within. A daemon running the collapsed device-auth profile has no account
/// JWT at all, so denying a scheduled operation does not gate it behind a
/// human — it makes the feature unreachable in the only deployment it has.
///
/// Denied, each for its own reason rather than by adjacency:
/// - `GenesisCreate` (0), `DoReseed` (12), `AccountPurgeRequest` (13):
///   account-lifecycle acts, bootstrap or destruction.
/// - `ReseedConfirm` (16), `ReseedOverride` (17): after a reseed, account
///   writes stay frozen until every unrevoked device confirms its own head
///   cell, or the recovery authority overrides devices that will never
///   return. These two decide when writes reopen and on whose word.
/// - `QuotaAdjust` (21): fleet management, deliberately human-gated.
/// - `RetentionPolicySet` (24): sets the retention window that
///   `ManifestRetire` destroys against. Neither op is destructive alone, but
///   the pair is: admitting both would let one credential choose its own
///   destruction bound and then sweep to it, so retirement's signed plan,
///   lease, grace window and gateway revalidation would all be evaluating a
///   bound the same credential just picked. It has no scheduler caller; its
///   only production path is the operator wire dispatch.
/// - `MigrationExclude` (27): an operator escape hatch signed by the recovery
///   authority, not an ordinary roster device. Excluding an unreachable device
///   deliberately leaves its superseded generations without new protection,
///   and no scheduler path calls it.
///
/// Admitted despite arriving in the same slice as the denials above:
/// - `ManifestRetire` (22): the scheduler calls it every tick. Its safety is
///   the signed plan, the GC lease, the grace window, and the gateway's
///   revalidation at execution time — never the bearer type.
/// - `ManifestRescue` (23): can only UN-quarantine, so it cannot be composed
///   into destruction in either direction.
/// - `RegisterHistorical` (25), `RegistrationComplete` (26): every publish
///   invokes retention migration from the unattended scheduler. Registration
///   only adds immediate protection to authenticated historical closures, and
///   completion revalidates those closures before lifting the migration freeze;
///   neither operation can choose or widen a destruction bound.
pub(crate) fn operation_credential_denial(
    profile: auth::CredentialProfile,
    operation: u8,
) -> Option<&'static str> {
    (profile == auth::CredentialProfile::WorkerToken
        && matches!(operation, 0 | 12 | 13 | 16 | 17 | 21 | 24 | 27))
    .then_some("worker_token_forbidden")
}

/// Route-level deny table for the account-DO forwarding path. Publication
/// requires a device-scoped Worker token, while Worker tokens remain refused on
/// gc-delete because it exercises independent irreversible deletion authority. DELETE purge is admitted because it can only continue a
/// decision already recorded by `AccountPurgeRequest`; the execution route
/// cannot set or bypass that flag.
///
/// This follows the same discriminator as the signed-operation table: admit
/// what an unattended daemon must call on a tick, and deny what sets the bounds
/// it operates within. The composition check is also closed: no worker-token-
/// admitted operation sets `purging`; `AccountPurgeRequest`, `GenesisCreate`,
/// and `DoReseed` remain denied, while gc-delete remains denied at this table.
/// Therefore combining DELETE purge with any admitted operation cannot create
/// account-destruction authority that the credential did not already hold.
/// Typed alias routes also stay admitted because a forbidden operation byte on
/// them cannot reach the generic signed-operation dispatcher.
pub(crate) fn account_route_credential_denial(
    profile: auth::CredentialProfile,
    route: &str,
) -> Option<&'static str> {
    match (profile, route) {
        (auth::CredentialProfile::WorkerToken, "gc-delete" | "lifecycle") => {
            Some("worker_token_forbidden")
        }
        (
            auth::CredentialProfile::AccountJwt,
            "publish" | "roster" | "restore" | "session" | "chain" | "generations",
        ) => Some("device_token_required"),
        _ => None,
    }
}

/// Route a request to the account's DO instance. The JWT gate runs
/// HERE (Worker edge) so the DO only ever sees authenticated traffic;
/// the DO then runs the §2A signed-request verification that actually
/// authorizes mutations (the JWT is transport-level identity, never
/// mutation authority).
pub(crate) async fn record_edge_meter(
    env: &Env,
    account_id: &str,
    meter: MeterDelta,
) -> Result<()> {
    let ns = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = ns.id_from_name(account_id)?.get_stub()?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(serde_json::to_string(&meter)?.into()));
    let request = Request::new_with_init(&format!("https://do/account/{account_id}/meter"), &init)?;
    let response = stub.fetch_with_request(request).await?;
    if response.status_code() != 200 {
        return Err(Error::RustError(format!(
            "edge meter request returned {}",
            response.status_code()
        )));
    }
    Ok(())
}

fn is_unauthenticated_sync_route(method: &Method, route: &str) -> bool {
    (route == "sync-challenge" && *method == Method::Get)
        || (route == "sync" && *method == Method::Post)
}

fn account_do_url(
    account_id: &str,
    route: &str,
    trailing_segment: Option<&str>,
    query: &str,
) -> String {
    match trailing_segment {
        Some(segment) => format!("https://do/account/{account_id}/{route}/{segment}{query}"),
        None => format!("https://do/account/{account_id}/{route}{query}"),
    }
}

async fn forward_to_account_do(
    mut req: Request,
    env: &Env,
    account_id: &str,
    route: &str,
    trailing_segment: Option<&str>,
) -> Result<Response> {
    let unauthenticated_sync = is_unauthenticated_sync_route(&req.method(), route);
    if unauthenticated_sync {
        let source = req
            .headers()
            .get("cf-connecting-ip")?
            .or(req.headers().get("x-forwarded-for")?)
            .unwrap_or_else(|| "unknown".into());
        let query = req
            .url()?
            .query()
            .map(|value| format!("?{value}"))
            .unwrap_or_default();
        let device_key = req.headers().get("x-engram-device-key")?;
        let method = req.method();
        let body = if method == Method::Post {
            let bytes = req.bytes().await?;
            if bytes.len() > 64 * 1024 {
                return Response::error("sync request exceeds maximum size", 413);
            }
            Some(bytes)
        } else {
            None
        };
        let ns = env.durable_object("ENGRAM_ACCOUNT")?;
        let stub = ns.id_from_name(account_id)?.get_stub()?;
        let mut rate_init = RequestInit::new();
        rate_init.with_method(Method::Post);
        let rate_request = Request::new_with_init(
            &account_do_url(account_id, "sync-rate", None, ""),
            &rate_init,
        )?;
        rate_request
            .headers()
            .set("x-engram-sync-source", &source)?;
        rate_request.headers().set(
            "x-engram-sync-rate-class",
            if route == "sync-challenge" {
                "challenge"
            } else {
                "post"
            },
        )?;
        let rate_response = stub.fetch_with_request(rate_request).await?;
        if rate_response.status_code() != 200 {
            return Ok(rate_response);
        }

        let mut init = RequestInit::new();
        init.with_method(method);
        if let Some(body) = body {
            init.with_body(Some(body.into()));
        }
        let forwarded = Request::new_with_init(
            &account_do_url(account_id, route, trailing_segment, &query),
            &init,
        )?;
        forwarded.headers().set("x-engram-sync-source", &source)?;
        if let Some(device_key) = device_key {
            forwarded
                .headers()
                .set("x-engram-device-key", &device_key)?;
        }
        return stub.fetch_with_request(forwarded).await;
    }

    let claims = match auth::verify_request_jwt(&req, env).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    // The JWT's account (sub, decoded to canonical hex) must match the
    // path — a valid token for account A grants nothing on account B.
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    if account_hex != account_id {
        return Response::error("account mismatch", 403);
    }
    if let Some(code) = account_route_credential_denial(claims.profile, route) {
        return Ok(Response::from_json(&serde_json::json!({
            "code": code
        }))?
        .with_status(403));
    }
    if let Some(limit) = account_route_content_length_limit(route) {
        if let Some(response) = precheck_content_length(&req, limit) {
            return response;
        }
    }
    if claims.is_worker_token() && route == "op" {
        let body = req.bytes().await?;
        if body.len() as u64 > MAX_SIGNED_OP_BYTES {
            return Response::error("body exceeds maximum request size", 413);
        }
        let forbidden = body
            .get(0..4)
            .and_then(|prefix| prefix.try_into().ok())
            .map(u32::from_le_bytes)
            .and_then(|length| {
                let length = length as usize;
                body.get(4..4 + length)
                    .and_then(engram_core::signed_req::req_from_bytes)
            })
            .and_then(|request| {
                operation_credential_denial(claims.profile, request.operation as u8)
            });
        if let Some(code) = forbidden {
            return Ok(Response::from_json(&serde_json::json!({"code": code}))?.with_status(403));
        }
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(body.into()));
        let mut forwarded = Request::new_with_init(
            &account_do_url(account_id, route, trailing_segment, ""),
            &init,
        )?;
        forwarded.headers_mut()?.set("x-engram-edge-request", "1")?;
        forward_authz_headers(&req, &mut forwarded)?;
        let ns = env.durable_object("ENGRAM_ACCOUNT")?;
        let stub = ns.id_from_name(account_id)?.get_stub()?;
        return stub.fetch_with_request(forwarded).await;
    }
    // Incoming requests are immutable in the Workers runtime — build a
    // fresh internal request (same method, query string for cursor'd
    // reads, body for the POST routes) instead of mutating the inbound
    // one. The WT /op branch above does the same after its policy parse.
    let query = req
        .url()?
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let mut init = RequestInit::new();
    init.with_method(req.method());
    if !matches!(req.method(), Method::Get | Method::Head) {
        let body = req.bytes().await?;
        if route == "op" && body.len() as u64 > MAX_SIGNED_OP_BYTES {
            return Response::error("body exceeds maximum request size", 413);
        }
        init.with_body(Some(body.into()));
    }
    let mut forwarded = Request::new_with_init(
        &account_do_url(account_id, route, trailing_segment, &query),
        &init,
    )?;
    forwarded.headers_mut()?.set("x-engram-edge-request", "1")?;
    forward_authz_headers(&req, &mut forwarded)?;
    if let Some(worker) = claims.worker.as_ref() {
        let pseudonym = worker
            .device_pseudonym
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        forwarded
            .headers_mut()?
            .set(DEVICE_PSEUDONYM_HEADER, &pseudonym)?;
    }
    let ns = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = ns.id_from_name(account_id)?.get_stub()?;
    stub.fetch_with_request(forwarded).await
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
    let account_hex = match auth::account_hex_from_sub(&claims.sub) {
        Some(hex) => hex,
        None => return Response::error("malformed account identity", 401),
    };
    if account_hex != account_id {
        return Response::error("account mismatch", 403);
    }
    if session_ref.len() != 32 || !session_ref.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Response::error("malformed session reference", 400);
    }
    let ns = env.durable_object("ENGRAM_SESSION")?;
    let name = format!("{account_id}:{session_ref}");
    let stub = ns.id_from_name(&name)?.get_stub()?;
    let response = stub.fetch_with_request(req).await?;
    if let Err(error) = record_edge_meter(
        env,
        account_id,
        MeterDelta {
            worker_requests: 1,
            ..Default::default()
        },
    )
    .await
    {
        console_error!("session edge measurement skipped: {error}");
    }
    Ok(response)
}

/// Forward the bearer-less device-auth edge route after cheap structural
/// checks. The account DO remains the authority for the signature, roster,
/// nonce, generation, and global lifecycle fences.
async fn forward_device_auth(mut req: Request, env: &Env, account_id: &str) -> Result<Response> {
    if let Some(response) = precheck_content_length(&req, 4096) {
        return response;
    }
    if account_id.len() != 32 || !account_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Response::error("malformed account identity", 400);
    }
    let body = req.bytes().await?;
    if body.len() > 4096 {
        return Response::error("device-auth request exceeds size cap", 413);
    }
    let Some(req_len) = body
        .get(0..4)
        .and_then(|prefix| prefix.try_into().ok())
        .map(u32::from_le_bytes)
        .map(|length| length as usize)
    else {
        return Response::error("malformed device-auth request", 400);
    };
    let Some(signed) = body.get(4..4 + req_len) else {
        return Response::error("malformed device-auth request", 400);
    };
    let Some(signed) = engram_core::signed_req::req_from_bytes(signed) else {
        return Response::error("malformed device-auth request", 400);
    };
    if signed.operation != engram_core::signed_req::Operation::DeviceAuth {
        return Response::error("device-auth operation required", 400);
    }
    let expected = account_id.to_ascii_lowercase();
    let actual = signed
        .account_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if actual != expected {
        return Response::error("account mismatch", 403);
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Post);
    init.with_body(Some(body.into()));
    let mut forwarded =
        Request::new_with_init(&format!("https://do/account/{account_id}/auth"), &init)?;
    forwarded.headers_mut()?.set("x-engram-edge-request", "1")?;
    let ns = env.durable_object("ENGRAM_ACCOUNT")?;
    let stub = ns.id_from_name(account_id)?.get_stub()?;
    // The edge marker makes the account DO include this request in its
    // normal worker_requests/do_requests meter delta; no second edge event is
    // emitted here because that would double-count the same request.
    let mut response = stub.fetch_with_request(forwarded).await?;
    // The success body carries a bearer credential: forbid any cache layer
    // from retaining it. A Durable Object stub response carries IMMUTABLE
    // headers (the Workers runtime throws "Can't modify immutable headers"
    // on headers_mut), so rebuild it with a fresh, mutable header set
    // instead of mutating in place.
    let status = response.status_code();
    let resp_body = response.bytes().await?;
    let mut response = Response::from_bytes(resp_body)?.with_status(status);
    response.headers_mut().set("Cache-Control", "no-store")?;
    Ok(response)
}
