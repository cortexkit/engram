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
//! Route surface (v2):
//!   GET  /health                    — liveness (no auth)
//!   PUT  /o/:object_id              — object upload (device token + receipt)
//!   GET  /o/:object_id              — object read (JWT)
//!   POST /a/:account_id/:route      — lifecycle, roster, publication and session
//!                                     mutations, authorized by the account DO
//!   GET  /a/:account_id/state       — heads, quota and reclamation status
//!   GET  /a/:account_id/chain       — signed control-chain pages
//!   DELETE /a/:account_id/purge     — device-authorized, after a signed purge act
//!   PUT/GET /wrapper/:locator      — recovery-wrapper storage
//!
//! The ACCOUNT DO embeds the same `engram_core::cloud::account` model
//! the suite-4 schedules exhaustively verified, wrapped with durable
//! storage. Session DOs own lease, token and settlement-outbox rows.

use worker::*;

use crate::metering::MeterDelta;
use account_do::rows_sql;

mod account_do;
mod account_state;
mod auth;
mod do_rows;
mod objects;
mod session_do;
mod session_sql_state;
pub mod v3;
mod wrapper_routes;

pub use account_do::rows_sql::metering;
pub use account_do::EngramAccountDo;
pub use session_do::EngramSessionDo;

const CLOUD_PLANE_VERSION_BINDING: &str = "ENGRAM_CLOUD_PLANE_VERSION";

/// Whether the Worker's test controls are live: the `/test-*` routes, the
/// forwarded crash headers, the request pauses and fault switches, and the
/// row-counter response headers. Each needs BOTH the `test-hooks` cargo
/// feature, which only the real-Worker test harness builds with, AND the
/// `TEST_ROW_COUNTERS` runtime binding. A build without the feature (the
/// `wrangler.toml` deploy build) answers `false` as a compile-time constant,
/// so no binding or secret set on a deployment can turn the controls on,
/// and the optimiser can drop the code behind them.
pub(crate) fn test_hooks_enabled(env: &Env) -> bool {
    cfg!(feature = "test-hooks")
        && env
            .var(account_do::rows_sql::TEST_ROW_COUNTERS_BINDING)
            .is_ok()
}

/// One deployment-wide operator switch, never account or device state. Set
/// ENGRAM_CLOUD_PLANE_VERSION=3 only after every roster device reads the new
/// formats and no unfinished move still depends on a cut sealed at plane 2.
/// An absent switch keeps the existing plane; invalid settings fail closed.
fn cloud_plane_version(setting: Option<&str>) -> std::result::Result<u64, &'static str> {
    match setting {
        None | Some("2") => Ok(2),
        Some("3") => Ok(3),
        _ => Err("invalid_cloud_plane_version"),
    }
}

fn health_body(setting: Option<&str>) -> std::result::Result<serde_json::Value, &'static str> {
    Ok(serde_json::json!({"status": "ok", "version": cloud_plane_version(setting)?}))
}

#[cfg(test)]
mod plane_version_tests {
    use super::*;

    #[test]
    fn health_keeps_plane_two_until_operator_enables_three() {
        assert_eq!(
            health_body(None).unwrap(),
            serde_json::json!({"status": "ok", "version": 2})
        );
        assert_eq!(health_body(Some("2")).unwrap()["version"], 2);
        assert_eq!(health_body(Some("3")).unwrap()["version"], 3);
        for setting in ["", "1", "4", "03", "true", " 3"] {
            assert_eq!(
                health_body(Some(setting)),
                Err("invalid_cloud_plane_version")
            );
        }
    }
}

/// Wire caps re-exported for the fetch handler's early body-size
/// rejection (before any buffering) — same constants the clients pin.
pub(crate) fn wire_cap_for_type(object_type: u8) -> Option<u64> {
    engram_core::envelope::ObjectType::from_u8(object_type).map(engram_core::envelope::wire_cap)
}

/// The largest whole-wire cap any object type allows (manifest class,
/// 16 MiB + header). No PUT body can legitimately exceed this, whatever
/// its type — so a declared Content-Length above it is rejected BEFORE
/// buffering a single byte, bounding work even for unmetered rejected writes.
pub(crate) const MAX_PUT_BYTES: u64 = 16 * 1024 * 1024 + 64;
/// Maximum upload duration. A claim receipt must remain valid for this full
/// interval so it cannot expire while the edge is writing an object.
pub(crate) const MAX_EDGE_UPLOAD_MS: u64 = 180_000;
pub(crate) const CLAIM_RECEIPT_HEADER: &str = "x-engram-claim-receipt";
pub(crate) const CLAIM_BATCH_HEADER: &str = "x-engram-claim-batch";
pub(crate) const CLAIM_DOMAIN_HEADER: &str = "x-engram-claim-domain";

/// JavaScript SQL bindings represent integers as doubles, so larger values
/// cannot be persisted without changing their meaning.
pub(crate) const MAX_SQL_INTEGER: u64 = (1 << 53) - 1;
pub(crate) fn bounded_sql_integer(value: u64) -> std::result::Result<(), &'static str> {
    if value > MAX_SQL_INTEGER {
        Err("sql_integer_precision_overflow")
    } else {
        Ok(())
    }
}

fn json_integers_are_exact(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Number(n) => n
            .as_f64()
            .is_some_and(|n| n.abs() <= MAX_SQL_INTEGER as f64),
        serde_json::Value::Array(values) => values.iter().all(json_integers_are_exact),
        serde_json::Value::Object(values) => values.values().all(json_integers_are_exact),
        _ => true,
    }
}

pub(crate) fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code":code}))?.with_status(status))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Accept either hexadecimal case; canonical URL guards separately enforce
/// lowercase so alternative paths cannot alias one storage key.
pub(crate) fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out[index] = ((high << 4) | low) as u8;
    }
    Some(out)
}

fn receipt_key_from_hex(value: &str) -> Option<[u8; 32]> {
    let value = value.trim();
    if value.len() < 64 || !value.len().is_multiple_of(2) {
        return None;
    }
    let mut secret = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        secret.push(((high << 4) | low) as u8);
    }
    Some(blake3::derive_key("engram/v2/receipt-key", &secret))
}

pub(crate) fn receipt_key(env: &Env) -> Result<[u8; 32]> {
    let binding = env
        .secret("RECEIPT_KEY")
        .map_err(|_| Error::RustError("RECEIPT_KEY secret binding is required".to_string()))?;
    receipt_key_from_hex(&binding.to_string()).ok_or_else(|| {
        Error::RustError("RECEIPT_KEY must be hex encoding at least 32 bytes".to_string())
    })
}

/// The session object's settlement delivery to the account object.
///
/// Only the session Durable Object may call this route, and the account
/// object checks that in two independent ways:
/// - the path `/account/<id>/session-settle` is never produced by the edge.
///   `classify_edge_route` forwards only `/a/<id>/<route>` for a fixed list
///   of routes, so no outside request reaches it; the session object calls
///   the account object's stub directly.
/// - the body carries a MAC under a key derived from the deployment's
///   `RECEIPT_KEY` secret, bound to the account id, so even a request that
///   did reach the route cannot be forged without that secret.
pub(crate) const SESSION_SETTLE_MAC_HEADER: &str = "x-engram-session-settle-mac";
pub(crate) const SESSION_USAGE_HEADER: &str = "x-engram-session-usage";

pub(crate) fn session_settle_url(account: &str) -> String {
    format!("https://do/account/{account}/session-settle")
}

fn session_settle_mac_bytes(receipt_key: &[u8; 32], account: &str, body: &[u8]) -> blake3::Hash {
    let key = blake3::derive_key("engram/v2/session-settle-mac", receipt_key);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(&(account.len() as u64).to_be_bytes());
    hasher.update(account.as_bytes());
    hasher.update(body);
    hasher.finalize()
}

pub(crate) fn session_settle_mac(receipt_key: &[u8; 32], account: &str, body: &[u8]) -> String {
    session_settle_mac_bytes(receipt_key, account, body)
        .to_hex()
        .to_string()
}

/// Constant-time check of a settlement delivery's MAC.
pub(crate) fn session_settle_mac_valid(
    receipt_key: &[u8; 32],
    account: &str,
    body: &[u8],
    presented: &str,
) -> bool {
    blake3::Hash::from_hex(presented)
        .is_ok_and(|presented| presented == session_settle_mac_bytes(receipt_key, account, body))
}

/// Signed operations must fit within the same 16 MiB-plus-64-byte request
/// limit as the largest object PUT. Migration payloads reserve 266 bytes of
/// that limit for signed-request framing. The value lives in engram-core so
/// client and Worker read one definition.
const MAX_SIGNED_OP_BYTES: u64 = engram_core::client_ops::MAX_SIGNED_OP_BYTES;
const _: () = assert!(
    MAX_SIGNED_OP_BYTES == MAX_PUT_BYTES,
    "the signed-operation cap and the largest object PUT are the same limit"
);

/// Device identity authenticated at the edge. Forward it only from the Worker
/// to an internal Durable Object, never to an external recipient.
pub(crate) const DEVICE_PSEUDONYM_HEADER: &str = "x-engram-device-pseudonym";
/// Edge-authenticated receipt context; never copied from client headers.
pub(crate) const V3_RECEIPT_CONTEXT_HEADER: &str = "x-engram-v3-receipt-context";

/// Client headers that carry AUTHORIZATION the Durable Object re-verifies for
/// itself, and must therefore survive the edge's request rebuild.
///
pub(crate) const TEST_CLOCK_HEADER: &str = "x-engram-test-now-ms";
pub(crate) const TEST_CLOCK_BINDING: &str = "TEST_CLOCK";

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
pub(crate) const FORWARDED_AUTHZ_HEADERS: &[&str] = &[
    auth::ATTESTATION_HEADER,
    TEST_CLOCK_HEADER,
    v3::routes::OPERATION_HEADER,
    v3::routes::PROTOCOL_HEADER,
    "content-type",
];

/// Copy the authorization headers a rebuilt internal request must preserve.
///
/// One helper rather than a copy at each rebuild site: the account-JWT path and
/// the worker-token path build their forwarded request separately, so a header
/// added to one is silently absent from the other, and any rebuild site added
/// later inherits the omission by default.
fn forward_authz_headers(source: &Request, forwarded: &mut Request, env: &Env) -> Result<()> {
    for name in FORWARDED_AUTHZ_HEADERS {
        if *name == TEST_CLOCK_HEADER && env.var(TEST_CLOCK_BINDING).is_err() {
            continue;
        }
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

pub(crate) fn is_agent_sync_path(path: &str) -> bool {
    matches!(
        path.trim_matches('/').split('/').nth(2),
        Some("identity-log" | "record" | "cut" | "stream" | "stream-heads")
    )
}
/// Cap for a binary stream-heads request, shared by the edge and the account
/// object's route. The largest valid request, a 32-byte module tag and 64 writer
/// pseudonyms of 16 bytes, is about 1 KiB.
pub(crate) const STREAM_HEADS_BODY_CAP: u64 = 4096;

/// Routes whose oversize bodies get a typed 413
/// `{"error":"too_large","field":"body"}` that the module maps to its own
/// refusal, rather than a plain-text 413. The agent-sync and device-stream
/// routes share this shape.
fn account_route_typed_too_large(route: &str) -> bool {
    matches!(
        route,
        "identity-log" | "record" | "cut" | "stream" | "stream-heads"
    )
}

pub(crate) fn agent_sync_unavailable() -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"error":"unavailable"}))?.with_status(503))
}

fn account_route_content_length_limit(route: &str) -> Option<u64> {
    if route == "session-index" {
        return Some(510);
    }
    if route == "record" {
        return Some(engram_core::agent_sync::limits::RECORD_BODY_CAP as u64);
    }
    if route == "identity-log" {
        return Some(engram_core::agent_sync::limits::WORKER_BODY_CAP as u64);
    }
    if route == "cut" {
        return Some(engram_core::agent_sync::limits::CUT_MANIFEST_BODY_CAP as u64);
    }
    if route == "stream" {
        return Some(engram_core::device_stream::STREAM_APPEND_BODY_CAP as u64);
    }
    if route == "stream-heads" {
        return Some(STREAM_HEADS_BODY_CAP);
    }
    matches!(
        route,
        "publish"
            | "lifecycle"
            | "roster"
            | "recovery"
            | "restore"
            | "session"
            | "reclamation"
            | "purge"
    )
    .then_some(MAX_SIGNED_OP_BYTES)
}

#[cfg(test)]
mod guard_tests {
    use super::{
        account_do_url, account_route_content_length_limit, account_route_credential_denial,
        classify_edge_route, content_length_exceeds, is_unauthenticated_sync_route,
        receipt_key_from_hex, session_settle_mac, session_settle_mac_valid, EdgeRoute,
        MAX_PUT_BYTES, MAX_SIGNED_OP_BYTES,
    };
    use crate::auth::CredentialProfile;
    use worker::Method;

    #[test]
    fn cut_route_requires_worker_token() {
        assert_eq!(
            account_route_credential_denial(CredentialProfile::AccountJwt, "cut"),
            Some("device_token_required"),
            "cut route must reject account JWTs"
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::WorkerToken, "cut"),
            None
        );
    }

    #[test]
    fn cut_route_classifies_only_keyed_put_and_get() {
        let cut = "07".repeat(16);
        for method in [Method::Put, Method::Get] {
            assert_eq!(
                classify_edge_route(&method, &["a", "id", "cut", &cut]),
                EdgeRoute::AccountDo {
                    account_id: "id",
                    route: "cut",
                    trailing_segment: Some(&cut)
                },
                "cut manifest PUT and GET must reach the account DO"
            );
        }
        for method in [Method::Post, Method::Delete] {
            assert_eq!(
                classify_edge_route(&method, &["a", "id", "cut", &cut]),
                EdgeRoute::NotFound
            );
        }
        assert_eq!(
            classify_edge_route(&Method::Put, &["a", "id", "cut", "invalid"]),
            EdgeRoute::NotFound
        );
        assert_eq!(
            classify_edge_route(&Method::Put, &["a", "id", "cut", &cut, "extra"]),
            EdgeRoute::NotFound
        );
        assert!(super::is_agent_sync_path(&format!("/a/id/cut/{cut}")));
    }

    #[test]
    fn cut_route_bounds_a_full_1024_item_manifest() {
        use engram_core::agent_sync::{
            seal_cut, CommonHeader, CutBody, CutKind, CutRequest, Header, KeyId,
        };
        use engram_core::cut::{items_digest, CutItem};
        let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
        let items: Vec<_> = (0u128..1024)
            .map(|n| CutItem {
                session_ref: n.to_be_bytes(),
                stream: format!("reserved:{}", "a".repeat(55)),
                end_offset: 1,
                digest: [9; 32],
            })
            .collect();
        let digest = items_digest(&items).unwrap();
        let envelope = seal_cut(
            Header::Cut {
                common: CommonHeader {
                    envelope_version: 1,
                    account_id: [1; 16],
                    signer: key.verifying_key().to_bytes(),
                    control_head: [2; 32],
                    control_seq: 0,
                    key_id: KeyId { epoch: 0 },
                    nonce: [7; 24],
                },
                cut_id: [7; 16],
                kind: CutKind::Manifest,
            },
            &CutBody {
                author: [1; 16],
                items,
            },
            &[5; 32],
            &key,
        )
        .unwrap();
        let wire = CutRequest { digest, envelope }.encode();
        let cap =
            account_route_content_length_limit("cut").expect("cut body cap must be registered");
        assert_eq!(
            wire.len() as u64,
            cap,
            "full manifest must fit the cut-specific body cap exactly"
        );
        assert!(!content_length_exceeds(Some(wire.len() as u64), cap));
        assert!(CutRequest::decode(&wire).is_ok());
        assert!(
            content_length_exceeds(Some(wire.len() as u64 + 120), cap),
            "1025 items must exceed the edge cap"
        );
        assert!(matches!(
            CutRequest::decode(&vec![0; wire.len() + 120]),
            Err(engram_core::agent_sync::Error::TooLarge { field: "body", .. })
        ));
        let stream = futures_util::stream::iter(vec![Ok(wire.clone()), Ok(vec![0; 120])]);
        assert!(
            futures_executor::block_on(super::collect_limited_body(stream, cap))
                .unwrap()
                .is_none()
        );
        let stream = futures_util::stream::iter(vec![Ok(wire)]);
        assert_eq!(
            futures_executor::block_on(super::collect_limited_body(stream, cap))
                .unwrap()
                .unwrap()
                .len() as u64,
            cap
        );
    }

    #[test]
    fn streamed_agent_sync_body_stops_at_cap_plus_one() {
        use futures_util::{stream, StreamExt};
        let cap = engram_core::agent_sync::limits::WORKER_BODY_CAP;
        let consumed = std::cell::Cell::new(0);
        let stream = stream::iter(vec![Ok(vec![0; cap]), Ok(vec![0; 1]), Ok(vec![0; cap * 2])])
            .inspect(|_| consumed.set(consumed.get() + 1));
        assert!(
            futures_executor::block_on(super::collect_limited_body(stream, cap as u64))
                .unwrap()
                .is_none()
        );
        assert_eq!(consumed.get(), 2);
        let stream = stream::iter(vec![Ok(vec![0; cap])]);
        assert_eq!(
            futures_executor::block_on(super::collect_limited_body(stream, cap as u64))
                .unwrap()
                .unwrap()
                .len(),
            cap
        );
    }

    #[test]
    fn agent_sync_route_policy_and_body_caps() {
        use crate::auth::CredentialProfile;
        let cap = engram_core::agent_sync::limits::WORKER_BODY_CAP as u64;
        for route in ["identity-log", "record"] {
            let expected_cap = if route == "record" {
                engram_core::agent_sync::limits::RECORD_BODY_CAP as u64
            } else {
                cap
            };
            assert_eq!(
                account_route_content_length_limit(route),
                Some(expected_cap)
            );
            assert!(super::is_agent_sync_path(&format!("/a/id/{route}/op")));
            assert_eq!(
                account_route_credential_denial(CredentialProfile::AccountJwt, route),
                Some("device_token_required")
            );
            assert_eq!(
                account_route_credential_denial(CredentialProfile::WorkerToken, route),
                None
            );
        }
        assert!(!content_length_exceeds(Some(cap), cap));
        assert!(content_length_exceeds(Some(cap + 1), cap));
        assert!(!content_length_exceeds(None, cap));
        for (method, path) in [
            (Method::Post, vec!["a", "id", "identity-log", "append"]),
            (Method::Get, vec!["a", "id", "identity-log"]),
            (Method::Get, vec!["a", "id", "record", "abcd"]),
            (Method::Post, vec!["a", "id", "record", "read_many"]),
            (Method::Post, vec!["a", "id", "record", "cas"]),
        ] {
            assert!(matches!(
                classify_edge_route(&method, &path),
                EdgeRoute::AccountDo { .. }
            ));
        }
        for (method, path) in [
            (Method::Post, vec!["a", "id", "claim", "change"]),
            (Method::Get, vec!["a", "id", "claim", "abcd"]),
        ] {
            assert!(matches!(
                classify_edge_route(&method, &path),
                EdgeRoute::NotFound
            ));
        }
        let r = engram_core::agent_sync::MutationRequest::decode(&vec![0; cap as usize + 1]);
        assert!(matches!(
            r,
            Err(engram_core::agent_sync::Error::TooLarge { field: "body", .. })
        ));

        // Device streams: device-token only, their own body caps, typed 413s,
        // and no current-roster gate ahead of the stream route.
        let writer = "0a".repeat(16);
        for (method, path, route, trailing_segment) in [
            (
                Method::Post,
                vec!["a", "id", "stream", "append"],
                "stream",
                Some("append"),
            ),
            (
                Method::Get,
                vec!["a", "id", "stream", writer.as_str()],
                "stream",
                Some(writer.as_str()),
            ),
            (
                Method::Post,
                vec!["a", "id", "stream-heads"],
                "stream-heads",
                None,
            ),
        ] {
            assert_eq!(
                classify_edge_route(&method, &path),
                EdgeRoute::AccountDo {
                    account_id: "id",
                    route,
                    trailing_segment
                },
                "{method:?} {path:?} must reach the account DO"
            );
        }
        for (method, path) in [
            (Method::Post, vec!["a", "id", "stream", "append", "extra"]),
            (
                Method::Get,
                vec!["a", "id", "stream", writer.as_str(), "extra"],
            ),
            (Method::Post, vec!["a", "id", "stream", writer.as_str()]),
            (Method::Get, vec!["a", "id", "stream"]),
            (Method::Post, vec!["a", "id", "stream-heads", "extra"]),
            (Method::Get, vec!["a", "id", "stream-heads"]),
        ] {
            assert_eq!(
                classify_edge_route(&method, &path),
                EdgeRoute::NotFound,
                "{method:?} {path:?} must not route"
            );
        }
        let append_cap = engram_core::device_stream::STREAM_APPEND_BODY_CAP as u64;
        for (route, expected_cap) in [("stream", append_cap), ("stream-heads", 4096)] {
            assert_eq!(
                account_route_content_length_limit(route),
                Some(expected_cap),
                "{route} body cap"
            );
            assert!(super::account_route_typed_too_large(route), "{route} 413");
            assert_eq!(
                account_route_credential_denial(CredentialProfile::AccountJwt, route),
                Some("device_token_required"),
                "{route} must reject account JWTs"
            );
            assert_eq!(
                account_route_credential_denial(CredentialProfile::WorkerToken, route),
                None
            );
        }
        for path in [
            "/a/id/stream/append".to_owned(),
            format!("/a/id/stream/{writer}"),
            "/a/id/stream-heads".to_owned(),
        ] {
            assert!(super::is_agent_sync_path(&path), "{path}");
        }
        for route in ["identity-log", "record", "cut"] {
            assert!(super::account_route_typed_too_large(route), "{route} 413");
        }
        assert!(!super::account_route_typed_too_large("publish"));
    }

    #[test]
    fn index_registration_route_is_device_only_and_bounded() {
        use crate::auth::CredentialProfile;
        let account = "11".repeat(16);
        let session = "22".repeat(16);
        let index = "33".repeat(16);
        for operation in ["declare", "chunk", "finalize"] {
            assert_eq!(
                classify_edge_route(
                    &Method::Post,
                    &["a", &account, "session-index", &session, &index, operation]
                ),
                EdgeRoute::IndexRegistration {
                    account_id: &account,
                    session: &session,
                    index: &index,
                    operation
                }
            );
            assert_eq!(
                classify_edge_route(
                    &Method::Get,
                    &["a", &account, "session-index", &session, &index, operation]
                ),
                EdgeRoute::NotFound
            );
            assert_eq!(
                account_do_url(
                    &account,
                    "session-index",
                    Some(&format!("{session}/{index}/{operation}")),
                    ""
                ),
                format!("https://do/a/{account}/session-index/{session}/{index}/{operation}")
            );
        }
        assert_eq!(
            classify_edge_route(
                &Method::Post,
                &["a", &account, "session-index", &session, &index, "unknown"]
            ),
            EdgeRoute::NotFound
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::AccountJwt, "session-index"),
            Some("device_token_required")
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::WorkerToken, "session-index"),
            None
        );
        assert_eq!(
            account_route_content_length_limit("session-index"),
            Some(510)
        );
    }

    #[test]
    fn receipt_key_requires_hex_encoding_of_at_least_32_bytes() {
        assert!(receipt_key_from_hex(&"41".repeat(32)).is_some());
        assert!(receipt_key_from_hex(&"41".repeat(48)).is_some());
        assert!(receipt_key_from_hex(&"41".repeat(31)).is_none());
        assert!(receipt_key_from_hex(&format!("{}zz", "41".repeat(31))).is_none());
    }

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
            account_route_content_length_limit("publish"),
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

    /// The retirement delivery must not be forwardable under either path
    /// prefix. The `account` prefix alone is not enough to prove it: the edge
    /// routes nothing under `account`, so that spelling returns `NotFound`
    /// whatever the route table says. The `a` prefix is the one the edge
    /// actually forwards, and the positive control shows a real account route
    /// under it IS forwarded, so its refusal here is about the route name.
    #[test]
    fn retirement_delivery_route_is_not_public() {
        let account = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            classify_edge_route(&Method::Post, &["a", account, "session"]),
            EdgeRoute::AccountDo {
                account_id: account,
                route: "session",
                trailing_segment: None,
            },
            "control: a public account route under the same prefix is forwarded"
        );
        for prefix in ["a", "account"] {
            let segments = [prefix, account, "session-retirement"];
            assert_eq!(
                classify_edge_route(&Method::Post, &segments),
                EdgeRoute::NotFound,
                "POST {segments:?}"
            );
            assert_eq!(
                classify_edge_route(&Method::Get, &segments),
                EdgeRoute::NotFound,
                "GET {segments:?}"
            );
        }
    }

    #[test]
    fn purge_execution_accepts_worker_tokens_while_lifecycle_authority_stays_denied() {
        let account = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            classify_edge_route(&Method::Delete, &["a", account, "purge"]),
            EdgeRoute::AccountDo {
                account_id: account,
                route: "purge",
                trailing_segment: None,
            }
        );
        assert_eq!(
            classify_edge_route(&Method::Post, &["a", account, "lifecycle"]),
            EdgeRoute::AccountDo {
                account_id: account,
                route: "lifecycle",
                trailing_segment: None,
            }
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::WorkerToken, "purge"),
            None
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::WorkerToken, "lifecycle"),
            Some("worker_token_forbidden")
        );
        assert_eq!(
            account_route_credential_denial(CredentialProfile::AccountJwt, "purge"),
            Some("device_token_required")
        );
    }

    /// The route-level credential policy, each entry with its reason, written
    /// from the policy rather than from the `match` it checks. `None` means
    /// the credential is admitted to the route.
    const ROUTE_CREDENTIAL_POLICY: &[(CredentialProfile, &str, Option<&str>, &str)] = &[
        (
            CredentialProfile::WorkerToken,
            "lifecycle",
            Some("worker_token_forbidden"),
            "account lifecycle and bounds are human-gated",
        ),
        (
            CredentialProfile::WorkerToken,
            "recovery",
            Some("worker_token_forbidden"),
            "a roster device appends through roster; recovery is for a machine with no roster key",
        ),
        (
            CredentialProfile::WorkerToken,
            "chain",
            None,
            "every device reads the chain",
        ),
        (
            CredentialProfile::WorkerToken,
            "roster",
            None,
            "roster devices append control records",
        ),
        (
            CredentialProfile::WorkerToken,
            "purge",
            None,
            "the sweep outlives an account JWT",
        ),
        (
            CredentialProfile::AccountJwt,
            "chain",
            None,
            "total-loss recovery reads the chain before it has a device",
        ),
        (
            CredentialProfile::AccountJwt,
            "recovery",
            None,
            "total-loss recovery appends its RECOVERY_RESET before it has a device",
        ),
        (
            CredentialProfile::AccountJwt,
            "lifecycle",
            None,
            "account lifecycle is human-gated",
        ),
        (
            CredentialProfile::AccountJwt,
            "roster",
            Some("device_token_required"),
            "control appends other than a reset need a roster device",
        ),
        (
            CredentialProfile::AccountJwt,
            "generations",
            Some("device_token_required"),
            "generation listing is a device read",
        ),
        (
            CredentialProfile::AccountJwt,
            "publish",
            Some("device_token_required"),
            "publication is device-scoped",
        ),
        (
            CredentialProfile::AccountJwt,
            "purge",
            Some("device_token_required"),
            "only a device token may continue a recorded purge",
        ),
        // The next three routes also refuse an account JWT inside the account
        // object, with the same 403 and the same code, because the edge sets
        // the device header only from a verified worker token. A real-Worker
        // test therefore cannot tell which of the two refused, and stays green
        // with either one deleted. These rows are what pin the edge half.
        (
            CredentialProfile::AccountJwt,
            "session",
            Some("device_token_required"),
            "session claims and token writes are device-scoped",
        ),
        (
            CredentialProfile::AccountJwt,
            "restore",
            Some("device_token_required"),
            "restore pins are device-scoped",
        ),
        (
            CredentialProfile::AccountJwt,
            "reclamation",
            Some("device_token_required"),
            "reclamation deletes R2 objects",
        ),
    ];

    #[test]
    fn account_route_credentials_follow_the_named_policy() {
        for (profile, route, expected, reason) in ROUTE_CREDENTIAL_POLICY {
            assert_eq!(
                account_route_credential_denial(*profile, route),
                *expected,
                "{profile:?} on {route}: {reason}"
            );
        }
    }

    #[test]
    fn legacy_parameterized_account_routes_are_not_public() {
        let account = "0123456789abcdef0123456789abcdef";
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            classify_edge_route(
                &Method::Get,
                &["account", account, "gc-plan-status", digest],
            ),
            EdgeRoute::NotFound
        );
    }

    #[test]
    fn v2_account_routes_without_a_trailing_parameter_keep_their_exact_path() {
        let account = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            classify_edge_route(&Method::Get, &["a", account, "state"]),
            EdgeRoute::AccountDo {
                account_id: account,
                route: "state",
                trailing_segment: None,
            }
        );
        assert_eq!(
            account_do_url(account, "state", None, ""),
            "https://do/a/0123456789abcdef0123456789abcdef/state"
        );
    }

    /// Checked under both prefixes. Under `account` alone the refusal proves
    /// nothing about these routes, because the edge forwards nothing under
    /// that prefix; `a` is the prefix whose route table could admit them.
    #[test]
    fn parameterized_account_routes_refuse_an_absent_trailing_segment() {
        const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
        for (method, route) in [
            (Method::Get, "gc-plan-status"),
            (Method::Put, "gc-plan-preimage"),
            (Method::Put, "manifest-retire-preimage"),
        ] {
            for prefix in ["a", "account"] {
                let segments = [prefix, ACCOUNT, route];
                assert_eq!(
                    classify_edge_route(&method, &segments),
                    EdgeRoute::NotFound,
                    "{segments:?} without its digest must not become a parameterless DO route"
                );
            }
        }
    }

    #[test]
    fn jwt_bypass_is_exactly_sync_challenge_get_and_sync_post() {
        let methods = [Method::Get, Method::Post, Method::Put, Method::Delete];
        let routes = [
            "sync-challenge",
            "sync",
            "state",
            "publish",
            "reclamation",
            "recovery",
            "chain",
        ];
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
    fn recovery_is_a_post_only_account_route() {
        let account = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            classify_edge_route(&Method::Post, &["a", account, "recovery"]),
            EdgeRoute::AccountDo {
                account_id: account,
                route: "recovery",
                trailing_segment: None,
            }
        );
        assert_eq!(
            classify_edge_route(&Method::Get, &["a", account, "recovery"]),
            EdgeRoute::NotFound
        );
    }

    /// Only the session Durable Object may deliver settlements. The edge
    /// must never forward any spelling of that route to the account object.
    #[test]
    fn session_row_operations_are_private_and_public_sessions_route_to_account() {
        let account = "01010101010101010101010101010101";
        let session = "02020202020202020202020202020202";
        assert!(matches!(
            super::classify_edge_route(&Method::Post, &["a", account, "session"]),
            super::EdgeRoute::AccountDo {
                route: "session",
                ..
            }
        ));
        for segments in [
            vec!["session", account, session, "rows-op"],
            vec!["a", account, "session", "rows-op"],
        ] {
            assert_eq!(
                super::classify_edge_route(&Method::Post, &segments),
                super::EdgeRoute::NotFound
            );
        }
    }

    #[test]
    fn the_session_settlement_route_is_not_reachable_from_the_edge() {
        let account = "0123456789abcdef0123456789abcdef";
        for method in [Method::Get, Method::Post, Method::Put, Method::Delete] {
            for segments in [
                &["a", account, "session-settle"][..],
                &["account", account, "session-settle"][..],
                &["a", account, "session", "session-settle"][..],
            ] {
                assert_eq!(
                    classify_edge_route(&method, segments),
                    EdgeRoute::NotFound,
                    "{method:?} {segments:?}"
                );
            }
        }
    }

    #[test]
    fn a_settlement_mac_binds_the_account_and_the_body() {
        let key = [7u8; 32];
        let body = br#"{"seq":1}"#;
        let mac = session_settle_mac(&key, "aa", body);
        assert!(session_settle_mac_valid(&key, "aa", body, &mac));
        assert!(!session_settle_mac_valid(&key, "ab", body, &mac));
        assert!(!session_settle_mac_valid(&key, "aa", br#"{"seq":2}"#, &mac));
        assert!(!session_settle_mac_valid(&[8u8; 32], "aa", body, &mac));
        assert!(!session_settle_mac_valid(&key, "aa", body, ""));
    }

    #[test]
    fn device_auth_is_a_dedicated_bearerless_route() {
        let account = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            classify_edge_route(&Method::Post, &["a", account, "auth"]),
            EdgeRoute::DeviceAuth {
                account_id: account,
            }
        );
        assert_eq!(
            classify_edge_route(&Method::Post, &["a", account, "auth", "extra"]),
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
    IndexRegistration {
        account_id: &'a str,
        session: &'a str,
        index: &'a str,
        operation: &'a str,
    },
    DeviceAuth {
        account_id: &'a str,
    },
    NotFound,
}

fn classify_edge_route<'a>(method: &Method, segments: &'a [&'a str]) -> EdgeRoute<'a> {
    #[cfg(feature = "test-hooks")]
    if let (Method::Post, ["a", account_id, "test-v3"]) = (method, segments) {
        return EdgeRoute::AccountDo {
            account_id,
            route: "test-v3",
            trailing_segment: None,
        };
    }
    match (method, segments) {
        (Method::Get | Method::Put, ["a", account_id, "cut", cut_id])
            if canonical_account_id(cut_id) =>
        {
            EdgeRoute::AccountDo {
                account_id,
                route: "cut",
                trailing_segment: Some(cut_id),
            }
        }
        (
            Method::Post,
            ["a", account_id, "session-index", session, index, operation @ ("declare" | "chunk" | "finalize")],
        ) if canonical_account_id(session) && canonical_account_id(index) => {
            EdgeRoute::IndexRegistration {
                account_id,
                session,
                index,
                operation,
            }
        }
        (Method::Get, ["a", account_id, "identity-log"]) => EdgeRoute::AccountDo {
            account_id,
            route: "identity-log",
            trailing_segment: None,
        },
        (Method::Post, ["a", account_id, "identity-log", "append"]) => EdgeRoute::AccountDo {
            account_id,
            route: "identity-log",
            trailing_segment: Some("append"),
        },
        (Method::Get, ["a", account_id, "record", key]) => EdgeRoute::AccountDo {
            account_id,
            route: "record",
            trailing_segment: Some(key),
        },
        (Method::Post, ["a", account_id, "record", operation @ ("read_many" | "cas")]) => {
            EdgeRoute::AccountDo {
                account_id,
                route: "record",
                trailing_segment: Some(operation),
            }
        }
        // Stream append takes only the fixed `append` segment. Stream read
        // forwards any single trailing segment as the writer pseudonym: the
        // account object validates it and answers a non-canonical one with 422
        // invalid_request.
        (Method::Post, ["a", account_id, "stream", "append"]) => EdgeRoute::AccountDo {
            account_id,
            route: "stream",
            trailing_segment: Some("append"),
        },
        (Method::Get, ["a", account_id, "stream", writer]) => EdgeRoute::AccountDo {
            account_id,
            route: "stream",
            trailing_segment: Some(writer),
        },
        (Method::Post, ["a", account_id, "stream-heads"]) => EdgeRoute::AccountDo {
            account_id,
            route: "stream-heads",
            trailing_segment: None,
        },
        (Method::Get, ["health"]) => EdgeRoute::Health,
        (Method::Get, [".well-known", "jwks.json"]) => EdgeRoute::Jwks,
        (
            Method::Get,
            ["a", account_id, route @ ("state" | "roster" | "chain" | "generations" | "sync-challenge")],
        ) => EdgeRoute::AccountDo {
            account_id,
            route,
            trailing_segment: None,
        },
        (
            Method::Post,
            ["a", account_id, route @ ("lifecycle" | "roster" | "recovery" | "publish" | "restore" | "session"
            | "sync" | "reclamation" | "test-retain-row" | "test-usage"
            | "test-stream-row" | "test-session-state")],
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
        _ => EdgeRoute::NotFound,
    }
}

/// Never let an `Err` escape the edge.
///
/// An escaped error is rendered by the runtime as the body "INTERNAL SERVER
/// ERROR" -- no route, no reason -- and the analytics plane still counts the
/// invocation a success, so the failure is invisible on the dashboard and opaque
/// at the client. The only witness is `wrangler tail`, and its endpoint is not
/// always reachable.
///
/// The client classifies an object
/// PUT failure as a publish refusal (`cloud.rs`, the `/o/` PUT arm), so a bare
/// 500 from THIS handler reads as a failure of the publish route and sends the
/// reader to the wrong plane entirely -- the object route is edge-only and never
/// touches the Durable Object.
///
/// Internal details are logged with the same correlation id returned to the client.
#[event(fetch)]
async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    let method = req.method().to_string();
    let path = req.path();
    match fetch_inner(req, env, ctx).await {
        Ok(response) => Ok(response),
        Err(error) if is_agent_sync_path(&path) => {
            console_error!("agent sync edge request unavailable: {error}");
            agent_sync_unavailable()
        }
        Err(error) => internal_error(&format!("edge {method} {path}"), &error),
    }
}

async fn fetch_inner(req: Request, env: Env, ctx: Context) -> Result<Response> {
    // Every isolate proves the shared edge/DO receipt authority before serving
    // even health traffic, so a missing deployment secret never degrades into a
    // partially available upload plane.
    let _ = receipt_key(&env)?;
    if let Err(code) = test_clock_value(
        req.headers().get(TEST_CLOCK_HEADER)?.as_deref(),
        env.var(TEST_CLOCK_BINDING).is_ok(),
    ) {
        return Ok(
            Response::from_json(&serde_json::json!({"code":code}))?.with_status(
                if code == "test_clock_not_enabled" {
                    403
                } else {
                    400
                },
            ),
        );
    }
    let url = req.url()?;
    let path = url.path().to_string();
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();

    if let ["a", account_id, ..] = segments.as_slice() {
        if !canonical_account_id(account_id) {
            return Ok(
                Response::from_json(&serde_json::json!({"code":"bad_account_id"}))?
                    .with_status(400),
            );
        }
    }
    match classify_edge_route(&req.method(), &segments) {
        EdgeRoute::Health => {
            let setting = env
                .var(CLOUD_PLANE_VERSION_BINDING)
                .ok()
                .map(|value| value.to_string());
            let body = health_body(setting.as_deref()).map_err(Error::from)?;
            Response::from_json(&body)
        }
        EdgeRoute::Jwks => match auth::jwks_json(&env) {
            Ok(body) => Response::from_json(&serde_json::from_str::<serde_json::Value>(&body)?),
            Err(why) => {
                console_error!("worker JWKS unavailable: {why}");
                Response::error("identity backend unavailable", 503)
            }
        },
        EdgeRoute::PutObject(object_id) => {
            let has_v3 = req
                .headers()
                .get(engram_core::cloud::v3::claim::CLAIM_HEADER)?
                .is_some();
            let mut has_v2 = false;
            for header in [
                CLAIM_RECEIPT_HEADER,
                CLAIM_BATCH_HEADER,
                CLAIM_DOMAIN_HEADER,
            ] {
                has_v2 |= req.headers().get(header)?.is_some();
            }
            match v3::routes::object_put_route(has_v3, has_v2) {
                Ok(Some(route)) => {
                    if let Some(response) =
                        precheck_content_length(&req, v3_route_content_length_limit(route))
                    {
                        return response;
                    }
                    let claims = match auth::verify_request_jwt(&req, &env).await {
                        Ok(claims) => claims,
                        Err(response) => return response,
                    };
                    if let Some(code) = v3_route_credential_denial(claims.profile, route) {
                        return typed_error(403, code);
                    }
                    v3::publish::put_object(req, &env, object_id).await
                }
                Ok(None) => objects::put_object(req, &env, object_id).await,
                Err(code) => typed_error(400, code),
            }
        }
        EdgeRoute::GetObject(object_id) => objects::get_object(req, &env, &ctx, object_id).await,
        EdgeRoute::PutWrapper(locator) => wrapper_routes::put_wrapper(req, &env, locator).await,
        EdgeRoute::GetWrapper(locator) => {
            wrapper_routes::get_wrapper(req, &env, &ctx, locator).await
        }
        EdgeRoute::AccountDo {
            account_id,
            route,
            trailing_segment,
        } => forward_to_account_do(req, &env, account_id, route, trailing_segment).await,
        EdgeRoute::IndexRegistration {
            account_id,
            session,
            index,
            operation,
        } => {
            let suffix = format!("{session}/{index}/{operation}");
            forward_to_account_do(req, &env, account_id, "session-index", Some(&suffix)).await
        }
        EdgeRoute::DeviceAuth { account_id } => forward_device_auth(req, &env, account_id).await,
        EdgeRoute::NotFound => Response::error("not found", 404),
    }
}

/// Route-level credential boundary for the v2 account-DO forwarding path.
/// Purge execution requires a device token and a prior lifecycle request from
/// an account JWT, so neither credential can request and execute it alone.
/// Publication and roster operations require a device token; lifecycle and
/// total-loss recovery require an account JWT.
///
/// After losing every enrolled device, the recovering machine has no device
/// signing key. It can authenticate only with the account JWT:
/// - `chain` (GET) is admitted to account JWTs. It is a read of signed control
///   records the account owner is entitled to see, and the recovering machine
///   needs the current chain head to construct a recovery reset record. It
///   derives the key that signs that record from the user's recovery code.
/// - `recovery` (POST) is admitted only to account JWTs. The account object
///   separately verifies that the reset record is signed by the recovery
///   authority. Enrolled devices append ordinary records through `roster`.
pub(crate) fn account_route_credential_denial(
    profile: auth::CredentialProfile,
    route: &str,
) -> Option<&'static str> {
    match (profile, route) {
        (auth::CredentialProfile::WorkerToken, "lifecycle" | "recovery") => {
            Some("worker_token_forbidden")
        }
        (
            auth::CredentialProfile::AccountJwt,
            "publish" | "roster" | "restore" | "session" | "reclamation" | "generations" | "purge"
            | "identity-log" | "record" | "session-index" | "cut",
        ) => Some("device_token_required"),
        // Device streams are namespaced by the device token's pseudonym, so an
        // account JWT has no writer to act as.
        (auth::CredentialProfile::AccountJwt, "stream" | "stream-heads") => {
            Some("device_token_required")
        }
        _ => None,
    }
}

#[derive(Default)]
struct PendingReadMeters(std::collections::BTreeMap<String, metering::EdgeMeterReport>);
impl PendingReadMeters {
    fn enqueue(&mut self, account: &str, meter: impl Into<metering::EdgeMeterReport>) -> bool {
        let meter = meter.into();
        if let Some(pending) = self.0.get_mut(account) {
            pending.costs.add_assign(meter.costs);
            for (pin, bytes) in meter.restore_reads {
                let total = pending.restore_reads.entry(pin).or_default();
                *total = total.saturating_add(bytes);
            }
            false
        } else {
            self.0.insert(account.to_owned(), meter);
            true
        }
    }
}
thread_local! {
    static READ_METERS: std::cell::RefCell<PendingReadMeters> = std::cell::RefCell::new(PendingReadMeters::default());
}

/// Coalesce each account's simultaneous reads for five milliseconds. Every
/// quantity is summed before removal; no sample or retry can lose or duplicate
/// egress. The leader's wait_until keeps this best-effort flush alive.
pub(crate) fn defer_edge_meter(ctx: &Context, env: &Env, account: &str, meter: MeterDelta) {
    defer_edge_read_meter(
        ctx,
        env,
        account,
        metering::EdgeMeterReport {
            costs: meter,
            ..Default::default()
        },
    );
}

pub(crate) fn defer_edge_read_meter(
    ctx: &Context,
    env: &Env,
    account: &str,
    meter: metering::EdgeMeterReport,
) {
    let leader = READ_METERS.with(|pending| pending.borrow_mut().enqueue(account, meter));
    if !leader {
        return;
    }
    let env = env.clone();
    let account = account.to_owned();
    ctx.wait_until(async move {
        worker::Delay::from(std::time::Duration::from_millis(5)).await;
        let meter = READ_METERS
            .with(|pending| pending.borrow_mut().0.remove(&account))
            .unwrap_or_default();
        if let Err(error) = post_edge_meter(&env, &account, &meter).await {
            console_error!("GET measurement skipped for account {account}: {error}");
        }
    });
}

/// Post edge-only usage to the account buffer. Callers log errors but serve
/// the user's response regardless: metering must not gate read availability.
async fn post_edge_meter(
    env: &Env,
    account_id: &str,
    meter: &metering::EdgeMeterReport,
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

pub(crate) async fn record_session_meter(
    env: &Env,
    account: &str,
    meter: MeterDelta,
) -> Result<()> {
    let body = serde_json::to_vec(&meter)?;
    let headers = Headers::new();
    headers.set(
        SESSION_SETTLE_MAC_HEADER,
        &session_settle_mac(&receipt_key(env)?, account, &body),
    )?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let request = Request::new_with_init(
        &format!("https://do/account/{account}/session-meter"),
        &init,
    )?;
    let response = env
        .durable_object("ENGRAM_ACCOUNT")?
        .id_from_name(account)?
        .get_stub()?
        .fetch_with_request(request)
        .await?;
    if response.status_code() != 200 {
        return Err(Error::RustError(format!(
            "session meter request returned {}",
            response.status_code()
        )));
    }
    Ok(())
}

fn is_unauthenticated_sync_route(method: &Method, route: &str) -> bool {
    (route == "sync-challenge" && *method == Method::Get)
        || (route == "sync" && *method == Method::Post)
}

const UNVERIFIED_SYNC_PER_SOURCE: u32 = 256;
const MAX_SYNC_SOURCES: usize = 1024;

#[derive(Default)]
struct SyncSourceLimits(std::collections::BTreeMap<std::net::IpAddr, (u64, u32)>);

impl SyncSourceLimits {
    fn allows(&self, source: std::net::IpAddr, now: u64) -> bool {
        self.0.get(&source).is_none_or(|(start, failures)| {
            now.saturating_sub(*start) >= 60_000 || *failures < UNVERIFIED_SYNC_PER_SOURCE
        })
    }

    fn rejected(&mut self, source: std::net::IpAddr, now: u64) {
        self.0
            .retain(|_, (start, _)| now.saturating_sub(*start) < 60_000);
        if !self.0.contains_key(&source) && self.0.len() >= MAX_SYNC_SOURCES {
            // Source rotation must not turn a bounded cache into a global
            // admission refusal for unrelated clients.
            if let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, (start, _))| *start)
                .map(|(source, _)| *source)
            {
                self.0.remove(&oldest);
            }
        }
        let (_, failures) = self.0.entry(source).or_insert((now, 0));
        *failures = failures.saturating_add(1);
    }
}

thread_local! {
    static SYNC_SOURCES: std::cell::RefCell<SyncSourceLimits> = std::cell::RefCell::new(SyncSourceLimits::default());
}

// Cloudflare supplies this header at public ingress. Missing internal/dev
// headers are not grouped into a shared bucket that could strand every client.
fn sync_source(req: &Request) -> Result<Option<std::net::IpAddr>> {
    Ok(req
        .headers()
        .get("cf-connecting-ip")?
        .and_then(|ip| ip.parse().ok()))
}

fn record_sync_rejection(source: Option<std::net::IpAddr>, status: u16) {
    // Account-budget 429s already proved membership or a valid signature;
    // those requests must not consume the unverified-source allowance.
    if (400..500).contains(&status) && status != 429 {
        if let Some(source) = source {
            SYNC_SOURCES.with(|limits| {
                limits
                    .borrow_mut()
                    .rejected(source, Date::now().as_millis())
            });
        }
    }
}

fn account_do_url(
    account_id: &str,
    route: &str,
    trailing_segment: Option<&str>,
    query: &str,
) -> String {
    match trailing_segment {
        Some(segment) => format!("https://do/a/{account_id}/{route}/{segment}{query}"),
        None => format!("https://do/a/{account_id}/{route}{query}"),
    }
}

/// Route a request to the account's DO instance. The JWT gate runs
/// HERE (Worker edge) so the DO only ever sees authenticated traffic;
/// the DO then runs the §2A signed-request verification that actually
/// authorizes mutations (the JWT is transport-level identity, never
/// mutation authority).
async fn forward_to_account_do(
    mut req: Request,
    env: &Env,
    account_id: &str,
    route: &str,
    trailing_segment: Option<&str>,
) -> Result<Response> {
    let unauthenticated_sync = is_unauthenticated_sync_route(&req.method(), route);
    let binary_route = match v3::routes::header_route(
        route,
        req.headers().get(v3::routes::OPERATION_HEADER)?.as_deref(),
        req.headers().get("content-type")?.as_deref(),
    ) {
        Ok(route) => route,
        Err(code) => return typed_error(400, code),
    };
    if unauthenticated_sync {
        // This isolate-local abuse bound is separate from account admission:
        // after repeated unverified refusals, stop this source before DO/SQL
        // work without consuming any enrolled device's per-account capacity.
        let source = sync_source(&req)?;
        if source.is_some_and(|source| {
            !SYNC_SOURCES.with(|limits| limits.borrow().allows(source, Date::now().as_millis()))
        }) {
            return typed_error(429, "sync_source_rate_limited");
        }
        let query = req
            .url()?
            .query()
            .map(|value| format!("?{value}"))
            .unwrap_or_default();
        let device_key = req.headers().get("x-engram-device-key")?;
        let method = req.method();
        let body = if method == Method::Post {
            if let Some(response) = precheck_content_length(&req, 64 * 1024) {
                record_sync_rejection(source, 413);
                return response;
            }
            let Some(bytes) = read_limited_body(&mut req, 64 * 1024).await? else {
                record_sync_rejection(source, 413);
                return Response::error("sync request exceeds maximum size", 413);
            };
            Some(bytes)
        } else {
            None
        };
        let ns = env.durable_object("ENGRAM_ACCOUNT")?;
        let stub = ns.id_from_name(account_id)?.get_stub()?;
        let mut init = RequestInit::new();
        init.with_method(method);
        if let Some(body) = body {
            init.with_body(Some(body.into()));
        }
        let forwarded = Request::new_with_init(
            &account_do_url(account_id, route, trailing_segment, &query),
            &init,
        )?;
        if let Some(device_key) = device_key {
            forwarded
                .headers()
                .set("x-engram-device-key", &device_key)?;
        }
        let response = stub.fetch_with_request(forwarded).await?;
        record_sync_rejection(source, response.status_code());
        return Ok(response);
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
    if let Some(binary_route) = binary_route {
        if let Some(code) = v3_route_credential_denial(claims.profile, binary_route) {
            return typed_error(403, code);
        }
    }
    let protocol = req.headers().get(v3::routes::PROTOCOL_HEADER)?;
    if let Some(v3_route) =
        v3::routes::selected_route(req.method().as_ref(), &req.path(), "", protocol.as_deref())
    {
        if let Some(code) = v3_route_credential_denial(claims.profile, v3_route) {
            return typed_error(403, code);
        }
    }
    if route == "session-index"
        && req
            .headers()
            .get("content-length")?
            .and_then(|value| value.parse::<u64>().ok())
            .is_none()
    {
        return Ok(
            Response::from_json(&serde_json::json!({"code":"content_length_required"}))?
                .with_status(411),
        );
    }
    if let Some(limit) = binary_route
        .map(v3_route_content_length_limit)
        .or_else(|| account_route_content_length_limit(route))
    {
        if let Some(response) = precheck_content_length(&req, limit) {
            if account_route_typed_too_large(route) {
                return Ok(Response::from_json(
                    &serde_json::json!({"error":"too_large","field":"body"}),
                )?
                .with_status(413));
            }
            return response;
        }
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
    // Purge execution has no payload: its authority is the device token and
    // the prior signed lifecycle request, not bytes on the DELETE request.
    // Do not open an absent HTTP body stream just to forward an empty body;
    // still bound any payload a caller actually supplies.
    if !matches!(req.method(), Method::Get | Method::Head)
        && !(req.method() == Method::Delete && route == "purge" && req.inner().body().is_none())
    {
        let limit = binary_route
            .map(v3_route_content_length_limit)
            .or_else(|| account_route_content_length_limit(route))
            .unwrap_or(MAX_SIGNED_OP_BYTES);
        let Some(body) = read_limited_body(&mut req, limit).await? else {
            if account_route_typed_too_large(route) {
                return Ok(Response::from_json(
                    &serde_json::json!({"error":"too_large","field":"body"}),
                )?
                .with_status(413));
            }
            return Response::error("body exceeds maximum request size", 413);
        };
        if binary_route.is_none() {
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) {
                if !json_integers_are_exact(&value) {
                    return typed_error(400, "sql_integer_precision_overflow");
                }
                match v3::json_route(route, &value, protocol.as_deref()) {
                    v3::RouteProbe::InvalidRequest => return typed_error(400, "invalid_request"),
                    v3::RouteProbe::Matched(v3_route) => {
                        if let Some(code) = v3_route_credential_denial(claims.profile, v3_route) {
                            return typed_error(403, code);
                        }
                        if body.len() as u64 > v3_route_content_length_limit(v3_route) {
                            return typed_error(413, "body_too_large");
                        }
                    }
                    v3::RouteProbe::NotV3 => {}
                }
            }
        }
        init.with_body(Some(body.into()));
    }
    let mut forwarded = Request::new_with_init(
        &account_do_url(account_id, route, trailing_segment, &query),
        &init,
    )?;
    forwarded.headers_mut()?.set("x-engram-edge-request", "1")?;
    forward_authz_headers(&req, &mut forwarded, env)?;
    if route == "session" && test_hooks_enabled(env) {
        for name in [
            "x-engram-test-session-crash-before-arm",
            "x-engram-test-session-crash-before-forward",
            "x-engram-test-session-head-unavailable",
        ] {
            if let Some(value) = req.headers().get(name)? {
                forwarded.headers_mut()?.set(name, &value)?;
            }
        }
    }
    if let Some(worker) = claims.worker.as_ref() {
        forwarded.headers_mut()?.set(
            V3_RECEIPT_CONTEXT_HEADER,
            &format!("{}:{}", worker.sub, worker.generation),
        )?;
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

fn v3_route_credential_denial(
    profile: auth::CredentialProfile,
    route: v3::routes::Route,
) -> Option<&'static str> {
    match (profile, route.credential()) {
        (auth::CredentialProfile::AccountJwt, v3::routes::Credential::Device) => {
            Some("device_token_required")
        }
        (auth::CredentialProfile::WorkerToken, v3::routes::Credential::Account) => {
            Some("worker_token_forbidden")
        }
        _ => None,
    }
}

fn v3_route_content_length_limit(route: v3::routes::Route) -> u64 {
    route.body_limit()
}

#[cfg(test)]
mod v3_registration_tests {
    use super::*;
    use v3::routes::{Credential, Route};

    #[test]
    fn t_i1_edge_credentials_and_sizes_cover_every_v3_pair() {
        assert!(FORWARDED_AUTHZ_HEADERS.contains(&v3::routes::OPERATION_HEADER));
        assert!(FORWARDED_AUTHZ_HEADERS.contains(&v3::routes::PROTOCOL_HEADER));
        for route in Route::ALL {
            let (endpoint, _) = route.key();
            if *route == Route::ObjectPut {
                assert!(matches!(
                    classify_edge_route(&Method::Put, &["o", "01010101010101010101010101010101"]),
                    EdgeRoute::PutObject(_)
                ));
                assert_eq!(route.credential(), Credential::Device);
                assert_eq!(v3_route_content_length_limit(*route), MAX_PUT_BYTES);
                continue;
            }
            let method = if route.method() == "GET" {
                Method::Get
            } else {
                Method::Post
            };
            assert!(
                matches!(classify_edge_route(&method, &["a", "01010101010101010101010101010101", endpoint]),
                EdgeRoute::AccountDo { route: classified, .. } if classified == endpoint)
            );
            let (allowed, denied, code) = match route.credential() {
                Credential::Device => (
                    auth::CredentialProfile::WorkerToken,
                    auth::CredentialProfile::AccountJwt,
                    "device_token_required",
                ),
                Credential::Account => (
                    auth::CredentialProfile::AccountJwt,
                    auth::CredentialProfile::WorkerToken,
                    "worker_token_forbidden",
                ),
            };
            assert_eq!(v3_route_credential_denial(allowed, *route), None);
            assert_eq!(v3_route_credential_denial(denied, *route), Some(code));
            assert_eq!(
                v3_route_content_length_limit(*route),
                if *route == Route::Generations {
                    0
                } else {
                    MAX_SIGNED_OP_BYTES
                }
            );
        }
    }

    #[test]
    fn t_i1_rebuilt_bodies_do_not_parse_v2_operations() {
        for route in Route::ALL {
            let (endpoint, operation) = route.key();
            if !matches!(endpoint, "publish" | "session" | "restore") {
                continue;
            }
            let body = if endpoint == "publish" {
                serde_json::json!({"request":{"op":operation}})
            } else {
                serde_json::json!({"operation":operation})
            };
            assert_eq!(v3::route_in_body(endpoint, &body), Some(*route));
            if endpoint == "restore" {
                assert_eq!(v3::json_route(endpoint, &body, None), v3::RouteProbe::NotV3);
            }
            if *route == Route::CommitPage {
                assert_eq!(
                    v3::json_route(endpoint, &body, Some("3")),
                    v3::RouteProbe::InvalidRequest
                );
            } else {
                assert_eq!(
                    v3::json_route(endpoint, &body, Some("3")),
                    v3::RouteProbe::Matched(*route)
                );
            }
            if let Some(old) = operation.strip_prefix("v3.") {
                let body = if endpoint == "publish" {
                    serde_json::json!({"request":{"op":old}})
                } else {
                    serde_json::json!({"operation":old})
                };
                assert_eq!(v3::route_in_body(endpoint, &body), None);
            }
        }
        assert_eq!(
            v3::route_in_body("lifecycle", &serde_json::json!({"operation":"backup_wipe"})),
            None
        );
        assert_eq!(
            v3::lifecycle_route(&engram_core::control::LifecycleAct::BackupWipe),
            Some(Route::BackupWipe)
        );
        assert_eq!(
            v3::lifecycle_route(&engram_core::control::LifecycleAct::ReleaseEntryFloors {
                floors: vec![]
            }),
            Some(Route::ReleaseEntryFloors)
        );
    }
}

/// Forward the bearer-less device-auth edge route after cheap structural
/// checks. The account DO remains the authority for the signature, roster,
/// nonce, generation, and global lifecycle fences.
async fn forward_device_auth(mut req: Request, env: &Env, account_id: &str) -> Result<Response> {
    if req.headers().get("authorization")?.is_some() {
        return Response::error("device-auth is bearer-less", 403);
    }
    if let Some(response) = precheck_content_length(&req, 4096) {
        return response;
    }
    if account_id.len() != 32 || !account_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Response::error("malformed account identity", 400);
    }
    let Some(body) = read_limited_body(&mut req, 4096).await? else {
        return Response::error("device-auth request exceeds size cap", 413);
    };
    let Some(req_len) = body
        .get(0..4)
        .and_then(|prefix| prefix.try_into().ok())
        .map(u32::from_le_bytes)
        .map(|length| length as usize)
    else {
        return Response::error("malformed device-auth request", 400);
    };
    let Some(end) = req_len.checked_add(4) else {
        return typed_error(400, "device_auth_length_overflow");
    };
    let Some(signed) = body.get(4..end) else {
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
    let counter_headers = [
        account_do::rows_sql::HEADER_ROWS_READ,
        account_do::rows_sql::HEADER_ROWS_WRITTEN,
        account_do::rows_sql::HEADER_PEAK_ROWS,
        account_do::rows_sql::HEADER_RESIDUAL_ROWS,
        account_do::rows_sql::HEADER_INSTANCE_NONCE,
    ]
    .into_iter()
    .filter_map(|name| {
        response
            .headers()
            .get(name)
            .ok()
            .flatten()
            .map(|value| (name, value))
    })
    .collect::<Vec<_>>();
    let resp_body = response.bytes().await?;
    let mut response = Response::from_bytes(resp_body)?.with_status(status);
    response.headers_mut().set("Cache-Control", "no-store")?;
    for (name, value) in counter_headers {
        response.headers_mut().set(name, &value)?;
    }
    Ok(response)
}

fn canonical_account_id(account: &str) -> bool {
    account.len() == 32
        && account
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Bound accumulation even when a chunked request has no declared length.
async fn read_limited_body(req: &mut Request, limit: u64) -> Result<Option<Vec<u8>>> {
    collect_limited_body(req.stream()?, limit).await
}

async fn collect_limited_body<S>(mut stream: S, limit: u64) -> Result<Option<Vec<u8>>>
where
    S: futures_util::Stream<Item = Result<Vec<u8>>> + Unpin,
{
    use futures_util::StreamExt;
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let remaining = limit.saturating_add(1).saturating_sub(body.len() as u64);
        body.extend_from_slice(&chunk[..chunk.len().min(remaining as usize)]);
        if body.len() as u64 > limit {
            return Ok(None);
        }
    }
    Ok(Some(body))
}

fn test_clock_value(
    value: Option<&str>,
    enabled: bool,
) -> std::result::Result<Option<u64>, &'static str> {
    let Some(value) = value else {
        return Ok(None);
    };
    if !enabled {
        return Err("test_clock_not_enabled");
    }
    value.parse().map(Some).map_err(|_| "invalid_test_clock")
}

pub(crate) fn request_now(req: &Request, env: &Env) -> Result<u64> {
    test_clock_value(
        req.headers().get(TEST_CLOCK_HEADER)?.as_deref(),
        env.var(TEST_CLOCK_BINDING).is_ok(),
    )
    .map(|now| now.unwrap_or_else(|| Date::now().as_millis()))
    .map_err(|code| Error::RustError(code.into()))
}

fn internal_failure(
    route: &str,
    error: &dyn std::fmt::Display,
    correlation_id: &str,
) -> (String, serde_json::Value) {
    let log = format!("internal failure route={route} correlation_id={correlation_id}: {error}");
    let body = serde_json::json!({"code": "internal_error", "route": route, "correlationId": correlation_id});
    (log, body)
}

pub(crate) fn internal_error_details(
    route: &str,
    error: &dyn std::fmt::Display,
) -> Result<serde_json::Value> {
    let mut random = [0_u8; 16];
    getrandom::getrandom(&mut random)
        .map_err(|_| Error::RustError("correlation_id_unavailable".into()))?;
    let id = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let (log, body) = internal_failure(route, error, &id);
    console_error!("{log}");
    Ok(body)
}

pub(crate) fn internal_error(route: &str, error: &dyn std::fmt::Display) -> Result<Response> {
    Ok(Response::from_json(&internal_error_details(route, error)?)?.with_status(500))
}

pub(crate) fn internal_unavailable(route: &str, error: &dyn std::fmt::Display) -> Result<Response> {
    let mut details = internal_error_details(route, error)?;
    details["code"] = "unavailable".into();
    Ok(Response::from_json(&details)?.with_status(503))
}

#[cfg(test)]
mod internal_failure_tests {
    #[test]
    fn sync_source_limits_expire_without_a_global_admission_cap() {
        let source = std::net::IpAddr::from([192, 0, 2, 1]);
        let other = std::net::IpAddr::from([192, 0, 2, 2]);
        let mut limits = super::SyncSourceLimits::default();
        for _ in 0..super::UNVERIFIED_SYNC_PER_SOURCE {
            assert!(limits.allows(source, 1));
            limits.rejected(source, 1);
        }
        assert!(!limits.allows(source, 1));
        assert!(limits.allows(other, 1));
        assert!(limits.allows(source, 60_001));
        limits.rejected(source, 60_001);
        assert_eq!(limits.0[&source], (60_001, 1));
        for index in 0..=super::MAX_SYNC_SOURCES {
            let ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(index as u128 + 1));
            assert!(limits.allows(ip, 60_002));
            limits.rejected(ip, 60_002);
        }
        assert_eq!(limits.0.len(), super::MAX_SYNC_SOURCES);
    }
    #[test]
    fn coalesced_reads_preserve_exact_egress_and_account_boundaries() {
        let mut pending = super::PendingReadMeters::default();
        for i in 0..20 {
            assert_eq!(
                pending.enqueue(
                    "a",
                    super::MeterDelta {
                        egress_bytes: 96,
                        worker_requests: 1,
                        r2_class_b_ops: 1,
                        ..Default::default()
                    }
                ),
                i == 0
            );
        }
        assert!(pending.enqueue(
            "b",
            super::MeterDelta {
                egress_bytes: 7,
                ..Default::default()
            }
        ));
        let a = pending.0.remove("a").unwrap().costs;
        assert_eq!(
            (a.egress_bytes, a.worker_requests, a.r2_class_b_ops),
            (1920, 20, 20)
        );
        assert_eq!(pending.0.remove("b").unwrap().costs.egress_bytes, 7);
        assert!(pending.0.is_empty());
        assert!(pending.enqueue(
            "a",
            super::MeterDelta {
                egress_bytes: 3,
                ..Default::default()
            }
        ));
        assert_eq!(pending.0.remove("a").unwrap().costs.egress_bytes, 3);
    }
    #[test]
    fn internal_error_body_is_opaque_and_traceable() {
        let (log, body) =
            super::internal_failure("publish", &"SQL table v2_secrets failed", "abc123");
        assert_eq!(body["code"], "internal_error");
        assert_eq!(body["route"], "publish");
        assert_eq!(body["correlationId"], "abc123");
        assert!(!body.to_string().contains("SQL"));
        assert!(!body.to_string().contains("v2_secrets"));
        assert!(log.contains("abc123") && log.contains("SQL table v2_secrets failed"));
    }
}
