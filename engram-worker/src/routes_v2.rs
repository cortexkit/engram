//! Cloud Plane v2 route surface behind the `EngramAccountDo::fetch` hook.
//!
//! This file is the seam between the rows-and-trait slice (which constructs
//! the counting `SqlRows` handle once per request and calls `dispatch`) and
//! the route slices that land behind it. State rows are read through the
//! wrapper; the raw SQL handle is passed only for one-time schema preparation.
//! `super` is `account_do`, which mounts this file with `#[path]`.

use super::*;
use rows_sql::AccountRows;
use worker::{Method, Request, Response, Result};
#[derive(Default)]
pub(super) struct VerifiedFoldCache(
    std::cell::RefCell<Option<(u64, engram_core::control::RosterFold)>>,
);
impl VerifiedFoldCache {
    fn load(
        &self,
        rows: &impl rows_sql::AccountRows,
    ) -> rows_sql::R<(engram_core::control::RosterFold, bool)> {
        let head = rows.control_head()?;
        let generation = rows.registers()?.account_generation;
        if let Some((_, fold)) = self
            .0
            .borrow()
            .as_ref()
            .filter(|(cached_generation, fold)| {
                *cached_generation == generation && fold.state().head == head
            })
        {
            return Ok((fold.clone(), true));
        }
        let mut fold = engram_core::control::RosterFold::default();
        for record in rows_sql::stored_control_chain(rows)? {
            fold.push(&record).map_err(|_| {
                rows_sql::RowsError::InvalidInput("stored_control_chain_invalid".into())
            })?;
        }
        if fold.state().head != head {
            return Err(rows_sql::RowsError::InvalidInput(
                "stored_control_head_mismatch".into(),
            ));
        }
        self.remember(generation, fold.clone());
        Ok((fold, false))
    }
    fn remember(&self, generation: u64, fold: engram_core::control::RosterFold) {
        // A speculative append is safe: a failed transaction leaves a different
        // durable head, so no subsequent request can hit this cache entry.
        *self.0.borrow_mut() = Some((generation, fold));
    }
}

fn verified_fold(
    rows: &impl rows_sql::AccountRows,
    cache: Option<&VerifiedFoldCache>,
) -> rows_sql::R<engram_core::control::RosterFold> {
    match cache {
        Some(cache) => cache.load(rows).map(|(fold, _)| fold),
        None => VerifiedFoldCache::default()
            .load(rows)
            .map(|(fold, _)| fold),
    }
}
fn require_enrolled(rows: &impl rows_sql::AccountRows, device: &[u8; 16]) -> rows_sql::R<()> {
    if rows.roster()?.devices.contains(device) {
        Ok(())
    } else {
        Err(rows_sql::RowsError::Conflict("device_not_enrolled".into()))
    }
}
pub(super) async fn dispatch_sync<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    sync_routes::dispatch(req, rows, account_do)
        .await
        .unwrap_or_else(|| Response::error("not found", 404))
}

#[path = "agent_sync_routes.rs"]
mod agent_sync_routes;
#[cfg(test)]
#[path = "agent_sync_tests.rs"]
mod agent_sync_tests;
#[path = "auth_routes.rs"]
mod auth_routes;
#[path = "cut_routes.rs"]
mod cut_routes;
#[cfg(test)]
#[path = "cut_tests.rs"]
mod cut_tests;
#[path = "lifecycle_routes.rs"]
mod lifecycle_routes;
#[path = "purge_routes.rs"]
mod purge_routes;
#[path = "read_routes.rs"]
pub(crate) mod read_routes;
#[path = "reclamation_routes.rs"]
mod reclamation_routes;
#[path = "recovery_routes.rs"]
mod recovery_routes;
#[path = "restore_routes.rs"]
pub(crate) mod restore_routes;
#[path = "roster_routes.rs"]
mod roster_routes;
#[path = "session_routes.rs"]
mod session_routes;
#[path = "stream_routes.rs"]
mod stream_routes;
#[path = "sync_routes.rs"]
mod sync_routes;
#[path = "wrapper_row_routes.rs"]
mod wrapper_row_routes;

async fn apply_effects<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
) -> std::result::Result<(), rows_sql::RowsError> {
    apply_effects_and_bindings(rows, account_do, effects, None).await
}

/// Apply a control-chain append's effects and replace the roster key
/// bindings with the chain's new projection, in one storage transaction, so
/// the Worker never holds a roster whose keys disagree with its chain.
async fn apply_control_append<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
    bindings: Vec<rows_sql::RosterKeyBinding>,
) -> std::result::Result<(), rows_sql::RowsError> {
    apply_effects_and_bindings(rows, account_do, effects, Some(bindings)).await
}

/// Every route write goes through `EngramAccountDo::in_row_transaction`,
/// which reports a failed commit as a failure (`transaction_outcome`) rather
/// than the success its work closure captured before the commit.
async fn apply_effects_and_bindings<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    effects: Vec<rows_sql::Effect>,
    bindings: Option<Vec<rows_sql::RosterKeyBinding>>,
) -> std::result::Result<(), rows_sql::RowsError> {
    account_do
        .in_ownership_transaction(rows, move |write_rows| {
            write_rows.apply(&effects)?;
            match &bindings {
                Some(bindings) => write_rows.replace_roster_bindings(bindings),
                None => Ok(()),
            }
        })
        .await
}

/// The wire reply for a HeadCas step, or `None` for any other publish reply.
fn head_cas_route_reply(
    reply: &rows_sql::PublishReply,
) -> Option<engram_core::client_ops::PublishRouteReply> {
    use engram_core::client_ops::PublishRouteReply;
    match reply {
        rows_sql::PublishReply::HeadCasBegun => Some(PublishRouteReply::HeadCasBegun),
        rows_sql::PublishReply::HeadCasPageReady { next_cursor } => {
            Some(PublishRouteReply::HeadCasPageReady {
                next_cursor: *next_cursor,
            })
        }
        rows_sql::PublishReply::HeadCasCommitted => Some(PublishRouteReply::HeadCasCommitted),
        _ => None,
    }
}

fn publish_response<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    account_id: [u8; 16],
    request: Option<&rows_sql::PublishRequest>,
    reply: rows_sql::PublishReply,
) -> Result<Response> {
    use engram_core::client_ops::{
        publish_claims_digest, ClaimClassification, ClaimReceipt, PublishRouteReply,
        ReservationToken,
    };

    match (request, reply) {
        (
            Some(rows_sql::PublishRequest::Reserve { pub_id, .. }),
            rows_sql::PublishReply::Reserved,
        ) => {
            let reservation = rows
                .reservation(pub_id)
                .map_err(|error| Error::RustError(error.to_string()))?
                .ok_or_else(|| Error::RustError("reserved publication row is missing".into()))?;
            let generation = rows
                .registers()
                .map_err(|error| Error::RustError(error.to_string()))?
                .account_generation;
            let token = ReservationToken::sign(
                &crate::receipt_key(&account_do.env)?,
                account_id,
                generation,
                *pub_id,
                reservation.expires_at,
            );
            Response::from_json(&PublishRouteReply::Reserved {
                reservation_token: token,
            })
        }
        (
            Some(rows_sql::PublishRequest::ClaimBatch {
                pub_id,
                batch_seq,
                claims,
            }),
            rows_sql::PublishReply::Claimed {
                classifications, ..
            },
        ) => {
            let reservation = rows
                .reservation(pub_id)
                .map_err(|error| Error::RustError(error.to_string()))?
                .ok_or_else(|| Error::RustError("claimed reservation row is missing".into()))?;
            let generation = rows
                .registers()
                .map_err(|error| Error::RustError(error.to_string()))?
                .account_generation;
            let key = crate::receipt_key(&account_do.env)?;
            let reservation_token = ReservationToken::sign(
                &key,
                account_id,
                generation,
                *pub_id,
                reservation.expires_at,
            );
            let receipt = ClaimReceipt::sign(
                &key,
                engram_core::client_ops::ReceiptDomain::Publish,
                account_id,
                generation,
                reservation_token.digest(),
                *batch_seq,
                publish_claims_digest(claims),
                reservation.expires_at,
            );
            Response::from_json(&PublishRouteReply::Claimed {
                classifications: classifications
                    .into_iter()
                    .map(|classification| ClaimClassification {
                        object_id: classification.object_id,
                        upload: classification.upload,
                    })
                    .collect(),
                claim_receipt: receipt,
            })
        }
        (_, rows_sql::PublishReply::JournalAppended) => {
            Response::from_json(&PublishRouteReply::JournalAppended)
        }
        (_, reply) => match head_cas_route_reply(&reply) {
            Some(route_reply) => Response::from_json(&route_reply),
            None => Response::error("publish response did not match request", 500),
        },
    }
}

/// Dispatch v2 routes while keeping every state row read behind `CountingSql`.
/// Give a failed v2 route an error a reader can act on.
///
/// The runtime renders an unhandled `Err` as the body "INTERNAL SERVER ERROR",
/// which names neither the route nor the reason. A client logging that -- and
/// the operator reading the client's log -- learns only that something failed
/// somewhere on a plane with a dozen routes. Chasing one such 500 on the publish
/// path cost an afternoon with no way in from outside, because the one tool that
/// shows worker exceptions needs a network path that was itself unavailable.
///
/// Log details with a correlation id; clients receive only the route and code.
fn named(route: &str, response: Result<Response>) -> Result<Response> {
    match response {
        Ok(response) => Ok(response),
        Err(error) => crate::internal_error(route, &error),
    }
}

/// The edge's meter post for work it does without the Durable Object (object
/// and wrapper GETs, wrapper PUTs). The quantities join this request's usage
/// and are recorded by the one flush at the end of the request
/// (`EngramAccountDo::fetch_inner`), which answers 500 instead of this 200 if
/// recording fails. The edge treats any failure as fail-open: it logs and
/// serves the user's response regardless.
async fn record_edge_meter<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    if account_do.test_meter_delay_ms.get() > 0 {
        worker::Delay::from(std::time::Duration::from_millis(
            account_do.test_meter_delay_ms.get(),
        ))
        .await;
    }
    if account_do.test_refuse_meter.get() {
        // The runtime fixture observes completion before changing the refusal
        // flag, so a deferred meter cannot slip into the next test phase.
        account_do
            .test_meter_refusals
            .set(account_do.test_meter_refusals.get() + 1);
        return Response::error("meter refused for the test", 503);
    }
    let Ok(report) = req.json::<rows_sql::metering::EdgeMeterReport>().await else {
        return Response::error("malformed meter delta", 400);
    };
    // The edge has already authenticated the account. Never trust a pin's
    // presence alone: delayed reports can outlive a release or expiration.
    rows.counting()
        .counters()
        .add_restore_reads(report.restore_reads);
    // The post itself is a Durable Object request; the flush counts it. Only
    // edge work is taken from the body.
    rows.counting()
        .counters()
        .add_usage(rows_sql::metering::MeterDelta {
            do_requests: 0,
            do_sql_rows_read: 0,
            do_sql_rows_written: 0,
            ..report.costs
        });
    Response::from_json(&serde_json::json!({"status": "metered"}))
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    if let Err(error) = rows.prepare_publish_schema() {
        if let Some(route) = stream_routes::route_name(&path) {
            return Some(stream_routes::unavailable(route, &error).response());
        }
        if matches!(
            path.trim_matches('/').split('/').nth(2),
            Some("identity-log" | "record")
        ) {
            worker::console_error!("agent sync schema unavailable: {error}");
            return Some(
                Response::from_json(&serde_json::json!({"error":"unavailable"}))
                    .map(|r| r.with_status(503)),
            );
        }
        return Some(crate::internal_error(&path, &error));
    }
    // Removed devices may replay an exact append without effects; fresh inserts
    // are refused by the core decision. Stream reads and heads require current
    // membership inside their routes, before accessing stream rows.
    if let Some(response) = stream_routes::dispatch(req, rows, account_do).await {
        return Some(named(
            stream_routes::route_name(&path).unwrap_or("stream"),
            response,
        ));
    }
    if req.method() == Method::Post && path.ends_with("/meter") {
        return Some(record_edge_meter(req, rows, account_do).await);
    }
    if req.method() == Method::Post && path.ends_with("/session-meter") {
        let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
        return Some(
            async {
                let bytes = req.bytes().await?;
                let mac = req
                    .headers()
                    .get(crate::SESSION_SETTLE_MAC_HEADER)?
                    .unwrap_or_default();
                if !crate::session_settle_mac_valid(
                    &crate::receipt_key(&account_do.env)?,
                    account,
                    &bytes,
                    &mac,
                ) {
                    return Response::error("invalid session meter", 403);
                }
                let delta = serde_json::from_slice::<rows_sql::metering::MeterDelta>(&bytes)?;
                rows.counting().counters().add_usage(delta);
                Response::ok("metered")
            }
            .await,
        );
    }
    if req.method() == Method::Post && path.ends_with("/session-settle") {
        return Some(named(
            "session-settle",
            session_routes::settle(req, rows, account_do).await,
        ));
    }
    if matches!(req.method(), Method::Post | Method::Delete) && !crate::is_agent_sync_path(&path) {
        if let Some(device) = req
            .headers()
            .get(crate::DEVICE_PSEUDONYM_HEADER)
            .ok()
            .flatten()
            .and_then(|value| hex_to_array::<16>(&value))
        {
            if let Err(error) = require_enrolled(rows, &device) {
                return Some(match error {
                    rows_sql::RowsError::Conflict(code) => crate::typed_error(403, &code),
                    error => crate::internal_error("device roster", &error),
                });
            }
        }
    }
    if let Some(response) = agent_sync_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    #[cfg(feature = "test-hooks")]
    if let Some(response) = crate::v3::hooks::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    match crate::v3::request_route(req).await {
        Ok(crate::v3::RouteProbe::Matched(route)) => {
            return Some(dispatch_v3(route, req, rows, account_do).await)
        }
        Ok(crate::v3::RouteProbe::NotV3) => {}
        Ok(crate::v3::RouteProbe::InvalidRequest) => {
            return Some(crate::typed_error(400, "invalid_request"))
        }
        Err(error) => return Some(Err(error)),
    }
    if let Some(response) = cut_routes::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    if let Some(response) = auth_routes::dispatch(req, rows, account_do).await {
        return Some(named("auth", response));
    }
    if let Some(response) = lifecycle_routes::dispatch(req, rows, account_do).await {
        return Some(named("lifecycle", response));
    }
    if let Some(response) = roster_routes::dispatch(req, rows, account_do).await {
        return Some(named("roster", response));
    }
    if let Some(response) = recovery_routes::dispatch(req, rows, account_do).await {
        return Some(named("recovery", response));
    }
    if let Some(response) = restore_routes::dispatch(req, rows, account_do).await {
        return Some(named("restore", response));
    }
    if let Some(response) = session_routes::dispatch(req, rows, account_do).await {
        return Some(named("session", response));
    }
    if let Some(response) = purge_routes::dispatch(req, rows, account_do).await {
        return Some(named("purge", response));
    }
    if let Some(response) = wrapper_row_routes::dispatch(req, rows, account_do).await {
        return Some(named("wrapper_row", response));
    }
    if let Some(response) = read_routes::dispatch(req, rows) {
        return Some(named("read", response));
    }
    if let Some(response) = reclamation_routes::dispatch(req, rows, account_do).await {
        return Some(named("reclamation", response));
    }
    if req.method() == Method::Post && path.ends_with("/publish") {
        // Per-phase wall time for a HeadCas reply (`PublishTiming`). The clock
        // advances only across I/O, so these split waiting time, not CPU time.
        let mut timing = engram_core::client_ops::PublishTiming::default();
        let route_started = rows_sql::wall_clock_ms();
        let decode_started = rows_sql::wall_clock_ms();
        timing.sql_read_ms = decode_started.saturating_sub(route_started);
        let body = match req.bytes().await {
            Ok(body) => body,
            Err(_) => return Some(Response::error("malformed publish request", 400)),
        };
        let envelope = match serde_json::from_slice::<rows_sql::PublishEnvelope>(&body) {
            Ok(envelope) => envelope,
            // A client still sending byte fields as number arrays gets the
            // named refusal, not the generic one, so the version skew is
            // visible in its error.
            Err(error) if engram_core::wire_hex::is_legacy_encoding_error(&error.to_string()) => {
                return Some(Response::error(engram_core::wire_hex::LEGACY_ENCODING, 400))
            }
            Err(_) => return Some(Response::error("malformed publish request", 400)),
        };
        drop(body);
        let authenticated_device = req
            .headers()
            .get(crate::DEVICE_PSEUDONYM_HEADER)
            .ok()
            .flatten()
            .and_then(|value| hex_to_array::<16>(&value));
        let Some(authenticated_device) = authenticated_device else {
            return Some(
                Response::from_json(&serde_json::json!({"code":"device_token_required"}))
                    .map(|response| response.with_status(403)),
            );
        };
        if let rows_sql::PublishRequest::HeadCasBegin { device, .. }
        | rows_sql::PublishRequest::HeadCasCommit { device, .. }
        | rows_sql::PublishRequest::JournalAppend { device, .. } = &envelope.request
        {
            if *device != authenticated_device {
                return Some(
                    Response::from_json(&serde_json::json!({"code":"publish_device_mismatch"}))
                        .map(|response| response.with_status(403)),
                );
            }
        }
        let lookups_started = rows_sql::wall_clock_ms();
        timing.decode_ms = lookups_started.saturating_sub(decode_started);
        let control_head = match rows.control_head() {
            Ok(control_head) => control_head,
            Err(error) => return Some(crate::internal_error(&path, &error)),
        };
        if control_head != envelope.control_head {
            return Some(Response::error("control_head_mismatch", 409));
        }
        let expected_head = envelope.control_head;
        let request = envelope.request;
        // Only the Reserve and ClaimBatch replies read the request back (to sign
        // their tokens), so only those are kept.
        let receipt_request = matches!(
            request,
            rows_sql::PublishRequest::Reserve { .. } | rows_sql::PublishRequest::ClaimBatch { .. }
        )
        .then(|| request.clone());
        let publication_uploads = match &request {
            rows_sql::PublishRequest::HeadCasBegin {
                pub_id,
                manifest_id,
                ..
            } => Some((*pub_id, vec![*manifest_id])),
            rows_sql::PublishRequest::HeadCasPage {
                pub_id, records, ..
            } => Some((
                *pub_id,
                records
                    .iter()
                    .filter_map(|record| match record {
                        engram_core::client_ops::PublicationRecord::Object(claim) => {
                            Some(claim.object_id)
                        }
                        _ => None,
                    })
                    .collect(),
            )),
            _ => None,
        };
        if let Some((pub_id, object_ids)) = publication_uploads {
            let ids = match rows_sql::IdSet::<{ rows_sql::PUBLISH_BATCH_CAP }>::new(object_ids) {
                Ok(ids) => ids,
                Err(error) => return Some(Response::error(error.to_string(), 400)),
            };
            let objects = match rows.objects(&ids) {
                Ok(objects) => objects,
                Err(error) => return Some(crate::internal_error(&path, &error)),
            };
            let pending = match rows.pending_bindings(&ids) {
                Ok(pending) => pending,
                Err(error) => return Some(crate::internal_error(&path, &error)),
            };
            timing.sql_read_ms = timing
                .sql_read_ms
                .saturating_add(rows_sql::wall_clock_ms().saturating_sub(lookups_started));
            let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
            let mut checks = Vec::new();
            for ((object_id, object), pending) in ids.iter().zip(objects).zip(pending) {
                // Only an upload this publication claimed has bytes to look
                // for in R2. Anything else (no object row, or one claimed by
                // another publication) is refused by the row checks inside
                // the transaction below, which for a page also abort the
                // publication; refusing it here would skip that abort.
                let Some(object) = object else {
                    continue;
                };
                if object.state == rows_sql::ObjectState::Live {
                    continue;
                }
                let Some(binding) = pending.filter(|binding| binding.pub_id == pub_id) else {
                    continue;
                };
                checks.push((*object_id, binding));
            }
            use futures_util::StreamExt;
            let is_test_binding = crate::test_hooks_enabled(&account_do.env);
            let test_concurrency = crate::objects::TestHeadConcurrency::default();
            let r2_started = rows_sql::wall_clock_ms();
            let results =
                futures_util::stream::iter(checks.into_iter().map(|(object_id, binding)| {
                    let env = &account_do.env;
                    let test_concurrency = test_concurrency.clone();
                    async move {
                        crate::objects::r2_object_matches_binding(
                            env,
                            account,
                            &object_id,
                            binding.wire_len,
                            &binding.wire_b3,
                            test_concurrency,
                        )
                        .await
                    }
                }))
                .buffer_unordered(crate::objects::R2_HEAD_CONCURRENCY)
                .collect::<Vec<_>>()
                .await;
            timing.r2_ms = timing
                .r2_ms
                .saturating_add(rows_sql::wall_clock_ms().saturating_sub(r2_started));
            timing.r2_calls = timing.r2_calls.saturating_add(results.len() as u64);
            if is_test_binding {
                timing.r2_max_in_flight = test_concurrency.maximum() as u64;
            }
            // Meter every attempted HEAD, including mismatches and errors.
            rows.counting()
                .counters()
                .add_usage(rows_sql::metering::MeterDelta {
                    r2_class_b_ops: results.len() as u64,
                    ..Default::default()
                });
            let mut mismatch = false;
            for result in results {
                match result {
                    Ok(matched) => mismatch |= !matched,
                    // A transient R2 error takes precedence over a mismatch so
                    // clients retry instead of treating the page as refused.
                    Err(error) => return Some(Err(error)),
                }
            }
            if mismatch {
                return Some(Response::error("upload_unverified", 409));
            }
        }
        let now = rows.request_time();
        // The real-Worker suite needs to move the control head between the
        // check above and the commit below, which in production only happens
        // when another request (a roster change, a lifecycle act) lands while
        // this one awaits R2. Only a Worker started with the test binding
        // honours the query parameter.
        if crate::test_hooks_enabled(&account_do.env) {
            let injected = req.url().ok().and_then(|url| {
                url.query_pairs()
                    .find(|(name, _)| name == "test_move_control_head")
                    .and_then(|(_, value)| hex_to_array::<32>(&value))
            });
            if let Some(head) = injected {
                if let Err(error) = apply_effects(
                    rows,
                    account_do,
                    vec![rows_sql::Effect::SetControlHead(head)],
                )
                .await
                {
                    return Some(crate::internal_error(&path, &error));
                }
            }
        }
        // One storage transaction; a failed commit is reported as a failure,
        // never as the reply the work computed before the commit. The control
        // head is checked again inside it: the check above ran before the
        // awaited R2 reads, and a head that moved meanwhile (a roster change or
        // a lifecycle act) must refuse this publish rather than commit it
        // against a roster it no longer matches. The refusal is the same typed
        // `control_head_mismatch` a client already recovers from by syncing.
        let phases = Arc::clone(&rows.counting().counters().phases);
        let apply_before = phases.apply_ms.load(Ordering::SeqCst);
        let transaction_started = rows_sql::wall_clock_ms();
        let ceiling_account = path
            .trim_matches('/')
            .split('/')
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let reserve_bytes = match &request {
            rows_sql::PublishRequest::Reserve { bytes, .. } => *bytes,
            _ => 0,
        };
        let result = account_do
            .in_ownership_transaction(rows, move |publish_rows| {
                require_enrolled(&*publish_rows, &authenticated_device)?;
                if publish_rows.registers()?.purging {
                    return Err(rows_sql::RowsError::Conflict("purge_in_progress".into()));
                }
                if publish_rows.control_head()? != expected_head {
                    return Err(rows_sql::RowsError::Conflict(
                        "control_head_mismatch".into(),
                    ));
                }
                // A refusal that aborted a staged publication comes back as
                // `Ok(Err(_))`: its abort batch must commit with this
                // transaction, so it leaves the closure as success and is
                // turned back into the refusal only after the commit.
                let receipt_expiry = match &request {
                    rows_sql::PublishRequest::ClaimBatch { pub_id, .. } => Some(
                        publish_rows
                            .reservation(pub_id)?
                            .ok_or_else(|| rows_sql::RowsError::NotFound("reservation".into()))?
                            .expires_at,
                    ),
                    _ => None,
                };
                let reply = match rows_sql::process_publish_outcome(publish_rows, request, now)
                    .map_err(|error| {
                        rows_sql::note_storage_ceiling(
                            &*publish_rows,
                            &ceiling_account,
                            reserve_bytes,
                            error,
                        )
                    })? {
                    Ok(reply) => reply,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if let Some(expiry) = receipt_expiry {
                    publish_rows.refuse_receipt_while_purging()?;
                    publish_rows.record_receipt_deadline(expiry)?;
                }
                if let rows_sql::PublishReply::Claimed { uploads, .. } = &reply {
                    // Buffered in the claim's own transaction: a batch that
                    // commits is counted exactly once, and a replay of it
                    // creates no new upload claims.
                    rows_sql::usage_rows::record_counts(
                        publish_rows,
                        rows_sql::metering::MeterDelta::for_uploads(*uploads),
                        now,
                    )?;
                }
                Ok(Ok(reply))
            })
            .await
            .and_then(|outcome| outcome);
        timing.transaction_ms = rows_sql::wall_clock_ms().saturating_sub(transaction_started);
        timing.apply_ms = phases
            .apply_ms
            .load(Ordering::SeqCst)
            .saturating_sub(apply_before);
        return Some(match result {
            Ok(reply) => {
                let account = path.trim_matches('/').split('/').nth(1).unwrap_or_default();
                let Some(account_id) = hex_to_array::<16>(account) else {
                    return Some(Response::error("malformed account id", 400));
                };
                // The account object attaches the timing once its own
                // bookkeeping after this route has run, so that is counted too.
                if let Some(route_reply) = head_cas_route_reply(&reply) {
                    phases.stash_publish(rows_sql::PendingPublishTiming {
                        reply: route_reply,
                        timing,
                        answered_at_ms: rows_sql::wall_clock_ms(),
                    });
                }
                publish_response(
                    rows,
                    account_do,
                    account_id,
                    receipt_request.as_ref(),
                    reply,
                )
            }
            Err(
                error @ (rows_sql::RowsError::CapacityExceeded { .. }
                | rows_sql::RowsError::InvalidInput(_)),
            ) => Response::error(error.to_string(), 400),
            Err(rows_sql::RowsError::NotFound(message)) => crate::typed_error(404, &message),
            Err(rows_sql::RowsError::Conflict(message)) => crate::typed_error(409, &message),
            Err(rows_sql::RowsError::SessionUnionForeignObject { object_id }) => Response::from_json(
                &serde_json::json!({"code":"session_union_foreign_object", "object_id":hex(&object_id)}),
            ).map(|response| response.with_status(409)),
            Err(rows_sql::RowsError::SessionClaimSeqConflict { watermark }) => Response::from_json(
                &serde_json::json!({"code": "claim_seq_conflict", "watermark": watermark}),
            )
            .map(|response| response.with_status(409)),
            Err(rows_sql::RowsError::Unimplemented(method)) => {
                crate::internal_error("publish", &format!("row read is not routed: {method}"))
            }
            Err(rows_sql::RowsError::Storage(message)) => {
                crate::internal_error("publish", &message)
            }
        });
    }
    if req.method() != Method::Get || !path.ends_with("/state") {
        return None;
    }
    let registers = match rows.registers() {
        Ok(registers) => registers,
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let roster = match rows.roster() {
        Ok(roster) => roster,
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let calling_device = req
        .headers()
        .get(crate::DEVICE_PSEUDONYM_HEADER)
        .ok()
        .flatten()
        .and_then(|value| hex_to_array::<16>(&value));
    let calling_head = match calling_device {
        Some(device) => match publication_head_for_state(rows, device) {
            Ok(head) => head.map(|head| {
                serde_json::json!({
                    "device": hex(&head.device),
                    "rank": head.rank,
                    "manifest_id": hex(&head.manifest_id),
                    "head_hash": hex(&head.head_hash),
                })
            }),
            Err(error) => {
                return Some(
                    crate::internal_error_details(&path, &error).and_then(|mut body| {
                        body["code"] = serde_json::json!("unavailable");
                        Response::from_json(&body).map(|reply| reply.with_status(500))
                    }),
                );
            }
        },
        None => None,
    };
    let state_counts = match rows.read_state_counts() {
        Ok(Some(counts)) => counts,
        Ok(None) => return Some(Response::error("state_counts_unavailable", 500)),
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let reclamation_tasks = match rows_sql::reclamation_tasks::task_summary(rows) {
        Ok(tasks) => tasks,
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let usage = match rows_sql::usage_rows::usage_summary(rows) {
        Ok(usage) => usage,
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let control_head = rows
        .control_head()
        .map(|head| hex(&head))
        .unwrap_or_default();
    let session_reseed_unacked = rows.session_reseed_unacked().unwrap_or(true);
    let reseed_pending = match rows.reseed_pending() {
        Ok(devices) => devices.iter().map(|device| hex(device)).collect::<Vec<_>>(),
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let (sweep_halted, v3) = match crate::v3::sweep::state_fields(rows) {
        Ok(fields) => fields,
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let payload = serde_json::json!({
        "account_generation": registers.account_generation,
        "used_bytes": registers.used_bytes,
        "quota_bytes": registers.quota_bytes,
        "current_rank": registers.current_rank,
        "purging": registers.purging,
        "retention_keep_generations": registers.retention_keep_generations,
        "sweep_halted": sweep_halted,
        "v3": v3,
        "retention_keep_days": registers.retention_keep_days,
        "control_head": control_head,
        "roster": roster.devices.iter().map(|device| hex(device)).collect::<Vec<_>>(),
        "calling_device_head": calling_head,
        "session_reseed_unacked": session_reseed_unacked,
        // The devices that must still confirm the latest reseed.
        "reseed_pending": reseed_pending,
        "pending_deletion": state_counts["pending_deletion"],
        // Per-state object count and bytes from maintained counters: the
        // reclamation backlog an operator watches drain.
        "object_states": state_counts["object_states"],
        "refunded_uploads": state_counts["refunded_uploads"],
        "reclamation_tasks": reclamation_tasks,
        // The usage buffer: facts waiting for the ledger, facts it refused
        // (flagged, kept for inspection), and the hour before which the
        // ledger holds every fact.
        "usage": usage,
        "migration_pending_count": state_counts["migration_pending_count"],
    });
    Some(Response::from_json(&payload))
}

/// A v3 publication updates the account's v3 head, not the legacy head row.
/// Read back that same head so a lost commit reply can be classified safely.
fn publication_head_for_state<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    device: [u8; 16],
) -> engram_core::cloud::rows::R<Option<engram_core::cloud::rows::HeadRow>> {
    use engram_core::cloud::rows::{HeadRow, RowsError};
    use engram_core::cloud::v3::store::Store;
    if !crate::v3::retention::ready(rows)? {
        return rows.head(&device);
    }
    let store = crate::v3::store::SqlStore::existing(rows);
    let Some(manifest_id) = store
        .head(device)
        .map_err(|e| RowsError::Storage(e.code().into()))?
    else {
        return Ok(None);
    };
    #[derive(serde::Deserialize)]
    struct Head {
        rank: u64,
        #[serde(with = "serde_bytes")]
        head_hash: Vec<u8>,
    }
    let heads = rows.counting().query_typed::<Head>(
        "SELECT rank,head_hash FROM v3_generations WHERE device=? AND manifest_id=? ORDER BY rank DESC LIMIT 1",
        &[rows_sql::SqlParam::Blob(device.to_vec()), rows_sql::SqlParam::Blob(manifest_id.to_vec())],
    ).map_err(RowsError::Storage)?;
    let head = heads
        .first()
        .ok_or_else(|| RowsError::Storage("v3 head generation missing".into()))?;
    Ok(Some(HeadRow {
        device,
        rank: head.rank,
        manifest_id,
        head_hash: head
            .head_hash
            .clone()
            .try_into()
            .map_err(|_| RowsError::Storage("v3 head hash malformed".into()))?,
    }))
}

#[cfg(test)]
mod state_head_tests {
    use super::publication_head_for_state;
    use crate::rows_sql::{
        CountingSql, InstanceGauge, RequestCounters, SqlBackend, SqlParam, SqlRows,
    };
    use std::sync::Arc;

    struct ReadOnlyBackend {
        missing_head_table: bool,
    }

    impl SqlBackend for ReadOnlyBackend {
        fn execute(&self, _: &str, _: &[SqlParam]) -> std::result::Result<u64, String> {
            Err("the state head projection must not execute writes or DDL".into())
        }

        fn query_rows(
            &self,
            sql: &str,
            _: &[SqlParam],
        ) -> std::result::Result<Vec<Vec<u8>>, String> {
            let value = if sql == "SELECT v3_ready FROM v2_registers WHERE id=1" {
                serde_json::json!({"v3_ready":1})
            } else if sql.starts_with("SELECT head FROM v3_floors") {
                if self.missing_head_table {
                    return Err("no such table: v3_floors".into());
                }
                serde_json::json!({"head":vec![5u8;16]})
            } else if sql.starts_with("SELECT rank,head_hash FROM v3_generations") {
                serde_json::json!({"rank":7,"head_hash":vec![6u8;32]})
            } else {
                return Err(format!("unexpected state query: {sql}"));
            };
            Ok(vec![serde_json::to_vec(&value).unwrap()])
        }

        fn query_typed<T: for<'de> serde::Deserialize<'de>>(
            &self,
            sql: &str,
            params: &[SqlParam],
        ) -> std::result::Result<(Vec<T>, usize), String> {
            let raw = self.query_rows(sql, params)?;
            let count = raw.len();
            let rows = raw
                .iter()
                .map(|r| serde_json::from_slice(r).map_err(|e| e.to_string()))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok((rows, count))
        }
    }

    #[test]
    fn v3_state_head_projection_has_zero_writes_and_never_prepares_schema() {
        for missing_head_table in [false, true] {
            let rows = SqlRows::new(CountingSql::new(
                Arc::new(ReadOnlyBackend { missing_head_table }),
                RequestCounters::new(Arc::new(InstanceGauge::new("state-head".into()))),
            ));
            let result = publication_head_for_state(&rows, [4; 16]);
            if missing_head_table {
                assert!(
                    result.is_err(),
                    "missing v3 tables must not fall back or be repaired by a read"
                );
            } else {
                let head = result.unwrap().unwrap();
                assert_eq!(head.manifest_id, [5; 16]);
                assert_eq!(head.head_hash, [6; 32]);
                assert_eq!(head.rank, 7);
            }
            assert_eq!(rows.counting().counters().snapshot().rows_written, 0);
        }
    }
}

async fn dispatch_v3<B: rows_sql::SqlBackend + 'static>(
    route: crate::v3::routes::Route,
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    use crate::v3::{self, routes::Route};
    let ready = match v3::retention::ready(rows) {
        Ok(ready) => ready,
        Err(error) => return crate::internal_error("v3 readiness", &error),
    };
    if let Some(code) = v3::routes::readiness_refusal(route, ready) {
        return crate::typed_error(409, code);
    }
    match route {
        Route::ObjectPut => v3::publish::handle(route, req, rows, account_do).await,
        Route::Reserve
        | Route::ClaimBatch
        | Route::CommitBegin
        | Route::CommitPage
        | Route::Commit
        | Route::JournalAppend => v3::publish::handle(route, req, rows, account_do).await,
        Route::PinSet | Route::PinRenew | Route::PinRelease | Route::Generations => {
            v3::retention::handle(route, req, rows, account_do).await
        }
        Route::DeviceLease
        | Route::DeviceLeaseRenew
        | Route::ContainerBind
        | Route::ContainerRelease
        | Route::ContainerTake
        | Route::ContainerRead => v3::leases::handle(route, req, rows, account_do).await,
        Route::SessionClaimBatch
        | Route::SessionCas
        | Route::IndexDeclare
        | Route::IndexChunk
        | Route::IndexFinalize
        | Route::CutHandoff
        | Route::CutTakeover => v3::sessions::handle(route, req, rows, account_do).await,
        Route::ReleaseEntryFloors | Route::RetentionPolicySet | Route::BackupWipe => {
            lifecycle_routes::dispatch(req, rows, account_do)
                .await
                .unwrap_or_else(|| crate::typed_error(400, "lifecycle_record_expected"))
        }
    }
}

#[cfg(test)]
mod fold_cache_tests {
    use super::*;
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
    #[test]
    fn changed_chain_or_generation_never_reuses_a_cached_fold() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let device = [1; 16];
        let genesis = sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: [2; 16],
                keyset_id: [3; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: [4; 32],
                bmk_commitment: [5; 32],
                wrapper_locator: [6; 32],
                ts: 1,
            },
        );
        let mut rows = rows_sql::MemRows::new();
        rows.apply(&[
            rows_sql::Effect::InsertChain(rows_sql::ChainRow {
                seq: 0,
                wire: record_to_bytes(&genesis),
            }),
            rows_sql::Effect::SetControlHead(record_hash(&genesis)),
        ])
        .unwrap();
        let cache = VerifiedFoldCache::default();
        assert!(!cache.load(&rows).unwrap().1);
        assert!(cache.load(&rows).unwrap().1);
        let other = ed25519_dalek::SigningKey::from_bytes(&[10; 32]);
        let append = sign_record(
            record_hash(&genesis),
            1,
            &key,
            RecordBody::RosterAdd {
                new_pubkey: other.verifying_key().to_bytes(),
                device_pseudonym: [7; 16],
                ts: 2,
            },
        );
        rows.apply(&[
            rows_sql::Effect::InsertChain(rows_sql::ChainRow {
                seq: 1,
                wire: record_to_bytes(&append),
            }),
            rows_sql::Effect::SetControlHead(record_hash(&append)),
        ])
        .unwrap();
        let (loaded, hit) = cache.load(&rows).unwrap();
        assert!(!hit, "a head that moved elsewhere must be reverified");
        assert_eq!(
            loaded.state(),
            &engram_core::control::verify_chain(&[genesis, append]).unwrap()
        );
        let mut registers = rows.registers().unwrap();
        registers.account_generation += 1;
        rows.apply(&[rows_sql::Effect::UpdateRegisters(registers)])
            .unwrap();
        assert!(
            !cache.load(&rows).unwrap().1,
            "generation changes invalidate the cache even at the same head"
        );
    }
}
