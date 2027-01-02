//! Cloud Plane v2 route surface behind the `EngramAccountDo::fetch` hook.
//!
//! This file is the seam between the rows-and-trait slice (which constructs
//! the counting `SqlRows` handle once per request and calls `dispatch`) and
//! the route slices that land behind it. State rows are read through the
//! wrapper; the raw SQL handle is passed only for one-time schema preparation.
//! `super` is `account_do`, which mounts this file with `#[path]`.

use super::*;
use engram_core::control::{ChainError, ControlRecord, RecordBody, RosterFold, RosterState};
use rows_sql::AccountRows;
use std::collections::BTreeSet;
use worker::{Method, Request, Response, Result};

const CONTROL_CHAIN_RESERVE: usize = 8;
const CONTROL_CHAIN_FULL: &str = "control_chain_full";

#[derive(Clone, Default)]
struct VerifiedControlFold {
    roster: RosterFold,
    pending_rotations: BTreeSet<[u8; 32]>,
    pending_rekeys: BTreeSet<[u8; 32]>,
}

impl VerifiedControlFold {
    fn state(&self) -> &RosterState {
        self.roster.state()
    }

    fn track_pending(&mut self, record: &ControlRecord) {
        match record.body {
            RecordBody::RosterRevoke { revoked_pubkey, .. } => {
                self.pending_rotations.insert(record.signer_pubkey);
                self.pending_rekeys.remove(&revoked_pubkey);
            }
            RecordBody::KeyRotate { .. } => {
                self.pending_rotations.remove(&record.signer_pubkey);
            }
            RecordBody::RecoveryReset {
                new_device_pubkey, ..
            } => {
                self.pending_rekeys.insert(new_device_pubkey);
            }
            RecordBody::RosterRekey { old_pubkey, .. } => {
                self.pending_rekeys.remove(&old_pubkey);
            }
            _ => {}
        }
    }

    fn push_new(&mut self, record: &ControlRecord) -> std::result::Result<(), ChainError> {
        self.roster.push_new(record)?;
        self.track_pending(record);
        Ok(())
    }

    // Call after checking the parent and sequence: the next sequence equals
    // the number of records already committed (genesis is sequence zero).
    fn has_room_for(&self, record: &ControlRecord) -> bool {
        let capacity = rows_sql::CONTROL_CHAIN_CAPACITY as u64;
        if record.seq >= capacity {
            return false;
        }
        let last_slot = record.seq == capacity - 1;
        // A reset appends a bootstrap key. Leave its confirmation a slot even
        // if another device still has a revoke to finish rotating for.
        if last_slot && !self.pending_rekeys.is_empty() {
            return matches!(record.body, RecordBody::RosterRekey { old_pubkey, .. }
                if self.pending_rekeys.contains(&old_pubkey));
        }
        record.seq < capacity - CONTROL_CHAIN_RESERVE as u64
            || match record.body {
                RecordBody::RecoveryReset { .. } => !last_slot,
                RecordBody::RosterRekey { .. } => true,
                RecordBody::KeyRotate { .. } => {
                    self.state().devices.contains_key(&record.signer_pubkey)
                        && self.pending_rotations.contains(&record.signer_pubkey)
                }
                _ => false,
            }
    }
}

#[derive(Default)]
pub(super) struct VerifiedFoldCache(std::cell::RefCell<Option<(u64, VerifiedControlFold)>>);
impl VerifiedFoldCache {
    fn load(&self, rows: &impl rows_sql::AccountRows) -> rows_sql::R<(VerifiedControlFold, bool)> {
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
        let mut fold = VerifiedControlFold::default();
        for record in rows_sql::stored_control_chain(rows)? {
            fold.roster.push(&record).map_err(|_| {
                rows_sql::RowsError::InvalidInput("stored_control_chain_invalid".into())
            })?;
            fold.track_pending(&record);
        }
        if fold.state().head != head {
            return Err(rows_sql::RowsError::InvalidInput(
                "stored_control_head_mismatch".into(),
            ));
        }
        self.remember(generation, fold.clone());
        Ok((fold, false))
    }
    fn remember(&self, generation: u64, fold: VerifiedControlFold) {
        // A speculative append is safe: a failed transaction leaves a different
        // durable head, so no subsequent request can hit this cache entry.
        *self.0.borrow_mut() = Some((generation, fold));
    }
}

fn verified_fold(
    rows: &impl rows_sql::AccountRows,
    cache: Option<&VerifiedFoldCache>,
) -> rows_sql::R<VerifiedControlFold> {
    match cache {
        Some(cache) => cache.load(rows).map(|(fold, _)| fold),
        None => VerifiedFoldCache::default()
            .load(rows)
            .map(|(fold, _)| fold),
    }
}

/// The computers on the account's signed list, and what else its records say.
pub(super) fn verified_roster(rows: &impl rows_sql::AccountRows) -> rows_sql::R<RosterState> {
    verified_fold(rows, None).map(|fold| fold.state().clone())
}

fn require_enrolled(rows: &impl rows_sql::AccountRows, device: &[u8; 16]) -> rows_sql::R<()> {
    if rows.device_enrolled(device)? {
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

#[path = "auth_routes.rs"]
mod auth_routes;
#[path = "lifecycle_routes.rs"]
mod lifecycle_routes;
#[path = "purge_routes.rs"]
mod purge_routes;
#[path = "read_routes.rs"]
pub(crate) mod read_routes;
#[path = "recovery_routes.rs"]
mod recovery_routes;
#[path = "restore_preview_reads.rs"]
pub(super) mod restore_preview_reads;
#[path = "restore_routes.rs"]
pub(crate) mod restore_routes;
#[path = "roster_routes.rs"]
mod roster_routes;
#[path = "sync_routes.rs"]
mod sync_routes;
#[path = "wrapper_row_routes.rs"]
mod wrapper_row_routes;

/// Record the nonce a sealed sync consumed, admitted while a backup wipe runs.
/// A device must be able to learn its head during a wipe that outlives its token.
async fn record_nonce_during_wipe<B: rows_sql::SqlBackend + 'static>(
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
    nonce: [u8; 24],
    seen_at: u64,
) -> std::result::Result<(), rows_sql::RowsError> {
    account_do
        .in_wipe_admitted_transaction(rows, move |write_rows| {
            record_nonce(write_rows, nonce, seen_at)
        })
        .await
}

fn record_nonce<B: rows_sql::SqlBackend>(
    rows: &mut rows_sql::SqlRows<B>,
    nonce: [u8; 24],
    seen_at: u64,
) -> rows_sql::R<()> {
    rows.prune_nonces(seen_at)?;
    rows.apply(&[rows_sql::Effect::RecordNonce { nonce, seen_at }])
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
    if restore_preview_reads::is_preview(req) {
        return Some(named(
            "restore preview",
            restore_preview_reads::dispatch(req, rows, account_do),
        ));
    }
    if let Err(error) = rows.prepare_publish_schema() {
        return Some(crate::internal_error(&path, &error));
    }
    if req.method() == Method::Post && path.ends_with("/meter") {
        return Some(record_edge_meter(req, rows, account_do).await);
    }
    // The edge sets this header only from a verified worker token. A device
    // the roster no longer lists keeps its token until the token expires, so
    // membership is checked on every request that carries it, reads included.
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
    #[cfg(feature = "test-hooks")]
    if let Some(response) = crate::v3::hooks::dispatch(req, rows, account_do).await {
        return Some(response);
    }
    match crate::v3::request_route(req).await {
        Ok((crate::v3::RouteProbe::Matched(route), body)) => {
            return Some(dispatch_v3(route, body, req, rows, account_do).await)
        }
        Ok((crate::v3::RouteProbe::NotV3, _)) => {}
        Ok((crate::v3::RouteProbe::InvalidRequest, _)) => {
            return Some(crate::typed_error(400, "invalid_request"))
        }
        Err(error) => return Some(Err(error)),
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
    if let Some(response) = purge_routes::dispatch(req, rows, account_do).await {
        return Some(named("purge", response));
    }
    if let Some(response) = wrapper_row_routes::dispatch(req, rows, account_do).await {
        return Some(named("wrapper_row", response));
    }
    if let Some(response) = read_routes::dispatch(req, rows) {
        return Some(named("read", response));
    }
    if req.method() != Method::Get || !path.ends_with("/state") {
        return None;
    }
    let registers = match rows.registers() {
        Ok(registers) => registers,
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let Some(account_id) = path.split('/').nth(2).and_then(hex_to_array::<16>) else {
        return Some(crate::typed_error(400, "bad_account_id"));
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
        Some(device) => match publication_head_for_state(rows, device, registers.v3_ready) {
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
    // Daemons wait for every active computer to read RecoveryRenew before they
    // offer to move backup recovery to the vault's recovery key, and to read
    // RecoveryLock before one is added. Older daemons ignore these members.
    let [recovery_renew_readers_pending, recovery_lock_readers_pending] = match rows
        .devices_below_control_readers([
            rows_sql::control_reader::RECOVERY_RENEW_CONTROL_READER,
            rows_sql::control_reader::RECOVERY_LOCK_CONTROL_READER,
        ]) {
        Ok(pending) => {
            pending.map(|devices| devices.iter().map(|device| hex(device)).collect::<Vec<_>>())
        }
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let (sweep_halted, v3, state_counts, backup_wipe_draining) =
        match crate::v3::sweep::state_fields(rows) {
            Ok(fields) => fields,
            Err(error) => return Some(crate::internal_error(&path, &error)),
        };
    let signin_codes = match rows.oldest_nonce_seen_at() {
        Ok(oldest) => oldest.map(|seen_at| {
            serde_json::json!({
                "oldest_seen_at": seen_at,
                "expiry_window_ms": rows_sql::NONCE_EXPIRY_WINDOW_MS,
            })
        }),
        Err(error) => return Some(crate::internal_error(&path, &error)),
    };
    let mut payload = serde_json::json!({
        "account_generation": registers.account_generation,
        "used_bytes": registers.used_bytes,
        "quota_bytes": registers.quota_bytes,
        "max_quota_bytes": crate::account_limits::account_limit(&account_do.env, account_id),
        "current_rank": registers.current_rank,
        "purging": registers.purging,
        "retention_keep_generations": registers.retention_keep_generations,
        "sweep_halted": sweep_halted,
        "v3": v3,
        // Set while a repeat backup wipe waits for pre-wipe upload receipts
        // to expire; `v3` stays null until then.
        "backup_wipe_draining": backup_wipe_draining.map(|ready_at_ms| serde_json::json!({"ready_at_ms": ready_at_ms})),
        "retention_keep_days": registers.retention_keep_days,
        "control_head": control_head,
        "roster": roster.devices.iter().map(|device| hex(device)).collect::<Vec<_>>(),
        "calling_device_head": calling_head,
        "session_reseed_unacked": session_reseed_unacked,
        // The devices that must still confirm the latest reseed.
        "reseed_pending": reseed_pending,
        // Active computers that have not reported a control reader able to
        // decode RecoveryRenew, including unbound or unreported ones.
        "recovery_renew_readers_pending": recovery_renew_readers_pending,
        // An empty list means no computer blocks RecoveryLock; older Workers omit it.
        "recovery_lock_readers_pending": recovery_lock_readers_pending,
        "pending_deletion": state_counts["pending_deletion"],
        // Per-state object count and bytes from maintained counters: the
        // reclamation backlog an operator watches drain.
        "object_states": state_counts["object_states"],
        "refunded_uploads": state_counts["refunded_uploads"],
        "reclamation_tasks": {},
        "signin_codes": signin_codes,
        // The usage buffer: facts waiting for the ledger, facts it refused
        // (flagged, kept for inspection), and the hour before which the
        // ledger holds every fact.
        "usage": usage,
        "migration_pending_count": state_counts["migration_pending_count"],
    });
    if crate::credit::enabled(&account_do.env) {
        match crate::credit::status(rows) {
            Ok(Some(credit)) => payload["credit"] = credit,
            Ok(None) => {}
            Err(error) => return Some(crate::internal_error(&path, &error)),
        }
    }
    Some(Response::from_json(&payload))
}

/// A v3 publication updates the account's v3 head, not the legacy head row.
/// Read back that same head so a lost commit reply can be classified safely.
fn publication_head_for_state<B: rows_sql::SqlBackend>(
    rows: &rows_sql::SqlRows<B>,
    device: [u8; 16],
    v3_ready: bool,
) -> engram_core::cloud::rows::R<Option<engram_core::cloud::rows::HeadRow>> {
    use engram_core::cloud::rows::{HeadRow, RowsError};
    use engram_core::cloud::v3::store::Store;
    if !v3_ready {
        return Ok(None);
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
            let value = if sql.starts_with("SELECT head FROM v3_floors") {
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
            let result = publication_head_for_state(&rows, [4; 16], true);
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
                assert_eq!(rows.counting().counters().snapshot().rows_read, 2);
            }
            assert_eq!(rows.counting().counters().snapshot().rows_written, 0);
        }
    }
}

async fn dispatch_v3<B: rows_sql::SqlBackend + 'static>(
    route: crate::v3::routes::Route,
    session_body: Option<serde_json::Value>,
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    use crate::v3::{self, routes::Route};
    if !v3::readiness_deferred(route) {
        let ready = match v3::retention::ready(rows) {
            Ok(ready) => ready,
            Err(error) => return crate::internal_error("v3 readiness", &error),
        };
        if let Some(code) = v3::routes::readiness_refusal(route, ready) {
            return v3::not_ready_reply(rows, code);
        }
    }
    match route {
        Route::ObjectPut => v3::publish::handle(route, req, rows, account_do).await,
        Route::Reserve
        | Route::ClaimBatch
        | Route::CommitBegin
        | Route::CommitPage
        | Route::Commit
        | Route::JournalAppend => v3::publish::handle(route, req, rows, account_do).await,
        Route::JournalClaim | Route::TailAppend => {
            v3::journals::handle(route, session_body, req, rows, account_do).await
        }
        Route::PinSet | Route::PinRenew | Route::PinRelease | Route::Generations => {
            v3::retention::handle(route, req, rows, account_do).await
        }
        Route::DeviceLease
        | Route::DeviceLeaseRenew
        | Route::DeviceLeaseRelease
        | Route::ContainerBind
        | Route::ContainerRelease
        | Route::ContainerRemove
        | Route::ContainerReplace
        | Route::ContainerReplaced
        | Route::ContainerDiscard
        | Route::ContainerTake
        | Route::ContainerRead => {
            v3::leases::handle(route, session_body, req, rows, account_do).await
        }
        Route::SessionClaimBatch
        | Route::SessionCas
        | Route::IndexDeclare
        | Route::IndexChunk
        | Route::IndexFinalize
        | Route::CutHandoff
        | Route::CutTakeover => {
            v3::sessions::handle(route, session_body, req, rows, account_do).await
        }
        Route::ReleaseEntryFloors
        | Route::RetentionPolicySet
        | Route::DeleteGenerations
        | Route::BackupWipe => lifecycle_routes::dispatch(req, rows, account_do)
            .await
            .unwrap_or_else(|| crate::typed_error(400, "lifecycle_record_expected")),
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
