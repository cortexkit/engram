//! Backup-only erasure. The checkpoint and each SQL page commit together;
//! an R2 page is safe to repeat before advancing its durable cursor.
use crate::account_do::{
    rows_sql::{AccountRows, Effect, RowsError, SqlBackend, SqlParam, SqlRows, R},
    EngramAccountDo,
};
use serde::{Deserialize, Serialize};
use worker::{Error, Response, Result};

use super::wipe_limits::DELETE_PAGE;

const PAGE: usize = 256;
pub(crate) const BACKUP_TABLES: &[&str] = &[
    "v2_objects",
    "v2_object_totals",
    "v2_pending",
    "v2_reservation_holds",
    "v2_retired",
    "v2_reservations",
    "v2_heads",
    "v2_staged_settlements",
    "v2_publication_pages",
    "v2_generations",
    "v2_generation_entries",
    "v2_floor_releases",
    "v2_support",
    "v2_entry_support",
    "v2_deletes",
    "v2_refunded_objects",
    "v2_reclamation_meta",
    "v2_pending_revokes",
    "v2_session_roots",
    "v2_session_watermarks",
    "v2_session_objects",
    "v2_session_hold_sets",
    "v2_session_hold_roots",
    "v2_session_max_settled_seq",
    "v2_index_registrations",
    "v2_index_members",
    "v2_index_declaration_times",
    "v2_session_claim_expiry_sweep",
    "v2_session_candidate_generations",
    "v2_session_attested_seq",
];
// Keep the former move manifest and abort table's slot so wipe checkpoints retain their index.
const EMPTIED: &[&str] = &["v2_journal", "v2_pins", "v2_cut_receipts"];

// Wipe checkpoints store a table index. Keep the original sorted order as
// its prefix and append new tables so an interrupted wipe keeps its place.
const V3_WIPE_ORDER: &[&str] = &[
    "v3_abandoned",
    "v3_candidates",
    "v3_claim_batches",
    "v3_containers",
    "v3_deletion_batches",
    "v3_device_leases",
    "v3_floors",
    "v3_generations",
    "v3_index_sets",
    "v3_open_batches",
    "v3_pin_events",
    "v3_reservations",
    "v3_session_headers",
    "v3_session_index_chunks",
    "v3_session_indexes",
    "v3_set_chunks",
    "v3_staging",
    "v3_sweep",
    "v3_uncharged",
    "v3_entry_floors",
    "v3_floor_migration",
    "v3_chat_tails",
];
#[cfg(any(test, feature = "test-hooks", target_arch = "wasm32"))]
const ACCOUNT_TABLES: &[&str] = &["v3_device_names", "v3_credit"];
#[cfg(any(test, feature = "test-hooks", target_arch = "wasm32"))]
const PURGE_APPENDED_TABLES: &[&str] = &["v3_chat_tails"];

pub(crate) async fn arm(account: &EngramAccountDo) -> Result<()> {
    let delay = 1i64;
    #[cfg(feature = "test-hooks")]
    let delay = if crate::test_hooks_enabled(&account.env) && account.v3_hooks.borrow().wipe_manual
    {
        86_400_000
    } else {
        delay
    };
    crate::do_rows::storage(&account.state)
        .set_alarm(delay)
        .await
}

/// Read table names from the production DDL, never from a prefix query of the
/// account's schema.
#[cfg(any(test, feature = "test-hooks", target_arch = "wasm32"))]
pub(crate) fn v3_tables() -> Vec<&'static str> {
    let mut tables = super::store::SCHEMA
        .iter()
        .chain(super::sessions::SCHEMA)
        .filter_map(|sql| sql.strip_prefix("CREATE TABLE IF NOT EXISTS "))
        .filter_map(|sql| sql.split_whitespace().next())
        .filter(|table| !ACCOUNT_TABLES.contains(table) && !PURGE_APPENDED_TABLES.contains(table))
        .collect::<Vec<_>>();
    tables.sort_unstable();
    tables.dedup();
    // Purge resumes by table index. Append account metadata without moving
    // the existing tables; a backup-only wipe retains account metadata.
    tables.extend_from_slice(ACCOUNT_TABLES);
    tables.extend_from_slice(PURGE_APPENDED_TABLES);
    tables
}

fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<u64> {
    rows.counting()
        .exec_direct(sql, args)
        .map_err(RowsError::Storage)
}
fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    args: &[SqlParam],
) -> R<Vec<T>> {
    rows.counting()
        .query_typed::<T>(sql, args)
        .map(|rs| rs.into_iter().map(|r| r.into_inner()).collect())
        .map_err(RowsError::Storage)
}
pub(crate) fn active<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    Ok(rows.account_wipe_state()? == Some(true))
}
/// Whether a wipe is deleting backups or still waits for the upload receipts
/// issued before it.
pub(crate) fn unfinished<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    Ok(active(rows)? || draining(rows)?.is_some())
}
pub(crate) fn refuse_write<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    if active(rows)? {
        return Err(RowsError::Conflict("backup_wipe_in_progress".into()));
    }
    Ok(())
}

#[derive(Default, Serialize, Deserialize)]
struct Progress {
    table: usize,
    tasks_done: bool,
    task_cursor: Option<(i64, String)>,
    wrappers_done: bool,
    wrapper_cursor: Option<Vec<u8>>,
    wrapper_bytes: u64,
    r2_cursor: Option<String>,
    r2_done: bool,
    /// The last instant an upload capability issued before the wipe can still
    /// land bytes: the latest issued claim expiry plus the edge upload window,
    /// or a drain deadline inherited from an earlier wipe. Zero when the
    /// account never issued a v3 receipt.
    #[serde(default)]
    upload_deadline: u64,
}

/// The checkpoint kept in `backup_wipe_progress` after the wipe pages finish
/// while pre-wipe receipts can still land bytes. The wipe fence is lifted
/// (`backup_wiping=0`), so account routes work, but
/// `v3_ready` stays 0 until `drain` has removed every late arrival.
#[derive(Default, Serialize, Deserialize)]
struct Drain {
    until: u64,
    cursor: Option<String>,
}

/// Persisted alarm task that wakes the drain at its deadline.
pub(crate) const DRAIN_TASK: i64 = crate::rows_sql::task_kinds::BACKUP_WIPE_DRAIN;

/// Begin in the transaction that appends the verified act or records a
/// confirmed credit deletion.
pub(crate) fn begin_backup_wipe<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    refuse_write(rows)?;
    // Refuse an unclassified task before committing either the act or its
    // fence. Discovering it in the deletion phase would strand a half-wiped
    // account with no route available to repair it.
    #[derive(Deserialize)]
    struct Kind {
        kind: i64,
    }
    for task in query::<_, Kind>(rows, "SELECT DISTINCT kind FROM v2_tasks", &[])? {
        delete_raw_task(task.kind)?;
    }
    // The claim MAC binds only the account and its generation, and edge PUTs
    // never consult the account, so clearing claim rows does not revoke a
    // receipt. Keep the high-water mark even when claim rows are already gone.
    let mut upload_deadline = draining(rows)?.unwrap_or(0);
    if let Some(latest) = super::store::SqlStore::existing(rows)
        .latest_claim_expiry()
        .map_err(|error| crate::rows_sql::RowsError::Storage(error.code().into()))?
    {
        upload_deadline = upload_deadline
            .max(latest.saturating_add(engram_core::cloud::v3::decide::MAX_EDGE_UPLOAD_MS));
    }
    let progress = Progress {
        upload_deadline,
        ..Progress::default()
    };
    exec(
        rows,
        "UPDATE v2_registers SET backup_wiping=1,backup_wipe_progress=?,v3_ready=0 WHERE id=1",
        &[serde_json::to_string(&progress)
            .map_err(|e| RowsError::Storage(e.to_string()))?
            .into()],
    )?;
    Ok(())
}

/// The deadline of a running late-upload drain, if the account is in one.
pub(crate) fn draining<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<u64>> {
    load_drain(rows).map(|drain| drain.map(|d| d.until))
}

fn load_drain<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Drain>> {
    #[derive(Deserialize)]
    struct Checkpoint {
        progress: String,
    }
    let checkpoint = match query::<_, Checkpoint>(
        rows,
        "SELECT backup_wipe_progress AS progress FROM v2_registers WHERE id=1 AND backup_wiping=0 AND v3_ready=0 AND backup_wipe_progress IS NOT NULL",
        &[],
    ) {
        Ok(mut found) => found.pop(),
        // Before the one-time upgrade adds the wipe columns there is no drain.
        Err(RowsError::Storage(error)) if error.contains("no such column") => None,
        Err(error) => return Err(error),
    };
    let Some(checkpoint) = checkpoint else {
        return Ok(None);
    };
    serde_json::from_str(&checkpoint.progress)
        .map(Some)
        .map_err(|e| RowsError::Storage(e.to_string()))
}

pub(crate) fn lifecycle(
    rows: &impl AccountRows,
    _act: &engram_core::control::LifecycleAct,
) -> R<Vec<Effect>> {
    if rows.registers()?.purging {
        return Err(RowsError::Conflict("account_purging".into()));
    }
    // The concrete SQL handler starts the checkpoint with the signed append.
    Ok(Vec::new())
}

// Task kinds below 100 belong to the retired v2 cloud plane. Older Workers
// wrote kinds 0–14 and 20–23; 15–19 and 24–99 were reserved and never
// written. Nothing executes this namespace now except usage drain/seal
// (20/22) and the one-time retired-table cleanups (98 and 99), which are
// kept; every other kind below 100 is safe for the wipe to delete.
const LEGACY_TASK_KINDS: std::ops::RangeInclusive<i64> = 0..=99;

fn delete_raw_task(kind: i64) -> R<bool> {
    use super::{retention, sessions, settlement};
    match kind {
        crate::rows_sql::usage_rows::USAGE_DRAIN_TASK
        | crate::rows_sql::usage_rows::HELD_SEAL_TASK
        // The cleanup must finish before this wipe can rebuild used_bytes.
        | crate::rows_sql::task_kinds::RETIRED_STREAM_CLEANUP
        // The grace period belongs to the account, not its stored backups.
        | crate::rows_sql::task_kinds::CREDIT_EXPIRY
        // A backup wipe keeps the control chain and its first record.
        | crate::rows_sql::task_kinds::BACKUP_STARTED
        // This independent cleanup continues during and after the wipe.
        | crate::rows_sql::task_kinds::RETIRED_AGENT_SYNC_CLEANUP => Ok(false),
        kind if LEGACY_TASK_KINDS.contains(&kind) => Ok(true),
        retention::TASK
        | retention::SWEEP_TASK
        | crate::rows_sql::task_kinds::PIN_SWEEP
        | settlement::EXPIRY_TASK
        | settlement::RESOLUTION_TASK
        | sessions::SESSION_BATCH_EXPIRY
        | sessions::SESSION_INDEX_EXPIRY
        // A new wipe carries the drain deadline in its own checkpoint.
        | DRAIN_TASK => Ok(true),
        _ => Err(RowsError::Conflict(format!(
            "backup_wipe_unknown_task_kind:{kind}"
        ))),
    }
}

fn save<B: SqlBackend>(rows: &SqlRows<B>, progress: &Progress) -> R<()> {
    exec(
        rows,
        "UPDATE v2_registers SET backup_wipe_progress=? WHERE id=1 AND backup_wiping=1",
        &[serde_json::to_string(progress)
            .map_err(|e| RowsError::Storage(e.to_string()))?
            .into()],
    )?;
    Ok(())
}
fn load<B: SqlBackend>(rows: &SqlRows<B>) -> R<Progress> {
    #[derive(Deserialize)]
    struct Checkpoint {
        progress: String,
    }
    let checkpoint = query::<_, Checkpoint>(
        rows,
        "SELECT backup_wipe_progress AS progress FROM v2_registers WHERE id=1 AND backup_wiping=1",
        &[],
    )?
    .pop()
    .ok_or_else(|| RowsError::Storage("backup wipe checkpoint missing".into()))?;
    serde_json::from_str(&checkpoint.progress).map_err(|e| RowsError::Storage(e.to_string()))
}
fn sql_page<B: SqlBackend>(
    rows: &SqlRows<B>,
    p: &mut Progress,
    delete_limit: usize,
) -> R<(bool, usize)> {
    let mut deleted = 0;
    let total = BACKUP_TABLES.len() + EMPTIED.len() + V3_WIPE_ORDER.len();
    if p.table < total {
        let name = if p.table < BACKUP_TABLES.len() {
            BACKUP_TABLES[p.table]
        } else if p.table < BACKUP_TABLES.len() + EMPTIED.len() {
            EMPTIED[p.table - BACKUP_TABLES.len()]
        } else {
            V3_WIPE_ORDER[p.table - BACKUP_TABLES.len() - EMPTIED.len()]
        };
        deleted = crate::rows_sql::purge_rows::empty_page(rows, name, delete_limit)?;
        if deleted != 0 && matches!(name, "v3_reservations" | "v3_claim_batches") {
            // These deletes bypass `SqlStore::apply`, so the page advances
            // the quota-audit sequence itself, once for the whole page.
            exec(rows, crate::v3::store::ADVANCE_AUDIT_SEQUENCE, &[])?;
        }
        if deleted < delete_limit {
            p.table += 1;
        }
        if name == "v3_generations" {
            // With its last backup goes the name of a removed computer. The
            // computers on the list keep theirs.
            rows.remove_unused_device_names()?;
        }
    } else if !p.tasks_done {
        #[derive(Deserialize)]
        struct Task {
            kind: i64,
            task_key: String,
        }
        let (predicate, args) = match &p.task_cursor {
            Some((kind, key)) => (
                "WHERE (kind,task_key)>(?,?)",
                vec![(*kind).into(), key.clone().into()],
            ),
            None => ("", vec![]),
        };
        let tasks = query::<_, Task>(
            rows,
            &format!(
                "SELECT kind,task_key FROM v2_tasks {predicate} ORDER BY kind,task_key LIMIT 256"
            ),
            &args,
        )?;
        for task in &tasks {
            let malformed_cleanup = matches!(
                task.kind,
                crate::rows_sql::task_kinds::RETIRED_STREAM_CLEANUP
                    | crate::rows_sql::task_kinds::RETIRED_AGENT_SYNC_CLEANUP
            ) && !task.task_key.is_empty();
            // Only the empty-key cleanup rows are recovery checkpoints.
            if delete_raw_task(task.kind)? || malformed_cleanup {
                exec(
                    rows,
                    "DELETE FROM v2_tasks WHERE kind=? AND task_key=?",
                    &[task.kind.into(), task.task_key.clone().into()],
                )?;
                deleted += 1;
            }
        }
        p.tasks_done = tasks.len() < PAGE;
        if let Some(task) = tasks.last() {
            p.task_cursor = Some((task.kind, task.task_key.clone()));
        }
    } else if !p.wrappers_done {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(with = "serde_bytes")]
            locator: Vec<u8>,
            wire_len: u64,
        }
        let (predicate, args) = match &p.wrapper_cursor {
            Some(locator) => ("WHERE locator>?", vec![locator.clone().into()]),
            None => ("", vec![]),
        };
        let page = query::<_, Wrapper>(
            rows,
            &format!(
                "SELECT locator,wire_len FROM v2_wrappers {predicate} ORDER BY locator LIMIT 256"
            ),
            &args,
        )?;
        for row in &page {
            p.wrapper_bytes = p
                .wrapper_bytes
                .checked_add(row.wire_len)
                .ok_or_else(|| RowsError::Storage("wrapper bytes overflow".into()))?;
        }
        p.wrappers_done = page.len() < PAGE;
        if let Some(row) = page.last() {
            p.wrapper_cursor = Some(row.locator.clone());
        }
    } else {
        return Ok((true, 0));
    }
    save(rows, p)?;
    Ok((false, deleted))
}

/// The upload meter takes its previous mark from the register at the start of
/// each transaction, so resetting uploaded_bytes here also resets that mark.
/// Usage history is deliberately not rewritten by a backup-only wipe.
///
/// While a pre-wipe receipt can still land bytes, readiness waits: the account
/// enters the drain instead, and `drain` sets `v3_ready` after removing every
/// late arrival. A late object has no charge record, so letting the sweep
/// find it would subtract bytes these zeroed registers never held.
/// An account created before v3 may never have had v3 tables: the wipe
/// skips absent tables, and only v3 routes create them. Readers that bind to
/// existing tables (the `/state` head readback) would then fail on the first
/// read after the account turns ready, so create them in the same
/// transaction that sets `v3_ready`.
fn create_v3_schema<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    for ddl in super::store::SCHEMA
        .iter()
        .chain(super::sessions::SCHEMA)
        .filter(|&&ddl| ddl != crate::rows_sql::DEVICE_NAMES_SCHEMA)
    {
        // Device names are account metadata, not part of the backup schema.
        exec(rows, ddl, &[])?;
    }
    Ok(())
}

fn finish_backup_wipe<B: SqlBackend>(rows: &SqlRows<B>, p: &Progress, now: u64) -> R<()> {
    let used = p.wrapper_bytes;
    let drain = (p.upload_deadline > now)
        .then(|| {
            serde_json::to_string(&Drain {
                until: p.upload_deadline,
                cursor: None,
            })
        })
        .transpose()
        .map_err(|e| RowsError::Storage(e.to_string()))?;
    if drain.is_none() {
        create_v3_schema(rows)?;
    }
    exec(rows, "UPDATE v2_registers SET used_bytes=?,wrapper_bytes=?,current_rank=0,unspent_allotment=0,claimed_bytes=0,claimed_objects=0,pending_claim_bytes=0,pending_claim_objects=0,abandoned_kept_bytes=0,abandoned_kept_objects=0,deleting_bytes=0,deleting_objects=0,uploaded_bytes=0,unknown_bytes=0,unknown_objects=0,uncharged_deadline=NULL,open_claim_count=0,in_flight_deletion_count=0,event_seq=0,watermark=0,halted=0,v3_ready=?,backup_wiping=0,backup_wipe_progress=? WHERE id=1", &[used.try_into()?,p.wrapper_bytes.try_into()?,i64::from(drain.is_none()).into(),drain.map_or(SqlParam::Null, SqlParam::Text)])?;
    if p.upload_deadline > now {
        exec(
            rows,
            "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=excluded.deadline",
            &[DRAIN_TASK.into(), p.upload_deadline.try_into()?],
        )?;
    }
    Ok(())
}

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    _task: super::routes::AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    let _writer = account.purge_finish_writer.lock().await;
    let failed = |e: RowsError| Error::RustError(e.to_string());
    if !active(rows).map_err(failed)? {
        return Response::ok("no backup wipe");
    }
    // Arm before doing work. A crash after the checkpoint commits still leaves
    // a future invocation responsible for the next page.
    arm(account).await?;
    let mut p = load(rows).map_err(failed)?;
    let (sql_done, rows_deleted) = rows
        .atomic(|| sql_page(rows, &mut p, DELETE_PAGE))
        .map_err(failed)?;
    if sql_done && !p.r2_done {
        let identity = rows
            .account_identity()
            .map_err(failed)?
            .ok_or_else(|| Error::RustError("wipe account identity missing".into()))?;
        let prefix = format!("{identity}/");
        let wrapper = format!("{prefix}wrapper/");
        let bucket = account.env.bucket("ENGRAM_OBJECTS")?;
        let mut list = bucket.list().prefix(prefix).limit(1000);
        if let Some(cursor) = &p.r2_cursor {
            list = list.start_after(cursor.clone());
        }
        let page = list.execute().await?;
        let objects = page.objects();
        if let Some(last) = objects.last() {
            p.r2_cursor = Some(last.key());
        }
        if page.truncated() && objects.is_empty() {
            return Err(Error::RustError("wipe R2 cursor did not advance".into()));
        }
        let keys = objects
            .iter()
            .map(|o| o.key())
            .filter(|key| !key.starts_with(&wrapper))
            .collect::<Vec<_>>();
        if !keys.is_empty() {
            bucket.delete_multiple(keys).await?;
        }
        p.r2_done = !page.truncated();
        #[cfg(feature = "test-hooks")]
        super::hooks::after_await(account, super::hooks::CrashPoint::WipePage)?;
        rows.atomic(|| save(rows, &p)).map_err(failed)?;
    } else if sql_done {
        rows.atomic(|| finish_backup_wipe(rows, &p, now))
            .map_err(failed)?;
    }
    #[cfg(feature = "test-hooks")]
    super::hooks::after_await(account, super::hooks::CrashPoint::WipePage)?;
    Response::from_json(
        &serde_json::json!({"complete":!active(rows).map_err(failed)?,"table":p.table,"rows_deleted":rows_deleted}),
    )
}

/// After the wipe pages, wait until no pre-wipe receipt can land bytes, then
/// delete everything the wipe deletes (every key except recovery wrappers)
/// one listing page per run, and only then make the account v3-ready. Nothing
/// can be uploaded under a new claim meanwhile: v3 routes refuse with
/// `backup_wipe_draining` until `v3_ready` is set. Returns `None` when no
/// drain page is due.
pub(crate) async fn drain<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Option<Response>> {
    let failed = |e: RowsError| Error::RustError(e.to_string());
    #[derive(Deserialize)]
    struct Due {
        deadline: u64,
    }
    let due = query::<_, Due>(
        rows,
        "SELECT deadline FROM v2_tasks WHERE kind=? AND task_key=''",
        &[DRAIN_TASK.into()],
    )
    .map_err(failed)?;
    if due.first().is_none_or(|task| task.deadline > now) {
        return Ok(None);
    }
    // Wipe pages hold the same lock, so a drain page never interleaves with
    // a newer wipe's pages. Everything below rereads state under it.
    let _writer = account.purge_finish_writer.lock().await;
    let clear_task = || {
        exec(
            rows,
            "DELETE FROM v2_tasks WHERE kind=? AND task_key=''",
            &[DRAIN_TASK.into()],
        )
        .map(|_| ())
    };
    let Some(mut d) = load_drain(rows).map_err(failed)? else {
        // A newer wipe took over the deadline, or the drain already finished.
        rows.atomic(clear_task).map_err(failed)?;
        return Ok(Some(Response::ok("no backup wipe drain")?));
    };
    if now < d.until {
        rows.atomic(|| {
            exec(
                rows,
                "UPDATE v2_tasks SET deadline=? WHERE kind=? AND task_key=''",
                &[d.until.try_into()?, DRAIN_TASK.into()],
            )
            .map(|_| ())
        })
        .map_err(failed)?;
        return Ok(Some(Response::ok("backup wipe drain waiting")?));
    }
    let identity = rows
        .account_identity()
        .map_err(failed)?
        .ok_or_else(|| Error::RustError("drain account identity missing".into()))?;
    let prefix = format!("{identity}/");
    let wrapper = format!("{prefix}wrapper/");
    let bucket = account.env.bucket("ENGRAM_OBJECTS")?;
    let mut list = bucket.list().prefix(prefix).limit(1000);
    if let Some(cursor) = &d.cursor {
        list = list.start_after(cursor.clone());
    }
    let page = list.execute().await?;
    let objects = page.objects();
    if page.truncated() && objects.is_empty() {
        return Err(Error::RustError("drain R2 cursor did not advance".into()));
    }
    if let Some(last) = objects.last() {
        d.cursor = Some(last.key());
    }
    let keys = objects
        .iter()
        .map(|o| o.key())
        .filter(|key| !key.starts_with(&wrapper))
        .collect::<Vec<_>>();
    let deleted = keys.len();
    if !keys.is_empty() {
        bucket.delete_multiple(keys).await?;
    }
    let done = !page.truncated();
    rows.atomic(|| {
        if done {
            create_v3_schema(rows)?;
            // The v3 counters stayed zero since the wipe: nothing could be
            // claimed while the account was not ready, and late uploads
            // never touch registers. The only kept charge is wrappers.
            exec(
                rows,
                "UPDATE v2_registers SET used_bytes=wrapper_bytes,v3_ready=1,backup_wipe_progress=NULL WHERE id=1 AND backup_wiping=0 AND v3_ready=0",
                &[],
            )?;
            clear_task()
        } else {
            let progress =
                serde_json::to_string(&d).map_err(|e| RowsError::Storage(e.to_string()))?;
            exec(
                rows,
                "UPDATE v2_registers SET backup_wipe_progress=? WHERE id=1 AND backup_wiping=0 AND v3_ready=0",
                &[progress.into()],
            )
            .map(|_| ())
        }
    })
    .map_err(failed)?;
    Ok(Some(Response::from_json(
        &serde_json::json!({"drained":done,"deleted":deleted}),
    )?))
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn fixture<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    data: serde_json::Value,
) -> Result<Response> {
    let failed = |e: RowsError| Error::RustError(e.to_string());
    match data["action"].as_str() {
        Some("benchmark_page") => {
            let limit = data["limit"].as_u64().unwrap_or(PAGE as u64).clamp(1, 4096) as usize;
            let before = rows.counting().counters().snapshot().rows_written;
            let mut p = load(rows).map_err(failed)?;
            let (_, deleted) = rows
                .atomic(|| sql_page(rows, &mut p, limit))
                .map_err(failed)?;
            Response::from_json(
                &serde_json::json!({"rows_deleted":deleted,"rows_written":rows.counting().counters().snapshot().rows_written-before}),
            )
        }
        Some("alarm") => account.test_backup_wipe_alarm().await,
        Some("alarm_status") => account.test_backup_wipe_alarm_status().await,
        Some("alarm_deadline") => {
            Response::from_json(&rows.earliest_alarm_deadline().map_err(failed)?)
        }
        Some("frozen") => Response::from_json(&account.sweep_frozen().await?),
        Some("page") => {
            alarm(
                super::routes::AlarmTask::BackupWipe,
                rows,
                account,
                rows.request_time(),
            )
            .await
        }
        Some("drain") => match drain(rows, account, rows.request_time()).await? {
            Some(response) => Ok(response),
            None => Response::from_json(&serde_json::json!({"due":false})),
        },
        Some("manual") => {
            account.v3_hooks.borrow_mut().wipe_manual = data["on"].as_bool().unwrap_or(false);
            Response::ok("configured")
        }
        Some("objects") => {
            let bucket = account.env.bucket("ENGRAM_OBJECTS")?;
            for key in data["keys"]
                .as_array()
                .ok_or_else(|| Error::RustError("missing keys".into()))?
            {
                bucket
                    .put(
                        key.as_str()
                            .ok_or_else(|| Error::RustError("bad key".into()))?,
                        vec![7u8; 3],
                    )
                    .execute()
                    .await?;
            }
            Response::ok("seeded")
        }
        Some("query_existing") => {
            // Unlike the sweep fixture, do not install schema before inspecting it.
            let sql = data["sql"]
                .as_str()
                .ok_or_else(|| Error::RustError("missing SQL".into()))?;
            Response::from_json(&query::<_, serde_json::Value>(rows, sql, &[]).map_err(failed)?)
        }
        Some("keys") => {
            let prefix = format!("{}/", rows.account_identity().map_err(failed)?.unwrap());
            let bucket = account.env.bucket("ENGRAM_OBJECTS")?;
            let mut keys = Vec::new();
            let mut cursor = None;
            loop {
                let mut list = bucket.list().prefix(prefix.clone()).limit(1000);
                if let Some(value) = cursor {
                    list = list.start_after(value);
                }
                let page = list.execute().await?;
                let objects = page.objects();
                keys.extend(objects.iter().map(|o| o.key()));
                if !page.truncated() {
                    break;
                }
                cursor = objects.last().map(|o| o.key());
            }
            Response::from_json(&keys)
        }
        Some("purge") => {
            let mut progress = crate::rows_sql::purge_rows::WipeProgress::default();
            progress.v3_tables = v3_tables().into_iter().map(str::to_owned).collect();
            let mut pages = 0;
            while !progress.sql_done && pages < 200 {
                rows.atomic(|| crate::rows_sql::purge_rows::wipe_sql_page(rows, &mut progress))
                    .map_err(failed)?;
                // Recreate the continuation as it would be read after eviction.
                progress = serde_json::from_value(serde_json::to_value(progress)?)?;
                pages += 1;
            }
            let mut counts = serde_json::Map::new();
            for table in v3_tables() {
                let count = match query::<_, serde_json::Value>(
                    rows,
                    &format!("SELECT COUNT(*) AS n FROM {table}"),
                    &[],
                ) {
                    Ok(count) => serde_json::to_value(count)?,
                    Err(RowsError::Storage(error))
                        if error.contains(&format!("no such table: {table}")) =>
                    {
                        serde_json::json!([{"n": 0}])
                    }
                    Err(error) => return Err(failed(error)),
                };
                counts.insert(table.into(), count);
            }
            Response::from_json(
                &serde_json::json!({"pages":pages,"done":progress.sql_done,"v3":counts,"registers":query::<_,serde_json::Value>(rows,"SELECT * FROM v2_registers",&[]).map_err(failed)?}),
            )
        }
        Some("init") => {
            // Old-account cleanup must be tested against the real retired
            // columns even though no production route creates those tables.
            for ddl in include_str!("../../tests/support/legacy_schema.sql")
                .lines()
                .filter(|line| line.starts_with("CREATE "))
            {
                exec(rows, ddl, &[]).map_err(failed)?;
            }
            for source in [
                include_str!("../rows_sql.rs"),
                include_str!("../usage_rows.rs"),
                include_str!("../product_usage.rs"),
            ] {
                for line in source.lines() {
                    if let Some((_, tail)) = line.split_once("\"CREATE TABLE IF NOT EXISTS ") {
                        if let Some((ddl, _)) = tail.split_once('"') {
                            if !ddl.contains('{') && !ddl.contains('\\') {
                                exec(rows, &format!("CREATE TABLE IF NOT EXISTS {ddl}"), &[])
                                    .map_err(failed)?;
                            }
                        }
                    }
                }
            }
            for ddl in super::store::SCHEMA.iter().chain(super::sessions::SCHEMA) {
                exec(rows, ddl, &[]).map_err(failed)?;
            }
            // Full-inventory tests seed every table, including normally lazy credit.
            exec(rows, crate::credit::SCHEMA, &[]).map_err(failed)?;
            Response::from_json(
                &serde_json::json!({"backup":BACKUP_TABLES,"emptied":EMPTIED,"v3":v3_tables()}),
            )
        }
        Some("progress") => {
            if !active(rows).map_err(failed)? {
                return Response::from_json(&serde_json::json!({"wiping":false}));
            }
            let p = load(rows).map_err(failed)?;
            Response::from_json(&serde_json::json!({"wiping":true,"progress":p}))
        }
        Some("kv_put") => {
            crate::do_rows::storage(&account.state)
                .put("wipe_enrollment_sentinel", data["value"].clone())
                .await?;
            Response::ok("seeded")
        }
        Some("kv_get") => Response::from_json(
            &crate::do_rows::storage(&account.state)
                .get::<serde_json::Value>("wipe_enrollment_sentinel")
                .await?,
        ),
        _ => super::sweep::fixture(rows, account, data).await,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn backup_wipe_keeps_account_keys_and_terminal_wipe_erases_them() {
        use crate::rows_sql::{purge_rows, CountingSql, InstanceGauge, RequestCounters};
        use std::sync::Arc;

        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("wipe account keys".into()))),
        ));
        rows.prepare_publish_schema().unwrap();
        super::super::store::SqlStore::new(&rows).unwrap();
        let device = [0; 16];
        exec(
            &rows,
            "INSERT INTO v2_roster(device) VALUES(zeroblob(16))",
            &[],
        )
        .unwrap();
        exec(
            &rows,
            "INSERT INTO v2_backup_account_keys(device,key_id) VALUES(zeroblob(16),zeroblob(16))",
            &[],
        )
        .unwrap();
        let mut backup = Progress::default();
        while !rows.atomic(|| sql_page(&rows, &mut backup, 256)).unwrap().0 {}
        assert_eq!(rows.backup_account_key(device).unwrap(), Some([0; 16]));

        let mut terminal = purge_rows::WipeProgress::default();
        while !terminal.sql_done {
            rows.atomic(|| purge_rows::wipe_sql_page(&rows, &mut terminal))
                .unwrap();
        }
        assert_eq!(rows.backup_account_key(device).unwrap(), None);
    }

    #[test]
    fn full_purge_invalidates_the_audit_before_removing_the_register() {
        use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
        use std::sync::Arc;

        let mut rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("purge-audit".into()))),
        ));
        let store = super::super::store::SqlStore::new(&rows).unwrap();
        store
            .apply(&[engram_core::cloud::v3::store::Effect::Registers(
                Default::default(),
            )])
            .unwrap();
        exec(&rows,"INSERT INTO v3_claim_batches(domain,owner,seq_key,batch_id,device,named_seq,expires_at,state,claims,states,bytes) VALUES(0,x'01',x'02',zeroblob(16),zeroblob(16),0,1,1,x'',x'',0)", &[]).unwrap();
        let sequence = |rows: &SqlRows<crate::test_sqlite::Sqlite>| {
            query::<_, serde_json::Value>(
                rows,
                "SELECT audit_mutation_seq AS n FROM v2_registers",
                &[],
            )
            .unwrap()
        };
        let before = sequence(&rows)[0]["n"].as_u64().unwrap();
        let mut registers = rows.registers().unwrap();
        registers.purging = true;
        rows.apply(&[crate::rows_sql::Effect::UpdateRegisters(registers)])
            .unwrap();
        assert_eq!(sequence(&rows)[0]["n"], before + 1);

        let mut progress = crate::rows_sql::purge_rows::WipeProgress {
            v3_tables: v3_tables().into_iter().map(str::to_owned).collect(),
            ..Default::default()
        };
        for _ in 0..10 {
            rows.atomic(|| crate::rows_sql::purge_rows::wipe_sql_page(&rows, &mut progress))
                .unwrap();
            if progress.sql_done {
                break;
            }
        }
        assert!(progress.sql_done);
        assert!(sequence(&rows).is_empty());
        assert!(
            query::<_, serde::de::IgnoredAny>(&rows, "SELECT 1 FROM v3_claim_batches", &[])
                .unwrap()
                .is_empty()
        );
    }

    /// A wipe takes the last backup of every computer, so nobody needs the name
    /// of a removed one afterwards. The others go on and keep theirs.
    #[test]
    fn a_wipe_drops_the_names_of_removed_computers_with_their_backups() {
        use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
        use std::sync::Arc;

        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("wipe-names".into()))),
        ));
        rows.prepare_publish_schema().unwrap();
        super::super::store::SqlStore::new(&rows).unwrap();
        for sql in [
            crate::rows_sql::DEVICE_NAMES_SCHEMA,
            "INSERT INTO v2_roster(device) VALUES(x'01')",
            "INSERT INTO v3_device_names VALUES(x'01',0,x'aa',1),(x'02',0,x'bb',1)",
            "INSERT INTO v3_generations(device,rank,manifest_id,state,object_count,payload) VALUES(x'01',1,x'00',0,0,x''),(x'02',1,x'00',0,0,x'')",
        ] {
            exec(&rows, sql, &[]).unwrap();
        }
        let count = |table: &str| {
            let sql = format!("SELECT COUNT(*) AS n FROM {table}");
            query::<_, serde_json::Value>(&rows, &sql, &[]).unwrap()[0]["n"]
                .as_u64()
                .unwrap()
        };
        let mut progress = Progress::default();
        while !rows.atomic(|| sql_page(&rows, &mut progress, 1)).unwrap().0 {
            // One row at a time, so that a stop between two pages is seen, too.
            assert_eq!(
                count("v3_device_names"),
                1 + u64::from(count("v3_generations") > 0)
            );
        }
        assert_eq!(count("v3_generations"), 0);
        let left = query::<_, serde_json::Value>(
            &rows,
            "SELECT hex(device) AS device FROM v3_device_names",
            &[],
        );
        assert_eq!(left.unwrap()[0]["device"], "01");
    }

    #[test]
    fn g3c_legacy_fixture_covers_the_retired_backup_inventory() {
        let actual: std::collections::BTreeSet<_> =
            include_str!("../../tests/support/legacy_schema.sql")
                .lines()
                .filter_map(|line| line.strip_prefix("CREATE TABLE IF NOT EXISTS "))
                .map(|ddl| {
                    ddl.split(|c: char| c.is_ascii_whitespace() || c == '(')
                        .next()
                        .unwrap()
                })
                .collect();
        let expected = BACKUP_TABLES.iter().copied().collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn g1a_inventory_covers_every_v3_schema_and_raw_task_kind() {
        let mut actual = std::collections::BTreeSet::new();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let sources = std::fs::read_dir(src.join("v3"))
            .unwrap()
            .map(|entry| entry.unwrap().path());
        for path in sources.chain([src.join("device_name_rows.rs"), src.join("credit.rs")]) {
            if path.file_name().and_then(|p| p.to_str()) == Some("wipe.rs") {
                continue;
            }
            if path.extension().and_then(|p| p.to_str()) != Some("rs") {
                continue;
            }
            let source = std::fs::read_to_string(path).unwrap();
            for line in source.lines() {
                if let Some((_, ddl)) = line.split_once("\"CREATE TABLE IF NOT EXISTS v3_") {
                    actual.insert(format!("v3_{}", ddl.split_whitespace().next().unwrap()));
                }
                if line.contains("const ") && line.contains(": i64 = ") {
                    let (_, value) = line.split_once(": i64 = ").unwrap();
                    if let Ok(kind) = value.trim_end_matches(';').parse::<i64>() {
                        if kind >= 100 {
                            assert_eq!(
                                delete_raw_task(kind).unwrap(),
                                !matches!(
                                    kind,
                                    crate::rows_sql::task_kinds::CREDIT_EXPIRY
                                        | crate::rows_sql::task_kinds::BACKUP_STARTED
                                ),
                                "task {kind}"
                            );
                        }
                    }
                }
            }
        }
        assert_eq!(actual, v3_tables().iter().map(|s| s.to_string()).collect());
        assert_eq!(
            actual
                .difference(&ACCOUNT_TABLES.iter().map(|s| s.to_string()).collect())
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            V3_WIPE_ORDER.iter().map(|s| s.to_string()).collect()
        );
        assert_eq!(actual.len(), V3_WIPE_ORDER.len() + ACCOUNT_TABLES.len());
        assert_eq!(V3_WIPE_ORDER.last(), Some(&"v3_chat_tails"));
        assert_eq!(v3_tables().last(), Some(&"v3_chat_tails"));
        for table in [
            "v3_session_headers",
            "v3_chat_tails",
            "v3_session_indexes",
            "v3_session_index_chunks",
        ] {
            assert!(actual.contains(table));
        }
        for kind in 0..=14 {
            assert!(delete_raw_task(kind).unwrap());
        }
        assert!(!delete_raw_task(crate::rows_sql::task_kinds::RETIRED_STREAM_CLEANUP).unwrap());
        assert!(!delete_raw_task(crate::rows_sql::task_kinds::RETIRED_AGENT_SYNC_CLEANUP).unwrap());
        assert!(!delete_raw_task(crate::rows_sql::task_kinds::BACKUP_STARTED).unwrap());
        assert!(delete_raw_task(999).is_err());
    }

    #[test]
    fn wipe_resume_keeps_legacy_index_when_a_new_table_sorts_ahead() {
        use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
        use std::sync::Arc;

        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("wipe-resume".into()))),
        ));
        super::super::store::SqlStore::new(&rows).unwrap();
        exec(&rows, "INSERT INTO v3_floors(device) VALUES(x'01')", &[]).unwrap();
        exec(
            &rows,
            "INSERT INTO v3_entry_floors VALUES(x'01',x'02',1,0)",
            &[],
        )
        .unwrap();
        super::super::retention::begin_floor_migration(&rows).unwrap();
        let mut checkpoint = Progress {
            // Before entry floors existed, v3_floors was index 6.
            table: BACKUP_TABLES.len() + EMPTIED.len() + 6,
            ..Default::default()
        };
        assert_eq!(
            rows.atomic(|| sql_page(&rows, &mut checkpoint, 1)).unwrap(),
            (false, 1)
        );
        assert!(
            query::<_, serde::de::IgnoredAny>(&rows, "SELECT 1 FROM v3_floors", &[])
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            query::<_, serde::de::IgnoredAny>(&rows, "SELECT 1 FROM v3_entry_floors", &[])
                .unwrap()
                .len(),
            1
        );
        while !rows
            .atomic(|| sql_page(&rows, &mut checkpoint, 1))
            .unwrap()
            .0
        {}
        assert!(!super::super::retention::floor_migration_pending(&rows).unwrap());
    }
}
