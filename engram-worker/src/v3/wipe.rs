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
const EMPTIED: &[&str] = &["v2_journal", "v2_pins", "v2_cut_receipts"];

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
pub(crate) fn v3_tables() -> Vec<&'static str> {
    let mut tables = super::store::SCHEMA
        .iter()
        .chain(super::sessions::SCHEMA)
        .filter_map(|sql| sql.strip_prefix("CREATE TABLE IF NOT EXISTS "))
        .filter_map(|sql| sql.split_whitespace().next())
        .collect::<Vec<_>>();
    tables.sort_unstable();
    tables.dedup();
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
fn exists<B: SqlBackend>(rows: &SqlRows<B>, table: &str) -> R<bool> {
    match query::<_, serde_json::Value>(rows, &format!("SELECT 1 FROM \"{table}\" LIMIT 0"), &[]) {
        Ok(_) => Ok(true),
        Err(RowsError::Storage(error)) if error.contains("no such table") => Ok(false),
        Err(error) => Err(error),
    }
}
pub(crate) fn active<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    Ok(rows.account_wipe_state()? == Some(true))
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
    streams_done: bool,
    stream_cursor: Option<(Vec<u8>, Vec<u8>, u64)>,
    stream_bytes: u64,
    wrappers_done: bool,
    wrapper_cursor: Option<Vec<u8>>,
    wrapper_bytes: u64,
    r2_cursor: Option<String>,
    r2_done: bool,
}

/// Called only after signature verification, in the chain-append transaction.
pub(crate) fn begin_backup_wipe<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    refuse_write(rows)?;
    exec(
        rows,
        "UPDATE v2_registers SET backup_wiping=1,backup_wipe_progress=?,v3_ready=0 WHERE id=1",
        &[serde_json::to_string(&Progress::default())
            .map_err(|e| RowsError::Storage(e.to_string()))?
            .into()],
    )?;
    Ok(())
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

// Persisted task codes remain part of the wipe inventory after their executors
// are removed. Keep the inventory local so no active backup path can schedule one.
#[derive(Clone, Copy)]
enum LegacyTaskKind {
    Reconstruction,
    Freeze,
    Rescue,
    Retirement,
    ExpirySweep,
    Demotion,
    DeleteClaim,
    DeleteExecute,
    IntentRevoke,
    GenerationGc,
    ReattestAbort,
    HeadCas,
    PublicationMaterialize,
    Reattest,
    ReservationSweep,
}

fn delete_legacy_task(kind: LegacyTaskKind) -> bool {
    match kind {
        LegacyTaskKind::Reconstruction
        | LegacyTaskKind::Freeze
        | LegacyTaskKind::Rescue
        | LegacyTaskKind::Retirement
        | LegacyTaskKind::ExpirySweep
        | LegacyTaskKind::Demotion
        | LegacyTaskKind::DeleteClaim
        | LegacyTaskKind::DeleteExecute
        | LegacyTaskKind::IntentRevoke
        | LegacyTaskKind::GenerationGc
        | LegacyTaskKind::ReattestAbort
        | LegacyTaskKind::HeadCas
        | LegacyTaskKind::PublicationMaterialize
        | LegacyTaskKind::Reattest
        | LegacyTaskKind::ReservationSweep => true,
    }
}
fn delete_raw_task(kind: i64) -> R<bool> {
    use super::{retention, sessions, settlement};
    match kind {
        0 => Ok(delete_legacy_task(LegacyTaskKind::Reconstruction)),
        1 => Ok(delete_legacy_task(LegacyTaskKind::Freeze)),
        2 => Ok(delete_legacy_task(LegacyTaskKind::Rescue)),
        3 => Ok(delete_legacy_task(LegacyTaskKind::Retirement)),
        4 => Ok(delete_legacy_task(LegacyTaskKind::ExpirySweep)),
        5 => Ok(delete_legacy_task(LegacyTaskKind::Demotion)),
        6 => Ok(delete_legacy_task(LegacyTaskKind::DeleteClaim)),
        7 => Ok(delete_legacy_task(LegacyTaskKind::DeleteExecute)),
        8 => Ok(delete_legacy_task(LegacyTaskKind::IntentRevoke)),
        9 => Ok(delete_legacy_task(LegacyTaskKind::GenerationGc)),
        10 => Ok(delete_legacy_task(LegacyTaskKind::ReattestAbort)),
        11 => Ok(delete_legacy_task(LegacyTaskKind::HeadCas)),
        12 => Ok(delete_legacy_task(LegacyTaskKind::PublicationMaterialize)),
        13 => Ok(delete_legacy_task(LegacyTaskKind::Reattest)),
        14 => Ok(delete_legacy_task(LegacyTaskKind::ReservationSweep)),
        crate::rows_sql::usage_rows::USAGE_DRAIN_TASK
        | crate::rows_sql::usage_rows::HELD_SEAL_TASK => Ok(false),
        21 | 23 => Ok(true),
        retention::TASK
        | retention::SWEEP_TASK
        | settlement::EXPIRY_TASK
        | settlement::RESOLUTION_TASK
        | sessions::SESSION_BATCH_EXPIRY
        | sessions::SESSION_INDEX_EXPIRY => Ok(true),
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
    let tables = v3_tables();
    let total = BACKUP_TABLES.len() + EMPTIED.len() + tables.len();
    if p.table < total {
        let name = if p.table < BACKUP_TABLES.len() {
            BACKUP_TABLES[p.table]
        } else if p.table < BACKUP_TABLES.len() + EMPTIED.len() {
            EMPTIED[p.table - BACKUP_TABLES.len()]
        } else {
            tables[p.table - BACKUP_TABLES.len() - EMPTIED.len()]
        };
        deleted = crate::rows_sql::purge_rows::empty_page(rows, name, delete_limit)?;
        if deleted < delete_limit {
            p.table += 1;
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
            if delete_raw_task(task.kind)? {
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
    } else if !p.streams_done {
        #[derive(Deserialize)]
        struct Stream {
            #[serde(with = "serde_bytes")]
            writer: Vec<u8>,
            #[serde(with = "serde_bytes")]
            module_tag: Vec<u8>,
            seq: u64,
            bytes: u64,
        }
        if exists(rows, "v2_stream_entries")? {
            let (predicate, args) = match &p.stream_cursor {
                Some((writer, tag, seq)) => (
                    "WHERE (writer,module_tag,seq)>(?,?,?)",
                    vec![
                        writer.clone().into(),
                        tag.clone().into(),
                        (*seq).try_into()?,
                    ],
                ),
                None => ("", vec![]),
            };
            let page = query::<_, Stream>(rows, &format!("SELECT writer,module_tag,seq,length(wire) AS bytes FROM v2_stream_entries {predicate} ORDER BY writer,module_tag,seq LIMIT 256"), &args)?;
            for row in &page {
                p.stream_bytes = p
                    .stream_bytes
                    .checked_add(row.bytes)
                    .ok_or_else(|| RowsError::Storage("stream bytes overflow".into()))?;
            }
            p.streams_done = page.len() < PAGE;
            if let Some(row) = page.last() {
                p.stream_cursor = Some((row.writer.clone(), row.module_tag.clone(), row.seq));
            }
        } else {
            p.streams_done = true;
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
fn finish_backup_wipe<B: SqlBackend>(rows: &SqlRows<B>, p: &Progress) -> R<()> {
    let used = p
        .stream_bytes
        .checked_add(p.wrapper_bytes)
        .ok_or_else(|| RowsError::Storage("kept bytes overflow".into()))?;
    exec(rows, "UPDATE v2_registers SET used_bytes=?,stream_bytes=?,wrapper_bytes=?,current_rank=0,unspent_allotment=0,claimed_bytes=0,claimed_objects=0,pending_claim_bytes=0,pending_claim_objects=0,abandoned_kept_bytes=0,abandoned_kept_objects=0,deleting_bytes=0,deleting_objects=0,uploaded_bytes=0,unknown_bytes=0,unknown_objects=0,open_claim_count=0,in_flight_deletion_count=0,event_seq=0,watermark=0,halted=0,v3_ready=1,backup_wiping=0,backup_wipe_progress=NULL WHERE id=1", &[used.try_into()?,p.stream_bytes.try_into()?,p.wrapper_bytes.try_into()?])?;
    Ok(())
}

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    _task: super::routes::AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    _now: u64,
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
        rows.atomic(|| finish_backup_wipe(rows, &p))
            .map_err(failed)?;
    }
    #[cfg(feature = "test-hooks")]
    super::hooks::after_await(account, super::hooks::CrashPoint::WipePage)?;
    Response::from_json(
        &serde_json::json!({"complete":!active(rows).map_err(failed)?,"table":p.table,"rows_deleted":rows_deleted}),
    )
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
                counts.insert(
                    table.into(),
                    serde_json::to_value(
                        query::<_, serde_json::Value>(
                            rows,
                            &format!("SELECT COUNT(*) AS n FROM {table}"),
                            &[],
                        )
                        .map_err(failed)?,
                    )?,
                );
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
        for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src/v3")).unwrap() {
            let path = entry.unwrap().path();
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
                            assert!(delete_raw_task(kind).unwrap(), "task {kind}");
                        }
                    }
                }
            }
        }
        assert_eq!(actual, v3_tables().iter().map(|s| s.to_string()).collect());
        for table in [
            "v3_session_headers",
            "v3_session_indexes",
            "v3_session_index_chunks",
        ] {
            assert!(actual.contains(table));
        }
        for kind in 0..=14 {
            assert!(delete_raw_task(kind).unwrap());
        }
        assert!(delete_raw_task(999).is_err());
    }
}
