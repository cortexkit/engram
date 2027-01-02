use super::{retention::SWEEP_TASK, routes::SweepPhase, store::SqlStore};
use crate::account_do::{
    rows_sql::{
        wall_clock_ms, AccountRows, AccountStateRegisters, RowsError, SqlBackend, SqlParam,
        SqlRows, R,
    },
    EngramAccountDo,
};
use crate::account_state::Figures;
use engram_core::cloud::v3::{
    decide::{self, ClaimCheck},
    idset::OwnerKey,
    refusal::Refusal,
    store::*,
    Id,
};
use futures_util::{stream, StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use worker::{Response, Result};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
// UTC 11:00 is outside the overnight capture window.
const START_HOUR: u64 = 11 * HOUR;
const STEPS: usize = 30;
/// Report a cleanup that hasn't finished for this long. It is due every day,
/// so by then at least two whole daily runs have failed.
const OVERDUE_MS: u64 = 3 * DAY;
const VERIFY_HEAD_PAGE: usize = 250;
// HEADs have no body to drain. Keep at most six R2 requests in flight.
const VERIFY_HEAD_CONCURRENCY: usize = 6;
// Warn well below the Durable Object's time and memory limits. The one-pass
// check stays correct at any size; this only signals when to revisit it.
const ORPHAN_LIVE_OWNER_WARNING: usize = 100_000;
const ORPHAN_WALL_TIME_WARNING_MS: u64 = 10_000;
pub(crate) const MAX_BATCHES: u32 = 20;
// Low kinds are IdSets; the high kinds are SqlStore's chunked record payloads.
// Every collected kind must have its referencing table represented below.
const OWNER_TABLES: &[(u8, &str)] = &[
    (1, "v3_generations"),
    (2, "v3_containers"),
    (3, "v3_index_sets"),
    (4, "v3_sweep"),
    (15, "v3_reservations"),
    (16, "v3_device_leases"),
    (17, "v3_claim_batches"),
    (20, "v3_open_batches"),
    (129, "v3_generations"),
    (130, "v3_containers"),
    (131, "v3_index_sets"),
    (132, "v2_pins"),
    (133, "v3_pin_events"),
    (134, "v3_deletion_batches"),
];

/// Snapshot taken when a listing starts, for the quota audit only. If any
/// reservation or claim batch is written before the listing completes, the
/// listed bytes and the registers are not comparable and the audit is skipped.
/// No deletion decision reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AuditFence {
    // Keep the old count fields so a rolled-back Worker can still read a
    // snapshot taken by this one. New snapshots set `reservations` to
    // u64::MAX: the old Worker compares these counts with fresh table counts,
    // no real table reaches that value, so it treats the audit as changed and
    // skips it rather than trusting a fence it doesn't understand.
    reservations: u64,
    batches: u64,
    open: u64,
    #[serde(default)]
    mutation_seq: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Progress {
    epoch: u64,
    incarnation: Id,
    phase: SweepPhase,
    cursor: String,
    listed_end: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    orphan_intent_cursor: Option<String>,
    missing_after: Option<Id>,
    verified_after: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    verified_batch: Option<Id>,
    verified_members: Vec<(Id, Option<u64>)>,
    reconciled: bool,
    seq: u64,
    batches: u32,
    anomalies: u64,
    list_steps: u64,
    listed: u64,
    audit_fence: AuditFence,
    audit_ok: bool,
    health_reason: Option<String>,
    halted_at: Option<u64>,
    last_completed_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    orphan_set_counts: Option<OrphanSetCounts>,
    audit: Option<Audit>,
    finished: bool,
    // The fields below only serve reports; no cleanup decision reads them. An
    // older Worker ignores them and drops them when it saves its progress.
    /// `last_finished` as it was when this run began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_finished_at: Option<u64>,
    /// When the first cleanup was due. Kept until one finishes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_due_at: Option<u64>,
    /// When a person last lifted a halt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resumed_at: Option<u64>,
    /// The first report that saw figures that don't add up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    figures_mismatch_at: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OrphanSetCounts {
    live_owner_keys: usize,
    chunk_owner_keys_scanned: usize,
    wall_time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Audit {
    listed: u64,
    expected: u64,
    delta: i128,
}

#[derive(Deserialize)]
struct Task {
    cursor: Option<String>,
    deadline: u64,
}

fn error(e: impl ToString) -> RowsError {
    RowsError::Storage(e.to_string())
}
fn core(e: Refusal) -> RowsError {
    error(e.code())
}
fn meter_class_b<B: SqlBackend>(rows: &SqlRows<B>) {
    rows.counting()
        .counters()
        .add_usage(crate::metering::MeterDelta {
            r2_class_b_ops: 1,
            ..Default::default()
        });
}
fn clock(account: &EngramAccountDo) -> u64 {
    let now = worker::Date::now().as_millis();
    #[cfg(feature = "test-hooks")]
    let now = account.v3_hooks.borrow().clock(&account.env, now);
    #[cfg(not(feature = "test-hooks"))]
    let _ = account;
    now
}
fn integer(n: u64) -> R<SqlParam> {
    crate::bounded_sql_integer(n).map_err(error)?;
    Ok(SqlParam::Integer(i64::try_from(n).map_err(error)?))
}
fn blob(b: impl AsRef<[u8]>) -> SqlParam {
    SqlParam::Blob(b.as_ref().to_vec())
}
fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<()> {
    let before = super::store::read_count(rows);
    let written = rows.counting().exec_direct(sql, args).map_err(error)?;
    super::store::note_write(rows, sql, written);
    super::store::note_reads(rows, sql, before);
    Ok(())
}
fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    args: &[SqlParam],
) -> R<Vec<T>> {
    let before = super::store::read_count(rows);
    let result = rows
        .counting()
        .query_typed::<T>(sql, args)
        .map(|v| v.into_iter().map(|r| r.into_inner()).collect())
        .map_err(error);
    super::store::note_reads(rows, sql, before);
    result
}
fn task<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Task>> {
    Ok(query(
        rows,
        "SELECT cursor,deadline FROM v2_tasks WHERE kind=? AND task_key=''",
        &[SqlParam::Integer(SWEEP_TASK)],
    )?
    .pop())
}
fn progress<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Progress>> {
    task(rows)?
        .and_then(|t| t.cursor)
        .map(|s| serde_json::from_str(&s).map_err(error))
        .transpose()
}
fn save<B: SqlBackend>(rows: &SqlRows<B>, p: &Progress, initial_deadline: u64) -> R<()> {
    exec(rows,"INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',?,?) ON CONFLICT(kind,task_key) DO UPDATE SET cursor=excluded.cursor",&[SqlParam::Integer(SWEEP_TASK),SqlParam::Text(serde_json::to_string(p).map_err(error)?),integer(initial_deadline)?])
}
fn next_start(now: u64) -> u64 {
    let today = now / DAY * DAY + START_HOUR;
    if today > now {
        today
    } else {
        today.saturating_add(DAY)
    }
}
// Epoch records the actual mark time for expiry and deletion IDs. Daily
// admission compares scheduled slots so alarm jitter cannot skip a day.
fn scheduled_slot(at: u64) -> u64 {
    let today = at / DAY * DAY + START_HOUR;
    if today <= at {
        today
    } else {
        today.saturating_sub(DAY)
    }
}
fn next_epoch_start(now: u64, epoch: u64) -> u64 {
    next_start(now.max(epoch))
}
pub(crate) fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    if allowed(rows)? {
        exec(
            rows,
            "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?)
             ON CONFLICT(kind,task_key) DO UPDATE SET deadline=MIN(deadline,excluded.deadline)
             WHERE excluded.deadline<deadline",
            &[SqlParam::Integer(SWEEP_TASK), integer(next_start(now))?],
        )?;
    }
    Ok(())
}
fn allowed<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    #[derive(Deserialize)]
    struct Gate {
        v3_ready: u64,
        purging: u64,
        halted: u64,
    }
    Ok(query::<_, Gate>(
        rows,
        "SELECT v3_ready,purging,halted FROM v2_registers WHERE id=1",
        &[],
    )?
    .first()
    .is_some_and(|r| r.v3_ready != 0 && r.purging == 0 && r.halted == 0))
}
/// A step may act only while this sweep is still the stored one. Steps that
/// depend on the mark must also finish within a day of taking it. Use the
/// time after the step's last await, not the alarm's start time.
fn current<B: SqlBackend>(rows: &SqlRows<B>, p: &Progress, now: u64) -> R<bool> {
    Ok(!mark_expired(p, now)
        && allowed(rows)?
        && rows.registers()?.account_incarnation == p.incarnation
        && progress(rows)?.as_ref() == Some(p))
}
fn mark_expired(p: &Progress, now: u64) -> bool {
    // Orphan cleanup no longer depends on the mark or its scan observations.
    p.phase != SweepPhase::Verify && now >= p.epoch.saturating_add(DAY)
}
/// The current time for a stale-mark decision, never earlier than the alarm's.
fn fresh(account: &EngramAccountDo, now: u64) -> u64 {
    clock(account).max(now)
}
fn fence<B: SqlBackend>(rows: &SqlRows<B>) -> R<AuditFence> {
    #[derive(Deserialize)]
    struct Snapshot {
        mutation_seq: u64,
        open: u64,
    }
    let f = query::<_, Snapshot>(rows,
        "SELECT audit_mutation_seq AS mutation_seq,
            EXISTS(SELECT 1 FROM v3_reservations INDEXED BY v3_reservations_state_expires_at WHERE state=0)
            OR EXISTS(SELECT 1 FROM v3_claim_batches INDEXED BY v3_claim_batches_state_domain_expires_at WHERE state IN (0,2)) AS open
         FROM v2_registers WHERE id=1", &[])?
        .pop().ok_or_else(|| error("set_corrupt"))?;
    Ok(AuditFence {
        reservations: u64::MAX,
        batches: 0,
        open: f.open,
        mutation_seq: Some(f.mutation_seq),
    })
}
fn audit_observe<B: SqlBackend>(rows: &SqlRows<B>, p: &mut Progress) -> R<()> {
    if p.audit_ok {
        // A reservation or claim batch can open and close while an R2
        // listing is in flight. Either mutation invalidates the comparison.
        p.audit_ok = if let Some(expected) = p.audit_fence.mutation_seq {
            #[derive(Deserialize)]
            struct Sequence {
                audit_mutation_seq: u64,
            }
            query::<_, Sequence>(
                rows,
                "SELECT audit_mutation_seq FROM v2_registers WHERE id=1",
                &[],
            )?
            .first()
            .is_some_and(|row| row.audit_mutation_seq == expected)
        } else {
            false
        };
    }
    Ok(())
}
fn halt<B: SqlBackend>(rows: &SqlRows<B>, reason: &str, now: u64) -> R<()> {
    rows.atomic(|| {
        exec(rows, "UPDATE v2_registers SET halted=1 WHERE id=1", &[])?;
        let mut p = match progress(rows)? {
            Some(p) => p,
            None => new_progress(rows, now, AuditFence::default())?,
        };
        p.health_reason = Some(format!("sweep_halted {reason}"));
        p.halted_at = Some(now);
        save(rows, &p, next_start(now))?;
        worker::console_error!("sweep_halted {reason}");
        Ok(())
    })
}
/// The word a stored halt reason goes by outside the account object. Reports
/// carry only these fixed words, so a new reason needs a word here; until then
/// it is reported as `other`. The `candidate_in_…` words mean that an object
/// about to be deleted is still referenced from the named place.
fn halt_word(stored: Option<&str>) -> &'static str {
    match stored.and_then(|s| s.strip_prefix("sweep_halted ")) {
        Some("set_corrupt") => "set_corrupt",
        Some("closure_digest_mismatch") => "closure_digest_mismatch",
        Some("intent_mismatch") => "intent_mismatch",
        Some("invalid_input") => "invalid_input",
        Some("C1") => "candidate_in_generation",
        Some("C2") => "candidate_in_entry_floor",
        Some("C5") => "candidate_in_session",
        Some("C6") => "candidate_in_session_index",
        Some("C7") => "candidate_in_reconstruction",
        Some("C8") => "candidate_in_chat_tail",
        Some("E1") => "candidate_in_recent_claim",
        _ => "other",
    }
}

/// A halt as it is stored. `since_ms` is missing if the halt was set without
/// a time and no report has looked at it yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Halt {
    pub(crate) reason: String,
    pub(crate) since_ms: Option<u64>,
}

pub(crate) fn stored_halt<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Halt>> {
    #[derive(Deserialize)]
    struct Flag {
        halted: u64,
    }
    if query::<_, Flag>(rows, "SELECT halted FROM v2_registers WHERE id=1", &[])?
        .first()
        .is_none_or(|row| row.halted == 0)
    {
        return Ok(None);
    }
    let p = progress(rows)?;
    Ok(Some(Halt {
        reason: halt_word(p.as_ref().and_then(|p| p.health_reason.as_deref())).into(),
        since_ms: p.and_then(|p| p.halted_at),
    }))
}

/// Progress of a cleanup that has not run yet. A new run may begin over it.
fn idle_progress(first_due: u64) -> Progress {
    Progress {
        finished: true,
        first_due_at: Some(first_due),
        ..blank_progress(0, [0; 16], AuditFence::default())
    }
}

/// When the last run that got through all its phases completed its scan, as
/// `last_completed_at` has it. That field alone doesn't tell: it is already
/// set when a run has only listed the objects and still has to delete. Only
/// the last phase finishes a run in `Verify`; an abandoned or resumed one is
/// finished in another phase.
fn last_finished(p: &Progress) -> Option<u64> {
    if p.finished && p.phase == SweepPhase::Verify {
        p.last_completed_at
    } else {
        p.last_finished_at
    }
}

/// When the first cleanup was due, for an account where none has finished.
/// Progress stored before this time was kept has only the time of its own run.
fn first_due(p: &Progress) -> Option<u64> {
    p.first_due_at
        .or_else(|| (p.epoch != 0).then(|| scheduled_slot(p.epoch)))
}

/// Since when the cleanup hasn't finished, if that is too long ago.
///
/// A healthy account can't get here. A new one counts from the time its first
/// cleanup was due, not from its enrollment. One with nothing to delete still
/// runs the cleanup every day, and an empty run finishes like any other. A
/// backup wipe deletes the task row that all of these times are in, so the
/// account counts as new afterwards; while it is wiped, `problem` doesn't ask,
/// and an account being purged sends no report. After a long halt, the time
/// counts from the moment a person lifted it, or the account would be reported
/// before its next run could start.
fn overdue(task: &Task, p: Option<&Progress>, now: u64) -> Option<u64> {
    let since = match p {
        // The first run replaces the empty cursor before it does anything
        // else, so until then the deadline is still the original one.
        None => task.deadline,
        Some(p) => last_finished(p).or_else(|| first_due(p))?,
    };
    let counted_from = since.max(p.and_then(|p| p.resumed_at).unwrap_or(0));
    (now.saturating_sub(counted_from) >= OVERDUE_MS).then_some(since)
}

fn figures_add_up(state: &AccountStateRegisters) -> bool {
    state
        .registers
        .as_ref()
        .is_some_and(|r| r.live_bytes().is_ok() && r.live_objects().is_ok())
}

/// Whether this account's stored figures contradict each other, so that the
/// normal report refuses them.
pub(crate) fn figures_mismatch<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    let state = rows.read_account_state()?;
    Ok(state.v3_ready && !figures_add_up(&state))
}

/// The stored figures of such an account, each clamped to a whole number that
/// the receiver takes: 0 up to the largest integer JavaScript holds exactly.
pub(crate) fn clamped_figures<B: SqlBackend>(rows: &SqlRows<B>) -> R<Figures> {
    let clamp = |value: &str| format!("MIN(MAX({value},0),9007199254740991)");
    let sql = format!(
        "SELECT {} AS used_bytes,{} AS quota_bytes,{} AS live,{} AS delete_pending,{} AS claimed
         FROM v2_registers WHERE id=1",
        clamp("used_bytes"),
        clamp("quota_bytes"),
        clamp("claimed_objects-pending_claim_objects-abandoned_kept_objects-deleting_objects"),
        clamp("deleting_objects"),
        clamp("pending_claim_objects"),
    );
    query(rows, &sql, &[])?
        .pop()
        .ok_or_else(|| error("v3_registers_missing"))
}

/// What keeps this account's cleanup from working: a halt, or else figures
/// that don't add up, or else no finished run for too long. Only a halt is
/// stored as such and can be lifted; the others end when their cause does.
pub(crate) fn problem<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<Option<Halt>> {
    let state = rows.read_account_state()?;
    if !state.v3_ready {
        return Ok(None);
    }
    if let Some(halt) = stored_halt(rows)? {
        return Ok(Some(halt));
    }
    let p = progress(rows)?;
    if !figures_add_up(&state) {
        return Ok(Some(Halt {
            reason: "figures_mismatch".into(),
            since_ms: p.and_then(|p| p.figures_mismatch_at),
        }));
    }
    let since = task(rows)?.and_then(|task| overdue(&task, p.as_ref(), now));
    Ok(since.map(|since| Halt {
        reason: "not_completed".into(),
        since_ms: Some(since),
    }))
}

/// The problem for the hourly report, which needs a time. A halt stored
/// without one and figures that don't add up get the time of the first report
/// that sees them, and keep it until they are gone.
pub(crate) fn dated_problem<B: SqlBackend>(
    rows: &SqlRows<B>,
    now: u64,
) -> R<Option<(String, u64)>> {
    rows.atomic(|| {
        let found = problem(rows, now)?;
        let mut stored = progress(rows)?;
        if let Some(p) = stored.as_mut() {
            if p.figures_mismatch_at.is_some() && !figures_mismatch(rows)? {
                p.figures_mismatch_at = None;
                save(rows, p, next_start(now))?;
            }
        }
        let Some(found) = found else {
            return Ok(None);
        };
        if let Some(since) = found.since_ms {
            return Ok(Some((found.reason, since)));
        }
        let mut p = match stored {
            Some(p) => p,
            None => idle_progress(task(rows)?.map_or_else(|| next_start(now), |t| t.deadline)),
        };
        if stored_halt(rows)?.is_some() {
            p.halted_at = Some(now);
        } else {
            p.figures_mismatch_at = Some(now);
        }
        save(rows, &p, next_start(now))?;
        Ok(Some((found.reason, now)))
    })
}

/// What a person needs to judge a halt. The numbers are the stored ones, read
/// without any checked derivation: on a halted account they may not add up,
/// and that is what the person is looking for. Reads the register and task
/// rows and counts generations and sessions, never object rows or listings.
pub(crate) fn control_figures<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<serde_json::Value> {
    #[derive(Deserialize)]
    struct Stored {
        used_bytes: i64,
        claimed_bytes: i64,
        quota_bytes: i64,
        open_claim_count: i64,
        generations: u64,
        containers: u64,
    }
    let f = query::<_, Stored>(
        rows,
        "SELECT used_bytes,claimed_bytes,quota_bytes,open_claim_count,
            (SELECT COUNT(*) FROM v3_generations) AS generations,
            (SELECT COUNT(*) FROM v3_containers) AS containers
         FROM v2_registers WHERE id=1",
        &[],
    )?
    .pop()
    .ok_or_else(|| error("v3_registers_missing"))?;
    let quota = u64::try_from(f.quota_bytes).map(engram_core::cloud::rows::effective_quota);
    Ok(serde_json::json!({
        "cleanup_halted": problem(rows, now)?,
        "used_bytes": f.used_bytes,
        "charged_bytes": f.claimed_bytes,
        "quota_bytes": quota.map_or(serde_json::json!(f.quota_bytes), |quota| quota.into()),
        "generations": f.generations,
        "containers": f.containers,
        "open_claims": f.open_claim_count,
        "last_completed_ms": progress(rows)?.as_ref().and_then(last_finished),
        "next_due_ms": task(rows)?.map(|t| t.deadline),
    }))
}

/// Lift the halt if it is still the expected one; false if it isn't. The
/// stopped run is marked finished instead of left to continue: the next daily
/// alarm then begins a new run, whose mark replaces the stopped run's mark and
/// its unfinished scan before anything reads them. Candidates and deletion
/// batches from completed scans stay, and the new run checks them again.
pub(crate) fn resume<B: SqlBackend>(rows: &SqlRows<B>, expected: &Halt, now: u64) -> R<bool> {
    rows.atomic(|| {
        if stored_halt(rows)?.as_ref() != Some(expected) {
            return Ok(false);
        }
        exec(rows, "UPDATE v2_registers SET halted=0 WHERE id=1", &[])?;
        if let Some(mut p) = progress(rows)? {
            // The stopped run must not count as a completed one, which is what
            // being finished in the last phase means.
            p.last_finished_at = last_finished(&p);
            p.finished = true;
            p.phase = SweepPhase::Scan;
            p.health_reason = None;
            p.halted_at = None;
            p.resumed_at = Some(now);
            save(rows, &p, next_start(now))?;
        }
        arm(rows, now)?;
        Ok(true)
    })
}

fn prefix<B: SqlBackend>(rows: &SqlRows<B>) -> R<String> {
    let first = rows
        .chain_page(0, None)?
        .rows
        .into_iter()
        .next()
        .ok_or_else(|| error("set_corrupt"))?;
    let record =
        engram_core::control::record_from_bytes(&first.wire).ok_or_else(|| error("set_corrupt"))?;
    if let engram_core::control::RecordBody::Genesis { account_id, .. } = record.body {
        Ok(format!("{}/", crate::hex(&account_id)))
    } else {
        Err(error("set_corrupt"))
    }
}
fn mark_owner(seq: u64) -> OwnerKey {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&seq.to_be_bytes());
    OwnerKey {
        kind: 4,
        id,
        version: 0,
    }
}
fn new_progress<B: SqlBackend>(rows: &SqlRows<B>, now: u64, f: AuditFence) -> R<Progress> {
    Ok(blank_progress(
        now,
        rows.registers()?.account_incarnation,
        f,
    ))
}
fn blank_progress(epoch: u64, incarnation: Id, f: AuditFence) -> Progress {
    Progress {
        epoch,
        incarnation,
        phase: SweepPhase::Scan,
        cursor: String::new(),
        listed_end: false,
        orphan_intent_cursor: None,
        missing_after: None,
        verified_after: None,
        verified_batch: None,
        verified_members: Vec::new(),
        reconciled: false,
        seq: 0,
        batches: 0,
        anomalies: 0,
        list_steps: 0,
        listed: 0,
        audit_ok: f.open == 0,
        audit_fence: f,
        health_reason: None,
        halted_at: None,
        last_completed_at: None,
        orphan_set_counts: None,
        audit: None,
        finished: false,
        last_finished_at: None,
        first_due_at: None,
        resumed_at: None,
        figures_mismatch_at: None,
    }
}

/// Halt, detailed v3 and numeric-count fields, then the late-upload drain
/// deadline after a repeat backup wipe if one is running.
type StateFields = (
    serde_json::Value,
    serde_json::Value,
    serde_json::Value,
    Option<u64>,
);

/// Project the account state's halt, detailed v3 and numeric-count fields from
/// one register snapshot. Only ready or halted accounts need a sweep task read.
pub(crate) fn state_fields<B: SqlBackend>(rows: &SqlRows<B>) -> R<StateFields> {
    let row = rows.read_account_state()?;
    let counts = row.counts();
    let drain = row.backup_wipe_draining_until;
    if !row.v3_ready && !row.halted {
        return Ok((
            serde_json::Value::Null,
            serde_json::Value::Null,
            counts,
            drain,
        ));
    }
    let p = progress(rows)?;
    let sweep_halted = if !row.halted {
        serde_json::Value::Null
    } else {
        serde_json::json!({"reason":p.as_ref().and_then(|p|p.health_reason.as_deref()).and_then(|s|s.strip_prefix("sweep_halted ")).unwrap_or("set_corrupt"),"at_ms":p.as_ref().and_then(|p|p.halted_at).unwrap_or(0).to_string()})
    };
    if !row.v3_ready {
        return Ok((sweep_halted, serde_json::Value::Null, counts, drain));
    }
    let Some((r, live_bytes, live_objects)) = row.registers.and_then(|r| {
        let live_bytes = r.live_bytes().ok()?;
        let live_objects = r.live_objects().ok()?;
        Some((r, live_bytes, live_objects))
    }) else {
        worker::console_error!("engram_sweep_corrupt_registers");
        return Ok((sweep_halted, serde_json::Value::Null, counts, drain));
    };
    let phase = match p.as_ref() {
        None => "idle",
        Some(p) if p.finished => "idle",
        Some(p) => match p.phase {
            SweepPhase::Mark => "mark",
            SweepPhase::Scan => "scan",
            SweepPhase::Delete | SweepPhase::Verify => "delete",
        },
    };
    let orphan_set_warning = p
        .as_ref()
        .and_then(|p| p.orphan_set_counts)
        .is_some_and(|counts| {
            counts.live_owner_keys > ORPHAN_LIVE_OWNER_WARNING
                || counts.wall_time_ms > ORPHAN_WALL_TIME_WARNING_MS
        });
    let v3 = serde_json::json!({
        "registers":{
            "used_bytes":r.used_bytes.to_string(),"unspent_allotment":r.unspent_allotment.to_string(),
            "claimed_bytes":r.claimed_bytes.to_string(),"claimed_objects":r.claimed_objects.to_string(),
            "pending_claim_bytes":r.pending_claim_bytes.to_string(),"pending_claim_objects":r.pending_claim_objects.to_string(),
            "abandoned_kept_bytes":r.abandoned_kept_bytes.to_string(),"abandoned_kept_objects":r.abandoned_kept_objects.to_string(),
            "deleting_bytes":r.deleting_bytes.to_string(),"deleting_objects":r.deleting_objects.to_string(),
            "live_bytes":live_bytes.to_string(),"live_objects":live_objects.to_string(),
            "wrapper_bytes":r.wrapper_bytes.to_string(),"uploaded_bytes":r.uploaded_bytes.to_string()
        },
        "sweep":{"phase":phase,"epoch":p.as_ref().map(|p|p.epoch).unwrap_or(0).to_string(),"last_completed_at_ms":p.and_then(|p|p.last_completed_at).map(|n|n.to_string()),"orphan_set_warning":orphan_set_warning}
    });
    Ok((sweep_halted, v3, counts, drain))
}
fn release_mark<B: SqlBackend>(rows: &SqlRows<B>, store: &SqlStore<'_, B>) -> R<()> {
    if let Some(mark) = store.mark_for(&[]).map_err(core)? {
        super::set_store::SetStore::new(rows)
            .map_err(core)?
            .delete_set(mark_owner(mark.seq))
            .map_err(core)?;
    }
    exec(rows, "DELETE FROM v3_candidates WHERE epoch=1", &[])?;
    exec(
        rows,
        "UPDATE v3_sweep SET payload=NULL,mark_owner=NULL,scan_cursor=NULL WHERE id=1",
        &[],
    )
}

fn release_orphaned_sets<B: SqlBackend>(rows: &SqlRows<B>) -> R<OrphanSetCounts> {
    // The Worker clock may report zero for synchronous work; the live-key
    // count still warns when the pass's working set grows.
    let started_at = wall_clock_ms();
    let mut live = std::collections::BTreeSet::new();
    #[derive(Deserialize)]
    struct SetOwner {
        #[serde(with = "serde_bytes")]
        id: Vec<u8>,
    }
    SqlStore::existing(rows)
        .visit_container_set_owners(|owner| {
            live.insert(owner.encode().to_vec());
        })
        .map_err(core)?;
    let mut cursor = Vec::new();
    loop {
        let page = query::<_, SetOwner>(
            rows,
            "SELECT index_id AS id FROM v3_index_sets WHERE index_id>? ORDER BY index_id LIMIT 256",
            &[blob(&cursor)],
        )?;
        for owner in &page {
            let id = owner.id.as_slice().try_into().map_err(error)?;
            live.insert(OwnerKey::index(id).encode().to_vec());
        }
        if page.len() < 256 {
            break;
        }
        cursor.clone_from(&page.last().ok_or_else(|| error("set_corrupt"))?.id);
    }
    #[derive(Deserialize)]
    struct GenerationOwner {
        #[serde(with = "serde_bytes")]
        device: Vec<u8>,
        rank: u64,
        set_version: u32,
    }
    let mut device = Vec::new();
    let mut rank = 0;
    loop {
        let page=query::<_,GenerationOwner>(rows,"SELECT device,rank,set_version FROM v3_generations WHERE (device,rank)>(?,?) ORDER BY device,rank LIMIT 256",&[blob(&device),integer(rank)?])?;
        for generation in &page {
            live.insert(
                OwnerKey::generation(
                    generation.device.as_slice().try_into().map_err(error)?,
                    generation.rank,
                    generation.set_version,
                )
                .encode()
                .to_vec(),
            );
        }
        if page.len() < 256 {
            break;
        }
        let last = page.last().ok_or_else(|| error("set_corrupt"))?;
        device.clone_from(&last.device);
        rank = last.rank;
    }
    // The descriptors, including unfinished index declarations, are the
    // authority on chunk ownership, not the result of the R2 listing.
    SqlStore::existing(rows)
        .visit_orphan_descriptors(|record| {
            let payload = super::retention::record_payload(record)?;
            match payload.first() {
                Some(0) => {}
                Some(1) if payload.len() >= 22 => {
                    let id = payload[2..18].try_into().map_err(|_| Refusal::SetCorrupt)?;
                    let version = u32::from_le_bytes(
                        payload[18..22]
                            .try_into()
                            .map_err(|_| Refusal::SetCorrupt)?,
                    );
                    live.insert(
                        OwnerKey {
                            kind: payload[1],
                            id,
                            version,
                        }
                        .encode()
                        .to_vec(),
                    );
                }
                _ => return Err(Refusal::SetCorrupt),
            }
            Ok(())
        })
        .map_err(core)?;
    #[derive(Deserialize)]
    struct Owner {
        #[serde(with = "serde_bytes")]
        owner_key: Vec<u8>,
    }
    let mut cursor = Vec::new();
    let mut unknown = std::collections::BTreeSet::new();
    let mut chunk_owner_keys_scanned = 0;
    loop {
        let page=query::<_,Owner>(rows,"SELECT DISTINCT owner_key FROM v3_set_chunks WHERE owner_key>? ORDER BY owner_key LIMIT 256",&[blob(&cursor)])?;
        chunk_owner_keys_scanned += page.len();
        for owner in &page {
            // Only kinds whose lifetime is mapped above may be collected.
            // Future owner kinds must remain safe until their table is added.
            let kind = owner.owner_key.first().copied().unwrap_or(0);
            if owner.owner_key.len() != 24 || !OWNER_TABLES.iter().any(|(known, _)| *known == kind)
            {
                if unknown.insert(kind) {
                    worker::console_error!("engram_sweep_unknown_set_owner {kind}");
                }
                continue;
            }
            if !live.contains(&owner.owner_key) {
                exec(
                    rows,
                    "DELETE FROM v3_set_chunks WHERE owner_key=?",
                    &[blob(&owner.owner_key)],
                )?;
            }
        }
        if page.len() < 256 {
            break;
        }
        cursor = page
            .last()
            .ok_or_else(|| error("set_corrupt"))?
            .owner_key
            .clone();
    }
    Ok(OrphanSetCounts {
        live_owner_keys: live.len(),
        chunk_owner_keys_scanned,
        wall_time_ms: wall_clock_ms().saturating_sub(started_at),
    })
}
fn begin<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    if !allowed(rows)? {
        return Ok(false);
    }
    let store = SqlStore::new(rows).map_err(core)?;
    rows.atomic(|| {
        let previous = progress(rows)?;
        if let Some(p) = previous.as_ref() {
            if !p.finished || scheduled_slot(now) <= scheduled_slot(p.epoch) {
                return Ok(false);
            }
        }
        let f = fence(rows)?;
        let mut p = new_progress(rows, now, f)?;
        p.first_due_at = Some(scheduled_slot(now));
        if let Some(previous) = previous {
            p.last_finished_at = last_finished(&previous);
            p.first_due_at = match p.last_finished_at {
                Some(_) => None,
                None => first_due(&previous),
            };
            p.resumed_at = previous.resumed_at;
            p.figures_mismatch_at = previous.figures_mismatch_at;
            p.last_completed_at = previous.last_completed_at;
            p.orphan_set_counts = previous.orphan_set_counts;
        }
        save(rows, &p, now)?;
        let seq = match store.stream_mark(now) {
            Ok((_, seq)) => seq,
            Err(reason) => {
                halt(rows, reason.code(), now)?;
                return Ok(false);
            }
        };
        let owner = mark_owner(seq);
        exec(
            rows,
            "UPDATE v3_sweep SET epoch=?,mark_owner=?,scan_cursor='' WHERE id=1",
            &[blob(now.to_be_bytes()), blob(owner.encode())],
        )?;
        Ok(true)
    })
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn alarm<B: SqlBackend + 'static>(
    _task: super::routes::AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    let before = sweep_cost(rows);
    if task(rows)
        .map_err(error_to_worker)?
        .is_some_and(|t| t.deadline > now)
    {
        return Response::ok("sweep not due");
    }
    let retry =
        super::alarms::consume_for_test(rows, SWEEP_TASK, "", now).map_err(error_to_worker)?;
    let (response, next) = page(rows, account, now).await?;
    super::alarms::finish(rows, SWEEP_TASK, "", retry, next).map_err(error_to_worker)?;
    let after = sweep_cost(rows);
    let mut response = response;
    response.headers_mut().set(
        "x-engram-test-sweep-cost",
        &serde_json::to_string(&std::array::from_fn::<_, 7, _>(|i| after[i] - before[i]))?,
    )?;
    Ok(response)
}

#[cfg(feature = "test-hooks")]
fn sweep_cost<B: SqlBackend>(rows: &SqlRows<B>) -> [u64; 7] {
    use std::sync::atomic::Ordering::Relaxed;

    let counters = rows.counting().counters();
    let usage = counters.metered_usage();
    [
        usage.do_sql_rows_read,
        usage.do_sql_rows_written,
        counters.phases.cleanup_chunk_bytes.load(Relaxed),
        counters.phases.sql_statements.load(Relaxed),
        counters.phases.mark_verified_bytes.load(Relaxed),
        usage.r2_class_a_ops,
        usage.r2_class_b_ops,
    ]
}

fn error_to_worker(error: RowsError) -> worker::Error {
    worker::Error::RustError(error.to_string())
}

pub(super) async fn page<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<(Response, Option<u64>)> {
    // Keep the time the first cleanup was due before the run can fail: the
    // task's deadline moves with every retry.
    if allowed(rows).map_err(error_to_worker)? && progress(rows).map_err(error_to_worker)?.is_none()
    {
        save(rows, &idle_progress(scheduled_slot(now)), now).map_err(error_to_worker)?;
    }
    let response = run(rows, account, now, None).await?;
    let store = SqlStore::existing(rows);
    let failed = |code: Refusal| worker::Error::RustError(code.code().into());
    let next = if !allowed(rows).map_err(error_to_worker)? {
        next_start(now)
    } else if store.replacement_expiry_pending(now).map_err(failed)?
        || store.replacement_receipts_due(now).map_err(failed)?
    {
        fresh(account, now)
    } else {
        match progress(rows).map_err(error_to_worker)? {
            Some(p) if !p.finished => fresh(account, now),
            Some(p) => next_epoch_start(now, p.epoch),
            None => next_start(now),
        }
    };
    Ok((response, Some(next)))
}
#[cfg(feature = "test-hooks")]
pub(crate) async fn run_phase<B: SqlBackend + 'static>(
    phase: SweepPhase,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    let mut response = run(rows, account, now, Some(phase)).await?;
    if matches!(phase, SweepPhase::Mark) {
        let count = SqlStore::new(rows)
            .map_err(|e| worker::Error::RustError(e.code().into()))?
            .mark_count()
            .map_err(|e| worker::Error::RustError(e.code().into()))?;
        response
            .headers_mut()
            .set("x-engram-mark-count", &count.to_string())?;
    }
    Ok(response)
}

async fn run<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
    requested: Option<SweepPhase>,
) -> Result<Response> {
    let result = run_inner(rows, account, now, requested).await;
    match result {
        Ok(message) => Response::ok(message),
        Err(e) => {
            let text = e.to_string();
            if ["set_corrupt", "closure_digest_mismatch", "intent_mismatch"]
                .iter()
                .any(|s| text.contains(s))
            {
                let reason = if text.contains("closure_digest_mismatch") {
                    "closure_digest_mismatch"
                } else if text.contains("intent_mismatch") {
                    "intent_mismatch"
                } else {
                    "set_corrupt"
                };
                halt(rows, reason, now).map_err(|e| worker::Error::RustError(e.to_string()))?;
                return Response::from_json(
                    &serde_json::json!({"code":"sweep_halted","reason":reason}),
                )
                .map(|r| r.with_status(409));
            }
            Err(worker::Error::RustError(text))
        }
    }
}
async fn run_inner<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
    requested: Option<SweepPhase>,
) -> R<&'static str> {
    if account.sweep_frozen().await.map_err(error)? || !allowed(rows)? {
        return Ok("sweep disabled");
    }
    let store = SqlStore::new(rows).map_err(core)?;
    if matches!(requested, None | Some(SweepPhase::Mark)) {
        if store.expire_replacements(now).map_err(core)? {
            return Ok("sweep is expiring replacements");
        }
        if store.prune_replacement_receipts(now).map_err(core)? {
            return Ok("sweep is pruning replacement receipts");
        }
    }
    if let Some(p) = progress(rows)? {
        if abandon_stale(rows, &store, p, now)? {
            return Ok("sweep abandoned");
        }
    }
    if requested == Some(SweepPhase::Mark) || progress(rows)?.is_none_or(|p| p.finished) {
        if requested.is_none() {
            crate::do_rows::route("sweep-mark");
        }
        begin(rows, now)?;
        return Ok("sweep marked");
    }
    let steps = if requested.is_some() { STEPS } else { 1 };
    #[cfg(feature = "test-hooks")]
    let steps = account
        .v3_hooks
        .borrow()
        .sweep_steps
        .unwrap_or(steps)
        .min(steps);
    for _ in 0..steps {
        if account.sweep_frozen().await.map_err(error)? || !allowed(rows)? {
            return Ok("sweep disabled");
        }
        let Some(p) = progress(rows)? else {
            return Ok("sweep idle");
        };
        if p.finished {
            break;
        }
        // Every step rechecks the one-day mark limit: earlier steps of this
        // alarm awaited R2 and may have carried it past the deadline.
        if abandon_stale(rows, &store, p.clone(), fresh(account, now))? {
            return Ok("sweep abandoned");
        }
        if let Some(phase) = requested {
            let matches = phase == p.phase
                || (phase == SweepPhase::Verify && p.phase == SweepPhase::Scan && p.listed_end);
            if !matches {
                break;
            }
        }
        let is_alarm = requested.is_none();
        if is_alarm {
            crate::do_rows::route(match p.phase {
                SweepPhase::Mark => "sweep-mark",
                SweepPhase::Scan => "sweep-scan",
                SweepPhase::Delete => "sweep-delete",
                SweepPhase::Verify => "sweep-orphan-intents",
            });
        }
        match p.phase {
            SweepPhase::Scan => scan_step(rows, account, p, now, is_alarm).await?,
            SweepPhase::Delete => delete_step(rows, account, p, now).await?,
            SweepPhase::Verify => {
                orphan_intent_step(rows, account, p, now).await?;
                break;
            }
            SweepPhase::Mark => return Err(error("set_corrupt")),
        }
    }
    Ok("sweep advanced")
}

/// Abandon an unfinished sweep whose mark is a day old at `now`. Releasing the
/// mark leaves the completed candidates and the event watermark untouched.
fn abandon_stale<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    mut p: Progress,
    now: u64,
) -> R<bool> {
    if p.finished || !mark_expired(&p, now) {
        return Ok(false);
    }
    rows.atomic(|| {
        release_mark(rows, store)?;
        p.finished = true;
        save(rows, &p, next_start(now))
    })?;
    Ok(true)
}

fn direct_id(prefix: &str, key: &str) -> Option<Id> {
    let name = key.strip_prefix(prefix)?;
    if name.len() != 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    crate::decode_hex(name)
}
fn next_batch(p: &mut Progress) -> R<Id> {
    p.seq = p.seq.checked_add(1).ok_or_else(|| error("set_corrupt"))?;
    let mut id = [0; 16];
    id[..8].copy_from_slice(&p.epoch.to_be_bytes());
    id[8..].copy_from_slice(&p.seq.to_be_bytes());
    Ok(id)
}
/// Count one listing page's charged bytes and merge it from the same snapshot
/// of uncharged membership, including when the merge cannot reserve a retry.
fn merge_page<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    objects: &[Object],
    listed: u64,
    now: u64,
    retry_batch: Option<Id>,
) -> R<(u64, decide::ScanMerge)> {
    store
        .transaction(|| {
            store.cache_scan_uncharged(objects)?;
            let mut listed = listed;
            for object in objects {
                if !store.uncharged(object.id)? {
                    listed = listed
                        .checked_add(object.wire_len)
                        .ok_or(Refusal::SetCorrupt)?;
                }
            }
            let mut merged = decide::scan_merge(store, objects, now, retry_batch)?;
            // Batches left pending by an abandoned sweep still protect their member object IDs.
            // Keep those objects for a later scan rather than exceed the limit.
            if !merged.retried.is_empty()
                && pending_batches(rows).map_err(super::set_store::storage_error)?
                    >= u64::from(MAX_BATCHES)
            {
                merged = decide::scan_merge(store, objects, now, None)?;
            }
            Ok((listed, merged))
        })
        .map_err(core)
}
/// Deletion batches not yet Deleted; each one fences its members.
fn pending_batches<B: SqlBackend>(rows: &SqlRows<B>) -> R<u64> {
    #[derive(Deserialize)]
    struct Count {
        n: u64,
    }
    Ok(query::<_, Count>(
        rows,
        "SELECT COUNT(*) AS n FROM v3_deletion_batches WHERE state!=2",
        &[],
    )?
    .first()
    .ok_or_else(|| error("set_corrupt"))?
    .n)
}

async fn scan_step<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    mut p: Progress,
    now: u64,
    is_alarm: bool,
) -> R<()> {
    let store = SqlStore::new(rows).map_err(core)?;
    let prefix = prefix(rows)?;
    let bucket = account.env.bucket("ENGRAM_OBJECTS").map_err(error)?;
    if !p.listed_end {
        // The service can return a short, truncated page. Only truncated=false
        // completes a listing; the cursor advances even across foreign keys.
        let limit = 1000;
        #[cfg(feature = "test-hooks")]
        let (limit, fixture) = {
            let controls = account.v3_hooks.borrow();
            (
                controls.sweep_list_limit.unwrap_or(limit),
                controls.sweep_list_fixture,
            )
        };
        #[cfg(not(feature = "test-hooks"))]
        let fixture: Option<(u32, u32)> = None;
        let page = if fixture.is_some() {
            None
        } else {
            let mut list = bucket
                .list()
                .prefix(prefix.clone())
                .delimiter("/")
                .limit(limit);
            if !p.cursor.is_empty() {
                list = list.start_after(p.cursor.clone());
            }
            Some(list.execute().await.map_err(error)?)
        };
        // One list call is one Class A operation, however many keys the page holds.
        rows.counting()
            .counters()
            .add_usage(crate::metering::MeterDelta {
                r2_class_a_ops: 1,
                ..Default::default()
            });
        if account.sweep_frozen().await.map_err(error)? || !current(rows, &p, fresh(account, now))?
        {
            return Ok(());
        }
        let mut objects = Vec::new();
        let mut cursor = p.cursor.clone();
        let truncated = if let Some(page) = page {
            for object in page.objects() {
                let key = object.key();
                cursor = cursor.max(key.clone());
                if let Some(id) = direct_id(&prefix, &key) {
                    objects.push(Object {
                        id,
                        wire_len: object.size(),
                        uploaded_at: object.uploaded().as_millis(),
                    });
                } else {
                    worker::console_error!("engram_sweep_foreign_key {key}");
                }
            }
            for common in page.delimited_prefixes() {
                cursor = cursor.max(common);
            }
            page.truncated()
        } else {
            #[cfg(feature = "test-hooks")]
            if let Some((start, end)) = fixture {
                // Generate a sorted R2 listing without 100,000 fixture PUTs.
                let start = direct_id(&prefix, &cursor).map_or(start, |id| {
                    u32::from_be_bytes(id[12..].try_into().unwrap()).saturating_add(1)
                });
                let stop = start.saturating_add(limit).min(end);
                for n in start..stop {
                    objects.push(Object {
                        id: seed_id(n),
                        wire_len: 7,
                        uploaded_at: 0,
                    });
                }
                if let Some(last) = objects.last() {
                    cursor = format!("{prefix}{}", crate::hex(&last.id));
                }
                stop < end
            } else {
                return Err(error("missing listing fixture"));
            }
            #[cfg(not(feature = "test-hooks"))]
            return Err(error("missing listing page"));
        };
        if truncated && cursor <= p.cursor {
            return Err(error("R2 listing cursor did not advance"));
        }
        // Listing awaits are over. Classification, the retry claim check and
        // every write for this page share one transaction with no await, so
        // the contributors a retry is checked against are still current when
        // its fence is installed.
        let halted = rows.atomic(|| {
            // Retry batches count towards this epoch's MAX_BATCHES limit.
            // Admission loads every unfinished batch's members at once and
            // refuses more than MAX_BATCHES of them as corrupt.
            // The batch number is taken only if a retry batch is created.
            let mut reserved = p.clone();
            let retry_batch = if p.batches < MAX_BATCHES {
                Some(next_batch(&mut reserved)?)
            } else {
                None
            };
            let (listed, merged) = merge_page(rows, &store, &objects, p.listed, now, retry_batch)?;
            if let Some(kind) = merged.halt {
                return Ok(Some(kind));
            }
            store.apply(&merged.effects).map_err(core)?;
            if !merged.retried.is_empty() {
                worker::console_error!("engram_sweep_delete_retry {}", merged.retried.len());
                p.seq = reserved.seq;
                p.batches += 1;
            }
            audit_observe(rows, &mut p)?;
            p.listed = listed;
            p.list_steps += 1;
            p.cursor = cursor;
            p.listed_end = !truncated;
            exec(
                rows,
                "UPDATE v3_sweep SET scan_cursor=? WHERE id=1",
                &[SqlParam::Text(p.cursor.clone())],
            )?;
            save(rows, &p, now)?;
            Ok(None)
        })?;
        if let Some(kind) = halted {
            halt(rows, &format!("{kind:?}"), now)?;
        }
        return Ok(());
    }
    let mut candidates = store
        .candidate_page(p.missing_after, CLEANUP_WINDOW + 1)
        .map_err(core)?;
    let full_range = candidates.len() > CLEANUP_WINDOW;
    candidates.truncate(CLEANUP_WINDOW);
    let range_end = candidates.last().map(|c| c.object.id);
    let missing = decide::missing_from(&store, candidates).map_err(core)?;
    if let Some(c) = missing.into_iter().next() {
        if is_alarm {
            crate::do_rows::route("sweep-scan-confirm-missing");
        }
        let object = bucket
            .head(format!("{prefix}{}", crate::hex(&c.object.id)))
            .await
            .map_err(error)?;
        meter_class_b(rows);
        #[cfg(feature = "test-hooks")]
        missing_head_race(rows, account, &bucket, &prefix, c.object.id).await?;
        if account.sweep_frozen().await.map_err(error)? || !current(rows, &p, fresh(account, now))?
        {
            return Ok(());
        }
        rows.atomic(|| {
            audit_observe(rows, &mut p)?;
            if object.is_none() {
                worker::console_error!(
                    "engram_sweep_missing_candidate {}",
                    crate::hex(&c.object.id)
                );
                let id = next_batch(&mut p)?;
                // The alarm's start time judges pin expiry and restore grace
                // conservatively: both stay protective for longer.
                store
                    .apply(&decide::confirm_missing(&store, c.object.id, id, now).map_err(core)?)
                    .map_err(core)?;
            }
            p.missing_after = Some(c.object.id);
            save(rows, &p, now)
        })?;
        return Ok(());
    }
    if full_range {
        p.missing_after = range_end;
        return save(rows, &p, now);
    }
    // The final range is classified too. Save its cursor with the history
    // progress. Between wakes settlement can add abandoned candidates, but
    // they are never eligible for missing confirmation.
    let missing_after = range_end.or(p.missing_after);
    if let Some(d) = store.deletion_page(p.verified_after, true).map_err(core)? {
        if is_alarm {
            crate::do_rows::route("sweep-scan-verify-history");
        }
        if d.members.len() > 1000 {
            return Err(error("set_corrupt"));
        }
        let resume = p.verified_batch == Some(d.batch_id);
        let position = if resume { p.verified_members.len() } else { 0 };
        let members = d
            .members
            .get(position..)
            .ok_or_else(|| error("set_corrupt"))?;
        if !members.is_empty() {
            let observed: Vec<_> = stream::iter(members.iter().take(VERIFY_HEAD_PAGE))
                .map(|m| {
                    let id = m.object.id;
                    let key = format!("{prefix}{}", crate::hex(&id));
                    let bucket = &bucket;
                    async move {
                        #[cfg(feature = "test-hooks")]
                        {
                            account.v3_hooks.borrow_mut().verification_heads_started += 1;
                        }
                        let object = bucket.head(key).await;
                        #[cfg(feature = "test-hooks")]
                        let object = verification_head_result(account, id, object).await;
                        let object = object.map_err(error)?;
                        meter_class_b(rows);
                        #[cfg(feature = "test-hooks")]
                        super::hooks::after_await(
                            account,
                            super::hooks::CrashPoint::VerificationHead,
                        )
                        .map_err(error)?;
                        Ok::<_, RowsError>((id, object.map(|o| o.uploaded().as_millis())))
                    }
                })
                // Progress is a prefix of the member list, even if HEADs finish out of order.
                .buffered(VERIFY_HEAD_CONCURRENCY)
                .try_collect()
                .await?;
            let frozen = account.sweep_frozen().await.map_err(error)?;
            #[cfg(feature = "test-hooks")]
            super::hooks::after_await(account, super::hooks::CrashPoint::VerificationHeadFence)
                .map_err(error)?;
            if frozen || !current(rows, &p, fresh(account, now))? {
                return Ok(());
            }
            rows.atomic(|| {
                // Older cursors did not identify their batch. Restart them
                // rather than applying observations to a different batch.
                if !resume {
                    p.verified_members.clear();
                }
                p.verified_batch = Some(d.batch_id);
                p.verified_members.extend(observed);
                p.missing_after = missing_after;
                audit_observe(rows, &mut p)?;
                save(rows, &p, now)
            })?;
            if p.verified_members.len() < d.members.len() {
                return Ok(());
            }
        }
        // Persist the last observations before deleting the intent, just as on
        // earlier pages. A retry (including after rollback) can finish the batch
        // without repeating those HEADs.
        let observations = if p.verified_batch == Some(d.batch_id) {
            p.verified_members.as_slice()
        } else {
            &[]
        };
        let effects = decide::verify_deletion(&store, d.batch_id, observations).map_err(core)?;
        if !effects.is_empty() {
            // Keep the Deleted row until R2 acknowledges the intent delete.
            // If the alarm stops here, verification retries the idempotent delete.
            bucket
                .delete(intent_key(&prefix, d.batch_id))
                .await
                .map_err(error)?;
            #[cfg(feature = "test-hooks")]
            super::hooks::after_await(account, super::hooks::CrashPoint::R2Delete)
                .map_err(error)?;
            #[cfg(feature = "test-hooks")]
            if account.v3_hooks.borrow().verification_head_pause_only == Some(d.batch_id) {
                account
                    .test_verification_head_pause
                    .wait()
                    .await
                    .map_err(error)?;
            }
            let frozen = account.sweep_frozen().await.map_err(error)?;
            #[cfg(feature = "test-hooks")]
            super::hooks::after_await(account, super::hooks::CrashPoint::VerificationIntentFence)
                .map_err(error)?;
            if frozen || !current(rows, &p, fresh(account, now))? {
                return Ok(());
            }
        }
        rows.atomic(|| {
            store.apply(&effects).map_err(core)?;
            p.verified_after = Some(d.batch_id);
            p.verified_batch = None;
            p.verified_members.clear();
            p.missing_after = missing_after;
            audit_observe(rows, &mut p)?;
            save(rows, &p, now)
        })?;
        return Ok(());
    }
    if is_alarm {
        crate::do_rows::route("sweep-scan-complete");
    }
    let orphan_set_counts = rows.atomic(|| {
        audit_observe(rows, &mut p)?;
        if p.audit_ok {
            let r = store.registers().map_err(core)?;
            let expected = r
                .used_bytes
                .checked_sub(r.wrapper_bytes)
                .ok_or_else(|| error("set_corrupt"))?;
            let audit = Audit {
                listed: p.listed,
                expected,
                delta: i128::from(p.listed) - i128::from(expected),
            };
            worker::console_log!(
                "engram_quota_audit {{listed: {}, expected: {}, delta: {}}}",
                audit.listed,
                audit.expected,
                audit.delta
            );
            if audit.delta != 0 {
                worker::console_error!("quota_audit_mismatch");
                p.health_reason = Some("quota_audit_mismatch".into());
            }
            p.audit = Some(audit);
        }
        // complete_scan promotes this listing's candidates to the completed
        // candidate set and advances the watermark before releasing event sets.
        let mark = store
            .mark_for(&[])
            .map_err(core)?
            .ok_or_else(|| error("set_corrupt"))?;
        let merged = store
            .event_batches()
            .map_err(core)?
            .into_iter()
            .filter(|b| {
                matches!(b.state, BatchState::Committed | BatchState::Resolved)
                    && b.named_seq <= mark.seq
            })
            .map(|b| b.batch_id)
            .collect::<Vec<_>>();
        store
            .apply(&decide::complete_scan(&store).map_err(core)?)
            .map_err(core)?;
        super::retention::scan_completed(rows, now)?;
        super::sessions::index_cleanup(rows, now, true).map_err(core)?;
        let sets = super::set_store::SetStore::new(rows).map_err(core)?;
        for id in merged {
            sets.delete_set(OwnerKey {
                kind: 17,
                id,
                version: 0,
            })
            .map_err(core)?;
        }
        release_mark(rows, &store)?;
        let orphan_set_counts = release_orphaned_sets(rows)?;
        p.orphan_set_counts = Some(orphan_set_counts);
        p.reconciled = true;
        p.last_completed_at = Some(now);
        p.phase = SweepPhase::Delete;
        p.cursor.clear();
        save(rows, &p, now)?;
        Ok(orphan_set_counts)
    })?;
    worker::console_log!(
        "{}",
        serde_json::json!({
            "event": "engram_sweep_orphan_sets",
            "live_owner_keys": orphan_set_counts.live_owner_keys,
            "chunk_owner_keys_scanned": orphan_set_counts.chunk_owner_keys_scanned,
            "wall_time_ms": orphan_set_counts.wall_time_ms,
        })
    );
    Ok(())
}

fn intent(d: &Deletion) -> Vec<u8> {
    let mut bytes = b"engram-retired-v3\0".to_vec();
    bytes.extend(d.batch_id);
    bytes.extend((d.members.len() as u32).to_be_bytes());
    for m in &d.members {
        bytes.extend(m.object.id);
        bytes.extend(m.object.wire_len.to_be_bytes());
        bytes.extend(m.object.uploaded_at.to_be_bytes());
    }
    bytes
}
fn intent_prefix(prefix: &str) -> String {
    format!("{prefix}retired/v3/")
}
fn intent_order(id: Id) -> (u64, u64) {
    (
        u64::from_be_bytes(id[..8].try_into().unwrap()),
        u64::from_be_bytes(id[8..].try_into().unwrap()),
    )
}
fn intent_key(prefix: &str, id: Id) -> String {
    let (epoch, seq) = intent_order(id);
    format!("{}{epoch}/{seq}", intent_prefix(prefix))
}
fn parse_intent_order(suffix: &str) -> Option<(u64, u64)> {
    let (epoch, seq) = suffix.split_once('/')?;
    Some((epoch.parse().ok()?, seq.parse().ok()?))
}
fn claim<B: SqlBackend>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    p: &mut Progress,
    now: u64,
) -> R<()> {
    let store = SqlStore::new(rows).map_err(core)?;
    let id = next_batch(p)?;
    // Listing cursors contain the account prefix and a slash. A bare canonical
    // id in Delete is a completed candidate range, so older checkpoints cannot
    // accidentally be interpreted as new range progress.
    let after = if p.cursor.len() == 32 {
        Some(crate::decode_hex::<16>(&p.cursor).ok_or_else(|| error("set_corrupt"))?)
    } else {
        None
    };
    let (result, resume) = decide::claim_deletion_range(&store, id, now, after).map_err(core)?;
    p.anomalies += result.anomalies.len() as u64;
    for anomaly in &result.anomalies {
        worker::console_error!("engram_sweep_claim_anomaly C4 {}", crate::hex(anomaly));
    }
    let mut halted = result
        .effects
        .iter()
        .any(|e| matches!(e,Effect::Registers(r) if r.halted));
    #[cfg(feature = "test-hooks")]
    let c7 = account.v3_hooks.borrow().sweep_c7.clone();
    #[cfg(not(feature = "test-hooks"))]
    let _ = account;
    let mut after = None;
    let mut reason = "set_corrupt".to_string();
    loop {
        let mut candidates = store
            .candidate_page(after, CLEANUP_WINDOW + 1)
            .map_err(core)?;
        let full = candidates.len() > CLEANUP_WINDOW;
        candidates.truncate(CLEANUP_WINDOW);
        after = candidates.last().map(|c| c.object.id);
        let ids: Vec<_> = candidates.iter().map(|c| c.object.id).collect();
        let contributors = decide::contributors_for(&store, now, &ids).map_err(core)?;
        #[cfg(feature = "test-hooks")]
        let contributors = {
            let mut c = contributors;
            c.push(decide::Contributor {
                kind: decide::ContributorKind::C7,
                ids: c7.clone(),
            });
            c
        };
        // Read projected deletion facts once per range. Looking them up for each
        // candidate would multiply the retained-history reads.
        let deleting = store.deletion_facts(&ids).map_err(core)?;
        for c in candidates {
            if (c.abandoned || decide::sighting_grace_passed(c.first_seen, now).map_err(core)?)
                && !deleting.contains_key(&c.object.id)
            {
                if let ClaimCheck::Halt(kind) =
                    decide::deletion_claim_check(&contributors, c.object.id)
                {
                    halted = true;
                    reason = format!("{kind:?}");
                    break;
                }
            }
        }
        if halted || !full {
            break;
        }
    }
    if halted {
        halt(rows, &reason, now)?;
        return Ok(());
    }
    let has_batch = result
        .effects
        .iter()
        .any(|e| matches!(e, Effect::Deletion(_)));
    store.apply(&result.effects).map_err(core)?;
    if has_batch {
        p.batches += 1;
    } else if let Some(after) = resume {
        p.cursor = crate::hex(&after);
    } else {
        p.phase = SweepPhase::Verify;
    }
    save(rows, p, now)
}
async fn delete_step<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    mut p: Progress,
    now: u64,
) -> R<()> {
    let store = SqlStore::new(rows).map_err(core)?;
    // Finish existing durable deletion claims before opening a new batch.
    let pending = store.deletion_page(None, false).map_err(core)?;
    let Some(d) = pending else {
        if p.batches >= MAX_BATCHES {
            p.phase = SweepPhase::Verify;
            save(rows, &p, now)?;
            return Ok(());
        }
        return rows.atomic(|| claim(rows, account, &mut p, now));
    };
    let prefix = prefix(rows)?;
    let bucket = account.env.bucket("ENGRAM_OBJECTS").map_err(error)?;
    if d.state == DeleteState::Claimed {
        let bytes = intent(&d);
        let key = intent_key(&prefix, d.batch_id);
        let written = bucket
            .put(&key, bytes.clone())
            .only_if(worker::Conditional {
                etag_does_not_match: Some("*".into()),
                ..Default::default()
            })
            .execute()
            .await
            .map_err(error)?;
        rows.counting()
            .counters()
            .add_usage(crate::metering::MeterDelta {
                r2_class_a_ops: 1,
                ..Default::default()
            });
        #[cfg(feature = "test-hooks")]
        super::hooks::after_await(account, super::hooks::CrashPoint::IntentPut).map_err(error)?;
        if account.sweep_frozen().await.map_err(error)? || !current(rows, &p, fresh(account, now))?
        {
            return Ok(());
        }
        if written.is_none() {
            let object = bucket.get(&key).execute().await.map_err(error)?;
            meter_class_b(rows);
            let object = object.ok_or_else(|| error("intent_mismatch"))?;
            let existing = object
                .body()
                .ok_or_else(|| error("intent_mismatch"))?
                .bytes()
                .await
                .map_err(error)?;
            if account.sweep_frozen().await.map_err(error)?
                || !current(rows, &p, fresh(account, now))?
            {
                return Ok(());
            }
            if existing != bytes {
                return Err(error("intent_mismatch"));
            }
        }
        rows.atomic(|| {
            store
                .apply(&decide::intent_written(&store, d.batch_id).map_err(core)?)
                .map_err(core)
        })?;
        return Ok(());
    }
    bucket
        .delete_multiple(
            d.members
                .iter()
                .map(|m| format!("{prefix}{}", crate::hex(&m.object.id)))
                .collect::<Vec<_>>(),
        )
        .await
        .map_err(error)?;
    #[cfg(feature = "test-hooks")]
    account.v3_hooks.borrow_mut().sweep_delete_ack();
    #[cfg(feature = "test-hooks")]
    super::hooks::after_await(account, super::hooks::CrashPoint::R2Delete).map_err(error)?;
    if account.sweep_frozen().await.map_err(error)? || !current(rows, &p, fresh(account, now))? {
        return Ok(());
    }
    // The timestamp must follow R2's acknowledgement, not the alarm start;
    // upload ordering uses this boundary to distinguish a new object.
    let deleted_at = clock(account);
    rows.atomic(|| {
        store
            .apply(&decide::confirm_delete(&store, d.batch_id, deleted_at).map_err(core)?)
            .map_err(core)?;
        Ok(())
    })
}
/// Reap intents left behind before batch verification deleted them. Run after
/// the normal scan and deletes, when this sweep has no more batches to create.
async fn orphan_intent_step<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    mut p: Progress,
    now: u64,
) -> R<()> {
    const PAGE_LIMIT: u32 = 1000;
    let prefix = intent_prefix(&prefix(rows)?);
    let bucket = account.env.bucket("ENGRAM_OBJECTS").map_err(error)?;
    let mut list = bucket.list().prefix(prefix.clone()).limit(PAGE_LIMIT);
    #[cfg(feature = "test-hooks")]
    if let Some(limit) = account.v3_hooks.borrow().sweep_list_limit {
        list = list.limit(limit.min(PAGE_LIMIT));
    }
    if let Some(cursor) = &p.orphan_intent_cursor {
        list = list.cursor(cursor.clone());
    }
    let page = list.execute().await.map_err(error)?;
    rows.counting()
        .counters()
        .add_usage(crate::metering::MeterDelta {
            r2_class_a_ops: 1,
            ..Default::default()
        });
    let next = if page.truncated() {
        Some(
            page.cursor()
                .filter(|cursor| {
                    !cursor.is_empty() && Some(cursor) != p.orphan_intent_cursor.as_ref()
                })
                .ok_or_else(|| error("R2 intent listing cursor did not advance"))?,
        )
    } else {
        None
    };
    if account.sweep_frozen().await.map_err(error)? || !current(rows, &p, fresh(account, now))? {
        return Ok(());
    }

    #[derive(Deserialize)]
    struct Oldest {
        #[serde(with = "serde_bytes")]
        epoch: Vec<u8>,
    }
    // The primary key starts with the big-endian (epoch, sequence) batch ID.
    // Read it after listing, with no await before issuing the deletes. Only
    // the sweep can add a batch, and it has already passed that phase.
    let oldest = query::<_, Oldest>(
        rows,
        "SELECT epoch FROM v3_deletion_batches ORDER BY epoch,seq LIMIT 1",
        &[],
    )?
    .pop()
    .map(|row| {
        row.epoch
            .try_into()
            .map(intent_order)
            .map_err(|_| error("set_corrupt"))
    })
    .transpose()?;
    let keys: Vec<_> = page
        .objects()
        .into_iter()
        .filter_map(|object| {
            let key = object.key();
            let suffix = key.strip_prefix(&prefix)?;
            oldest
                .is_none_or(|oldest| parse_intent_order(suffix).is_some_and(|order| order < oldest))
                .then_some(key)
        })
        .collect();
    if !keys.is_empty() {
        bucket.delete_multiple(keys).await.map_err(error)?;
        if account.sweep_frozen().await.map_err(error)? || !current(rows, &p, fresh(account, now))?
        {
            return Ok(());
        }
    }
    p.finished = next.is_none();
    p.orphan_intent_cursor = next;
    let deadline = if p.finished {
        next_epoch_start(now, p.epoch)
    } else {
        now
    };
    save(rows, &p, deadline)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{
        rows_sql::{CountingSql, InstanceGauge, RequestCounters},
        test_sqlite::Sqlite,
    };
    use std::sync::Arc;

    fn ready_rows() -> SqlRows<Sqlite> {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("sweep".into()))),
        ));
        let store = SqlStore::new(&rows).unwrap();
        store
            .apply(&[Effect::Registers(store.registers().unwrap())])
            .unwrap();
        exec(&rows, "UPDATE v2_registers SET v3_ready=1 WHERE id=1", &[]).unwrap();
        rows
    }

    #[test]
    fn decreasing_alarm_jitter_does_not_skip_the_next_daily_sweep() {
        let rows = ready_rows();
        let slot = 30 * DAY + START_HOUR;
        let first = slot + 90_000;
        assert!(begin(&rows, first).unwrap());
        let mut p = progress(&rows).unwrap().unwrap();
        assert_eq!(p.epoch, first);
        p.finished = true;
        let completed = first + 10_000;
        let store = SqlStore::new(&rows).unwrap();
        release_mark(&rows, &store).unwrap();
        save(&rows, &p, completed).unwrap();

        assert_eq!(next_epoch_start(completed, p.epoch), slot + DAY);
        assert!(!begin(&rows, completed).unwrap());
        assert!(!begin(&rows, slot + DAY - 1).unwrap());
        let second = slot + DAY + 15_000;
        assert!(begin(&rows, second).unwrap());
        assert_eq!(progress(&rows).unwrap().unwrap().epoch, second);
    }

    #[test]
    fn every_reason_that_halts_the_sweep_has_its_own_word() {
        use decide::{Contributor, ContributorKind::*};
        let id = [1; 16];
        let halting = [C1, C2, C3, C4, C5, C6, C7, E1, E2]
            .into_iter()
            .filter(|kind| {
                let contributors = [Contributor {
                    kind: *kind,
                    ids: vec![id],
                }];
                matches!(
                    decide::deletion_claim_check(&contributors, id),
                    ClaimCheck::Halt(_)
                )
            })
            .map(|kind| format!("{kind:?}"));
        let mut words = std::collections::BTreeSet::new();
        let mut reasons = 0;
        for reason in [
            Refusal::SetCorrupt.code(),
            Refusal::ClosureDigestMismatch.code(),
            Refusal::InvalidInput.code(),
            "intent_mismatch",
        ]
        .map(String::from)
        .into_iter()
        .chain(halting)
        {
            let word = halt_word(Some(&format!("sweep_halted {reason}")));
            assert_ne!(word, "other", "{reason}");
            assert!(word.len() <= 64);
            assert!(word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            words.insert(word);
            reasons += 1;
        }
        assert_eq!((reasons, words.len()), (10, 10));
        for unknown in [
            None,
            Some("quota_audit_mismatch"),
            Some("sweep_halted C9"),
            Some("sweep_halted free text about an object"),
        ] {
            assert_eq!(halt_word(unknown), "other", "{unknown:?}");
        }
    }

    #[test]
    fn a_halt_without_a_time_keeps_the_time_of_the_first_report() {
        let rows = ready_rows();
        assert_eq!(dated_problem(&rows, 5).unwrap(), None);
        exec(&rows, "UPDATE v2_registers SET halted=1 WHERE id=1", &[]).unwrap();
        let undated = Halt {
            reason: "other".into(),
            since_ms: None,
        };
        assert_eq!(stored_halt(&rows).unwrap(), Some(undated));
        for now in [7, 8] {
            assert_eq!(
                dated_problem(&rows, now).unwrap(),
                Some(("other".to_string(), 7))
            );
        }
        assert_eq!(stored_halt(&rows).unwrap().unwrap().since_ms, Some(7));
    }

    #[test]
    fn stored_figures_are_clamped_to_what_the_receiver_takes() {
        let rows = ready_rows();
        assert!(!figures_mismatch(&rows).unwrap());
        exec(
            &rows,
            "UPDATE v2_registers SET used_bytes=-3,quota_bytes=9223372036854775807,
             claimed_objects=1,pending_claim_objects=-1,deleting_objects=4 WHERE id=1",
            &[],
        )
        .unwrap();
        assert!(figures_mismatch(&rows).unwrap());
        let f = clamped_figures(&rows).unwrap();
        assert_eq!((f.used_bytes, f.quota_bytes), (0, (1 << 53) - 1));
        assert_eq!((f.live, f.delete_pending, f.claimed), (0, 4, 0));
        exec(&rows, "UPDATE v2_registers SET v3_ready=0 WHERE id=1", &[]).unwrap();
        assert!(!figures_mismatch(&rows).unwrap());
        assert_eq!(problem(&rows, u64::MAX).unwrap(), None, "being wiped");
    }

    #[test]
    fn only_a_run_that_got_through_all_phases_counts_as_finished() {
        let slot = 30 * DAY + START_HOUR;
        let rows = ready_rows();
        let row = |deadline| Task {
            cursor: None,
            deadline,
        };
        assert_eq!(overdue(&row(slot), None, slot + OVERDUE_MS - 1), None);
        assert_eq!(overdue(&row(slot), None, slot + OVERDUE_MS), Some(slot));

        // Progress of an older Worker: the scan completed, the deletion didn't.
        let mut p = new_progress(&rows, slot + 5, AuditFence::default()).unwrap();
        p.last_completed_at = Some(slot + 9);
        p.phase = SweepPhase::Delete;
        assert_eq!((last_finished(&p), first_due(&p)), (None, Some(slot)));
        p.finished = true;
        assert_eq!(last_finished(&p), None, "abandoned");
        p.phase = SweepPhase::Verify;
        assert_eq!(last_finished(&p), Some(slot + 9));
        let later = slot + 9 + OVERDUE_MS;
        assert_eq!(overdue(&row(0), Some(&p), later), Some(slot + 9));
        p.resumed_at = Some(slot + DAY);
        assert_eq!(overdue(&row(0), Some(&p), later), None);

        // Halted before a new run was stored over the completed one.
        p.halted_at = Some(slot + DAY);
        save(&rows, &p, slot).unwrap();
        exec(&rows, "UPDATE v2_registers SET halted=1 WHERE id=1", &[]).unwrap();
        let halt = stored_halt(&rows).unwrap().unwrap();
        assert!(resume(&rows, &halt, slot + DAY + 1).unwrap());
        let p = progress(&rows).unwrap().unwrap();
        assert_eq!(last_finished(&p), Some(slot + 9));
        assert!(begin(&rows, slot + 2 * DAY).unwrap());
        let p = progress(&rows).unwrap().unwrap();
        assert_eq!(last_finished(&p), Some(slot + 9));
        assert_eq!(p.first_due_at, None);
    }

    #[test]
    fn a_resumed_sweep_waits_for_the_next_day_and_begins_again() {
        let rows = ready_rows();
        let slot = 30 * DAY + START_HOUR;
        assert!(begin(&rows, slot).unwrap());
        let mut p = progress(&rows).unwrap().unwrap();
        p.phase = SweepPhase::Delete;
        p.health_reason = Some("sweep_halted C1".into());
        p.halted_at = Some(slot + 5);
        save(&rows, &p, slot).unwrap();
        exec(&rows, "UPDATE v2_registers SET halted=1 WHERE id=1", &[]).unwrap();

        let halt = stored_halt(&rows).unwrap().unwrap();
        assert!(!begin(&rows, slot + DAY).unwrap(), "still halted");
        assert!(resume(&rows, &halt, slot + 10).unwrap());
        assert!(!resume(&rows, &halt, slot + 10).unwrap(), "already lifted");
        assert!(!begin(&rows, slot + 10).unwrap(), "not again today");
        assert!(begin(&rows, slot + DAY).unwrap());
        let p = progress(&rows).unwrap().unwrap();
        assert_eq!((p.epoch, p.phase), (slot + DAY, SweepPhase::Scan));
        assert_eq!(p.halted_at, None);
    }

    #[test]
    fn orphan_set_pass_counts_keys_across_live_and_orphan_pages() {
        use engram_core::cloud::v3::closure::{Index, IndexKind};

        let rows = ready_rows();
        let store = SqlStore::new(&rows).unwrap();
        for n in 0..256_u128 {
            store
                .apply(&[Effect::Index(
                    n.to_be_bytes(),
                    Index {
                        session_ref: [1; 16],
                        kind: IndexKind::Leaf,
                        finalized: true,
                        members: vec![],
                    },
                )])
                .unwrap();
        }
        let sets = super::super::set_store::SetStore::new(&rows).unwrap();
        let orphan = OwnerKey::index([2; 16]);
        sets.put_chunks(orphan, &[b"orphan", b"second"]).unwrap();

        let counts = rows.atomic(|| release_orphaned_sets(&rows)).unwrap();
        assert_eq!(counts.live_owner_keys, 256);
        assert_eq!(counts.chunk_owner_keys_scanned, 257);
        assert!(sets.get_chunk(orphan, 0).unwrap().is_none());
        assert!(sets.get_chunk(orphan, 1).unwrap().is_none());
        for n in 0..256_u128 {
            assert!(sets
                .get_chunk(OwnerKey::index(n.to_be_bytes()), 0)
                .unwrap()
                .is_some());
        }
    }

    #[test]
    fn orphan_set_warning_uses_the_last_completed_pass_without_halting() {
        let rows = ready_rows();
        let slot = 30 * DAY + START_HOUR;
        let mut p = new_progress(&rows, slot, AuditFence::default()).unwrap();
        p.finished = true;
        let warning = || {
            let (halted, state, _, _) = state_fields(&rows).unwrap();
            assert!(halted.is_null());
            state["sweep"]["orphan_set_warning"].as_bool().unwrap()
        };
        save(&rows, &p, slot + DAY).unwrap();
        assert!(!warning());

        p.orphan_set_counts = Some(OrphanSetCounts {
            live_owner_keys: 100_000,
            chunk_owner_keys_scanned: 100_001,
            wall_time_ms: 10_000,
        });
        save(&rows, &p, slot + DAY).unwrap();
        assert!(!warning());

        p.orphan_set_counts.as_mut().unwrap().live_owner_keys += 1;
        save(&rows, &p, slot + DAY).unwrap();
        assert!(warning());

        let counts = p.orphan_set_counts.as_mut().unwrap();
        counts.live_owner_keys = 100_000;
        counts.wall_time_ms = 10_001;
        save(&rows, &p, slot + DAY).unwrap();
        assert!(warning());
        assert!(begin(&rows, slot + DAY).unwrap());
        assert!(warning());
    }
}

#[cfg(feature = "test-hooks")]
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Fixture {
    CleanupSeed {
        count: u32,
        #[serde(default)]
        history: bool,
        #[serde(default)]
        first_seen: u64,
    },
    CleanupStartClaim,
    CleanupProbe {
        operation: String,
    },
    Init,
    Inspect,
    StateReadCost,
    Sql {
        sql: String,
    },
    Query {
        sql: String,
    },
    Object {
        key: String,
        bytes: Vec<u8>,
    },
    Head {
        key: String,
    },
    Remove {
        key: String,
    },
    Candidate {
        id: Id,
        bytes: u64,
        first_seen: u64,
        #[serde(default)]
        uncharged: bool,
        #[serde(default)]
        abandoned: bool,
    },
    Contributor {
        kind: String,
        id: Id,
    },
    ListLimit {
        limit: u32,
    },
    ListFixture {
        start: u32,
        count: u32,
    },
    Objects {
        #[serde(default)]
        start: u32,
        count: u32,
    },
    Candidates {
        count: u32,
        #[serde(default = "candidate_bytes")]
        bytes: u64,
    },
    Deleted {
        id: Id,
        deleted_at: u64,
        #[serde(default)]
        state: Option<u8>,
        /// The recorded R2 upload time of the deleted incarnation.
        #[serde(default)]
        uploaded_at: u64,
    },
    /// Let a claim (when `claim`) and an upload of the next HEAD-checked
    /// missing candidate land between that HEAD and its transaction.
    MissingRace {
        claim: bool,
    },
    /// Close the open claim batch the `C4` contributor fixture created.
    CloseClaim,
    Stats,
    ReplayDelete,
    DeleteAdvance {
        ms: i64,
    },
    OrphanSet,
    UnknownSet,
    VerifyBatch {
        count: u32,
    },
    VerificationHeadFailure {
        id: Id,
    },
    SessionIndex {
        live: bool,
    },
    StepLimit {
        steps: usize,
    },
    Generations {
        count: u32,
    },
    /// Clear the billed-write trace after this request's own statements.
    TraceClear,
    /// Return the billed-write trace accumulated since the last clear.
    Trace,
    /// Summed request and R2 counters in the open usage hour.
    Usage,
    /// Row counts of the tables a publish touches, for attributing untraced chunk writes.
    Counts,
    SetPages {
        device: String,
        rank: u64,
    },
    SeedRetained {
        device: String,
        rank: u64,
        start: u32,
        count: u32,
        /// Entries that each hold every object but the manifest.
        #[serde(default)]
        entries: u32,
    },
    Ownership {
        ids: Vec<Id>,
    },
    UploadReceipts {
        pub_id: String,
        batch_seq: u64,
    },
    RetainedBatches {
        count: u32,
    },
    CommittedSessionBatches {
        count: u32,
    },
    InflightDeletions {
        start: u32,
        batches: u32,
        members: u32,
    },
}

#[cfg(feature = "test-hooks")]
fn fixture_claim_key() -> BatchKey {
    BatchKey {
        domain: Domain::Publish,
        owner: [34; 16],
        seq_key: SeqKey::BatchSeq(1),
    }
}

/// One publish claim for `id`: still open and pending, or committed and named
/// after the current watermark.
#[cfg(feature = "test-hooks")]
fn claim_effects<B: SqlBackend>(
    store: &SqlStore<'_, B>,
    id: Id,
    now: u64,
    named: bool,
) -> R<Vec<Effect>> {
    use engram_core::client_ops::PublishClaim;
    let mut r = store.registers().map_err(core)?;
    let key = fixture_claim_key();
    let mut open = store.open_batches().map_err(core)?;
    if named {
        r.event_seq += 1;
    } else {
        open.insert(key);
    }
    Ok(vec![
        Effect::Batches {
            put: vec![Batch {
                key,
                batch_id: [35; 16],
                device: [31; 16],
                expires_at: now + DAY,
                claims: vec![PublishClaim {
                    object_id: id,
                    object_type: 0,
                    wire_len: 7,
                    wire_b3: [0; 32],
                }],
                settlements: vec![if named {
                    Settlement::Named
                } else {
                    Settlement::Pending
                }],
                state: if named {
                    BatchState::Committed
                } else {
                    BatchState::Open
                },
                named_seq: if named { r.event_seq } else { 0 },
            }],
            remove: vec![],
            open,
        },
        Effect::Registers(r),
    ])
}

/// Test hook: when armed, a client claims (optionally) and uploads `id` after
/// the sweep's HEAD reported it absent and before the sweep's transaction.
#[cfg(feature = "test-hooks")]
async fn missing_head_race<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    bucket: &worker::Bucket,
    prefix: &str,
    id: Id,
) -> R<()> {
    let Some(claim) = account.v3_hooks.borrow_mut().sweep_missing_race.take() else {
        return Ok(());
    };
    if claim {
        let store = SqlStore::new(rows).map_err(core)?;
        rows.atomic(|| {
            store
                .apply(&claim_effects(&store, id, rows.request_time(), false)?)
                .map_err(core)
        })?;
    }
    bucket
        .put(format!("{prefix}{}", crate::hex(&id)), vec![1; 7])
        .execute()
        .await
        .map_err(error)?;
    Ok(())
}

#[cfg(feature = "test-hooks")]
async fn verification_head_result(
    account: &EngramAccountDo,
    id: Id,
    result: Result<Option<worker::Object>>,
) -> Result<Option<worker::Object>> {
    let pause = {
        let mut controls = account.v3_hooks.borrow_mut();
        if controls.verification_head_failure == Some(id) {
            controls.verification_head_failure = None;
            return Err(worker::Error::RustError(
                "injected verification HEAD failure".into(),
            ));
        }
        controls.verification_heads_received += 1;
        controls
            .verification_head_pause_only
            .is_none_or(|only| only == id)
    };
    if pause {
        account.test_verification_head_pause.wait().await?;
    }
    result
}

#[cfg(feature = "test-hooks")]
fn seed_id(n: u32) -> Id {
    let mut id = [0; 16];
    id[12..].copy_from_slice(&n.to_be_bytes());
    id
}

#[cfg(feature = "test-hooks")]
fn candidate_bytes() -> u64 {
    1
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn fixture<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    data: serde_json::Value,
) -> Result<Response> {
    let action: Fixture =
        serde_json::from_value(data).map_err(|e| worker::Error::RustError(e.to_string()))?;
    let store = SqlStore::new(rows).map_err(|e| worker::Error::RustError(e.code().into()))?;
    let result: R<serde_json::Value>=async {
        match action {
            Fixture::CleanupSeed { count, history, first_seen } => {
                store.seed_cleanup(count, history, first_seen).map_err(core)?;
            }
            Fixture::CleanupStartClaim => {
                let mut p = new_progress(rows, rows.request_time(), fence(rows)?)?;
                p.phase = SweepPhase::Delete;
                p.reconciled = true;
                save(rows, &p, rows.request_time())?;
            }
            Fixture::CleanupProbe { operation } => {
                match operation.as_str() {
                    "apply" => {
                        store.apply(&[Effect::Candidate(Candidate { object: Object { id: [255;16], wire_len:1, uploaded_at:0 }, first_seen:0, uncharged:true, abandoned:false }), Effect::ScanCandidate(Candidate { object: Object { id: [254;16], wire_len:1, uploaded_at:0 }, first_seen:0, uncharged:true, abandoned:false }), Effect::CompleteCandidates]).map_err(core)?;
                    }
                    "claim" => {
                        let mut p = new_progress(rows, rows.request_time(), fence(rows)?)?;
                        claim(rows, account, &mut p, rows.request_time())?;
                    }
                    "missing" => {
                        let missing = decide::missing_candidates_page(&store, None, CLEANUP_WINDOW).map_err(core)?;
                        return Ok(serde_json::json!({"missing":missing.len()}));
                    }
                    "history" => {
                        let objects = [Object { id:[0;16], wire_len:1, uploaded_at:0 }];
                        // No retry batch: the probe measures history reads only.
                        let merge = decide::scan_merge(&store, &objects, rows.request_time(), None).map_err(core)?;
                        let d = store.deletion_page(None, true).map_err(core)?.ok_or_else(||error("missing history"))?;
                        let observed: Vec<_> = d.members.iter().map(|c|(c.object.id,None)).collect();
                        store.apply(&decide::verify_deletion(&store,d.batch_id,&observed).map_err(core)?).map_err(core)?;
                        return Ok(serde_json::json!({"retry":merge.retried.len()}));
                    }
                    _ => return Err(error("unknown cleanup probe")),
                }
                return Ok(serde_json::json!({"ok":true}));
            }
            Fixture::Init=>{
                exec(rows,"UPDATE v2_registers SET v3_ready=1,used_bytes=0,wrapper_bytes=0,halted=0 WHERE id=1",&[])?;
                arm(rows,rows.request_time())?;
            }
            Fixture::Ownership{ids}=>{
                let owned=store.owned_objects(&ids,true,true).map_err(core)?;
                return Ok(serde_json::json!({"owned":owned.len()}));
            }
            Fixture::StateReadCost=>{
                let counters=rows.counting().counters();
                let before=counters.rows_written.load(std::sync::atomic::Ordering::SeqCst);
                let (halted,v3,_,_)=state_fields(rows)?;
                return Ok(serde_json::json!({"v3":v3,"sweep_halted":halted,"writes":counters.rows_written.load(std::sync::atomic::Ordering::SeqCst)-before}));
            }
            Fixture::DeleteAdvance{ms}=>{account.v3_hooks.borrow_mut().sweep_delete_advance=ms;}
            Fixture::StepLimit{steps}=>{account.v3_hooks.borrow_mut().sweep_steps=Some(steps);}
            Fixture::OrphanSet=>{super::set_store::SetStore::new(rows).map_err(core)?.put_chunks(OwnerKey{kind:17,id:[88;16],version:0},&[vec![1,2,3]]).map_err(core)?;}
            Fixture::UnknownSet=>{for id in [[88;16],[89;16]] {super::set_store::SetStore::new(rows).map_err(core)?.put_chunks(OwnerKey{kind:250,id,version:0},&[vec![1,2,3]]).map_err(core)?;}}
            Fixture::VerifyBatch{count}=>{
                let members=(0..count).map(|i|{
                    let mut id=[0;16];id[12..].copy_from_slice(&i.to_be_bytes());
                    Candidate{object:Object{id,wire_len:7,uploaded_at:0},first_seen:0,uncharged:false,abandoned:false}
                }).collect();
                store.apply(&[Effect::Deletion(Deletion{batch_id:[90;16],members,state:DeleteState::Deleted,decremented:true,deleted_at:Some(0)})]).map_err(core)?;
            }
            Fixture::VerificationHeadFailure{id}=>{
                account.v3_hooks.borrow_mut().verification_head_failure=Some(id);
            }
            Fixture::ListLimit{limit}=>{account.v3_hooks.borrow_mut().sweep_list_limit=Some(limit);}
            Fixture::ListFixture{start,count}=>{
                let end = start.checked_add(count).ok_or_else(|| error("invalid listing fixture"))?;
                account.v3_hooks.borrow_mut().sweep_list_fixture=Some((start,end));
            }
            Fixture::Objects{start,count}=>{
                let bucket=account.env.bucket("ENGRAM_OBJECTS").map_err(error)?;
                let prefix=prefix(rows)?;
                for i in start..start+count {
                    let mut id=[0;16];id[12..].copy_from_slice(&i.to_be_bytes());
                    bucket.put(format!("{prefix}{}",crate::hex(&id)),vec![0;7]).execute().await.map_err(error)?;
                }
            }
            Fixture::Candidates{count,bytes}=>{
                let effects=(0..count).map(|i|{
                    let mut id=[0;16];id[12..].copy_from_slice(&i.to_be_bytes());
                    Effect::Candidate(Candidate{object:Object{id,wire_len:bytes,uploaded_at:0},first_seen:0,uncharged:false,abandoned:true})
                }).collect::<Vec<_>>();
                store.apply(&effects).map_err(core)?;
                exec(rows,"UPDATE v2_registers SET claimed_bytes=?,claimed_objects=?,abandoned_kept_bytes=?,abandoned_kept_objects=? WHERE id=1",&[integer(u64::from(count))?,integer(u64::from(count))?,integer(u64::from(count))?,integer(u64::from(count))?])?;
            }
            Fixture::Generations{count}=>{
                let effects=(1..=count).map(|rank|{
                    let mut manifest=[0;16];manifest[12..].copy_from_slice(&rank.to_be_bytes());
                    Effect::Generation(Generation{key:GenerationKey{device:[31;16],rank:u64::from(rank)},state:GenerationState::Retained,manifest,full:vec![manifest],generation_section:vec![manifest],sections:Default::default(),floors:Default::default()})
                }).collect::<Vec<_>>();
                store.apply(&effects).map_err(core)?;
                let owner=OwnerKey::generation([31;16],u64::from(count),0);
                let chunks=engram_core::cloud::v3::idset::encode(owner,1,&[[7;16]]).map_err(|_|error("set_corrupt"))?;
                super::set_store::SetStore::new(rows).map_err(core)?.put_chunks(owner,&chunks).map_err(core)?;
            }
            Fixture::MissingRace{claim}=>{account.v3_hooks.borrow_mut().sweep_missing_race=Some(claim);}
            Fixture::CloseClaim=>{
                let key=fixture_claim_key();
                let mut open=store.open_batches().map_err(core)?;
                open.remove(&key);
                store.apply(&[Effect::Batches{put:vec![],remove:vec![key],open}]).map_err(core)?;
            }
            Fixture::Deleted{id,deleted_at,state,uploaded_at}=>{
                let mut batch=[0;16];batch[0]=250;
                let state=match state.unwrap_or(2){0=>DeleteState::Claimed,1=>DeleteState::IntentWritten,_=>DeleteState::Deleted};
                store.apply(&[Effect::Deletion(Deletion{batch_id:batch,members:vec![Candidate{object:Object{id,wire_len:7,uploaded_at},first_seen:0,uncharged:false,abandoned:false}],state,decremented:state==DeleteState::Deleted,deleted_at:(state==DeleteState::Deleted).then_some(deleted_at)})]).map_err(core)?;
            }
            Fixture::ReplayDelete=>{
                let d=store.deletions().map_err(core)?.into_iter().next().ok_or_else(||error("missing fixture deletion"))?;
                store.apply(&decide::confirm_delete(&store,d.batch_id,rows.request_time()).map_err(core)?).map_err(core)?;
            }
            Fixture::Stats=>{
                let batches=store.deletions().map_err(core)?;
                let ids=batches.iter().flat_map(|d|d.members.iter().map(|m|m.object.id)).collect::<Vec<_>>();
                let unique=ids.iter().copied().collect::<std::collections::BTreeSet<_>>();
                return Ok(serde_json::json!({"batches":batches.len(),"members":ids.len(),"unique":unique.len(),"max_members":batches.iter().map(|d|d.members.len()).max().unwrap_or(0),"candidates":store.candidates().map_err(core)?.len(),"abandoned":store.candidates().map_err(core)?.iter().filter(|c|c.abandoned).count(),"first_seen":store.candidates().map_err(core)?.iter().map(|c|c.first_seen).collect::<Vec<_>>(),"scan":store.scan_candidates().map_err(core)?.iter().map(|c|serde_json::json!({"id":c.object.id,"first_seen":c.first_seen})).collect::<Vec<_>>()}));
            }
            Fixture::Inspect=>{
                return Ok(serde_json::json!({"now":rows.request_time(),"progress":progress(rows)?,"registers":query::<_,serde_json::Value>(rows,"SELECT * FROM v2_registers WHERE id=1",&[])?}));
            }
            Fixture::Sql{sql}=>{exec(rows,&sql,&[])?;}
            Fixture::Query{sql}=>{return Ok(serde_json::json!(query::<_,serde_json::Value>(rows,&sql,&[])?));}
            Fixture::Object{key,bytes}=>{account.env.bucket("ENGRAM_OBJECTS").map_err(error)?.put(key,bytes).execute().await.map_err(error)?;}
            Fixture::Head{key}=>{
                let object=account.env.bucket("ENGRAM_OBJECTS").map_err(error)?.head(key).await.map_err(error)?;
                return Ok(serde_json::json!({"exists":object.is_some(),"uploaded":object.map(|o|o.uploaded().as_millis())}));
            }
            Fixture::Remove{key}=>{account.env.bucket("ENGRAM_OBJECTS").map_err(error)?.delete(key).await.map_err(error)?;}
            Fixture::Candidate{id,bytes,first_seen,uncharged,abandoned}=>{
                let new=!store.candidates().map_err(core)?.iter().any(|c|c.object.id==id) && !store.deletions().map_err(core)?.iter().any(|d|d.members.iter().any(|m|m.object.id==id));
                store.apply(&[Effect::Candidate(Candidate{object:Object{id,wire_len:bytes,uploaded_at:0},first_seen,uncharged,abandoned})]).map_err(core)?;
                if uncharged {store.apply(&[Effect::Uncharged(id,0)]).map_err(core)?;}
                else if new {exec(rows,"UPDATE v2_registers SET claimed_bytes=claimed_bytes+?,claimed_objects=claimed_objects+1,abandoned_kept_bytes=abandoned_kept_bytes+?,abandoned_kept_objects=abandoned_kept_objects+? WHERE id=1",&[integer(bytes)?,integer(if abandoned{bytes}else{0})?,integer(u64::from(abandoned))?])?;}
            }
            Fixture::SessionIndex{live}=>{
                use engram_core::cloud::v3::{closure::{Index,IndexKind},session::{Head,Hex},idset::content_digest};
                super::sessions::index_cleanup(rows,rows.request_time(),false).map_err(core)?;
                let id=[36;16];let session=[37;16];let member=[7;16];
                store.apply(&[Effect::Index(id,Index{session_ref:session,kind:IndexKind::Leaf,finalized:true,members:vec![member]})]).map_err(core)?;
                let metadata=serde_json::json!({"session_ref":crate::hex(&session),"index":{"object_id":crate::hex(&id),"batch_id":crate::hex(&[35;16]),"receipt":crate::hex(&[0;16])},"count":1,"digest":crate::hex(&content_digest(&[member])),"finalized":true});
                exec(rows,"INSERT INTO v3_session_indexes(index_id,session_ref,declared_at,payload) VALUES(?,?,?,?)",&[blob(id),blob(session),integer(rows.request_time())?,blob(metadata.to_string())])?;
                if live {
                    store.apply(&[Effect::Container(Container{session_ref:session,holder_device:[31;16],holder_term:1,released:false,bind_gen:1,head:Head{seq:1,token_object_id:Some(Hex([38;16])),token_digest:Some(Hex([0;32])),header_hash:Some(Hex([0;32]))},set:vec![id],set_version:1,closure_digest:content_digest(&[member,id,[38;16]]),handoff_to:None})]).map_err(core)?;
                }
            }
            Fixture::Contributor{kind,id}=>{
                use engram_core::cloud::v3::{session::{Head,Hex},closure::{Index,IndexKind},idset::content_digest};
                let now=rows.request_time();
                let mut r=store.registers().map_err(core)?;
                let key=GenerationKey{device:[31;16],rank:1};
                let effects=match kind.as_str() {
                    "C1"|"C2"=>vec![Effect::Generation(Generation{key,state:if kind=="C1"{GenerationState::Retained}else{GenerationState::Retired},manifest:id,full:vec![id],generation_section:vec![id],sections:std::collections::BTreeMap::from([([32;16],vec![])]),floors:if kind=="C2"{std::collections::BTreeSet::from([[32;16]])}else{Default::default()}})],
                    "C3"=>vec![Effect::Pin(Pin{pin_id:[33;16],generation:key,expires_at:now+DAY,scope:vec![id]})],
                    "E2"=>{r.event_seq+=1;vec![Effect::PinEvent(PinEvent{seq:r.event_seq,scope:vec![id]}),Effect::Registers(r)]},
                    "E1"|"C4"=>claim_effects(&store,id,now,kind=="E1")?,
                    "C5"|"C6"|"closure_mismatch"=>{
                        let set=if kind=="C6"{vec![[36;16]]}else{vec![id]};
                        let mut closure=set.clone();closure.push([38;16]);if kind=="C6"{closure.push(id);}closure.sort();
                        let mut effects=vec![];
                        if kind=="C6"{effects.push(Effect::Index([36;16],Index{session_ref:[37;16],kind:IndexKind::Leaf,members:vec![id],finalized:true}));}
                        effects.push(Effect::Container(Container{session_ref:[37;16],holder_device:[31;16],holder_term:1,released:false,bind_gen:1,head:Head{seq:1,token_object_id:Some(Hex([38;16])),token_digest:Some(Hex([0;32])),header_hash:Some(Hex([0;32]))},set,set_version:1,closure_digest:if kind=="closure_mismatch"{[0;16]}else{content_digest(&closure)},handoff_to:None}));
                        effects
                    }
                    "C7"=>{account.v3_hooks.borrow_mut().sweep_c7=vec![id];vec![]}
                    _=>return Err(error("unknown fixture contributor")),
                };
                store.apply(&effects).map_err(core)?;
            }
            Fixture::TraceClear => super::store::clear_writes(),
            Fixture::Trace => return Ok(super::store::take_writes()),
            Fixture::Usage => {
                // Include deferred requests so cost tests can attribute usage
                // to the operation, regardless of which request flushes it.
                let deferred = account.fixture_deferred_usage().await;
                #[derive(Deserialize)]
                struct Row {
                    do_requests: i64,
                    worker_requests: i64,
                    r2_class_a_ops: i64,
                    r2_class_b_ops: i64,
                }
                let row = query::<_, Row>(rows, "SELECT COALESCE(SUM(do_requests),0) AS do_requests, COALESCE(SUM(worker_requests),0) AS worker_requests, COALESCE(SUM(r2_class_a_ops),0) AS r2_class_a_ops, COALESCE(SUM(r2_class_b_ops),0) AS r2_class_b_ops FROM v2_usage_open", &[]).ok().unwrap_or_default();
                let row = row.first();
                return Ok(serde_json::json!({
                    "do_requests": row.map(|r| r.do_requests).unwrap_or(0) + deferred.do_requests as i64,
                    "worker_requests": row.map(|r| r.worker_requests).unwrap_or(0) + deferred.worker_requests as i64,
                    "r2_class_a_ops": row.map(|r| r.r2_class_a_ops).unwrap_or(0),
                    "r2_class_b_ops": row.map(|r| r.r2_class_b_ops).unwrap_or(0),
                }));
            }
            Fixture::Counts => {
                return Ok(serde_json::json!(query::<_, serde_json::Value>(rows, "SELECT 'chunks' AS t, COUNT(*) AS n FROM v3_set_chunks UNION ALL SELECT 'reservations', COUNT(*) FROM v3_reservations UNION ALL SELECT 'batches', COUNT(*) FROM v3_claim_batches UNION ALL SELECT 'open_batches', COUNT(*) FROM v3_open_batches UNION ALL SELECT 'staging', COUNT(*) FROM v3_staging UNION ALL SELECT 'generations', COUNT(*) FROM v3_generations UNION ALL SELECT 'tasks', COUNT(*) FROM v2_tasks", &[])?));
            }
            Fixture::SetPages { device, rank } => {
                let device = crate::decode_hex::<16>(&device).ok_or_else(|| error("invalid device"))?;
                let owner = OwnerKey::generation(device, rank, 0);
                let mut record = owner; record.kind |= 128;
                let owners = query::<_,serde_json::Value>(rows, "SELECT SUM(length(bytes)) AS bytes, COUNT(*) AS pages FROM v3_set_chunks WHERE owner_key IN (?,?) GROUP BY owner_key", &[blob(owner.encode()),blob(record.encode())])?;
                return Ok(serde_json::json!({"chunk_bytes":super::store::BLOB_CHUNK,"owners":owners}));
            }
            Fixture::SeedRetained { device, rank, start, count, entries } => {
                let device = crate::decode_hex::<16>(&device).ok_or_else(|| error("invalid device"))?;
                if count == 0 || start.checked_add(count).is_none() {
                    return Err(error("invalid seed"));
                }
                let manifest = seed_id(start);
                let full: Vec<Id> = (start..start + count).map(seed_id).collect();
                let sections = (1..=entries).map(|entry| (seed_id(entry), full[1..].to_vec())).collect();
                store.apply(&[Effect::Generation(Generation {
                    key: GenerationKey { device, rank },
                    state: GenerationState::Retained,
                    manifest,
                    full,
                    generation_section: vec![manifest],
                    sections,
                    floors: Default::default(),
                })]).map_err(core)?;
            }
            Fixture::UploadReceipts { pub_id, batch_seq } => {
                let pub_id = crate::decode_hex::<16>(&pub_id).ok_or_else(|| error("invalid pub_id"))?;
                let (batch_id, receipts) = super::publish::upload_receipts(rows, account, pub_id, batch_seq).map_err(core)?;
                return Ok(serde_json::json!({"batch_id": batch_id, "receipts": receipts}));
            }
            Fixture::RetainedBatches { count } => {
                for i in 0..count {
                    let mut owner = [0xAB; 16];
                    owner[12..].copy_from_slice(&i.to_be_bytes());
                    let state = if i % 2 == 0 { 1 } else { 3 };
                    exec(rows, "INSERT INTO v3_claim_batches(domain,owner,seq_key,batch_id,device,named_seq,expires_at,state,claims,states,bytes) VALUES(0,?,?,?,x'00',0,1,?,x'',x'',0)", &[blob(owner), blob(owner), blob(owner), SqlParam::Integer(state)])?;
                }
            }
            Fixture::CommittedSessionBatches { count } => {
                use engram_core::client_ops::PublishClaim;
                let mut registers = store.registers().map_err(core)?;
                let mut put = Vec::new();
                for i in 0..count {
                    registers.event_seq += 1;
                    put.push(Batch {
                        key: BatchKey {
                            domain: Domain::Session,
                            owner: [31; 16],
                            seq_key: SeqKey::ClientKey(seed_id(i)),
                        },
                        batch_id: seed_id(i),
                        device: [31; 16],
                        expires_at: rows.request_time(),
                        claims: (0..4).map(|j| PublishClaim {
                            object_id: seed_id(4*i+j),
                            object_type: 0,
                            wire_len: 7,
                            wire_b3: [0; 32],
                        }).collect(),
                        settlements: vec![Settlement::Named; 4],
                        state: BatchState::Committed,
                        named_seq: registers.event_seq,
                    });
                }
                store.apply(&[Effect::Registers(registers), Effect::Batches {
                    put,
                    remove: vec![],
                    open: store.open_batches().map_err(core)?,
                }]).map_err(core)?;
            }
            Fixture::InflightDeletions { start, batches, members } => {
                if batches > MAX_BATCHES || members > 1000 { return Err(error("invalid deletion fixture")); }
                for batch in 0..batches {
                    let batch_id = seed_id(start + batch * members);
                    store.apply(&[Effect::Deletion(Deletion {
                        batch_id,
                        members: (0..members).map(|n| Candidate {
                            object: Object { id: seed_id(start + batch * members + n), wire_len: 64, uploaded_at: 1 },
                            first_seen: 1,
                            uncharged: false,
                            abandoned: false,
                        }).collect(),
                        state: DeleteState::IntentWritten,
                        decremented: false,
                        deleted_at: None,
                    })]).map_err(core)?;
                }
            }
        }
        Ok(serde_json::json!({"ok":true}))
    }.await;
    match result {
        Ok(v) => Response::from_json(&v),
        Err(e) => Err(worker::Error::RustError(e.to_string())),
    }
}
