//! Row pages of the account reclamation scheduler (CLOUD_PLANE_V2_RECLAMATION.md
//! §7.3-7.4).
//!
//! The account Durable Object's alarm pops the highest-priority due task and
//! runs ONE bounded page of it. This module holds the row side of each page:
//! every read is keyed or cursor-paged at no more than 256 rows, and every
//! write is one effect batch. R2 I/O (the delete executor and intent revokes)
//! stays in the Durable Object, which calls `delete_execute_*` around it.
//!
//! Task kinds and the spec rule each follows:
//! - `Demotion` (§7.2, §7.3 floors, §4 entry retirement): quarantines the
//!   entries of generations outside the retention registers.
//! - `Retirement` (§4 "retirement past grace"): `Quarantined → Retired` once
//!   the grace window has passed and no restore pin covers the generation.
//! - `DeleteClaim` (§7.3): tokens refcount-zero, unprotected objects past grace.
//! - `DeleteExecute` (§7.3): re-validates each token, writes the delete intent
//!   (§7.5), deletes from R2, heads, and confirms.
//! - `IntentRevoke` (§7.3): drains `pending_revokes`.
//! - `GenerationGc` (§4.2): deletes a fully retired generation's rows page-wise.

use super::*;
use engram_core::cloud::reclamation::{claim_delete, confirm_delete, confirmed_delete_effects};

/// §7.2 `grace_days` (`RECLAMATION_GRACE_DAYS`, seven days), on the server
/// clock. Defined in the core so that `claim_delete` itself enforces it on
/// every path; every scheduler deadline and SQL cutoff below derives from it,
/// and the cutoff reaches SQL only as a bound parameter.
pub use engram_core::cloud::reclamation::RECLAMATION_GRACE_MS;
/// How long a finished walk waits before looking again for work that no event
/// announces: a `keep_days` window moving with the clock, a pin that lapsed,
/// a candidate refused earlier because it was still protected.
pub const RECLAMATION_PERIOD_MS: u64 = 6 * 60 * 60 * 1000;
/// Retry delay for tokens the executor had to leave, for example while an
/// abandoned upload's edge write window (§7.3, 180 s) is still open.
pub const EXECUTE_RETRY_MS: u64 = 60 * 1000;
/// Objects examined per delete-claim page. Each examination is a handful of
/// keyed reads, so this stays well inside one alarm's budget.
pub const CLAIM_PAGE_ROWS: usize = 64;
/// Tokens executed per page: each costs an intent PUT, a delete and a head.
pub const EXECUTE_PAGE_ROWS: usize = 32;
/// Intent keys revoked per page.
pub const REVOKE_PAGE_ROWS: usize = 64;
/// Entry-support rows decremented per demotion page.
pub const DEMOTION_SUPPORT_BUDGET: usize = 256;
/// Entries examined per demotion page.
pub const DEMOTION_ENTRY_BUDGET: usize = 64;
/// Device/generation transitions, including skips, per demotion alarm.
pub const DEMOTION_WALK_BUDGET: usize = 32;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The kinds this scheduler drives, in the §7.4 priority order. The publish
/// machinery (expiry sweep, HeadCas expiry, publication materialization and
/// the reservation sweep) runs in the `expiry_sweep` slot between
/// `Retirement` and `Demotion`, so it is not listed here.
pub const RECLAMATION_ORDER: [TaskKind; 6] = [
    TaskKind::Retirement,
    TaskKind::Demotion,
    TaskKind::DeleteClaim,
    TaskKind::DeleteExecute,
    TaskKind::IntentRevoke,
    TaskKind::GenerationGc,
];

/// What one page did, for the alarm's log line and the tests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PageReport {
    pub examined: usize,
    pub changed: usize,
    pub complete: bool,
}

fn storage(error: String) -> RowsError {
    RowsError::Storage(error)
}

fn blob(bytes: &[u8]) -> SqlParam {
    SqlParam::Blob(bytes.to_vec())
}

fn int(value: u64) -> SqlParam {
    // An out-of-range sentinel is rejected by the executor's named precision check, never persisted.
    SqlParam::Integer(i64::try_from(value).unwrap_or(i64::MAX))
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex<const N: usize>(value: &str) -> R<[u8; N]> {
    cursor_blob::<N>(Some(value.to_owned()))?
        .ok_or_else(|| RowsError::InvalidInput("empty cursor".into()))
}

fn encode_cursor<T: Serialize>(value: &T) -> R<String> {
    serde_json::to_string(value).map_err(|error| RowsError::InvalidInput(error.to_string()))
}

fn decode_cursor<T: for<'de> Deserialize<'de>>(cursor: Option<&str>) -> R<Option<T>> {
    cursor
        .filter(|value| !value.is_empty())
        .map(|value| {
            serde_json::from_str(value)
                .map_err(|error| RowsError::InvalidInput(format!("task cursor: {error}")))
        })
        .transpose()
}

/// Move a task's deadline to `deadline` unless it is already due sooner.
pub(super) fn arm_effect<S: AccountRows>(
    rows: &S,
    kind: TaskKind,
    deadline: u64,
) -> R<Option<Effect>> {
    match rows.task(kind)? {
        Some(task) if task.deadline <= deadline => Ok(None),
        Some(task) => Ok(Some(Effect::SetTask(TaskRow {
            kind,
            cursor: task.cursor,
            deadline,
        }))),
        None => Ok(Some(Effect::SetTask(TaskRow {
            kind,
            cursor: None,
            deadline,
        }))),
    }
}

fn continue_effect(kind: TaskKind, cursor: String, now: u64) -> Effect {
    Effect::SetTask(TaskRow {
        kind,
        cursor: Some(cursor),
        deadline: now,
    })
}

fn finish_effect(kind: TaskKind, next: Option<u64>) -> Effect {
    match next {
        Some(deadline) => Effect::SetTask(TaskRow {
            kind,
            cursor: None,
            deadline,
        }),
        None => Effect::ClearTask(kind),
    }
}

#[derive(Debug, Deserialize)]
struct OptI64 {
    value: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct KeyRow {
    intent_key: String,
}

#[derive(Debug, Deserialize)]
struct DeviceRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct CandidateRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    unreferenced_since: i64,
}

#[derive(Debug, Deserialize)]
struct QuarantinedRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
    #[serde(with = "serde_bytes")]
    entry_pseudonym: Vec<u8>,
    state_at: i64,
}

#[derive(Debug, Deserialize)]
struct GcSupportRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    active_entries: i64,
    state: Option<i64>,
    refcount: Option<i64>,
    unreferenced_since: Option<i64>,
    session_claim_fate: Option<i64>,
    object_type: Option<i64>,
}

impl<B: SqlBackend> SqlRows<B> {
    fn scalar(&self, sql: &str, params: &[SqlParam]) -> R<Option<i64>> {
        Ok(self
            .counting
            .query_typed::<OptI64>(sql, params)
            .map_err(storage)?
            .first()
            .and_then(|row| row.deref().value))
    }

    fn exists(&self, sql: &str, params: &[SqlParam]) -> R<bool> {
        Ok(self.scalar(sql, params)?.is_some())
    }

    /// Record the account id the first time a request names it. The alarm has
    /// no request path, and R2 keys are prefixed with the account.
    pub fn record_account_identity(&self, account_hex: &str) -> R<()> {
        self.counting
            .exec_direct(
                "CREATE TABLE IF NOT EXISTS v2_account_identity (id INTEGER PRIMARY KEY CHECK(id = 1), account TEXT NOT NULL)",
                &[],
            )
            .map_err(storage)?;
        self.counting
            .exec_direct(
                "INSERT OR IGNORE INTO v2_account_identity(id,account) VALUES (1,?)",
                &[SqlParam::Text(account_hex.to_ascii_lowercase())],
            )
            .map_err(storage)?;
        Ok(())
    }

    pub fn account_identity(&self) -> R<Option<String>> {
        #[derive(Deserialize)]
        struct Row {
            account: String,
        }
        self.counting
            .exec_direct(
                "CREATE TABLE IF NOT EXISTS v2_account_identity (id INTEGER PRIMARY KEY CHECK(id = 1), account TEXT NOT NULL)",
                &[],
            )
            .map_err(storage)?;
        Ok(self
            .counting
            .query_typed::<Row>("SELECT account FROM v2_account_identity WHERE id=1", &[])
            .map_err(storage)?
            .first()
            .map(|row| row.account.clone()))
    }

    /// True when an unexpired restore pin covers the generation (§7.3: "any
    /// generation or entry under a restore pin is never retired").
    fn generation_pinned(&self, device: &Pseudonym, rank: u64, now: u64) -> R<bool> {
        self.exists(
            "SELECT 1 AS value FROM v2_pins WHERE device=? AND rank=? AND expires_at>? LIMIT 1",
            &[blob(device), int(rank), int(now)],
        )
    }
}

/// Reconcile grace-based deadlines with the current grace, preserving cursors
/// and any earlier wake. Every minimum seeks the first eligible index entry;
/// pending and unknown objects remain candidates just as in the claim walk.
/// Abandoned session claims wait for no grace, so their earliest stamp is a
/// deadline as it stands (see [`delete_claim_page`]).
fn pull_reclamation_deadlines_earlier<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    for (kind, query, grace) in [
        (
            TaskKind::Retirement,
            "SELECT MIN(state_at) AS value FROM v2_generation_entries WHERE entry_state=1",
            RECLAMATION_GRACE_MS,
        ),
        (
            TaskKind::DeleteClaim,
            "SELECT MIN(unreferenced_since) AS value FROM v2_objects INDEXED BY v2_objects_reclamation_due WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0",
            RECLAMATION_GRACE_MS,
        ),
        (TaskKind::DeleteClaim, ABANDONED_SESSION_EARLIEST, 0),
    ] {
        if let Some(oldest) = rows.scalar(query, &[])? {
            let deadline = (oldest as u64).saturating_add(grace);
            rows.counting.exec_direct(
                "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES (?,'',NULL,?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=excluded.deadline WHERE v2_tasks.deadline>excluded.deadline",
                &[SqlParam::Integer(task_kind_code(kind)), int(deadline)],
            ).map_err(storage)?;
        }
    }
    Ok(())
}

/// Arm, without ever pushing back, every reclamation task whose work exists.
/// Run once before a Durable Object instance's first alarm chooses due work,
/// so a deployment's shorter grace takes effect even without new publications.
/// Later pages retain their bounded retry deadlines.
pub fn ensure_reclamation_tasks<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    pull_reclamation_deadlines_earlier(rows)?;
    backfill_reclamation_tasks(rows, now)
}

/// Compatibility backfill for request-side alarm preparation. Grace repair
/// runs on the first alarm instead, avoiding request-side grace-repair reads
/// after eviction.
pub fn backfill_reclamation_tasks<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    let arms: [(TaskKind, &str); 6] = [
        (
            TaskKind::Demotion,
            "SELECT 1 FROM v2_registers WHERE id=1 AND retention_keep_generations>0",
        ),
        (
            TaskKind::Retirement,
            "SELECT 1 FROM v2_generation_entries WHERE entry_state=1 LIMIT 1",
        ),
        (
            TaskKind::DeleteClaim,
            "SELECT 1 FROM v2_objects INDEXED BY v2_objects_reclamation_due WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0 LIMIT 1",
        ),
        (TaskKind::DeleteExecute, "SELECT 1 FROM v2_deletes LIMIT 1"),
        (
            TaskKind::IntentRevoke,
            "SELECT 1 FROM v2_pending_revokes LIMIT 1",
        ),
        (
            TaskKind::GenerationGc,
            "SELECT 1 FROM v2_generation_entries WHERE entry_state=4 LIMIT 1",
        ),
    ];
    for (kind, probe) in arms {
        rows.counting
            .exec_direct(
                &format!(
                    "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) SELECT ?,'',NULL,? WHERE EXISTS({probe})"
                ),
                &[SqlParam::Integer(task_kind_code(kind)), int(now)],
            )
            .map_err(storage)?;
    }
    // Pins set before the sweep existed never armed it: arm it for the
    // earliest expiry, one read of the `v2_pins_expiry` index.
    rows.counting
        .exec_direct(
            "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) SELECT ?,'',NULL,earliest FROM (SELECT MIN(expires_at) AS earliest FROM v2_pins) WHERE earliest IS NOT NULL",
            &[SqlParam::Integer(PIN_SWEEP_TASK)],
        )
        .map_err(storage)?;
    Ok(())
}

/// The reclamation task to run now, in §7.4 priority order among those due.
pub fn due_reclamation_task<S: AccountRows>(rows: &S, now: u64) -> R<Option<TaskKind>> {
    for kind in RECLAMATION_ORDER {
        if rows.task(kind)?.is_some_and(|task| task.deadline <= now) {
            return Ok(Some(kind));
        }
    }
    Ok(None)
}

fn reclamation_kind_list() -> String {
    RECLAMATION_ORDER
        .iter()
        .map(|kind| task_kind_code(*kind).to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// `/state` view of the scheduler: each armed reclamation task and its
/// deadline, so an operator can tell "nothing to do" from "never woke".
pub fn task_summary<B: SqlBackend>(rows: &SqlRows<B>) -> R<serde_json::Value> {
    #[derive(Deserialize)]
    struct Row {
        kind: i64,
        cursor: Option<String>,
        deadline: i64,
    }
    let mut tasks = serde_json::Map::new();
    for row in rows
        .counting
        .query_typed::<Row>(
            &format!(
                "SELECT kind, cursor, deadline FROM v2_tasks WHERE kind IN ({})",
                reclamation_kind_list()
            ),
            &[],
        )
        .map_err(storage)?
        .iter()
    {
        let Some(kind) = RECLAMATION_ORDER
            .iter()
            .find(|kind| task_kind_code(**kind) == row.kind)
        else {
            continue;
        };
        tasks.insert(
            format!("{kind:?}"),
            serde_json::json!({"deadline": row.deadline, "cursor": row.cursor}),
        );
    }
    // Always present, armed or not: `expired_unswept` is the backlog of
    // lapsed pins still blocking delete claims.
    tasks.insert(
        "PinSweep".to_owned(),
        serde_json::json!({
            "deadline": pin_sweep_deadline(rows)?,
            "cursor": null,
            "expired_unswept": expired_unswept_pins(rows, rows.request_time())?,
        }),
    );
    Ok(serde_json::Value::Object(tasks))
}

/// Push a failing task out by one period so it cannot starve every task
/// below it in priority; its cursor is kept so it resumes where it stopped.
pub fn defer_failed_task<S: AccountRows>(rows: &mut S, kind: TaskKind, now: u64) -> R<()> {
    let cursor = rows.task(kind)?.and_then(|task| task.cursor);
    rows.apply(&[Effect::SetTask(TaskRow {
        kind,
        cursor,
        deadline: now.saturating_add(RECLAMATION_PERIOD_MS),
    })])
}

// --------------------------------------------------------------- pin sweep

/// `v2_tasks.kind` of the expired-pin sweep. Like the usage drain it is not a
/// `TaskKind`: that enum is the schedule shared with `engram-core`, and this
/// sweep is a Worker-only concern. The code sits above every `TaskKind` code
/// and the usage drain's.
pub const PIN_SWEEP_TASK: i64 = 21;

/// The effects of removing restore pins, shared by `PinRelease` and the
/// expired-pin sweep so both behave the same. Besides deleting each row, the
/// retirement, delete-claim and generation-deletion walks are pulled forward
/// to `now`: while any pin row covered a generation, the claim walk refused
/// that generation's objects and generation deletion skipped it, each parking
/// itself up to a whole period ahead, so without this nudge whatever the pin
/// alone protected would wait up to that period to be looked at again. Arming
/// never pushes a task back.
pub fn pin_removal_effects<S: AccountRows>(
    rows: &S,
    pin_ids: &[PinId],
    now: u64,
) -> R<Vec<Effect>> {
    let mut effects: Vec<Effect> = pin_ids.iter().map(|id| Effect::DeletePin(*id)).collect();
    if !effects.is_empty() {
        effects.extend(arm_effect(rows, TaskKind::Retirement, now)?);
        effects.extend(arm_effect(rows, TaskKind::DeleteClaim, now)?);
        effects.extend(arm_effect(rows, TaskKind::GenerationGc, now)?);
    }
    Ok(effects)
}

/// Arm the sweep for `deadline` (a pin's expiry), keeping an earlier deadline
/// if one is already set. Called when a pin is set or renewed.
pub fn arm_pin_sweep<B: SqlBackend>(rows: &SqlRows<B>, deadline: u64) -> R<()> {
    rows.counting
        .exec_direct(
            "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES (?,'',NULL,?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=MIN(deadline,excluded.deadline)",
            &[SqlParam::Integer(PIN_SWEEP_TASK), int(deadline)],
        )
        .map_err(storage)?;
    Ok(())
}

/// Set the sweep's deadline outright, or clear it when no pin is left.
fn set_pin_sweep_deadline<B: SqlBackend>(rows: &SqlRows<B>, deadline: Option<u64>) -> R<()> {
    match deadline {
        Some(deadline) => rows.counting.exec_direct(
            "INSERT OR REPLACE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES (?,'',NULL,?)",
            &[SqlParam::Integer(PIN_SWEEP_TASK), int(deadline)],
        ),
        None => rows.counting.exec_direct(
            "DELETE FROM v2_tasks WHERE kind=? AND task_key=''",
            &[SqlParam::Integer(PIN_SWEEP_TASK)],
        ),
    }
    .map_err(storage)?;
    Ok(())
}

/// The sweep's armed deadline, if any. One keyed read.
pub fn pin_sweep_deadline<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<u64>> {
    Ok(rows
        .scalar(
            "SELECT deadline AS value FROM v2_tasks WHERE kind=? AND task_key=''",
            &[SqlParam::Integer(PIN_SWEEP_TASK)],
        )?
        .map(|deadline| deadline.max(0) as u64))
}

pub fn pin_sweep_due<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    Ok(pin_sweep_deadline(rows)?.is_some_and(|deadline| deadline <= now))
}

/// Earliest expiry among the remaining pins: one read of the
/// `v2_pins_expiry` index.
fn earliest_pin_expiry<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<u64>> {
    Ok(rows
        .scalar("SELECT MIN(expires_at) AS value FROM v2_pins", &[])?
        .map(|expiry| expiry.max(0) as u64))
}

/// Pins whose expiry has passed but which the sweep has not removed yet, for
/// `/state`. An indexed count over the expired range only, which the sweep
/// keeps short; it never walks the live pins.
pub fn expired_unswept_pins<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<u64> {
    Ok(rows
        .scalar(
            "SELECT COUNT(*) AS value FROM v2_pins WHERE expires_at<=?",
            &[int(now)],
        )?
        .map_or(0, |count| count.max(0) as u64))
}

/// One expired-pin sweep page: remove up to one page (256 rows) of pins whose
/// `expires_at` is at or before `now`, then re-arm for the earliest pin left.
///
/// A pin that was never released (its restoring machine crashed or went
/// offline) would otherwise stay forever, and the delete claim refuses while
/// ANY pin row covers a generation that references an object, so the object
/// would never be reclaimed. Removing an expired pin changes no restore's
/// outcome: an expired pin protects nothing and `PinRenew` already refuses it.
///
/// Each removed row goes through `pin_removal_effects`, the same effects an
/// explicit `PinRelease` applies. Removed rows leave the expired range, so
/// every page starts from the front of it and needs no cursor.
pub fn pin_sweep_page<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64) -> R<PageReport> {
    rows.set_request_time(now);
    let page = rows.expired_pins(now, None)?;
    let ids: Vec<PinId> = page.rows.iter().map(|pin| pin.pin_id).collect();
    let effects = pin_removal_effects(&*rows, &ids, now)?;
    rows.apply(&effects)?;
    // The earliest remaining expiry is `now` or earlier when this page was
    // full and more expired pins are left, so the next page runs at once;
    // otherwise the sweep sleeps until the next pin lapses.
    let next = earliest_pin_expiry(rows)?.map(|expiry| expiry.max(now));
    set_pin_sweep_deadline(rows, next)?;
    Ok(PageReport {
        examined: ids.len(),
        changed: ids.len(),
        complete: next.is_none_or(|deadline| deadline > now),
    })
}

/// Push a failing sweep out by one period, as `defer_failed_task` does for
/// the reclamation kinds.
pub fn defer_pin_sweep<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    set_pin_sweep_deadline(rows, Some(now.saturating_add(RECLAMATION_PERIOD_MS)))
}

// ---------------------------------------------------------------- demotion

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct DemotionCursor {
    /// Device being walked (hex).
    device: String,
    /// Generation being walked, or `None` to start at the oldest candidate.
    rank: Option<u64>,
    /// Last entry finished in that generation (hex).
    entry: Option<String>,
    /// An entry demoted page-wise (`Retiring`) and the entry-support cursor
    /// it has reached; set only while that entry is in progress.
    retiring: Option<(String, Option<String>)>,
}

/// Rank of the oldest generation the count policy keeps for `device`: the
/// `keep`-th newest retained generation. Older retained generations are
/// outside the count window.
fn count_window_floor<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: &Pseudonym,
    keep: u64,
) -> R<Option<u64>> {
    Ok(rows
        .scalar(
            "SELECT rank AS value FROM v2_generations WHERE device=? AND state=1 ORDER BY rank DESC LIMIT 1 OFFSET ?",
            &[blob(device), int(keep.saturating_sub(1))],
        )?
        .map(|rank| rank as u64))
}

/// Next generation of `device` at or after `from_rank` that falls outside the
/// retention registers. A generation is kept while it is among the newest
/// `keep_generations` retained ones OR younger than `keep_days`: either
/// register widens retention, neither can narrow the other.
fn next_demotion_generation<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: &Pseudonym,
    from_rank: u64,
    registers: &Registers,
    now: u64,
) -> R<Option<u64>> {
    let Some(floor) = count_window_floor(rows, device, registers.retention_keep_generations)?
    else {
        return Ok(None);
    };
    let published_before = registers
        .retention_keep_days
        .map_or(MAX_SQL_INTEGER as u64, |days| {
            now.saturating_sub(u64::from(days).saturating_mul(DAY_MS))
        });
    Ok(rows
        .scalar(
            "SELECT rank AS value FROM v2_generations WHERE device=? AND state=1 AND rank>=? AND rank<? AND published_at<=? ORDER BY rank LIMIT 1",
            &[blob(device), int(from_rank), int(floor), int(published_before)],
        )?
        .map(|rank| rank as u64))
}

fn next_device<B: SqlBackend>(
    rows: &SqlRows<B>,
    after: Option<&Pseudonym>,
) -> R<Option<Pseudonym>> {
    let found = match after {
        Some(device) => rows.counting.query_typed::<DeviceRow>(
            "SELECT DISTINCT device FROM v2_generations WHERE device>? ORDER BY device LIMIT 1",
            &[blob(device)],
        ),
        None => rows.counting.query_typed::<DeviceRow>(
            "SELECT DISTINCT device FROM v2_generations ORDER BY device LIMIT 1",
            &[],
        ),
    }
    .map_err(storage)?;
    found
        .first()
        .map(|row| fixed(row.device.clone(), "device"))
        .transpose()
}

fn entry_floor_holds<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: &Pseudonym,
    rank: u64,
    entries: &[GenerationEntryRow],
) -> R<std::collections::BTreeSet<[u8; 16]>> {
    let mut held = std::collections::BTreeSet::new();
    for entries in entries.chunks(SQL_BIND_PARAM_CAP - 2) {
        let mut params = vec![blob(device)];
        params.extend(entries.iter().map(|entry| blob(&entry.entry_pseudonym)));
        params.push(int(rank));
        let sql = format!("WITH latest AS (SELECT ge.device,ge.entry_pseudonym,MAX(ge.rank) AS rank FROM v2_generation_entries ge JOIN v2_generations g ON g.device=ge.device AND g.rank=ge.rank WHERE ge.device=? AND ge.entry_pseudonym IN ({}) AND ge.disposition=0 AND ge.entry_state<>5 AND g.state=1 GROUP BY ge.device,ge.entry_pseudonym) SELECT latest.entry_pseudonym AS object_id FROM latest LEFT JOIN v2_floor_releases f ON f.device=latest.device AND f.entry_pseudonym=latest.entry_pseudonym WHERE latest.rank=? AND (f.rank IS NULL OR f.rank<>latest.rank)",vec!["?";entries.len()].join(","));
        for row in rows
            .counting
            .query_typed::<V2ObjectIdSqlRow>(&sql, &params)
            .map_err(storage)?
        {
            held.insert(fixed(row.object_id.clone(), "entry floor")?);
        }
    }
    Ok(held)
}

/// One support-row page of an entry's demotion, as §4 "entry retirement":
/// each support row whose active count crosses 1→0 decrements the object's
/// refcount, and a refcount reaching zero stamps `unreferenced_since`.
fn demote_support_page<B: SqlBackend>(
    rows: &SqlRows<B>,
    device: &Pseudonym,
    rank: u64,
    entry: &[u8; 16],
    after: Option<Cursor>,
    now: u64,
) -> R<(Vec<Effect>, Option<Cursor>, usize)> {
    let page = rows.entry_support(device, rank, entry, after)?;
    let mut effects = Vec::with_capacity(page.rows.len() * 3);
    let count = page.rows.len();
    let ids = IdSet::new(page.rows.clone())?;
    let support = rows
        .support(device, rank, &ids)?
        .into_iter()
        .map(|row| (row.object_id, row))
        .collect::<std::collections::BTreeMap<_, _>>();
    let objects = rows.objects(&ids)?;
    for (object_id, object) in page.rows.into_iter().zip(objects) {
        let support = support
            .get(&object_id)
            .ok_or_else(|| RowsError::Conflict("entry support has no support row".into()))?;
        if support.active_entries == 0 {
            return Err(RowsError::Conflict(
                "support refcount is already zero".into(),
            ));
        }
        effects.push(Effect::UpdateSupportActiveEntries {
            dev: *device,
            rank,
            id: object_id,
            delta: -1,
        });
        if support.active_entries == 1 {
            let refcount = object.map_or(0, |object| object.refcount);
            effects.push(Effect::UpdateObjectRefcount {
                id: object_id,
                delta: -1,
            });
            if refcount <= 1 {
                effects.push(Effect::UpdateObjectUnreferencedSince {
                    id: object_id,
                    at: Some(now),
                });
            }
        }
    }
    Ok((effects, page.next, count))
}

/// One demotion page (§7.2 policy, §7.3 floors, §4 entry retirement).
///
/// Walks devices, and within a device the generations outside the retention
/// registers, oldest first. For each such generation that no unexpired pin
/// covers, every `Retained` entry whose per-(device, entry) floor does not
/// hold moves to `Quarantined(now)`. The per-device floor needs no separate
/// test: `keep_generations >= 1` always keeps the newest generation.
pub fn demotion_page<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64) -> R<PageReport> {
    rows.set_request_time(now);
    let registers = rows.registers()?;
    let kind = TaskKind::Demotion;
    if registers.retention_keep_generations == 0 {
        // No retention policy was ever set: retire nothing.
        rows.apply(&[Effect::ClearTask(kind)])?;
        return Ok(PageReport {
            complete: true,
            ..PageReport::default()
        });
    }
    let task = rows.task(kind)?;
    let mut cursor =
        decode_cursor::<DemotionCursor>(task.as_ref().and_then(|t| t.cursor.as_deref()))?;
    let mut report = PageReport::default();
    let mut support_budget = DEMOTION_SUPPORT_BUDGET;
    let mut quarantined_any = false;

    let mut walk_budget = DEMOTION_WALK_BUDGET;
    loop {
        // Skips also consume work: persist progress before visiting another bounded page.
        if walk_budget == 0 {
            rows.apply(&[continue_effect(
                kind,
                encode_cursor(cursor.as_ref().expect("walk has advanced"))?,
                now,
            )])?;
            return Ok(report);
        }
        walk_budget -= 1;
        // Finish a page-wise (Retiring) entry before anything else, even if
        // its generation was pinned or left the candidate set meanwhile: a
        // Retiring entry is protective, and leaving it half-decremented would
        // strand it there.
        if let Some(current) = cursor
            .clone()
            .filter(|current| current.retiring.is_some() && current.rank.is_some())
        {
            let device = unhex::<16>(&current.device)?;
            let rank = current.rank.expect("filtered above");
            let (entry_hex, support_cursor) = current.retiring.clone().expect("filtered above");
            let entry = unhex::<16>(&entry_hex)?;
            let (mut effects, next, used) =
                demote_support_page(rows, &device, rank, &entry, support_cursor, now)?;
            report.examined += used;
            let mut advanced = current.clone();
            match next {
                Some(next) => {
                    effects.push(Effect::UpdateEntryState {
                        dev: device,
                        rank,
                        entry,
                        state: EntryState::Retiring(Some(next.clone())),
                    });
                    advanced.retiring = Some((entry_hex, Some(next)));
                }
                None => {
                    effects.push(Effect::UpdateEntryState {
                        dev: device,
                        rank,
                        entry,
                        state: EntryState::Quarantined(now),
                    });
                    advanced.retiring = None;
                    advanced.entry = Some(entry_hex);
                    report.changed += 1;
                }
            }
            effects.push(continue_effect(kind, encode_cursor(&advanced)?, now));
            effects.extend(arm_effect(
                &*rows,
                TaskKind::Retirement,
                now.saturating_add(RECLAMATION_GRACE_MS),
            )?);
            rows.apply(&effects)?;
            return Ok(report);
        }

        // Resolve which device and generation to work on.
        let (device, rank) = match &cursor {
            Some(current) => {
                let device = unhex::<16>(&current.device)?;
                let from = current.rank.unwrap_or(0);
                match next_demotion_generation(rows, &device, from, &registers, now)? {
                    Some(rank) => (device, rank),
                    None => match next_device(rows, Some(&device))? {
                        Some(next) => {
                            cursor = Some(DemotionCursor {
                                device: hex_of(&next),
                                rank: None,
                                entry: None,
                                retiring: None,
                            });
                            continue;
                        }
                        None => {
                            let mut effects = vec![finish_effect(
                                kind,
                                Some(now.saturating_add(RECLAMATION_PERIOD_MS)),
                            )];
                            if quarantined_any {
                                effects.extend(arm_effect(
                                    &*rows,
                                    TaskKind::Retirement,
                                    now.saturating_add(RECLAMATION_GRACE_MS),
                                )?);
                            }
                            rows.apply(&effects)?;
                            report.complete = true;
                            return Ok(report);
                        }
                    },
                }
            }
            None => match next_device(rows, None)? {
                Some(device) => {
                    cursor = Some(DemotionCursor {
                        device: hex_of(&device),
                        rank: None,
                        entry: None,
                        retiring: None,
                    });
                    continue;
                }
                None => {
                    rows.apply(&[finish_effect(
                        kind,
                        Some(now.saturating_add(RECLAMATION_PERIOD_MS)),
                    )])?;
                    report.complete = true;
                    return Ok(report);
                }
            },
        };
        let mut current = cursor.clone().expect("cursor set above");
        if current.rank != Some(rank) {
            current.rank = Some(rank);
            current.entry = None;
            current.retiring = None;
        }

        if rows.generation_pinned(&device, rank, now)? {
            // A pinned generation is skipped as a whole; a later walk sees it
            // again once the pin is released or expires.
            current.rank = Some(rank.saturating_add(1));
            current.entry = None;
            current.retiring = None;
            cursor = Some(current);
            continue;
        }

        // Retained entries of this generation after the entry cursor.
        let entries = match &current.entry {
            Some(after) => rows.counting.query_typed::<V2GenerationEntrySqlRow>(
                "SELECT device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at,cursor FROM v2_generation_entries WHERE entry_state=0 AND device=? AND rank=? AND entry_pseudonym>? ORDER BY entry_pseudonym LIMIT ?",
                &[blob(&device), int(rank), blob(&unhex::<16>(after)?), int(DEMOTION_ENTRY_BUDGET as u64)],
            ),
            None => rows.counting.query_typed::<V2GenerationEntrySqlRow>(
                "SELECT device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at,cursor FROM v2_generation_entries WHERE entry_state=0 AND device=? AND rank=? ORDER BY entry_pseudonym LIMIT ?",
                &[blob(&device), int(rank), int(DEMOTION_ENTRY_BUDGET as u64)],
            ),
        }
        .map_err(storage)?
        .iter()
        .map(|row| decode_generation_entry_row(row))
        .collect::<R<Vec<_>>>()?;

        if entries.is_empty() {
            current.rank = Some(rank.saturating_add(1));
            current.entry = None;
            cursor = Some(current);
            continue;
        }

        let held_floors = entry_floor_holds(rows, &device, rank, &entries)?;
        for entry in entries {
            report.examined += 1;
            let entry_id = entry.entry_pseudonym;
            let previous_entry = current.entry.clone();
            current.entry = Some(hex_of(&entry_id));
            if held_floors.contains(&entry_id) {
                continue;
            }
            let support_count = rows.scalar("SELECT COUNT(*) AS value FROM (SELECT object_id FROM v2_entry_support WHERE device=? AND rank=? AND entry_pseudonym=? LIMIT ?)",&[blob(&device),int(rank),blob(&entry_id),int((support_budget+1) as u64)])?.unwrap_or(0) as usize;
            // Defer a whole entry rather than overshoot the remaining edge budget.
            if support_count > support_budget && support_budget < DEMOTION_SUPPORT_BUDGET {
                current.entry = previous_entry;
                break;
            }
            if support_count <= support_budget && support_count < PAGE_CAP {
                // Small entry: the core single-batch demotion covers it whole.
                let effects = engram_core::cloud::reclamation::demote_entry(
                    &*rows, device, rank, entry_id, now,
                )?;
                support_budget = support_budget.saturating_sub(support_count.max(1));
                rows.apply(&effects)?;
                report.changed += 1;
                quarantined_any = true;
            } else {
                // Large entry: move it to the transitional Retiring state and
                // decrement its support page by page on later alarms.
                let (mut effects, next, used) =
                    demote_support_page(rows, &device, rank, &entry_id, None, now)?;
                report.examined += used;
                effects.push(Effect::UpdateEntryState {
                    dev: device,
                    rank,
                    entry: entry_id,
                    state: EntryState::Retiring(next.clone()),
                });
                current.retiring = Some((hex_of(&entry_id), next));
                current.entry = None;
                effects.push(continue_effect(kind, encode_cursor(&current)?, now));
                effects.extend(arm_effect(
                    &*rows,
                    TaskKind::Retirement,
                    now.saturating_add(RECLAMATION_GRACE_MS),
                )?);
                rows.apply(&effects)?;
                return Ok(report);
            }
            if support_budget == 0 {
                break;
            }
        }
        let mut effects = vec![continue_effect(kind, encode_cursor(&current)?, now)];
        if quarantined_any {
            effects.extend(arm_effect(
                &*rows,
                TaskKind::Retirement,
                now.saturating_add(RECLAMATION_GRACE_MS),
            )?);
        }
        rows.apply(&effects)?;
        return Ok(report);
    }
}

// -------------------------------------------------------------- retirement

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RetireCursor {
    state_at: u64,
    device: String,
    rank: u64,
    entry: String,
}

/// One retirement page (§4 "retirement past grace", §7.3 pins): each
/// `Quarantined(at)` entry with `at + grace <= now` whose generation no
/// unexpired pin covers becomes `Retired`. Retired entries leave the
/// protective set, which is what lets the delete claim take their objects.
pub fn retirement_page<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64) -> R<PageReport> {
    rows.set_request_time(now);
    let kind = TaskKind::Retirement;
    let cutoff = now.saturating_sub(RECLAMATION_GRACE_MS);
    let cursor = decode_cursor::<RetireCursor>(
        rows.task(kind)?
            .as_ref()
            .and_then(|task| task.cursor.as_deref()),
    )?;
    let page = match &cursor {
        Some(after) => rows.counting.query_typed::<QuarantinedRow>(
            "SELECT device,rank,entry_pseudonym,state_at FROM v2_generation_entries WHERE entry_state=1 AND state_at<=? AND (state_at,device,rank,entry_pseudonym)>(?,?,?,?) ORDER BY state_at,device,rank,entry_pseudonym LIMIT ?",
            &[int(cutoff), int(after.state_at), blob(&unhex::<16>(&after.device)?), int(after.rank), blob(&unhex::<16>(&after.entry)?), int(PAGE_CAP as u64)],
        ),
        None => rows.counting.query_typed::<QuarantinedRow>(
            "SELECT device,rank,entry_pseudonym,state_at FROM v2_generation_entries WHERE entry_state=1 AND state_at<=? ORDER BY state_at,device,rank,entry_pseudonym LIMIT ?",
            &[int(cutoff), int(PAGE_CAP as u64)],
        ),
    }
    .map_err(storage)?;
    let full = page.len() == PAGE_CAP;
    let mut report = PageReport::default();
    let mut effects = Vec::new();
    let mut last = None;
    for row in page.iter() {
        report.examined += 1;
        let device = fixed::<16>(row.device.clone(), "device")?;
        let entry = fixed::<16>(row.entry_pseudonym.clone(), "entry")?;
        let rank = row.rank as u64;
        last = Some(RetireCursor {
            state_at: row.state_at as u64,
            device: hex_of(&device),
            rank,
            entry: hex_of(&entry),
        });
        if rows.generation_pinned(&device, rank, now)? {
            continue;
        }
        effects.push(Effect::UpdateEntryState {
            dev: device,
            rank,
            entry,
            state: EntryState::Retired,
        });
        report.changed += 1;
    }
    if report.changed > 0 {
        // Retired entries unblock generation deletion and delete claims.
        effects.extend(arm_effect(&*rows, TaskKind::GenerationGc, now)?);
        effects.extend(arm_effect(&*rows, TaskKind::DeleteClaim, now)?);
    }
    if full {
        effects.push(continue_effect(
            kind,
            encode_cursor(last.as_ref().expect("full page has a last row"))?,
            now,
        ));
    } else {
        report.complete = true;
        // Next due: the oldest remaining quarantine's grace end, or one
        // period from now when only pinned entries are left past grace.
        let next = rows
            .scalar(
                "SELECT MIN(state_at) AS value FROM v2_generation_entries WHERE entry_state=1",
                &[],
            )?
            .map(|oldest| {
                let due = (oldest as u64).saturating_add(RECLAMATION_GRACE_MS);
                if due <= now {
                    now.saturating_add(RECLAMATION_PERIOD_MS)
                } else {
                    due
                }
            });
        effects.push(finish_effect(kind, next));
    }
    rows.apply(&effects)?;
    Ok(report)
}

// ------------------------------------------------------------- delete claim

/// The abandoned-session lane of the delete-claim walk, as one SQL predicate:
/// objects a session claimed that the expiry sweep moved `Claimed ->
/// DeletePending` (state 2) when the claim lapsed unsettled with no head ever
/// naming it (`session_claim_fate=2`, `SessionClaimFate::Abandoned`), still
/// unreferenced. Core `claim_delete` lets exactly these skip the grace window
/// once `claim_expiry` has passed: no head could lead a reader to them, so
/// there is nothing to wait for. A settled, `Live` session object, and a claim
/// a superseded head named, wait like any other.
/// The partial index `v2_objects_session_abandoned` has the same predicate.
macro_rules! abandoned_session_lane {
    () => {
        "state=2 AND session_claim_fate=2 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL AND unreferenced_since IS NOT NULL AND refcount=0"
    };
}

/// The oldest `unreferenced_since` in the abandoned-session lane. Each such
/// row also waits for its own `claim_expiry`, so this is a lower bound on
/// when the next one becomes claimable: waking at it is never late, and a
/// wake that finds nothing claimable costs one empty page.
const ABANDONED_SESSION_EARLIEST: &str = concat!(
    "SELECT MIN(unreferenced_since) AS value FROM v2_objects INDEXED BY v2_objects_session_abandoned WHERE ",
    abandoned_session_lane!()
);

/// Delete-claim candidates in `(unreferenced_since, object_id)` order, from
/// two lanes merged under one cursor:
/// - grace lane: refcount-zero, not-yet-deleted objects (`Live`,
///   `DeletePending`, `ProtectedUnknown`) unreferenced for at least
///   `RECLAMATION_GRACE_MS` (bind 1 is `now - grace`);
/// - abandoned-session lane: `abandoned_session_lane!` rows whose stamp and
///   claim expiry are both at or before `now` (binds 2 and 3), with no grace.
///
/// Together they are the rows core `claim_delete` can accept on its grace and
/// claim-expiry tests, so the walk never misses a claimable object for want of
/// selecting it. Both lanes are only a pre-filter: every candidate is decided
/// by `claim_delete` itself, which alone mints a delete token. The lanes
/// overlap (an abandoned row past grace) and `UNION` keeps one copy. Each lane
/// is a range read of its own index in stamp order and the merge stops at the
/// `LIMIT`, so a lane reads past a page only for rows its residual tests skip
/// (in the abandoned lane, a claim whose `claim_expiry` is still ahead).
const CLAIM_CANDIDATES: &str = concat!(
    "SELECT object_id,unreferenced_since FROM v2_objects WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0 AND unreferenced_since<=?",
    " UNION SELECT object_id,unreferenced_since FROM v2_objects WHERE ",
    abandoned_session_lane!(),
    " AND unreferenced_since<=? AND claim_expiry<=?",
    " ORDER BY unreferenced_since,object_id LIMIT ?"
);

/// [`CLAIM_CANDIDATES`] continuing after a cursor: each lane also takes
/// `(unreferenced_since, object_id) > (since, object)` right after its own
/// bounds.
const CLAIM_CANDIDATES_AFTER: &str = concat!(
    "SELECT object_id,unreferenced_since FROM v2_objects WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0 AND unreferenced_since<=? AND (unreferenced_since,object_id)>(?,?)",
    " UNION SELECT object_id,unreferenced_since FROM v2_objects WHERE ",
    abandoned_session_lane!(),
    " AND unreferenced_since<=? AND claim_expiry<=? AND (unreferenced_since,object_id)>(?,?)",
    " ORDER BY unreferenced_since,object_id LIMIT ?"
);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClaimCursor {
    since: u64,
    object: String,
}

/// One delete-claim page (§7.3).
///
/// Walks the [`CLAIM_CANDIDATES`]: unreferenced, not-yet-deleted objects past
/// grace, and abandoned session claims whose claim has expired, oldest stamp
/// first. Each goes to the core `claim_delete` (refcount zero, no open hold,
/// no pin and no protective-set entry on any referencing generation, not a
/// session root, no session settle hold, grace elapsed unless it is an
/// abandoned session claim). A claimed object gets its delete token in the
/// same batch.
///
/// The walk is total over unclaimed `DeletePending` rows: one that turns out
/// to be protected leaves `DeletePending` for `Live` when a protective entry
/// references it, else for `ProtectedUnknown` (§7.3 "unclaimed rows exit by
/// the same task"). If its upload had been refunded at expiry, its bytes are
/// charged again, since it is once more counted as stored.
pub fn delete_claim_page<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64) -> R<PageReport> {
    rows.set_request_time(now);
    let kind = TaskKind::DeleteClaim;
    let mut report = PageReport::default();
    if rows.task(TaskKind::Freeze)?.is_some() {
        // Disaster reconstruction (rebuilding the rows from R2 after the
        // Durable Object's storage was lost, §7.5) pauses reclamation until
        // every device has re-attested its generations, so nothing is claimed
        // against half-rebuilt rows. Look again after one period.
        rows.apply(&[finish_effect(
            kind,
            Some(now.saturating_add(RECLAMATION_PERIOD_MS)),
        )])?;
        return Ok(report);
    }
    let cutoff = now.saturating_sub(RECLAMATION_GRACE_MS);
    let cursor = decode_cursor::<ClaimCursor>(
        rows.task(kind)?
            .as_ref()
            .and_then(|task| task.cursor.as_deref()),
    )?;
    let page = match &cursor {
        Some(after) => {
            let since = int(after.since);
            let object = blob(&unhex::<16>(&after.object)?);
            rows.counting.query_typed::<CandidateRow>(
                CLAIM_CANDIDATES_AFTER,
                &[
                    int(cutoff),
                    since.clone(),
                    object.clone(),
                    int(now),
                    int(now),
                    since,
                    object,
                    int(CLAIM_PAGE_ROWS as u64),
                ],
            )
        }
        None => rows.counting.query_typed::<CandidateRow>(
            CLAIM_CANDIDATES,
            &[int(cutoff), int(now), int(now), int(CLAIM_PAGE_ROWS as u64)],
        ),
    }
    .map_err(storage)?;
    let full = page.len() == CLAIM_PAGE_ROWS;
    let mut last = None;
    let mut claimed = false;
    for candidate in page.iter() {
        report.examined += 1;
        let object_id = fixed::<16>(candidate.object_id.clone(), "object_id")?;
        last = Some(ClaimCursor {
            since: candidate.unreferenced_since as u64,
            object: hex_of(&object_id),
        });
        if rows.delete_claim(&object_id)?.is_some() {
            continue;
        }
        // Core claims allocate a shared fencing sequence and re-check live protection after each change.
        match claim_delete(&*rows, object_id, now) {
            Ok(effects) => {
                rows.apply(&effects)?;
                report.changed += 1;
                claimed = true;
            }
            Err(RowsError::Conflict(code))
                if code == "object_generation_pinned"
                    || code == "object_protectively_referenced"
                    || code == "session_root_protected" =>
            {
                let Some(object) = rows.object(&object_id)? else {
                    continue;
                };
                if object.state != ObjectState::DeletePending {
                    continue;
                }
                // A session root is referenced as surely as a protective
                // entry: it goes back to Live and stays reusable.
                let state =
                    if code == "session_root_protected" || rows.protective_reference(&object_id)? {
                        ObjectState::Live
                    } else {
                        ObjectState::ProtectedUnknown
                    };
                let mut effects = vec![Effect::UpdateObjectState {
                    id: object_id,
                    state,
                }];
                if rows.object_refunded(&object_id)? {
                    let mut registers = rows.registers()?;
                    registers.used_bytes = registers.used_bytes.saturating_add(object.wire_len);
                    effects.push(Effect::UpdateRegisters(registers));
                    effects.push(Effect::SetObjectRefunded {
                        id: object_id,
                        refunded: false,
                    });
                }
                rows.apply(&effects)?;
                report.changed += 1;
            }
            Err(RowsError::Conflict(code)) if code == "reclamation_frozen" => break,
            // Every other refusal leaves the object as it is: an open hold, a
            // session root, an unexpired session claim, or a manifest whose
            // generation still exists. A later walk sees it again.
            Err(RowsError::Conflict(_)) | Err(RowsError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    let mut effects = Vec::new();
    if claimed {
        effects.extend(arm_effect(&*rows, TaskKind::DeleteExecute, now)?);
    }
    if full {
        effects.push(continue_effect(
            kind,
            encode_cursor(last.as_ref().expect("full page has a last row"))?,
            now,
        ));
    } else {
        report.complete = true;
        // Next due: the earlier of the grace lane's oldest grace end and the
        // abandoned-session lane's oldest stamp (it waits for no grace). A
        // time already past means only refused or already-claimed rows are
        // left there, so look again after one period instead of spinning.
        let after_pass = |due: u64| {
            if due <= now {
                now.saturating_add(RECLAMATION_PERIOD_MS)
            } else {
                due
            }
        };
        let grace_due = rows
            .scalar(
                "SELECT MIN(unreferenced_since) AS value FROM v2_objects WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0",
                &[],
            )?
            .map(|oldest| after_pass((oldest as u64).saturating_add(RECLAMATION_GRACE_MS)));
        let abandoned_due = rows
            .scalar(ABANDONED_SESSION_EARLIEST, &[])?
            .map(|oldest| after_pass(oldest as u64));
        let next = grace_due.into_iter().chain(abandoned_due).min();
        effects.push(finish_effect(kind, next));
    }
    rows.apply(&effects)?;
    Ok(report)
}

// ----------------------------------------------------------- delete execute

/// R2 key of a delete intent (§7.3, §7.5).
pub fn intent_key(account: &str, token: &DeleteToken) -> String {
    format!(
        "{account}/retired/{}/{}",
        token.account_generation, token.episode_seq
    )
}

/// What the executor may do with one token, decided from the rows alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecuteDecision {
    /// The token matches the row and the §7.3 predicate still holds: write
    /// the intent, delete, head, then confirm.
    Delete,
    /// Not yet: the edge upload window is still open. Keep the token.
    Wait,
    /// Reclamation is frozen (§7.5); stop the page.
    Frozen,
    /// The token no longer matches the row, or the row regained protection:
    /// void the token and never hand the object to R2 under it.
    Void(String),
}

/// Tokens for one executor page, in object-id order after `after`.
pub fn delete_execute_candidates<B: SqlBackend>(
    rows: &SqlRows<B>,
    after: Option<Cursor>,
) -> R<Vec<DeleteRow>> {
    let after = cursor_blob::<16>(after)?;
    let stored = match after {
        Some(after) => rows.counting.query_typed::<V2DeleteSqlRow>(
            "SELECT object_id,scheduled_at,token FROM v2_deletes WHERE object_id>? ORDER BY object_id LIMIT ?",
            &[blob(&after), int(EXECUTE_PAGE_ROWS as u64)],
        ),
        None => rows.counting.query_typed::<V2DeleteSqlRow>(
            "SELECT object_id,scheduled_at,token FROM v2_deletes ORDER BY object_id LIMIT ?",
            &[int(EXECUTE_PAGE_ROWS as u64)],
        ),
    }
    .map_err(storage)?;
    stored
        .iter()
        .map(|row| {
            Ok(DeleteRow {
                object_id: fixed(row.object_id.clone(), "object_id")?,
                scheduled_at: row.scheduled_at as u64,
                token: serde_json::from_str(&row.deref().token)
                    .map_err(|e| storage(e.to_string()))?,
            })
        })
        .collect()
}

/// Re-validate one token immediately before its R2 delete (§7.3: token
/// equality against the row, account generation, freeze, edge window, and
/// the same protection predicate as the claim). This is the core
/// `confirm_delete` check, evaluated without applying its effects.
pub fn delete_execute_decision<S: AccountRows>(
    rows: &S,
    token: &DeleteToken,
    now: u64,
) -> ExecuteDecision {
    match confirm_delete(rows, token, now) {
        Ok(_) => ExecuteDecision::Delete,
        Err(RowsError::Conflict(code)) if code == "edge_upload_window_open" => {
            ExecuteDecision::Wait
        }
        Err(RowsError::Conflict(code)) if code == "reclamation_frozen" => ExecuteDecision::Frozen,
        Err(error) => ExecuteDecision::Void(error.to_string()),
    }
}

/// Void a token that failed re-validation: drop the claim so the row is
/// `DeletePending(unclaimed)` again for the next claim walk to decide, and
/// queue a revoke of its intent key in case an earlier attempt wrote one.
pub fn delete_execute_void<S: AccountRows>(
    rows: &mut S,
    account: &str,
    token: &DeleteToken,
    now: u64,
) -> R<()> {
    // Only the claim this token names is voided. A token that no longer
    // matches the stored claim (a stale or forged one offered to the route)
    // must not cancel the claim that is actually in force.
    if rows
        .delete_claim(&token.object_id)?
        .is_none_or(|row| row.token != *token)
    {
        return Ok(());
    }
    let mut effects = vec![
        Effect::RemoveDelete(token.object_id),
        Effect::QueueIntentRevoke(intent_key(account, token)),
    ];
    effects.extend(arm_effect(&*rows, TaskKind::IntentRevoke, now)?);
    effects.extend(arm_effect(&*rows, TaskKind::DeleteClaim, now)?);
    rows.apply(&effects)
}

/// Record that the payload is gone from R2. Runs after the R2 delete and
/// head, so it reads the rows afresh: the object must still carry this very
/// token, and `used_bytes` is taken from the current registers rather than
/// from anything computed before the awaits.
pub fn delete_execute_confirm<S: AccountRows>(
    rows: &mut S,
    token: &DeleteToken,
    now: u64,
) -> R<bool> {
    let Some(object) = rows.object(&token.object_id)? else {
        return Ok(false);
    };
    if object.state != ObjectState::DeletePending
        || rows
            .delete_claim(&token.object_id)?
            .is_none_or(|row| row.token != *token)
    {
        return Ok(false);
    }
    let mut effects = confirmed_delete_effects(&*rows, &object, now)?;
    // A confirmed delete may be the last thing a retired generation's
    // deletion was waiting for (§4.2).
    effects.extend(arm_effect(&*rows, TaskKind::GenerationGc, now)?);
    rows.apply(&effects)?;
    Ok(true)
}

/// Close an executor page: continue after `last` when the page was full,
/// otherwise finish, retrying later if tokens were left waiting.
pub fn delete_execute_finish<S: AccountRows>(
    rows: &mut S,
    last: Option<ObjectId>,
    full: bool,
    now: u64,
) -> R<()> {
    let kind = TaskKind::DeleteExecute;
    let effect = match (full, last) {
        (true, Some(last)) => continue_effect(kind, object_cursor(&last), now),
        _ => {
            let remaining = !rows.pending_deletes(None)?.rows.is_empty();
            finish_effect(
                kind,
                remaining.then(|| now.saturating_add(EXECUTE_RETRY_MS)),
            )
        }
    };
    rows.apply(&[effect])
}

/// Combine a storage transaction's own result with the result its work
/// captured. Work that succeeded is reported as success only when the
/// transaction also committed: if the commit failed, the work's writes are
/// gone and reporting its captured success would hide that.
// The commit callback exists only in the Wasm Durable Object path; host suites exercise the outcome rule directly.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[cfg(any(test, target_arch = "wasm32"))]
pub fn transaction_outcome<T>(committed: Result<(), String>, captured: Option<R<T>>) -> R<T> {
    match (committed, captured) {
        (_, Some(Err(error))) => Err(error),
        (Ok(()), Some(Ok(value))) => Ok(value),
        (Err(error), Some(Ok(_))) => Err(RowsError::Storage(format!(
            "row transaction failed to commit: {error}"
        ))),
        (Err(error), None) => Err(RowsError::Storage(error)),
        (Ok(()), None) => Err(RowsError::Storage(
            "row transaction produced no outcome".into(),
        )),
    }
}

/// R2 key of an object payload, as `objects::object_key` writes it.
pub fn payload_key(account: &str, object_id: &ObjectId) -> String {
    format!("{account}/{}", hex_of(object_id))
}

/// The R2 and transaction side of the delete executor. The Durable Object
/// implements it over its bucket and storage transactions; host tests
/// implement it over a map and use its awaits to inject concurrent requests.
#[allow(async_fn_in_trait)]
pub trait DeleteExecutorIo<B: SqlBackend> {
    async fn put(&self, key: &str, body: Vec<u8>) -> R<()>;
    async fn delete(&self, key: &str) -> R<()>;
    async fn exists(&self, key: &str) -> R<bool>;
    /// Run synchronous row work as one storage transaction.
    async fn transact<T, F>(&self, rows: &SqlRows<B>, work: F) -> R<T>
    where
        T: 'static,
        F: FnOnce(&mut SqlRows<B>) -> R<T> + 'static;
}

/// What the executor did with one token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenOutcome {
    /// Gone from R2, row `Deleted`, `used_bytes` settled.
    Deleted,
    /// Kept for a later page (edge window open, or R2 still shows a payload).
    Waiting,
    /// Reclamation is frozen; the page stops.
    Frozen,
    /// Re-validation failed; the token was voided and R2 was not touched
    /// under it.
    Voided(String),
    /// The payload is gone but the confirm was refused; the row is left
    /// `DeletePending` for an operator to see in `/state`.
    ConfirmRefused(String),
    /// The row no longer carries this token.
    NotConfirmed,
}

/// Validate and act on one decision; `Some` ends the token's execution.
async fn settle_decision<B: SqlBackend, Io: DeleteExecutorIo<B>>(
    io: &Io,
    rows: &SqlRows<B>,
    account: &str,
    token: &DeleteToken,
    now: u64,
) -> R<Option<TokenOutcome>> {
    Ok(match delete_execute_decision(rows, token, now) {
        ExecuteDecision::Delete => None,
        ExecuteDecision::Wait => Some(TokenOutcome::Waiting),
        ExecuteDecision::Frozen => Some(TokenOutcome::Frozen),
        ExecuteDecision::Void(reason) => {
            let (account, token) = (account.to_owned(), token.clone());
            io.transact(rows, move |page| {
                delete_execute_void(page, &account, &token, now)
            })
            .await?;
            Some(TokenOutcome::Voided(reason))
        }
    })
}

// R2 deletion paths: payload deletes below reach DoDeleteIo and recheck
// confirm_delete (including transitive session roots/holds) before each call.
// The account's intent-revoke page deletes only queued retired/<gen>/<episode>
// markers. Initial purge requires the purging register; deferred purge uses its
// checkpoint/deadline and object/wrapper ownership filter, not root reachability.
// Wrapper-store rollback deletes only that serialized writer's just-PUT key
// after ownership commit fails. Other retention tasks change rows, not R2.
/// Execute one delete token (§7.3, §7.5): write the delete intent, then
/// re-validate the token against the rows as the LAST step before each R2
/// delete, with no await between the check and the delete call, head R2
/// (deleting again, after another re-validation, if a late write landed),
/// and only then confirm `Deleted` in a fresh transaction.
///
/// A restore pin or a session-root attestation that lands during any of
/// the awaits is therefore either refused (the object carries a delete
/// claim) or seen by the next re-validation, which voids the token.
pub async fn execute_delete_token<B: SqlBackend, Io: DeleteExecutorIo<B>>(
    io: &Io,
    rows: &SqlRows<B>,
    account: &str,
    token: DeleteToken,
    now: u64,
) -> R<TokenOutcome> {
    let intent = engram_core::cloud::reconstruction::DeleteIntent {
        object_id: token.object_id,
        wire_b3: token.wire_b3,
        episode_seq: token.episode_seq,
    };
    let body =
        serde_json::to_vec(&intent).map_err(|error| RowsError::InvalidInput(error.to_string()))?;
    io.put(&intent_key(account, &token), body).await?;
    if let Some(outcome) = settle_decision(io, rows, account, &token, now).await? {
        return Ok(outcome);
    }
    let key = payload_key(account, &token.object_id);
    io.delete(&key).await?;
    if io.exists(&key).await? {
        // A payload that landed after the first delete (§7.3). The head was
        // an await, so re-validate before deleting again.
        if let Some(outcome) = settle_decision(io, rows, account, &token, now).await? {
            return Ok(outcome);
        }
        io.delete(&key).await?;
        if io.exists(&key).await? {
            return Ok(TokenOutcome::Waiting);
        }
    }
    match io
        .transact(rows, move |page| delete_execute_confirm(page, &token, now))
        .await
    {
        Ok(true) => Ok(TokenOutcome::Deleted),
        Ok(false) => Ok(TokenOutcome::NotConfirmed),
        Err(RowsError::Conflict(reason)) => Ok(TokenOutcome::ConfirmRefused(reason)),
        Err(error) => Err(error),
    }
}

/// One `delete_execute` page over the tokens after the task cursor.
pub async fn execute_delete_page<B: SqlBackend, Io: DeleteExecutorIo<B>>(
    io: &Io,
    rows: &SqlRows<B>,
    account: &str,
    now: u64,
) -> R<(PageReport, Vec<TokenOutcome>)> {
    let after = rows
        .task(TaskKind::DeleteExecute)?
        .and_then(|task| task.cursor);
    let page = delete_execute_candidates(rows, after)?;
    let full = page.len() == EXECUTE_PAGE_ROWS;
    let mut report = PageReport::default();
    let mut outcomes = Vec::with_capacity(page.len());
    let mut last = None;
    'batches: for chunk in page.chunks(8) {
        // Each token still revalidates immediately before every delete; only
        // independent R2 waits overlap, with bounded in-flight work.
        let completed = futures_util::future::join_all(
            chunk
                .iter()
                .map(|row| execute_delete_token(io, rows, account, row.token.clone(), now)),
        )
        .await;
        for (row, outcome) in chunk.iter().zip(completed) {
            let outcome = outcome?;
            report.examined += 1;
            last = Some(row.object_id);
            if outcome == TokenOutcome::Deleted {
                report.changed += 1;
            }
            let frozen = outcome == TokenOutcome::Frozen;
            outcomes.push(outcome);
            if frozen {
                break 'batches;
            }
        }
    }
    report.complete = !full;
    io.transact(rows, move |page| {
        delete_execute_finish(page, last, full, now)
    })
    .await?;
    Ok((report, outcomes))
}

// ------------------------------------------------------ concurrent admission

/// Admission check for `PinSet`: refuse while any object the generation
/// supports carries a live delete claim. A pin admitted then could land while
/// the executor awaits R2 and see its payload deleted anyway; refusing it
/// keeps a pin and an executing delete of an object it covers from ever
/// coexisting. The client retries after the delete settles.
pub fn pin_set_admission<B: SqlBackend>(rows: &SqlRows<B>, device: &Pseudonym, rank: u64) -> R<()> {
    if rows.generation_has_delete_claim(device, rank)? {
        return Err(RowsError::Conflict("generation_delete_in_progress".into()));
    }
    Ok(())
}

/// Admission check for `PinRenew`, the same fence as `PinSet`. Renewing
/// extends a pin's protection, so it is refused while any object the pinned
/// generation supports carries a delete claim, and refused outright once the
/// pin has expired (an expired pin protects nothing; bringing it back is a
/// new pin in effect and must go through `PinSet`).
pub fn pin_renew_admission<B: SqlBackend>(rows: &SqlRows<B>, pin_id: &PinId, now: u64) -> R<()> {
    let pin = rows
        .pin(pin_id)?
        .ok_or_else(|| RowsError::NotFound("pin".into()))?;
    if pin.expires_at <= now {
        return Err(RowsError::Conflict("pin_expired_renew_refused".into()));
    }
    if rows
        .generation(&pin.device, pin.rank)?
        .is_some_and(|generation| matches!(generation.state, GenerationState::Deleting(_)))
    {
        return Err(RowsError::Conflict("generation_deleting".into()));
    }
    pin_set_admission(rows, &pin.device, pin.rank)
}

/// Row effects of `SessionRootsAttest`, computed from the rows as they are
/// NOW: the route heads R2 first, and the delete executor may have claimed
/// or deleted a root during those awaits. A root that is `DeletePending`,
/// `Deleted`, or carries a delete claim is refused rather than set `Live`.
pub fn session_roots_attest_effects<S: AccountRows>(
    rows: &S,
    session_ref: &SessionRef,
    device: &Pseudonym,
    roots: &[ObjectId],
    token_seq: u64,
) -> R<Vec<Effect>> {
    engram_core::cloud::rows::require_sql_integer("token_seq", token_seq)?;
    let last = rows.session_attested_seq(session_ref, device)?.unwrap_or(0);
    let committed = rows
        .session_settle_hold(session_ref, device)?
        .and_then(|hold| hold.committed)
        .map_or(0, |token| token.seq);
    let max_settled = rows.session_max_settled_seq(session_ref)?;
    if token_seq < last.max(committed) {
        return Err(RowsError::Conflict("session_attestation_stale".into()));
    }
    let mut effects = Vec::with_capacity(roots.len().saturating_mul(2));
    engram_core::cloud::rows::session_union_provenance_admission(rows, session_ref, roots)?;
    for object_id in roots {
        let object = rows
            .object(object_id)?
            .ok_or_else(|| RowsError::Conflict("session_root_object_missing".into()))?;
        if matches!(
            object.state,
            ObjectState::DeletePending | ObjectState::Deleted
        ) || rows.delete_claim(object_id)?.is_some()
        {
            return Err(RowsError::Conflict("session_root_delete_pending".into()));
        }
        effects.push(Effect::UpdateObjectState {
            id: *object_id,
            state: ObjectState::Live,
        });
        effects.push(Effect::UpdateObjectUnreferencedSince {
            id: *object_id,
            at: Some(rows.request_time()),
        });
    }
    engram_core::cloud::rows::session_index_admission(rows, roots)?;
    let previous = rows
        .session_roots(session_ref, device)?
        .map_or_else(Vec::new, |row| row.roots);
    for object_id in roots.iter().filter(|root| !previous.contains(root)) {
        effects.push(Effect::InsertSessionRoot {
            session_ref: *session_ref,
            device: *device,
            object_id: *object_id,
        });
    }
    for object_id in previous.iter().filter(|root| !roots.contains(root)) {
        effects.push(Effect::RemoveSessionRoot {
            session_ref: *session_ref,
            device: *device,
            object_id: *object_id,
        });
    }
    // Read the settled register in the same transaction as this replacement.
    // A lagging attestation cannot supersede another device's protection; the
    // current settled head can, but only after its own roots have been inserted.
    if max_settled == Some(token_seq) {
        let mut after = None;
        loop {
            let devices = rows.session_root_devices(session_ref, after)?;
            for other in devices.iter().filter(|other| *other != device) {
                if rows.session_attested_seq(session_ref, other)?.unwrap_or(0) >= token_seq {
                    continue;
                }
                if let Some(previous) = rows.session_roots(session_ref, other)? {
                    for object_id in previous.roots {
                        effects.push(Effect::RemoveSessionRoot {
                            session_ref: *session_ref,
                            device: *other,
                            object_id,
                        });
                    }
                    // Fence a delayed attestation before it can restore the
                    // roots just released by the newer settled head.
                    effects.push(Effect::SetSessionAttestedSeq {
                        session_ref: *session_ref,
                        device: *other,
                        seq: token_seq,
                    });
                }
            }
            if devices.len() < PAGE_CAP {
                break;
            }
            after = devices.last().copied();
        }
    }
    effects.push(Effect::SetSessionAttestedSeq {
        session_ref: *session_ref,
        device: *device,
        seq: token_seq,
    });
    Ok(effects)
}

// ------------------------------------------------------------ intent revoke

pub fn intent_revoke_candidates<B: SqlBackend>(rows: &SqlRows<B>) -> R<Vec<String>> {
    Ok(rows
        .counting
        .query_typed::<KeyRow>(
            "SELECT intent_key FROM v2_pending_revokes ORDER BY intent_key LIMIT ?",
            &[int(REVOKE_PAGE_ROWS as u64)],
        )
        .map_err(storage)?
        .iter()
        .map(|row| row.intent_key.clone())
        .collect())
}

/// Drop revoked keys from the queue; finish when the queue is empty.
pub fn intent_revoke_done<B: SqlBackend>(
    rows: &mut SqlRows<B>,
    keys: &[String],
    now: u64,
) -> R<()> {
    let mut effects = keys
        .iter()
        .map(|key| Effect::ClearIntentRevoke(key.clone()))
        .collect::<Vec<_>>();
    let more = keys.len() == REVOKE_PAGE_ROWS;
    effects.push(if more {
        Effect::SetTask(TaskRow {
            kind: TaskKind::IntentRevoke,
            cursor: None,
            deadline: now,
        })
    } else {
        Effect::ClearTask(TaskKind::IntentRevoke)
    });
    rows.apply(&effects)
}

// ------------------------------------------------------- generation delete

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
enum GcPhase {
    /// Looking for the next fully retired generation after (device, rank).
    Scan,
    /// Verifying the generation's support rows page by page.
    Check,
    /// Removing support rows (the generation is `Deleting`).
    Support,
    /// Removing entry rows and their entry-support membership.
    Entries,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GcCursor {
    phase: GcPhase,
    device: String,
    rank: u64,
    page: Option<String>,
}

/// Whether a generation may be deleted now (§4.2 preconditions that are
/// cheap to test): not a device's current head, no entry left in the
/// protective set, and no restore pin at all (an expired pin row still
/// blocks, since `PinSet` could renew it).
fn gc_eligible<B: SqlBackend>(rows: &SqlRows<B>, device: &Pseudonym, rank: u64) -> R<bool> {
    if rows.head(device)?.is_some_and(|head| head.rank == rank) {
        return Ok(false);
    }
    if rows.exists(
        "SELECT 1 AS value FROM v2_generation_entries WHERE entry_state IN (0,1,2,3) AND device=? AND rank=? LIMIT 1",
        &[blob(device), int(rank)],
    )? {
        return Ok(false);
    }
    Ok(rows.pins_on(device, rank, None)?.rows.is_empty())
}

/// One generation-deletion page (§4.2).
///
/// Once every entry is non-protective and every support row is inactive,
/// ordinary objects need not finish reclamation before membership is removed:
/// their own refcount and unreferenced timestamp still govern deletion. Missing,
/// unfinished, or protected-unknown objects keep the association. Support and
/// entry rows are removed page-wise under `Deleting`; the final page is the
/// core `delete_generation`, which nominates the manifest for its own grace.
pub fn generation_gc_page<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64) -> R<PageReport> {
    rows.set_request_time(now);
    let kind = TaskKind::GenerationGc;
    let mut report = PageReport::default();
    let cursor = decode_cursor::<GcCursor>(
        rows.task(kind)?
            .as_ref()
            .and_then(|task| task.cursor.as_deref()),
    )?
    .unwrap_or(GcCursor {
        phase: GcPhase::Scan,
        device: hex_of(&[0u8; 16]),
        rank: 0,
        page: None,
    });
    let device = unhex::<16>(&cursor.device)?;
    let rank = cursor.rank;
    let scan_after = |device: [u8; 16], rank: u64| GcCursor {
        phase: GcPhase::Scan,
        device: hex_of(&device),
        rank,
        page: None,
    };

    match cursor.phase {
        GcPhase::Scan => {
            #[derive(Deserialize)]
            struct GenKey {
                #[serde(with = "serde_bytes")]
                device: Vec<u8>,
                rank: i64,
            }
            // The zero cursor means "from the start"; (device, rank) > (0, 0)
            // would skip only a device of all zero bytes at rank 0.
            let start = cursor.page.is_none() && device == [0u8; 16] && rank == 0;
            let page = if start {
                rows.counting.query_typed::<GenKey>(
                    "SELECT device,rank FROM v2_generations WHERE state=1 ORDER BY device,rank LIMIT ?",
                    &[int(PAGE_CAP as u64)],
                )
            } else {
                rows.counting.query_typed::<GenKey>(
                    "SELECT device,rank FROM v2_generations WHERE state=1 AND (device,rank)>(?,?) ORDER BY device,rank LIMIT ?",
                    &[blob(&device), int(rank), int(PAGE_CAP as u64)],
                )
            }
            .map_err(storage)?;
            let full = page.len() == PAGE_CAP;
            let mut last = None;
            for key in page.iter() {
                report.examined += 1;
                let candidate = fixed::<16>(key.device.clone(), "device")?;
                let candidate_rank = key.rank as u64;
                last = Some((candidate, candidate_rank));
                if gc_eligible(rows, &candidate, candidate_rank)? {
                    let next = GcCursor {
                        phase: GcPhase::Check,
                        device: hex_of(&candidate),
                        rank: candidate_rank,
                        page: None,
                    };
                    rows.apply(&[continue_effect(kind, encode_cursor(&next)?, now)])?;
                    return Ok(report);
                }
            }
            let effect = match (full, last) {
                (true, Some((last_device, last_rank))) => continue_effect(
                    kind,
                    encode_cursor(&scan_after(last_device, last_rank))?,
                    now,
                ),
                _ => {
                    report.complete = true;
                    let policy = rows.registers()?.retention_keep_generations > 0;
                    finish_effect(
                        kind,
                        policy.then(|| now.saturating_add(RECLAMATION_PERIOD_MS)),
                    )
                }
            };
            rows.apply(&[effect])?;
            Ok(report)
        }
        GcPhase::Check => {
            let after = cursor_blob::<16>(cursor.page.clone())?;
            let page = match after {
                Some(after) => rows.counting.query_typed::<GcSupportRow>(
                    "SELECT s.object_id,s.active_entries,o.state,o.refcount,o.unreferenced_since,o.session_claim_fate,o.object_type FROM v2_support s LEFT JOIN v2_objects o ON o.object_id=s.object_id WHERE s.device=? AND s.rank=? AND s.object_id>? ORDER BY s.object_id LIMIT ?",
                    &[blob(&device), int(rank), blob(&after), int(PAGE_CAP as u64)],
                ),
                None => rows.counting.query_typed::<GcSupportRow>(
                    "SELECT s.object_id,s.active_entries,o.state,o.refcount,o.unreferenced_since,o.session_claim_fate,o.object_type FROM v2_support s LEFT JOIN v2_objects o ON o.object_id=s.object_id WHERE s.device=? AND s.rank=? ORDER BY s.object_id LIMIT ?",
                    &[blob(&device), int(rank), int(PAGE_CAP as u64)],
                ),
            }
            .map_err(storage)?;
            report.examined = page.len();
            // Inactive membership contributes no refcount or entry protection.
            // Object reclamation keeps its own grace clock; waiting for it here
            // would retain old generations whenever a later sharer releases an
            // object. Keep unknown/materializing objects and missing rows linked.
            let mut blockers = page.iter().filter(|row| {
                !(row.active_entries == 0
                    && matches!(
                        row.state.and_then(|code| object_state(code).ok()),
                        Some(ObjectState::Live | ObjectState::DeletePending | ObjectState::Deleted)
                    ))
            });
            if let Some(first) = blockers.next() {
                // Leaving Check at the first blocked page limits this event
                // to one line per generation per walk, even across alarms.
                crate::do_rows::log_line(
                    &serde_json::json!({
                        "engram_generation_gc_blocked": 1,
                        "device": cursor.device,
                        "rank": rank,
                        "blocking_support_rows_on_page": 1 + blockers.count(),
                        "first_blocker": {
                            "object_id": hex_of(&first.object_id),
                            "state": first.state.and_then(|code| object_state(code).ok()),
                            "state_code": first.state,
                            "refcount": first.refcount,
                            "active_entries": first.active_entries,
                            "unreferenced_since": first.unreferenced_since,
                            "claim_fate": first.session_claim_fate.and_then(|code| SessionClaimFate::from_code(code).ok().flatten()),
                            "claim_fate_code": first.session_claim_fate,
                            "object_type": first.object_type,
                        },
                    })
                    .to_string(),
                );
                // Active or unresolved support still needs this association;
                // revisit the generation on a later walk.
                rows.apply(&[continue_effect(
                    kind,
                    encode_cursor(&scan_after(device, rank))?,
                    now,
                )])?;
                return Ok(report);
            }
            if page.len() == PAGE_CAP {
                let last = fixed::<16>(
                    page.last().expect("full page").object_id.clone(),
                    "object_id",
                )?;
                let next = GcCursor {
                    page: Some(object_cursor(&last)),
                    ..cursor
                };
                rows.apply(&[continue_effect(kind, encode_cursor(&next)?, now)])?;
                return Ok(report);
            }
            // Every support row checked: re-test the cheap preconditions in
            // the same batch that flips the generation to Deleting, which
            // `PinSet` refuses from then on.
            if !gc_eligible(rows, &device, rank)? {
                rows.apply(&[continue_effect(
                    kind,
                    encode_cursor(&scan_after(device, rank))?,
                    now,
                )])?;
                return Ok(report);
            }
            let next = GcCursor {
                phase: GcPhase::Support,
                device: cursor.device.clone(),
                rank,
                page: None,
            };
            rows.apply(&[
                Effect::UpdateGenerationState {
                    dev: device,
                    rank,
                    state: GenerationState::Deleting(None),
                },
                continue_effect(kind, encode_cursor(&next)?, now),
            ])?;
            report.changed = 1;
            Ok(report)
        }
        GcPhase::Support => {
            // Always the first page: the previous page's rows are gone.
            let page = rows.closure_page(&device, rank, None)?;
            report.examined = page.rows.len();
            let mut effects = page
                .rows
                .iter()
                .map(|id| Effect::DeleteSupport {
                    dev: device,
                    rank,
                    id: *id,
                })
                .collect::<Vec<_>>();
            let next = if page.next.is_some() {
                GcCursor {
                    page: None,
                    ..cursor
                }
            } else {
                GcCursor {
                    phase: GcPhase::Entries,
                    device: cursor.device.clone(),
                    rank,
                    page: None,
                }
            };
            effects.push(continue_effect(kind, encode_cursor(&next)?, now));
            rows.apply(&effects)?;
            report.changed = report.examined;
            Ok(report)
        }
        GcPhase::Entries => {
            let page = rows.generation_entries(&device, rank, None)?;
            report.examined = page.rows.len();
            if page.rows.is_empty() {
                // Rows are gone: the core decision deletes the generation row
                // and moves the manifest to DeletePending(unclaimed).
                let mut effects =
                    engram_core::cloud::reclamation::delete_generation(&*rows, device, rank)?;
                effects.push(continue_effect(
                    kind,
                    encode_cursor(&scan_after(device, rank))?,
                    now,
                ));
                effects.extend(arm_effect(
                    &*rows,
                    TaskKind::DeleteClaim,
                    now.saturating_add(RECLAMATION_GRACE_MS),
                )?);
                rows.apply(&effects)?;
                report.changed = 1;
                return Ok(report);
            }
            let mut effects = page
                .rows
                .iter()
                .map(|entry| Effect::DeleteGenerationEntry {
                    dev: device,
                    rank,
                    entry: entry.entry_pseudonym,
                })
                .collect::<Vec<_>>();
            effects.push(continue_effect(kind, encode_cursor(&cursor)?, now));
            rows.apply(&effects)?;
            report.changed = report.examined;
            Ok(report)
        }
    }
}
