//! The account object's usage buffer (`engram-worker/METERING.md`): open-hour counters,
//! pending facts, and the register row holding the storage fold, the open
//! floor and the emission watermark.
//!
//! Every read here is keyed or paged: one register row, one open-hour row,
//! at most `SEAL_PAGE_HOURS` open rows when sealing, at most
//! `metering::MAX_INGEST_BATCH` pending facts per drain, and indexed MIN
//! probes. Pending and flagged totals are maintained counters, so the
//! `/state` view never counts the buffer.
//!
//! Rows this module reads and writes are counted apart from the route's own
//! rows (`CountingSql::exec_usage`): they are real billed rows and go into the
//! metered totals, but they are bookkeeping, not route work, so the per-route
//! row budgets and the row-counter headers do not see them.

use super::metering::{self, MeterDelta, StorageFoldState, UsageResource, HOUR_MS};
use super::*;

#[path = "product_usage.rs"]
pub mod product;

#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "usage_rows_tests.rs"]
mod tests;

/// Kept usage-drain obligation, separate from backup and session tasks. The
/// backup wipe retains metering work even when it removes backup data.
pub const USAGE_DRAIN_TASK: i64 = 20;
/// Hourly sealing remains separate from the daily inactive-ledger recheck.
pub const HELD_SEAL_TASK: i64 = 22;
pub const LEDGER_RECHECK_MS: u64 = 24 * 60 * 60 * 1000;
/// How long after an hour closes the drain wakes to seal and send it. The
/// slack lets requests that started just before the boundary finish first.
pub const DRAIN_SLACK_MS: u64 = 5 * 60 * 1000;
/// Retry delay after a drain that could not reach the ingest or made no
/// progress.
pub const DRAIN_RETRY_MS: u64 = 15 * 60 * 1000;
/// Open-hour rows sealed per drain run. An account normally has one or two.
pub const SEAL_PAGE_HOURS: usize = 48;

pub const FACT_PENDING: i64 = 0;
pub const FACT_FLAGGED: i64 = 1;

pub const USAGE_SCHEMA: &[&str] = &[
    // One row per UTC hour that is still accepting counts.
    "CREATE TABLE IF NOT EXISTS v2_usage_open (hour INTEGER PRIMARY KEY, r2_class_a_ops INTEGER NOT NULL, r2_class_b_ops INTEGER NOT NULL, do_sql_rows_written INTEGER NOT NULL, do_sql_rows_read INTEGER NOT NULL, do_requests INTEGER NOT NULL, worker_requests INTEGER NOT NULL, egress_bytes INTEGER NOT NULL)",
    // One row per (resource, hour) emission, plus correction rows. The
    // ledger's factId is derived at send time from the account id, which a
    // brand-new account has not recorded yet when its first facts are made.
    "CREATE TABLE IF NOT EXISTS v2_usage_facts (fact_key TEXT PRIMARY KEY, resource TEXT NOT NULL, period_start INTEGER NOT NULL, quantity TEXT NOT NULL, kind TEXT NOT NULL, supersedes TEXT, reason TEXT, state INTEGER NOT NULL, outcome TEXT, created_at INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS v2_usage_facts_pending ON v2_usage_facts(state, period_start, fact_key)",
    "CREATE INDEX IF NOT EXISTS v2_usage_facts_period ON v2_usage_facts(period_start)",
    "CREATE TABLE IF NOT EXISTS v2_usage_meta (id INTEGER PRIMARY KEY CHECK(id = 1), watermark INTEGER NOT NULL, open_floor INTEGER NOT NULL, pending_facts INTEGER NOT NULL, flagged_facts INTEGER NOT NULL, fold_initialized INTEGER NOT NULL, last_fold_hour INTEGER NOT NULL, gauge_at_fold INTEGER NOT NULL, gauge_changed_at INTEGER NOT NULL, pending_byte_ms TEXT NOT NULL)",
    // Where this account's metering began (`metered_since`, UTC ms), how the
    // value was chosen, and what became of an operator's fold re-seat. Written
    // once with INSERT OR IGNORE; the triggers refuse any UPDATE or DELETE, so
    // the value cannot move once set. (No code path may use INSERT OR REPLACE
    // here: REPLACE deletes without firing delete triggers.)
    "CREATE TABLE IF NOT EXISTS v2_usage_origin (id INTEGER PRIMARY KEY CHECK(id = 1), metered_since INTEGER NOT NULL, source TEXT NOT NULL, reseat TEXT, established_at INTEGER NOT NULL)",
    "CREATE TRIGGER IF NOT EXISTS v2_usage_origin_set_once BEFORE UPDATE ON v2_usage_origin BEGIN SELECT RAISE(ABORT, 'metered_since is set once'); END",
    "CREATE TRIGGER IF NOT EXISTS v2_usage_origin_kept BEFORE DELETE ON v2_usage_origin BEGIN SELECT RAISE(ABORT, 'metered_since is set once'); END",
    // The ledger's last acknowledgement of the batch-level fields.
    "CREATE TABLE IF NOT EXISTS v2_usage_ledger_ack (id INTEGER PRIMARY KEY CHECK(id = 1), since_outcome TEXT, since_stored TEXT, since_at INTEGER, wm_outcome TEXT, wm_stored TEXT, wm_incident INTEGER, wm_at INTEGER)",
    "CREATE TABLE IF NOT EXISTS v2_usage_ledger_refusal (id INTEGER PRIMARY KEY CHECK(id=1), code TEXT NOT NULL, since_at INTEGER NOT NULL, last_checked INTEGER NOT NULL)",
    OPERATOR_TABLE,
];

/// Operator input staged from Worker vars (`stage_operator_input`), read only
/// when `metered_since` is first recorded for an account that was metered
/// before the value existed.
const OPERATOR_TABLE: &str = "CREATE TABLE IF NOT EXISTS v2_usage_operator (id INTEGER PRIMARY KEY CHECK(id = 1), metered_since INTEGER NOT NULL, reseat_start_hour INTEGER, reseat_gauge INTEGER)";

/// How `metered_since` was chosen (`v2_usage_origin.source`).
pub const ORIGIN_FIRST_REQUEST: &str = "first_request";
pub const ORIGIN_OPERATOR: &str = "operator";
pub const ORIGIN_EARLIEST_EVIDENCE: &str = "earliest_evidence";
/// Fact-key suffix of the correction a fold re-seat makes.
pub const RESEAT_CORRECTION_SUFFIX: &str = "reseat";

/// Where metering began for this account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageOrigin {
    pub metered_since: i64,
    pub source: String,
    pub reseat: Option<String>,
}

/// The last meaningful acknowledgement of `meteredSince`, and the last
/// acknowledgement of `watermarkThroughHour`. Before a meaningful start
/// acknowledgement, the last attempted outcome is kept for diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LedgerAck {
    pub since_outcome: Option<String>,
    pub since_stored: Option<String>,
    pub since_at: Option<i64>,
    pub wm_outcome: Option<String>,
    pub wm_stored: Option<String>,
    pub wm_incident: bool,
    pub wm_at: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartOutcome {
    Success,
    Refused,
    Other,
}

#[derive(Clone, Copy, Default)]
struct StartAck<'a> {
    outcome: Option<&'a str>,
    stored: Option<&'a str>,
    no_resource_origin: bool,
}

impl StartAck<'_> {
    fn kind(self) -> StartOutcome {
        match self.outcome {
            Some("recorded" | "unchanged") => StartOutcome::Success,
            Some("refused") => StartOutcome::Refused,
            _ => StartOutcome::Other,
        }
    }

    fn recorded(self, sent: &str) -> bool {
        self.kind() == StartOutcome::Success && self.stored == Some(sent)
    }

    fn incident(self, sent: &str) -> bool {
        match self.kind() {
            StartOutcome::Success => !self.recorded(sent),
            StartOutcome::Refused => true,
            StartOutcome::Other => false,
        }
    }

    fn new_incident(self, previous: Self, sent: &str) -> bool {
        self.incident(sent)
            && (self.kind(), self.stored, self.no_resource_origin)
                != (
                    previous.kind(),
                    previous.stored,
                    previous.no_resource_origin,
                )
    }

    fn keep_previous(self, previous: Self) -> bool {
        self.kind() == StartOutcome::Other && previous.kind() != StartOutcome::Other
    }
}

impl LedgerAck {
    fn start(&self) -> StartAck<'_> {
        StartAck {
            outcome: self.since_outcome.as_deref(),
            stored: self.since_stored.as_deref(),
            no_resource_origin: false,
        }
    }

    fn start_settled(&self, since: i64) -> bool {
        let ack = self.start();
        let sent = metering::iso_timestamp(since);
        ack.recorded(&sent)
            || (ack.kind() == StartOutcome::Refused
                && ack
                    .stored
                    .and_then(metering::parse_iso_instant)
                    .zip(metering::parse_iso_instant(&sent))
                    .is_some_and(|(stored, sent)| stored < sent))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerRefusal {
    pub code: String,
    pub since: u64,
    pub last_checked: u64,
}

/// The usage register row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageMeta {
    /// Start of the first hour not yet complete in the ledger (ms, UTC).
    pub watermark: i64,
    /// Start of the first hour still accepting counts. Counts that arrive
    /// with an earlier clock land here, never in an hour already sealed.
    pub open_floor: i64,
    pub pending_facts: i64,
    pub flagged_facts: i64,
    pub fold: StorageFoldState,
    /// `None` until the account's first metered request records it.
    pub origin: Option<UsageOrigin>,
    pub refused: Option<LedgerRefusal>,
    pub ack: LedgerAck,
}

#[derive(Clone, Default)]
pub(super) enum MetaWrite {
    #[default]
    Immediate,
    Staged(Option<Box<UsageMeta>>),
}

#[derive(Debug, Deserialize)]
struct OperatorRow {
    metered_since: i64,
    reseat_start_hour: Option<i64>,
    reseat_gauge: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct MetaRow {
    refusal_code: Option<String>,
    refusal_since: Option<i64>,
    refusal_checked: Option<i64>,
    metered_since: Option<i64>,
    origin_source: Option<String>,
    origin_reseat: Option<String>,
    since_outcome: Option<String>,
    since_stored: Option<String>,
    since_at: Option<i64>,
    wm_outcome: Option<String>,
    wm_stored: Option<String>,
    wm_incident: Option<i64>,
    wm_at: Option<i64>,
    watermark: i64,
    open_floor: i64,
    pending_facts: i64,
    flagged_facts: i64,
    fold_initialized: i64,
    last_fold_hour: i64,
    gauge_at_fold: i64,
    gauge_changed_at: i64,
    pending_byte_ms: String,
}

#[derive(Debug, Deserialize)]
struct OpenRow {
    hour: i64,
    r2_class_a_ops: i64,
    r2_class_b_ops: i64,
    do_sql_rows_written: i64,
    do_sql_rows_read: i64,
    do_requests: i64,
    worker_requests: i64,
    egress_bytes: i64,
}

#[derive(Debug, Deserialize)]
struct ScalarRow {
    scalar: Option<i64>,
}

/// One buffered fact waiting to be sent.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PendingFact {
    pub fact_key: String,
    pub resource: String,
    pub period_start: i64,
    pub quantity: String,
    pub kind: String,
    pub supersedes: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SealReport {
    pub hours_sealed: usize,
    pub facts_added: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OutcomeReport {
    pub settled: usize,
    pub flagged: usize,
    pub retry: usize,
    pub watermark: i64,
    /// The ledger's `meteredSince` outcome for this batch (`"absent"` when
    /// the reply had none), and the value it holds.
    pub metered_since_outcome: Option<String>,
    pub metered_since_stored: Option<String>,
    #[serde(skip)]
    pub new_service_start_incident: bool,
    #[serde(skip)]
    pub new_resource_start_incidents: Vec<ProductStartIncident>,
    #[serde(skip)]
    pub retry_starts: bool,
    /// The ledger's `watermark` outcome, likewise, and whether the hour it
    /// holds is ahead of this producer's own watermark (an incident).
    pub watermark_outcome: Option<String>,
    pub watermark_stored: Option<String>,
    pub watermark_incident: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductStartIncident {
    pub resource: String,
    pub outcome: String,
    pub stored: Option<String>,
    pub no_origin: bool,
}

/// The batch-level fields one batch carried, for reading their
/// acknowledgements.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchFields {
    pub metered_since: bool,
    pub through_hour: Option<i64>,
    pub resources: std::collections::BTreeMap<String, String>,
}

impl BatchFields {
    pub fn of(batch: &metering::IngestBatch) -> Self {
        Self {
            metered_since: batch.metered_since.is_some(),
            resources: batch.metered_since_by_resource.clone(),
            through_hour: batch
                .watermark_through_hour
                .as_deref()
                .and_then(metering::parse_iso_instant),
        }
    }
}

fn storage(error: String) -> RowsError {
    RowsError::Storage(error)
}

fn int(value: u64) -> SqlParam {
    // Values outside the signed range become an unbindable sentinel, so precision loss is refused by name.
    SqlParam::Integer(i64::try_from(value).unwrap_or(i64::MAX))
}

fn count(value: i64) -> R<u64> {
    u64::try_from(value).map_err(|_| RowsError::Storage("negative_usage_quantity".into()))
}

impl<B: SqlBackend> SqlRows<B> {
    pub fn in_usage_meta_transaction(&self) -> bool {
        !matches!(
            *self
                .usage_meta_write
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
            MetaWrite::Immediate
        )
    }

    /// Combine the gauge fold and fact-count changes in the outermost SQL
    /// transaction. A nested savepoint that fails restores its staged value
    /// just as SQLite restores its rows.
    pub(crate) fn with_usage_meta_transaction<T, E>(
        &self,
        work: impl FnOnce() -> std::result::Result<T, E>,
        map_error: impl Fn(RowsError) -> E,
    ) -> std::result::Result<T, E> {
        struct Restore<'a>(&'a Mutex<MetaWrite>, Option<MetaWrite>);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                if let Some(previous) = self.1.take() {
                    *self.0.lock().unwrap_or_else(|e| e.into_inner()) = previous;
                }
            }
        }
        let previous = self
            .usage_meta_write
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let outer = matches!(previous, MetaWrite::Immediate);
        if outer {
            *self
                .usage_meta_write
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = MetaWrite::Staged(None);
        }
        let mut restore = Restore(&self.usage_meta_write, Some(previous));
        let result = self
            .counting
            .atomic(|| {
                let value = work()?;
                if outer {
                    self.persist_staged_usage_meta().map_err(&map_error)?;
                }
                Ok(value)
            })
            .map_err(RowsError::Storage)
            .map_err(map_error)?;
        if result.is_ok() && !outer {
            restore.1 = None;
        }
        result
    }

    fn persist_staged_usage_meta(&self) -> R<()> {
        let meta = match &mut *self
            .usage_meta_write
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            MetaWrite::Immediate => None,
            MetaWrite::Staged(slot) => slot.take(),
        };
        if let Some(meta) = meta {
            self.write_usage_meta(&meta)?;
        }
        Ok(())
    }

    fn usage_exec(&self, sql: &str, params: &[SqlParam]) -> R<u64> {
        self.counting.exec_usage(sql, params).map_err(storage)
    }

    fn usage_query<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> R<Vec<Tracked<T>>> {
        self.counting.query_usage(sql, params).map_err(storage)
    }

    fn usage_scalar(&self, sql: &str, params: &[SqlParam]) -> R<Option<i64>> {
        Ok(self
            .usage_query::<ScalarRow>(sql, params)?
            .first()
            .and_then(|row| row.scalar))
    }

    /// The usage register row, or a zeroed one when metering never ran for
    /// this account. Reading never creates the row, so its presence means
    /// some usage was recorded (see `usage_meta_at`).
    pub fn usage_meta(&self) -> R<UsageMeta> {
        Ok(self.load_usage_meta()?.unwrap_or_default())
    }

    fn load_usage_meta(&self) -> R<Option<UsageMeta>> {
        if let MetaWrite::Staged(Some(meta)) = &*self
            .usage_meta_write
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Ok(Some((**meta).clone()));
        }
        let rows = self.usage_query::<MetaRow>(
            "SELECT m.watermark,m.open_floor,m.pending_facts,m.flagged_facts,m.fold_initialized,m.last_fold_hour,m.gauge_at_fold,m.gauge_changed_at,m.pending_byte_ms,o.metered_since AS metered_since,o.source AS origin_source,o.reseat AS origin_reseat,a.since_outcome,a.since_stored,a.since_at,a.wm_outcome,a.wm_stored,a.wm_incident,a.wm_at,h.code AS refusal_code,h.since_at AS refusal_since,h.last_checked AS refusal_checked FROM v2_usage_meta m LEFT JOIN v2_usage_origin o ON o.id=1 LEFT JOIN v2_usage_ledger_ack a ON a.id=1 LEFT JOIN v2_usage_ledger_refusal h ON h.id=1 WHERE m.id=1",
            &[],
        )?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some(UsageMeta {
            refused: row
                .refusal_code
                .as_ref()
                .map(|code| {
                    Ok::<_, RowsError>(LedgerRefusal {
                        code: code.clone(),
                        since: count(
                            row.refusal_since.ok_or_else(|| {
                                RowsError::Storage("refusal_since_missing".into())
                            })?,
                        )?,
                        last_checked: count(row.refusal_checked.ok_or_else(|| {
                            RowsError::Storage("refusal_checked_missing".into())
                        })?)?,
                    })
                })
                .transpose()?,
            origin: row.metered_since.map(|metered_since| UsageOrigin {
                metered_since,
                source: row.origin_source.clone().unwrap_or_default(),
                reseat: row.origin_reseat.clone(),
            }),
            ack: LedgerAck {
                since_outcome: row.since_outcome.clone(),
                since_stored: row.since_stored.clone(),
                since_at: row.since_at,
                wm_outcome: row.wm_outcome.clone(),
                wm_stored: row.wm_stored.clone(),
                wm_incident: row.wm_incident.unwrap_or(0) != 0,
                wm_at: row.wm_at,
            },
            watermark: row.watermark,
            open_floor: row.open_floor,
            pending_facts: row.pending_facts,
            flagged_facts: row.flagged_facts,
            fold: StorageFoldState {
                initialized: row.fold_initialized != 0,
                last_fold_hour: row.last_fold_hour,
                gauge_at_fold: count(row.gauge_at_fold)?,
                gauge_changed_at_ms: row.gauge_changed_at,
                // Stored as text: bytes times milliseconds exceeds an SQLite
                // integer past roughly 2.5 TB held for a full hour.
                pending_byte_ms: row.pending_byte_ms.parse().map_err(|_| {
                    RowsError::Storage("usage register pending_byte_ms is not a number".into())
                })?,
            },
        }))
    }

    /// The usage register for a metered moment at `now`, recording
    /// `metered_since` first if this account has none yet (`establish_origin`).
    pub fn usage_meta_at(&self, now: u64) -> R<UsageMeta> {
        let loaded = self.load_usage_meta()?;
        let existed = loaded.is_some();
        let mut meta = loaded.unwrap_or_default();
        if meta.origin.is_none() {
            self.atomic(|| {
                establish_origin(self, &mut meta, existed, sql_i64(now)?)?;
                self.save_usage_meta(&meta)
            })?;
        }
        Ok(meta)
    }

    fn save_usage_meta(&self, meta: &UsageMeta) -> R<()> {
        if let MetaWrite::Staged(slot) = &mut *self
            .usage_meta_write
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            *slot = Some(Box::new(meta.clone()));
            return Ok(());
        }
        self.write_usage_meta(meta)
    }

    fn write_usage_meta(&self, meta: &UsageMeta) -> R<()> {
        self.usage_exec(
            "INSERT INTO v2_usage_meta(id,watermark,open_floor,pending_facts,flagged_facts,fold_initialized,last_fold_hour,gauge_at_fold,gauge_changed_at,pending_byte_ms) VALUES (1,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(id) DO UPDATE SET watermark=excluded.watermark,open_floor=excluded.open_floor,
                pending_facts=excluded.pending_facts,flagged_facts=excluded.flagged_facts,
                fold_initialized=excluded.fold_initialized,last_fold_hour=excluded.last_fold_hour,
                gauge_at_fold=excluded.gauge_at_fold,gauge_changed_at=excluded.gauge_changed_at,
                pending_byte_ms=excluded.pending_byte_ms
             WHERE (watermark,open_floor,pending_facts,flagged_facts,fold_initialized,last_fold_hour,
                    gauge_at_fold,gauge_changed_at,pending_byte_ms) IS NOT
                   (excluded.watermark,excluded.open_floor,excluded.pending_facts,excluded.flagged_facts,
                    excluded.fold_initialized,excluded.last_fold_hour,excluded.gauge_at_fold,
                    excluded.gauge_changed_at,excluded.pending_byte_ms)",
            &[
                SqlParam::Integer(meta.watermark),
                SqlParam::Integer(meta.open_floor),
                SqlParam::Integer(meta.pending_facts),
                SqlParam::Integer(meta.flagged_facts),
                SqlParam::Integer(i64::from(meta.fold.initialized)),
                SqlParam::Integer(meta.fold.last_fold_hour),
                int(meta.fold.gauge_at_fold),
                SqlParam::Integer(meta.fold.gauge_changed_at_ms),
                SqlParam::Text(meta.fold.pending_byte_ms.to_string()),
            ],
        )?;
        Ok(())
    }

    fn insert_emissions(
        &self,
        meta: &mut UsageMeta,
        emissions: Vec<(UsageResource, i64, String, Option<String>)>,
        now: u64,
    ) -> R<usize> {
        let values = emissions
            .into_iter()
            .map(|(resource, period, quantity, reason)| {
                vec![
                    SqlParam::Text(emission_key(resource, period)),
                    SqlParam::Text(resource.as_str().into()),
                    SqlParam::Integer(period),
                    SqlParam::Text(quantity),
                    SqlParam::Text("emission".into()),
                    SqlParam::Null,
                    origin_reason(meta, period, reason).map_or(SqlParam::Null, SqlParam::Text),
                    SqlParam::Integer(FACT_PENDING),
                    SqlParam::Null,
                    int(now),
                ]
            })
            .collect::<Vec<_>>();
        let added = self.write_values("INSERT OR IGNORE INTO v2_usage_facts(fact_key,resource,period_start,quantity,kind,supersedes,reason,state,outcome,created_at) VALUES",&values,"",true)?;
        meta.pending_facts += sql_i64(added)?;
        usize::try_from(added).map_err(|_| RowsError::Storage("usage fact count overflow".into()))
    }

    /// Buffer one emission. Returns whether a row was added: a fact for the
    /// same resource and hour already buffered is left as it is.
    fn insert_emission(
        &self,
        meta: &mut UsageMeta,
        resource: UsageResource,
        period_start: i64,
        quantity: String,
        reason: Option<String>,
        now: u64,
    ) -> R<bool> {
        let reason = origin_reason(meta, period_start, reason);
        let added = self.usage_exec(
            "INSERT OR IGNORE INTO v2_usage_facts(fact_key,resource,period_start,quantity,kind,supersedes,reason,state,outcome,created_at) VALUES (?,?,?,?,'emission',NULL,?,?,NULL,?)",
            &[
                SqlParam::Text(format!("{}@{period_start}", resource.as_str())),
                SqlParam::Text(resource.as_str().into()),
                SqlParam::Integer(period_start),
                SqlParam::Text(quantity),
                reason.map_or(SqlParam::Null, SqlParam::Text),
                SqlParam::Integer(FACT_PENDING),
                int(now),
            ],
        )? != 0;
        if added {
            meta.pending_facts += 1;
        }
        Ok(added)
    }

    /// Buffer a correction superseding the emission buffered (and since
    /// settled) under `supersedes_key`. Its fact key is that key plus
    /// `#suffix`; the ledger factId is derived from it when it is sent.
    #[allow(clippy::too_many_arguments)]
    fn insert_correction(
        &self,
        meta: &mut UsageMeta,
        supersedes_key: &str,
        suffix: &str,
        resource: UsageResource,
        period_start: i64,
        quantity: String,
        reason: String,
        now: u64,
    ) -> R<bool> {
        let added = self.usage_exec(
            "INSERT OR IGNORE INTO v2_usage_facts(fact_key,resource,period_start,quantity,kind,supersedes,reason,state,outcome,created_at) VALUES (?,?,?,?,'correction',?,?,?,NULL,?)",
            &[
                SqlParam::Text(format!("{supersedes_key}#{suffix}")),
                SqlParam::Text(resource.as_str().into()),
                SqlParam::Integer(period_start),
                SqlParam::Text(quantity),
                SqlParam::Text(supersedes_key.into()),
                SqlParam::Text(reason),
                SqlParam::Integer(FACT_PENDING),
                int(now),
            ],
        )? != 0;
        if added {
            meta.pending_facts += 1;
        }
        Ok(added)
    }

    fn fact_buffered(&self, fact_key: &str) -> R<bool> {
        Ok(self
            .usage_scalar(
                "SELECT 1 AS scalar FROM v2_usage_facts WHERE fact_key=?",
                &[SqlParam::Text(fact_key.into())],
            )?
            .is_some())
    }
}

fn emission_key(resource: UsageResource, period_start: i64) -> String {
    format!("{}@{period_start}", resource.as_str())
}

/// A fact of the hour containing `metered_since` names the instant in its
/// reason, whatever the meter: the hour is partial for all of them.
fn origin_reason(meta: &UsageMeta, period_start: i64, reason: Option<String>) -> Option<String> {
    let Some(origin) = &meta.origin else {
        return reason;
    };
    if metering::hour_start(origin.metered_since) != period_start {
        return reason;
    }
    let partial = metering::metered_since_reason(origin.metered_since);
    Some(match reason {
        Some(reason) => format!("{partial}; {reason}"),
        None => partial,
    })
}

/// Stage operator input from Worker vars: an exact `metered_since` for an
/// account metered before the value existed, and optionally a fold re-seat
/// (`(start hour, gauge)`). It is only read when `metered_since` is first
/// recorded; after that it is inert. The first staged value is kept.
pub fn stage_operator_input<B: SqlBackend>(
    rows: &SqlRows<B>,
    metered_since: i64,
    reseat: Option<(i64, u64)>,
) -> R<()> {
    rows.usage_exec(OPERATOR_TABLE, &[])?;
    rows.usage_exec(
        "INSERT OR IGNORE INTO v2_usage_operator(id,metered_since,reseat_start_hour,reseat_gauge) VALUES (1,?,?,?)",
        &[
            SqlParam::Integer(metered_since),
            reseat.map_or(SqlParam::Null, |(hour, _)| SqlParam::Integer(hour)),
            reseat.map_or(SqlParam::Null, |(_, gauge)| int(gauge)),
        ],
    )?;
    Ok(())
}

/// Record `metered_since` for an account that has none, and start the
/// storage fold there.
///
/// - Metering never ran for the account (`existed` is false): the instant is
///   `now`, this first metered request's clock.
/// - It ran before the value existed: the operator's staged instant, if it
///   is no later than the earliest hour the buffer or the ledger's watermark
///   shows was metered; otherwise that earliest hour. Never a later instant
///   than the evidence.
///
/// A fold that has not started yet starts at the instant with the gauge in
/// force (the gauge cannot have changed since metering began: every change
/// passes through the fold, which would have started it). A fold that already
/// started is left alone unless the operator also staged a re-seat; see
/// `reseat_fold`.
fn establish_origin<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &mut UsageMeta,
    existed: bool,
    now: i64,
) -> R<()> {
    let operator = if existed {
        rows.usage_query::<OperatorRow>(
            "SELECT metered_since,reseat_start_hour,reseat_gauge FROM v2_usage_operator WHERE id=1",
            &[],
        )?
        .into_iter()
        .next()
        .map(Tracked::into_inner)
    } else {
        None
    };
    let (since, mut source) = if existed {
        let evidence = earliest_evidence(rows, meta)?;
        let fallback = evidence.unwrap_or(now).min(now);
        let fallback_source = if evidence.is_some() {
            ORIGIN_EARLIEST_EVIDENCE
        } else {
            ORIGIN_FIRST_REQUEST
        };
        match &operator {
            Some(op)
                if op.metered_since <= now
                    && evidence.is_none_or(|hour| op.metered_since < hour + HOUR_MS) =>
            {
                (op.metered_since, ORIGIN_OPERATOR.to_owned())
            }
            Some(op) => (
                fallback,
                format!(
                    "{fallback_source}; operator value {} refused: later than the metering evidence",
                    metering::iso_timestamp(op.metered_since)
                ),
            ),
            None => (fallback, fallback_source.to_owned()),
        }
    } else {
        (now, ORIGIN_FIRST_REQUEST.to_owned())
    };
    meta.origin = Some(UsageOrigin {
        metered_since: since,
        source: String::new(),
        reseat: None,
    });
    let mut reseat = None;
    if !meta.fold.initialized {
        let gauge = rows
            .usage_scalar(
                "SELECT used_bytes AS scalar FROM v2_registers WHERE id=1",
                &[],
            )?
            .map(count)
            .transpose()?
            .unwrap_or(0);
        metering::start_fold(&mut meta.fold, gauge, since);
    } else if let Some(op) = operator.filter(|_| source == ORIGIN_OPERATOR) {
        if let (Some(hour), Some(gauge)) = (op.reseat_start_hour, op.reseat_gauge) {
            reseat = Some(
                match reseat_fold(rows, meta, since, hour, count(gauge)?, now as u64)? {
                    Ok(done) => format!("applied: {done}"),
                    Err(why) => format!("refused: {why}"),
                },
            );
        }
    }
    if source.is_empty() {
        source = ORIGIN_FIRST_REQUEST.to_owned();
    }
    rows.usage_exec(
        "INSERT OR IGNORE INTO v2_usage_origin(id,metered_since,source,reseat,established_at) VALUES (1,?,?,?,?)",
        &[
            SqlParam::Integer(since),
            SqlParam::Text(source.clone()),
            reseat.clone().map_or(SqlParam::Null, SqlParam::Text),
            SqlParam::Integer(now),
        ],
    )?;
    meta.origin = Some(UsageOrigin {
        metered_since: since,
        source,
        reseat,
    });
    Ok(())
}

/// The earliest hour this account's usage record shows was metered: its
/// oldest open counter hour, its oldest buffered fact, the fold's first
/// incomplete hour, and the hour before the emission watermark (which the
/// ledger has been told is complete). Every probe is keyed or indexed.
fn earliest_evidence<B: SqlBackend>(rows: &SqlRows<B>, meta: &UsageMeta) -> R<Option<i64>> {
    let open = rows.usage_scalar("SELECT MIN(hour) AS scalar FROM v2_usage_open", &[])?;
    let fact = rows.usage_scalar(
        "SELECT MIN(period_start) AS scalar FROM v2_usage_facts",
        &[],
    )?;
    let fold = meta.fold.initialized.then_some(meta.fold.last_fold_hour);
    let claimed = (meta.watermark >= HOUR_MS).then_some(meta.watermark - HOUR_MS);
    Ok([open, fact, fold, claimed].into_iter().flatten().min())
}

/// Re-seat a storage fold that started after `metered_since`, on the
/// operator's word that `used_bytes` was `gauge` from `metered_since` to the
/// end of `start_hour`, the hour the fold actually started in.
///
/// Storage is a derived meter, so under that assertion the gap is known
/// exactly: every hour from `metered_since`'s hour up to `start_hour` gets a
/// late emission at `gauge` for the part of the hour after `metered_since`,
/// and `start_hour`, whose fact was sent covering only the part after the
/// late start, gets a correction restating it as a full hour at `gauge`.
///
/// Refused (nothing written, the reason returned) unless the start hour has
/// been folded and its fact has left the buffer (the ledger holds it, so a
/// correction can supersede it), and `gauge` equals the fold's gauge: under
/// the assertion the gauge never changed, so they must agree.
fn reseat_fold<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &mut UsageMeta,
    since: i64,
    start_hour: i64,
    gauge: u64,
    now: u64,
) -> R<Result<String, String>> {
    let resource = UsageResource::R2StorageByteHours;
    let since_hour = metering::hour_start(since);
    if start_hour < since_hour {
        return Ok(Err("the fold's start hour is before metered_since".into()));
    }
    if start_hour >= meta.fold.last_fold_hour {
        return Ok(Err("the fold has not completed its start hour yet".into()));
    }
    if gauge != meta.fold.gauge_at_fold {
        return Ok(Err(format!(
            "supplied gauge {gauge} differs from the fold's gauge {}",
            meta.fold.gauge_at_fold
        )));
    }
    if gauge == 0 {
        return Ok(Err(
            "nothing was stored, so there is nothing to backfill".into()
        ));
    }
    let start_key = emission_key(resource, start_hour);
    if rows.fact_buffered(&start_key)? {
        return Ok(Err(
            "the start hour's storage fact is still buffered; the ledger may not hold it yet"
                .into(),
        ));
    }
    let late_hours = (start_hour - since_hour) / HOUR_MS;
    if late_hours as usize > metering::MAX_FOLD_HOURS {
        return Ok(Err("the gap is longer than one fold may emit".into()));
    }
    let restated = format!(
        "storage fold re-seated to begin at metered_since {}",
        metering::iso_timestamp(since)
    );
    let emissions = (0..late_hours)
        .map(|offset| {
            let hour = since_hour + offset * HOUR_MS;
            let measured_from = hour.max(since);
            (
                resource,
                hour,
                metering::byte_hours(gauge, hour + HOUR_MS - measured_from),
                Some(format!("late fact: {restated}")),
            )
        })
        .collect();
    let late = rows.insert_emissions(meta, emissions, now)?;
    // The start hour's quantity is the part after `metered_since` when the
    // fold started in the same hour, otherwise the whole hour.
    let measured_from = start_hour.max(since);
    let reason = origin_reason(
        meta,
        start_hour,
        Some(format!(
            "correction: {restated}; the superseded fact measured only from the fold's late start"
        )),
    )
    .unwrap_or_default();
    rows.insert_correction(
        meta,
        &start_key,
        RESEAT_CORRECTION_SUFFIX,
        resource,
        start_hour,
        metering::byte_hours(gauge, start_hour + HOUR_MS - measured_from),
        reason,
        now,
    )?;
    Ok(Ok(format!(
        "{late} late hours from {}, correction of {}",
        metering::iso_hour(since_hour),
        metering::iso_hour(start_hour)
    )))
}

/// Add counted quantities to the open hour. `now` is the request clock; a
/// clock earlier than the open floor counts into the floor hour instead, so
/// an hour is never reopened after it was sealed.
#[cfg(test)]
pub fn record_counts<B: SqlBackend>(rows: &SqlRows<B>, delta: MeterDelta, now: u64) -> R<()> {
    if delta == MeterDelta::default() {
        return Ok(());
    }
    rows.atomic(|| {
        let meta = rows.usage_meta_at(now)?;
        let hour = metering::hour_start(now as i64).max(meta.open_floor);
        arm_drain(rows, (hour + HOUR_MS) as u64 + DRAIN_SLACK_MS)?;
        upsert_open_hour(rows, &meta, delta, now)
    })
}

/// Called within the intake transaction after checking that the account is
/// still enrolled and is neither erased nor being purged.
pub(crate) fn record_analytics_counts<B: SqlBackend>(
    rows: &SqlRows<B>,
    source_hour: i64,
    counts: MeterDelta,
    now: u64,
) -> R<()> {
    let hour = metering::hour_start(now as i64);
    let oldest = now as i64 - 48 * HOUR_MS;
    if source_hour < oldest
        || source_hour >= hour
        || source_hour % HOUR_MS != 0
        || counts.worker_requests == 0
    {
        return Ok(());
    }
    sql_i64(counts.worker_requests)?;
    sql_i64(counts.r2_class_a_ops)?;
    sql_i64(counts.r2_class_b_ops)?;
    let Some(meta) = rows.load_usage_meta()? else {
        return Ok(());
    };
    // Analytics aggregates by account, not by enrollment. The source hour
    // must not include any time before this enrollment began metering.
    if !meta
        .origin
        .as_ref()
        .is_some_and(|origin| source_hour >= origin.metered_since)
    {
        return Ok(());
    }
    rows.usage_exec(
        "CREATE TABLE IF NOT EXISTS v2_usage_read_receipts (source_hour INTEGER PRIMARY KEY)",
        &[],
    )?;
    if rows.usage_exec(
        "INSERT OR IGNORE INTO v2_usage_read_receipts (source_hour) VALUES (?)",
        &[SqlParam::Integer(source_hour)],
    )? == 0
    {
        return Ok(());
    }
    rows.usage_exec(
        "DELETE FROM v2_usage_read_receipts WHERE source_hour < ?",
        &[SqlParam::Integer(oldest)],
    )?;
    let open = hour.max(meta.open_floor);
    arm_drain(rows, (open + HOUR_MS) as u64 + DRAIN_SLACK_MS)?;
    upsert_open_hour(rows, &meta, counts, now)
}

fn upsert_open_hour<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &UsageMeta,
    delta: MeterDelta,
    now: u64,
) -> R<()> {
    let hour = metering::hour_start(now as i64).max(meta.open_floor);
    rows.usage_exec(
        "INSERT INTO v2_usage_open(hour,r2_class_a_ops,r2_class_b_ops,do_sql_rows_written,do_sql_rows_read,do_requests,worker_requests,egress_bytes) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(hour) DO UPDATE SET r2_class_a_ops=r2_class_a_ops+excluded.r2_class_a_ops, r2_class_b_ops=r2_class_b_ops+excluded.r2_class_b_ops, do_sql_rows_written=do_sql_rows_written+excluded.do_sql_rows_written, do_sql_rows_read=do_sql_rows_read+excluded.do_sql_rows_read, do_requests=do_requests+excluded.do_requests, worker_requests=worker_requests+excluded.worker_requests, egress_bytes=egress_bytes+excluded.egress_bytes",
        &[
            SqlParam::Integer(hour),
            int(delta.r2_class_a_ops),
            int(delta.r2_class_b_ops),
            int(delta.do_sql_rows_written),
            int(delta.do_sql_rows_read),
            int(delta.do_requests),
            int(delta.worker_requests),
            int(delta.egress_bytes),
        ],
    )?;
    Ok(())
}

const READ_FLUSH_REQUESTS: u8 = 64;

#[derive(Clone, Copy, Default)]
pub(crate) struct DeferredReads {
    requests: u8,
    delta: MeterDelta,
}

impl DeferredReads {
    pub(crate) fn is_empty(self) -> bool {
        self.requests == 0
    }

    pub(crate) fn add_sql_reads(&mut self, reads: u64) {
        self.delta.do_sql_rows_read = self.delta.do_sql_rows_read.saturating_add(reads);
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn fixture_delta(self) -> MeterDelta {
        self.delta
    }
}

/// Return what may still wait in memory. Callers must replace the old buffer
/// only after the outer storage transaction commits, not after this savepoint.
pub(crate) fn flush_request<B: SqlBackend>(
    rows: &SqlRows<B>,
    extra: MeterDelta,
    now: u64,
    flush_at: u64,
    mut deferred: DeferredReads,
    may_defer: bool,
) -> R<DeferredReads> {
    rows.atomic(|| {
        product::activate(rows, rows.product_now())?;
        product::record_reads(
            rows,
            &rows
                .counting
                .counters()
                .usage
                .restore_reads
                .lock()
                .unwrap_or_else(|poison| poison.into_inner()),
        )?;
        let meta = rows.usage_meta_at(now)?;
        let hour = metering::hour_start(now as i64).max(meta.open_floor);
        arm_drain(rows, (hour + HOUR_MS) as u64 + DRAIN_SLACK_MS)?;
        // Account initialization can stage a metadata write. It belongs to
        // this request and must be counted before deciding whether it can wait.
        rows.persist_staged_usage_meta()?;
        let mut delta = rows.counting.counters().metered_usage();
        delta.add_assign(extra);
        if may_defer
            && delta.do_sql_rows_written == 0
            && delta.r2_class_a_ops == 0
            && delta.r2_class_b_ops == 0
            && delta.egress_bytes == 0
        {
            deferred.requests += 1;
            deferred.delta.add_assign(delta);
            if deferred.requests < READ_FLUSH_REQUESTS {
                return Ok(deferred);
            }
            store_delta(rows, &meta, deferred.delta, flush_at)?;
        } else {
            if !deferred.is_empty() {
                if metering::hour_start(flush_at as i64).max(meta.open_floor) == hour {
                    delta.add_assign(deferred.delta);
                } else {
                    // A long request may still belong to an earlier open hour.
                    // Only the deferred reads move to the flush hour.
                    store_delta(rows, &meta, deferred.delta, flush_at)?;
                }
            }
            store_delta(rows, &meta, delta, now)?;
        }
        Ok(DeferredReads::default())
    })
}

/// A usage alarm can carry deferred reads without charging the work of
/// sealing and reporting facts. The caller clears memory after commit.
pub(crate) fn flush_deferred_reads<B: SqlBackend>(
    rows: &SqlRows<B>,
    mut deferred: DeferredReads,
    now: u64,
) -> R<()> {
    if deferred.is_empty() {
        return Ok(());
    }
    let before = rows.counting.counters().metered_usage();
    let meta = rows.usage_meta_at(now)?;
    rows.persist_staged_usage_meta()?;
    let after = rows.counting.counters().metered_usage();
    deferred.add_sql_reads(after.do_sql_rows_read - before.do_sql_rows_read);
    let mut delta = deferred.delta;
    delta.do_sql_rows_written += after.do_sql_rows_written - before.do_sql_rows_written;
    store_delta(rows, &meta, delta, now)
}

fn store_delta<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &UsageMeta,
    mut delta: MeterDelta,
    at: u64,
) -> R<()> {
    // Account for exactly the one physical, unindexed accumulator write.
    delta.do_sql_rows_written = delta.do_sql_rows_written.saturating_add(1);
    upsert_open_hour(rows, meta, delta, at)
}

/// Arm the drain unless it is already armed (any existing deadline is kept).
pub fn arm_drain<B: SqlBackend>(rows: &SqlRows<B>, deadline: u64) -> R<()> {
    rows.usage_exec(
        "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES (?,'',NULL,?)",
        &[SqlParam::Integer(USAGE_DRAIN_TASK), int(deadline)],
    )?;
    Ok(())
}

/// Set the drain's next deadline, or clear it when there is nothing to drain.
pub fn set_drain_deadline<B: SqlBackend>(rows: &SqlRows<B>, deadline: Option<u64>) -> R<()> {
    match deadline {
        Some(deadline) => rows.usage_exec(
            "INSERT OR REPLACE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES (?,'',NULL,?)",
            &[SqlParam::Integer(USAGE_DRAIN_TASK), int(deadline)],
        )?,
        None => rows.usage_exec(
            "DELETE FROM v2_tasks WHERE kind=? AND task_key=''",
            &[SqlParam::Integer(USAGE_DRAIN_TASK)],
        )?,
    };
    Ok(())
}

pub fn drain_deadline<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<u64>> {
    rows.usage_scalar(
        "SELECT deadline AS scalar FROM v2_tasks WHERE kind=? AND task_key=''",
        &[SqlParam::Integer(USAGE_DRAIN_TASK)],
    )?
    .map(count)
    .transpose()
}

pub fn drain_due<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    let seal = rows
        .usage_scalar(
            "SELECT deadline AS scalar FROM v2_tasks WHERE kind=? AND task_key=''",
            &[SqlParam::Integer(HELD_SEAL_TASK)],
        )?
        .map(count)
        .transpose()?;
    Ok(
        drain_deadline(rows)?.is_some_and(|deadline| deadline <= now)
            || seal.is_some_and(|deadline| deadline <= now),
    )
}

/// Integrate a change of the `used_bytes` register. Called by the effect
/// that writes the register, inside the same storage transaction, with the
/// new value; completed hours become pending `r2_storage_byte_hours` facts.
///
/// A request clock of zero means no request time was supplied (host tests
/// that drive the rows directly); production always sets one, and folding at
/// the epoch would emit a month of meaningless hours, so it is skipped.
pub fn observe_gauge<B: SqlBackend>(rows: &SqlRows<B>, used_bytes: u64, now: u64) -> R<()> {
    if now == 0 {
        return Ok(());
    }
    // Called before the register write, so a fold that starts here starts
    // with the gauge that was in force at `metered_since`.
    let mut meta = rows.usage_meta_at(now)?;
    if meta.fold.initialized && meta.fold.gauge_at_fold == used_bytes {
        // The gauge is unchanged, so leaving the fold alone is exact: the
        // next fold integrates from the last observation at this same value.
        return Ok(());
    }
    rows.atomic(|| {
        fold_into_buffer(rows, &mut meta, used_bytes, now)?;
        rows.save_usage_meta(&meta)
    })
}

fn fold_into_buffer<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &mut UsageMeta,
    used_bytes: u64,
    now: u64,
) -> R<usize> {
    let emissions = metering::fold_storage(&mut meta.fold, used_bytes, now as i64)
        .into_iter()
        .filter(|hour| hour.quantity != "0")
        .map(|hour| {
            (
                UsageResource::R2StorageByteHours,
                hour.period_start_ms,
                hour.quantity,
                hour.reason,
            )
        })
        .collect();
    rows.insert_emissions(meta, emissions, now)
}

/// Turn every completed hour into pending facts: fold storage up to `now`
/// and seal the open counter rows of hours before `now`'s hour.
pub fn seal_and_fold<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64) -> R<SealReport> {
    let mut page = rows.fork();
    rows.atomic(|| seal_counters(&mut page, now, false))
}

/// Seal a terminal snapshot, including the partial current hour. The caller
/// fences further account work before taking it; retries only send its facts.
pub fn seal_for_purge<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64) -> R<SealReport> {
    let mut page = rows.fork();
    rows.atomic(|| seal_counters(&mut page, now, true))
}

fn seal_counters<B: SqlBackend>(rows: &mut SqlRows<B>, now: u64, terminal: bool) -> R<SealReport> {
    let mut meta = rows.usage_meta_at(now)?;
    let used_bytes = rows
        .usage_scalar(
            "SELECT used_bytes AS scalar FROM v2_registers WHERE id=1",
            &[],
        )?
        .map(count)
        .transpose()?
        .unwrap_or(0);
    let current_hour = metering::hour_start(now as i64);
    let mut report = SealReport::default();
    // A retry within the unfinished hour need not advance the cursor at the
    // same level. Keep the last stored change until a new hour is due.
    if terminal
        || !meta.fold.initialized
        || used_bytes != meta.fold.gauge_at_fold
        || current_hour > meta.fold.last_fold_hour
    {
        report.facts_added += fold_into_buffer(rows, &mut meta, used_bytes, now)?;
    }
    report.facts_added += product::seal(rows, &mut meta, now, terminal)?;
    if terminal && meta.fold.pending_byte_ms > 0 {
        let quantity = metering::quantity_from_byte_ms(meta.fold.pending_byte_ms);
        let partial_hour = meta.fold.last_fold_hour;
        report.facts_added += usize::from(rows.insert_emission(
            &mut meta,
            UsageResource::R2StorageByteHours,
            partial_hour,
            quantity,
            Some("partial hour at account purge".into()),
            now,
        )?);
        meta.fold.pending_byte_ms = 0;
    }
    if terminal {
        meta.fold.gauge_at_fold = 0;
    }
    let columns = "SELECT hour,r2_class_a_ops,r2_class_b_ops,do_sql_rows_written,do_sql_rows_read,do_requests,worker_requests,egress_bytes FROM v2_usage_open";
    let limit = int(SEAL_PAGE_HOURS as u64);
    let open = if terminal {
        // A purge can carry read counts into a later hour without extending
        // the time for which this account's storage is billed.
        rows.usage_query::<OpenRow>(&format!("{columns} ORDER BY hour LIMIT ?"), &[limit])?
    } else {
        rows.usage_query::<OpenRow>(
            &format!("{columns} WHERE hour<? ORDER BY hour LIMIT ?"),
            &[SqlParam::Integer(current_hour), limit],
        )?
    };
    let mut next_floor = current_hour;
    let mut emissions = Vec::new();
    for row in open.iter() {
        let delta = MeterDelta {
            r2_class_a_ops: count(row.r2_class_a_ops)?,
            r2_class_b_ops: count(row.r2_class_b_ops)?,
            do_sql_rows_written: count(row.do_sql_rows_written)?,
            do_sql_rows_read: count(row.do_sql_rows_read)?,
            do_requests: count(row.do_requests)?,
            worker_requests: count(row.worker_requests)?,
            egress_bytes: count(row.egress_bytes)?,
        };
        for (resource, quantity) in delta.values() {
            if quantity == 0 {
                continue;
            }
            emissions.push((resource, row.hour, quantity.to_string(), None));
        }

        report.hours_sealed += 1;
        next_floor = row.hour + HOUR_MS;
    }
    report.facts_added += rows.insert_emissions(&mut meta, emissions, now)?;
    if !open.is_empty() {
        let sql = format!(
            "DELETE FROM v2_usage_open WHERE hour IN ({})",
            vec!["?"; open.len()].join(",")
        );
        rows.usage_exec(
            &sql,
            &open
                .iter()
                .map(|row| SqlParam::Integer(row.hour))
                .collect::<Vec<_>>(),
        )?;
    }
    if !terminal && open.len() < SEAL_PAGE_HOURS {
        next_floor = current_hour;
    } else if terminal {
        next_floor = next_floor.max(current_hour);
    }
    meta.open_floor = meta.open_floor.max(next_floor);
    if meta.refused.is_none() {
        meta.watermark = current_watermark(rows, &meta)?;
    }
    rows.save_usage_meta(&meta)?;
    Ok(report)
}

/// Pending facts to send next, oldest hour first.
pub fn pending_batch<B: SqlBackend>(rows: &SqlRows<B>, limit: usize) -> R<Vec<PendingFact>> {
    Ok(rows
        .usage_query::<PendingFact>(
            "SELECT fact_key,resource,period_start,quantity,kind,supersedes,reason FROM v2_usage_facts WHERE state=? AND (?=1 OR resource NOT IN ('stored_live_byte_hours','uploaded_bytes','restore_ops','restored_bytes')) ORDER BY period_start,fact_key LIMIT ?",
            &[SqlParam::Integer(FACT_PENDING), i64::from(rows.product_meters).into(), int(limit as u64)],
        )?
        .into_iter()
        .map(Tracked::into_inner)
        .collect())
}

pub type DeliveryBatch = (metering::IngestBatch, Vec<(String, String)>);

/// The ingest batch for `facts`, plus the (factId, fact_key) pairs that map
/// the ingest's outcome vector back to buffer rows. `account_hex` is the
/// account id as it appears in request paths. Use the original local start
/// to compute the watermark even when that start is omitted from the wire.
pub fn build_batch(
    account_hex: &str,
    facts: &[PendingFact],
    watermark: i64,
    metered_since: Option<i64>,
    now: u64,
) -> R<DeliveryBatch> {
    let account = cursor_blob::<16>(Some(account_hex.to_owned()))?
        .ok_or_else(|| RowsError::InvalidInput("empty account identity".into()))?;
    let account = metering::account_ulid(account);
    let mut events = Vec::with_capacity(facts.len());
    let mut sent = Vec::with_capacity(facts.len());
    for fact in facts {
        let resource = UsageResource::parse(&fact.resource).ok_or_else(|| {
            RowsError::InvalidInput(format!("buffered unknown resource {}", fact.resource))
        })?;
        let emission_id =
            metering::fact_id(resource, &account, &metering::iso_hour(fact.period_start));
        // A correction supersedes the emission of its resource and hour; its
        // own id is that emission's id plus the suffix after `#` in its key.
        let (id, supersedes) = if fact.kind == "correction" {
            let suffix = fact
                .fact_key
                .rsplit_once('#')
                .map_or(fact.fact_key.as_str(), |(_, suffix)| suffix);
            (format!("{emission_id}:{suffix}"), Some(emission_id))
        } else {
            (emission_id, None)
        };
        events.push(metering::ingest_event(
            &account,
            id.clone(),
            &fact.kind,
            resource,
            fact.quantity.clone(),
            fact.period_start,
            now as i64,
            supersedes,
            fact.reason.clone(),
        ));
        sent.push((id, fact.fact_key.clone()));
    }
    Ok((
        metering::IngestBatch {
            schema_version: metering::SCHEMA_VERSION.into(),
            account_id: account,
            events,
            watermark_through_hour: metering::watermark_through_hour(watermark, metered_since)
                .map(metering::iso_hour),
            metered_since: metered_since.map(metering::iso_timestamp),
            metered_since_by_resource: Default::default(),
        },
        sent,
    ))
}

pub enum DrainBatch {
    Idle,
    NeedsIdentity,
    Ready(DeliveryBatch),
}

pub fn prepare_drain_batch<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &UsageMeta,
    account: Option<&str>,
    facts: &[PendingFact],
    now: u64,
) -> R<DrainBatch> {
    let since = meta.origin.as_ref().map(|origin| origin.metered_since);
    let send_since = since.is_some_and(|since| !meta.ack.start_settled(since));
    let resources = product::starts_to_send(rows)?;
    // An inactive ledger can be probed with the current watermark, but not
    // with a batch that claims neither facts nor coverage.
    let send_watermark = watermark_needs_ack(meta)
        || (meta.refused.is_some()
            && metering::watermark_through_hour(meta.watermark, since).is_some());
    if facts.is_empty() && !send_since && resources.is_empty() && !send_watermark {
        return Ok(DrainBatch::Idle);
    }
    let Some(account) = account else {
        return Ok(DrainBatch::NeedsIdentity);
    };
    let (mut batch, sent) = build_batch(account, facts, meta.watermark, since, now)?;
    if !send_since {
        batch.metered_since = None;
    }
    batch.metered_since_by_resource = resources;
    Ok(DrainBatch::Ready((batch, sent)))
}

/// Remember an older ledger's explicit refusal of a batch without facts.
/// No facts need retrying; the hourly alarm will try again after an upgrade.
pub fn record_empty_batch_unsupported<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    rows.usage_exec(
        "INSERT INTO v2_usage_ledger_ack(id,wm_outcome,wm_incident,wm_at) VALUES (1,'ledger does not accept zero-fact batches yet',0,?) ON CONFLICT(id) DO UPDATE SET wm_outcome=excluded.wm_outcome,wm_stored=NULL,wm_incident=0,wm_at=excluded.wm_at",
        &[int(now)],
    )?;
    Ok(())
}

pub fn apply_outcomes<B: SqlBackend>(
    rows: &mut SqlRows<B>,
    sent: &[(String, String)],
    response: &metering::IngestResponse,
    fields: BatchFields,
    now: u64,
) -> R<OutcomeReport> {
    rows.atomic(|| {
        let outcomes = response.outcomes.iter().map(|outcome|(outcome.fact_id.as_str(),outcome)).collect::<std::collections::HashMap<_,_>>();
        let mut settled = Vec::new();
        let mut flagged = std::collections::BTreeMap::<String,Vec<String>>::new();
        let mut report = OutcomeReport::default();
        for (fact_id,key) in sent {
            match metering::settlement(outcomes.get(fact_id.as_str()).copied()) {
                metering::Settlement::Settled => settled.push(key.clone()),
                metering::Settlement::Flagged(outcome) => flagged.entry(outcome).or_default().push(key.clone()),
                metering::Settlement::Retry => report.retry += 1,
            }
        }
        let mut meta = rows.usage_meta()?;
        for keys in settled.chunks(SQL_BIND_PARAM_CAP-1) {
            let sql = format!("DELETE FROM v2_usage_facts WHERE state=? AND fact_key IN ({})",vec!["?";keys.len()].join(","));
            let mut params = vec![SqlParam::Integer(FACT_PENDING)]; params.extend(keys.iter().cloned().map(SqlParam::Text));
            rows.usage_exec(&sql,&params)?;
            let removed = rows.logical_changes()?;
            meta.pending_facts -= sql_i64(removed)?; report.settled += removed as usize;
        }
        for (outcome,keys) in flagged {
            for keys in keys.chunks(SQL_BIND_PARAM_CAP-3) {
                let sql = format!("UPDATE v2_usage_facts SET state=?,outcome=? WHERE state=? AND fact_key IN ({})",vec!["?";keys.len()].join(","));
                let mut params = vec![SqlParam::Integer(FACT_FLAGGED),SqlParam::Text(outcome.clone()),SqlParam::Integer(FACT_PENDING)]; params.extend(keys.iter().cloned().map(SqlParam::Text));
                rows.usage_exec(&sql,&params)?;
                let count = rows.logical_changes()?;
                meta.pending_facts -= sql_i64(count)?; meta.flagged_facts += sql_i64(count)?; report.flagged += count as usize;
            }
        }
        meta.watermark = current_watermark(rows,&meta)?; report.watermark = meta.watermark;
        rows.save_usage_meta(&meta)?;
        record_acknowledgements(rows,&mut meta,&mut report,response,fields,now)?;
        Ok(report)
    })
}

fn record_acknowledgements<B: SqlBackend>(
    rows: &SqlRows<B>,
    meta: &mut UsageMeta,
    report: &mut OutcomeReport,
    response: &metering::IngestResponse,
    fields: BatchFields,
    now: u64,
) -> R<()> {
    product::acknowledge(rows, report, &fields.resources, response, now)?;
    let read = |ack: &Option<metering::BatchAck>| match ack {
        Some(ack) => (ack.outcome.clone(), ack.stored.clone()),
        None => ("absent".to_owned(), None),
    };
    let mut ack = meta.ack.clone();
    let mut store_ack = fields.through_hour.is_some();
    if fields.metered_since {
        let (outcome, stored) = read(&response.metered_since);
        let reply = StartAck {
            outcome: Some(&outcome),
            stored: stored.as_deref(),
            no_resource_origin: false,
        };
        let since = meta.origin.as_ref().map(|origin| origin.metered_since);
        report.new_service_start_incident = since
            .is_some_and(|since| reply.new_incident(ack.start(), &metering::iso_timestamp(since)));
        if !reply.keep_previous(ack.start()) {
            ack.since_outcome = Some(outcome.clone());
            ack.since_stored = stored.clone();
            ack.since_at = Some(now as i64);
            store_ack = true;
        }
        report.retry_starts |= since.is_some_and(|since| !ack.start_settled(since));
        report.metered_since_outcome = Some(outcome);
        report.metered_since_stored = stored;
    }
    if fields.through_hour.is_some() {
        let (outcome, stored) = read(&response.watermark);
        // A refused watermark is an incident even when its stored value is
        // null. An unreadable or future ledger hour is also unsafe: nobody
        // can tell which hours the ledger believes are complete.
        ack.wm_incident = outcome == "not_applied"
            || stored.as_deref().is_some_and(|stored| {
                metering::parse_iso_instant(stored)
                    .is_none_or(|hour| hour.saturating_add(HOUR_MS) > meta.watermark)
            });
        ack.wm_outcome = Some(outcome);
        ack.wm_stored = stored;
        ack.wm_at = Some(now as i64);
    }
    if !store_ack {
        return Ok(());
    }
    report.watermark_outcome = fields.through_hour.and(ack.wm_outcome.clone());
    report.watermark_stored = fields.through_hour.and(ack.wm_stored.clone());
    report.watermark_incident = fields.through_hour.is_some() && ack.wm_incident;
    rows.usage_exec(
        "INSERT OR REPLACE INTO v2_usage_ledger_ack(id,since_outcome,since_stored,since_at,wm_outcome,wm_stored,wm_incident,wm_at) VALUES (1,?,?,?,?,?,?,?)",
        &[
            ack.since_outcome.clone().map_or(SqlParam::Null, SqlParam::Text),
            ack.since_stored.clone().map_or(SqlParam::Null, SqlParam::Text),
            ack.since_at.map_or(SqlParam::Null, SqlParam::Integer),
            ack.wm_outcome.clone().map_or(SqlParam::Null, SqlParam::Text),
            ack.wm_stored.clone().map_or(SqlParam::Null, SqlParam::Text),
            SqlParam::Integer(i64::from(ack.wm_incident)),
            ack.wm_at.map_or(SqlParam::Null, SqlParam::Integer),
        ],
    )?;
    meta.ack = ack;
    Ok(())
}

/// The watermark the buffer allows now (see `metering::emission_watermark`).
fn current_watermark<B: SqlBackend>(rows: &SqlRows<B>, meta: &UsageMeta) -> R<i64> {
    let earliest_unsettled = rows.usage_scalar(
        "SELECT MIN(period_start) AS scalar FROM v2_usage_facts",
        &[],
    )?;
    Ok(metering::emission_watermark(
        meta.watermark,
        meta.open_floor,
        product::fold_floor(rows)?
            .into_iter()
            .chain(meta.fold.initialized.then_some(meta.fold.last_fold_hour))
            .min(),
        earliest_unsettled,
    ))
}

/// Whether a batch without facts can advance the ledger's watermark.
/// A missing or null acknowledgement is not evidence the ledger caught up.
pub fn watermark_needs_ack(meta: &UsageMeta) -> bool {
    let Some(through_hour) = metering::watermark_through_hour(
        meta.watermark,
        meta.origin.as_ref().map(|origin| origin.metered_since),
    ) else {
        return false;
    };
    meta.ack
        .wm_stored
        .as_deref()
        .and_then(metering::parse_iso_instant)
        .is_none_or(|stored| stored < through_hour)
}

/// When the drain should run next: pending facts use immediate/retry timing;
/// open counters and an initialized, metered storage fold need the next hour
/// close plus slack. An idle account must keep sealing even at a zero gauge
/// so its ledger watermark can advance without another request.
pub fn next_drain_deadline<B: SqlBackend>(
    rows: &SqlRows<B>,
    now: u64,
    made_progress: bool,
) -> R<Option<u64>> {
    let meta = rows.usage_meta()?;
    if let Some(deadline) = held_recheck_deadline(&meta).filter(|deadline| *deadline > now) {
        return Ok(Some(deadline));
    }
    let pending = rows
        .usage_scalar(
            "SELECT 1 AS scalar FROM v2_usage_facts WHERE state=? LIMIT 1",
            &[SqlParam::Integer(FACT_PENDING)],
        )?
        .is_some();
    let pending_deadline = pending.then(|| {
        if made_progress {
            now
        } else {
            now.saturating_add(DRAIN_RETRY_MS)
        }
    });
    let open_deadline = rows
        .usage_scalar("SELECT MIN(hour) AS scalar FROM v2_usage_open", &[])?
        .map(|hour| count(hour + HOUR_MS).map(|hour| hour + DRAIN_SLACK_MS))
        .transpose()?;
    let storage_deadline = (meta.fold.initialized
        && (meta.fold.gauge_at_fold > 0 || meta.origin.is_some()))
    .then(|| count(metering::hour_start(now as i64) + HOUR_MS).map(|hour| hour + DRAIN_SLACK_MS))
    .transpose()?;
    Ok([pending_deadline, open_deadline, storage_deadline]
        .into_iter()
        .flatten()
        .min())
}

/// The `/state` view of the usage buffer.
pub fn usage_summary<B: SqlBackend>(rows: &SqlRows<B>) -> R<serde_json::Value> {
    let meta = rows.usage_meta()?;
    Ok(serde_json::json!({
        "product": product::summary(rows)?,
        "ledger_refused": meta.refused,
        "pending_facts": meta.pending_facts,
        "flagged_facts": meta.flagged_facts,
        "emitted_watermark": meta.watermark,
        "emitted_watermark_hour": (meta.watermark > 0).then(|| metering::iso_hour(meta.watermark)),
        "open_floor": meta.open_floor,
        "drain_deadline": drain_deadline(rows)?,
        "metered_since": meta.origin.as_ref().map(|origin| origin.metered_since),
        "metered_since_iso": meta.origin.as_ref().map(|origin| metering::iso_timestamp(origin.metered_since)),
        "metered_since_source": meta.origin.as_ref().map(|origin| origin.source.clone()),
        "fold_reseat": meta.origin.as_ref().and_then(|origin| origin.reseat.clone()),
        // A missing start acknowledgement does not clear a known mismatch.
        "ledger_metered_since": {
            "outcome": meta.ack.since_outcome,
            "stored": meta.ack.since_stored,
            "at": meta.ack.since_at,
            "incident": meta.origin.as_ref().is_some_and(|origin| meta.ack.start().incident(&metering::iso_timestamp(origin.metered_since))),
        },
        "ledger_watermark": {
            "outcome": meta.ack.wm_outcome,
            "stored": meta.ack.wm_stored,
            "at": meta.ack.wm_at,
            "incident": meta.ack.wm_incident,
        },
    }))
}

/// Only the ledger's exact inactive-account refusal changes retry policy.
pub fn inactive_account_reply(status: u16, body: &str) -> bool {
    status == 409
        && serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .is_some_and(|body| body["code"].as_str() == Some("account_not_active"))
}
pub fn held_recheck_deadline(meta: &UsageMeta) -> Option<u64> {
    meta.refused
        .as_ref()
        .map(|held| held.last_checked.saturating_add(LEDGER_RECHECK_MS))
}
pub fn schedule_held_seal<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    let deadline = (metering::hour_start(sql_i64(now)?) + HOUR_MS) as u64 + DRAIN_SLACK_MS;
    rows.usage_exec(
        "INSERT OR REPLACE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?)",
        &[
            SqlParam::Integer(HELD_SEAL_TASK),
            SqlParam::Integer(sql_i64(deadline)?),
        ],
    )?;
    Ok(())
}
pub fn hold_inactive_ledger<B: SqlBackend>(
    rows: &SqlRows<B>,
    now: u64,
    watermark_before_seal: i64,
) -> R<()> {
    rows.atomic(|| {
        rows.usage_exec("INSERT INTO v2_usage_ledger_refusal(id,code,since_at,last_checked) VALUES(1,'account_not_active',?,?) ON CONFLICT(id) DO UPDATE SET last_checked=excluded.last_checked",&[SqlParam::Integer(sql_i64(now)?),SqlParam::Integer(sql_i64(now)?)])?;
        // A refused batch acknowledged nothing, including the seal's proposed watermark.
        rows.usage_exec("UPDATE v2_usage_meta SET watermark=? WHERE id=1",&[SqlParam::Integer(watermark_before_seal)])?;
        set_drain_deadline(rows,Some(now.saturating_add(LEDGER_RECHECK_MS)))?;
        schedule_held_seal(rows,now)
    })
}
pub fn record_held_recheck<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    rows.atomic(|| {
        rows.usage_exec(
            "UPDATE v2_usage_ledger_refusal SET last_checked=? WHERE id=1",
            &[SqlParam::Integer(sql_i64(now)?)],
        )?;
        set_drain_deadline(rows, Some(now.saturating_add(LEDGER_RECHECK_MS)))
    })
}
pub fn clear_ledger_hold<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    rows.atomic(|| {
        rows.usage_exec("DELETE FROM v2_usage_ledger_refusal WHERE id=1", &[])?;
        rows.usage_exec(
            "DELETE FROM v2_tasks WHERE kind=? AND task_key=''",
            &[SqlParam::Integer(HELD_SEAL_TASK)],
        )?;
        Ok(())
    })
}

pub fn ledger_alarm_deadline<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<u64>> {
    rows.usage_scalar(
        "SELECT MIN(deadline) AS scalar FROM v2_tasks WHERE kind IN (?,?)",
        &[
            SqlParam::Integer(USAGE_DRAIN_TASK),
            SqlParam::Integer(HELD_SEAL_TASK),
        ],
    )?
    .map(count)
    .transpose()
}
