//! Producer-side cloud usage measurement: the resource registry, the storage
//! fold, and the wire shapes of the account service's usage ingest.
//!
//! This module is pure: no SQL and no I/O. The pending-fact buffer lives in
//! the account Durable Object's SQL database (`usage_rows.rs`), and the drain
//! that sends it to the `USAGE_INGEST` service binding lives in the Durable
//! Object (`account_do.rs`). `engram-worker/METERING.md` describes the whole design.

use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "cortexkit-cloud-usage-fact/v1";
pub const SERVICE: &str = "engram";
pub const HOUR_MS: i64 = 60 * 60 * 1000;
/// The most completed hours one fold may emit. An account idle for longer
/// than this emits only its most recent `MAX_FOLD_HOURS` hours, so a single
/// wake stays bounded.
pub const MAX_FOLD_HOURS: usize = 24 * 30;
/// The ingest refuses larger batches (`batch too large (max 500)`).
pub const MAX_INGEST_BATCH: usize = 500;

/// The build script supplies the commit that produced the worker binary.
pub const METER_VERSION: &str = concat!("engram-worker@", env!("ENGRAM_WORKER_GIT_SHA"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum UsageResource {
    StoredLiveByteHours,
    UploadedBytes,
    /// A failed restore after pinning still counts an operation; renewals do not.
    RestoreOps,
    /// Sent to the ledger but never billable. The edge reports each restore
    /// GET's bytes to the account object once and never retries, so a lost
    /// report undercounts this resource; it never overcounts.
    RestoredBytes,
    R2StorageByteHours,
    R2ClassAOps,
    R2ClassBOps,
    DoSqlRowsWritten,
    DoSqlRowsRead,
    DoRequests,
    WorkerRequests,
    EgressBytes,
}

impl UsageResource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoredLiveByteHours => "stored_live_byte_hours",
            Self::UploadedBytes => "uploaded_bytes",
            Self::RestoreOps => "restore_ops",
            Self::RestoredBytes => "restored_bytes",
            Self::R2StorageByteHours => "r2_storage_byte_hours",
            Self::R2ClassAOps => "r2_class_a_ops",
            Self::R2ClassBOps => "r2_class_b_ops",
            Self::DoSqlRowsWritten => "do_sql_rows_written",
            Self::DoSqlRowsRead => "do_sql_rows_read",
            Self::DoRequests => "do_requests",
            Self::WorkerRequests => "worker_requests",
            Self::EgressBytes => "egress_bytes",
        }
    }

    /// The unit the account service's registry pins for this resource; a
    /// mismatch is rejected there as `unit_mismatch`.
    pub const fn unit(self) -> &'static str {
        match self {
            Self::R2StorageByteHours | Self::StoredLiveByteHours => "byte_hours",
            Self::R2ClassAOps
            | Self::R2ClassBOps
            | Self::DoSqlRowsWritten
            | Self::DoSqlRowsRead
            | Self::DoRequests
            | Self::WorkerRequests
            | Self::RestoreOps => "count",
            Self::EgressBytes | Self::UploadedBytes | Self::RestoredBytes => "bytes",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::StoredLiveByteHours,
            Self::UploadedBytes,
            Self::RestoreOps,
            Self::RestoredBytes,
            Self::R2StorageByteHours,
            Self::R2ClassAOps,
            Self::R2ClassBOps,
            Self::DoSqlRowsWritten,
            Self::DoSqlRowsRead,
            Self::DoRequests,
            Self::WorkerRequests,
            Self::EgressBytes,
        ]
        .into_iter()
        .find(|resource| resource.as_str() == value)
    }
}

/// Counted quantities for one request, one edge meter post, or one hour.
/// This is also the body of the edge's `/meter` post to the account object.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterDelta {
    #[serde(default)]
    pub r2_class_a_ops: u64,
    #[serde(default)]
    pub r2_class_b_ops: u64,
    #[serde(default)]
    pub do_sql_rows_written: u64,
    #[serde(default)]
    pub do_sql_rows_read: u64,
    #[serde(default)]
    pub do_requests: u64,
    #[serde(default)]
    pub worker_requests: u64,
    #[serde(default)]
    pub egress_bytes: u64,
}

/// The edge's usage report for one object GET, sent to the account object.
/// `costs` is the cost-meter usage every GET incurs. `restore_reads` maps a
/// restore pin id (from the `x-engram-restore-pin` header) to the body bytes
/// served under it, kept apart so those bytes can become `restored_bytes`
/// without changing the cost counts. The edge does not trust the header: the
/// account object looks each pin up in its own rows and counts only pins that
/// exist for that account and have not expired.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EdgeMeterReport {
    #[serde(flatten)]
    pub costs: MeterDelta,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub restore_reads: std::collections::BTreeMap<String, u64>,
}

impl From<MeterDelta> for EdgeMeterReport {
    fn from(costs: MeterDelta) -> Self {
        Self {
            costs,
            ..Default::default()
        }
    }
}

pub const RESTORE_PIN_HEADER: &str = "x-engram-restore-pin";

impl MeterDelta {
    pub fn add_assign(&mut self, other: Self) {
        self.r2_class_a_ops = self.r2_class_a_ops.saturating_add(other.r2_class_a_ops);
        self.r2_class_b_ops = self.r2_class_b_ops.saturating_add(other.r2_class_b_ops);
        self.do_sql_rows_written = self
            .do_sql_rows_written
            .saturating_add(other.do_sql_rows_written);
        self.do_sql_rows_read = self.do_sql_rows_read.saturating_add(other.do_sql_rows_read);
        self.do_requests = self.do_requests.saturating_add(other.do_requests);
        self.worker_requests = self.worker_requests.saturating_add(other.worker_requests);
        self.egress_bytes = self.egress_bytes.saturating_add(other.egress_bytes);
    }

    pub fn values(self) -> [(UsageResource, u64); 7] {
        [
            (UsageResource::R2ClassAOps, self.r2_class_a_ops),
            (UsageResource::R2ClassBOps, self.r2_class_b_ops),
            (UsageResource::DoSqlRowsWritten, self.do_sql_rows_written),
            (UsageResource::DoSqlRowsRead, self.do_sql_rows_read),
            (UsageResource::DoRequests, self.do_requests),
            (UsageResource::WorkerRequests, self.worker_requests),
            (UsageResource::EgressBytes, self.egress_bytes),
        ]
    }
}

/// Storage-fold state, kept in the account object's usage register row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageFoldState {
    #[serde(default)]
    pub initialized: bool,
    /// Start of the earliest hour that is not yet fully folded, in UTC ms.
    pub last_fold_hour: i64,
    /// Gauge value in force since `gauge_changed_at_ms`.
    pub gauge_at_fold: u64,
    /// The last time the fold observed the gauge, in UTC ms.
    #[serde(default)]
    pub gauge_changed_at_ms: i64,
    /// Byte milliseconds accumulated in the current, incomplete hour.
    #[serde(default)]
    pub pending_byte_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldedHour {
    pub period_start_ms: i64,
    pub quantity: String,
    pub reason: Option<String>,
}

pub fn fact_id(resource: UsageResource, account_id: &str, period_start: &str) -> String {
    format!(
        "{SERVICE}:{}:{account_id}:{}",
        resource.as_str(),
        &period_start[..13]
    )
}

pub fn account_ulid(account_id: [u8; 16]) -> String {
    engram_core::ulid::encode(account_id)
}

pub fn hour_start(ms: i64) -> i64 {
    ms.div_euclid(HOUR_MS) * HOUR_MS
}

pub fn iso_hour(ms: i64) -> String {
    let (year, month, day, _, _) = civil_time(ms);
    format!("{year:04}-{month:02}-{day:02}T{:02}:00:00Z", hour(ms))
}

pub fn iso_timestamp(ms: i64) -> String {
    let (year, month, day, minute, second) = civil_time(ms);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{minute:02}:{second:02}Z",
        hour(ms)
    )
}

fn hour(ms: i64) -> i64 {
    ms.rem_euclid(24 * HOUR_MS) / HOUR_MS
}

fn civil_time(ms: i64) -> (i64, i64, i64, i64, i64) {
    let day_ms = 24 * HOUR_MS;
    let days = ms.div_euclid(day_ms);
    let in_day = ms.rem_euclid(day_ms);
    let minute = (in_day % HOUR_MS) / (60 * 1000);
    let second = (in_day % (60 * 1000)) / 1000;
    let z = days + 719_468;
    let era = if z >= 0 {
        z / 146_097
    } else {
        (z - 146_096) / 146_097
    };
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day, minute, second)
}

/// Parse a UTC instant written exactly as `YYYY-MM-DDTHH:MM:SSZ` (the form
/// `iso_timestamp` writes and the ledger's `meteredSince` accepts) into
/// milliseconds. Any other spelling is refused rather than guessed at.
pub fn parse_iso_instant(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let field = |from: usize, to: usize| -> Option<i64> {
        let digits = &value[from..to];
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())
            .flatten()
    };
    let (year, month, day) = (field(0, 4)?, field(5, 7)?, field(8, 10)?);
    let (hour, minute, second) = (field(11, 13)?, field(14, 16)?, field(17, 19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Days from the civil date (the inverse of `civil_time`).
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let ms = days * 24 * HOUR_MS + hour * HOUR_MS + (minute * 60 + second) * 1000;
    // A day past the end of its month ("02-31") would land in the next month.
    (iso_timestamp(ms) == value).then_some(ms)
}

/// The operator's fold re-seat input: `"<start hour>,<gauge bytes>"`, the
/// hour the storage fold originally started in (an hour boundary) and the
/// `used_bytes` gauge in force from `metered_since` to the end of that hour.
pub fn parse_reseat(value: &str) -> Option<(i64, u64)> {
    let (hour, gauge) = value.split_once(',')?;
    let hour = parse_iso_instant(hour.trim())?;
    let gauge = gauge.trim().parse().ok()?;
    (hour_start(hour) == hour).then_some((hour, gauge))
}

/// The `reason` every fact of the hour containing `metered_since` carries:
/// the hour is partial for every meter, and the fact says from when.
pub fn metered_since_reason(metered_since_ms: i64) -> String {
    format!(
        "metering began at {}; this hour is measured from that instant",
        iso_timestamp(metered_since_ms)
    )
}

/// The hour a batch may name as `watermarkThroughHour`: the hour before the
/// watermark, and only when that hour ends after `metered_since`. An hour
/// that ends at or before the start of metering was never measured, so it
/// is never claimed complete; without a recorded start nothing is claimed.
pub fn watermark_through_hour(watermark: i64, metered_since: Option<i64>) -> Option<i64> {
    let since = metered_since?;
    (watermark >= HOUR_MS && watermark > since).then_some(watermark - HOUR_MS)
}

/// Byte-hours of `gauge` bytes held for `duration_ms`, as a fact quantity.
pub fn byte_hours(gauge: u64, duration_ms: i64) -> String {
    quantity_from_byte_ms(gauge as u128 * duration_ms.max(0) as u128)
}

pub(crate) fn quantity_from_byte_ms(byte_ms: u128) -> String {
    if byte_ms == 0 {
        return "0".to_string();
    }
    let denominator = HOUR_MS as u128;
    let whole = byte_ms / denominator;
    let remainder = byte_ms % denominator;
    if remainder == 0 {
        return whole.to_string();
    }
    // Six decimal places without floating point. The last digit is truncated
    // so the producer never claims more byte-hours than it observed.
    let scaled = remainder.saturating_mul(1_000_000) / denominator;
    let mut fraction = format!("{scaled:06}");
    while fraction.ends_with('0') {
        fraction.pop();
    }
    if fraction.is_empty() {
        return whole.to_string();
    }
    format!("{whole}.{fraction}")
}

/// Start the fold at `metered_since` with the gauge in force at that instant.
///
/// The fold must start where metering starts, not at its own first call: a
/// fold that starts later silently shortens its first hour. The account
/// object calls this when it records `metered_since`.
pub fn start_fold(state: &mut StorageFoldState, gauge: u64, metered_since_ms: i64) {
    state.initialized = true;
    state.last_fold_hour = hour_start(metered_since_ms);
    state.gauge_at_fold = gauge;
    state.gauge_changed_at_ms = metered_since_ms;
    state.pending_byte_ms = 0;
}

/// Fold the transactional `used_bytes` gauge through completed UTC hours.
///
/// Call it with the gauge's NEW value at the moment the gauge changes (in the
/// same storage transaction as the change), and with the unchanged value
/// whenever completed hours should be emitted. Because every change passes
/// through here, the gauge is constant between two calls, so each completed
/// hour's byte-hours is the exact time-weighted integral at millisecond
/// resolution.
///
/// A clock that reads earlier than the last observation (two requests whose
/// start times interleave with their commits) is treated as the last
/// observation's time: the change is applied, never dropped.
///
/// The output is bounded to `MAX_FOLD_HOURS` completed hours. After a longer
/// idle gap the gauge was constant for the whole gap, so the emitted hours are
/// still exact; the older hours are not emitted, and each emitted fact says so
/// in its `reason`.
pub fn fold_storage(
    state: &mut StorageFoldState,
    current_gauge: u64,
    now_ms: i64,
) -> Vec<FoldedHour> {
    let now_ms = now_ms.max(0);
    if !state.initialized {
        // Only reachable when no `metered_since` was recorded first; the
        // account object always starts the fold there (`start_fold`).
        start_fold(state, current_gauge, now_ms);
        return Vec::new();
    }
    let now_ms = now_ms.max(state.gauge_changed_at_ms);
    let gauge = state.gauge_at_fold;
    let current_hour = hour_start(now_ms);
    let elapsed_hours = current_hour
        .saturating_sub(state.last_fold_hour)
        .div_euclid(HOUR_MS) as usize;

    let mut out = Vec::new();
    if elapsed_hours > MAX_FOLD_HOURS {
        let skipped = elapsed_hours - MAX_FOLD_HOURS;
        let first = current_hour.saturating_sub((MAX_FOLD_HOURS as i64) * HOUR_MS);
        let reason = format!(
            "fold capped at {MAX_FOLD_HOURS} hours; {skipped} earlier idle hours at the same gauge were not emitted"
        );
        out.extend((0..MAX_FOLD_HOURS).map(|offset| FoldedHour {
            period_start_ms: first + (offset as i64) * HOUR_MS,
            quantity: gauge.to_string(),
            reason: Some(reason.clone()),
        }));
        state.last_fold_hour = current_hour;
        state.gauge_changed_at_ms = current_hour;
        state.pending_byte_ms = 0;
    }

    let mut cursor = state.gauge_changed_at_ms;
    while cursor < now_ms {
        let hour_begin = hour_start(cursor);
        let hour_end = hour_begin.saturating_add(HOUR_MS);
        let end = now_ms.min(hour_end);
        state.pending_byte_ms = state
            .pending_byte_ms
            .saturating_add((end - cursor) as u128 * gauge as u128);
        cursor = end;
        if cursor == hour_end {
            out.push(FoldedHour {
                period_start_ms: hour_begin,
                quantity: quantity_from_byte_ms(state.pending_byte_ms),
                reason: None,
            });
            state.pending_byte_ms = 0;
            state.last_fold_hour = hour_end;
        }
    }
    state.gauge_at_fold = current_gauge;
    state.gauge_changed_at_ms = now_ms;
    out
}

/// The emission watermark: facts for every hour before it are durably held
/// by the ledger (`accepted` or `duplicate`).
///
/// It may not pass any of three things: the first hour whose counters are
/// still open (`open_floor`), the first hour the storage fold has not yet
/// completed (`fold_hour`, when the fold has started), and the earliest hour
/// that still has a buffered fact, pending or flagged (`earliest_unsettled`).
/// A flagged fact therefore holds the watermark until someone resolves it:
/// the ledger does not hold that hour's fact, so the hour is not complete.
/// The watermark never moves backwards.
pub fn emission_watermark(
    previous: i64,
    open_floor: i64,
    fold_hour: Option<i64>,
    earliest_unsettled: Option<i64>,
) -> i64 {
    let bound = [Some(open_floor), fold_hour, earliest_unsettled]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(open_floor);
    previous.max(bound)
}

/// One event of an ingest batch, exactly the `EmissionEvent` shape the
/// account service's `handleUsageIngest` reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestEvent {
    pub kind: String,
    #[serde(rename = "factId")]
    pub fact_id: String,
    #[serde(rename = "accountId")]
    pub account_id: String,
    pub service: String,
    pub resource: String,
    pub quantity: String,
    pub unit: String,
    #[serde(rename = "periodStart")]
    pub period_start: String,
    #[serde(rename = "periodEnd")]
    pub period_end: String,
    #[serde(rename = "emittedAt")]
    pub emitted_at: String,
    #[serde(rename = "meterVersion")]
    pub meter_version: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub supersedes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reason: Option<String>,
}

/// One per-account ingest batch (`IngestBatch` in the account service).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestBatch {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "accountId")]
    pub account_id: String,
    pub events: Vec<IngestEvent>,
    /// The last hour, inclusive, whose facts are all durably in the ledger.
    #[serde(
        rename = "watermarkThroughHour",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub watermark_through_hour: Option<String>,
    /// When this account's metering began (`iso_timestamp`, second
    /// precision). Omitted once the ledger has settled the start.
    #[serde(
        rename = "meteredSince",
        skip_serializing_if = "Option::is_none",
        default
    )]
    pub metered_since: Option<String>,
    #[serde(
        rename = "meteredSinceByResource",
        default,
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub metered_since_by_resource: std::collections::BTreeMap<String, String>,
}

/// The ledger's acknowledgement of one batch-level field: `meteredSince`
/// (`recorded`, `unchanged`, `refused`) or `watermarkThroughHour`
/// (`applied`, `behind`, `not_applied`), with the value the ledger holds afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchAck {
    pub outcome: String,
    #[serde(default)]
    pub stored: Option<String>,
    #[serde(
        rename = "relabeledCompleteHours",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub relabeled_complete_hours: Option<u64>,
}

/// Resource refusals can explicitly report that the ledger has no origin.
/// An omitted `stored` field is not evidence that there is no origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceStartAck {
    pub outcome: String,
    #[serde(
        default,
        deserialize_with = "present_stored",
        skip_serializing_if = "Option::is_none"
    )]
    pub stored: Option<Option<String>>,
    #[serde(
        rename = "relabeledCompleteHours",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub relabeled_complete_hours: Option<u64>,
}

fn present_stored<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestOutcome {
    #[serde(rename = "factId")]
    pub fact_id: String,
    pub outcome: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// The ingest's response body: one outcome per submitted fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestResponse {
    pub outcomes: Vec<IngestOutcome>,
    /// Absent when the ledger predates the field (it then ignored it).
    #[serde(rename = "meteredSince", default)]
    pub metered_since: Option<BatchAck>,
    #[serde(rename = "meteredSinceByResource", default)]
    pub metered_since_by_resource: std::collections::BTreeMap<String, ResourceStartAck>,
    /// Absent when the batch carried no watermark or the ledger predates
    /// the acknowledgement.
    #[serde(default)]
    pub watermark: Option<BatchAck>,
    /// Decode independently of fact acknowledgements: an older or malformed
    /// credit payload must not strand the usage facts in this batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit: Option<serde_json::Value>,
}

/// What the producer does with one fact after the ingest answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settlement {
    /// `accepted` or `duplicate`: the ledger durably holds the event, so the
    /// fact leaves the buffer and the watermark may pass it.
    Settled,
    /// `conflict` or `rejected`: kept in the buffer, flagged for inspection,
    /// never sent again automatically. The text is recorded on the row.
    Flagged(String),
    /// No usable outcome (missing from the vector, or a value this producer
    /// does not know): the fact stays pending and is sent again next drain.
    Retry,
}

pub fn settlement(outcome: Option<&IngestOutcome>) -> Settlement {
    match outcome {
        Some(outcome) => match outcome.outcome.as_str() {
            "accepted" | "duplicate" => Settlement::Settled,
            "conflict" => Settlement::Flagged("conflict".into()),
            "rejected" => Settlement::Flagged(format!(
                "rejected:{}",
                outcome.reason.as_deref().unwrap_or("unspecified")
            )),
            _ => Settlement::Retry,
        },
        None => Settlement::Retry,
    }
}

/// Build one ingest event from a buffered fact.
#[allow(clippy::too_many_arguments)]
pub fn ingest_event(
    account_ulid: &str,
    fact_id: String,
    kind: &str,
    resource: UsageResource,
    quantity: String,
    period_start_ms: i64,
    emitted_at_ms: i64,
    supersedes: Option<String>,
    reason: Option<String>,
) -> IngestEvent {
    IngestEvent {
        kind: kind.to_string(),
        fact_id,
        account_id: account_ulid.to_string(),
        service: SERVICE.to_string(),
        resource: resource.as_str().to_string(),
        quantity,
        unit: resource.unit().to_string(),
        period_start: iso_hour(period_start_ms),
        period_end: iso_hour(period_start_ms.saturating_add(HOUR_MS)),
        emitted_at: iso_timestamp(emitted_at_ms),
        meter_version: METER_VERSION.to_string(),
        supersedes,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE_MS: i64 = 60 * 1000;

    /// meterVersion must name the commit this binary was built from. The
    /// expected value is read from git at test time, a different author from
    /// the build script, so a build script that caches an old commit fails here
    /// as soon as HEAD has moved since the last build.
    #[test]
    fn meter_version_names_the_commit_being_built() {
        let head = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git is available to the test");
        assert!(head.status.success(), "git rev-parse HEAD failed");
        let head = String::from_utf8(head.stdout).unwrap().trim().to_string();
        assert_eq!(METER_VERSION, format!("engram-worker@{head}"));
    }

    #[test]
    fn fact_id_is_deterministic_and_uses_the_hour() {
        let account = account_ulid([0; 16]);
        let start = iso_hour(1_750_000_000_000);
        assert_eq!(
            fact_id(UsageResource::R2ClassAOps, &account, &start),
            "engram:r2_class_a_ops:00000000000000000000000000:2025-06-15T15"
        );
        assert_eq!(start, "2025-06-15T15:00:00Z");
        assert_eq!(
            iso_hour(1_750_000_000_000 + HOUR_MS),
            "2025-06-15T16:00:00Z"
        );
    }

    #[test]
    fn fold_emits_a_full_hour_at_the_gauge() {
        let mut state = StorageFoldState::default();
        assert!(fold_storage(&mut state, 1_000, 9 * HOUR_MS).is_empty());
        let facts = fold_storage(&mut state, 1_000, 10 * HOUR_MS + 5);
        assert_eq!(
            facts,
            vec![FoldedHour {
                period_start_ms: 9 * HOUR_MS,
                quantity: "1000".into(),
                reason: None,
            }]
        );
        // The current hour is not complete yet, so nothing more is emitted.
        assert!(fold_storage(&mut state, 1_000, 10 * HOUR_MS + 20 * MINUTE_MS).is_empty());
    }

    #[test]
    fn fold_is_time_weighted_across_a_mid_hour_change() {
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 10, 9 * HOUR_MS);
        fold_storage(&mut state, 20, 9 * HOUR_MS + 30 * MINUTE_MS);
        let facts = fold_storage(&mut state, 20, 11 * HOUR_MS);
        assert_eq!(facts.len(), 2);
        assert_eq!(facts[0].quantity, "15");
        assert_eq!(facts[1].quantity, "20");
        // 10 bytes for 20 minutes then 40 bytes for 40 minutes: 10/3 + 80/3.
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 10, 0);
        fold_storage(&mut state, 40, 20 * MINUTE_MS);
        let facts = fold_storage(&mut state, 40, HOUR_MS);
        assert_eq!(facts[0].quantity, "30");
        // One third of an hour does not terminate in base 10: truncated.
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 1, 0);
        fold_storage(&mut state, 0, 20 * MINUTE_MS);
        assert_eq!(fold_storage(&mut state, 0, HOUR_MS)[0].quantity, "0.333333");
    }

    #[test]
    fn a_change_observed_with_an_earlier_clock_is_applied_not_dropped() {
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 10, 9 * HOUR_MS + 10 * MINUTE_MS);
        fold_storage(&mut state, 30, 9 * HOUR_MS + 5 * MINUTE_MS);
        assert_eq!(state.gauge_at_fold, 30);
        let facts = fold_storage(&mut state, 30, 10 * HOUR_MS);
        // 0..10 min before initialisation is not observed; 10..60 at 30 bytes.
        assert_eq!(facts[0].quantity, "25");
    }

    #[test]
    fn fold_catches_up_after_an_idle_gap() {
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 7, 0);
        let facts = fold_storage(&mut state, 7, 5 * HOUR_MS + 5);
        assert_eq!(facts.len(), 5);
        assert!(facts.iter().all(|fact| fact.quantity == "7"));
    }

    #[test]
    fn fold_caps_a_long_idle_gap_and_uses_the_gauge_of_the_gap() {
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 3, 0);
        // The gauge changes to 9 after an idle gap four hours past the cap.
        let now = (MAX_FOLD_HOURS as i64 + 4) * HOUR_MS + 30 * MINUTE_MS;
        let facts = fold_storage(&mut state, 9, now);
        assert_eq!(facts.len(), MAX_FOLD_HOURS);
        assert_eq!(facts[0].period_start_ms, 4 * HOUR_MS);
        assert_eq!(
            facts.last().unwrap().period_start_ms,
            (MAX_FOLD_HOURS as i64 + 3) * HOUR_MS
        );
        // The gauge was 3 for the whole gap; 9 only takes effect now.
        assert!(facts.iter().all(|fact| fact.quantity == "3"));
        assert!(facts.iter().all(|fact| fact
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("4 earlier"))));
        // The partial current hour carries 30 minutes at 3, then 30 at 9.
        let next = fold_storage(&mut state, 9, now + 30 * MINUTE_MS);
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].quantity, "6");
        assert_eq!(next[0].reason, None);
    }

    #[test]
    fn a_fold_started_at_metered_since_emits_the_partial_first_hour_and_the_full_second() {
        let mut state = StorageFoldState::default();
        // Metering began 20 minutes into hour 9 with 600 bytes stored.
        let since = 9 * HOUR_MS + 20 * MINUTE_MS;
        start_fold(&mut state, 600, since);
        // No gauge change and no drain until two hours later.
        let facts = fold_storage(&mut state, 600, 11 * HOUR_MS + 5);
        assert_eq!(
            facts,
            vec![
                FoldedHour {
                    period_start_ms: 9 * HOUR_MS,
                    quantity: "400".into(),
                    reason: None,
                },
                FoldedHour {
                    period_start_ms: 10 * HOUR_MS,
                    quantity: "600".into(),
                    reason: None,
                },
            ]
        );
    }

    #[test]
    fn metered_since_is_written_and_read_at_second_precision() {
        // 2026-09-25T02:27:16.987Z is written as 02:27:16: milliseconds are
        // truncated, never rounded up to 02:27:17.
        let ms = 1_790_303_236_987;
        assert_eq!(iso_timestamp(ms), "2026-09-25T02:27:16Z");
        assert_eq!(parse_iso_instant("2026-09-25T02:27:16Z"), Some(ms - 987));
        for bad in [
            "2026-09-25T02:27Z",
            "2026-09-25T02:27:16.000Z",
            "2026-09-25 02:27:16Z",
            "2026-02-30T00:00:00Z",
            "2026-09-25T24:00:00Z",
        ] {
            assert_eq!(parse_iso_instant(bad), None, "{bad}");
        }
        assert_eq!(parse_iso_instant("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_reseat("2026-09-25T03:00:00Z, 34112121318"),
            Some((1_790_305_200_000, 34_112_121_318))
        );
        // The start hour must be an hour boundary.
        assert_eq!(parse_reseat("2026-09-25T03:05:00Z,1"), None);
    }

    #[test]
    fn the_watermark_never_claims_an_hour_ending_at_or_before_metered_since() {
        let h = HOUR_MS;
        let since = 9 * h + 20 * MINUTE_MS;
        // Hour 9 contains the start: claimable once the watermark passes it.
        assert_eq!(watermark_through_hour(10 * h, Some(since)), Some(9 * h));
        assert_eq!(watermark_through_hour(9 * h, Some(since)), None);
        // A start exactly on a boundary: the hour ending there is not claimed.
        assert_eq!(watermark_through_hour(9 * h, Some(9 * h)), None);
        assert_eq!(watermark_through_hour(10 * h, Some(9 * h)), Some(9 * h));
        // No recorded start, no claim.
        assert_eq!(watermark_through_hour(10 * h, None), None);
    }

    #[test]
    fn the_watermark_stops_at_the_earliest_unsettled_fact() {
        let h = HOUR_MS;
        // Everything before hour 5 is settled and hour 5 is still open.
        assert_eq!(emission_watermark(0, 5 * h, Some(5 * h), None), 5 * h);
        // A pending or flagged fact at hour 2 holds it at hour 2.
        assert_eq!(
            emission_watermark(0, 5 * h, Some(5 * h), Some(2 * h)),
            2 * h
        );
        // The storage fold not yet past hour 3 holds it at hour 3.
        assert_eq!(emission_watermark(0, 5 * h, Some(3 * h), None), 3 * h);
        // It never moves backwards.
        assert_eq!(
            emission_watermark(4 * h, 5 * h, Some(5 * h), Some(2 * h)),
            4 * h
        );
    }

    #[test]
    fn outcomes_settle_flag_or_retry() {
        let outcome = |value: &str, reason: Option<&str>| IngestOutcome {
            fact_id: "f".into(),
            outcome: value.into(),
            reason: reason.map(str::to_owned),
        };
        assert_eq!(
            settlement(Some(&outcome("accepted", None))),
            Settlement::Settled
        );
        assert_eq!(
            settlement(Some(&outcome("duplicate", None))),
            Settlement::Settled
        );
        assert_eq!(
            settlement(Some(&outcome("conflict", None))),
            Settlement::Flagged("conflict".into())
        );
        assert_eq!(
            settlement(Some(&outcome("rejected", Some("unit_mismatch")))),
            Settlement::Flagged("rejected:unit_mismatch".into())
        );
        assert_eq!(settlement(Some(&outcome("later", None))), Settlement::Retry);
        assert_eq!(settlement(None), Settlement::Retry);
    }

    #[test]
    fn an_ingest_event_matches_the_account_service_shape() {
        let account = account_ulid([1; 16]);
        let start = 1_750_000_000_000 - 1_750_000_000_000 % HOUR_MS;
        let id = fact_id(UsageResource::EgressBytes, &account, &iso_hour(start));
        let event = ingest_event(
            &account,
            id.clone(),
            "emission",
            UsageResource::EgressBytes,
            "12".into(),
            start,
            start + HOUR_MS + 1_000,
            None,
            None,
        );
        let value = serde_json::to_value(IngestBatch {
            metered_since_by_resource: Default::default(),
            schema_version: SCHEMA_VERSION.into(),
            account_id: account.clone(),
            events: vec![event],
            watermark_through_hour: None,
            metered_since: None,
        })
        .unwrap();
        let event = &value["events"][0];
        assert_eq!(value["schemaVersion"], SCHEMA_VERSION);
        assert_eq!(value["accountId"], account);
        assert_eq!(event["accountId"], value["accountId"]);
        assert!(value.get("watermarkThroughHour").is_none());
        assert_eq!(event["factId"], id);
        assert_eq!(event["unit"], "bytes");
        assert_eq!(event["periodStart"], "2025-06-15T15:00:00Z");
        assert_eq!(event["periodEnd"], "2025-06-15T16:00:00Z");
        assert_eq!(event["service"], "engram");
        assert!(event.get("supersedes").is_none());
        // The account service recomputes the emission factId this way.
        assert_eq!(
            event["factId"].as_str().unwrap(),
            format!("engram:egress_bytes:{account}:2025-06-15T15")
        );
    }
}
