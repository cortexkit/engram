//! Producer-side cloud usage measurement and durable fact construction.
//!
//! This module contains only local measurement. It does not call the account
//! service; pending facts remain in the account Durable Object SQL database.

use engram_core::cloud::gateway::UsageDelta as GatewayUsageDelta;
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: &str = "cortexkit-cloud-usage-fact/v1";
pub const SERVICE: &str = "engram";
pub const HOUR_MS: i64 = 60 * 60 * 1000;
pub const MAX_FOLD_HOURS: usize = 24 * 30;

/// The build script supplies the commit that produced the worker binary.
pub const METER_VERSION: &str = concat!("engram-worker@", env!("ENGRAM_WORKER_GIT_SHA"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum UsageResource {
    R2StorageByteHours,
    R2ClassAOps,
    R2ClassBOps,
    DoSqlRowsWritten,
    DoSqlRowsRead,
    WorkerCpuMs,
    DoRequests,
    WorkerRequests,
    EgressBytes,
}

impl UsageResource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R2StorageByteHours => "r2_storage_byte_hours",
            Self::R2ClassAOps => "r2_class_a_ops",
            Self::R2ClassBOps => "r2_class_b_ops",
            Self::DoSqlRowsWritten => "do_sql_rows_written",
            Self::DoSqlRowsRead => "do_sql_rows_read",
            Self::WorkerCpuMs => "worker_cpu_ms",
            Self::DoRequests => "do_requests",
            Self::WorkerRequests => "worker_requests",
            Self::EgressBytes => "egress_bytes",
        }
    }

    pub const fn unit(self) -> &'static str {
        match self {
            Self::R2StorageByteHours => "byte_hours",
            Self::R2ClassAOps
            | Self::R2ClassBOps
            | Self::DoSqlRowsWritten
            | Self::DoSqlRowsRead
            | Self::DoRequests
            | Self::WorkerRequests => "count",
            Self::WorkerCpuMs => "ms",
            Self::EgressBytes => "bytes",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeterDelta {
    pub r2_class_a_ops: u64,
    pub r2_class_b_ops: u64,
    pub do_sql_rows_written: u64,
    pub do_sql_rows_read: u64,
    pub do_requests: u64,
    pub worker_requests: u64,
    pub egress_bytes: u64,
}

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

    pub fn add_gateway(&mut self, delta: GatewayUsageDelta) {
        self.r2_class_a_ops = self.r2_class_a_ops.saturating_add(delta.r2_class_a_ops);
        self.r2_class_b_ops = self.r2_class_b_ops.saturating_add(delta.r2_class_b_ops);
        self.do_sql_rows_written = self
            .do_sql_rows_written
            .saturating_add(delta.do_sql_rows_written);
        self.do_sql_rows_read = self.do_sql_rows_read.saturating_add(delta.do_sql_rows_read);
        self.do_requests = self.do_requests.saturating_add(delta.do_requests);
        self.worker_requests = self.worker_requests.saturating_add(delta.worker_requests);
        self.egress_bytes = self.egress_bytes.saturating_add(delta.egress_bytes);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsageFactKind {
    Emission,
    Correction,
}

impl UsageFactKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Emission => "emission",
            Self::Correction => "correction",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudUsageFact {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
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
    #[serde(rename = "factId")]
    pub fact_id: String,
    #[serde(rename = "emittedAt")]
    pub emitted_at: String,
    #[serde(rename = "meterVersion")]
    pub meter_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageFactRow {
    pub fact: CloudUsageFact,
    pub kind: UsageFactKind,
    pub supersedes: Option<String>,
    pub reason: Option<String>,
    pub state: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageFoldState {
    #[serde(default)]
    pub initialized: bool,
    /// Start of the earliest hour that is not yet fully folded, in UTC ms.
    pub last_fold_hour: i64,
    /// Gauge value used for the interval ending at `gauge_changed_at_ms`.
    pub gauge_at_fold: u64,
    /// The last mutation time at which the gauge value was observed.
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

#[allow(clippy::too_many_arguments)]
pub fn fact_for(
    account_id: [u8; 16],
    resource: UsageResource,
    quantity: String,
    period_start_ms: i64,
    emitted_at_ms: i64,
    kind: UsageFactKind,
    supersedes: Option<String>,
    reason: Option<String>,
) -> UsageFactRow {
    let account_id = account_ulid(account_id);
    let period_start = iso_hour(period_start_ms);
    let period_end = iso_hour(period_start_ms.saturating_add(HOUR_MS));
    UsageFactRow {
        fact: CloudUsageFact {
            schema_version: SCHEMA_VERSION.to_string(),
            fact_id: fact_id(resource, &account_id, &period_start),
            account_id,
            service: SERVICE.to_string(),
            resource: resource.as_str().to_string(),
            quantity,
            unit: resource.unit().to_string(),
            period_start,
            period_end,
            emitted_at: iso_timestamp(emitted_at_ms),
            meter_version: METER_VERSION.to_string(),
        },
        kind,
        supersedes,
        reason,
        state: "pending".to_string(),
        created_at: emitted_at_ms,
    }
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

fn quantity_from_byte_ms(byte_ms: u128) -> String {
    if byte_ms == 0 {
        return "0".to_string();
    }
    let denominator = HOUR_MS as u128;
    let whole = byte_ms / denominator;
    let remainder = byte_ms % denominator;
    if remainder == 0 {
        return whole.to_string();
    }
    // Six decimal places are sufficient to represent millisecond wall-clock
    // observations without floating point. The final digit is truncated so
    // the producer never claims more byte-hours than it observed.
    let scaled = remainder.saturating_mul(1_000_000) / denominator;
    let mut fraction = format!("{scaled:06}");
    while fraction.ends_with('0') {
        fraction.pop();
    }
    format!("{whole}.{fraction}")
}

/// Fold the transactional `used_bytes` gauge through completed UTC hours.
/// The returned list is bounded to `MAX_FOLD_HOURS`; older idle time is
/// represented by current gauge facts and explicitly marked as approximate.
pub fn fold_storage(
    state: &mut StorageFoldState,
    current_gauge: u64,
    now_ms: i64,
) -> Vec<FoldedHour> {
    let now_ms = now_ms.max(0);
    if !state.initialized {
        state.initialized = true;
        state.last_fold_hour = now_ms.div_euclid(HOUR_MS) * HOUR_MS;
        state.gauge_at_fold = current_gauge;
        state.gauge_changed_at_ms = now_ms;
        state.pending_byte_ms = 0;
        return Vec::new();
    }
    if now_ms < state.gauge_changed_at_ms {
        return Vec::new();
    }

    let current_hour = now_ms.div_euclid(HOUR_MS) * HOUR_MS;
    let elapsed_hours = current_hour
        .saturating_sub(state.last_fold_hour)
        .div_euclid(HOUR_MS) as usize;
    if elapsed_hours > MAX_FOLD_HOURS {
        let first = current_hour.saturating_sub((MAX_FOLD_HOURS as i64) * HOUR_MS);
        state.last_fold_hour = current_hour;
        state.gauge_at_fold = current_gauge;
        state.gauge_changed_at_ms = now_ms;
        state.pending_byte_ms = 0;
        return (0..MAX_FOLD_HOURS)
            .map(|offset| FoldedHour {
                period_start_ms: first + (offset as i64) * HOUR_MS,
                quantity: current_gauge.to_string(),
                reason: Some(format!(
                    "fold capped at {MAX_FOLD_HOURS} hours; older idle hours use current gauge"
                )),
            })
            .collect();
    }

    let mut out = Vec::new();
    let mut cursor = state.gauge_changed_at_ms;
    let gauge = state.gauge_at_fold;
    while cursor < now_ms {
        let hour_start = cursor.div_euclid(HOUR_MS) * HOUR_MS;
        let hour_end = hour_start.saturating_add(HOUR_MS);
        let end = now_ms.min(hour_end);
        state.pending_byte_ms = state
            .pending_byte_ms
            .saturating_add((end - cursor) as u128 * gauge as u128);
        cursor = end;
        if cursor == hour_end {
            out.push(FoldedHour {
                period_start_ms: hour_start,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fact_id_is_deterministic_and_uses_the_hour() {
        let fact = fact_for(
            [0; 16],
            UsageResource::R2ClassAOps,
            "2".into(),
            1_750_000_000_000,
            1_750_000_000_001,
            UsageFactKind::Emission,
            None,
            None,
        );
        let again = fact_for(
            [0; 16],
            UsageResource::R2ClassAOps,
            "2".into(),
            1_750_000_000_000,
            1_750_000_000_999,
            UsageFactKind::Emission,
            None,
            None,
        );
        assert_eq!(fact.fact.fact_id, again.fact.fact_id);
        assert_eq!(fact.fact.account_id, "00000000000000000000000000");
        assert!(fact.fact.quantity.is_ascii());
    }

    #[test]
    fn fold_is_time_weighted_across_a_mid_hour_change() {
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 10, 9 * HOUR_MS);
        fold_storage(&mut state, 20, 9 * HOUR_MS + 30 * 60 * 1000);
        let facts = fold_storage(&mut state, 20, 11 * HOUR_MS);
        assert_eq!(facts.len(), 2);
        assert_eq!(facts[0].quantity, "15");
        assert_eq!(facts[1].quantity, "20");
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
    fn fold_caps_a_long_idle_gap() {
        let mut state = StorageFoldState::default();
        fold_storage(&mut state, 3, 0);
        let facts = fold_storage(&mut state, 9, (MAX_FOLD_HOURS as i64 + 4) * HOUR_MS + 1);
        assert_eq!(facts.len(), MAX_FOLD_HOURS);
        assert!(facts.iter().all(|fact| fact.quantity == "9"));
        assert!(facts.iter().all(|fact| fact.reason.is_some()));
    }
}
