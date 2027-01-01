//! `SqlRows` and `CountingSql` over Durable Object SQL storage.
//!
//! Route handlers receive exactly one storage handle: `CountingSql`, constructed
//! once per request. The unwrapped interface is not in scope for handlers.
//! The counted domain is closed by ownership: rows leave the wrapper only as `Tracked<T>`.

pub use engram_core::cloud::rows::*;

use serde::{Deserialize, Serialize};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[path = "backup_account_key_rows.rs"]
mod backup_account_key_rows;
#[path = "control_reader.rs"]
pub mod control_reader;
#[path = "device_name_rows.rs"]
mod device_name_rows;
pub(crate) use device_name_rows::SCHEMA as DEVICE_NAMES_SCHEMA;
#[path = "metering.rs"]
pub mod metering;
#[path = "v3/task_kinds.rs"]
pub(crate) mod task_kinds;
#[path = "usage_rows.rs"]
pub mod usage_rows;

#[derive(Deserialize)]
struct RosterBackfillSqlRow {
    #[serde(with = "serde_bytes")]
    control_head: Vec<u8>,
    missing_count: i64,
}

pub const SQL_BIND_PARAM_CAP: usize = 90;
pub const MAX_SQL_INTEGER: i64 = (1_i64 << 53) - 1;

// Keep a nonce through both replay windows, including the boundary millisecond.
pub(super) const NONCE_EXPIRY_WINDOW_MS: u64 = {
    let envelope = engram_core::cloud::gateway::MAX_ENVELOPE_WINDOW_MS;
    let challenge = engram_core::cloud::sync::CHALLENGE_TTL_MS;
    if envelope > challenge {
        envelope
    } else {
        challenge
    }
};

pub(super) fn nonce_expiry_cutoff(now: u64) -> u64 {
    now.saturating_sub(NONCE_EXPIRY_WINDOW_MS)
}

pub const ACCOUNT_STATE_COUNTS_SQL: &str = "SELECT v3_ready,halted,json_object('used_bytes',used_bytes,'quota_bytes',quota_bytes,'wrapper_bytes',wrapper_bytes,'unspent_allotment',unspent_allotment,'claimed_bytes',claimed_bytes,'claimed_objects',claimed_objects,'pending_claim_bytes',pending_claim_bytes,'pending_claim_objects',pending_claim_objects,'abandoned_kept_bytes',abandoned_kept_bytes,'abandoned_kept_objects',abandoned_kept_objects,'deleting_bytes',deleting_bytes,'deleting_objects',deleting_objects,'uploaded_bytes',uploaded_bytes,'event_seq',event_seq,'watermark',watermark,'halted',json(CASE WHEN halted=0 THEN 'false' ELSE 'true' END)) AS payload,CASE WHEN backup_wiping=0 AND v3_ready=0 THEN backup_wipe_progress END AS drain FROM v2_registers WHERE id=1";

pub const HEADER_ROWS_READ: &str = "x-engram-rows-read";
pub const HEADER_ROWS_WRITTEN: &str = "x-engram-rows-written";
pub const HEADER_PEAK_ROWS: &str = "x-engram-peak-rows-materialised";
pub const HEADER_RESIDUAL_ROWS: &str = "x-engram-residual-live-rows";
pub const HEADER_INSTANCE_NONCE: &str = "x-engram-instance-nonce";

/// Runtime binding that opens the Worker's test controls. It has an effect
/// only in a build with the `test-hooks` feature; see
/// `test_hooks_enabled` in the crate root.
pub const TEST_ROW_COUNTERS_BINDING: &str = "TEST_ROW_COUNTERS";

/// Five response fields crossing the process boundary when TEST_ROW_COUNTERS is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseRowCounters {
    pub rows_read: u64,
    pub rows_written: u64,
    pub peak_rows_materialised: u64,
    pub residual_live_rows: u64,
    pub instance_nonce: String,
}

/// Global/Instance-level gauge tracking handles reachable in DO instance memory.
#[derive(Debug)]
pub struct InstanceGauge {
    pub nonce: String,
    pub live_count: AtomicU64,
    pub last_sampled_residual: AtomicU64,
}

impl InstanceGauge {
    pub fn new(nonce: String) -> Self {
        Self {
            nonce,
            live_count: AtomicU64::new(0),
            last_sampled_residual: AtomicU64::new(0),
        }
    }

    pub fn sample_residual_at_request_start(&self) -> u64 {
        let current = self.live_count.load(Ordering::SeqCst);
        self.last_sampled_residual.store(current, Ordering::SeqCst);
        current
    }
}

/// Request-scoped token for tracked rows. Clones and drops update the gauges.
#[derive(Debug)]
pub struct TrackedToken {
    gauge: Arc<InstanceGauge>,
    request_peak: Arc<AtomicU64>,
    request_current: Arc<AtomicU64>,
}

impl TrackedToken {
    fn new(
        gauge: Arc<InstanceGauge>,
        request_peak: Arc<AtomicU64>,
        request_current: Arc<AtomicU64>,
    ) -> Self {
        gauge.live_count.fetch_add(1, Ordering::SeqCst);
        let curr = request_current.fetch_add(1, Ordering::SeqCst) + 1;
        request_peak.fetch_max(curr, Ordering::SeqCst);
        Self {
            gauge,
            request_peak,
            request_current,
        }
    }
}

impl Clone for TrackedToken {
    fn clone(&self) -> Self {
        self.gauge.live_count.fetch_add(1, Ordering::SeqCst);
        let curr = self.request_current.fetch_add(1, Ordering::SeqCst) + 1;
        self.request_peak.fetch_max(curr, Ordering::SeqCst);
        Self {
            gauge: Arc::clone(&self.gauge),
            request_peak: Arc::clone(&self.request_peak),
            request_current: Arc::clone(&self.request_current),
        }
    }
}

impl Drop for TrackedToken {
    fn drop(&mut self) {
        self.gauge.live_count.fetch_sub(1, Ordering::SeqCst);
        self.request_current.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Row handle wrapped by ownership: rows leave the counting wrapper ONLY as `Tracked<T>`.
#[derive(Debug)]
pub struct Tracked<T> {
    value: T,
    token: TrackedToken,
}

impl<T> Tracked<T> {
    pub fn new(value: T, token: TrackedToken) -> Self {
        Self { value, token }
    }

    pub fn into_inner(self) -> T {
        self.value
    }
}

impl<T> Deref for Tracked<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T: Clone> Clone for Tracked<T> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            token: self.token.clone(),
        }
    }
}

/// Usage measured during one request beyond the route's own row counters:
/// quantities counted in-band (R2 operations the object performs, the
/// edge's meter post) and SQL rows the route counters deliberately leave
/// out. `usage_rows::flush_request` records all of it once per request.
#[derive(Debug, Default)]
pub struct UsageTally {
    pub counted: Mutex<metering::MeterDelta>,
    /// A successful standalone renewal extends a device deadline without
    /// scheduling an alarm or recording durable usage.
    pub lease_renewal_only: AtomicBool,
    pub restore_reads: Mutex<std::collections::BTreeMap<String, u64>>,
    /// Rows read by write statements (`INSERT ... SELECT`, `UPDATE ...
    /// WHERE`). SQLite bills them; the route counters count only rows
    /// written for such statements, and their budgets are declared that way.
    pub statement_rows_read: AtomicU64,
    /// Rows the usage buffer itself reads and writes (`usage_rows.rs`).
    pub bookkeeping_rows_read: AtomicU64,
    pub bookkeeping_rows_written: AtomicU64,
}

/// Milliseconds since the Unix epoch, for measuring where a request spends
/// its time. In a Worker this is `Date.now()`. Deployed Workers freeze that
/// clock while code runs and move it forward only when the code awaits I/O
/// (an R2 call, a storage commit), so synchronous work such as a SQLite
/// statement can measure as zero: a phase measured with it shows time spent
/// waiting, which is what the publish timing is for. Natively (the row
/// tests) it is the system clock, because `Date` exists only under wasm.
pub fn wall_clock_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        worker::Date::now().as_millis()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as u64)
            .unwrap_or_default()
    }
}

/// Per-request timing inputs collected below the route: the statement count
/// and effect-application time come from inside `SqlRows`, where the route
/// cannot see them separately.
#[derive(Debug, Default)]
pub struct PhaseTally {
    pub sql_statements: AtomicU64,
    pub apply_ms: AtomicU64,
    #[cfg(feature = "test-hooks")]
    pub cleanup_chunk_bytes: AtomicU64,
    #[cfg(feature = "test-hooks")]
    pub mark_verified_bytes: AtomicU64,
}

impl PhaseTally {
    fn count_statement(&self) {
        self.sql_statements.fetch_add(1, Ordering::SeqCst);
    }

    #[cfg(feature = "test-hooks")]
    pub fn count_cleanup_chunk(&self, bytes: usize) {
        self.cleanup_chunk_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

/// Captured work is successful only after its transaction commits. Preserve a
/// typed refusal from the work even when the runtime reports the rollback.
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

/// The per-request counter collector.
#[derive(Debug, Clone)]
pub struct RequestCounters {
    pub rows_read: Arc<AtomicU64>,
    pub rows_written: Arc<AtomicU64>,
    pub peak_materialised: Arc<AtomicU64>,
    pub current_live: Arc<AtomicU64>,
    pub residual_sampled: u64,
    pub instance_nonce: String,
    pub gauge: Arc<InstanceGauge>,
    pub usage: Arc<UsageTally>,
    pub phases: Arc<PhaseTally>,
}

impl RequestCounters {
    pub fn new(gauge: Arc<InstanceGauge>) -> Self {
        let residual_sampled = gauge.sample_residual_at_request_start();
        Self {
            rows_read: Arc::new(AtomicU64::new(0)),
            rows_written: Arc::new(AtomicU64::new(0)),
            peak_materialised: Arc::new(AtomicU64::new(0)),
            current_live: Arc::new(AtomicU64::new(0)),
            residual_sampled,
            instance_nonce: gauge.nonce.clone(),
            gauge,
            usage: Arc::new(UsageTally::default()),
            phases: Arc::new(PhaseTally::default()),
        }
    }

    /// Count usage the object incurred outside SQL during this request.
    pub fn add_usage(&self, delta: metering::MeterDelta) {
        self.usage
            .counted
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .add_assign(delta);
    }

    pub fn add_restore_reads(&self, reads: std::collections::BTreeMap<String, u64>) {
        let mut pending = self
            .usage
            .restore_reads
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        for (pin, bytes) in reads {
            let total = pending.entry(pin).or_default();
            *total = total.saturating_add(bytes);
        }
    }

    /// Everything this request has used so far: the counted quantities plus
    /// every SQL row read or written, route rows and bookkeeping rows alike.
    pub fn metered_usage(&self) -> metering::MeterDelta {
        let mut delta = *self
            .usage
            .counted
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        delta.do_sql_rows_read = delta.do_sql_rows_read.saturating_add(
            self.rows_read.load(Ordering::SeqCst)
                + self.usage.statement_rows_read.load(Ordering::SeqCst)
                + self.usage.bookkeeping_rows_read.load(Ordering::SeqCst),
        );
        delta.do_sql_rows_written = delta.do_sql_rows_written.saturating_add(
            self.rows_written.load(Ordering::SeqCst)
                + self.usage.bookkeeping_rows_written.load(Ordering::SeqCst),
        );
        delta
    }

    pub fn create_token(&self) -> TrackedToken {
        TrackedToken::new(
            Arc::clone(&self.gauge),
            Arc::clone(&self.peak_materialised),
            Arc::clone(&self.current_live),
        )
    }

    pub fn snapshot(&self) -> ResponseRowCounters {
        ResponseRowCounters {
            rows_read: self.rows_read.load(Ordering::SeqCst),
            rows_written: self.rows_written.load(Ordering::SeqCst),
            peak_rows_materialised: self.peak_materialised.load(Ordering::SeqCst),
            residual_live_rows: self.residual_sampled,
            instance_nonce: self.instance_nonce.clone(),
        }
    }
}

/// Parameter value representation with real parameter binding.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlParam {
    Null,
    Integer(i64),
    Text(String),
    Blob(Vec<u8>),
    Boolean(bool),
}

impl From<i64> for SqlParam {
    fn from(v: i64) -> Self {
        Self::Integer(v)
    }
}
impl TryFrom<u64> for SqlParam {
    type Error = RowsError;
    fn try_from(v: u64) -> R<Self> {
        Ok(Self::Integer(sql_i64(v)?))
    }
}

fn sql_i64(value: impl TryInto<i64>) -> R<i64> {
    let value = value
        .try_into()
        .map_err(|_| RowsError::InvalidInput("sql_integer_precision_overflow".into()))?;
    if !(-MAX_SQL_INTEGER..=MAX_SQL_INTEGER).contains(&value) {
        return Err(RowsError::InvalidInput(
            "sql_integer_precision_overflow".into(),
        ));
    }
    Ok(value)
}

impl From<u32> for SqlParam {
    fn from(v: u32) -> Self {
        Self::Integer(v as i64)
    }
}
impl From<i32> for SqlParam {
    fn from(v: i32) -> Self {
        Self::Integer(v as i64)
    }
}
impl From<u8> for SqlParam {
    fn from(v: u8) -> Self {
        Self::Integer(v as i64)
    }
}
impl From<String> for SqlParam {
    fn from(v: String) -> Self {
        Self::Text(v)
    }
}
impl From<&str> for SqlParam {
    fn from(v: &str) -> Self {
        Self::Text(v.to_string())
    }
}
impl From<Vec<u8>> for SqlParam {
    fn from(v: Vec<u8>) -> Self {
        Self::Blob(v)
    }
}
impl From<&[u8]> for SqlParam {
    fn from(v: &[u8]) -> Self {
        Self::Blob(v.to_vec())
    }
}
impl<const N: usize> From<[u8; N]> for SqlParam {
    fn from(v: [u8; N]) -> Self {
        Self::Blob(v.to_vec())
    }
}
impl<const N: usize> From<&[u8; N]> for SqlParam {
    fn from(v: &[u8; N]) -> Self {
        Self::Blob(v.to_vec())
    }
}
impl From<bool> for SqlParam {
    fn from(v: bool) -> Self {
        Self::Boolean(v)
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
impl SqlParam {
    pub fn to_storage_value(&self) -> Result<worker::SqlStorageValue, String> {
        // Workers binds numbers through JavaScript; reject lossy integers before SQL can persist them.
        if let SqlParam::Integer(value) = self {
            sql_i64(*value).map_err(|error| error.to_string())?;
        }
        Ok(match self {
            SqlParam::Null => worker::SqlStorageValue::Null,
            SqlParam::Integer(i) => (*i).into(),
            SqlParam::Text(s) => s.clone().into(),
            SqlParam::Blob(b) => b.clone().into(),
            SqlParam::Boolean(b) => (*b).into(),
        })
    }
}

/// Abstract SQL backend executor for host tests and worker DO runtime.
pub trait SqlBackend: Send + Sync {
    /// Run synchronous work under a rollback-capable savepoint. Runtime backends
    /// override this with the Durable Object storage transaction API.
    fn atomic<T, E>(&self, work: impl FnOnce() -> Result<T, E>) -> Result<Result<T, E>, String> {
        self.execute("SAVEPOINT sql_rows", &[])?;
        match work() {
            Ok(value) => {
                self.execute("RELEASE sql_rows", &[])?;
                Ok(Ok(value))
            }
            Err(error) => {
                // Preserve the operation's error even if cleanup also fails.
                let _ = self.execute("ROLLBACK TO sql_rows", &[]);
                let _ = self.execute("RELEASE sql_rows", &[]);
                Ok(Err(error))
            }
        }
    }

    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String>;
    /// `execute`, also returning the rows the statement read. Backends that
    /// cannot tell report zero.
    fn execute_with_reads(&self, sql: &str, params: &[SqlParam]) -> Result<(u64, u64), String> {
        Ok((self.execute(sql, params)?, 0))
    }
    #[cfg(not(target_arch = "wasm32"))]
    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String>;
    fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String>;
}

#[cfg(target_arch = "wasm32")]
#[path = "rows_sql/worker_backend.rs"]
mod worker_backend;
#[cfg(target_arch = "wasm32")]
pub use worker_backend::WorkerSqlBackend;

#[cfg(target_arch = "wasm32")]
impl SqlBackend for WorkerSqlBackend {
    fn atomic<T, E>(&self, work: impl FnOnce() -> Result<T, E>) -> Result<Result<T, E>, String> {
        self.transaction_sync(work)
    }
    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        let args = if params.is_empty() {
            None
        } else {
            Some(
                params
                    .iter()
                    .map(|p| p.to_storage_value())
                    .collect::<Result<_, _>>()?,
            )
        };
        let cursor = self.sql.exec(sql, args).map_err(|e| e.to_string())?;
        let (_, _, written) = consume_observed_cursor(
            || {
                cursor
                    .to_array::<serde::de::IgnoredAny>()
                    .map_err(|e| e.to_string())
            },
            || (cursor.rows_read() as u64, cursor.rows_written() as u64),
        )?;
        Ok(written)
    }

    fn execute_with_reads(&self, sql: &str, params: &[SqlParam]) -> Result<(u64, u64), String> {
        let args = if params.is_empty() {
            None
        } else {
            Some(
                params
                    .iter()
                    .map(|p| p.to_storage_value())
                    .collect::<Result<_, _>>()?,
            )
        };
        let cursor = self.sql.exec(sql, args).map_err(|e| e.to_string())?;
        let (_, read, written) = consume_observed_cursor(
            || {
                cursor
                    .to_array::<serde::de::IgnoredAny>()
                    .map_err(|e| e.to_string())
            },
            || (cursor.rows_read() as u64, cursor.rows_written() as u64),
        )?;
        Ok((written, read))
    }

    fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        let args = if params.is_empty() {
            None
        } else {
            Some(
                params
                    .iter()
                    .map(|p| p.to_storage_value())
                    .collect::<Result<_, _>>()?,
            )
        };
        let cursor = self.sql.exec(sql, args).map_err(|e| e.to_string())?;
        let (rows, read, _) = consume_observed_cursor(
            || cursor.to_array::<T>().map_err(|e| e.to_string()),
            || (cursor.rows_read() as u64, cursor.rows_written() as u64),
        )?;
        Ok((rows, read as usize))
    }
}

/// Observe final cursor costs even when decoding the consumed result fails.
#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) fn consume_observed_cursor<T>(
    materialize: impl FnOnce() -> Result<Vec<T>, String>,
    costs: impl FnOnce() -> (u64, u64),
) -> Result<(Vec<T>, u64, u64), String> {
    let rows = materialize();
    let (read, written) = costs();
    crate::do_rows::sql(read, written);
    Ok((rows?, read, written))
}

/// Materialize the cursor, then return the number of rows read for billing.
#[cfg(test)]
pub fn consume_metered_cursor<T>(
    materialize: impl FnOnce() -> Result<Vec<T>, String>,
    rows_read: impl FnOnce() -> usize,
) -> Result<(Vec<T>, usize), String> {
    let rows = materialize()?;
    let read = rows_read();
    Ok((rows, read))
}

/// In-memory host-side SQL mock backend for testing.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub struct MockSqlBackend {
    pub rows: Mutex<Vec<Vec<u8>>>,
    pub statement_log: Mutex<Vec<(String, Vec<SqlParam>)>>,
    pub fail_after_n_statements: Mutex<Option<usize>>,
    pub fail_matching_query: Mutex<Option<String>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl MockSqlBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl SqlBackend for MockSqlBackend {
    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        if let Some(ref needle) = *self.fail_matching_query.lock().unwrap() {
            if sql.contains(needle) {
                return Err(format!(
                    "mock query execution failure on matching statement `{sql}`"
                ));
            }
        }
        let mut log = self.statement_log.lock().unwrap();
        if let Some(limit) = *self.fail_after_n_statements.lock().unwrap() {
            if log.len() >= limit {
                return Err("mock query execution failure (simulated chunk failure)".to_string());
            }
        }
        log.push((sql.to_string(), params.to_vec()));
        if sql.starts_with("CREATE ") || matches!(sql, "BEGIN TRANSACTION" | "COMMIT" | "ROLLBACK")
        {
            Ok(0)
        } else {
            Ok(1)
        }
    }

    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
        if let Some(ref needle) = *self.fail_matching_query.lock().unwrap() {
            if sql.contains(needle) {
                return Err(format!(
                    "mock query execution failure on matching statement `{sql}`"
                ));
            }
        }
        self.statement_log
            .lock()
            .unwrap()
            .push((sql.to_string(), params.to_vec()));
        Ok(self.rows.lock().unwrap().clone())
    }

    fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        if let Some(ref needle) = *self.fail_matching_query.lock().unwrap() {
            if sql.contains(needle) {
                return Err(format!(
                    "mock query execution failure on matching statement `{sql}`"
                ));
            }
        }
        let raw = self.query_rows(sql, params)?;
        let count = raw.len();
        let mut rows = Vec::with_capacity(count);
        for r in &raw {
            if let Ok(val) = serde_json::from_slice::<T>(r) {
                rows.push(val);
            }
        }
        Ok((rows, count))
    }
}

/// The Counting Wrapper over the SQL interface constructed once per request.
/// Handlers only receive this handle.
#[derive(Clone)]
pub struct CountingSql<B: SqlBackend> {
    backend: Arc<B>,
    counters: RequestCounters,
}

impl<B: SqlBackend> CountingSql<B> {
    pub fn new(backend: Arc<B>, counters: RequestCounters) -> Self {
        Self { backend, counters }
    }

    pub fn counters(&self) -> &RequestCounters {
        &self.counters
    }

    /// Direct statement execution outside trait reports rows read/written.
    pub fn exec_direct(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        for param in params {
            if let SqlParam::Integer(value) = param {
                sql_i64(*value).map_err(|error| error.to_string())?;
            }
        }
        self.counters.phases.count_statement();
        let (affected, read) = self.backend.execute_with_reads(sql, params)?;
        self.counters
            .rows_written
            .fetch_add(affected, Ordering::SeqCst);
        self.counters
            .usage
            .statement_rows_read
            .fetch_add(read, Ordering::SeqCst);
        Ok(affected)
    }

    /// A usage-buffer write: metered, but outside the route's row counters.
    pub fn exec_usage(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        for param in params {
            if let SqlParam::Integer(value) = param {
                sql_i64(*value).map_err(|error| error.to_string())?;
            }
        }
        self.counters.phases.count_statement();
        let (affected, read) = self.backend.execute_with_reads(sql, params)?;
        let usage = &self.counters.usage;
        usage
            .bookkeeping_rows_written
            .fetch_add(affected, Ordering::SeqCst);
        usage
            .bookkeeping_rows_read
            .fetch_add(read, Ordering::SeqCst);
        Ok(affected)
    }

    /// A usage-buffer read: metered, but outside the route's row counters.
    pub fn query_usage<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Tracked<T>>, String> {
        self.counters.phases.count_statement();
        let (rows, count) = self.backend.query_typed::<T>(sql, params)?;
        self.counters
            .usage
            .bookkeeping_rows_read
            .fetch_add(count as u64, Ordering::SeqCst);
        Ok(rows
            .into_iter()
            .map(|row| Tracked::new(row, self.counters.create_token()))
            .collect())
    }

    pub fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Tracked<T>>, String> {
        self.counters.phases.count_statement();
        let (rows, count) = self.backend.query_typed::<T>(sql, params)?;
        self.counters
            .rows_read
            .fetch_add(count as u64, Ordering::SeqCst);

        let mut tracked = Vec::with_capacity(rows.len());
        for row in rows {
            let token = self.counters.create_token();
            tracked.push(Tracked::new(row, token));
        }
        Ok(tracked)
    }
}

// Direct SQL shares the same counting boundary as account-row effects.
impl<B: SqlBackend> SqlBackend for CountingSql<B> {
    fn atomic<T, E>(&self, work: impl FnOnce() -> Result<T, E>) -> Result<Result<T, E>, String> {
        self.backend.atomic(work)
    }
    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        self.exec_direct(sql, params)
    }
    #[cfg(not(target_arch = "wasm32"))]
    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
        self.counters.phases.count_statement();
        let rows = self.backend.query_rows(sql, params)?;
        self.counters
            .rows_read
            .fetch_add(rows.len() as u64, Ordering::SeqCst);
        let tracked = rows
            .into_iter()
            .map(|row| Tracked::new(row, self.counters.create_token()))
            .collect::<Vec<_>>();
        Ok(tracked.into_iter().map(Tracked::into_inner).collect())
    }
    fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        self.counters.phases.count_statement();
        let (rows, read) = self.backend.query_typed(sql, params)?;
        self.counters
            .rows_read
            .fetch_add(read as u64, Ordering::SeqCst);
        // The backend trait returns decoded facts, not account-row handles.
        // Track the physical materialization before transferring those values.
        let tracked = rows
            .into_iter()
            .map(|row| Tracked::new(row, self.counters.create_token()))
            .collect::<Vec<_>>();
        Ok((tracked.into_iter().map(Tracked::into_inner).collect(), read))
    }
}

// KV wiping is invoked only by the Wasm Durable Object implementation.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
#[path = "purge_rows.rs"]
pub mod purge_rows;

/// A device key and the roster pseudonym the control chain binds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RosterKeyBinding {
    pub pubkey: [u8; 32],
    pub device: [u8; 16],
}

/// The key bindings a verified chain projection establishes: every currently
/// authorised device key with the pseudonym the chain gave it.
pub fn chain_bindings(projection: &engram_core::control::RosterState) -> Vec<RosterKeyBinding> {
    projection
        .devices
        .iter()
        .map(|(pubkey, device)| RosterKeyBinding {
            pubkey: *pubkey,
            device: *device,
        })
        .collect()
}

pub(crate) const CONTROL_CHAIN_CAPACITY: usize = 4_096;
const WRAPPER_CLEANUP_PAGE: usize = 64;

fn chain_wrapper(body: engram_core::control::RecordBody) -> Option<[u8; 32]> {
    use engram_core::control::RecordBody;
    match body {
        RecordBody::Genesis {
            wrapper_locator, ..
        } => Some(wrapper_locator),
        RecordBody::KeyRotate {
            new_wrapper_locator,
            ..
        }
        | RecordBody::RecoveryRenew {
            new_wrapper_locator,
            ..
        } => Some(new_wrapper_locator),
        _ => None,
    }
}

#[derive(Deserialize)]
struct WrapperLocatorSql {
    #[serde(with = "serde_bytes")]
    locator: Vec<u8>,
}

/// Every stored control record in sequence order, decoded but not verified.
pub fn stored_control_chain<S: AccountRows>(
    rows: &S,
) -> R<Vec<engram_core::control::ControlRecord>> {
    let mut chain = Vec::new();
    let mut cursor = None;
    loop {
        let page = rows.chain_page(0, cursor.clone())?;
        for row in page.rows {
            chain.push(
                engram_core::control::record_from_bytes(&row.wire).ok_or_else(|| {
                    RowsError::InvalidInput("stored_control_record_malformed".into())
                })?,
            );
            if chain.len() > CONTROL_CHAIN_CAPACITY {
                return Err(RowsError::InvalidInput("control_chain_too_long".into()));
            }
        }
        match page.next {
            Some(next) if cursor.as_deref() == Some(next.as_str()) => {
                return Err(RowsError::InvalidInput(
                    "control_chain_cursor_stalled".into(),
                ));
            }
            Some(next) => cursor = Some(next),
            None => return Ok(chain),
        }
    }
}

/// The operator log line for a write refused at the account's storage safety
/// ceiling. It names every number the check compared, so an operator can see
/// it was this fixed `quota_bytes` ceiling that refused, and by how much.
pub fn storage_ceiling_log_line(
    account: &str,
    quota_bytes: u64,
    used_bytes: u64,
    requested_bytes: u64,
) -> String {
    format!(
        "{STORAGE_CEILING_EXCEEDED}: account={account} quota_bytes={quota_bytes} \
         used_bytes={used_bytes} requested_bytes={requested_bytes}"
    )
}

/// Log one line for a write refused at the account's storage safety ceiling.
pub fn log_storage_ceiling(account: &str, quota_bytes: u64, used_bytes: u64, requested_bytes: u64) {
    let line = storage_ceiling_log_line(account, quota_bytes, used_bytes, requested_bytes);
    #[cfg(target_arch = "wasm32")]
    worker::console_warn!("{line}");
    #[cfg(not(target_arch = "wasm32"))]
    eprintln!("{line}");
}
#[derive(Debug, Clone, Deserialize)]
struct V2JournalSqlRow {
    seq: i64,
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    kind: i64,
    #[serde(with = "serde_bytes")]
    body_hash: Vec<u8>,
}
#[derive(Debug, Clone, Deserialize)]
struct V2RegistersSqlRow {
    account_generation: i64,
    delete_episode_seq: i64,
    used_bytes: i64,
    wrapper_bytes: i64,
    v3_ready: i64,
    backup_wiping: i64,
    claimed_objects: u64,
    pending_claim_objects: u64,
    abandoned_kept_objects: u64,
    deleting_objects: u64,
    quota_bytes: i64,
    current_rank: i64,
    purging: i64,
    retention_keep_generations: i64,
    retention_keep_days: Option<i64>,
}

struct FenceRegisterSnapshot(Arc<Mutex<Option<(u64, V2RegistersSqlRow)>>>);
impl Drop for FenceRegisterSnapshot {
    fn drop(&mut self) {
        *self.0.lock().unwrap() = None;
    }
}

#[derive(Debug, Clone, Deserialize)]
struct IncarnationSqlRow {
    #[serde(with = "serde_bytes")]
    incarnation: Vec<u8>,
}
#[derive(Debug, Clone, Deserialize)]
struct V2CountSqlRow {
    count: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2PinSqlRow {
    #[serde(with = "serde_bytes")]
    pin_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
    created_at: i64,
    expires_at: i64,
}

fn decode_pin_row(row: &V2PinSqlRow) -> R<PinRow> {
    Ok(PinRow {
        pin_id: fixed(row.pin_id.clone(), "pin_id")?,
        device: fixed(row.device.clone(), "device")?,
        rank: row.rank as u64,
        created_at: row.created_at as u64,
        expires_at: row.expires_at as u64,
    })
}

fn cursor_blob<const N: usize>(cursor: Option<Cursor>) -> R<Option<[u8; N]>> {
    cursor
        .map(|value| {
            if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(RowsError::InvalidInput("cursor has wrong length".into()));
            }
            let mut bytes = [0u8; N];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                    .map_err(|_| RowsError::InvalidInput("cursor is not hexadecimal".into()))?;
            }
            Ok(bytes)
        })
        .transpose()
}

#[derive(Debug, Clone, Deserialize)]
struct V2RosterSqlRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2BoolSqlRow {
    value: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2WrapperSqlRow {
    #[serde(with = "serde_bytes")]
    locator: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire_b3: Vec<u8>,
    wire_len: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct ControlHeadSqlRow {
    #[serde(with = "serde_bytes")]
    control_head: Vec<u8>,
}

fn fixed<const N: usize>(value: Vec<u8>, field: &'static str) -> R<[u8; N]> {
    value
        .try_into()
        .map_err(|_| RowsError::InvalidInput(format!("{field} must be {N} bytes")))
}

#[derive(Default)]
pub struct SchemaReady {
    publish: std::sync::atomic::AtomicBool,
    v3_store: std::sync::atomic::AtomicBool,
}

impl SchemaReady {
    pub fn clear(&self) {
        self.publish.store(false, Ordering::Release);
        self.v3_store.store(false, Ordering::Release);
    }
}

/// SqlRows implementation of AccountRows trait holding CountingSql.
pub struct SqlRows<B: SqlBackend> {
    request_now: u64,
    product_meters: bool,
    product_test_clock: bool,
    counting: CountingSql<B>,
    usage_meta_write: Arc<Mutex<usage_rows::MetaWrite>>,
    schema_ready: Arc<SchemaReady>,
    fence_registers: Arc<Mutex<Option<(u64, V2RegistersSqlRow)>>>,
    wrapper_refund_mismatch: Mutex<Option<WrapperRefundMismatch>>,
}

pub struct WrapperRefundMismatch {
    pub retired_bytes: u64,
    pub used_bytes: u64,
    pub wrapper_bytes: u64,
}

/// Which kind of removal an account is in the middle of.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccountRemoval {
    pub backup_wiping: bool,
    pub purging: bool,
}

/// One register snapshot shared by the numeric counts and detailed v3 state.
/// Sharing avoids a second register read just for the numeric counts.
pub struct AccountStateRegisters {
    pub v3_ready: bool,
    pub halted: bool,
    pub registers: Option<engram_core::cloud::v3::store::Registers>,
    /// When a repeat backup wipe's late-upload drain makes v3 ready again;
    /// `None` outside a drain. Read from the same register row.
    pub backup_wipe_draining_until: Option<u64>,
}

impl AccountStateRegisters {
    pub fn counts(&self) -> serde_json::Value {
        let empty = Default::default();
        let r = if self.v3_ready {
            self.registers.as_ref()
        } else {
            Some(&empty)
        };
        // Corrupt derived counts are unavailable, not zero. Keep the state
        // reply readable so its v3 projection can report the register anomaly.
        let live = r
            .and_then(|r| r.live_bytes().ok().zip(r.live_objects().ok()))
            .map(|(bytes, objects)| serde_json::json!({"objects": objects, "bytes": bytes}));
        serde_json::json!({
            "pending_deletion": r.map(|r| r.deleting_objects),
            "object_states": {
                "Claimed": {"objects": r.map(|r| r.pending_claim_objects), "bytes": r.map(|r| r.pending_claim_bytes)},
                "Live": live,
                "DeletePending": {"objects": r.map(|r| r.deleting_objects), "bytes": r.map(|r| r.deleting_bytes)},
            },
            "refunded_uploads": {"objects": 0, "bytes": 0},
            "migration_pending_count": 0,
        })
    }
}

impl<B: SqlBackend> SqlRows<B> {
    pub fn read_account_state(&self) -> R<AccountStateRegisters> {
        #[derive(Deserialize)]
        struct Row {
            v3_ready: u64,
            halted: u64,
            payload: String,
            drain: Option<String>,
        }
        let found = self
            .counting
            .query_typed::<Row>(ACCOUNT_STATE_COUNTS_SQL, &[])
            .map_err(RowsError::Storage)?;
        let row = found
            .first()
            .ok_or_else(|| RowsError::Storage("v3_registers_missing".into()))?;
        Ok(AccountStateRegisters {
            v3_ready: row.v3_ready != 0,
            halted: row.halted != 0,
            registers: serde_json::from_str(&row.payload).ok(),
            backup_wipe_draining_until: row
                .drain
                .as_deref()
                .and_then(|drain| serde_json::from_str::<serde_json::Value>(drain).ok())
                .and_then(|drain| drain["until"].as_u64()),
        })
    }

    pub fn new(counting: CountingSql<B>) -> Self {
        Self {
            counting,
            usage_meta_write: Arc::default(),
            request_now: 0,
            product_meters: false,
            product_test_clock: false,
            schema_ready: Arc::default(),
            fence_registers: Arc::new(Mutex::new(None)),
            wrapper_refund_mismatch: Mutex::new(None),
        }
    }

    /// Create this family's tables only when it is used, so unrelated account
    /// routes do not pay its schema-write cost.
    /// Record the account id the first time a request names it. The alarm has
    /// no request path, and R2 keys are prefixed with the account.
    pub fn record_account_identity(&self, account_hex: &str) -> R<()> {
        self.counting
            .exec_direct(
                "CREATE TABLE IF NOT EXISTS v2_account_identity (id INTEGER PRIMARY KEY CHECK(id = 1), account TEXT NOT NULL)",
                &[],
            )
            .map_err(RowsError::Storage)?;
        self.counting
            .exec_direct(
                "INSERT OR IGNORE INTO v2_account_identity(id,account) VALUES (1,?)",
                &[SqlParam::Text(account_hex.to_ascii_lowercase())],
            )
            .map_err(RowsError::Storage)?;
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
            .map_err(RowsError::Storage)?;
        Ok(self
            .counting
            .query_typed::<Row>("SELECT account FROM v2_account_identity WHERE id=1", &[])
            .map_err(RowsError::Storage)?
            .first()
            .map(|row| row.account.clone()))
    }

    pub fn with_schema_state(mut self, ready: Arc<SchemaReady>) -> Self {
        self.schema_ready = ready;
        self
    }

    pub(crate) fn v3_store_schema_ready(&self) -> bool {
        self.schema_ready.v3_store.load(Ordering::Acquire)
    }

    pub fn confirm_v3_store_schema_ready(&self) {
        self.schema_ready.v3_store.store(true, Ordering::Release);
    }

    pub fn with_request_time(mut self, now: u64) -> Self {
        self.request_now = now;
        self
    }

    pub fn with_product_meters(mut self, enabled: bool, test_clock: bool) -> Self {
        self.product_meters = enabled;
        self.product_test_clock = test_clock;
        self
    }

    /// The instant product meters book usage at. Host builds (the row tests)
    /// use the supplied request time, and so does the Worker when the
    /// `TEST_ROW_COUNTERS` binding is set and the request carries the
    /// `TEST_CLOCK_HEADER` test clock. Otherwise it reads the wall clock now.
    /// Callers invoke it inside the synchronous counting transaction, after
    /// any R2 await, so the instant is taken when the change commits rather
    /// than when the request began, which may be long before.
    pub(crate) fn product_now(&self) -> u64 {
        if cfg!(not(target_arch = "wasm32")) || self.product_test_clock {
            self.request_now
        } else {
            wall_clock_ms()
        }
    }

    pub(crate) fn logical_changes(&self) -> R<u64> {
        // rows_written measures the billed execution footprint in Workers;
        // changes() is the logical table-row count needed for maintained-fact deltas.
        let rows = self
            .counting
            .query_usage::<V2CountSqlRow>("SELECT changes() AS count", &[])
            .map_err(RowsError::Storage)?;
        let count = rows
            .first()
            .and_then(|row| row.count)
            .ok_or_else(|| RowsError::Storage("sql_changes_missing".into()))?;
        u64::try_from(count).map_err(|_| RowsError::Storage("negative_sql_changes".into()))
    }

    pub(crate) fn write_values(
        &self,
        prefix: &str,
        values: &[Vec<SqlParam>],
        suffix: &str,
        usage: bool,
    ) -> R<u64> {
        let Some(first) = values.first() else {
            return Ok(0);
        };
        let columns = first.len();
        if columns == 0
            || columns > SQL_BIND_PARAM_CAP
            || values.iter().any(|row| row.len() != columns)
        {
            return Err(RowsError::InvalidInput("invalid_sql_batch_shape".into()));
        }
        let mut affected = 0;
        for chunk in values.chunks(SQL_BIND_PARAM_CAP / columns) {
            let sql = format!(
                "{prefix} {} {suffix}",
                vec![format!("({})", vec!["?"; columns].join(",")); chunk.len()].join(",")
            );
            let params = chunk.iter().flatten().cloned().collect::<Vec<_>>();
            let written = if usage {
                self.counting.exec_usage(&sql, &params)
            } else {
                self.counting.exec_direct(&sql, &params)
            }
            .map_err(RowsError::Storage)?;
            affected += if usage {
                self.logical_changes()?
            } else {
                written
            };
        }
        Ok(affected)
    }

    pub fn earliest_alarm_deadline(&self) -> R<Option<u64>> {
        const ANY_KEY: [i64; 9] = [
            usage_rows::USAGE_DRAIN_TASK,
            usage_rows::HELD_SEAL_TASK,
            task_kinds::RETENTION,
            task_kinds::SWEEP,
            task_kinds::PUBLISH_EXPIRY,
            task_kinds::RESOLUTION,
            task_kinds::SESSION_BATCH_EXPIRY,
            task_kinds::SESSION_INDEX_EXPIRY,
            task_kinds::BACKUP_WIPE_DRAIN,
        ];
        const EMPTY_KEY: [i64; 5] = [
            task_kinds::PIN_SWEEP,
            task_kinds::RETIRED_STREAM_CLEANUP,
            task_kinds::RETIRED_AGENT_SYNC_CLEANUP,
            task_kinds::CREDIT_EXPIRY,
            task_kinds::BACKUP_STARTED,
        ];
        #[derive(Deserialize)]
        struct Task {
            kind: i64,
            task_key: String,
            deadline: i64,
        }

        // Check just the first deadline rather than filtering as we walk the
        // global deadline index. Older accounts can have a long prefix of
        // per-publication tasks for executors that no longer exist.
        let head = self
            .counting
            .query_typed::<Task>(
                "SELECT kind,task_key,deadline FROM v2_tasks INDEXED BY v2_tasks_deadline WHERE deadline<? ORDER BY deadline LIMIT 1",
                &[MAX_SQL_INTEGER.into()],
            )
            .map_err(RowsError::Storage)?;
        let Some(head) = head.first() else {
            return Ok(None);
        };
        let deadline = if ANY_KEY.contains(&head.kind)
            || (head.task_key.is_empty() && EMPTY_KEY.contains(&head.kind))
        {
            Some(head.deadline)
        } else {
            // Seek once per eligible kind, using the deadline index within a
            // kind or the primary key for executors that take only the empty key.
            let args = std::iter::once(MAX_SQL_INTEGER)
                .chain(ANY_KEY)
                .chain(EMPTY_KEY)
                .map(SqlParam::Integer)
                .collect::<Vec<_>>();
            self.counting
                .query_typed::<V2CountSqlRow>(
                    "WITH any_key(kind) AS (VALUES (?2),(?3),(?4),(?5),(?6),(?7),(?8),(?9),(?10)),
                          empty_key(kind) AS (VALUES (?11),(?12),(?13),(?14),(?15))
                     SELECT MIN(deadline) AS count FROM (
                         SELECT (SELECT MIN(deadline) FROM v2_tasks INDEXED BY v2_tasks_due
                                 WHERE kind=any_key.kind AND deadline<?1) AS deadline FROM any_key
                         UNION ALL
                         SELECT (SELECT deadline FROM v2_tasks
                                 WHERE kind=empty_key.kind AND task_key='' AND deadline<?1) FROM empty_key
                     )",
                    &args,
                )
                .map_err(RowsError::Storage)?
                .first()
                .and_then(|row| row.count)
        };
        deadline
            .map(|deadline| {
                u64::try_from(deadline)
                    .map_err(|_| RowsError::Storage("negative alarm deadline".into()))
            })
            .transpose()
    }

    pub fn atomic<T>(&self, work: impl FnOnce() -> R<T>) -> R<T> {
        let result = self.with_usage_meta_transaction(work, |error| error);
        if result.is_err() {
            self.invalidate_schema_state();
        }
        result
    }

    pub fn counting(&self) -> &CountingSql<B> {
        &self.counting
    }

    /// Read the wipe flag with the account-existence check already needed at
    /// request entry. Missing columns occur only before the one-time upgrade.
    pub fn account_wipe_state(&self) -> R<Option<bool>> {
        Ok(self.account_removal()?.map(|removal| removal.backup_wiping))
    }

    /// Both removal flags in one row read. `None` means there is no account.
    pub fn account_removal(&self) -> R<Option<AccountRemoval>> {
        #[derive(Deserialize)]
        struct State {
            backup_wiping: i64,
            purging: i64,
        }
        match self.counting.query_typed::<State>(
            "SELECT backup_wiping,purging FROM v2_registers WHERE id=1",
            &[],
        ) {
            Ok(rows) => Ok(rows.first().map(|r| AccountRemoval {
                backup_wiping: r.backup_wiping != 0,
                purging: r.purging != 0,
            })),
            Err(error) if error.contains("no such table: v2_registers") => Ok(None),
            Err(error) if error.contains("no such column: backup_wiping") => self
                .account_exists()
                .map(|exists| exists.then(AccountRemoval::default)),
            Err(error) => Err(RowsError::Storage(error)),
        }
    }

    /// Read all the SQL facts needed to fence final request bookkeeping.
    /// A vanished account, an in-progress wipe or purge, or a zero incarnation
    /// must not acquire new metering state.
    pub(super) fn active_request_incarnation(&self) -> R<Option<[u8; 16]>> {
        #[derive(Deserialize)]
        struct Snapshot {
            #[serde(with = "serde_bytes")]
            control_head: Vec<u8>,
            #[serde(with = "serde_bytes")]
            incarnation: Vec<u8>,
        }
        let sql = "SELECT c.control_head, COALESCE(i.incarnation, zeroblob(16)) AS incarnation \
                   FROM v2_registers r JOIN v2_control_meta c ON c.id=r.id \
                   LEFT JOIN v2_account_incarnation i ON i.id=r.id \
                   WHERE r.id=1 AND r.backup_wiping=0 AND r.purging=0";
        #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
        let before = crate::v3::store::read_count(self);
        let result = self.counting.query_typed::<Snapshot>(sql, &[]);
        #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
        crate::v3::store::note_reads(self, sql, before);
        let rows = match result {
            Ok(rows) => rows,
            Err(error)
                if error.contains("no such table: v2_registers")
                    || error.contains("no such table: v2_control_meta") =>
            {
                return Ok(None);
            }
            Err(error) => return Err(RowsError::Storage(error)),
        };
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        if fixed::<32>(row.control_head.clone(), "control_head")? == [0; 32] {
            return Ok(None);
        }
        let incarnation = fixed(row.incarnation.clone(), "incarnation")?;
        Ok((incarnation != [0; 16]).then_some(incarnation))
    }

    pub(super) fn prune_nonces(&self, now: u64) -> R<()> {
        self.counting.exec_direct(
            &format!("DELETE FROM v2_nonces WHERE rowid IN (SELECT rowid FROM v2_nonces INDEXED BY v2_nonces_expiry WHERE seen_at<? ORDER BY seen_at LIMIT {PAGE_CAP})"),
            &[SqlParam::Integer(sql_i64(nonce_expiry_cutoff(now))?)],
        ).map_err(RowsError::Storage)?;
        Ok(())
    }

    pub(super) fn oldest_nonce_seen_at(&self) -> R<Option<u64>> {
        #[derive(Deserialize)]
        struct NonceTime {
            seen_at: u64,
        }
        let sql =
            "SELECT seen_at FROM v2_nonces INDEXED BY v2_nonces_expiry ORDER BY seen_at LIMIT 1";
        #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
        let before = crate::v3::store::read_count(self);
        let result = self.counting.query_typed::<NonceTime>(sql, &[]);
        #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
        crate::v3::store::note_reads(self, sql, before);
        Ok(result
            .map_err(RowsError::Storage)?
            .first()
            .map(|row| row.seen_at))
    }

    fn register_row(&self) -> R<Option<V2RegistersSqlRow>> {
        self.counting.query_typed::<V2RegistersSqlRow>(
            "SELECT used_bytes,wrapper_bytes,v3_ready,backup_wiping,claimed_objects,pending_claim_objects,abandoned_kept_objects,deleting_objects,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,retention_keep_days FROM v2_registers WHERE id=1",&[])
            .map(|rows|rows.into_iter().next().map(Tracked::into_inner)).map_err(RowsError::Storage)
    }

    /// The fresh transaction fence also supplies the next register read. The
    /// snapshot exists only during synchronous work, never across an await,
    /// and any intervening counted write invalidates it.
    pub fn with_backup_wipe_fence<T>(&mut self, work: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        let row = match self.register_row() {
            Ok(row) => row,
            Err(RowsError::Storage(error)) if error.contains("no such table: v2_registers") => None,
            Err(RowsError::Storage(error)) if error.contains("no such column") => {
                if self.account_wipe_state()? == Some(true) {
                    return Err(RowsError::Conflict("backup_wipe_in_progress".into()));
                }
                None
            }
            Err(error) => return Err(error),
        };
        if row.as_ref().is_some_and(|r| r.backup_wiping != 0) {
            return Err(RowsError::Conflict("backup_wipe_in_progress".into()));
        }
        *self.fence_registers.lock().unwrap() = row.map(|r| {
            (
                self.counting.counters.rows_written.load(Ordering::SeqCst),
                r,
            )
        });
        let _snapshot = FenceRegisterSnapshot(Arc::clone(&self.fence_registers));
        work(self)
    }

    pub fn fork(&self) -> Self {
        Self {
            request_now: self.request_now,
            product_meters: self.product_meters,
            product_test_clock: self.product_test_clock,
            usage_meta_write: Arc::clone(&self.usage_meta_write),
            fence_registers: Arc::new(Mutex::new(None)),
            wrapper_refund_mismatch: Mutex::new(None),
            // Forks can be rolled back by an outer storage transaction; do not
            // publish their schema-readiness guesses to the parent instance.
            schema_ready: Arc::new(SchemaReady {
                publish: self.schema_ready.publish.load(Ordering::Acquire).into(),
                v3_store: self.v3_store_schema_ready().into(),
            }),
            counting: CountingSql::new(
                Arc::clone(&self.counting.backend),
                self.counting.counters.clone(),
            ),
        }
    }

    /// Keep once-per-instance work separate from the request's row counters.
    pub fn with_separate_counters(&self) -> Self {
        let mut rows = self.fork();
        rows.counting.counters = RequestCounters::new(Arc::clone(&self.counting.counters.gauge));
        rows
    }

    /// The roster pseudonym the control chain binds to `pubkey`, if that
    /// pseudonym is on the roster now.
    ///
    /// This is the Worker's only way to identify a device from its key. A
    /// pseudonym is NOT a function of the key: genesis and ROSTER_ADD happen to
    /// use `sync::device_pseudonym(pubkey)`, but RECOVERY_RESET binds a
    /// pseudonym derived from the recovery seed, and ROSTER_REKEY carries a
    /// device's pseudonym over to its new key. Deriving the pseudonym from the
    /// key would refuse every recovered or rekeyed device, and would admit a key
    /// whose derived pseudonym happens to be on the roster but which the chain
    /// never bound (a ROSTER_ADD may name any pseudonym).
    pub fn bound_device(&self, pubkey: &[u8; 32]) -> R<Option<[u8; 16]>> {
        let rows = self
            .counting
            .query_typed::<V2RosterSqlRow>(
                "SELECT k.device AS device FROM v2_roster_keys k JOIN v2_roster r ON r.device = k.device WHERE k.pubkey = ?",
                &[SqlParam::Blob(pubkey.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| fixed(row.device.clone(), "bound device"))
            .transpose()
    }

    /// `bound_device`, first filling in missing bindings from the stored chain
    /// when the lookup misses and some roster pseudonym has no key recorded.
    ///
    /// Accounts created before bindings were stored have roster rows and no
    /// binding rows; the first identity check that misses on such an account
    /// rebuilds the bindings from a fold of its stored chain. Key replacement
    /// and its marker use one rollback-capable storage transaction. Once every
    /// roster pseudonym has a binding, a miss costs one count query and no fold.
    pub fn resolve_bound_device(&self, pubkey: &[u8; 32]) -> R<Option<[u8; 16]>> {
        if let Some(device) = self.bound_device(pubkey)? {
            return Ok(Some(device));
        }
        if self.backfill_roster_bindings()? {
            return self.bound_device(pubkey);
        }
        Ok(None)
    }

    /// Rebuild the key bindings from the stored chain when any roster
    /// pseudonym lacks one. Returns whether it rebuilt them.
    fn unbound_roster_count(&self) -> R<i64> {
        let rows = self.counting.query_typed::<V2CountSqlRow>("SELECT COUNT(*) AS count FROM v2_roster r WHERE NOT EXISTS (SELECT 1 FROM v2_roster_keys k WHERE k.device=r.device)",&[]).map_err(RowsError::Storage)?;
        Ok(rows.first().and_then(|row| row.count).unwrap_or(0))
    }

    pub fn backfill_roster_bindings(&self) -> R<bool> {
        let unbound = self.unbound_roster_count()?;
        if unbound == 0 {
            return Ok(false);
        }
        let head = self.control_head()?;
        let previous = self
            .counting
            .query_typed::<RosterBackfillSqlRow>(
                "SELECT control_head,missing_count FROM v2_roster_backfill_meta WHERE id=1",
                &[],
            )
            .map_err(RowsError::Storage)?;
        // Losing previously recorded keys must rebuild even when the control head did not change.
        if previous
            .first()
            .is_some_and(|row| row.control_head == head && row.missing_count == unbound)
        {
            return Ok(false);
        }
        let chain = stored_control_chain(self)?;
        if chain.is_empty() {
            return Ok(false);
        }
        let projection = engram_core::control::verify_chain(&chain)
            .map_err(|_| RowsError::InvalidInput("stored_control_chain_invalid".into()))?;
        self.atomic(|| {
            self.replace_roster_bindings(&chain_bindings(&projection))?;
            let remaining = self.unbound_roster_count()?;
            self.counting.exec_direct("INSERT OR REPLACE INTO v2_roster_backfill_meta(id,control_head,missing_count) VALUES(1,?,?)",&[SqlParam::Blob(head.to_vec()),SqlParam::Integer(remaining)]).map_err(RowsError::Storage)?;
            Ok(())
        })?;
        Ok(true)
    }

    pub fn replace_roster_bindings(&self, bindings: &[RosterKeyBinding]) -> R<()> {
        // A canonical chain projection replaces every binding so revoked keys cannot survive.
        self.atomic(|| {
            self.counting
                .exec_direct("DELETE FROM v2_roster_keys", &[])
                .map_err(RowsError::Storage)?;
            let values = bindings
                .iter()
                .map(|binding| {
                    vec![
                        SqlParam::Blob(binding.device.to_vec()),
                        SqlParam::Blob(binding.pubkey.to_vec()),
                    ]
                })
                .collect::<Vec<_>>();
            self.write_values(
                "INSERT INTO v2_roster_keys(device,pubkey) VALUES",
                &values,
                "",
                false,
            )?;
            Ok(())
        })
    }

    /// Track the latest receipt expiration in one row keyed by a fixed ID,
    /// separately from claims whose expiry remains after they become live.
    pub fn record_receipt_deadline(&self, expires_at: u64) -> R<()> {
        self.atomic(|| {
        self.ensure_receipt_schema()?;
        self.counting.exec_direct("INSERT INTO v2_receipt_deadline(id,expires_at) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET expires_at=MAX(expires_at,excluded.expires_at)", &[SqlParam::Integer(sql_i64(expires_at)?)]).map_err(RowsError::Storage)?;
        Ok(())
        })
    }

    fn ensure_receipt_schema(&self) -> R<()> {
        self.counting.exec_direct("CREATE TABLE IF NOT EXISTS v2_receipt_deadline (id INTEGER PRIMARY KEY CHECK(id=1), expires_at INTEGER NOT NULL)", &[]).map_err(RowsError::Storage)?;
        Ok(())
    }

    /// Check for an applied control-chain genesis without creating tables or data rows.
    pub fn account_exists(&self) -> R<bool> {
        match self.control_head() {
            Ok(head) => Ok(head != [0; 32]),
            Err(RowsError::Storage(error)) if error.contains("no such table: v2_control_meta") => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Create tables for account-initialization validation without seeding data rows.
    /// Migrations and metering wait until a signed genesis record has been applied.
    pub fn prepare_unenrolled_schema(&self) -> R<()> {
        self.atomic(|| self.ensure_publish_schema())?;
        self.schema_ready.publish.store(true, Ordering::Release);
        Ok(())
    }

    /// Initialize shared account bookkeeping only after account creation succeeds.
    pub fn finish_genesis_schema(&self) -> R<()> {
        self.invalidate_schema_state();
        self.prepare_publish_schema()
    }

    pub fn invalidate_schema_state(&self) {
        self.schema_ready.publish.store(false, Ordering::Release);
    }

    pub fn prepare_publish_schema(&self) -> R<()> {
        if self.schema_ready.publish.load(Ordering::Acquire) {
            return Ok(());
        }
        self.atomic(|| {
            self.ensure_publish_schema()?;
            self.counting
                .exec_direct(
                    "CREATE INDEX IF NOT EXISTS v2_tasks_due ON v2_tasks(kind,deadline)",
                    &[],
                )
                .map_err(RowsError::Storage)?;
            self.counting
                .exec_direct(
                    "CREATE INDEX IF NOT EXISTS v2_tasks_deadline ON v2_tasks(deadline)",
                    &[],
                )
                .map_err(RowsError::Storage)?;
            Ok(())
        })?;
        self.schema_ready.publish.store(true, Ordering::Release);
        Ok(())
    }

    fn ensure_publish_schema(&self) -> R<()> {
        const SCHEMA: &[&str] = &[
            "CREATE TABLE IF NOT EXISTS v2_journal (device BLOB NOT NULL, seq INTEGER NOT NULL, object_id BLOB NOT NULL, kind INTEGER NOT NULL, body_hash BLOB NOT NULL, PRIMARY KEY(device, seq))",
            "CREATE TABLE IF NOT EXISTS v2_tasks (kind INTEGER NOT NULL, task_key TEXT NOT NULL, cursor TEXT, deadline INTEGER NOT NULL, PRIMARY KEY(kind, task_key))",
            "CREATE TABLE IF NOT EXISTS v2_registers (id INTEGER PRIMARY KEY CHECK(id = 1), used_bytes INTEGER NOT NULL, quota_bytes INTEGER NOT NULL, current_rank INTEGER NOT NULL, account_generation INTEGER NOT NULL, delete_episode_seq INTEGER NOT NULL, purging INTEGER NOT NULL, retention_keep_generations INTEGER NOT NULL, retention_keep_days INTEGER, stream_bytes INTEGER NOT NULL DEFAULT 0, wrapper_bytes INTEGER NOT NULL DEFAULT 0, v3_ready INTEGER NOT NULL DEFAULT 0, backup_wiping INTEGER NOT NULL DEFAULT 0, backup_wipe_progress TEXT, unspent_allotment INTEGER NOT NULL DEFAULT 0, claimed_bytes INTEGER NOT NULL DEFAULT 0, claimed_objects INTEGER NOT NULL DEFAULT 0, pending_claim_bytes INTEGER NOT NULL DEFAULT 0, pending_claim_objects INTEGER NOT NULL DEFAULT 0, abandoned_kept_bytes INTEGER NOT NULL DEFAULT 0, abandoned_kept_objects INTEGER NOT NULL DEFAULT 0, deleting_bytes INTEGER NOT NULL DEFAULT 0, deleting_objects INTEGER NOT NULL DEFAULT 0, uploaded_bytes INTEGER NOT NULL DEFAULT 0, unknown_bytes INTEGER NOT NULL DEFAULT 0 CHECK(unknown_bytes=0), unknown_objects INTEGER NOT NULL DEFAULT 0 CHECK(unknown_objects=0), open_claim_count INTEGER NOT NULL DEFAULT 0, in_flight_deletion_count INTEGER NOT NULL DEFAULT 0, event_seq INTEGER NOT NULL DEFAULT 0, watermark INTEGER NOT NULL DEFAULT 0, halted INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS v2_pins (pin_id BLOB PRIMARY KEY, device BLOB NOT NULL, rank INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, scope BLOB NOT NULL DEFAULT x'')",
            "CREATE INDEX IF NOT EXISTS v2_pins_generation ON v2_pins(device, rank, pin_id)",
            // Pins by expiry: the expired-pin sweep's page, its re-arm (the
            // earliest expiry) and the `/state` count of lapsed pins.
            "CREATE INDEX IF NOT EXISTS v2_pins_expiry ON v2_pins(expires_at, pin_id)",
            "CREATE TABLE IF NOT EXISTS v2_nonces (nonce BLOB PRIMARY KEY, seen_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_nonces_expiry ON v2_nonces(seen_at)",
            "CREATE TABLE IF NOT EXISTS v2_rates (rate_key TEXT NOT NULL, timestamp INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_rates_key_time ON v2_rates(rate_key, timestamp)",
            "CREATE INDEX IF NOT EXISTS v2_rates_expiry ON v2_rates(timestamp)",
            "CREATE TABLE IF NOT EXISTS v2_control_meta (id INTEGER PRIMARY KEY CHECK(id = 1), control_head BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_account_incarnation (id INTEGER PRIMARY KEY CHECK(id = 1), incarnation BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_wrappers (locator BLOB PRIMARY KEY, wire_b3 BLOB NOT NULL, wire_len INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_wrapper_deletes (locator BLOB PRIMARY KEY, rotation_seq INTEGER)",
            "CREATE INDEX IF NOT EXISTS v2_wrapper_deletes_rotation ON v2_wrapper_deletes(rotation_seq,locator)",
            "CREATE TABLE IF NOT EXISTS v2_wrapper_backfill (id INTEGER PRIMARY KEY CHECK(id=1), next_seq INTEGER NOT NULL, current_locator BLOB)",
            "CREATE INDEX IF NOT EXISTS v2_wrapper_backfill_incomplete ON v2_wrapper_backfill(next_seq) WHERE next_seq>0",
            "CREATE TABLE IF NOT EXISTS v2_control_chain (seq INTEGER PRIMARY KEY, wire BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_roster (device BLOB PRIMARY KEY)",
            DEVICE_NAMES_SCHEMA,
            // Which device key the control chain binds to each roster
            // pseudonym. See `SqlRows::bound_device`.
            "CREATE TABLE IF NOT EXISTS v2_roster_backfill_meta (id INTEGER PRIMARY KEY CHECK(id=1), control_head BLOB NOT NULL, missing_count INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_roster_keys (device BLOB PRIMARY KEY, pubkey BLOB NOT NULL UNIQUE)",
            control_reader::SCHEMA,
            backup_account_key_rows::SCHEMA,
            "CREATE TABLE IF NOT EXISTS v2_session_meta (id INTEGER PRIMARY KEY CHECK(id = 1), reseed_unacked INTEGER NOT NULL)",
            // The devices that must still confirm the latest reseed. The
            // `reseed_unacked` flag above is kept equal to "this table is
            // non-empty" by the one effect that writes either.
            "CREATE TABLE IF NOT EXISTS v2_reseed_pending (device BLOB PRIMARY KEY)",
        ];
        for statement in SCHEMA {
            self.counting
                .exec_direct(statement, &[])
                .map_err(RowsError::Storage)?;
        }
        self.ensure_v3_columns()?;
        for sql in [
            "CREATE INDEX IF NOT EXISTS v2_pins_v3_expiry ON v2_pins(expires_at,pin_id) WHERE length(scope)>0",
            "CREATE INDEX IF NOT EXISTS v2_pins_v3_generation ON v2_pins(device,rank,expires_at) WHERE length(scope)>0",
        ] {
            self.counting.exec_direct(sql, &[]).map_err(RowsError::Storage)?;
        }
        // The usage buffer's schema is metering bookkeeping: metered, but
        // kept out of the per-route row budgets like the buffer's other rows.
        for statement in usage_rows::USAGE_SCHEMA {
            self.counting
                .exec_usage(statement, &[])
                .map_err(RowsError::Storage)?;
        }
        Ok(())
    }

    // Upgrade kept registers and pins without replacing their existing rows.
    // Existing accounts stay unready until BackupWipe clears the old backup data.
    fn ensure_v3_columns(&self) -> R<()> {
        #[derive(Deserialize)]
        struct Column {
            name: String,
        }
        for (table, definitions) in [
            (
                "v2_registers",
                &[
                    // Retired charge column kept at zero after cleanup:
                    // dropping it would rebuild every account's register row.
                    // Ordinary queries no longer read or write this column.
                    "stream_bytes INTEGER NOT NULL DEFAULT 0",
                    "wrapper_bytes INTEGER NOT NULL DEFAULT 0",
                    "v3_ready INTEGER NOT NULL DEFAULT 0",
                    "backup_wiping INTEGER NOT NULL DEFAULT 0",
                    "backup_wipe_progress TEXT",
                    "unspent_allotment INTEGER NOT NULL DEFAULT 0",
                    "claimed_bytes INTEGER NOT NULL DEFAULT 0",
                    "claimed_objects INTEGER NOT NULL DEFAULT 0",
                    "pending_claim_bytes INTEGER NOT NULL DEFAULT 0",
                    "pending_claim_objects INTEGER NOT NULL DEFAULT 0",
                    "abandoned_kept_bytes INTEGER NOT NULL DEFAULT 0",
                    "abandoned_kept_objects INTEGER NOT NULL DEFAULT 0",
                    "deleting_bytes INTEGER NOT NULL DEFAULT 0",
                    "deleting_objects INTEGER NOT NULL DEFAULT 0",
                    "uploaded_bytes INTEGER NOT NULL DEFAULT 0",
                    "unknown_bytes INTEGER NOT NULL DEFAULT 0 CHECK(unknown_bytes=0)",
                    "unknown_objects INTEGER NOT NULL DEFAULT 0 CHECK(unknown_objects=0)",
                    "open_claim_count INTEGER NOT NULL DEFAULT 0",
                    "in_flight_deletion_count INTEGER NOT NULL DEFAULT 0",
                    "event_seq INTEGER NOT NULL DEFAULT 0",
                    "watermark INTEGER NOT NULL DEFAULT 0",
                    "halted INTEGER NOT NULL DEFAULT 0",
                ][..],
            ),
            ("v2_pins", &["scope BLOB NOT NULL DEFAULT x''"][..]),
        ] {
            let names = definitions
                .iter()
                .map(|definition| definition.split_whitespace().next().unwrap())
                .collect::<Vec<_>>()
                .join(",");
            // Resolving the columns without materializing rows avoids charging
            // schema reads on the first request after each object restart.
            match self.counting.query_typed::<serde_json::Value>(
                &format!("SELECT {names} FROM {table} LIMIT 0"),
                &[],
            ) {
                Ok(_) => continue,
                Err(error) if error.contains("no such column") => {}
                Err(error) => return Err(RowsError::Storage(error)),
            }
            let columns = self
                .counting
                .query_typed::<Column>(
                    &format!("SELECT name FROM pragma_table_info('{table}') LIMIT 256"),
                    &[],
                )
                .map_err(RowsError::Storage)?;
            for definition in definitions {
                let name = definition.split_whitespace().next().unwrap();
                if !columns.iter().any(|column| column.name == name) {
                    self.counting
                        .exec_direct(&format!("ALTER TABLE {table} ADD COLUMN {definition}"), &[])
                        .map_err(RowsError::Storage)?;
                }
            }
        }
        Ok(())
    }

    fn apply_account_effect(&self, effect: &Effect) -> R<()> {
        #[cfg(target_arch = "wasm32")]
        if crate::v3::retention::lifecycle_effect(self, effect)? {
            return Ok(());
        }
        #[cfg(not(target_arch = "wasm32"))]
        if matches!(
            effect,
            Effect::SetFloorRelease { .. } | Effect::RetentionWake(_)
        ) {
            return Err(RowsError::Unimplemented("v3_retention_requires_worker"));
        }
        if let Effect::AccountStateAttempt(_) = effect {
            self.counting.exec_direct("CREATE TABLE IF NOT EXISTS v2_account_state (id INTEGER PRIMARY KEY CHECK(id=1), attempt_hour INTEGER NOT NULL)", &[]).map_err(RowsError::Storage)?;
        }
        if let Effect::UpdateRegisters(row) = effect {
            self.counting
                .exec_direct(
                    "INSERT OR REPLACE INTO v2_account_incarnation(id,incarnation) VALUES(1,?)",
                    &[SqlParam::Blob(row.account_incarnation.to_vec())],
                )
                .map_err(RowsError::Storage)?;
        }
        if let Effect::UpdateRegisters(row) = effect {
            // The storage fold sees every change of `used_bytes`, in the same
            // transaction as the change: that is what makes the byte-hours of
            // each completed hour exact (see `metering::fold_storage`).
            usage_rows::observe_gauge(self, row.used_bytes, self.request_now)?;
        }
        if let Effect::UpdateRoster(roster) = effect {
            self.counting
                .exec_direct("DELETE FROM v2_roster", &[])
                .map_err(RowsError::Storage)?;
            // Exact replacement removes revoked identities; bulk values keep the write bounded by the bind cap.
            let values = roster
                .devices
                .iter()
                .map(|device| vec![SqlParam::Blob(device.to_vec())])
                .collect::<Vec<_>>();
            self.write_values("INSERT INTO v2_roster(device) VALUES", &values, "", false)?;
            self.remove_unused_device_names()?;
            self.remove_unlisted_backup_account_keys()?;
            return Ok(());
        }
        if let Effect::SetReseedPending(devices) = effect {
            // Only this reseed's required confirmations may remain; older sets cannot carry over.
            self.counting
                .exec_direct("DELETE FROM v2_reseed_pending", &[])
                .map_err(RowsError::Storage)?;
            let values = devices
                .iter()
                .map(|device| vec![SqlParam::Blob(device.to_vec())])
                .collect::<Vec<_>>();
            self.write_values(
                "INSERT OR IGNORE INTO v2_reseed_pending(device) VALUES",
                &values,
                "",
                false,
            )?;
            self.counting
                .exec_direct(
                    "INSERT OR REPLACE INTO v2_session_meta (id,reseed_unacked) VALUES (1,?)",
                    &[SqlParam::Integer(i64::from(!devices.is_empty()))],
                )
                .map_err(RowsError::Storage)?;
            return Ok(());
        }
        if let Effect::RecordRate { timestamp, .. } = effect {
            self.counting.exec_direct(&format!("DELETE FROM v2_rates WHERE rowid IN (SELECT rowid FROM v2_rates WHERE timestamp<? ORDER BY timestamp LIMIT {PAGE_CAP})"), &[SqlParam::Integer(sql_i64(timestamp.saturating_sub(engram_core::cloud::sync::SYNC_FRESHNESS_MS))?)]).map_err(RowsError::Storage)?;
            self.prune_nonces(*timestamp)?;
        }
        let (sql, params) = match effect {
            Effect::AccountStateAttempt(hour) => ("INSERT INTO v2_account_state(id,attempt_hour) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET attempt_hour=MAX(attempt_hour,excluded.attempt_hour)", vec![SqlParam::Integer(sql_i64(*hour)?)]),
            Effect::InsertJournal(row) => ("INSERT OR REPLACE INTO v2_journal (device,seq,object_id,kind,body_hash) VALUES (?,?,?,?,?)", vec![SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.seq)?), SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(sql_i64(row.kind)?), SqlParam::Blob(row.body_hash.to_vec())]),
            Effect::RecordNonce { nonce, seen_at } => ("INSERT OR REPLACE INTO v2_nonces (nonce,seen_at) VALUES (?,?)", vec![SqlParam::Blob(nonce.to_vec()), SqlParam::Integer(sql_i64(*seen_at)?)]),
            Effect::RecordRate { key, timestamp } => ("INSERT INTO v2_rates (rate_key,timestamp) VALUES (?,?)", vec![SqlParam::Text(key.key.clone()), SqlParam::Integer(sql_i64(*timestamp)?)]),
            Effect::UpdateRegisters(row) => ("INSERT INTO v2_registers (id,used_bytes,wrapper_bytes,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,retention_keep_days) VALUES (1,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET used_bytes=excluded.used_bytes,wrapper_bytes=excluded.wrapper_bytes,quota_bytes=excluded.quota_bytes,current_rank=excluded.current_rank,account_generation=excluded.account_generation,delete_episode_seq=excluded.delete_episode_seq,purging=excluded.purging,retention_keep_generations=excluded.retention_keep_generations,retention_keep_days=excluded.retention_keep_days", vec![SqlParam::Integer(sql_i64(row.used_bytes)?), SqlParam::Integer(sql_i64(row.wrapper_bytes)?), SqlParam::Integer(sql_i64(row.quota_bytes)?), SqlParam::Integer(sql_i64(row.current_rank)?), SqlParam::Integer(sql_i64(row.account_generation)?), SqlParam::Integer(sql_i64(row.delete_episode_seq)?), SqlParam::Integer(i64::from(row.purging)), SqlParam::Integer(sql_i64(row.retention_keep_generations)?), row.retention_keep_days.map_or(SqlParam::Null, |days| SqlParam::Integer(i64::from(days)))]),
            Effect::SetControlHead(head) => ("INSERT OR REPLACE INTO v2_control_meta (id,control_head) VALUES (1,?)", vec![SqlParam::Blob(head.to_vec())]),
            Effect::UpsertWrapper(row) => (
                "INSERT OR REPLACE INTO v2_wrappers(locator,wire_b3,wire_len) VALUES(?,?,?)",
                vec![
                    SqlParam::Blob(row.locator.to_vec()),
                    SqlParam::Blob(row.wire_b3.to_vec()),
                    SqlParam::Integer(sql_i64(row.wire_len)?),
                ],
            ),
            Effect::InsertChain(row) if row.seq == 0 => ("INSERT INTO v2_control_chain (seq,wire) VALUES (0,?)", vec![SqlParam::Blob(row.wire.clone())]),
            Effect::InsertChain(row) => ("INSERT OR REPLACE INTO v2_control_chain (seq,wire) VALUES (?,?)", vec![SqlParam::Integer(sql_i64(row.seq)?), SqlParam::Blob(row.wire.clone())]),
            Effect::UpdateRoster(_) => unreachable!("handled above"),
            Effect::SetReseedPending(_) => unreachable!("handled above"),
            Effect::SetFloorRelease { .. } | Effect::RetentionWake(_) => unreachable!("handled above"),
        };
        let _written = self
            .counting
            .exec_direct(sql, &params)
            .map_err(RowsError::Storage)?;
        // Signed v3 lifecycle acts share these control writes with v2.
        #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
        if matches!(effect, Effect::SetControlHead(_) | Effect::InsertChain(_)) {
            crate::v3::store::note_write(self, sql, _written);
        }
        if let Effect::InsertChain(row) = effect {
            // The roster route has verified the record before applying it.
            // Retire ownership in the append transaction, never in the R2 step.
            use engram_core::control::RecordBody;
            match engram_core::control::record_from_bytes(&row.wire).map(|record| record.body) {
                Some(RecordBody::KeyRotate {
                    new_wrapper_locator,
                    ..
                }) => self.retire_other_wrappers(row.seq, new_wrapper_locator)?,
                Some(RecordBody::RecoveryRenew {
                    new_wrapper_locator,
                    ..
                }) => self.retire_superseded_wrappers(row.seq, new_wrapper_locator)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// The stored recovery copies, at most as many as an account may have.
    pub(crate) fn wrapper_locators(&self) -> R<Vec<[u8; 32]>> {
        self.counting
            .query_typed::<WrapperLocatorSql>(
                "SELECT locator FROM v2_wrappers ORDER BY locator LIMIT ?",
                &[SqlParam::Integer(WRAPPER_CLEANUP_PAGE as i64)],
            )
            .map_err(RowsError::Storage)?
            .into_iter()
            .map(|row| fixed(row.locator.clone(), "wrapper locator"))
            .collect()
    }

    /// A rotation moved the account to a new key epoch, so no later record can
    /// name any other stored copy: a rotation to this epoch or an earlier one
    /// is refused, and nobody could upload a copy for the epoch after it yet.
    fn retire_other_wrappers(&self, seq: u64, current: [u8; 32]) -> R<()> {
        self.ack_wrapper_deletes(&[current])?;
        let others = self
            .wrapper_locators()?
            .into_iter()
            .filter(|locator| *locator != current)
            .collect();
        self.retire_wrapper_rows(others, Some(seq))?;
        // Nothing older is left for the background scan of the history.
        self.save_wrapper_backfill(0, Some(current))
    }

    /// A renewal stays at its key epoch, so another computer's copy for the
    /// next rotation may be waiting. Retire only what a record named before.
    fn retire_superseded_wrappers(&self, seq: u64, current: [u8; 32]) -> R<()> {
        self.ack_wrapper_deletes(&[current])?;
        let mut older: std::collections::BTreeSet<_> = self
            .wrapper_locators()?
            .into_iter()
            .filter(|locator| *locator != current)
            .collect();
        if !older.is_empty() {
            // A live replacement must retire even the old locators that the
            // background scan has not reached yet. The chain and owned set
            // are both capped; ordinary roster appends never replay here.
            let named = stored_control_chain(self)?
                .into_iter()
                .filter_map(|record| chain_wrapper(record.body))
                .filter(|locator| older.remove(locator));
            self.retire_wrapper_rows(named.collect(), Some(seq))?;
        }
        // The live append covered the whole history, so it also completes the
        // migration even if the alarm was midway through it.
        self.save_wrapper_backfill(0, Some(current))
    }

    /// Remove ownership and refund the bytes. `rotation` is the record that
    /// superseded the copies, if one did.
    pub(crate) fn retire_wrapper_rows(
        &self,
        locators: Vec<[u8; 32]>,
        rotation: Option<u64>,
    ) -> R<()> {
        let bytes = self.queue_wrapper_deletion(locators, rotation)?;
        if bytes == 0 {
            return Ok(());
        }
        let mut registers = self.registers()?;
        let mismatch = (bytes > registers.used_bytes || bytes > registers.wrapper_bytes).then_some(
            WrapperRefundMismatch {
                retired_bytes: bytes,
                used_bytes: registers.used_bytes,
                wrapper_bytes: registers.wrapper_bytes,
            },
        );
        // Drift in either counter must not veto a rotation. The caller reports
        // the original values only if the transaction that fixes them commits.
        registers.used_bytes = registers.used_bytes.saturating_sub(bytes);
        registers.wrapper_bytes = registers.wrapper_bytes.saturating_sub(bytes);
        self.apply_account_effect(&Effect::UpdateRegisters(registers))?;
        if let Some(mismatch) = mismatch {
            *self.wrapper_refund_mismatch.lock().unwrap() = Some(mismatch);
        }
        Ok(())
    }

    /// Remove ownership of copies and queue their R2 deletes. Before genesis
    /// the copies are uncharged; the caller must not subtract their bytes.
    pub(crate) fn queue_wrapper_deletion(
        &self,
        locators: Vec<[u8; 32]>,
        rotation: Option<u64>,
    ) -> R<u64> {
        if locators.is_empty() {
            return Ok(0);
        }
        #[derive(Deserialize)]
        struct Retired {
            #[serde(with = "serde_bytes")]
            locator: Vec<u8>,
            wire_len: u64,
        }
        let marks = vec!["?"; locators.len()].join(",");
        let args = locators.into_iter().map(SqlParam::from).collect::<Vec<_>>();
        let retired = self
            .counting
            .query_typed::<Retired>(
                &format!("SELECT locator,wire_len FROM v2_wrappers WHERE locator IN ({marks})"),
                &args,
            )
            .map_err(RowsError::Storage)?;
        if retired.is_empty() {
            return Ok(0);
        }
        let seq = rotation
            .map(sql_i64)
            .transpose()?
            .map_or(SqlParam::Null, SqlParam::Integer);
        let mut bytes = 0u64;
        let mut deletes = Vec::with_capacity(retired.len());
        for row in retired {
            bytes = bytes
                .checked_add(row.wire_len)
                .ok_or_else(|| RowsError::Storage("retired wrapper length overflow".into()))?;
            deletes.push(vec![SqlParam::Blob(row.locator.clone()), seq.clone()]);
        }
        self.counting
            .exec_direct(
                &format!("DELETE FROM v2_wrappers WHERE locator IN ({marks})"),
                &args,
            )
            .map_err(RowsError::Storage)?;
        self.write_values(
            "INSERT OR IGNORE INTO v2_wrapper_deletes(locator,rotation_seq) VALUES",
            &deletes,
            "",
            false,
        )?;
        Ok(bytes)
    }

    pub fn take_wrapper_refund_mismatch(&self) -> Option<WrapperRefundMismatch> {
        self.wrapper_refund_mismatch.lock().unwrap().take()
    }

    fn save_wrapper_backfill(&self, next_seq: i64, current: Option<[u8; 32]>) -> R<()> {
        self.counting.exec_direct(
            "INSERT OR REPLACE INTO v2_wrapper_backfill(id,next_seq,current_locator) VALUES(1,?,?)",
            &[next_seq.into(), current.map_or(SqlParam::Null, SqlParam::from)],
        ).map_err(RowsError::Storage)?;
        Ok(())
    }

    /// Start at the newest record so the current locator is known before
    /// touching any historical one, including a locator reused across epochs.
    pub fn backfill_wrappers(&self) -> R<bool> {
        #[derive(Deserialize)]
        struct Progress {
            next_seq: i64,
            current_locator: Option<serde_bytes::ByteBuf>,
        }
        #[derive(Deserialize)]
        struct Record {
            seq: i64,
            #[serde(with = "serde_bytes")]
            wire: Vec<u8>,
        }
        let progress = self
            .counting
            .query_typed::<Progress>(
                "SELECT next_seq,current_locator FROM v2_wrapper_backfill WHERE id=1",
                &[],
            )
            .map_err(RowsError::Storage)?;
        let before = progress
            .first()
            .map_or(CONTROL_CHAIN_CAPACITY as i64, |p| p.next_seq);
        if before == 0 {
            return Ok(false);
        }
        let mut current = progress
            .first()
            .and_then(|p| p.current_locator.clone())
            .map(|blob| fixed(blob.into_vec(), "current wrapper locator"))
            .transpose()?;
        let page = self.counting.query_typed::<Record>(
            "SELECT seq,substr(wire,1,1048577) AS wire FROM v2_control_chain WHERE seq<? ORDER BY seq DESC LIMIT ?",
            &[before.into(), SqlParam::Integer(WRAPPER_CLEANUP_PAGE as i64)],
        ).map_err(RowsError::Storage)?;
        let mut older = Vec::new();
        for row in &page {
            let record = engram_core::control::record_from_bytes(&row.wire)
                .ok_or_else(|| RowsError::Storage("malformed stored control record".into()))?;
            if let Some(locator) = chain_wrapper(record.body) {
                match current {
                    None => current = Some(locator),
                    Some(latest) if latest != locator => older.push(locator),
                    Some(_) => {}
                }
            }
        }
        self.retire_wrapper_rows(older, None)?;
        let next = if page.len() == WRAPPER_CLEANUP_PAGE {
            page.last().expect("full page").seq
        } else {
            0
        };
        self.save_wrapper_backfill(next, current)?;
        Ok(next > 0)
    }

    pub fn wrapper_delete_page(&self, just_rotated: bool) -> R<Vec<[u8; 32]>> {
        let sql = if just_rotated {
            "SELECT locator FROM v2_wrapper_deletes WHERE rotation_seq=(SELECT MAX(seq) FROM v2_control_chain) ORDER BY locator LIMIT ?"
        } else {
            "SELECT locator FROM v2_wrapper_deletes ORDER BY locator LIMIT ?"
        };
        self.counting
            .query_typed::<WrapperLocatorSql>(
                sql,
                &[SqlParam::Integer(WRAPPER_CLEANUP_PAGE as i64)],
            )
            .map_err(RowsError::Storage)?
            .into_iter()
            .map(|row| fixed(row.locator.clone(), "wrapper delete locator"))
            .collect()
    }

    pub fn wrapper_work_pending(&self) -> R<bool> {
        // EXISTS stops at the first pending delete. Use the partial index for
        // backfills so a completed cursor never needs to be read.
        let rows = self.counting.query_typed::<V2CountSqlRow>(
            "SELECT 1 AS count WHERE EXISTS(SELECT 1 FROM v2_wrapper_deletes) OR EXISTS(SELECT 1 FROM v2_wrapper_backfill INDEXED BY v2_wrapper_backfill_incomplete WHERE next_seq>0)", &[],
        ).map_err(RowsError::Storage)?;
        Ok(!rows.is_empty())
    }

    pub fn wrapper_genesis_account(&self) -> R<[u8; 16]> {
        #[derive(Deserialize)]
        struct Genesis {
            #[serde(with = "serde_bytes")]
            wire: Vec<u8>,
        }
        let rows = self
            .counting
            .query_typed::<Genesis>(
                "SELECT substr(wire,1,1048577) AS wire FROM v2_control_chain WHERE seq=0",
                &[],
            )
            .map_err(RowsError::Storage)?;
        if let Some(engram_core::control::ControlRecord {
            body: engram_core::control::RecordBody::Genesis { account_id, .. },
            ..
        }) = rows
            .first()
            .and_then(|row| engram_core::control::record_from_bytes(&row.wire))
        {
            Ok(account_id)
        } else {
            Err(RowsError::Storage("wrapper account missing genesis".into()))
        }
    }

    pub(super) fn ack_wrapper_deletes(&self, locators: &[[u8; 32]]) -> R<()> {
        if !locators.is_empty() {
            let marks = vec!["?"; locators.len()].join(",");
            self.counting
                .exec_direct(
                    &format!("DELETE FROM v2_wrapper_deletes WHERE locator IN ({marks})"),
                    &locators
                        .iter()
                        .copied()
                        .map(SqlParam::from)
                        .collect::<Vec<_>>(),
                )
                .map_err(RowsError::Storage)?;
        }
        Ok(())
    }

    fn apply_effects_atomically(&self, effects: &[Effect]) -> R<()> {
        self.atomic(|| {
            for effect in effects {
                self.apply_account_effect(effect)?;
            }
            Ok(())
        })
    }
}

impl<B: SqlBackend> AccountRows for SqlRows<B> {
    fn published_device_heads(&self) -> R<Vec<PublishedDeviceHead>> {
        #[derive(Deserialize)]
        struct Device {
            #[serde(with = "serde_bytes")]
            device: Vec<u8>,
            #[serde(default, with = "serde_bytes")]
            head: Vec<u8>,
        }
        #[derive(Deserialize)]
        struct Head {
            rank: u64,
            published_at: u64,
            state: u64,
            #[serde(with = "serde_bytes")]
            manifest_id: Vec<u8>,
        }
        // Roster membership is bounded before resolving each head through the
        // generation primary key. No object or generation payload is hydrated.
        let devices = self.counting.query_typed::<Device>(
            "SELECT r.device,COALESCE(f.head,x'') AS head FROM v2_roster r LEFT JOIN v3_floors f ON f.device=r.device ORDER BY r.device LIMIT 65", &[]
        ).map_err(RowsError::Storage)?;
        if devices.len() > 64 {
            return Err(RowsError::InvalidInput(
                "account state roster exceeds 64 devices".into(),
            ));
        }
        let mut heads = Vec::new();
        for row in devices {
            if row.head.is_empty() {
                continue;
            }
            let device = fixed(row.device.clone(), "device")?;
            let generation = self.counting.query_typed::<Head>(
                "SELECT rank,published_at,state,manifest_id FROM v3_generations WHERE device=? ORDER BY rank DESC LIMIT 1",
                &[SqlParam::Blob(device.to_vec())],
            ).map_err(RowsError::Storage)?;
            let generation = generation
                .first()
                .ok_or_else(|| RowsError::Storage("published head generation missing".into()))?;
            if generation.state != 0 || generation.manifest_id != row.head {
                return Err(RowsError::Storage(
                    "published head generation missing or not retained".into(),
                ));
            }
            heads.push(PublishedDeviceHead {
                device,
                number: generation.rank,
                at_ms: generation.published_at,
            });
        }
        Ok(heads)
    }

    fn newest_published_generation(&self) -> R<Option<PublishedDeviceHead>> {
        // Build a metadata-only index lazily, only while snapshots are enabled.
        self.counting.exec_direct("CREATE INDEX IF NOT EXISTS v3_generations_published_at ON v3_generations(published_at,device,rank)", &[]).map_err(RowsError::Storage)?;
        #[derive(Deserialize)]
        struct Published {
            #[serde(with = "serde_bytes")]
            device: Vec<u8>,
            rank: u64,
            published_at: u64,
        }
        self.counting.query_typed::<Published>(
            "SELECT device,rank,published_at FROM v3_generations INDEXED BY v3_generations_published_at ORDER BY published_at DESC,device DESC,rank DESC LIMIT 1", &[]
        ).map_err(RowsError::Storage)?.into_iter().next().map(|row| {
            let row=row.into_inner();
            Ok(PublishedDeviceHead { device:fixed(row.device,"device")?,number:row.rank,at_ms:row.published_at })
        }).transpose()
    }

    fn account_state_attempt_hour(&self) -> R<Option<u64>> {
        #[derive(Deserialize)]
        struct Exists {
            n: u64,
        }
        if self.counting.query_typed::<Exists>("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='v2_account_state'", &[]).map_err(RowsError::Storage)?.first().is_none_or(|row| row.n == 0) {
            return Ok(None);
        }
        #[derive(Deserialize)]
        struct Hour {
            attempt_hour: u64,
        }
        Ok(self
            .counting
            .query_typed::<Hour>("SELECT attempt_hour FROM v2_account_state WHERE id=1", &[])
            .map_err(RowsError::Storage)?
            .first()
            .map(|row| row.attempt_hour))
    }
    fn set_request_time(&mut self, now: u64) {
        self.request_now = now;
    }
    fn request_time(&self) -> u64 {
        self.request_now
    }
    fn chain_page(&self, from: u64, after: Option<Cursor>) -> R<Page<ChainRow>> {
        const MAX_CHAIN_WIRE: usize = 1024 * 1024;
        #[derive(Deserialize)]
        struct StoredChainRow {
            seq: i64,
            #[serde(with = "serde_bytes")]
            wire: Vec<u8>,
        }
        let start = match after {
            Some(cursor) => {
                let (seq, hash) = decode_chain_cursor(&cursor)?;
                let previous = self.counting.query_typed::<StoredChainRow>(
                    "SELECT seq,substr(wire,1,1048577) AS wire FROM v2_control_chain WHERE seq=?",
                    &[SqlParam::Integer(sql_i64(seq)?)],
                ).map_err(RowsError::Storage)?;
                let valid = previous.first().is_some_and(|row| {
                    row.wire.len() <= MAX_CHAIN_WIRE && blake3::hash(&row.wire).as_bytes() == &hash
                });
                if seq < from || !valid {
                    return Err(RowsError::InvalidInput("invalid_chain_cursor".into()));
                }
                match seq.checked_add(1) {
                    Some(next) => next,
                    None => return Ok(Page::empty()),
                }
            }
            None => from,
        };
        let stored = self.counting.query_typed::<StoredChainRow>(
            "SELECT seq,substr(wire,1,1048577) AS wire FROM v2_control_chain WHERE seq>=? ORDER BY seq LIMIT ?",
            &[SqlParam::Integer(sql_i64(start)?), SqlParam::Integer(sql_i64(CHAIN_PAGE_RECORDS)?)],
        ).map_err(RowsError::Storage)?;
        let rows = stored
            .iter()
            .map(|row| {
                if row.wire.len() > MAX_CHAIN_WIRE {
                    return Err(RowsError::Storage("control_record_too_large".into()));
                }
                Ok(ChainRow {
                    seq: row.seq as u64,
                    wire: row.wire.clone(),
                })
            })
            .collect::<R<Vec<_>>>()?;
        let next = (rows.len() == CHAIN_PAGE_RECORDS)
            .then(|| chain_cursor(rows.last().expect("full page")));
        Page::new(rows, next)
    }

    fn nonce_seen(&self, nonce: &Nonce) -> R<bool> {
        let rows = self
            .counting
            .query_typed::<V2CountSqlRow>(
                "SELECT COUNT(*) AS count FROM v2_nonces WHERE nonce=?",
                &[SqlParam::Blob(nonce.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        Ok(rows.first().and_then(|row| row.count).unwrap_or(0) != 0)
    }

    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>> {
        let rows = self
            .counting
            .query_typed::<V2PinSqlRow>(
                "SELECT pin_id,device,rank,created_at,expires_at FROM v2_pins WHERE pin_id=?",
                &[SqlParam::Blob(pin_id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first().map(|row| decode_pin_row(row)).transpose()
    }

    fn pin_count(&self) -> R<u64> {
        #[derive(Deserialize)]
        struct Count {
            count: u64,
        }
        let rows = self
            .counting
            .query_typed::<Count>(
                "SELECT COUNT(*) AS count FROM v2_pins WHERE expires_at > ?",
                &[SqlParam::Integer(self.request_time() as i64)],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| row.count)
            .ok_or_else(|| RowsError::Storage("pin count missing".into()))
    }

    fn journal_tail(&self, dev: &Pseudonym) -> R<Option<JournalTail>> {
        let rows = self
            .counting
            .query_typed::<V2JournalSqlRow>(
                "SELECT seq, device, object_id, kind, body_hash FROM v2_journal WHERE device = ? ORDER BY seq DESC LIMIT 1",
                &[SqlParam::Blob(dev.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(JournalTail {
                seq: row.seq as u64,
                object_id: fixed(row.object_id.clone(), "object_id")?,
                kind: row.kind as u8,
            }));
        }
        Ok(None)
    }

    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>> {
        let rows = self
            .counting
            .query_typed::<V2JournalSqlRow>(
                "SELECT seq, device, object_id, kind, body_hash FROM v2_journal WHERE device = ? AND seq = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(seq)?)],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(JournalRow {
                seq: row.seq as u64,
                device: fixed(row.device.clone(), "device")?,
                object_id: fixed(row.object_id.clone(), "object_id")?,
                kind: row.kind as u8,
                body_hash: fixed(row.body_hash.clone(), "body_hash")?,
            }));
        }
        Ok(None)
    }

    fn rate_counter(&self, key: &RateKey, window: u64) -> R<u32> {
        // Counting is a read. Expiry pruning belongs to RecordRate's atomic
        // effect batch so a refused request cannot mutate replay evidence.
        let rows = self
            .counting
            .query_typed::<V2CountSqlRow>(
                "SELECT COUNT(*) AS count FROM v2_rates WHERE rate_key=? AND timestamp>=?",
                &[
                    SqlParam::Text(key.key.clone()),
                    SqlParam::Integer(sql_i64(window)?),
                ],
            )
            .map_err(RowsError::Storage)?;
        let count = rows.first().and_then(|row| row.count).unwrap_or(0);
        u32::try_from(count).map_err(|_| RowsError::InvalidInput("rate count overflow".into()))
    }

    fn registers(&self) -> R<Registers> {
        let snapshot = self.fence_registers.lock().unwrap().take();
        let row = match snapshot.filter(|(writes, _)| {
            *writes == self.counting.counters.rows_written.load(Ordering::SeqCst)
        }) {
            Some((_, row)) => Some(row),
            None => self.register_row()?,
        };
        if let Some(row) = row {
            let sql = "SELECT incarnation FROM v2_account_incarnation WHERE id=1";
            #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
            let before = crate::v3::store::read_count(self);
            let incarnation = self.counting.query_typed::<IncarnationSqlRow>(sql, &[]);
            #[cfg(all(feature = "test-hooks", target_arch = "wasm32"))]
            crate::v3::store::note_reads(self, sql, before);
            return Ok(Registers {
                account_incarnation: incarnation
                    .map_err(RowsError::Storage)?
                    .first()
                    .map(|row| fixed(row.incarnation.clone(), "incarnation"))
                    .transpose()?
                    .unwrap_or([0; 16]),
                account_generation: row.account_generation as u64,
                delete_episode_seq: row.delete_episode_seq as u64,
                used_bytes: row.used_bytes as u64,
                wrapper_bytes: row.wrapper_bytes as u64,
                v3_ready: row.v3_ready != 0,
                claimed_objects: row.claimed_objects,
                pending_claim_objects: row.pending_claim_objects,
                abandoned_kept_objects: row.abandoned_kept_objects,
                deleting_objects: row.deleting_objects,
                quota_bytes: row.quota_bytes as u64,
                current_rank: row.current_rank as u64,
                purging: row.purging != 0,
                retention_keep_generations: row.retention_keep_generations as u64,
                retention_keep_days: row
                    .retention_keep_days
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| RowsError::Storage("retention_keep_days exceeds u32".into()))?,
            });
        }
        Ok(Registers::default())
    }

    fn control_head(&self) -> R<[u8; 32]> {
        let rows = self
            .counting
            .query_typed::<ControlHeadSqlRow>(
                "SELECT control_head FROM v2_control_meta WHERE id = 1",
                &[],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            return fixed(row.control_head.clone(), "control_head");
        }
        Ok([0; 32])
    }

    fn roster(&self) -> R<RosterState> {
        let rows = self
            .counting
            .query_typed::<V2RosterSqlRow>("SELECT device FROM v2_roster ORDER BY device", &[])
            .map_err(RowsError::Storage)?;
        Ok(RosterState {
            devices: rows
                .iter()
                .map(|row| fixed(row.device.clone(), "device"))
                .collect::<R<Vec<_>>>()?,
        })
    }

    fn device_enrolled(&self, device: &Pseudonym) -> R<bool> {
        let rows = self
            .counting
            .query_typed::<V2RosterSqlRow>(
                "SELECT device FROM v2_roster WHERE device=?",
                &[SqlParam::Blob(device.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        Ok(rows.first().is_some_and(|row| row.device == device))
    }

    fn wrapper(&self, locator: &[u8; 32]) -> R<Option<WrapperRow>> {
        let rows = self
            .counting
            .query_typed::<V2WrapperSqlRow>(
                "SELECT locator,wire_b3,wire_len FROM v2_wrappers WHERE locator=?",
                &[SqlParam::Blob(locator.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| {
                let row = row.deref();
                Ok(WrapperRow {
                    locator: fixed(row.locator.clone(), "wrapper locator")?,
                    wire_b3: fixed(row.wire_b3.clone(), "wrapper digest")?,
                    wire_len: row.wire_len as u64,
                })
            })
            .transpose()
    }

    fn wrapper_totals(&self) -> R<(u64, u64)> {
        #[derive(serde::Deserialize)]
        struct Totals {
            count: u64,
            bytes: u64,
        }
        let rows = self
            .counting
            .query_typed::<Totals>(
                "SELECT COUNT(*) AS count, COALESCE(SUM(wire_len),0) AS bytes FROM v2_wrappers",
                &[],
            )
            .map_err(RowsError::Storage)?;
        let row = rows
            .first()
            .ok_or_else(|| RowsError::Storage("wrapper totals missing".into()))?;
        Ok((row.count, row.bytes))
    }

    fn session_reseed_unacked(&self) -> R<bool> {
        let rows = self
            .counting
            .query_typed::<V2BoolSqlRow>(
                "SELECT reseed_unacked AS value FROM v2_session_meta WHERE id=1",
                &[],
            )
            .map_err(RowsError::Storage)?;
        Ok(rows.first().is_some_and(|row| row.deref().value != 0))
    }

    fn reseed_pending(&self) -> R<Vec<Pseudonym>> {
        let rows = self
            .counting
            .query_typed::<V2RosterSqlRow>(
                "SELECT device FROM v2_reseed_pending ORDER BY device",
                &[],
            )
            .map_err(RowsError::Storage)?;
        rows.iter()
            .map(|row| fixed(row.device.clone(), "reseed pending device"))
            .collect()
    }

    fn apply(&mut self, effects: &[Effect]) -> R<()> {
        let started = wall_clock_ms();
        self.prepare_publish_schema()?;
        let result = self.apply_effects_atomically(effects);
        self.counting
            .counters
            .phases
            .apply_ms
            .fetch_add(wall_clock_ms().saturating_sub(started), Ordering::SeqCst);
        result
    }
}

impl<B: SqlBackend> SqlRows<B> {
    /// Refuse to issue an upload receipt once a purge has started. A purge
    /// lists and deletes the account's objects; a receipt issued during it
    /// could land an object after the final listing.
    pub fn refuse_receipt_while_purging(&self) -> R<()> {
        if self.registers()?.purging {
            return Err(RowsError::Conflict("purge_in_progress".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod integer_binding_tests {
    use super::*;
    #[test]
    fn cursor_billing_observes_materialization() {
        let materialized = std::cell::Cell::new(false);
        let (rows, billed) = consume_metered_cursor(
            || {
                materialized.set(true);
                Ok(vec![1])
            },
            || usize::from(materialized.get()),
        )
        .unwrap();
        assert_eq!(rows, vec![1]);
        assert_eq!(billed, 1);
    }
    #[test]
    fn production_binding_rejects_unsafe_positive_and_negative_integers() {
        for value in [
            MAX_SQL_INTEGER + 1,
            -MAX_SQL_INTEGER - 1,
            i64::MAX,
            i64::MIN,
        ] {
            let error = SqlParam::Integer(value).to_storage_value().unwrap_err();
            assert!(error.contains("sql_integer_precision_overflow"));
        }
    }
}

#[cfg(test)]
mod storage_ceiling_tests {
    use super::*;

    #[test]
    fn storage_ceiling_log_line_names_the_account_and_every_compared_number() {
        let line = storage_ceiling_log_line("0a0b", 1_000, 900, 200);
        assert_eq!(
            line,
            "storage_ceiling_exceeded: account=0a0b quota_bytes=1000 used_bytes=900 requested_bytes=200"
        );
    }
}
