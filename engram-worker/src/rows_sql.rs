//! Cloud Plane v2 SqlRows and Counting Wrapper (`CLOUD_PLANE_V2.md` §2).
//!
//! Route handlers receive exactly one storage handle: `CountingSql`, constructed
//! once per request. The unwrapped interface is not in scope for handlers.
//! The counted domain is closed by ownership: rows leave the wrapper only as `Tracked<T>`.

pub use engram_core::cloud::rows::*;

use serde::{Deserialize, Serialize};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[path = "metering.rs"]
pub mod metering;
#[path = "reclamation_tasks.rs"]
pub mod reclamation_tasks;
#[path = "usage_rows.rs"]
pub mod usage_rows;

#[derive(Deserialize)]
struct AgentWireSql {
    position: i64,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}
#[derive(Deserialize)]
struct IdentityReceiptSql {
    #[serde(with = "serde_bytes")]
    digest: Vec<u8>,
    outcome: i64,
}
#[derive(Deserialize)]
struct CutReceiptSql {
    kind: i64,
    #[serde(with = "serde_bytes")]
    digest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}
#[derive(Deserialize)]
struct AgentRecordSql {
    version: i64,
    #[serde(with = "serde_bytes")]
    author: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}
#[derive(Deserialize)]
struct AgentRecordReceiptSql {
    #[serde(with = "serde_bytes")]
    row_key: Vec<u8>,
    version: i64,
    #[serde(with = "serde_bytes")]
    digest: Vec<u8>,
}
#[derive(Deserialize)]
struct RosterBackfillSqlRow {
    #[serde(with = "serde_bytes")]
    control_head: Vec<u8>,
    missing_count: i64,
}

#[derive(Deserialize)]
struct IdentityHeadSql {
    head: i64,
}

#[derive(Deserialize)]
struct StreamDigestSql {
    seq: u64,
    #[serde(with = "serde_bytes")]
    digest: Vec<u8>,
}

#[derive(Deserialize)]
struct StreamLengthSql {
    seq: u64,
    wire_len: u64,
}

#[derive(Deserialize)]
struct StreamWireSql {
    seq: u64,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}

#[derive(Deserialize)]
struct StreamHeadSql {
    #[serde(with = "serde_bytes")]
    writer: Vec<u8>,
    head: u64,
}

#[derive(Deserialize)]
struct StreamBytesSql {
    #[serde(with = "serde_bytes")]
    writer: Vec<u8>,
    #[serde(with = "serde_bytes")]
    module_tag: Vec<u8>,
    seq: u64,
    wire_len: u64,
}

fn stream_range(from: u64, through: u64) -> R<()> {
    if from == 0
        || through > MAX_SQL_INTEGER as u64
        || through < from
        || through - from >= PAGE_CAP as u64
    {
        return Err(RowsError::InvalidInput("stream range out of bounds".into()));
    }
    Ok(())
}

pub const SQL_BIND_PARAM_CAP: usize = 90;
// Worker-local obligation; the pure row decision supplies the cleanup effects.
pub const UNFINISHED_INDEX_SWEEP_TASK: i64 = 23;
pub const MAX_SQL_INTEGER: i64 = (1_i64 << 53) - 1;

pub const HEADER_ROWS_READ: &str = "x-engram-rows-read";
pub const HEADER_ROWS_WRITTEN: &str = "x-engram-rows-written";
pub const HEADER_PEAK_ROWS: &str = "x-engram-peak-rows-materialised";
pub const HEADER_RESIDUAL_ROWS: &str = "x-engram-residual-live-rows";
pub const HEADER_INSTANCE_NONCE: &str = "x-engram-instance-nonce";

/// Runtime binding that opens the Worker's test controls. It has an effect
/// only in a build with the `test-hooks` feature; see
/// `test_hooks_enabled` in the crate root.
pub const TEST_ROW_COUNTERS_BINDING: &str = "TEST_ROW_COUNTERS";

/// Key of the `v2_object_totals` row that counts refunded uploads (a subset of
/// the `DeletePending` row). Real object states are 0..=4.
pub const REFUNDED_TOTALS_STATE: i64 = 100;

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

/// A HeadCas reply the publish route built. The account object sends it only
/// after its own bookkeeping that runs once the route has answered (usage
/// record, alarm re-arm), so the reply's timing can include that work too.
#[derive(Debug, Clone)]
pub struct PendingPublishTiming {
    pub reply: engram_core::client_ops::PublishRouteReply,
    /// Every phase the route measured; `after_ms`, `other_ms`, `total_ms`
    /// and the request-wide counts are filled in when the reply leaves.
    pub timing: engram_core::client_ops::PublishTiming,
    /// When the route finished, so the bookkeeping after it can be timed.
    pub answered_at_ms: u64,
}

/// Per-request timing inputs collected below the route: the statement count
/// and effect-application time come from inside `SqlRows`, where the route
/// cannot see them separately.
#[derive(Debug, Default)]
pub struct PhaseTally {
    pub sql_statements: AtomicU64,
    pub apply_ms: AtomicU64,
    pub publish: Mutex<Option<PendingPublishTiming>>,
}

impl PhaseTally {
    fn count_statement(&self) {
        self.sql_statements.fetch_add(1, Ordering::SeqCst);
    }

    pub fn stash_publish(&self, pending: PendingPublishTiming) {
        *self
            .publish
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(pending);
    }

    pub fn take_publish(&self) -> Option<PendingPublishTiming> {
        self.publish
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .take()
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

fn optional_sql_u64(value: Option<u64>) -> R<SqlParam> {
    value
        .map(SqlParam::try_from)
        .transpose()
        .map(|v| v.unwrap_or(SqlParam::Null))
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

#[derive(Clone, Copy)]
pub enum SqlSchemaFamily {
    AgentSync,
    IndexMembership,
}

/// Abstract SQL backend executor for host tests and worker DO runtime.
pub trait SqlBackend: Send + Sync {
    fn schema_state(&self, _family: SqlSchemaFamily) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::new(std::sync::atomic::AtomicBool::new(false))
    }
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
    fn schema_state(&self, family: SqlSchemaFamily) -> Arc<std::sync::atomic::AtomicBool> {
        match family {
            SqlSchemaFamily::AgentSync => Arc::clone(&self.agent_schema_ready),
            SqlSchemaFamily::IndexMembership => Arc::clone(&self.index_schema_ready),
        }
    }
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

    fn query_page<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
        limit: usize,
    ) -> Result<Vec<Tracked<T>>, String> {
        self.query_typed(&format!("{sql} LIMIT {limit}"), params)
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

// Session rows use the executor trait directly rather than AccountRows. Keep
// their SQL on the same counting boundary as account-object row work.
impl<B: SqlBackend> SqlBackend for CountingSql<B> {
    fn schema_state(&self, family: SqlSchemaFamily) -> Arc<std::sync::atomic::AtomicBool> {
        self.backend.schema_state(family)
    }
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

pub const PUBLISH_BATCH_CAP: usize = 256;

pub use engram_core::client_ops::{
    PublicationDisposition, PublicationRecord, PublishEnvelope, PublishRequest,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimClassification {
    pub object_id: ObjectId,
    pub upload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum PublishReply {
    Reserved,
    Claimed {
        classifications: Vec<ClaimClassification>,
        /// Uploads this batch newly admitted; see `upload_claim_count`.
        #[serde(default)]
        uploads: u64,
    },
    HeadCasBegun,
    HeadCasPageReady {
        next_cursor: u64,
    },
    HeadCasCommitted,
    JournalAppended,
}

/// The object PUTs a claim batch admits: its NEW `Upload` claims.
///
/// Object PUTs run at the edge without any Durable Object call (the edge
/// checks the claim receipt instead), so the account object meters them
/// here, one PUT per upload claim it creates. A reused object is not an
/// upload, and neither is a claim that repeats one this reservation already
/// holds: the classification reports it as `upload: true` again so the
/// client may resend it, but it was counted when first claimed.
///
/// That makes the count a known undercount, never an overcount: a PUT the
/// client retries after a lost response, or resends because a batch was
/// retried, is a real R2 operation this does not see. Only the edge sees
/// every PUT, and giving it a meter call per PUT is the Durable Object round
/// trip the upload path is designed to avoid.
pub fn upload_claim_count(effects: &[Effect]) -> u64 {
    effects
        .iter()
        .filter(|effect| {
            matches!(
                effect,
                Effect::InsertReservationHold(ReservationHoldRow {
                    kind: ReservationHoldKind::Upload,
                    ..
                })
            )
        })
        .count() as u64
}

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
            if chain.len() > 4_096 {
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

fn publish_conflict(message: impl Into<String>) -> RowsError {
    RowsError::Conflict(message.into())
}

fn publish_invalid(message: impl Into<String>) -> RowsError {
    RowsError::InvalidInput(message.into())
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

/// Log `error` when it is the storage safety ceiling refusal, reading the
/// numbers the refusing check compared from `rows`. Call it inside the
/// refused transaction, before anything else is applied, so the registers
/// still hold the values the check saw. Returns `error` unchanged.
pub fn note_storage_ceiling<S: AccountRows + ?Sized>(
    rows: &S,
    account: &str,
    requested_bytes: u64,
    error: RowsError,
) -> RowsError {
    if matches!(&error, RowsError::Conflict(code) if code == STORAGE_CEILING_EXCEEDED) {
        match rows.registers() {
            Ok(registers) => log_storage_ceiling(
                account,
                effective_quota(registers.quota_bytes),
                registers.used_bytes,
                requested_bytes,
            ),
            Err(read) => log_storage_ceiling_unread(account, requested_bytes, &read),
        }
    }
    error
}

fn log_storage_ceiling_unread(account: &str, requested_bytes: u64, read: &RowsError) {
    let line = format!(
        "{STORAGE_CEILING_EXCEEDED}: account={account} requested_bytes={requested_bytes} \
         (registers unreadable: {read})"
    );
    #[cfg(target_arch = "wasm32")]
    worker::console_warn!("{line}");
    #[cfg(not(target_arch = "wasm32"))]
    eprintln!("{line}");
}

fn backup_object_admission(object: &ObjectRow) -> R<()> {
    // Session reclamation owns these objects; a backup must never extend or
    // depend on their lifetime, even when their sealed bytes match exactly.
    if object.session_provenance.is_some() {
        return Err(publish_conflict("publication_session_object"));
    }
    Ok(())
}

/// Settle one publish request. The outer `Err` is a refusal or failure that
/// wrote nothing, so the caller rolls its transaction back. `Ok(Err(_))` is a
/// refusal that aborted a staged publication (see
/// [`abort_staged_publication`]): its abort batch has been applied and the
/// caller must COMMIT it and then answer with the refusal, or the aborted
/// publication stays wedged until its reservation expires.
pub fn process_publish_outcome<S: AccountRows>(
    rows: &mut S,
    request: PublishRequest,
    now: u64,
) -> R<Result<PublishReply, RowsError>> {
    rows.set_request_time(now);
    match request {
        PublishRequest::Reserve {
            pub_id,
            bytes,
            expires_at,
        } => {
            if expires_at <= now {
                return Err(publish_invalid("reservation_expired"));
            }
            if let Some(existing) = rows.reservation(&pub_id)? {
                return if existing.bytes == bytes && existing.expires_at == expires_at {
                    Ok(Ok(PublishReply::Reserved))
                } else {
                    Err(publish_conflict("pub_id_bound_differently"))
                };
            }
            let mut registers = rows.registers()?;
            registers.quota_bytes =
                engram_core::cloud::rows::effective_quota(registers.quota_bytes);
            let projected = registers
                .used_bytes
                .checked_add(bytes)
                .ok_or_else(|| publish_invalid("quota accounting overflow"))?;
            if projected > registers.quota_bytes {
                return Err(publish_conflict(STORAGE_CEILING_EXCEEDED));
            }
            registers.used_bytes = projected;
            let deadline = rows
                .task(TaskKind::ReservationSweep)?
                .map_or(expires_at, |task| task.deadline.min(expires_at));
            rows.apply(&[
                Effect::InsertReservation(ReservationRow {
                    pub_id,
                    state: ReservationState::Open,
                    bytes,
                    unspent_allotment: bytes,
                    created_at: now,
                    expires_at,
                }),
                Effect::UpdateRegisters(registers),
                Effect::SetTask(TaskRow {
                    kind: TaskKind::ReservationSweep,
                    cursor: None,
                    deadline,
                }),
            ])?;
            Ok(Ok(PublishReply::Reserved))
        }
        PublishRequest::ClaimBatch { pub_id, claims, .. } => {
            if claims.is_empty() || claims.len() > PUBLISH_BATCH_CAP {
                return Err(publish_invalid("claim batch must contain 1..=256 objects"));
            }
            let mut reservation = rows
                .reservation(&pub_id)?
                .ok_or_else(|| publish_conflict("reservation_missing"))?;
            if reservation.state != ReservationState::Open || reservation.expires_at <= now {
                return Err(publish_conflict("reservation_expired"));
            }
            let ids = IdSet::<PUBLISH_BATCH_CAP>::new(
                claims.iter().map(|claim| claim.object_id).collect(),
            )?;
            let objects = rows.objects(&ids)?;
            let pending = rows.pending_bindings(&ids)?;
            let retired = rows.retired_batch(&ids)?;
            let mut effects = Vec::new();
            let mut classifications = Vec::with_capacity(claims.len());
            let mut claimed_bytes = 0u64;
            for (((claim, object), existing_pending), retired) in
                claims.iter().zip(objects).zip(pending).zip(retired)
            {
                if !engram_core::cloud::gateway::is_publication_object_type(claim.object_type) {
                    return Err(publish_invalid("not a publication object type"));
                }
                if retired.is_some() {
                    return Err(publish_conflict(format!(
                        "retired_id:{}",
                        engram_core::cloud::rows::object_cursor(&claim.object_id)
                    )));
                }
                if let Some(object) = &object {
                    backup_object_admission(object)?;
                }
                let exact_live = object.as_ref().is_some_and(|row| {
                    row.state == ObjectState::Live
                        && row.object_type == claim.object_type
                        && row.wire_len == claim.wire_len
                        && row.wire_b3 == claim.wire_b3
                });
                if exact_live {
                    effects.push(Effect::InsertReservationHold(ReservationHoldRow {
                        pub_id,
                        object_id: claim.object_id,
                        kind: ReservationHoldKind::Reuse,
                    }));
                    classifications.push(ClaimClassification {
                        object_id: claim.object_id,
                        upload: false,
                    });
                    continue;
                }
                if object.as_ref().is_some_and(|row| {
                    matches!(row.state, ObjectState::DeletePending | ObjectState::Deleted)
                }) {
                    return Err(publish_conflict(format!(
                        "delete_pending_reuse:{}",
                        engram_core::cloud::rows::object_cursor(&claim.object_id)
                    )));
                }
                if object
                    .as_ref()
                    .is_some_and(|row| row.state == ObjectState::Claimed)
                    && existing_pending
                        .as_ref()
                        .is_some_and(|binding| binding.pub_id != pub_id)
                {
                    return Err(publish_conflict(format!(
                        "upload_not_yet_live:{}",
                        engram_core::cloud::rows::object_cursor(&claim.object_id)
                    )));
                }
                let exact_retry = object.as_ref().is_some_and(|row| {
                    row.state == ObjectState::Claimed
                        && row.object_type == claim.object_type
                        && row.wire_len == claim.wire_len
                        && row.wire_b3 == claim.wire_b3
                }) && existing_pending
                    .as_ref()
                    .is_some_and(|binding| binding.pub_id == pub_id);
                if exact_retry {
                    classifications.push(ClaimClassification {
                        object_id: claim.object_id,
                        upload: true,
                    });
                    continue;
                }
                if object.is_some() || existing_pending.is_some() {
                    return Err(publish_conflict("object_id_bound_differently"));
                }
                claimed_bytes = claimed_bytes
                    .checked_add(claim.wire_len)
                    .ok_or_else(|| publish_invalid("claim byte total overflow"))?;
                let pending_row = PendingRow {
                    in_closure: false,
                    pub_id,
                    object_id: claim.object_id,
                    object_type: claim.object_type,
                    wire_len: claim.wire_len,
                    wire_b3: claim.wire_b3,
                    state: ObjectState::Claimed,
                };
                effects.push(Effect::InsertObject(ObjectRow {
                    object_id: claim.object_id,
                    object_type: claim.object_type,
                    state: ObjectState::Claimed,
                    wire_len: claim.wire_len,
                    wire_b3: claim.wire_b3,
                    upload_seq: 0,
                    refcount: 0,
                    unreferenced_since: None,
                    session_provenance: None,
                    claim_expiry: Some(reservation.expires_at),
                }));
                effects.push(Effect::InsertPending(pending_row));
                effects.push(Effect::InsertReservationHold(ReservationHoldRow {
                    pub_id,
                    object_id: claim.object_id,
                    kind: ReservationHoldKind::Upload,
                }));
                classifications.push(ClaimClassification {
                    object_id: claim.object_id,
                    upload: true,
                });
            }
            if claimed_bytes > reservation.unspent_allotment {
                return Err(publish_conflict(
                    "publication uploads exceed reserved bytes",
                ));
            }
            reservation.unspent_allotment -= claimed_bytes;
            effects.push(Effect::UpdateReservation {
                pub_id,
                state: ReservationState::Open,
                unspent: reservation.unspent_allotment,
            });
            let uploads = upload_claim_count(&effects);
            rows.apply(&effects)?;
            Ok(Ok(PublishReply::Claimed {
                classifications,
                uploads,
            }))
        }
        PublishRequest::HeadCasBegin {
            entry_count,
            object_count,
            support_count,
            commitment,
            pub_id,
            device,
            rank,
            manifest_id,
            expected_manifest_id,
            head_hash,
        } => {
            let reservation = rows
                .reservation(&pub_id)?
                .ok_or_else(|| publish_conflict("reservation_missing"))?;
            if reservation.state != ReservationState::Open || reservation.expires_at <= now {
                return Err(publish_conflict("reservation_expired"));
            }
            if rows.head(&device)?.map(|head| head.manifest_id) != expected_manifest_id {
                return Err(publish_conflict("head_cas_mismatch"));
            }
            let counts = engram_core::client_ops::PublicationCounts {
                entries: entry_count,
                objects: object_count,
                support: support_count,
            };
            counts.validate().map_err(publish_invalid)?;
            if let Some(staged) = rows.staged_settlement(&pub_id)? {
                // A begin whose reply was lost has already installed its
                // generation and staged row, so the client's retry arrives
                // here. Refusing it wedged a fully uploaded publication in
                // production: the first begin committed as the Durable Object
                // went away, and every retry was then refused until the
                // reservation expired and the whole upload was discarded. The
                // retry is the same request, so answer it the same way, but
                // only when everything the first begin fixed matches exactly.
                // Any difference is a different publication reusing the id,
                // and stays refused.
                let replay = staged.device == device
                    && staged.rank == rank
                    && staged.manifest_id == manifest_id
                    && staged.head_hash == head_hash
                    && staged.parent_manifest_id == expected_manifest_id
                    && staged.counts == counts
                    && staged.commitment == commitment;
                if replay {
                    return Ok(Ok(PublishReply::HeadCasBegun));
                }
                return Err(publish_conflict("publication_declaration_exists"));
            }
            if rows.generation(&device, rank)?.is_some() {
                return Err(publish_conflict("generation_already_exists"));
            }
            let manifest = rows
                .object(&manifest_id)?
                .ok_or_else(|| publish_conflict("upload_unverified"))?;
            if manifest.object_type != engram_core::envelope::ObjectType::Manifest as u8
                || !matches!(manifest.state, ObjectState::Claimed | ObjectState::Live)
            {
                return Err(publish_conflict("manifest_unverified"));
            }
            let manifest_binding = rows
                .pending_bindings(&IdSet::new(vec![manifest_id])?)?
                .pop()
                .flatten();
            let mut effects = Vec::new();
            if manifest.state == ObjectState::Claimed {
                let mut binding = manifest_binding
                    .filter(|binding| binding.pub_id == pub_id)
                    .ok_or_else(|| publish_conflict("upload_unverified"))?;
                binding.in_closure = true;
                effects.push(Effect::InsertPending(binding));
            }
            effects.extend([
                Effect::InsertGeneration(GenerationRow {
                    device,
                    rank,
                    manifest_id,
                    commit_hash: head_hash,
                    parent_manifest_id: expected_manifest_id,
                    published_at: now,
                    key_epoch: 0,
                    state: GenerationState::Staged,
                    retire_after: None,
                }),
                Effect::SetStagedSettlement(StagedRow::begun(
                    pub_id,
                    device,
                    rank,
                    manifest_id,
                    head_hash,
                    expected_manifest_id,
                    now,
                    counts,
                    commitment,
                )),
                Effect::SetTask(TaskRow {
                    kind: TaskKind::HeadCas,
                    cursor: Some(format!(
                        "{}|0",
                        engram_core::cloud::rows::object_cursor(&pub_id)
                    )),
                    deadline: reservation.expires_at,
                }),
            ]);
            rows.apply(&effects)?;
            Ok(Ok(PublishReply::HeadCasBegun))
        }
        PublishRequest::HeadCasPage {
            pub_id,
            cursor,
            records,
        } => head_cas_page(rows, pub_id, cursor, records, now),
        PublishRequest::HeadCasCommit {
            pub_id,
            device,
            rank,
            manifest_id,
            head_hash,
        } => {
            let staged = rows
                .staged_settlement(&pub_id)?
                .ok_or_else(|| publish_conflict("head_cas_not_begun"))?;
            if staged.device != device
                || staged.rank != rank
                || staged.manifest_id != manifest_id
                || staged.head_hash != head_hash
            {
                return Err(publish_conflict("head_cas_staging_mismatch"));
            }
            let reservation = rows
                .reservation(&pub_id)?
                .ok_or_else(|| publish_conflict("reservation_missing"))?;
            if reservation.state != ReservationState::Open || reservation.expires_at <= now {
                return Err(publish_conflict("reservation_expired"));
            }
            let total = staged
                .counts
                .total()
                .ok_or_else(|| publish_invalid("publication_counts_overflow"))?;
            // Pages still to come are not a fault in the publication: the
            // client can send them and commit again.
            if staged.cursor != total {
                return Err(publish_conflict("publication_incomplete"));
            }
            // Every page arrived, so what they delivered is final. A stream
            // that does not match its commitment, or whose membership counts
            // disagree with what the pages installed, can never commit.
            // Abort it so its rollback runs now instead of at expiry.
            let refusal = if staged.running_hash != staged.commitment {
                Some("publication_commitment_mismatch")
            } else if staged.objects_supported != staged.counts.objects {
                Some("publication_object_without_support")
            } else if rows.entry_edge_count_mismatch(&staged.device, staged.rank)? {
                Some("publication_entry_count_mismatch")
            } else {
                None
            };
            if let Some(refusal) = refusal {
                return abort_staged_publication(
                    rows,
                    &staged,
                    &reservation,
                    now,
                    publish_invalid(refusal),
                );
            }
            let mut registers = rows.registers()?;
            registers.used_bytes = registers
                .used_bytes
                .checked_sub(reservation.unspent_allotment)
                .ok_or_else(|| publish_invalid("quota accounting underflow"))?;
            registers.current_rank = registers.current_rank.max(rank);
            rows.apply(&[
                Effect::UpdateReservation {
                    pub_id,
                    state: ReservationState::Committed,
                    unspent: 0,
                },
                Effect::UpdateGenerationState {
                    dev: device,
                    rank,
                    state: GenerationState::Retained,
                },
                Effect::UpsertHead(HeadRow {
                    device,
                    rank,
                    manifest_id,
                    head_hash,
                }),
                Effect::RemoveReservationHolds(pub_id),
                Effect::ClearStagedSettlement(pub_id),
                Effect::ClearTask(TaskKind::HeadCas),
                Effect::ClearPublicationReplay(pub_id),
                Effect::SetTask(TaskRow {
                    kind: TaskKind::PublicationMaterialize,
                    cursor: Some(engram_core::cloud::rows::object_cursor(&pub_id)),
                    deadline: now,
                }),
                Effect::UpdateRegisters(registers),
            ])?;
            Ok(Ok(PublishReply::HeadCasCommitted))
        }
        PublishRequest::JournalAppend {
            device,
            seq,
            object_id,
            kind,
            body_hash,
        } => {
            if let Some(existing) = rows.journal_record(&device, seq)? {
                return if existing.object_id == object_id
                    && existing.kind == kind
                    && existing.body_hash == body_hash
                {
                    Ok(Ok(PublishReply::JournalAppended))
                } else {
                    Err(publish_conflict("journal_sequence_bound_differently"))
                };
            }
            let expected = rows.journal_tail(&device)?.map_or(0, |tail| tail.seq + 1);
            if seq != expected {
                return Err(publish_conflict("journal_sequence_gap"));
            }
            rows.apply(&[Effect::InsertJournal(JournalRow {
                seq,
                device,
                object_id,
                kind,
                body_hash,
            })])?;
            Ok(Ok(PublishReply::JournalAppended))
        }
    }
}

/// Install one fixed page of a staged publication's declaration.
///
/// The declaration is never stored whole: each page is checked against what
/// the staged row carries forward (the section counts, the last record's
/// order key, the commitment chain) and against rows earlier pages
/// installed, and `HeadCasCommit` checks the totals. A retry of an
/// installed page and a page at the wrong cursor are refused without
/// touching the publication, before any structural check, so a client can
/// resume. Every other refusal is structural (the page can never be right),
/// and aborts the publication (see [`abort_staged_publication`]).
fn head_cas_page<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    cursor: u64,
    records: Vec<PublicationRecord>,
    now: u64,
) -> R<Result<PublishReply, RowsError>> {
    let staged = rows
        .staged_settlement(&pub_id)?
        .ok_or_else(|| publish_conflict("head_cas_not_begun"))?;
    let open_reservation = |rows: &S| -> R<ReservationRow> {
        let reservation = rows
            .reservation(&pub_id)?
            .ok_or_else(|| publish_conflict("reservation_missing"))?;
        if reservation.state != ReservationState::Open || reservation.expires_at <= now {
            return Err(publish_conflict("reservation_expired"));
        }
        Ok(reservation)
    };
    let page_len = records.len() as u64;
    let replayed_end = cursor.saturating_add(page_len);
    if replayed_end <= staged.cursor {
        // A page already installed, retried because its reply was lost (or
        // because a replayed begin restarted the client at zero). This also
        // covers a partial final page, whose end is the stream's end rather
        // than a page boundary. Answer it as it was answered the first time,
        // installing nothing, but only if it is exactly the page that was
        // installed at that position.
        open_reservation(rows)?;
        let page_index = cursor / PUBLISH_BATCH_CAP as u64;
        let same = staged.counts.page_len(cursor) == Some(page_len)
            && match engram_core::client_ops::fold_publication_page(&[0; 32], page_index, &records)
            {
                Ok(fold) => rows.publication_page_digest(&pub_id, page_index)? == Some(fold.digest),
                Err(_) => false,
            };
        if !same {
            return Err(publish_conflict("publication_page_mismatch"));
        }
        return Ok(Ok(PublishReply::HeadCasPageReady {
            next_cursor: replayed_end,
        }));
    }
    if staged.cursor != cursor {
        return Err(publish_conflict("publication_cursor_mismatch"));
    }
    let reservation = open_reservation(rows)?;
    match page_effects(rows, &staged, &records)? {
        Ok((mut effects, next)) => {
            effects.push(Effect::SetTask(TaskRow {
                kind: TaskKind::HeadCas,
                cursor: Some(format!(
                    "{}|{}",
                    engram_core::cloud::rows::object_cursor(&pub_id),
                    next.cursor
                )),
                deadline: reservation.expires_at,
            }));
            let next_cursor = next.cursor;
            effects.push(Effect::SetStagedSettlement(next));
            rows.apply(&effects)?;
            Ok(Ok(PublishReply::HeadCasPageReady { next_cursor }))
        }
        Err(refusal) => abort_staged_publication(rows, &staged, &reservation, now, refusal),
    }
}

/// Check one page at the staged cursor and build its row effects and the
/// staged row after it. The outer `Err` is a storage failure; the inner one
/// a structural refusal.
fn page_effects<S: AccountRows>(
    rows: &S,
    staged: &StagedRow,
    records: &[PublicationRecord],
) -> R<Result<(Vec<Effect>, StagedRow), RowsError>> {
    use std::collections::{BTreeMap, BTreeSet};

    // Fixed framing: page k is records [256k, min(256(k+1), total)). Both
    // sides fold the commitment over exactly these pages.
    if staged.counts.page_len(staged.cursor) != Some(records.len() as u64) {
        return Ok(Err(publish_invalid("publication_page_framing")));
    }
    let page_index = staged.cursor / PUBLISH_BATCH_CAP as u64;
    let fold = match engram_core::client_ops::fold_publication_page(
        &staged.running_hash,
        page_index,
        records,
    ) {
        Ok(fold) => fold,
        Err(refusal) => return Ok(Err(publish_invalid(refusal))),
    };

    // Position and order, before any read. Strictly increasing keys within a
    // section rule out duplicates, across pages too (the staged row carries
    // the last key forward), without looking anything up.
    let mut last_key = staged.last_key.clone();
    for (offset, record) in records.iter().enumerate() {
        let index = staged.cursor + offset as u64;
        if staged.counts.section_at(index) != Some(record.section()) {
            return Ok(Err(publish_invalid("publication_record_out_of_position")));
        }
        let key = record.order_key();
        if !staged.counts.starts_section(index) && key <= last_key {
            return Ok(Err(publish_invalid("publication_record_out_of_order")));
        }
        last_key = key;
    }

    // Closure members: every one must be an object this publication claimed
    // (or an exact live one it reuses), and never the manifest.
    let claims = records
        .iter()
        .filter_map(|record| match record {
            PublicationRecord::Object(claim) => Some(claim),
            _ => None,
        })
        .collect::<Vec<_>>();
    let ids =
        IdSet::<PUBLISH_BATCH_CAP>::new(claims.iter().map(|claim| claim.object_id).collect())?;
    let objects = rows.objects(&ids)?;
    let pending = rows.pending_bindings(&ids)?;
    let mut bindings = BTreeMap::new();
    for ((claim, object), binding) in claims.iter().zip(objects).zip(pending) {
        if claim.object_id == staged.manifest_id {
            return Ok(Err(publish_invalid("publication_manifest_in_closure")));
        }
        let Some(object) = object else {
            return Ok(Err(publish_conflict("upload_unverified")));
        };
        if let Err(refusal) = backup_object_admission(&object) {
            return Ok(Err(refusal));
        }
        if !engram_core::cloud::gateway::is_closure_member_type(object.object_type) {
            return Ok(Err(publish_invalid("not a closure-member type")));
        }
        if object.object_type != claim.object_type
            || object.wire_len != claim.wire_len
            || object.wire_b3 != claim.wire_b3
            || !matches!(object.state, ObjectState::Claimed | ObjectState::Live)
        {
            return Ok(Err(publish_conflict("upload_unverified")));
        }
        if object.state == ObjectState::Claimed
            && binding
                .as_ref()
                .is_none_or(|binding| binding.pub_id != staged.pub_id)
        {
            return Ok(Err(publish_conflict("upload_unverified")));
        }
        if let Some(binding) = binding {
            bindings.insert(claim.object_id, binding);
        }
    }

    // Storage reads cannot see rows this page introduces until the batch is
    // applied, so the page keeps its own view of them: entries it declares
    // (with whether each is Captured), objects it declares, and, per object
    // an edge touches, its support count before the page and the edges this
    // page adds.
    let mut page_entries = BTreeMap::<EntryPseudonym, bool>::new();
    let entry_ids = IdSet::new(
        records
            .iter()
            .filter_map(|record| match record {
                PublicationRecord::Support(edge) => Some(edge.entry_pseudonym),
                _ => None,
            })
            .collect(),
    )?;
    let stored_entries = entry_ids
        .iter()
        .copied()
        .zip(rows.generation_entries_by_ids(&staged.device, staged.rank, &entry_ids)?)
        .map(|(id, row)| (id, row.map(|entry| entry.disposition == 0)))
        .collect::<BTreeMap<_, _>>();
    let support_ids = IdSet::new(
        records
            .iter()
            .filter_map(|record| match record {
                PublicationRecord::Support(edge) => Some(edge.object_id),
                _ => None,
            })
            .collect(),
    )?;
    let stored_support = rows
        .support(&staged.device, staged.rank, &support_ids)?
        .into_iter()
        .map(|row| (row.object_id, row.active_entries))
        .collect::<BTreeMap<_, _>>();
    let mut page_objects = BTreeSet::<ObjectId>::new();
    let mut edge_counts = BTreeMap::<ObjectId, (u64, u64)>::new();
    let mut effects = Vec::new();
    for record in records {
        match record {
            PublicationRecord::Entry(entry) => {
                let disposition = match entry.disposition {
                    PublicationDisposition::Captured => 0,
                    PublicationDisposition::Skipped(_) => 1,
                    PublicationDisposition::Excluded(_) => 2,
                };
                page_entries.insert(entry.entry_pseudonym, disposition == 0);
                effects.push(Effect::InsertGenerationEntry(GenerationEntryRow {
                    device: staged.device,
                    rank: staged.rank,
                    entry_pseudonym: entry.entry_pseudonym,
                    disposition,
                    object_count: entry.object_count,
                    entry_state: EntryState::Retained,
                }));
            }
            PublicationRecord::Object(claim) => {
                page_objects.insert(claim.object_id);
                if let Some(mut binding) = bindings.remove(&claim.object_id) {
                    binding.in_closure = true;
                    effects.push(Effect::InsertPending(binding));
                }
                effects.push(Effect::InsertSupport(SupportRow {
                    device: staged.device,
                    rank: staged.rank,
                    object_id: claim.object_id,
                    active_entries: 0,
                }));
                effects.push(Effect::UpdateObjectRefcount {
                    id: claim.object_id,
                    delta: 1,
                });
                effects.push(Effect::UpdateObjectUnreferencedSince {
                    id: claim.object_id,
                    at: None,
                });
            }
            PublicationRecord::Support(edge) => {
                let captured = match page_entries.get(&edge.entry_pseudonym) {
                    Some(captured) => Some(*captured),
                    None => stored_entries.get(&edge.entry_pseudonym).copied().flatten(),
                };
                match captured {
                    None => return Ok(Err(publish_invalid("publication_support_entry_missing"))),
                    Some(false) => {
                        return Ok(Err(publish_invalid("publication_support_not_captured")))
                    }
                    Some(true) => {}
                }
                let counted = match edge_counts.get_mut(&edge.object_id) {
                    Some(counted) => counted,
                    None => {
                        let before = if page_objects.contains(&edge.object_id) {
                            0
                        } else {
                            match stored_support.get(&edge.object_id) {
                                Some(count) => *count,
                                None => {
                                    return Ok(Err(publish_invalid(
                                        "publication_support_object_missing",
                                    )))
                                }
                            }
                        };
                        edge_counts.entry(edge.object_id).or_insert((before, 0))
                    }
                };
                counted.1 += 1;
                effects.push(Effect::InsertEntrySupport {
                    dev: staged.device,
                    rank: staged.rank,
                    entry: edge.entry_pseudonym,
                    id: edge.object_id,
                });
                effects.push(Effect::UpdateSupportActiveEntries {
                    dev: staged.device,
                    rank: staged.rank,
                    id: edge.object_id,
                    delta: 1,
                });
                effects.push(Effect::UpdateEntryEdgesSeen {
                    dev: staged.device,
                    rank: staged.rank,
                    entry: edge.entry_pseudonym,
                    delta: 1,
                });
            }
        }
    }
    // An object counts as supported once, when its first edge arrives: two
    // edges to one object in one page must not stand in for another object
    // that has none.
    let newly_supported = edge_counts
        .values()
        .filter(|(before, added)| *before == 0 && *added > 0)
        .count() as u64;
    effects.push(Effect::InsertPublicationPage {
        pub_id: staged.pub_id,
        page_index,
        digest: fold.digest,
    });
    let mut next = staged.clone();
    next.cursor = staged.cursor + records.len() as u64;
    next.running_hash = fold.running;
    next.last_key = last_key;
    next.objects_supported = staged.objects_supported.saturating_add(newly_supported);
    Ok(Ok((effects, next)))
}

/// Abort a staged publication after a structural refusal.
///
/// Without this, a refusal after `HeadCasBegin` would leave the staged
/// generation holding its (device, rank) until the reservation expires, 12
/// to 48 hours later. One atomic batch marks the reservation Expired and
/// makes the `HeadCas` task due now at the same cursor, so the next alarm
/// runs the staged rollback (`expire_staged_publication_page`), which
/// unwinds the generation and refunds the reservation. Both writes are
/// needed: the rollback refuses a reservation whose stored state is not
/// Expired, and the alarm is armed immediately only for a due task. The
/// caller must commit this batch and still answer with `refusal`.
fn abort_staged_publication<S: AccountRows>(
    rows: &mut S,
    staged: &StagedRow,
    reservation: &ReservationRow,
    now: u64,
    refusal: RowsError,
) -> R<Result<PublishReply, RowsError>> {
    rows.apply(&[
        Effect::UpdateReservation {
            pub_id: staged.pub_id,
            state: ReservationState::Expired,
            unspent: reservation.unspent_allotment,
        },
        Effect::SetTask(TaskRow {
            kind: TaskKind::HeadCas,
            cursor: Some(format!(
                "{}|{}",
                engram_core::cloud::rows::object_cursor(&staged.pub_id),
                staged.cursor
            )),
            deadline: now,
        }),
    ])?;
    Ok(Err(refusal))
}

#[derive(Debug, Clone, Deserialize)]
struct V2ObjectSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    object_type: i64,
    state: i64,
    wire_len: i64,
    #[serde(with = "serde_bytes")]
    wire_b3: Vec<u8>,
    upload_seq: i64,
    refcount: i64,
    unreferenced_since: Option<i64>,
    session_provenance: Option<String>,
    claim_expiry: Option<i64>,
}

fn optional_bytes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<u8>>, D::Error> {
    Option::<serde_bytes::ByteBuf>::deserialize(deserializer)
        .map(|value| value.map(serde_bytes::ByteBuf::into_vec))
}

#[derive(Debug, Clone, Deserialize)]
struct V2BatchObjectSqlRow {
    #[serde(flatten)]
    object: V2ObjectSqlRow,
    #[serde(default, deserialize_with = "optional_bytes")]
    binding_id: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "optional_bytes")]
    binding_pub: Option<Vec<u8>>,
    binding_type: Option<i64>,
    binding_len: Option<i64>,
    #[serde(default, deserialize_with = "optional_bytes")]
    binding_digest: Option<Vec<u8>>,
    binding_state: Option<i64>,
    in_closure: Option<i64>,
    #[serde(default, deserialize_with = "optional_bytes")]
    publication_id: Option<Vec<u8>>,
    publication_state: Option<i64>,
    publication_expires: Option<i64>,
    publication_bytes: Option<i64>,
    publication_unspent: Option<i64>,
    publication_created: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2PendingSqlRow {
    in_closure: i64,
    #[serde(with = "serde_bytes")]
    pub_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    object_type: i64,
    wire_len: i64,
    #[serde(with = "serde_bytes")]
    wire_b3: Vec<u8>,
    state: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2HoldSqlRow {
    #[serde(with = "serde_bytes")]
    pub_id: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2RetiredSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    retired_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2ReservationSqlRow {
    #[serde(with = "serde_bytes")]
    pub_id: Vec<u8>,
    state: i64,
    bytes: i64,
    unspent_allotment: i64,
    created_at: i64,
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
struct ReservationExpirySqlRow {
    expires_at: i64,
}

#[derive(Debug, Deserialize)]
struct SessionClaimIdSqlRow {
    claim_expiry: i64,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2HeadSqlRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    head_hash: Vec<u8>,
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
struct V2StagedSqlRow {
    #[serde(with = "serde_bytes")]
    pub_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    head_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    parent_manifest_id: Option<Vec<u8>>,
    cursor: i64,
    staged_at: i64,
    entry_count: i64,
    object_count: i64,
    support_count: i64,
    #[serde(with = "serde_bytes")]
    commitment: Vec<u8>,
    #[serde(with = "serde_bytes")]
    running_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    last_key: Vec<u8>,
    objects_supported: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2TaskSqlRow {
    cursor: Option<String>,
    deadline: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2ObjectTotalsSqlRow {
    state: i64,
    objects: i64,
    bytes: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2RegistersSqlRow {
    account_generation: i64,
    delete_episode_seq: i64,
    used_bytes: i64,
    stream_bytes: i64,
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
struct V2GenerationSqlRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    commit_hash: Vec<u8>,
    #[serde(with = "serde_bytes")]
    parent_manifest_id: Option<Vec<u8>>,
    published_at: i64,
    key_epoch: i64,
    state: i64,
    cursor: Option<String>,
    retire_after: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2GenerationEntrySqlRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
    #[serde(with = "serde_bytes")]
    entry_pseudonym: Vec<u8>,
    disposition: i64,
    object_count: i64,
    entry_state: i64,
    state_at: Option<i64>,
    cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2FloorReleaseSqlRow {
    rank: i64,
    at: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2PairSqlRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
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

#[derive(Debug, Clone, Deserialize)]
struct V2CountSqlRow {
    count: Option<i64>,
}

pub(crate) const ACCOUNT_STATE_COUNT_SQL: &str =
    "SELECT objects AS count FROM v2_object_totals WHERE state=?";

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
struct V2SessionWatermarkSqlRow {
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    watermark: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2IndexRegistrationSqlRow {
    wire: String,
}
#[derive(Debug, Clone, Deserialize)]
struct V2IndexChildSqlRow {
    #[serde(with = "serde_bytes")]
    child_id: Vec<u8>,
    kind: String,
}

#[derive(Debug, Clone, Deserialize)]
struct V2SessionRootSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
}

#[derive(serde::Deserialize)]
struct SessionRootDeviceSqlRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
}

#[derive(Deserialize)]
struct SessionHoldSqlRow {
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
struct V2SupportSqlRow {
    #[serde(with = "serde_bytes")]
    device: Vec<u8>,
    rank: i64,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    active_entries: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2ObjectIdSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
struct V2DeleteSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    scheduled_at: i64,
    token: String,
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

pub(crate) fn object_state(value: i64) -> R<ObjectState> {
    match value {
        0 => Ok(ObjectState::Claimed),
        1 => Ok(ObjectState::Live),
        2 => Ok(ObjectState::DeletePending),
        3 => Ok(ObjectState::ProtectedUnknown),
        4 => Ok(ObjectState::Deleted),
        _ => Err(RowsError::InvalidInput("unknown object state".into())),
    }
}

pub(crate) const fn object_state_code(value: ObjectState) -> i64 {
    match value {
        ObjectState::Claimed => 0,
        ObjectState::Live => 1,
        ObjectState::DeletePending => 2,
        ObjectState::ProtectedUnknown => 3,
        ObjectState::Deleted => 4,
    }
}

pub(crate) fn reservation_state(value: i64) -> R<ReservationState> {
    match value {
        0 => Ok(ReservationState::Open),
        1 => Ok(ReservationState::Committed),
        2 => Ok(ReservationState::Expired),
        _ => Err(RowsError::InvalidInput("unknown reservation state".into())),
    }
}

pub(crate) const fn reservation_state_code(value: ReservationState) -> i64 {
    match value {
        ReservationState::Open => 0,
        ReservationState::Committed => 1,
        ReservationState::Expired => 2,
    }
}

pub(crate) const fn hold_kind_code(value: ReservationHoldKind) -> i64 {
    match value {
        ReservationHoldKind::Upload => 0,
        ReservationHoldKind::Reuse => 1,
    }
}

pub(crate) const fn task_kind_code(value: TaskKind) -> i64 {
    match value {
        TaskKind::Reconstruction => 0,
        TaskKind::Freeze => 1,
        TaskKind::Rescue => 2,
        TaskKind::Retirement => 3,
        TaskKind::ExpirySweep => 4,
        TaskKind::Demotion => 5,
        TaskKind::DeleteClaim => 6,
        TaskKind::DeleteExecute => 7,
        TaskKind::IntentRevoke => 8,
        TaskKind::GenerationGc => 9,
        TaskKind::ReattestAbort => 10,
        TaskKind::HeadCas => 11,
        TaskKind::PublicationMaterialize => 12,
        TaskKind::Reattest => 13,
        TaskKind::ReservationSweep => 14,
    }
}

const fn is_publication_task_kind(kind: TaskKind) -> bool {
    matches!(
        kind,
        TaskKind::HeadCas | TaskKind::ExpirySweep | TaskKind::PublicationMaterialize
    )
}

fn publication_task_key_from_cursor(kind: TaskKind, cursor: Option<&str>) -> R<String> {
    if !is_publication_task_kind(kind) {
        return Ok(String::new());
    }
    let cursor = cursor
        .ok_or_else(|| RowsError::InvalidInput("publication task has no publication".into()))?;
    let publication = match kind {
        TaskKind::HeadCas | TaskKind::ExpirySweep => {
            cursor.split_once('|').map(|(publication, _)| publication)
        }
        TaskKind::PublicationMaterialize => Some(
            cursor
                .split_once(':')
                .map_or(cursor, |(publication, _)| publication),
        ),
        _ => unreachable!("publication task kind checked above"),
    }
    .ok_or_else(|| RowsError::InvalidInput("publication task cursor is invalid".into()))?;
    if publication.len() != 32 || !publication.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RowsError::InvalidInput(
            "publication task cursor is invalid".into(),
        ));
    }
    Ok(publication.to_ascii_lowercase())
}

fn publication_task_key_from_effects(effects: &[Effect]) -> R<Option<String>> {
    let keys = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::RemoveReservationHolds(id)
            | Effect::ClearPublicationReplay(id)
            | Effect::ClearStagedSettlement(id)
            | Effect::UpdateReservation { pub_id: id, .. } => Some(object_cursor(id)),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>();
    // ClearTask has no explicit publication identity, so an ambiguous batch must not guess.
    if keys.len() > 1
        && effects.iter().any(
            |effect| matches!(effect,Effect::ClearTask(kind) if is_publication_task_kind(*kind)),
        )
    {
        return Err(RowsError::InvalidInput(
            "publication_task_clear_ambiguous".into(),
        ));
    }
    Ok(keys.into_iter().next())
}

fn generation_state(value: i64, cursor: Option<String>) -> R<GenerationState> {
    match value {
        0 => Ok(GenerationState::Staged),
        1 => Ok(GenerationState::Retained),
        2 => Ok(GenerationState::Deleting(cursor)),
        _ => Err(RowsError::InvalidInput("unknown generation state".into())),
    }
}

fn generation_state_columns(value: &GenerationState) -> (i64, SqlParam) {
    match value {
        GenerationState::Staged => (0, SqlParam::Null),
        GenerationState::Retained => (1, SqlParam::Null),
        GenerationState::Deleting(cursor) => {
            (2, cursor.clone().map_or(SqlParam::Null, SqlParam::Text))
        }
    }
}

fn entry_state(value: i64, state_at: Option<i64>, cursor: Option<String>) -> R<EntryState> {
    match value {
        0 => Ok(EntryState::Retained),
        1 => {
            let timestamp = state_at
                .ok_or_else(|| RowsError::Storage("quarantine_timestamp_missing".into()))?;
            Ok(EntryState::Quarantined(u64::try_from(timestamp).map_err(
                |_| RowsError::Storage("negative_quarantine_timestamp".into()),
            )?))
        }
        2 => Ok(EntryState::Retiring(cursor)),
        3 => Ok(EntryState::Rescuing(cursor)),
        4 => Ok(EntryState::Retired),
        5 => Ok(EntryState::Lost),
        _ => Err(RowsError::InvalidInput("unknown entry state".into())),
    }
}

fn decode_generation_row(row: &V2GenerationSqlRow) -> R<GenerationRow> {
    Ok(GenerationRow {
        device: fixed(row.device.clone(), "device")?,
        rank: row.rank as u64,
        manifest_id: fixed(row.manifest_id.clone(), "manifest_id")?,
        commit_hash: fixed(row.commit_hash.clone(), "commit_hash")?,
        parent_manifest_id: row
            .parent_manifest_id
            .clone()
            .map(|value| fixed(value, "parent_manifest_id"))
            .transpose()?,
        published_at: row.published_at as u64,
        key_epoch: row.key_epoch as u32,
        state: generation_state(row.state, row.cursor.clone())?,
        retire_after: row.retire_after.map(|value| value as u64),
    })
}

fn decode_generation_entry_row(row: &V2GenerationEntrySqlRow) -> R<GenerationEntryRow> {
    Ok(GenerationEntryRow {
        device: fixed(row.device.clone(), "device")?,
        rank: row.rank as u64,
        entry_pseudonym: fixed(row.entry_pseudonym.clone(), "entry_pseudonym")?,
        disposition: row.disposition as u8,
        object_count: row.object_count as u64,
        entry_state: entry_state(row.entry_state, row.state_at, row.cursor.clone())?,
    })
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

fn hex_cursor(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn timed_cursor(cursor: Option<Cursor>) -> R<Option<(i64, [u8; 16])>> {
    cursor
        .map(|cursor| {
            let (time, key) = cursor
                .split_once('|')
                .ok_or_else(|| RowsError::InvalidInput("invalid_expiry_cursor".into()))?;
            let time = time
                .parse::<u64>()
                .map_err(|_| RowsError::InvalidInput("invalid_expiry_cursor".into()))?;
            let key = cursor_blob::<16>(Some(key.to_owned()))?
                .ok_or_else(|| RowsError::InvalidInput("invalid_expiry_cursor".into()))?;
            Ok((sql_i64(time)?, key))
        })
        .transpose()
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

fn entry_state_columns(value: &EntryState) -> R<(i64, SqlParam, SqlParam)> {
    Ok(match value {
        EntryState::Retained => (0, SqlParam::Null, SqlParam::Null),
        EntryState::Quarantined(at) => (1, SqlParam::Integer(sql_i64(*at)?), SqlParam::Null),
        EntryState::Retiring(cursor) => (
            2,
            SqlParam::Null,
            cursor.clone().map_or(SqlParam::Null, SqlParam::Text),
        ),
        EntryState::Rescuing(cursor) => (
            3,
            SqlParam::Null,
            cursor.clone().map_or(SqlParam::Null, SqlParam::Text),
        ),
        EntryState::Retired => (4, SqlParam::Null, SqlParam::Null),
        EntryState::Lost => (5, SqlParam::Null, SqlParam::Null),
    })
}

/// SqlRows implementation of AccountRows trait holding CountingSql.
pub struct SqlRows<B: SqlBackend> {
    request_now: u64,
    product_meters: bool,
    product_test_clock: bool,
    counting: CountingSql<B>,
    schema_ready: Arc<std::sync::atomic::AtomicBool>,
    index_schema_ready: Arc<std::sync::atomic::AtomicBool>,
    agent_sync_schema_ready: Arc<std::sync::atomic::AtomicBool>,
    fence_registers: Arc<Mutex<Option<(u64, V2RegistersSqlRow)>>>,
}

impl<B: SqlBackend> SqlRows<B> {
    fn session_attest_schema_exists(&self) -> R<bool> {
        match self.counting.query_typed::<serde_json::Value>(
            "SELECT seq FROM v2_session_attested_seq LIMIT 0",
            &[],
        ) {
            Ok(_) => Ok(true),
            Err(error) if error.contains("no such table: v2_session_attested_seq") => Ok(false),
            Err(error) => Err(RowsError::Storage(error)),
        }
    }
    // Settlement holds protect the objects a session head the account has
    // accepted but not yet settled names, so reclamation can't delete them
    // while settlement is pending. Only session routes create these tables,
    // so an account that never used sessions keeps none; and if the first
    // write that would create them rolls back, reads must still see no holds.
    fn session_hold_schema_exists(&self) -> R<bool> {
        match self.counting.query_typed::<serde_json::Value>(
            "SELECT h.object_id FROM v2_session_hold_roots h,v2_session_hold_sets LIMIT 0",
            &[],
        ) {
            Ok(_) => Ok(true),
            Err(error)
                if error.contains("no such table: v2_session_hold_roots")
                    || error.contains("no such table: v2_session_hold_sets") =>
            {
                Ok(false)
            }
            Err(error) => Err(RowsError::Storage(error)),
        }
    }

    fn ensure_session_hold_schema(&self) -> R<()> {
        if self.session_hold_schema_exists()? {
            return Ok(());
        }
        for statement in [
            "CREATE TABLE IF NOT EXISTS v2_session_hold_sets (session_ref BLOB NOT NULL, holder BLOB NOT NULL, value TEXT NOT NULL, PRIMARY KEY(session_ref,holder))",
            "CREATE TABLE IF NOT EXISTS v2_session_hold_roots (session_ref BLOB NOT NULL, holder BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY(session_ref,holder,object_id))",
            "CREATE INDEX IF NOT EXISTS v2_session_hold_roots_object ON v2_session_hold_roots(object_id)",
        ] { self.counting.exec_direct(statement, &[]).map_err(RowsError::Storage)?; }
        Ok(())
    }

    // Follow reverse membership edges for one object, not every child of
    // every held index. The same predicate is correlated to each expiry
    // candidate so an unrelated large hold cannot inflate a sweep page.
    // Explicit reverse probes avoid relying on UNION predicate push-down in Cloudflare's SQLite build.
    fn session_hold_match_sql(&self, object_id: &str) -> R<String> {
        if !self.session_hold_schema_exists()? {
            return Ok("0".into());
        }
        let direct = format!("SELECT 1 FROM v2_session_hold_roots h WHERE h.object_id={object_id}");
        if !self.index_membership_schema_exists()? {
            return Ok(format!("EXISTS ({direct})"));
        }
        Ok(format!("EXISTS ({direct} OR h.object_id IN (SELECT m.index_id FROM v2_index_members m JOIN v2_index_registrations r ON r.index_id=m.index_id AND r.finalized=1 WHERE m.child_id={object_id}) OR h.object_id IN (SELECT s.index_id FROM v2_index_members c JOIN v2_index_registrations l ON l.index_id=c.index_id AND l.finalized=1 AND l.level=0 JOIN v2_index_members s ON s.child_id=c.index_id JOIN v2_index_registrations r ON r.index_id=s.index_id AND r.finalized=1 AND r.level=1 WHERE c.child_id={object_id}))"))
    }
    pub fn new(counting: CountingSql<B>) -> Self {
        let agent_sync_schema_ready = counting.backend.schema_state(SqlSchemaFamily::AgentSync);
        let index_schema_ready = counting
            .backend
            .schema_state(SqlSchemaFamily::IndexMembership);
        Self {
            counting,
            request_now: 0,
            product_meters: false,
            product_test_clock: false,
            schema_ready: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            agent_sync_schema_ready,
            index_schema_ready,
            fence_registers: Arc::new(Mutex::new(None)),
        }
    }

    /// Create this family's tables only when it is used, so unrelated account
    /// routes do not pay its schema-write cost.
    pub fn prepare_agent_sync_schema(&self) -> R<()> {
        if self.agent_sync_schema_ready.load(Ordering::SeqCst) {
            return Ok(());
        }
        match self.counting.query_typed::<serde_json::Value>("SELECT r.id FROM v2_agent_receipts r,v2_identity_entries,v2_identity_head,v2_agent_records,v2_agent_record_receipts LIMIT 0",&[]) {
            Ok(_) => { self.agent_sync_schema_ready.store(true, Ordering::SeqCst); return Ok(()); },
            Err(error) if error.contains("no such table") => {},
            Err(error) => return Err(RowsError::Storage(error)),
        }
        self.atomic(|| {
        for sql in [
            "CREATE TABLE IF NOT EXISTS v2_identity_entries (position INTEGER PRIMARY KEY, wire BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_identity_head (id INTEGER PRIMARY KEY, head INTEGER NOT NULL)",
            // Existing v2_agent_receipts keeps its retired claim discriminator; new
            // writes use only claim=0, and old rows remain inert until account purge.
            "CREATE TABLE IF NOT EXISTS v2_agent_receipts (claim INTEGER NOT NULL, id BLOB NOT NULL, digest BLOB NOT NULL, outcome INTEGER NOT NULL, PRIMARY KEY(claim,id))",
            "CREATE TABLE IF NOT EXISTS v2_agent_records (row_key BLOB PRIMARY KEY, version INTEGER NOT NULL, author BLOB NOT NULL, wire BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_agent_record_receipts (id BLOB PRIMARY KEY, row_key BLOB NOT NULL, version INTEGER NOT NULL, digest BLOB NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_agent_record_receipt_versions ON v2_agent_record_receipts(row_key,version)",
        ] { self.counting.exec_direct(sql,&[]).map_err(RowsError::Storage)?; }
        Ok(())
        })?;
        // A surrounding async transaction can still roll back newly created tables;
        // cache readiness only after a later probe observes the committed schema.
        Ok(())
    }

    fn stream_schema_exists(&self) -> R<bool> {
        match self.counting.query_typed::<serde_json::Value>(
            "SELECT e.seq FROM v2_stream_entries e,v2_stream_heads LIMIT 0",
            &[],
        ) {
            Ok(_) => Ok(true),
            Err(error) if error.contains("no such table: v2_stream_") => Ok(false),
            Err(error) => Err(RowsError::Storage(error)),
        }
    }

    /// Stream routes prepare only their own tables before entering the row transaction.
    pub fn prepare_stream_schema(&self) -> R<()> {
        if self.stream_schema_exists()? {
            return Ok(());
        }
        self.atomic(|| {
            for sql in [
                "CREATE TABLE IF NOT EXISTS v2_stream_entries (writer BLOB NOT NULL, module_tag BLOB NOT NULL, seq INTEGER NOT NULL, digest BLOB NOT NULL, wire BLOB NOT NULL, PRIMARY KEY(writer,module_tag,seq))",
                "CREATE TABLE IF NOT EXISTS v2_stream_heads (writer BLOB NOT NULL, module_tag BLOB NOT NULL, head INTEGER NOT NULL, PRIMARY KEY(writer,module_tag))",
            ] {
                self.counting.exec_direct(sql, &[]).map_err(RowsError::Storage)?;
            }
            Ok(())
        })
    }

    pub fn with_schema_state(mut self, ready: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.schema_ready = ready;
        self
    }

    /// Create the manifest/abort receipt table only when cuts are used, so
    /// initial account enrollment and other routes pay no extra schema writes.
    pub fn prepare_cut_schema(&self) -> R<()> {
        match self
            .counting
            .query_typed::<serde_json::Value>("SELECT cut_id FROM v2_cut_receipts LIMIT 0", &[])
        {
            Ok(_) => return Ok(()),
            Err(error) if error.contains("no such table") => {}
            Err(error) => return Err(RowsError::Storage(error)),
        }
        self.counting.exec_direct(
            "CREATE TABLE IF NOT EXISTS v2_cut_receipts (cut_id BLOB PRIMARY KEY, kind INTEGER NOT NULL CHECK(kind IN (0,1)), digest BLOB NOT NULL, wire BLOB NOT NULL)",
            &[],
        ).map_err(RowsError::Storage)?;
        Ok(())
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
        // The deadline index lets MIN stop at one task, independent of publication count.
        let rows = self
            .counting
            .query_typed::<V2CountSqlRow>("SELECT MIN(deadline) AS count FROM v2_tasks", &[])
            .map_err(RowsError::Storage)?;
        rows.first()
            .and_then(|row| row.count)
            .map(|deadline| {
                u64::try_from(deadline)
                    .map_err(|_| RowsError::Storage("negative alarm deadline".into()))
            })
            .transpose()
    }

    /// Keep one durable wake for the oldest unfinished registration. Deleting
    /// the first page exposes another past deadline, so the next alarm drains
    /// another bounded page without requiring a client request or stored cursor.
    pub fn refresh_unfinished_index_alarm(&self) -> R<()> {
        if !self.index_membership_schema_exists()? {
            return Ok(());
        }
        let next = match self.counting.query_typed::<V2CountSqlRow>(
            "SELECT t.declared_at AS count FROM v2_index_declaration_times t JOIN v2_index_registrations r ON r.index_id=t.index_id WHERE r.finalized=0 ORDER BY t.declared_at,t.index_id LIMIT 1", &[],
        ) {
            Ok(rows) => rows.first().and_then(|row| row.count),
            // Older registrations without server-age metadata cannot be aged safely.
            Err(error) if error.contains("no such table: v2_index_declaration_times") => return Ok(()),
            Err(error) => return Err(RowsError::Storage(error)),
        };
        if let Some(declared_at) = next {
            let deadline = u64::try_from(declared_at)
                .map_err(|_| RowsError::Storage("negative index declaration time".into()))?
                .checked_add(UNFINISHED_INDEX_TTL_MS)
                .ok_or_else(|| RowsError::Storage("index deadline overflow".into()))?;
            self.counting.exec_direct(
                "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES (?,'',NULL,?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=excluded.deadline WHERE deadline IS NOT excluded.deadline",
                &[SqlParam::Integer(UNFINISHED_INDEX_SWEEP_TASK), SqlParam::Integer(sql_i64(deadline)?)],
            ).map_err(RowsError::Storage)?;
        } else {
            self.counting
                .exec_direct(
                    "DELETE FROM v2_tasks WHERE kind=? AND task_key=''",
                    &[SqlParam::Integer(UNFINISHED_INDEX_SWEEP_TASK)],
                )
                .map_err(RowsError::Storage)?;
        }
        Ok(())
    }

    pub fn unfinished_index_alarm_due(&self, now: u64) -> R<bool> {
        let task = self.counting.query_typed::<V2CountSqlRow>(
            "SELECT deadline AS count FROM v2_tasks WHERE kind=? AND task_key='' AND deadline<=?",
            &[SqlParam::Integer(UNFINISHED_INDEX_SWEEP_TASK), SqlParam::Integer(sql_i64(now)?)],
        ).map_err(RowsError::Storage)?;
        Ok(!task.is_empty())
    }

    pub fn atomic<T>(&self, work: impl FnOnce() -> R<T>) -> R<T> {
        let result = self
            .counting
            .backend
            .atomic(work)
            .map_err(RowsError::Storage)
            .and_then(|result| result);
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
        #[derive(Deserialize)]
        struct State {
            backup_wiping: i64,
        }
        match self
            .counting
            .query_typed::<State>("SELECT backup_wiping FROM v2_registers WHERE id=1", &[])
        {
            Ok(rows) => Ok(rows.first().map(|r| r.backup_wiping != 0)),
            Err(error) if error.contains("no such table: v2_registers") => Ok(None),
            Err(error) if error.contains("no such column: backup_wiping") => {
                self.account_exists().map(|exists| exists.then_some(false))
            }
            Err(error) => Err(RowsError::Storage(error)),
        }
    }

    fn register_row(&self) -> R<Option<V2RegistersSqlRow>> {
        self.counting.query_typed::<V2RegistersSqlRow>(
            "SELECT used_bytes,stream_bytes,wrapper_bytes,v3_ready,backup_wiping,claimed_objects,pending_claim_objects,abandoned_kept_objects,deleting_objects,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,retention_keep_days FROM v2_registers WHERE id=1",&[])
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
            fence_registers: Arc::new(Mutex::new(None)),
            // Forks can be rolled back by an outer storage transaction; do not
            // publish their schema-readiness guesses to the parent instance.
            schema_ready: Arc::new(std::sync::atomic::AtomicBool::new(
                self.schema_ready.load(Ordering::Acquire),
            )),
            index_schema_ready: Arc::new(std::sync::atomic::AtomicBool::new(
                self.index_schema_ready.load(Ordering::Acquire),
            )),
            agent_sync_schema_ready: Arc::new(std::sync::atomic::AtomicBool::new(
                self.agent_sync_schema_ready.load(Ordering::Acquire),
            )),
            counting: CountingSql::new(
                Arc::clone(&self.counting.backend),
                self.counting.counters.clone(),
            ),
        }
    }

    /// Recover pre-upgrade reservations on the next account request. The indexed
    /// minimum records one alarm obligation, not one task per stranded row.
    pub fn backfill_reservation_alarm(&self) -> R<()> {
        self.atomic(|| {
        self.counting.exec_direct(
            "CREATE INDEX IF NOT EXISTS v2_reservations_expiry ON v2_reservations(state,expires_at)", &[]
        ).map_err(RowsError::Storage)?;
        self.counting.exec_direct(
            "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) SELECT 14,'',NULL,expires_at FROM v2_reservations WHERE state=0 ORDER BY expires_at LIMIT 1", &[]
        ).map_err(RowsError::Storage)?;
        if self.session_claim_expiry_sweep()?.is_none() {
        // Session claim expiry uses the ReservationSweep alarm slot. Its
        // persisted cursor records which claims were examined and its wake
        // records when to continue or revisit held claims. Backfill only an
        // account without that state; a raw expired minimum would override
        // the bounded scan's backoff and make the alarm spin.
        self.counting.exec_direct(
            "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) SELECT 14,'',NULL,claim_expiry FROM v2_objects WHERE state=0 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL ORDER BY claim_expiry LIMIT 1", &[]
        ).map_err(RowsError::Storage)?;
        self.counting.exec_direct(
            "UPDATE v2_tasks SET deadline=(SELECT claim_expiry FROM v2_objects WHERE state=0 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL ORDER BY claim_expiry LIMIT 1) WHERE kind=14 AND task_key='' AND deadline>(SELECT claim_expiry FROM v2_objects WHERE state=0 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL ORDER BY claim_expiry LIMIT 1)", &[]
        ).map_err(RowsError::Storage)?;
        }
        Ok(())
        })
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

    fn ensure_session_registry_schema(&self) -> R<()> {
        self.counting
            .exec_direct(
                "CREATE TABLE IF NOT EXISTS v2_session_objects (session_ref BLOB PRIMARY KEY)",
                &[],
            )
            .map_err(RowsError::Storage)?;
        Ok(())
    }

    /// Receipt and session bookkeeping is created when first used, not during
    /// genesis. Purge also needs to probe these families on accounts that never
    /// issued a receipt or forwarded a session request.
    pub fn prepare_purge_schema(&self) -> R<()> {
        self.atomic(|| {
            self.ensure_receipt_schema()?;
            self.ensure_session_registry_schema()
        })
    }

    pub fn record_session_object(&self, session_ref: &[u8; 16]) -> R<()> {
        self.atomic(|| {
            self.ensure_session_registry_schema()?;
            self.counting
                .exec_direct(
                    "INSERT OR IGNORE INTO v2_session_objects(session_ref) VALUES(?)",
                    &[SqlParam::Blob(session_ref.to_vec())],
                )
                .map_err(RowsError::Storage)?;
            Ok(())
        })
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
        self.schema_ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Initialize migration bookkeeping only after account creation succeeds.
    pub fn finish_genesis_schema(&self) -> R<()> {
        self.invalidate_schema_state();
        self.atomic(|| {
            self.ensure_publication_task_schema()?;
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
            self.ensure_declaration_paging_schema()?;
            self.backfill_reclamation_counters()
        })?;
        self.schema_ready.store(true, Ordering::Release);
        Ok(())
    }

    pub fn invalidate_schema_state(&self) {
        self.schema_ready.store(false, Ordering::Release);
        self.agent_sync_schema_ready.store(false, Ordering::Release);
        self.index_schema_ready.store(false, Ordering::Release);
    }

    pub fn prepare_publish_schema(&self) -> R<()> {
        if self.schema_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        self.atomic(|| {
            self.ensure_publish_schema()?;
            self.ensure_publication_task_schema()?;
                        self.counting.exec_direct("CREATE INDEX IF NOT EXISTS v2_tasks_due ON v2_tasks(kind,deadline)",&[]).map_err(RowsError::Storage)?;
            self.counting.exec_direct("CREATE INDEX IF NOT EXISTS v2_tasks_deadline ON v2_tasks(deadline)",&[]).map_err(RowsError::Storage)?;
            self.ensure_declaration_paging_schema()?;
            self.backfill_reclamation_counters()?;
            self.counting.exec_direct(
                "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) SELECT 11,lower(hex(staged.pub_id)),lower(hex(staged.pub_id)) || '|' || staged.cursor,reservation.expires_at FROM v2_staged_settlements staged JOIN v2_reservations reservation ON reservation.pub_id=staged.pub_id WHERE reservation.state=0", &[]
            ).map_err(RowsError::Storage)?;
            Ok(())
        })?;
        self.schema_ready.store(true, Ordering::Release);
        Ok(())
    }

    /// Membership tables are created on the first registration write, not at genesis.
    /// Reads before any registration treat the missing schema as an empty membership set.
    fn index_membership_schema_exists(&self) -> R<bool> {
        if self.index_schema_ready.load(Ordering::Acquire) {
            return Ok(true);
        }
        match self.counting.query_typed::<serde_json::Value>(
            "SELECT r.index_id FROM v2_index_registrations r,v2_index_members LIMIT 0",
            &[],
        ) {
            Ok(_) => {
                self.index_schema_ready.store(true, Ordering::Release);
                Ok(true)
            }
            Err(error)
                if error.contains("no such table: v2_index_registrations")
                    || error.contains("no such table: v2_index_members") =>
            {
                Ok(false)
            }
            Err(error) => Err(RowsError::Storage(error)),
        }
    }

    fn ensure_index_membership_schema(&self) -> R<()> {
        if self.index_schema_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.index_membership_schema_exists()? {
            self.index_schema_ready.store(true, Ordering::Release);
            return Ok(());
        }
        for statement in [
            "CREATE TABLE IF NOT EXISTS v2_index_registrations (index_id BLOB PRIMARY KEY, wire TEXT NOT NULL, finalized INTEGER NOT NULL, level INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_index_declaration_times (index_id BLOB PRIMARY KEY, declared_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_index_declaration_age ON v2_index_declaration_times(declared_at,index_id)",
            "CREATE TABLE IF NOT EXISTS v2_index_members (index_id BLOB NOT NULL, child_id BLOB NOT NULL, kind TEXT NOT NULL, PRIMARY KEY(index_id,child_id))",
            "CREATE INDEX IF NOT EXISTS v2_index_members_child ON v2_index_members(child_id,index_id)",
        ] {
            self.counting.exec_direct(statement, &[]).map_err(RowsError::Storage)?;
        }
        Ok(())
    }

    fn ensure_publish_schema(&self) -> R<()> {
        const SCHEMA: &[&str] = &[
            "CREATE TABLE IF NOT EXISTS v2_objects (object_id BLOB PRIMARY KEY, object_type INTEGER NOT NULL, state INTEGER NOT NULL, wire_len INTEGER NOT NULL, wire_b3 BLOB NOT NULL, upload_seq INTEGER NOT NULL, refcount INTEGER NOT NULL, unreferenced_since INTEGER, session_provenance TEXT, claim_expiry INTEGER, session_claim_fate INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS v2_pending (object_id BLOB PRIMARY KEY, pub_id BLOB NOT NULL, object_type INTEGER NOT NULL, wire_len INTEGER NOT NULL, wire_b3 BLOB NOT NULL, state INTEGER NOT NULL, in_closure INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_pending_pub_id ON v2_pending(pub_id, object_id)",
            "CREATE TABLE IF NOT EXISTS v2_reservation_holds (pub_id BLOB NOT NULL, object_id BLOB NOT NULL, kind INTEGER NOT NULL, PRIMARY KEY(pub_id, object_id))",
            "CREATE TABLE IF NOT EXISTS v2_retired (object_id BLOB PRIMARY KEY, retired_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_holds_object_id ON v2_reservation_holds(object_id, pub_id)",
            "CREATE TABLE IF NOT EXISTS v2_reservations (pub_id BLOB PRIMARY KEY, state INTEGER NOT NULL, bytes INTEGER NOT NULL, unspent_allotment INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_reservations_expiry_page ON v2_reservations(state,expires_at,pub_id)",
            "CREATE TABLE IF NOT EXISTS v2_heads (device BLOB PRIMARY KEY, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, head_hash BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_journal (device BLOB NOT NULL, seq INTEGER NOT NULL, object_id BLOB NOT NULL, kind INTEGER NOT NULL, body_hash BLOB NOT NULL, PRIMARY KEY(device, seq))",
            // The staged publication's progress. The declaration itself is
            // never stored: each page is checked against the counts, the
            // commitment chain and the last order key carried here. Accounts
            // created before paged declarations get the paging columns from
            // `ensure_declaration_paging_schema`.
            "CREATE TABLE IF NOT EXISTS v2_staged_settlements (pub_id BLOB PRIMARY KEY, device BLOB NOT NULL, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, head_hash BLOB NOT NULL, parent_manifest_id BLOB, cursor INTEGER NOT NULL, staged_at INTEGER NOT NULL, entry_count INTEGER NOT NULL DEFAULT 0, object_count INTEGER NOT NULL DEFAULT 0, support_count INTEGER NOT NULL DEFAULT 0, commitment BLOB NOT NULL DEFAULT x'0000000000000000000000000000000000000000000000000000000000000000', running_hash BLOB NOT NULL DEFAULT x'0000000000000000000000000000000000000000000000000000000000000000', last_key BLOB NOT NULL DEFAULT x'', objects_supported INTEGER NOT NULL DEFAULT 0)",
            // Digest of each installed page of a staged publication, so a
            // retried page is told apart from a different one at its position.
            "CREATE TABLE IF NOT EXISTS v2_publication_pages (pub_id BLOB NOT NULL, page_index INTEGER NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(pub_id, page_index))",
            "CREATE TABLE IF NOT EXISTS v2_tasks (kind INTEGER NOT NULL, task_key TEXT NOT NULL, cursor TEXT, deadline INTEGER NOT NULL, PRIMARY KEY(kind, task_key))",
            "CREATE TABLE IF NOT EXISTS v2_registers (id INTEGER PRIMARY KEY CHECK(id = 1), used_bytes INTEGER NOT NULL, quota_bytes INTEGER NOT NULL, current_rank INTEGER NOT NULL, account_generation INTEGER NOT NULL, delete_episode_seq INTEGER NOT NULL, purging INTEGER NOT NULL, retention_keep_generations INTEGER NOT NULL, retention_keep_days INTEGER, stream_bytes INTEGER NOT NULL DEFAULT 0, wrapper_bytes INTEGER NOT NULL DEFAULT 0, v3_ready INTEGER NOT NULL DEFAULT 0, backup_wiping INTEGER NOT NULL DEFAULT 0, backup_wipe_progress TEXT, unspent_allotment INTEGER NOT NULL DEFAULT 0, claimed_bytes INTEGER NOT NULL DEFAULT 0, claimed_objects INTEGER NOT NULL DEFAULT 0, pending_claim_bytes INTEGER NOT NULL DEFAULT 0, pending_claim_objects INTEGER NOT NULL DEFAULT 0, abandoned_kept_bytes INTEGER NOT NULL DEFAULT 0, abandoned_kept_objects INTEGER NOT NULL DEFAULT 0, deleting_bytes INTEGER NOT NULL DEFAULT 0, deleting_objects INTEGER NOT NULL DEFAULT 0, uploaded_bytes INTEGER NOT NULL DEFAULT 0, unknown_bytes INTEGER NOT NULL DEFAULT 0 CHECK(unknown_bytes=0), unknown_objects INTEGER NOT NULL DEFAULT 0 CHECK(unknown_objects=0), open_claim_count INTEGER NOT NULL DEFAULT 0, in_flight_deletion_count INTEGER NOT NULL DEFAULT 0, event_seq INTEGER NOT NULL DEFAULT 0, watermark INTEGER NOT NULL DEFAULT 0, halted INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS v2_generations (device BLOB NOT NULL, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, commit_hash BLOB NOT NULL, parent_manifest_id BLOB, published_at INTEGER NOT NULL, key_epoch INTEGER NOT NULL, state INTEGER NOT NULL, cursor TEXT, retire_after INTEGER, PRIMARY KEY(device, rank))",
            "CREATE INDEX IF NOT EXISTS v2_generations_manifest ON v2_generations(manifest_id, device, rank)",
            "CREATE TABLE IF NOT EXISTS v2_generation_entries (device BLOB NOT NULL, rank INTEGER NOT NULL, entry_pseudonym BLOB NOT NULL, disposition INTEGER NOT NULL, object_count INTEGER NOT NULL, entry_state INTEGER NOT NULL, state_at INTEGER, cursor TEXT, edges_seen INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(device, rank, entry_pseudonym))",
            "CREATE TABLE IF NOT EXISTS v2_floor_releases (device BLOB NOT NULL, entry_pseudonym BLOB NOT NULL, rank INTEGER NOT NULL, released_at INTEGER NOT NULL, PRIMARY KEY(device, entry_pseudonym))",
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
            "CREATE TABLE IF NOT EXISTS v2_control_chain (seq INTEGER PRIMARY KEY, wire BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_roster (device BLOB PRIMARY KEY)",
            // Which device key the control chain binds to each roster
            // pseudonym. See `SqlRows::bound_device`.
            "CREATE TABLE IF NOT EXISTS v2_roster_backfill_meta (id INTEGER PRIMARY KEY CHECK(id=1), control_head BLOB NOT NULL, missing_count INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_roster_keys (device BLOB PRIMARY KEY, pubkey BLOB NOT NULL UNIQUE)",
            "CREATE TABLE IF NOT EXISTS v2_session_meta (id INTEGER PRIMARY KEY CHECK(id = 1), reseed_unacked INTEGER NOT NULL)",
            // The devices that must still confirm the latest reseed. The
            // `reseed_unacked` flag above is kept equal to "this table is
            // non-empty" by the one effect that writes either.
            "CREATE TABLE IF NOT EXISTS v2_reseed_pending (device BLOB PRIMARY KEY)",
            "CREATE TABLE IF NOT EXISTS v2_session_watermarks (session_ref BLOB PRIMARY KEY, watermark INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_session_roots (session_ref BLOB NOT NULL, device BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY(session_ref,device,object_id))",
            "CREATE INDEX IF NOT EXISTS v2_session_roots_object ON v2_session_roots(object_id)",
            "CREATE TABLE IF NOT EXISTS v2_support (device BLOB NOT NULL, rank INTEGER NOT NULL, object_id BLOB NOT NULL, active_entries INTEGER NOT NULL, PRIMARY KEY(device, rank, object_id))",
            "CREATE INDEX IF NOT EXISTS v2_support_object ON v2_support(object_id, device, rank)",
            "CREATE TABLE IF NOT EXISTS v2_entry_support (device BLOB NOT NULL, rank INTEGER NOT NULL, entry_pseudonym BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY(device, rank, entry_pseudonym, object_id))",
            "CREATE TABLE IF NOT EXISTS v2_deletes (object_id BLOB PRIMARY KEY, scheduled_at INTEGER NOT NULL, token TEXT NOT NULL)",
            // Reclamation scheduler support (CLOUD_PLANE_V2_RECLAMATION.md §7.3-7.4).
            // Per-state object count and bytes, maintained on every object-state
            // write so `/state` can show the reclamation backlog without scanning
            // `v2_objects`. `REFUNDED_TOTALS_STATE` holds the refunded subset.
            "CREATE TABLE IF NOT EXISTS v2_object_totals (state INTEGER PRIMARY KEY, objects INTEGER NOT NULL, bytes INTEGER NOT NULL)",
            // Uploads whose bytes were refunded when their publication expired;
            // their delete-confirm must not subtract the bytes again.
            "CREATE TABLE IF NOT EXISTS v2_refunded_objects (object_id BLOB PRIMARY KEY)",
            "CREATE TABLE IF NOT EXISTS v2_reclamation_meta (id INTEGER PRIMARY KEY CHECK(id = 1), counters_backfilled_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_pending_revokes (intent_key TEXT PRIMARY KEY, queued_at INTEGER NOT NULL)",
            // Reverse index of entry membership, for the protective-set check.
            "CREATE INDEX IF NOT EXISTS v2_entry_support_object ON v2_entry_support(object_id, device, rank, entry_pseudonym)",
            // Entries by state: the retire walk and the gc readiness probe.
            "CREATE INDEX IF NOT EXISTS v2_generation_entries_state ON v2_generation_entries(entry_state, device, rank, entry_pseudonym)",
            "CREATE INDEX IF NOT EXISTS v2_generation_entries_quarantine ON v2_generation_entries(entry_state, state_at, device, rank, entry_pseudonym)",
            // Per-(device, entry) floor lookups: newest Captured rank of an entry.
            "CREATE INDEX IF NOT EXISTS v2_generation_entries_entry ON v2_generation_entries(device, entry_pseudonym, rank)",
            // Delete-claim candidates only: unreferenced rows not yet Deleted.
            "CREATE INDEX IF NOT EXISTS v2_objects_unreferenced ON v2_objects(unreferenced_since, object_id) WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3)",
            // A grace-deadline seek must not walk a prefix of referenced rows
            // left in the broader claim-page index.
            "CREATE INDEX IF NOT EXISTS v2_objects_reclamation_due ON v2_objects(unreferenced_since) WHERE unreferenced_since IS NOT NULL AND state IN (1,2,3) AND refcount=0",
            // Session claims still Claimed, by expiry: the sweep of expired,
            // never-settled claims and its re-arm (the earliest expiry).
            "CREATE INDEX IF NOT EXISTS v2_objects_session_claim_expiry ON v2_objects(claim_expiry, object_id) WHERE state=0 AND session_provenance IS NOT NULL",
        ];
        for statement in SCHEMA {
            self.counting
                .exec_direct(statement, &[])
                .map_err(RowsError::Storage)?;
        }
        self.ensure_session_claim_fate_schema()?;
        self.ensure_v3_columns()?;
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

    /// Give `v2_objects` its `session_claim_fate` column (see
    /// `SessionClaimFate`) and build the index of the abandoned-session lane
    /// on it. An account created before the column existed gets it by
    /// `ALTER TABLE`, before the index that names it. Its settled and lapsed
    /// rows start with no fate, so none of them is taken without grace. Its
    /// still-`Claimed` session rows are marked `HeadNamed` in the same step:
    /// before the column existed nothing recorded whether a superseded head
    /// had named one, so each waits out the grace if it lapses rather than
    /// risk deleting bytes a reader of an older head may still fetch. This
    /// runs once per account, with the `ALTER`, inside the schema step's
    /// transaction. The column is probed with a `LIMIT 0` read, as in
    /// `ensure_declaration_paging_schema`.
    fn ensure_session_claim_fate_schema(&self) -> R<()> {
        match self.counting.query_typed::<V2CountSqlRow>(
            "SELECT 0 AS count FROM v2_objects WHERE session_claim_fate IS NULL LIMIT 0",
            &[],
        ) {
            Ok(_) => {}
            Err(error) if error.contains("session_claim_fate") => {
                self.counting
                    .exec_direct(
                        "ALTER TABLE v2_objects ADD COLUMN session_claim_fate INTEGER NOT NULL DEFAULT 0",
                        &[],
                    )
                    .map_err(RowsError::Storage)?;
                // Claims live at most a day, so this touches a bounded set,
                // found through the claim-expiry index without a table scan.
                self.counting
                    .exec_direct(
                        "UPDATE v2_objects INDEXED BY v2_objects_session_claim_expiry SET session_claim_fate=? WHERE state=0 AND session_provenance IS NOT NULL",
                        &[SqlParam::Integer(SessionClaimFate::code(Some(
                            SessionClaimFate::HeadNamed,
                        )))],
                    )
                    .map_err(RowsError::Storage)?;
            }
            Err(error) => return Err(RowsError::Storage(error)),
        }
        // Abandoned session claims (lapsed unsettled with no head ever naming
        // them, now DeletePending), which the delete-claim walk takes without
        // grace once the claim has expired. Its own index keeps that lane a
        // bounded in-order read instead of a walk past every object still
        // inside grace; `claim_expiry` rides along so the expiry test needs
        // no row lookup. The predicate is `abandoned_session_lane!` in
        // reclamation_tasks.rs.
        self.counting
            .exec_direct(
                "CREATE INDEX IF NOT EXISTS v2_objects_session_abandoned ON v2_objects(unreferenced_since, object_id, claim_expiry) WHERE state=2 AND session_claim_fate=2 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL AND unreferenced_since IS NOT NULL AND refcount=0",
                &[],
            )
            .map_err(RowsError::Storage)?;
        Ok(())
    }

    /// Seed the maintained per-state totals and the refund markers once, for
    /// an account whose objects predate them. This is the only full pass over
    /// `v2_objects`; afterwards every object-state write keeps the totals
    /// current. A fresh account runs it against empty tables.
    ///
    /// Refund markers for existing rows are inferred: before this change an
    /// expired publication refunded its uploads' bytes and left them
    /// `DeletePending` with `unreferenced_since` at or after the reservation
    /// expiry recorded in `claim_expiry`. Uploads left out of a COMMITTED
    /// closure were stamped at commit, before that expiry, and stay charged.
    /// Nothing else could reach `DeletePending` with a claim expiry before the
    /// scheduler existed, since no retirement or generation deletion ran.
    fn backfill_reclamation_counters(&self) -> R<()> {
        self.atomic(|| {
            // Claiming the marker row is the test for "not done yet": it writes
            // only the first time and reads nothing, so every later request
            // pays one no-op statement and no row reads.
            let first_time = self
                .counting
                .exec_direct(
                    "INSERT OR IGNORE INTO v2_reclamation_meta(id,counters_backfilled_at) VALUES (1,?)",
                    &[SqlParam::Integer(sql_i64(self.request_now)?)],
                )
                .map_err(RowsError::Storage)?
                != 0;
            if !first_time {
                return Ok(());
            }
            for statement in [
                "INSERT OR IGNORE INTO v2_refunded_objects(object_id) SELECT object_id FROM v2_objects WHERE state=2 AND session_provenance IS NULL AND claim_expiry IS NOT NULL AND unreferenced_since IS NOT NULL AND unreferenced_since>=claim_expiry AND object_id NOT IN (SELECT object_id FROM v2_deletes)",
                "DELETE FROM v2_object_totals",
                "INSERT INTO v2_object_totals(state,objects,bytes) SELECT state,COUNT(*),COALESCE(SUM(wire_len),0) FROM v2_objects GROUP BY state",
            ] {
                self.counting
                    .exec_direct(statement, &[])
                    .map_err(RowsError::Storage)?;
            }
            self.counting
                .exec_direct(
                    "INSERT INTO v2_object_totals(state,objects,bytes) SELECT ?,COUNT(*),COALESCE(SUM(o.wire_len),0) FROM v2_refunded_objects r JOIN v2_objects o ON o.object_id=r.object_id",
                    &[SqlParam::Integer(REFUNDED_TOTALS_STATE)],
                )
                .map_err(RowsError::Storage)?;
            Ok(())
        })
    }

    fn ensure_publication_task_schema(&self) -> R<()> {
        // Probe the column itself rather than reading `sqlite_master`: that
        // table has no index, so scanning it costs one row read per table and
        // index in the account on every request. `LIMIT 0` reads no rows and
        // fails only when the pre-`task_key` schema is still in place.
        match self.counting.query_typed::<V2CountSqlRow>(
            "SELECT 0 AS count FROM v2_tasks WHERE task_key IS NULL LIMIT 0",
            &[],
        ) {
            Ok(_) => return Ok(()),
            Err(error) if error.contains("task_key") => {}
            Err(error) => return Err(RowsError::Storage(error)),
        }

        self.atomic(|| {
            self.counting
                .exec_direct("DROP TABLE IF EXISTS v2_tasks_migration", &[])
                .map_err(RowsError::Storage)?;
            self.counting
                .exec_direct(
                    "CREATE TABLE v2_tasks_migration (kind INTEGER NOT NULL, task_key TEXT NOT NULL, cursor TEXT, deadline INTEGER NOT NULL, PRIMARY KEY(kind, task_key))",
                    &[],
                )
                .map_err(RowsError::Storage)?;
            self.counting
                .exec_direct(
                    "INSERT OR REPLACE INTO v2_tasks_migration(kind,task_key,cursor,deadline) SELECT kind,CASE WHEN kind IN (4,11,12) AND cursor IS NOT NULL THEN substr(cursor,1,32) ELSE '' END,cursor,deadline FROM v2_tasks",
                    &[],
                )
                .map_err(RowsError::Storage)?;
            self.counting
                .exec_direct("DROP TABLE v2_tasks", &[])
                .map_err(RowsError::Storage)?;
            self.counting
                .exec_direct("ALTER TABLE v2_tasks_migration RENAME TO v2_tasks", &[])
                .map(|_| ())
                .map_err(RowsError::Storage)
        })
    }

    /// Bring an account created before paged declarations up to date: add
    /// the paging columns to the staged row and to generation entries, and
    /// drop the table that stored whole declarations. Each column is probed
    /// with a `LIMIT 0` read (see `ensure_publication_task_schema`), so an
    /// up-to-date account pays one statement per column and reads no rows.
    /// Every added column is `NOT NULL` with a constant default, which is
    /// what `ALTER TABLE ... ADD COLUMN` allows on a table with rows.
    ///
    /// A staged row written before these columns existed reads as declaring
    /// no records at all, so any page sent for it is not a page of its
    /// stream: the page is refused and aborts the publication, and the
    /// rollback clears it.
    fn ensure_declaration_paging_schema(&self) -> R<()> {
        const ZERO_HASH: &str =
            "x'0000000000000000000000000000000000000000000000000000000000000000'";
        let columns: [(&str, &str, String); 8] = [
            (
                "v2_staged_settlements",
                "entry_count",
                "INTEGER NOT NULL DEFAULT 0".into(),
            ),
            (
                "v2_staged_settlements",
                "object_count",
                "INTEGER NOT NULL DEFAULT 0".into(),
            ),
            (
                "v2_staged_settlements",
                "support_count",
                "INTEGER NOT NULL DEFAULT 0".into(),
            ),
            (
                "v2_staged_settlements",
                "commitment",
                format!("BLOB NOT NULL DEFAULT {ZERO_HASH}"),
            ),
            (
                "v2_staged_settlements",
                "running_hash",
                format!("BLOB NOT NULL DEFAULT {ZERO_HASH}"),
            ),
            (
                "v2_staged_settlements",
                "last_key",
                "BLOB NOT NULL DEFAULT x''".into(),
            ),
            (
                "v2_staged_settlements",
                "objects_supported",
                "INTEGER NOT NULL DEFAULT 0".into(),
            ),
            (
                "v2_generation_entries",
                "edges_seen",
                "INTEGER NOT NULL DEFAULT 0".into(),
            ),
        ];
        let mut migrated = false;
        for (table, column, definition) in columns {
            match self.counting.query_typed::<V2CountSqlRow>(
                &format!("SELECT 0 AS count FROM {table} WHERE {column} IS NULL LIMIT 0"),
                &[],
            ) {
                Ok(_) => continue,
                Err(error) if error.contains(column) => {}
                Err(error) => return Err(RowsError::Storage(error)),
            }
            self.counting
                .exec_direct(
                    &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
                    &[],
                )
                .map_err(RowsError::Storage)?;
            migrated = true;
        }
        if migrated {
            self.counting
                .exec_direct(
                    "DROP TABLE IF EXISTS v2_publication_declaration_chunks",
                    &[],
                )
                .map_err(RowsError::Storage)?;
        }
        Ok(())
    }

    fn legacy_retention_enabled(&self) -> R<bool> {
        #[cfg(target_arch = "wasm32")]
        {
            Ok(!crate::v3::retention::ready(self)?)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let ready = self
                .counting
                .query_typed::<V2CountSqlRow>(
                    "SELECT v3_ready AS count FROM v2_registers WHERE id=1",
                    &[],
                )
                .map_err(RowsError::Storage)?
                .first()
                .and_then(|r| r.count)
                .unwrap_or(0)
                != 0;
            if ready {
                Err(RowsError::Storage(
                    "v3 retention requires real workerd; host rows adapter is legacy-only".into(),
                ))
            } else {
                Ok(true)
            }
        }
    }
    fn apply_publish_effect(&self, effect: &Effect, publication_task_key: Option<&str>) -> R<()> {
        // The host row adapter serves the legacy-row crate in tests/it. The v3
        // bridge is exercised in real workerd by c1_floor_rank_stale_and_recapture;
        // a host v3 account is an error, not permission to apply legacy effects.
        #[cfg(target_arch = "wasm32")]
        if crate::v3::retention::lifecycle_effect(self, effect)? {
            return Ok(());
        }
        #[cfg(not(target_arch = "wasm32"))]
        if matches!(
            effect,
            Effect::SetFloorRelease { .. }
                | Effect::SetTask(TaskRow {
                    kind: TaskKind::Demotion,
                    ..
                })
        ) {
            self.legacy_retention_enabled()?;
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
        if matches!(
            effect,
            Effect::UpsertIndexRegistration(_)
                | Effect::InsertIndexChild { .. }
                | Effect::ClearIndexChildren(_)
                | Effect::DeleteUnfinishedIndex(_)
        ) {
            self.ensure_index_membership_schema()?;
        }
        // Keep `v2_object_totals` exact: take the row out of its old state's
        // total before the write and add it to its new state's total after.
        let totals_object = match effect {
            Effect::InsertObject(row) => Some(row.object_id),
            Effect::UpdateObjectState { id, .. } => Some(*id),
            _ => None,
        };
        if let Some(id) = totals_object {
            // Establish the live gauge from the keyed total BEFORE changing it.
            let product_now = self.product_now();
            usage_rows::product::activate(self, product_now)?;
            let old_object = usage_rows::product::raw_object(self, &id)?;
            self.counting
                .exec_direct(
                    "UPDATE v2_object_totals SET objects=objects-1, bytes=bytes-(SELECT wire_len FROM v2_objects WHERE object_id=?) WHERE state=(SELECT state FROM v2_objects WHERE object_id=?)",
                    &[SqlParam::Blob(id.to_vec()), SqlParam::Blob(id.to_vec())],
                )
                .map_err(RowsError::Storage)?;
            self.apply_object_effect(effect)?;
            self.counting
                .exec_direct(
                    "INSERT INTO v2_object_totals(state,objects,bytes) SELECT state,1,wire_len FROM v2_objects WHERE object_id=? ON CONFLICT(state) DO UPDATE SET objects=objects+1, bytes=bytes+excluded.bytes",
                    &[SqlParam::Blob(id.to_vec())],
                )
                .map_err(RowsError::Storage)?;
            usage_rows::product::object_changed(self, old_object.as_ref(), &id, product_now)?;
            return Ok(());
        }
        if let Effect::SetObjectRefunded { id, refunded } = effect {
            let (sql, sign) = if *refunded {
                (
                    "INSERT OR IGNORE INTO v2_refunded_objects(object_id) VALUES (?)",
                    1,
                )
            } else {
                ("DELETE FROM v2_refunded_objects WHERE object_id=?", -1)
            };
            let changed = self
                .counting
                .exec_direct(sql, &[SqlParam::Blob(id.to_vec())])
                .map_err(RowsError::Storage)?;
            if changed != 0 {
                self.counting
                    .exec_direct(
                        "INSERT INTO v2_object_totals(state,objects,bytes) SELECT ?,?,?*wire_len FROM v2_objects WHERE object_id=? ON CONFLICT(state) DO UPDATE SET objects=objects+excluded.objects, bytes=bytes+excluded.bytes",
                        &[
                            SqlParam::Integer(REFUNDED_TOTALS_STATE),
                            SqlParam::Integer(sign),
                            SqlParam::Integer(sign),
                            SqlParam::Blob(id.to_vec()),
                        ],
                    )
                    .map_err(RowsError::Storage)?;
            }
            return Ok(());
        }
        if let Effect::DeleteGenerationEntry { dev, rank, entry } = effect {
            self.counting
                .exec_direct(
                    "DELETE FROM v2_entry_support WHERE device=? AND rank=? AND entry_pseudonym=?",
                    &[
                        SqlParam::Blob(dev.to_vec()),
                        SqlParam::Integer(sql_i64(*rank)?),
                        SqlParam::Blob(entry.to_vec()),
                    ],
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
        if matches!(effect, Effect::SetSessionClaimExpirySweep(_)) {
            // Accounts that never claim session objects need no expiry cursor
            // table; creating it here also rolls back with the first claim.
            self.counting.exec_direct("CREATE TABLE IF NOT EXISTS v2_session_claim_expiry_sweep (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)", &[]).map_err(RowsError::Storage)?;
        }
        if let Effect::SetSessionCandidateGeneration(session, generation) = effect {
            self.counting.exec_direct("CREATE TABLE IF NOT EXISTS v2_session_candidate_generations(session_ref BLOB PRIMARY KEY,generation INTEGER NOT NULL)", &[]).map_err(RowsError::Storage)?;
            self.counting.exec_direct("INSERT INTO v2_session_candidate_generations(session_ref,generation) VALUES(?,?) ON CONFLICT(session_ref) DO UPDATE SET generation=MAX(generation,excluded.generation)", &[SqlParam::Blob(session.to_vec()), SqlParam::Integer(sql_i64(*generation)?)]).map_err(RowsError::Storage)?;
            return Ok(());
        }
        if let Effect::SetSessionSettleHold(hold) = effect {
            self.ensure_session_hold_schema()?;
            if hold
                .committed
                .iter()
                .chain(&hold.provisional)
                .any(|token| token.roots.len() > engram_core::cloud::token::MAX_PROTECTED_UNION)
            {
                return Err(RowsError::InvalidInput("session_union_over_cap".into()));
            }
            self.counting.exec_direct("INSERT OR REPLACE INTO v2_session_hold_sets(session_ref,holder,value) VALUES(?,?,?)",
                &[SqlParam::Blob(hold.session_ref.to_vec()), SqlParam::Blob(hold.holder.to_vec()), SqlParam::Text(serde_json::to_string(hold).map_err(|e| RowsError::Storage(e.to_string()))?)]).map_err(RowsError::Storage)?;
            self.counting
                .exec_direct(
                    "DELETE FROM v2_session_hold_roots WHERE session_ref=? AND holder=?",
                    &[
                        SqlParam::Blob(hold.session_ref.to_vec()),
                        SqlParam::Blob(hold.holder.to_vec()),
                    ],
                )
                .map_err(RowsError::Storage)?;
            let ids: std::collections::BTreeSet<_> = hold
                .committed
                .iter()
                .chain(&hold.provisional)
                .flat_map(|t| t.roots.iter().copied())
                .collect();
            let values: Vec<_> = ids
                .into_iter()
                .map(|id| {
                    vec![
                        SqlParam::Blob(hold.session_ref.to_vec()),
                        SqlParam::Blob(hold.holder.to_vec()),
                        SqlParam::Blob(id.to_vec()),
                    ]
                })
                .collect();
            self.write_values(
                "INSERT OR IGNORE INTO v2_session_hold_roots(session_ref,holder,object_id) VALUES",
                &values,
                "",
                false,
            )?;
            return Ok(());
        }
        if let Effect::SetSessionMaxSettledSeq { session_ref, seq } = effect {
            self.counting.exec_direct("CREATE TABLE IF NOT EXISTS v2_session_max_settled_seq(session_ref BLOB PRIMARY KEY,seq INTEGER NOT NULL)", &[]).map_err(RowsError::Storage)?;
            self.counting.exec_direct("INSERT INTO v2_session_max_settled_seq(session_ref,seq) VALUES(?,?) ON CONFLICT(session_ref) DO UPDATE SET seq=MAX(seq,excluded.seq)", &[SqlParam::Blob(session_ref.to_vec()),SqlParam::Integer(sql_i64(*seq)?)]).map_err(RowsError::Storage)?;
            return Ok(());
        }
        if let Effect::SetSessionAttestedSeq {
            session_ref,
            device,
            seq,
        } = effect
        {
            self.counting.exec_direct("CREATE TABLE IF NOT EXISTS v2_session_attested_seq(session_ref BLOB NOT NULL,device BLOB NOT NULL,seq INTEGER NOT NULL,PRIMARY KEY(session_ref,device))", &[]).map_err(RowsError::Storage)?;
            self.counting.exec_direct("INSERT INTO v2_session_attested_seq(session_ref,device,seq) VALUES(?,?,?) ON CONFLICT(session_ref,device) DO UPDATE SET seq=MAX(seq,excluded.seq)", &[SqlParam::Blob(session_ref.to_vec()),SqlParam::Blob(device.to_vec()),SqlParam::Integer(sql_i64(*seq)?)]).map_err(RowsError::Storage)?;
            return Ok(());
        }
        if let Effect::RecordRate { timestamp, .. } = effect {
            self.counting.exec_direct(&format!("DELETE FROM v2_rates WHERE rowid IN (SELECT rowid FROM v2_rates WHERE timestamp<? ORDER BY timestamp LIMIT {PAGE_CAP})"), &[SqlParam::Integer(sql_i64(timestamp.saturating_sub(engram_core::cloud::sync::SYNC_FRESHNESS_MS))?)]).map_err(RowsError::Storage)?;
            self.counting.exec_direct(&format!("DELETE FROM v2_nonces WHERE rowid IN (SELECT rowid FROM v2_nonces WHERE seen_at<? ORDER BY seen_at LIMIT {PAGE_CAP})"), &[SqlParam::Integer(sql_i64(timestamp.saturating_sub(engram_core::cloud::gateway::MAX_ENVELOPE_WINDOW_MS))?)]).map_err(RowsError::Storage)?;
        }
        if let Effect::RemoveSessionRoot {
            session_ref,
            device,
            object_id,
        } = effect
        {
            self.counting
                .exec_direct(
                    "DELETE FROM v2_session_roots WHERE session_ref=? AND device=? AND object_id=?",
                    &[
                        SqlParam::Blob(session_ref.to_vec()),
                        SqlParam::Blob(device.to_vec()),
                        SqlParam::Blob(object_id.to_vec()),
                    ],
                )
                .map_err(RowsError::Storage)?;
            if self.index_membership_schema_exists()? {
                // Membership is two levels deep. Stamp every released object
                // only when no other finalized root still protects it.
                self.counting.exec_direct("UPDATE v2_objects SET unreferenced_since=? WHERE refcount=0 AND object_id IN (SELECT ? UNION SELECT m.child_id FROM v2_index_members m JOIN v2_index_registrations r ON r.index_id=m.index_id AND r.finalized=1 WHERE m.index_id=? UNION SELECT c.child_id FROM v2_index_members s JOIN v2_index_registrations sr ON sr.index_id=s.index_id AND sr.finalized=1 AND sr.level=1 JOIN v2_index_members c ON c.index_id=s.child_id JOIN v2_index_registrations l ON l.index_id=c.index_id AND l.finalized=1 AND l.level=0 WHERE s.index_id=?) AND NOT EXISTS (SELECT 1 FROM v2_session_roots roots WHERE roots.object_id=v2_objects.object_id OR roots.object_id IN (SELECT m.index_id FROM v2_index_members m JOIN v2_index_registrations r ON r.index_id=m.index_id AND r.finalized=1 WHERE m.child_id=v2_objects.object_id) OR roots.object_id IN (SELECT s.index_id FROM v2_index_members c JOIN v2_index_registrations l ON l.index_id=c.index_id AND l.finalized=1 AND l.level=0 JOIN v2_index_members s ON s.child_id=c.index_id JOIN v2_index_registrations r ON r.index_id=s.index_id AND r.finalized=1 AND r.level=1 WHERE c.child_id=v2_objects.object_id))", &[SqlParam::Integer(sql_i64(self.request_now)?),SqlParam::Blob(object_id.to_vec()),SqlParam::Blob(object_id.to_vec()),SqlParam::Blob(object_id.to_vec())]).map_err(RowsError::Storage)?;
            } else {
                self.counting.exec_direct("UPDATE v2_objects SET unreferenced_since=? WHERE object_id=? AND refcount=0 AND NOT EXISTS (SELECT 1 FROM v2_session_roots WHERE object_id=?)", &[SqlParam::Integer(sql_i64(self.request_now)?),SqlParam::Blob(object_id.to_vec()),SqlParam::Blob(object_id.to_vec())]).map_err(RowsError::Storage)?;
            }
            return Ok(());
        }
        if let Effect::UpsertIndexRegistration(row) = effect {
            if !row.finalized {
                self.counting.exec_direct("INSERT OR REPLACE INTO v2_index_declaration_times(index_id,declared_at) VALUES (?,?)", &[SqlParam::Blob(row.index_id.to_vec()), SqlParam::Integer(sql_i64(row.declared_at)?)]).map_err(RowsError::Storage)?;
            } else {
                self.counting
                    .exec_direct(
                        "DELETE FROM v2_index_declaration_times WHERE index_id=?",
                        &[SqlParam::Blob(row.index_id.to_vec())],
                    )
                    .map_err(RowsError::Storage)?;
            }
        }
        if let Effect::ClearIndexChildren(id) | Effect::DeleteUnfinishedIndex(id) = effect {
            self.counting.exec_direct("DELETE FROM v2_index_members WHERE index_id=? AND EXISTS (SELECT 1 FROM v2_index_registrations WHERE index_id=? AND finalized=0)", &[SqlParam::Blob(id.to_vec()), SqlParam::Blob(id.to_vec())]).map_err(RowsError::Storage)?;
            if matches!(effect, Effect::DeleteUnfinishedIndex(_)) {
                self.counting.exec_direct("DELETE FROM v2_index_declaration_times WHERE index_id=? AND EXISTS (SELECT 1 FROM v2_index_registrations WHERE index_id=? AND finalized=0)", &[SqlParam::Blob(id.to_vec()), SqlParam::Blob(id.to_vec())]).map_err(RowsError::Storage)?;
                self.counting
                    .exec_direct(
                        "DELETE FROM v2_index_registrations WHERE index_id=? AND finalized=0",
                        &[SqlParam::Blob(id.to_vec())],
                    )
                    .map_err(RowsError::Storage)?;
            }
            return Ok(());
        }
        let counter = match effect {
            Effect::UpdateObjectRefcount { id, delta } => Some(("SELECT refcount AS count FROM v2_objects WHERE object_id=?", vec![SqlParam::Blob(id.to_vec())], *delta, "object_refcount_out_of_range")),
            Effect::UpdateSupportActiveEntries { dev, rank, id, delta } => Some(("SELECT active_entries AS count FROM v2_support WHERE device=? AND rank=? AND object_id=?", vec![SqlParam::Blob(dev.to_vec()),SqlParam::Integer(sql_i64(*rank)?),SqlParam::Blob(id.to_vec())],*delta,"support_active_entries_out_of_range")),
            _ => None,
        };
        if let Some((sql, params, delta, code)) = counter {
            if let Some(value) = self
                .counting
                .query_typed::<V2CountSqlRow>(sql, &params)
                .map_err(RowsError::Storage)?
                .first()
                .and_then(|row| row.count)
            {
                value
                    .checked_add(delta)
                    .filter(|value| *value >= 0 && *value <= MAX_SQL_INTEGER)
                    .ok_or_else(|| RowsError::Conflict(code.into()))?;
            }
        }
        if let Effect::InsertPin(pin) = effect {
            let now = self.product_now();
            if self.product_meters && self.pin(&pin.pin_id)?.is_none() {
                usage_rows::product::record(self, metering::UsageResource::RestoreOps, 1, now)?;
            }
        }
        let (sql, params) = match effect {
            Effect::AccountStateAttempt(hour) => ("INSERT INTO v2_account_state(id,attempt_hour) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET attempt_hour=MAX(attempt_hour,excluded.attempt_hour)", vec![SqlParam::Integer(sql_i64(*hour)?)]),
            Effect::InsertStreamEntry(r) => ("INSERT INTO v2_stream_entries(writer,module_tag,seq,digest,wire) VALUES(?,?,?,?,?)", vec![SqlParam::Blob(r.writer.to_vec()),SqlParam::Blob(r.module_tag.to_vec()),SqlParam::Integer(sql_i64(r.seq)?),SqlParam::Blob(r.digest.to_vec()),SqlParam::Blob(r.wire.clone())]),
            Effect::SetStreamHead { writer, module_tag, head } => ("INSERT INTO v2_stream_heads(writer,module_tag,head) VALUES(?,?,?) ON CONFLICT(writer,module_tag) DO UPDATE SET head=excluded.head", vec![SqlParam::Blob(writer.to_vec()),SqlParam::Blob(module_tag.to_vec()),SqlParam::Integer(sql_i64(*head)?)]),
            Effect::InsertIdentityEntry(r) => ("INSERT INTO v2_identity_entries (position,wire) VALUES (?,?)", vec![SqlParam::Integer(sql_i64(r.position)?),SqlParam::Blob(r.wire.clone())]),
            Effect::SetIdentityHead(h) => ("INSERT OR REPLACE INTO v2_identity_head (id,head) VALUES (1,?)",vec![SqlParam::Integer(sql_i64(*h)?)]),
            Effect::InsertIdentityReceipt(r) => ("INSERT INTO v2_agent_receipts (claim,id,digest,outcome) VALUES (0,?,?,?)",vec![SqlParam::Blob(r.id.to_vec()),SqlParam::Blob(r.digest.to_vec()),SqlParam::Integer(sql_i64(r.position)?)]),
            Effect::InsertCutReceipt(r) => ("INSERT OR IGNORE INTO v2_cut_receipts (cut_id,kind,digest,wire) VALUES (?,?,?,?)",vec![SqlParam::Blob(r.cut_id.to_vec()),SqlParam::Integer(r.kind as i64),SqlParam::Blob(r.digest.to_vec()),SqlParam::Blob(r.wire.clone())]),
            Effect::UpsertAgentRecord(r) => ("INSERT OR REPLACE INTO v2_agent_records (row_key,version,author,wire) VALUES (?,?,?,?)",vec![SqlParam::Blob(r.row_key.to_vec()),SqlParam::Integer(sql_i64(r.version)?),SqlParam::Blob(r.author.to_vec()),SqlParam::Blob(r.wire.clone())]),
            Effect::InsertAgentRecordReceipt(r) => ("INSERT INTO v2_agent_record_receipts (id,row_key,version,digest) VALUES (?,?,?,?)",vec![SqlParam::Blob(r.id.to_vec()),SqlParam::Blob(r.row_key.to_vec()),SqlParam::Integer(sql_i64(r.version)?),SqlParam::Blob(r.digest.to_vec())]),
            Effect::PruneAgentRecordReceipts {row_key,through_version} => ("DELETE FROM v2_agent_record_receipts WHERE row_key=? AND version<=?",vec![SqlParam::Blob(row_key.to_vec()),SqlParam::Integer(sql_i64(*through_version)?)]),
            Effect::InsertPending(row) => (
                "INSERT OR REPLACE INTO v2_pending (pub_id,object_id,object_type,wire_len,wire_b3,state,in_closure) VALUES (?,?,?,?,?,?,?)",
                vec![SqlParam::Blob(row.pub_id.to_vec()), SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(sql_i64(row.object_type)?), SqlParam::Integer(sql_i64(row.wire_len)?), SqlParam::Blob(row.wire_b3.to_vec()), SqlParam::Integer(object_state_code(row.state)), SqlParam::Integer(i64::from(row.in_closure))],
            ),
            Effect::RemovePending(id) => ("DELETE FROM v2_pending WHERE object_id=?", vec![SqlParam::Blob(id.to_vec())]),
            Effect::InsertReservationHold(row) => (
                "INSERT OR REPLACE INTO v2_reservation_holds (pub_id,object_id,kind) VALUES (?,?,?)",
                vec![SqlParam::Blob(row.pub_id.to_vec()), SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(hold_kind_code(row.kind))],
            ),
            Effect::RemoveReservationHolds(id) => ("DELETE FROM v2_reservation_holds WHERE pub_id=?", vec![SqlParam::Blob(id.to_vec())]),
            Effect::UpdateObjectRefcount { id, delta } => ("UPDATE v2_objects SET refcount=refcount+? WHERE object_id=?", vec![SqlParam::Integer(*delta), SqlParam::Blob(id.to_vec())]),
            Effect::UpdateObjectUnreferencedSince { id, at } => ("UPDATE v2_objects SET unreferenced_since=? WHERE object_id=?", vec![optional_sql_u64(*at)?, SqlParam::Blob(id.to_vec())]),
            Effect::InsertGeneration(row) => {
                let (state, cursor) = generation_state_columns(&row.state);
                ("INSERT OR REPLACE INTO v2_generations (device,rank,manifest_id,commit_hash,parent_manifest_id,published_at,key_epoch,state,cursor,retire_after) VALUES (?,?,?,?,?,?,?,?,?,?)", vec![SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.rank)?), SqlParam::Blob(row.manifest_id.to_vec()), SqlParam::Blob(row.commit_hash.to_vec()), row.parent_manifest_id.map_or(SqlParam::Null, |id| SqlParam::Blob(id.to_vec())), SqlParam::Integer(sql_i64(row.published_at)?), SqlParam::Integer(sql_i64(row.key_epoch)?), SqlParam::Integer(state), cursor, optional_sql_u64(row.retire_after)?])
            }
            Effect::UpdateGenerationState { dev, rank, state } => {
                let (state, cursor) = generation_state_columns(state);
                ("UPDATE v2_generations SET state=?,cursor=? WHERE device=? AND rank=?", vec![SqlParam::Integer(state), cursor, SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?)])
            }
            Effect::DeleteGeneration { dev, rank } => ("DELETE FROM v2_generations WHERE device=? AND rank=?", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?)]),
            Effect::InsertGenerationEntry(row) => {
                let (state, state_at, cursor) = entry_state_columns(&row.entry_state)?;
                ("INSERT OR REPLACE INTO v2_generation_entries (device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at,cursor) VALUES (?,?,?,?,?,?,?,?)", vec![SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.rank)?), SqlParam::Blob(row.entry_pseudonym.to_vec()), SqlParam::Integer(sql_i64(row.disposition)?), SqlParam::Integer(sql_i64(row.object_count)?), SqlParam::Integer(state), state_at, cursor])
            }
            Effect::UpdateEntryState { dev, rank, entry, state } => {
                let (state, state_at, cursor) = entry_state_columns(state)?;
                ("UPDATE v2_generation_entries SET entry_state=?,state_at=?,cursor=? WHERE device=? AND rank=? AND entry_pseudonym=?", vec![SqlParam::Integer(state), state_at, cursor, SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?), SqlParam::Blob(entry.to_vec())])
            }
            Effect::DeleteGenerationEntry { dev, rank, entry } => ("DELETE FROM v2_generation_entries WHERE device=? AND rank=? AND entry_pseudonym=?", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?), SqlParam::Blob(entry.to_vec())]),
            Effect::SetFloorRelease { dev, entry, release } => ("INSERT OR REPLACE INTO v2_floor_releases (device,entry_pseudonym,rank,released_at) VALUES (?,?,?,?)", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Blob(entry.to_vec()), SqlParam::Integer(sql_i64(release.rank)?), SqlParam::Integer(sql_i64(release.at)?)]),
            Effect::InsertReservation(row) => ("INSERT OR REPLACE INTO v2_reservations (pub_id,state,bytes,unspent_allotment,created_at,expires_at) VALUES (?,?,?,?,?,?)", vec![SqlParam::Blob(row.pub_id.to_vec()), SqlParam::Integer(reservation_state_code(row.state)), SqlParam::Integer(sql_i64(row.bytes)?), SqlParam::Integer(sql_i64(row.unspent_allotment)?), SqlParam::Integer(sql_i64(row.created_at)?), SqlParam::Integer(sql_i64(row.expires_at)?)]),
            Effect::UpdateReservation { pub_id, state, unspent } => ("UPDATE v2_reservations SET state=?,unspent_allotment=? WHERE pub_id=?", vec![SqlParam::Integer(reservation_state_code(*state)), SqlParam::Integer(sql_i64(*unspent)?), SqlParam::Blob(pub_id.to_vec())]),
            Effect::UpsertHead(row) => ("INSERT OR REPLACE INTO v2_heads (device,rank,manifest_id,head_hash) VALUES (?,?,?,?)", vec![SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.rank)?), SqlParam::Blob(row.manifest_id.to_vec()), SqlParam::Blob(row.head_hash.to_vec())]),
            Effect::InsertJournal(row) => ("INSERT OR REPLACE INTO v2_journal (device,seq,object_id,kind,body_hash) VALUES (?,?,?,?,?)", vec![SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.seq)?), SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(sql_i64(row.kind)?), SqlParam::Blob(row.body_hash.to_vec())]),
            Effect::InsertPublicationPage { pub_id, page_index, digest } => ("INSERT OR REPLACE INTO v2_publication_pages (pub_id,page_index,digest) VALUES (?,?,?)", vec![SqlParam::Blob(pub_id.to_vec()), SqlParam::Integer(sql_i64(*page_index)?), SqlParam::Blob(digest.to_vec())]),
            Effect::ClearPublicationReplay(id) => ("DELETE FROM v2_publication_pages WHERE pub_id=?", vec![SqlParam::Blob(id.to_vec())]),
            Effect::SetEntryObjectCount { dev, rank, entry, count } => ("UPDATE v2_generation_entries SET object_count=? WHERE device=? AND rank=? AND entry_pseudonym=?",vec![SqlParam::Integer(sql_i64(*count)?),SqlParam::Blob(dev.to_vec()),SqlParam::Integer(sql_i64(*rank)?),SqlParam::Blob(entry.to_vec())]),
            Effect::UpdateEntryEdgesSeen { dev, rank, entry, delta } => ("UPDATE v2_generation_entries SET edges_seen=edges_seen+? WHERE device=? AND rank=? AND entry_pseudonym=?", vec![SqlParam::Integer(*delta), SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?), SqlParam::Blob(entry.to_vec())]),
            // `INSERT OR REPLACE` rewrites the whole row on every page, so
            // every staged column must be listed here: one left out would be
            // reset to its default by each page.
            Effect::SetStagedSettlement(row) => ("INSERT OR REPLACE INTO v2_staged_settlements (pub_id,device,rank,manifest_id,head_hash,parent_manifest_id,cursor,staged_at,entry_count,object_count,support_count,commitment,running_hash,last_key,objects_supported) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", vec![SqlParam::Blob(row.pub_id.to_vec()), SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.rank)?), SqlParam::Blob(row.manifest_id.to_vec()), SqlParam::Blob(row.head_hash.to_vec()), row.parent_manifest_id.map_or(SqlParam::Null, |id| SqlParam::Blob(id.to_vec())), SqlParam::Integer(sql_i64(row.cursor)?), SqlParam::Integer(sql_i64(row.staged_at)?), SqlParam::Integer(sql_i64(row.counts.entries)?), SqlParam::Integer(sql_i64(row.counts.objects)?), SqlParam::Integer(sql_i64(row.counts.support)?), SqlParam::Blob(row.commitment.to_vec()), SqlParam::Blob(row.running_hash.to_vec()), SqlParam::Blob(row.last_key.clone()), SqlParam::Integer(sql_i64(row.objects_supported)?)]),
            Effect::ClearStagedSettlement(id) => ("DELETE FROM v2_staged_settlements WHERE pub_id=?", vec![SqlParam::Blob(id.to_vec())]),
            Effect::InsertPin(row) => ("INSERT OR REPLACE INTO v2_pins (pin_id,device,rank,created_at,expires_at) VALUES (?,?,?,?,?)", vec![SqlParam::Blob(row.pin_id.to_vec()), SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.rank)?), SqlParam::Integer(sql_i64(row.created_at)?), SqlParam::Integer(sql_i64(row.expires_at)?)]),
            Effect::DeletePin(id) => ("DELETE FROM v2_pins WHERE pin_id=?", vec![SqlParam::Blob(id.to_vec())]),
            Effect::InsertSupport(row) => ("INSERT OR REPLACE INTO v2_support (device,rank,object_id,active_entries) VALUES (?,?,?,?)", vec![SqlParam::Blob(row.device.to_vec()), SqlParam::Integer(sql_i64(row.rank)?), SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(sql_i64(row.active_entries)?)]),
            Effect::DeleteSupport { dev, rank, id } => ("DELETE FROM v2_support WHERE device=? AND rank=? AND object_id=?", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?), SqlParam::Blob(id.to_vec())]),
            Effect::InsertEntrySupport { dev, rank, entry, id } => ("INSERT OR REPLACE INTO v2_entry_support (device,rank,entry_pseudonym,object_id) VALUES (?,?,?,?)", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?), SqlParam::Blob(entry.to_vec()), SqlParam::Blob(id.to_vec())]),
            Effect::UpdateSupportActiveEntries { dev, rank, id, delta } => ("UPDATE v2_support SET active_entries=active_entries+? WHERE device=? AND rank=? AND object_id=?", vec![SqlParam::Integer(*delta), SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(*rank)?), SqlParam::Blob(id.to_vec())]),
            Effect::RecordNonce { nonce, seen_at } => ("INSERT OR REPLACE INTO v2_nonces (nonce,seen_at) VALUES (?,?)", vec![SqlParam::Blob(nonce.to_vec()), SqlParam::Integer(sql_i64(*seen_at)?)]),
            Effect::RecordRate { key, timestamp } => ("INSERT INTO v2_rates (rate_key,timestamp) VALUES (?,?)", vec![SqlParam::Text(key.key.clone()), SqlParam::Integer(sql_i64(*timestamp)?)]),
            Effect::UpdateRegisters(row) => ("INSERT INTO v2_registers (id,used_bytes,stream_bytes,wrapper_bytes,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,retention_keep_days) VALUES (1,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET used_bytes=excluded.used_bytes,stream_bytes=excluded.stream_bytes,wrapper_bytes=excluded.wrapper_bytes,quota_bytes=excluded.quota_bytes,current_rank=excluded.current_rank,account_generation=excluded.account_generation,delete_episode_seq=excluded.delete_episode_seq,purging=excluded.purging,retention_keep_generations=excluded.retention_keep_generations,retention_keep_days=excluded.retention_keep_days", vec![SqlParam::Integer(sql_i64(row.used_bytes)?), SqlParam::Integer(sql_i64(row.stream_bytes)?), SqlParam::Integer(sql_i64(row.wrapper_bytes)?), SqlParam::Integer(sql_i64(row.quota_bytes)?), SqlParam::Integer(sql_i64(row.current_rank)?), SqlParam::Integer(sql_i64(row.account_generation)?), SqlParam::Integer(sql_i64(row.delete_episode_seq)?), SqlParam::Integer(i64::from(row.purging)), SqlParam::Integer(sql_i64(row.retention_keep_generations)?), row.retention_keep_days.map_or(SqlParam::Null, |days| SqlParam::Integer(i64::from(days)))]),
            Effect::SetControlHead(head) => ("INSERT OR REPLACE INTO v2_control_meta (id,control_head) VALUES (1,?)", vec![SqlParam::Blob(head.to_vec())]),
            Effect::UpsertWrapper(row) => (
                "INSERT OR REPLACE INTO v2_wrappers(locator,wire_b3,wire_len) VALUES(?,?,?)",
                vec![
                    SqlParam::Blob(row.locator.to_vec()),
                    SqlParam::Blob(row.wire_b3.to_vec()),
                    SqlParam::Integer(sql_i64(row.wire_len)?),
                ],
            ),
            Effect::InsertChain(row) => ("INSERT OR REPLACE INTO v2_control_chain (seq,wire) VALUES (?,?)", vec![SqlParam::Integer(sql_i64(row.seq)?), SqlParam::Blob(row.wire.clone())]),
            Effect::UpdateRoster(_) => unreachable!("handled above"),
            Effect::SetReseedPending(_) => unreachable!("handled above"),
            Effect::ClearIndexChildren(_) | Effect::DeleteUnfinishedIndex(_) => unreachable!("handled above"),
            Effect::UpsertIndexRegistration(row) => ("INSERT OR REPLACE INTO v2_index_registrations(index_id,wire,finalized,level) VALUES(?,?,?,?)", vec![SqlParam::Blob(row.index_id.to_vec()), SqlParam::Text(serde_json::to_string(row).map_err(|e| RowsError::Storage(e.to_string()))?), SqlParam::Integer(i64::from(row.finalized)), SqlParam::Integer(if row.level == IndexLevel::Leaf {0} else {1})]),
            Effect::InsertIndexChild { index_id, child } => ("INSERT OR IGNORE INTO v2_index_members(index_id,child_id,kind) VALUES(?,?,?)", vec![SqlParam::Blob(index_id.to_vec()), SqlParam::Blob(child.child_id.to_vec()), SqlParam::Text(serde_json::to_string(&child.kind).map_err(|e| RowsError::Storage(e.to_string()))?)]),
            Effect::UpsertSessionWatermark(row) => ("INSERT OR REPLACE INTO v2_session_watermarks (session_ref,watermark) VALUES (?,?)", vec![SqlParam::Blob(row.session_ref.to_vec()), SqlParam::Integer(sql_i64(row.watermark)?)]),
            Effect::RemoveSessionRoot { session_ref, device, object_id } => ("DELETE FROM v2_session_roots WHERE session_ref=? AND device=? AND object_id=?", vec![SqlParam::Blob(session_ref.to_vec()), SqlParam::Blob(device.to_vec()), SqlParam::Blob(object_id.to_vec())]),
            Effect::InsertSessionRoot { session_ref, device, object_id } => ("INSERT OR IGNORE INTO v2_session_roots(session_ref,device,object_id) VALUES(?,?,?)", vec![SqlParam::Blob(session_ref.to_vec()), SqlParam::Blob(device.to_vec()), SqlParam::Blob(object_id.to_vec())]),
            Effect::SetSessionClaimExpirySweep(sweep) => ("INSERT OR REPLACE INTO v2_session_claim_expiry_sweep(id,value) VALUES(1,?)", vec![SqlParam::Text(serde_json::to_string(sweep).map_err(|e| RowsError::Storage(e.to_string()))?)]),
            Effect::SetSessionSettleHold(_) => unreachable!("handled above"),
            Effect::SetSessionCandidateGeneration(..) => unreachable!("handled above"),
            Effect::SetSessionAttestedSeq { .. } => unreachable!("handled above"),
            Effect::SetSessionMaxSettledSeq { .. } => unreachable!("handled above"),
            Effect::InsertDelete(row) => ("INSERT OR REPLACE INTO v2_deletes (object_id,scheduled_at,token) VALUES (?,?,?)", vec![SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(sql_i64(row.scheduled_at)?), SqlParam::Text(serde_json::to_string(&row.token).map_err(|e| RowsError::InvalidInput(e.to_string()))?)]),
            Effect::RemoveDelete(id) => ("DELETE FROM v2_deletes WHERE object_id=?", vec![SqlParam::Blob(id.to_vec())]),
            Effect::RecordRetired(row) => ("INSERT OR REPLACE INTO v2_retired (object_id,retired_at) VALUES (?,?)", vec![SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(sql_i64(row.retired_at)?)]),
            Effect::SetSessionClaimFate { id, fate } => ("UPDATE v2_objects SET session_claim_fate=? WHERE object_id=?", vec![SqlParam::Integer(SessionClaimFate::code(Some(*fate))), SqlParam::Blob(id.to_vec())]),
            Effect::SetTask(row) => {
                let task_key = publication_task_key_from_cursor(row.kind, row.cursor.as_deref())?;
                // Unchanged obligations must not rewrite secondary indexes for every claim in a batch.
                ("INSERT INTO v2_tasks (kind,task_key,cursor,deadline) VALUES (?,?,?,?) ON CONFLICT(kind,task_key) DO UPDATE SET cursor=excluded.cursor,deadline=excluded.deadline WHERE cursor IS NOT excluded.cursor OR deadline<>excluded.deadline", vec![SqlParam::Integer(task_kind_code(row.kind)), SqlParam::Text(task_key), row.cursor.clone().map_or(SqlParam::Null, SqlParam::Text), SqlParam::Integer(sql_i64(row.deadline)?)])
            }
            Effect::SetObjectRefunded { .. } | Effect::InsertObject(_) | Effect::UpdateObjectState { .. } => {
                unreachable!("handled above")
            }
            Effect::QueueIntentRevoke(key) => ("INSERT OR IGNORE INTO v2_pending_revokes(intent_key,queued_at) VALUES (?,?)", vec![SqlParam::Text(key.clone()), SqlParam::Integer(sql_i64(self.request_now)?)]),
            Effect::ClearIntentRevoke(key) => ("DELETE FROM v2_pending_revokes WHERE intent_key=?", vec![SqlParam::Text(key.clone())]),
            Effect::ClearTask(kind) => {
                let task_key = if is_publication_task_kind(*kind) {
                    publication_task_key
                        .ok_or_else(|| RowsError::InvalidInput("publication task clear has no publication".into()))?
                        .to_owned()
                } else {
                    String::new()
                };
                ("DELETE FROM v2_tasks WHERE kind=? AND task_key=?", vec![SqlParam::Integer(task_kind_code(*kind)), SqlParam::Text(task_key)])
            }
        };
        self.counting
            .exec_direct(sql, &params)
            .map_err(RowsError::Storage)?;
        Ok(())
    }

    /// The two effects that write an object's state or length; the caller
    /// keeps `v2_object_totals` in step around them.
    fn apply_object_effect(&self, effect: &Effect) -> R<()> {
        let (sql, params) = match effect {
            Effect::InsertObject(row) => (
                "INSERT OR REPLACE INTO v2_objects (object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since,session_provenance,claim_expiry) VALUES (?,?,?,?,?,?,?,?,?,?)",
                vec![SqlParam::Blob(row.object_id.to_vec()), SqlParam::Integer(sql_i64(row.object_type)?), SqlParam::Integer(object_state_code(row.state)), SqlParam::Integer(sql_i64(row.wire_len)?), SqlParam::Blob(row.wire_b3.to_vec()), SqlParam::Integer(sql_i64(row.upload_seq)?), SqlParam::Integer(sql_i64(row.refcount)?), optional_sql_u64(row.unreferenced_since)?, row.session_provenance.as_ref().map(|v| serde_json::to_string(v).map(SqlParam::Text)).transpose().map_err(|e| RowsError::Storage(e.to_string()))?.unwrap_or(SqlParam::Null), optional_sql_u64(row.claim_expiry)?],
            ),
            Effect::UpdateObjectState { id, state } => (
                "UPDATE v2_objects SET state=? WHERE object_id=?",
                vec![SqlParam::Integer(object_state_code(*state)), SqlParam::Blob(id.to_vec())],
            ),
            _ => return Err(RowsError::InvalidInput("not an object write".into())),
        };
        self.counting
            .exec_direct(sql, &params)
            .map_err(RowsError::Storage)?;
        Ok(())
    }

    fn apply_effects_atomically(&self, effects: &[Effect]) -> R<()> {
        let publication_task_key = publication_task_key_from_effects(effects)?;
        let mut last_tasks = std::collections::BTreeMap::new();
        for (position, effect) in effects.iter().enumerate() {
            if let Effect::SetTask(row) = effect {
                let key = publication_task_key_from_cursor(row.kind, row.cursor.as_deref())?;
                sql_i64(row.deadline)?;
                last_tasks.insert((task_kind_code(row.kind), key), position);
            }
        }
        self.atomic(|| {
            for (position,effect) in effects.iter().enumerate() {
                // Task cells are not read between effects, so only their final replacement needs index maintenance.
                if let Effect::SetTask(row) = effect {
                    let key = (task_kind_code(row.kind),publication_task_key_from_cursor(row.kind,row.cursor.as_deref())?);
                    if last_tasks.get(&key)!=Some(&position) { continue; }
                } self.apply_publish_effect(effect, publication_task_key.as_deref())?; }
            // New work arms its own obligation; unchanged requests need no scheduler backfill.
            let mut kinds = std::collections::BTreeSet::new();
            for effect in effects {
                let kind = match effect {
                    Effect::UpdateObjectUnreferencedSince {at:Some(_),..} => Some(TaskKind::DeleteClaim),
                    Effect::InsertObject(row) if row.unreferenced_since.is_some() => Some(TaskKind::DeleteClaim),
                    Effect::UpdateEntryState {state:EntryState::Quarantined(_),..} => Some(TaskKind::Retirement),
                    Effect::UpdateEntryState {state:EntryState::Retired,..} => Some(TaskKind::GenerationGc),
                    Effect::InsertDelete(_) => Some(TaskKind::DeleteExecute),
                    Effect::QueueIntentRevoke(_) => Some(TaskKind::IntentRevoke),
                    Effect::SetSessionSettleHold(_) => Some(TaskKind::ReservationSweep),
                    Effect::UpdateRegisters(row) if row.retention_keep_generations>0 && self.legacy_retention_enabled()? => Some(TaskKind::Demotion),
                    _ => None,
                };
                if let Some(kind)=kind { kinds.insert(task_kind_code(kind)); }
            }
            for kind in kinds {
                self.counting.exec_direct("INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?)",&[SqlParam::Integer(kind),SqlParam::Integer(sql_i64(self.request_now)?)]).map_err(RowsError::Storage)?;
            }
            if effects.iter().any(|effect| matches!(effect, Effect::UpsertIndexRegistration(_) | Effect::DeleteUnfinishedIndex(_))) {
                self.refresh_unfinished_index_alarm()?;
            }
            Ok(())
        })
    }
}

impl<B: SqlBackend> AccountRows for SqlRows<B> {
    fn object_state_count(&self, state: ObjectState) -> R<u64> {
        // Exact aggregates are already maintained with every object transition;
        // their state primary key avoids a new index build over object payloads.
        let rows = self
            .counting
            .query_typed::<V2CountSqlRow>(
                ACCOUNT_STATE_COUNT_SQL,
                &[SqlParam::Integer(object_state_code(state))],
            )
            .map_err(RowsError::Storage)?;
        u64::try_from(rows.first().and_then(|row| row.count).unwrap_or(0))
            .map_err(|_| RowsError::Storage("negative object count".into()))
    }

    fn published_device_heads(&self) -> R<Vec<PublishedDeviceHead>> {
        #[derive(Deserialize)]
        struct Head {
            #[serde(with = "serde_bytes")]
            device: Vec<u8>,
            rank: Option<u64>,
            published_at: Option<u64>,
            state: Option<i64>,
        }
        let rows = self.counting.query_typed::<Head>(
            "SELECT r.device,h.rank,g.published_at,g.state FROM v2_roster r LEFT JOIN v2_heads h ON h.device=r.device LEFT JOIN v2_generations g ON g.device=h.device AND g.rank=h.rank ORDER BY r.device LIMIT 65", &[]
        ).map_err(RowsError::Storage)?;
        if rows.len() > 64 {
            return Err(RowsError::InvalidInput(
                "account state roster exceeds 64 devices".into(),
            ));
        }
        rows.into_iter()
            .filter(|row| row.rank.is_some())
            .map(|row| {
                let row = row.into_inner();
                if row.state != Some(1) {
                    return Err(RowsError::Storage(
                        "published head generation missing or not retained".into(),
                    ));
                }
                Ok(PublishedDeviceHead {
                    device: fixed(row.device, "device")?,
                    number: row.rank.unwrap(),
                    at_ms: row.published_at.ok_or_else(|| {
                        RowsError::Storage("published head timestamp missing".into())
                    })?,
                })
            })
            .collect()
    }

    fn newest_published_generation(&self) -> R<Option<PublishedDeviceHead>> {
        // This index contains generation metadata only, never object rows.
        self.counting.exec_direct("CREATE INDEX IF NOT EXISTS v2_generations_published_at ON v2_generations(published_at,device,rank) WHERE state<>0", &[]).map_err(RowsError::Storage)?;
        #[derive(Deserialize)]
        struct Published {
            #[serde(with = "serde_bytes")]
            device: Vec<u8>,
            rank: u64,
            published_at: u64,
        }
        self.counting.query_typed::<Published>(
            "SELECT device,rank,published_at FROM v2_generations INDEXED BY v2_generations_published_at WHERE state<>0 ORDER BY published_at DESC,device DESC,rank DESC LIMIT 1", &[]
        ).map_err(RowsError::Storage)?.into_iter().next().map(|row| {
            let row = row.into_inner();
            Ok(PublishedDeviceHead { device: fixed(row.device, "device")?, number: row.rank, at_ms: row.published_at })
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
    fn stream_head(&self, writer: &Pseudonym, module_tag: &[u8; 32]) -> R<u64> {
        Ok(self
            .counting
            .query_typed::<IdentityHeadSql>(
                "SELECT head FROM v2_stream_heads WHERE writer=? AND module_tag=?",
                &[writer.into(), module_tag.into()],
            )
            .map_err(RowsError::Storage)?
            .first()
            .map_or(0, |row| row.head as u64))
    }

    fn stream_digests(
        &self,
        writer: &Pseudonym,
        module_tag: &[u8; 32],
        from: u64,
        through: u64,
    ) -> R<Vec<(u64, [u8; 32])>> {
        stream_range(from, through)?;
        self.counting.query_typed::<StreamDigestSql>(
            "SELECT seq,digest FROM v2_stream_entries WHERE writer=? AND module_tag=? AND seq>=? AND seq<=? ORDER BY seq",
            &[writer.into(), module_tag.into(), from.try_into()?, through.try_into()?],
        ).map_err(RowsError::Storage)?.iter().map(|row| Ok((row.seq, fixed(row.digest.clone(), "stream_digest")?))).collect()
    }

    fn stream_entries(
        &self,
        writer: &Pseudonym,
        module_tag: &[u8; 32],
        from: u64,
        through: u64,
        limit: usize,
    ) -> R<Vec<engram_core::device_stream::StreamPageEntry>> {
        stream_range(from, through)?;
        if !(1..=PAGE_CAP).contains(&limit) {
            return Err(RowsError::InvalidInput("stream limit out of range".into()));
        }
        // Read lengths first so a full sequence window never materializes more
        // than one page of wire bytes in the Worker.
        let lengths = self.counting.query_typed::<StreamLengthSql>(
            "SELECT seq,length(wire) AS wire_len FROM v2_stream_entries WHERE writer=? AND module_tag=? AND seq>=? AND seq<=? ORDER BY seq LIMIT ?",
            &[writer.into(), module_tag.into(), from.try_into()?, through.try_into()?, SqlParam::Integer(sql_i64(limit)?)],
        ).map_err(RowsError::Storage)?;
        let mut bytes = 0u64;
        let mut end = None;
        for row in lengths.iter() {
            let Some(projected) = bytes.checked_add(row.wire_len) else {
                break;
            };
            if projected > engram_core::agent_sync::limits::PAGE_DATA_CAP as u64 {
                break;
            }
            bytes = projected;
            end = Some(row.seq);
        }
        let Some(end) = end else {
            return Ok(Vec::new());
        };
        Ok(self.counting.query_typed::<StreamWireSql>(
            "SELECT seq,wire FROM v2_stream_entries WHERE writer=? AND module_tag=? AND seq>=? AND seq<=? ORDER BY seq LIMIT ?",
            &[writer.into(), module_tag.into(), from.try_into()?, end.try_into()?, SqlParam::Integer(sql_i64(limit)?)],
        ).map_err(RowsError::Storage)?.iter().map(|row| engram_core::device_stream::StreamPageEntry { seq: row.seq, wire: row.wire.clone() }).collect())
    }

    fn stream_heads(
        &self,
        module_tag: &[u8; 32],
        writers: &[Pseudonym],
    ) -> R<Vec<engram_core::device_stream::StreamHead>> {
        if writers.is_empty() || writers.len() > engram_core::device_stream::STREAM_HEADS_CAP {
            return Err(RowsError::InvalidInput(
                "stream writers out of range".into(),
            ));
        }
        let mut heads = std::collections::BTreeMap::new();
        // Each keyed predicate binds both components of the head's primary key.
        for chunk in writers.chunks(SQL_BIND_PARAM_CAP / 2) {
            let sql = format!(
                "SELECT writer,head FROM v2_stream_heads WHERE {}",
                vec!["(writer=? AND module_tag=?)"; chunk.len()].join(" OR ")
            );
            let params: Vec<_> = chunk
                .iter()
                .flat_map(|writer| [writer.into(), module_tag.into()])
                .collect();
            for row in self
                .counting
                .query_typed::<StreamHeadSql>(&sql, &params)
                .map_err(RowsError::Storage)?
                .iter()
            {
                heads.insert(fixed::<16>(row.writer.clone(), "stream_writer")?, row.head);
            }
        }
        Ok(writers
            .iter()
            .map(|writer| engram_core::device_stream::StreamHead {
                writer: *writer,
                head: heads.get(writer).copied().unwrap_or(0),
            })
            .collect())
    }

    fn cut_receipt(&self, cut_id: &[u8; 16]) -> R<Option<CutReceiptRow>> {
        self.prepare_cut_schema()?;
        let rows = self
            .counting
            .query_typed::<CutReceiptSql>(
                "SELECT kind,digest,wire FROM v2_cut_receipts WHERE cut_id=?",
                &[SqlParam::Blob(cut_id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|r| {
                let kind = match r.kind {
                    0 => engram_core::agent_sync::CutKind::Manifest,
                    1 => engram_core::agent_sync::CutKind::Abort,
                    _ => return Err(RowsError::Storage("invalid cut receipt kind".into())),
                };
                Ok(CutReceiptRow {
                    cut_id: *cut_id,
                    kind,
                    digest: fixed(r.digest.clone(), "digest")?,
                    wire: r.wire.clone(),
                })
            })
            .transpose()
    }
    fn agent_record(&self, key: &[u8; 32]) -> R<Option<AgentRecordRow>> {
        self.prepare_agent_sync_schema()?;
        let rows = self
            .counting
            .query_typed::<AgentRecordSql>(
                "SELECT version,author,wire FROM v2_agent_records WHERE row_key=?",
                &[SqlParam::Blob(key.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|r| {
                Ok(AgentRecordRow {
                    row_key: *key,
                    version: r.version as u64,
                    author: fixed(r.author.clone(), "author")?,
                    wire: r.wire.clone(),
                })
            })
            .transpose()
    }
    fn agent_record_receipt(&self, id: &[u8; 16]) -> R<Option<AgentRecordReceiptRow>> {
        self.prepare_agent_sync_schema()?;
        let rows = self
            .counting
            .query_typed::<AgentRecordReceiptSql>(
                "SELECT row_key,version,digest FROM v2_agent_record_receipts WHERE id=?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|r| {
                Ok(AgentRecordReceiptRow {
                    id: *id,
                    row_key: fixed(r.row_key.clone(), "row_key")?,
                    version: r.version as u64,
                    digest: fixed(r.digest.clone(), "digest")?,
                })
            })
            .transpose()
    }
    fn identity_head(&self) -> R<u64> {
        self.prepare_agent_sync_schema()?;
        let rows = self
            .counting
            .query_typed::<IdentityHeadSql>("SELECT head FROM v2_identity_head WHERE id=1", &[])
            .map_err(RowsError::Storage)?;
        Ok(rows.first().map_or(0, |r| r.head as u64))
    }
    fn identity_entries(&self, after: u64, limit: usize) -> R<Vec<IdentityEntryRow>> {
        self.prepare_agent_sync_schema()?;
        let rows = self.counting.query_typed::<AgentWireSql>("SELECT position,wire FROM v2_identity_entries WHERE position>? ORDER BY position LIMIT ?", &[SqlParam::Integer(sql_i64(after)?),SqlParam::Integer(limit.min(128) as i64)]).map_err(RowsError::Storage)?;
        Ok(rows
            .iter()
            .map(|r| IdentityEntryRow {
                position: r.position as u64,
                wire: r.wire.clone(),
            })
            .collect())
    }
    fn identity_receipt(&self, id: &[u8; 16]) -> R<Option<IdentityReceiptRow>> {
        self.prepare_agent_sync_schema()?;
        let rows = self
            .counting
            .query_typed::<IdentityReceiptSql>(
                "SELECT digest,outcome FROM v2_agent_receipts WHERE claim=0 AND id=?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|r| {
                Ok(IdentityReceiptRow {
                    id: *id,
                    digest: fixed(r.digest.clone(), "digest")?,
                    position: r.outcome as u64,
                })
            })
            .transpose()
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

    fn generations_page(&self, after: Option<Cursor>) -> R<Page<GenerationRow>> {
        let after = after.as_deref().map(decode_generation_cursor).transpose()?;
        let (predicate, mut params) = match after {
            Some((device, rank)) => {
                let rank = i64::try_from(rank)
                    .map_err(|_| RowsError::InvalidInput("invalid_generation_cursor".into()))?;
                (
                    "WHERE state<>0 AND (device,rank)>(?,?)",
                    vec![SqlParam::Blob(device.to_vec()), SqlParam::Integer(rank)],
                )
            }
            None => ("WHERE state<>0", Vec::new()),
        };
        params.push(SqlParam::Integer(sql_i64(GENERATIONS_PAGE_ROWS)?));
        let stored = self.counting.query_typed::<V2GenerationSqlRow>(
            &format!("SELECT device,rank,manifest_id,commit_hash,parent_manifest_id,published_at,key_epoch,state,cursor,retire_after FROM v2_generations {predicate} ORDER BY device,rank LIMIT ?"),
            &params,
        ).map_err(RowsError::Storage)?;
        let rows = stored
            .iter()
            .map(|row| decode_generation_row(row))
            .collect::<R<Vec<_>>>()?;
        let next = (rows.len() == GENERATIONS_PAGE_ROWS)
            .then(|| generation_cursor(rows.last().expect("full page")));
        Page::new(rows, next)
    }

    fn object(&self, id: &ObjectId) -> R<Option<ObjectRow>> {
        let rows = self
            .counting
            .query_typed::<V2ObjectSqlRow>(
                "SELECT object_id, object_type, state, wire_len, wire_b3, upload_seq, refcount, unreferenced_since, session_provenance, claim_expiry FROM v2_objects WHERE object_id = ?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            let mut object = ObjectRow {
                object_id: fixed(row.object_id.clone(), "object_id")?,
                object_type: row.object_type as u8,
                state: object_state(row.state)?,
                wire_len: row.wire_len as u64,
                wire_b3: fixed(row.wire_b3.clone(), "wire_b3")?,
                upload_seq: row.upload_seq as u64,
                refcount: row.refcount as u64,
                unreferenced_since: row.unreferenced_since.map(|value| value as u64),
                session_provenance: row
                    .session_provenance
                    .as_ref()
                    .map(|v| serde_json::from_str(v))
                    .transpose()
                    .map_err(|e| RowsError::Storage(e.to_string()))?,
                claim_expiry: row.claim_expiry.map(|value| value as u64),
            };
            let binding = self
                .pending_bindings(&IdSet::new(vec![*id])?)?
                .into_iter()
                .next()
                .flatten();
            let publication = binding
                .as_ref()
                .map(|binding| self.reservation(&binding.pub_id))
                .transpose()?
                .flatten();
            object.state = effective_state(&object, binding.as_ref(), publication.as_ref())?;
            return Ok(Some(object));
        }
        Ok(None)
    }

    fn objects(&self, ids: &IdSet<256>) -> R<Vec<Option<ObjectRow>>> {
        let mut objects = std::collections::BTreeMap::new();
        let keys = ids.iter().collect::<Vec<_>>();
        for chunk in keys.chunks(SQL_BIND_PARAM_CAP) {
            let sql = format!("SELECT o.*,p.object_id AS binding_id,p.pub_id AS binding_pub,p.object_type AS binding_type,p.wire_len AS binding_len,p.wire_b3 AS binding_digest,p.state AS binding_state,p.in_closure,r.pub_id AS publication_id,r.state AS publication_state,r.expires_at AS publication_expires,r.bytes AS publication_bytes,r.unspent_allotment AS publication_unspent,r.created_at AS publication_created FROM v2_objects o LEFT JOIN v2_pending p ON p.object_id=o.object_id LEFT JOIN v2_reservations r ON r.pub_id=p.pub_id WHERE o.object_id IN ({})", vec!["?";chunk.len()].join(","));
            let params = chunk
                .iter()
                .map(|id| SqlParam::Blob(id.to_vec()))
                .collect::<Vec<_>>();
            for row in self
                .counting
                .query_typed::<V2BatchObjectSqlRow>(&sql, &params)
                .map_err(RowsError::Storage)?
            {
                let raw = &row.object;
                let mut object = ObjectRow {
                    object_id: fixed(raw.object_id.clone(), "object_id")?,
                    object_type: raw.object_type as u8,
                    state: object_state(raw.state)?,
                    wire_len: raw.wire_len as u64,
                    wire_b3: fixed(raw.wire_b3.clone(), "wire_b3")?,
                    upload_seq: raw.upload_seq as u64,
                    refcount: raw.refcount as u64,
                    unreferenced_since: raw.unreferenced_since.map(|v| v as u64),
                    session_provenance: raw
                        .session_provenance
                        .as_ref()
                        .map(|v| serde_json::from_str(v))
                        .transpose()
                        .map_err(|e| RowsError::Storage(e.to_string()))?,
                    claim_expiry: raw.claim_expiry.map(|v| v as u64),
                };
                let missing = || RowsError::Storage("incomplete_publication_join".into());
                let binding = row
                    .binding_id
                    .as_ref()
                    .map(|id| {
                        Ok::<_, RowsError>(PendingRow {
                            object_id: fixed(id.clone(), "binding_object_id")?,
                            pub_id: fixed(
                                row.binding_pub.clone().ok_or_else(missing)?,
                                "binding_pub_id",
                            )?,
                            object_type: row.binding_type.ok_or_else(missing)? as u8,
                            wire_len: row.binding_len.ok_or_else(missing)? as u64,
                            wire_b3: fixed(
                                row.binding_digest.clone().ok_or_else(missing)?,
                                "binding_wire_b3",
                            )?,
                            state: object_state(row.binding_state.ok_or_else(missing)?)?,
                            in_closure: row.in_closure.ok_or_else(missing)? != 0,
                        })
                    })
                    .transpose()?;
                let publication = row
                    .publication_id
                    .as_ref()
                    .map(|id| {
                        let expires_at = row.publication_expires.ok_or_else(missing)? as u64;
                        let state = reservation_state(row.publication_state.ok_or_else(missing)?)?;
                        Ok::<_, RowsError>(ReservationRow {
                            pub_id: fixed(id.clone(), "publication_id")?,
                            state: if state == ReservationState::Open
                                && expires_at <= self.request_now
                            {
                                ReservationState::Expired
                            } else {
                                state
                            },
                            bytes: row.publication_bytes.ok_or_else(missing)? as u64,
                            unspent_allotment: row.publication_unspent.ok_or_else(missing)? as u64,
                            created_at: row.publication_created.ok_or_else(missing)? as u64,
                            expires_at,
                        })
                    })
                    .transpose()?;
                object.state = effective_state(&object, binding.as_ref(), publication.as_ref())?;
                objects.insert(object.object_id, object);
            }
        }
        Ok(ids.iter().map(|id| objects.get(id).cloned()).collect())
    }

    fn pending_bindings(&self, ids: &IdSet<256>) -> R<Vec<Option<PendingRow>>> {
        let keys = ids.iter().collect::<Vec<_>>();
        let mut found = std::collections::BTreeMap::new();
        for chunk in keys.chunks(SQL_BIND_PARAM_CAP) {
            let sql = format!("SELECT pub_id,object_id,object_type,wire_len,wire_b3,state,in_closure FROM v2_pending WHERE object_id IN ({})", vec!["?";chunk.len()].join(","));
            let params = chunk
                .iter()
                .map(|id| SqlParam::Blob(id.to_vec()))
                .collect::<Vec<_>>();
            for row in self
                .counting
                .query_typed::<V2PendingSqlRow>(&sql, &params)
                .map_err(RowsError::Storage)?
            {
                let decoded = PendingRow {
                    in_closure: row.in_closure != 0,
                    pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                    object_id: fixed(row.object_id.clone(), "object_id")?,
                    object_type: row.object_type as u8,
                    wire_len: row.wire_len as u64,
                    wire_b3: fixed(row.wire_b3.clone(), "wire_b3")?,
                    state: object_state(row.state)?,
                };
                found.insert(decoded.object_id, decoded);
            }
        }
        Ok(ids.iter().map(|id| found.get(id).cloned()).collect())
    }

    fn generation(&self, dev: &Pseudonym, rank: u64) -> R<Option<GenerationRow>> {
        let rows = self
            .counting
            .query_typed::<V2GenerationSqlRow>(
                "SELECT device,rank,manifest_id,commit_hash,parent_manifest_id,published_at,key_epoch,state,cursor,retire_after FROM v2_generations WHERE device=? AND rank=?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?)],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| decode_generation_row(row))
            .transpose()
    }

    fn generation_entries(
        &self,
        dev: &Pseudonym,
        rank: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationEntryRow>> {
        let after = cursor_blob::<16>(after)?;
        let (sql, params) = match after {
            Some(after) => (
                "SELECT device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at,cursor FROM v2_generation_entries WHERE device=? AND rank=? AND entry_pseudonym>? ORDER BY entry_pseudonym",
                vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?), SqlParam::Blob(after.to_vec())],
            ),
            None => (
                "SELECT device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at,cursor FROM v2_generation_entries WHERE device=? AND rank=? ORDER BY entry_pseudonym",
                vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?)],
            ),
        };
        let rows = self
            .counting
            .query_page::<V2GenerationEntrySqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| decode_generation_entry_row(row))
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP)
            .then(|| hex_cursor(&decoded.last().expect("full page").entry_pseudonym));
        Page::new(decoded, next)
    }

    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>> {
        let rows = self
            .counting
            .query_typed::<V2FloorReleaseSqlRow>(
                "SELECT rank,released_at AS at FROM v2_floor_releases WHERE device=? AND entry_pseudonym=?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Blob(entry.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        Ok(rows.first().map(|row| FloorRelease {
            rank: row.rank as u64,
            at: row.at as u64,
        }))
    }

    fn generations_by_manifest(
        &self,
        manifest: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>> {
        let after = after.as_deref().map(decode_generation_cursor).transpose()?;
        let (sql, params) = match after {
            Some((device, rank)) => ("SELECT device,rank FROM v2_generations WHERE manifest_id=? AND (device,rank)>(?,?) ORDER BY device,rank", vec![SqlParam::Blob(manifest.to_vec()), SqlParam::Blob(device.to_vec()), SqlParam::Integer(sql_i64(rank)?)]),
            None => ("SELECT device,rank FROM v2_generations WHERE manifest_id=? ORDER BY device,rank", vec![SqlParam::Blob(manifest.to_vec())]),
        };
        let rows = self
            .counting
            .query_page::<V2PairSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| Ok((fixed(row.device.clone(), "device")?, row.rank as u64)))
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP).then(|| {
            let (device, rank) = decoded.last().expect("full page");
            engram_core::cloud::rows::generation_key_cursor(device, *rank)
        });
        Page::new(decoded, next)
    }

    fn object_generations(
        &self,
        id: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>> {
        // The cursor is the full (device, rank) key: paging by device alone
        // would skip the remaining ranks of the device a page ended on.
        let after = after.as_deref().map(decode_generation_cursor).transpose()?;
        let (sql, params) = match after {
            Some((device, rank)) => ("SELECT device,rank FROM (SELECT device,rank FROM v2_support WHERE object_id=? UNION SELECT device,rank FROM v2_generations WHERE manifest_id=?) WHERE (device,rank)>(?,?) ORDER BY device,rank", vec![SqlParam::Blob(id.to_vec()), SqlParam::Blob(id.to_vec()), SqlParam::Blob(device.to_vec()), SqlParam::Integer(sql_i64(rank)?)]),
            None => ("SELECT device,rank FROM (SELECT device,rank FROM v2_support WHERE object_id=? UNION SELECT device,rank FROM v2_generations WHERE manifest_id=?) ORDER BY device,rank", vec![SqlParam::Blob(id.to_vec()), SqlParam::Blob(id.to_vec())]),
        };
        let rows = self
            .counting
            .query_page::<V2PairSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| Ok((fixed(row.device.clone(), "device")?, row.rank as u64)))
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP).then(|| {
            let (device, rank) = decoded.last().expect("full page");
            engram_core::cloud::rows::generation_key_cursor(device, *rank)
        });
        Page::new(decoded, next)
    }

    fn open_holds_on(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<PubId>> {
        let after = cursor_blob::<16>(after)?;
        let rows=self.counting.query_typed::<V2HoldSqlRow>("SELECT pub_id FROM v2_reservation_holds WHERE object_id=? AND (? IS NULL OR pub_id>?) ORDER BY pub_id LIMIT 256",&[SqlParam::Blob(id.to_vec()),after.map_or(SqlParam::Null,|id|SqlParam::Blob(id.to_vec())),after.map_or(SqlParam::Null,|id|SqlParam::Blob(id.to_vec()))]).map_err(RowsError::Storage)?;
        let ids = rows
            .iter()
            .map(|row| fixed(row.pub_id.clone(), "pub_id"))
            .collect::<R<Vec<_>>>()?;
        let next = (ids.len() == PAGE_CAP).then(|| hex_cursor(ids.last().unwrap()));
        Page::new(ids, next)
    }

    fn retired_batch(&self, ids: &IdSet<256>) -> R<Vec<Option<RetiredRow>>> {
        let keys = ids.iter().collect::<Vec<_>>();
        let mut found = std::collections::BTreeMap::new();
        for chunk in keys.chunks(SQL_BIND_PARAM_CAP) {
            let sql = format!(
                "SELECT object_id,retired_at FROM v2_retired WHERE object_id IN ({})",
                vec!["?"; chunk.len()].join(",")
            );
            let params = chunk
                .iter()
                .map(|id| SqlParam::Blob(id.to_vec()))
                .collect::<Vec<_>>();
            for row in self
                .counting
                .query_typed::<V2RetiredSqlRow>(&sql, &params)
                .map_err(RowsError::Storage)?
            {
                let decoded = RetiredRow {
                    object_id: fixed(row.object_id.clone(), "object_id")?,
                    retired_at: row.retired_at as u64,
                };
                found.insert(decoded.object_id, decoded);
            }
        }
        Ok(ids.iter().map(|id| found.get(id).cloned()).collect())
    }
    fn generation_entries_by_ids(
        &self,
        dev: &Pseudonym,
        rank: u64,
        ids: &IdSet<256>,
    ) -> R<Vec<Option<GenerationEntryRow>>> {
        let keys = ids.iter().collect::<Vec<_>>();
        let mut found = std::collections::BTreeMap::new();
        for chunk in keys.chunks(SQL_BIND_PARAM_CAP - 2) {
            let sql = format!("SELECT device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at,cursor FROM v2_generation_entries WHERE device=? AND rank=? AND entry_pseudonym IN ({})",vec!["?";chunk.len()].join(","));
            let mut params = vec![
                SqlParam::Blob(dev.to_vec()),
                SqlParam::Integer(sql_i64(rank)?),
            ];
            params.extend(chunk.iter().map(|id| SqlParam::Blob(id.to_vec())));
            for row in self
                .counting
                .query_typed::<V2GenerationEntrySqlRow>(&sql, &params)
                .map_err(RowsError::Storage)?
            {
                let decoded = decode_generation_entry_row(&row)?;
                found.insert(decoded.entry_pseudonym, decoded);
            }
        }
        Ok(ids.iter().map(|id| found.get(id).cloned()).collect())
    }
    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>> {
        let rows = self
            .counting
            .query_typed::<V2RetiredSqlRow>(
                "SELECT object_id,retired_at FROM v2_retired WHERE object_id = ?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        Ok(rows.first().map(|row| RetiredRow {
            object_id: *id,
            retired_at: row.retired_at as u64,
        }))
    }

    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>> {
        let rows = self
            .counting
            .query_typed::<V2HeadSqlRow>(
                "SELECT device, rank, manifest_id, head_hash FROM v2_heads WHERE device = ?",
                &[SqlParam::Blob(dev.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(HeadRow {
                device: fixed(row.device.clone(), "device")?,
                rank: row.rank as u64,
                manifest_id: fixed(row.manifest_id.clone(), "manifest_id")?,
                head_hash: fixed(row.head_hash.clone(), "head_hash")?,
            }));
        }
        Ok(None)
    }

    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>> {
        let rows = self
            .counting
            .query_typed::<V2ReservationSqlRow>(
                "SELECT pub_id, state, bytes, unspent_allotment, created_at, expires_at FROM v2_reservations WHERE pub_id = ?",
                &[SqlParam::Blob(pub_id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(publication_at(
                ReservationRow {
                    pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                    state: reservation_state(row.state)?,
                    bytes: row.bytes as u64,
                    unspent_allotment: row.unspent_allotment as u64,
                    created_at: row.created_at as u64,
                    expires_at: row.expires_at as u64,
                },
                self.request_now,
            )));
        }
        Ok(None)
    }

    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>> {
        let after = cursor_blob::<16>(after)?;
        let (sql, params) = match after {
            Some(after) => (
                "SELECT pub_id,object_id,object_type,wire_len,wire_b3,state,in_closure FROM v2_pending WHERE pub_id=? AND object_id>? ORDER BY object_id",
                vec![SqlParam::Blob(pub_id.to_vec()), SqlParam::Blob(after.to_vec())],
            ),
            None => (
                "SELECT pub_id,object_id,object_type,wire_len,wire_b3,state,in_closure FROM v2_pending WHERE pub_id=? ORDER BY object_id",
                vec![SqlParam::Blob(pub_id.to_vec())],
            ),
        };
        let rows = self
            .counting
            .query_page::<V2PendingSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        if rows.is_empty() {
            return Page::new(Vec::new(), None);
        }
        let decoded = rows
            .into_iter()
            .map(|row| {
                Ok(PendingRow {
                    in_closure: row.in_closure != 0,
                    pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                    object_id: fixed(row.object_id.clone(), "object_id")?,
                    object_type: row.object_type as u8,
                    wire_len: row.wire_len as u64,
                    wire_b3: fixed(row.wire_b3.clone(), "wire_b3")?,
                    state: object_state(row.state)?,
                })
            })
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP)
            .then(|| hex_cursor(&decoded.last().expect("full page").object_id));
        Page::new(decoded, next)
    }

    fn open_reservation_unspent(&self) -> R<u64> {
        let rows = self.counting.query_typed::<V2CountSqlRow>(
            "SELECT COALESCE(SUM(unspent_allotment),0) AS count FROM v2_reservations WHERE state=0", &[])
            .map_err(RowsError::Storage)?;
        rows.first()
            .and_then(|row| row.count)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| RowsError::Storage("invalid reservation quota total".into()))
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

    fn pins_on(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<PinRow>> {
        let after = cursor_blob::<16>(after)?;
        let (sql, params) = match after {
            Some(pin_id) => ("SELECT pin_id,device,rank,created_at,expires_at FROM v2_pins WHERE device=? AND rank=? AND pin_id>? ORDER BY pin_id", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?), SqlParam::Blob(pin_id.to_vec())]),
            None => ("SELECT pin_id,device,rank,created_at,expires_at FROM v2_pins WHERE device=? AND rank=? ORDER BY pin_id", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?)]),
        };
        let rows = self
            .counting
            .query_page::<V2PinSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| decode_pin_row(row))
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP)
            .then(|| hex_cursor(&decoded.last().expect("full page").pin_id));
        Page::new(decoded, next)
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

    /// Reads the maintained per-state totals (at most six rows) rather than
    /// counting `v2_objects`, so the cost does not grow with the account.
    fn read_state_counts(&self) -> R<Option<serde_json::Value>> {
        let rows = self
            .counting
            .query_typed::<V2ObjectTotalsSqlRow>(
                "SELECT state,objects,bytes FROM v2_object_totals ORDER BY state",
                &[],
            )
            .map_err(RowsError::Storage)?;
        let mut states = serde_json::Map::new();
        let mut pending_deletion = 0;
        let mut refunded = serde_json::json!({"objects": 0, "bytes": 0});
        for row in rows.iter() {
            let totals = serde_json::json!({"objects": row.objects, "bytes": row.bytes});
            if row.state == REFUNDED_TOTALS_STATE {
                refunded = totals;
                continue;
            }
            if row.state == object_state_code(ObjectState::DeletePending) {
                pending_deletion = row.objects;
            }
            let name = match object_state(row.state) {
                Ok(state) => format!("{state:?}"),
                Err(_) => format!("unknown_{}", row.state),
            };
            states.insert(name, totals);
        }
        Ok(Some(serde_json::json!({
            "pending_deletion": pending_deletion,
            "object_states": states,
            "refunded_uploads": refunded,
            "migration_pending_count": 0,
        })))
    }

    fn object_refunded(&self, id: &ObjectId) -> R<bool> {
        let rows = self
            .counting
            .query_typed::<V2ObjectIdSqlRow>(
                "SELECT object_id FROM v2_refunded_objects WHERE object_id=?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        Ok(!rows.is_empty())
    }

    fn session_claim_fate(&self, id: &ObjectId) -> R<Option<SessionClaimFate>> {
        let code = self
            .counting
            .query_typed::<V2CountSqlRow>(
                "SELECT session_claim_fate AS count FROM v2_objects WHERE object_id=?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?
            .first()
            .and_then(|row| row.count)
            .unwrap_or(0);
        SessionClaimFate::from_code(code)
    }

    fn protective_reference(&self, id: &ObjectId) -> R<bool> {
        let by_entry = self
            .counting
            .query_typed::<V2CountSqlRow>(
                "SELECT 1 AS count FROM v2_entry_support es JOIN v2_generation_entries ge ON ge.device=es.device AND ge.rank=es.rank AND ge.entry_pseudonym=es.entry_pseudonym JOIN v2_generations g ON g.device=es.device AND g.rank=es.rank WHERE es.object_id=? AND ge.entry_state IN (0,1,2,3) AND g.state IN (0,1) LIMIT 1",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if !by_entry.is_empty() {
            return Ok(true);
        }
        let by_manifest = self
            .counting
            .query_typed::<V2CountSqlRow>(
                "SELECT 1 AS count FROM v2_generations WHERE manifest_id=? AND state IN (0,1) LIMIT 1",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        Ok(!by_manifest.is_empty())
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
            return Ok(Registers {
                account_incarnation: self
                    .counting
                    .query_typed::<IncarnationSqlRow>(
                        "SELECT incarnation FROM v2_account_incarnation WHERE id=1",
                        &[],
                    )
                    .map_err(RowsError::Storage)?
                    .first()
                    .map(|row| fixed(row.incarnation.clone(), "incarnation"))
                    .transpose()?
                    .unwrap_or([0; 16]),
                account_generation: row.account_generation as u64,
                delete_episode_seq: row.delete_episode_seq as u64,
                used_bytes: row.used_bytes as u64,
                stream_bytes: row.stream_bytes as u64,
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

    fn pin_count(&self) -> R<u64> {
        #[derive(serde::Deserialize)]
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

    fn session_watermark(&self, session_ref: &SessionRef) -> R<Option<SessionWatermark>> {
        let rows = self
            .counting
            .query_typed::<V2SessionWatermarkSqlRow>(
                "SELECT session_ref,watermark FROM v2_session_watermarks WHERE session_ref=?",
                &[SqlParam::Blob(session_ref.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| {
                Ok(SessionWatermark {
                    session_ref: fixed(row.session_ref.clone(), "session_ref")?,
                    watermark: row.watermark as u64,
                })
            })
            .transpose()
    }

    fn session_roots(
        &self,
        session_ref: &SessionRef,
        device: &Pseudonym,
    ) -> R<Option<SessionRootsRow>> {
        let rows = self
            .counting
            .query_typed::<V2SessionRootSqlRow>(
                "SELECT object_id FROM v2_session_roots WHERE session_ref=? AND device=? ORDER BY object_id",
                &[
                    SqlParam::Blob(session_ref.to_vec()),
                    SqlParam::Blob(device.to_vec()),
                ],
            )
            .map_err(RowsError::Storage)?;
        if rows.is_empty() {
            return Ok(None);
        }
        let roots = rows
            .into_iter()
            .map(|row| fixed(row.deref().object_id.clone(), "session root object_id"))
            .collect::<R<Vec<_>>>()?;
        Ok(Some(SessionRootsRow {
            session_ref: *session_ref,
            device: *device,
            roots,
        }))
    }

    fn unfinished_indexes(&self, older_than: u64, after: Option<Cursor>) -> R<Page<ObjectId>> {
        if !self.index_membership_schema_exists()? {
            return Ok(Page::empty());
        }
        match self.counting.query_typed::<V2ObjectIdSqlRow>(
            "SELECT index_id AS object_id FROM v2_index_declaration_times LIMIT 0",
            &[],
        ) {
            Ok(_) => {}
            Err(error) if error.contains("no such table") => return Ok(Page::empty()),
            Err(error) => return Err(RowsError::Storage(error)),
        }
        let after = cursor_blob::<16>(after)?;
        let rows = self.counting.query_typed::<V2ObjectIdSqlRow>("SELECT t.index_id AS object_id FROM v2_index_declaration_times t JOIN v2_index_registrations r ON r.index_id=t.index_id WHERE r.finalized=0 AND t.declared_at<=? AND (? IS NULL OR t.index_id>?) ORDER BY t.index_id LIMIT 256", &[SqlParam::Integer(sql_i64(older_than)?),after.map_or(SqlParam::Null,|id|SqlParam::Blob(id.to_vec())),after.map_or(SqlParam::Null,|id|SqlParam::Blob(id.to_vec()))]).map_err(RowsError::Storage)?;
        let ids = rows
            .iter()
            .map(|row| fixed(row.object_id.clone(), "object_id"))
            .collect::<R<Vec<_>>>()?;
        let next = (ids.len() == PAGE_CAP).then(|| hex_cursor(ids.last().unwrap()));
        Page::new(ids, next)
    }
    fn index_registrations(&self, ids: &IdSet<256>) -> R<Vec<Option<IndexRegistration>>> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        if !self.index_membership_schema_exists()? {
            return Ok(vec![None; ids.len()]);
        }
        let mut found = std::collections::BTreeMap::new();
        // Leave headroom below the Worker's per-statement binding cap.
        for chunk in ids.as_slice().chunks(SQL_BIND_PARAM_CAP) {
            let sql = format!(
                "SELECT wire FROM v2_index_registrations WHERE index_id IN ({})",
                vec!["?"; chunk.len()].join(",")
            );
            let params: Vec<_> = chunk.iter().map(|id| SqlParam::Blob(id.to_vec())).collect();
            for row in self
                .counting
                .query_typed::<V2IndexRegistrationSqlRow>(&sql, &params)
                .map_err(RowsError::Storage)?
                .iter()
            {
                let registration: IndexRegistration = serde_json::from_str(&row.wire)
                    .map_err(|e| RowsError::Storage(e.to_string()))?;
                found.insert(registration.index_id, registration);
            }
        }
        Ok(ids.iter().map(|id| found.remove(id)).collect())
    }
    fn index_registration(&self, id: &ObjectId) -> R<Option<IndexRegistration>> {
        if !self.index_membership_schema_exists()? {
            return Ok(None);
        }
        let rows = self
            .counting
            .query_typed::<V2IndexRegistrationSqlRow>(
                "SELECT wire FROM v2_index_registrations WHERE index_id=?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|r| serde_json::from_str(&r.wire).map_err(|e| RowsError::Storage(e.to_string())))
            .transpose()
    }
    fn index_child(&self, id: &ObjectId, child: &ObjectId) -> R<Option<IndexChild>> {
        if !self.index_membership_schema_exists()? {
            return Ok(None);
        }
        let rows = self
            .counting
            .query_typed::<V2IndexChildSqlRow>(
                "SELECT child_id,kind FROM v2_index_members WHERE index_id=? AND child_id=?",
                &[SqlParam::Blob(id.to_vec()), SqlParam::Blob(child.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|r| {
                Ok(IndexChild {
                    child_id: fixed(r.child_id.clone(), "child_id")?,
                    kind: serde_json::from_str(&r.kind)
                        .map_err(|e| RowsError::Storage(e.to_string()))?,
                })
            })
            .transpose()
    }
    fn index_children(&self, id: &ObjectId, after: Option<ObjectId>) -> R<Vec<IndexChild>> {
        if !self.index_membership_schema_exists()? {
            return Ok(Vec::new());
        }
        let (sql, params) = match after {
            Some(after) => ("SELECT child_id,kind FROM v2_index_members WHERE index_id=? AND child_id>? ORDER BY child_id LIMIT ?", vec![SqlParam::Blob(id.to_vec()), SqlParam::Blob(after.to_vec()), SqlParam::Integer(INDEX_PAGE_ROWS as i64)]),
            None => ("SELECT child_id,kind FROM v2_index_members WHERE index_id=? ORDER BY child_id LIMIT ?", vec![SqlParam::Blob(id.to_vec()), SqlParam::Integer(INDEX_PAGE_ROWS as i64)]),
        };
        self.counting
            .query_typed::<V2IndexChildSqlRow>(sql, &params)
            .map_err(RowsError::Storage)?
            .iter()
            .map(|r| {
                Ok(IndexChild {
                    child_id: fixed(r.child_id.clone(), "child_id")?,
                    kind: serde_json::from_str(&r.kind)
                        .map_err(|e| RowsError::Storage(e.to_string()))?,
                })
            })
            .collect()
    }

    fn session_root_protected(&self, object_id: &ObjectId) -> R<bool> {
        if !self.index_membership_schema_exists()? {
            let roots = self
                .counting
                .query_typed::<V2SessionRootSqlRow>(
                    "SELECT object_id FROM v2_session_roots WHERE object_id=? LIMIT 1",
                    &[SqlParam::Blob(object_id.to_vec())],
                )
                .map_err(RowsError::Storage)?;
            return Ok(!roots.is_empty());
        }
        let rows = self
            .counting
            .query_typed::<V2SessionRootSqlRow>(
                "SELECT object_id FROM v2_session_roots WHERE object_id=? OR object_id IN (SELECT m.index_id FROM v2_index_members m JOIN v2_index_registrations r ON r.index_id=m.index_id AND r.finalized=1 WHERE m.child_id=?) OR object_id IN (SELECT s.index_id FROM v2_index_members c JOIN v2_index_registrations l ON l.index_id=c.index_id AND l.finalized=1 AND l.level=0 JOIN v2_index_members s ON s.child_id=c.index_id JOIN v2_index_registrations r ON r.index_id=s.index_id AND r.finalized=1 AND r.level=1 WHERE c.child_id=?) LIMIT 1",
                &[SqlParam::Blob(object_id.to_vec()), SqlParam::Blob(object_id.to_vec()), SqlParam::Blob(object_id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        Ok(!rows.is_empty())
    }

    fn session_candidate_generation(&self, session: &SessionRef) -> R<u64> {
        match self.counting.query_typed::<V2BoolSqlRow>(
            "SELECT generation AS value FROM v2_session_candidate_generations WHERE session_ref=?",
            &[SqlParam::Blob(session.to_vec())],
        ) {
            Ok(rows) => Ok(rows.first().map(|row| row.value.value as u64).unwrap_or(0)),
            Err(error) if error.contains("no such table: v2_session_candidate_generations") => {
                Ok(0)
            }
            Err(error) => Err(RowsError::Storage(error)),
        }
    }
    fn session_settle_hold(
        &self,
        session: &SessionRef,
        holder: &Pseudonym,
    ) -> R<Option<SessionSettleHold>> {
        if !self.session_hold_schema_exists()? {
            return Ok(None);
        }
        self.counting
            .query_typed::<SessionHoldSqlRow>(
                "SELECT value FROM v2_session_hold_sets WHERE session_ref=? AND holder=?",
                &[
                    SqlParam::Blob(session.to_vec()),
                    SqlParam::Blob(holder.to_vec()),
                ],
            )
            .map_err(RowsError::Storage)?
            .into_iter()
            .next()
            .map(|row| {
                serde_json::from_str(&row.value.value)
                    .map_err(|e| RowsError::Storage(e.to_string()))
            })
            .transpose()
    }

    fn session_hold_protected(&self, object_id: &ObjectId) -> R<bool> {
        if !self.session_hold_schema_exists()? {
            return Ok(false);
        }
        let held = self.session_hold_match_sql("?1")?;
        Ok(!self
            .counting
            .query_typed::<V2BoolSqlRow>(
                &format!("SELECT 1 AS value WHERE {held}"),
                &[SqlParam::Blob(object_id.to_vec())],
            )
            .map_err(RowsError::Storage)?
            .is_empty())
    }
    fn session_attested_seq(&self, session: &SessionRef, device: &Pseudonym) -> R<Option<u64>> {
        if !self.session_attest_schema_exists()? {
            return Ok(None);
        }
        Ok(self
            .counting
            .query_typed::<V2BoolSqlRow>(
                "SELECT seq AS value FROM v2_session_attested_seq WHERE session_ref=? AND device=?",
                &[
                    SqlParam::Blob(session.to_vec()),
                    SqlParam::Blob(device.to_vec()),
                ],
            )
            .map_err(RowsError::Storage)?
            .first()
            .map(|row| row.value.value as u64))
    }

    fn session_max_settled_seq(&self, session: &SessionRef) -> R<Option<u64>> {
        match self.counting.query_typed::<V2BoolSqlRow>(
            "SELECT seq AS value FROM v2_session_max_settled_seq WHERE session_ref=?",
            &[SqlParam::Blob(session.to_vec())],
        ) {
            Ok(rows) => rows
                .first()
                .map(|row| {
                    u64::try_from(row.value.value)
                        .map_err(|_| RowsError::Storage("negative settled sequence".into()))
                })
                .transpose(),
            Err(error) if error.contains("no such table: v2_session_max_settled_seq") => Ok(None),
            Err(error) => Err(RowsError::Storage(error)),
        }
    }

    fn session_root_devices(
        &self,
        session: &SessionRef,
        after: Option<Pseudonym>,
    ) -> R<Vec<Pseudonym>> {
        let (sql, params) = match after {
            Some(after) => ("SELECT DISTINCT device FROM v2_session_roots WHERE session_ref=? AND device>? ORDER BY device LIMIT ?", vec![SqlParam::Blob(session.to_vec()), SqlParam::Blob(after.to_vec()), SqlParam::Integer(PAGE_CAP as i64)]),
            None => ("SELECT DISTINCT device FROM v2_session_roots WHERE session_ref=? ORDER BY device LIMIT ?", vec![SqlParam::Blob(session.to_vec()), SqlParam::Integer(PAGE_CAP as i64)]),
        };
        self.counting
            .query_typed::<SessionRootDeviceSqlRow>(sql, &params)
            .map_err(RowsError::Storage)?
            .iter()
            .map(|row| fixed(row.device.clone(), "device"))
            .collect()
    }

    fn generation_has_delete_claim(&self, dev: &Pseudonym, rank: u64) -> R<bool> {
        // Start with the outstanding deletes, then probe keyed support rows.
        // A generation with a large closure and no delete claims costs no
        // support scan. CROSS JOIN keeps that probe order explicit in SQLite.
        Ok(!self.counting.query_typed::<V2BoolSqlRow>(
            "SELECT 1 AS value WHERE EXISTS (SELECT 1 FROM v2_deletes d CROSS JOIN v2_support s WHERE s.device=?1 AND s.rank=?2 AND s.object_id=d.object_id LIMIT 1) OR EXISTS (SELECT 1 FROM v2_generations g JOIN v2_deletes d ON d.object_id=g.manifest_id WHERE g.device=?1 AND g.rank=?2 LIMIT 1)",
            &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?)],
        ).map_err(RowsError::Storage)?.is_empty())
    }

    fn support(&self, dev: &Pseudonym, rank: u64, ids: &IdSet<256>) -> R<Vec<SupportRow>> {
        let keys = ids.iter().collect::<Vec<_>>();
        let mut found = std::collections::BTreeMap::new();
        for chunk in keys.chunks(SQL_BIND_PARAM_CAP - 2) {
            let sql = format!("SELECT device,rank,object_id,active_entries FROM v2_support WHERE device=? AND rank=? AND object_id IN ({})",vec!["?";chunk.len()].join(","));
            let mut params = vec![
                SqlParam::Blob(dev.to_vec()),
                SqlParam::Integer(sql_i64(rank)?),
            ];
            params.extend(chunk.iter().map(|id| SqlParam::Blob(id.to_vec())));
            for row in self
                .counting
                .query_typed::<V2SupportSqlRow>(&sql, &params)
                .map_err(RowsError::Storage)?
            {
                let decoded = SupportRow {
                    device: fixed(row.device.clone(), "device")?,
                    rank: row.rank as u64,
                    object_id: fixed(row.object_id.clone(), "object_id")?,
                    active_entries: row.active_entries as u64,
                };
                found.insert(decoded.object_id, decoded);
            }
        }
        Ok(ids.iter().filter_map(|id| found.get(id).cloned()).collect())
    }

    fn entry_support(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
        after: Option<Cursor>,
    ) -> R<Page<ObjectId>> {
        let after = cursor_blob::<16>(after)?;
        let (sql, params) = match after {
            Some(id) => ("SELECT object_id FROM v2_entry_support WHERE device=? AND rank=? AND entry_pseudonym=? AND object_id>? ORDER BY object_id", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?), SqlParam::Blob(entry.to_vec()), SqlParam::Blob(id.to_vec())]),
            None => ("SELECT object_id FROM v2_entry_support WHERE device=? AND rank=? AND entry_pseudonym=? ORDER BY object_id", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?), SqlParam::Blob(entry.to_vec())]),
        };
        let rows = self
            .counting
            .query_page::<V2ObjectIdSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| fixed(row.object_id.clone(), "object_id"))
            .collect::<R<Vec<_>>>()?;
        let next =
            (decoded.len() == PAGE_CAP).then(|| hex_cursor(decoded.last().expect("full page")));
        Page::new(decoded, next)
    }

    fn publication_page_digest(&self, pub_id: &PubId, page_index: u64) -> R<Option<[u8; 32]>> {
        #[derive(Deserialize)]
        struct StoredDigest {
            #[serde(with = "serde_bytes")]
            digest: Vec<u8>,
        }
        let rows = self
            .counting
            .query_typed::<StoredDigest>(
                "SELECT digest FROM v2_publication_pages WHERE pub_id=? AND page_index=?",
                &[
                    SqlParam::Blob(pub_id.to_vec()),
                    SqlParam::Integer(sql_i64(page_index)?),
                ],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| fixed(row.digest.clone(), "publication page digest"))
            .transpose()
    }

    fn generation_entry(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
    ) -> R<Option<GenerationEntryRow>> {
        let rows = self
            .counting
            .query_typed::<V2GenerationEntrySqlRow>(
                "SELECT device,rank,entry_pseudonym,disposition,object_count,entry_state,state_at,cursor FROM v2_generation_entries WHERE device=? AND rank=? AND entry_pseudonym=?",
                &[
                    SqlParam::Blob(dev.to_vec()),
                    SqlParam::Integer(sql_i64(rank)?),
                    SqlParam::Blob(entry.to_vec()),
                ],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| decode_generation_entry_row(row))
            .transpose()
    }

    fn entry_edge_count_mismatch(&self, dev: &Pseudonym, rank: u64) -> R<bool> {
        // Keyed on the entries' primary-key prefix, and at most one row
        // comes back however many entries the generation has.
        let rows = self
            .counting
            .query_typed::<V2CountSqlRow>(
                "SELECT 1 AS count FROM v2_generation_entries WHERE device=? AND rank=? AND edges_seen<>object_count LIMIT 1",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?)],
            )
            .map_err(RowsError::Storage)?;
        Ok(!rows.is_empty())
    }

    fn staged_settlement(&self, pub_id: &PubId) -> R<Option<StagedRow>> {
        let rows = self
            .counting
            .query_typed::<V2StagedSqlRow>(
                "SELECT pub_id,device,rank,manifest_id,head_hash,parent_manifest_id,cursor,staged_at,entry_count,object_count,support_count,commitment,running_hash,last_key,objects_supported FROM v2_staged_settlements WHERE pub_id = ?",
                &[SqlParam::Blob(pub_id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(StagedRow {
                pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                device: fixed(row.device.clone(), "device")?,
                rank: row.rank as u64,
                manifest_id: fixed(row.manifest_id.clone(), "manifest_id")?,
                head_hash: fixed(row.head_hash.clone(), "head_hash")?,
                parent_manifest_id: row
                    .parent_manifest_id
                    .clone()
                    .map(|id| fixed(id, "parent_manifest_id"))
                    .transpose()?,
                cursor: row.cursor as u64,
                staged_at: row.staged_at as u64,
                counts: engram_core::client_ops::PublicationCounts {
                    entries: row.entry_count as u64,
                    objects: row.object_count as u64,
                    support: row.support_count as u64,
                },
                commitment: fixed(row.commitment.clone(), "commitment")?,
                running_hash: fixed(row.running_hash.clone(), "running_hash")?,
                last_key: row.last_key.clone(),
                objects_supported: row.objects_supported as u64,
            }));
        }
        Ok(None)
    }

    fn task(&self, kind: TaskKind) -> R<Option<TaskRow>> {
        // Publication work is keyed by (kind, publication); kind-only reads pick the earliest obligation.
        let rows = self
            .counting
            .query_typed::<V2TaskSqlRow>(
                "SELECT cursor, deadline FROM v2_tasks WHERE kind = ? ORDER BY deadline,task_key LIMIT 1",
                &[SqlParam::Integer(task_kind_code(kind))],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(TaskRow {
                kind,
                cursor: row.cursor.clone(),
                deadline: row.deadline as u64,
            }));
        }
        Ok(None)
    }

    fn closure_page(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<ObjectId>> {
        let after = cursor_blob::<16>(after)?;
        let (sql, params) = match after {
            Some(id) => ("SELECT object_id FROM v2_support WHERE device=? AND rank=? AND object_id>? ORDER BY object_id", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?), SqlParam::Blob(id.to_vec())]),
            None => ("SELECT object_id FROM v2_support WHERE device=? AND rank=? ORDER BY object_id", vec![SqlParam::Blob(dev.to_vec()), SqlParam::Integer(sql_i64(rank)?)]),
        };
        let rows = self
            .counting
            .query_page::<V2ObjectIdSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| fixed(row.object_id.clone(), "object_id"))
            .collect::<R<Vec<_>>>()?;
        let next =
            (decoded.len() == PAGE_CAP).then(|| hex_cursor(decoded.last().expect("full page")));
        Page::new(decoded, next)
    }

    fn earliest_open_reservation_expiry(&self) -> R<Option<u64>> {
        // The state/expiry index lets this read stop at the first open row.
        Ok(self
            .counting
            .query_typed::<ReservationExpirySqlRow>(
                "SELECT expires_at FROM v2_reservations WHERE state=0 ORDER BY expires_at LIMIT 1",
                &[],
            )
            .map_err(RowsError::Storage)?
            .first()
            .map(|row| row.expires_at as u64))
    }

    fn session_claim_expiry_sweep(&self) -> R<Option<SessionClaimExpirySweep>> {
        match self.counting.query_typed::<SessionHoldSqlRow>(
            "SELECT value FROM v2_session_claim_expiry_sweep WHERE id=1",
            &[],
        ) {
            Ok(rows) => rows
                .first()
                .map(|row| {
                    serde_json::from_str(&row.value.value)
                        .map_err(|e| RowsError::Storage(e.to_string()))
                })
                .transpose(),
            Err(error) if error.contains("no such table: v2_session_claim_expiry_sweep") => {
                Ok(None)
            }
            Err(error) => Err(RowsError::Storage(error)),
        }
    }

    fn session_claim_expiry_candidates(
        &self,
        after: Option<(u64, ObjectId)>,
    ) -> R<Page<(u64, ObjectId)>> {
        let (sql,params) = match after {
            Some((time,id)) => ("SELECT object_id,claim_expiry FROM v2_objects WHERE state=0 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL AND (claim_expiry,object_id)>(?,?) ORDER BY claim_expiry,object_id",vec![SqlParam::Integer(sql_i64(time)?),SqlParam::Blob(id.to_vec())]),
            None => ("SELECT object_id,claim_expiry FROM v2_objects WHERE state=0 AND session_provenance IS NOT NULL AND claim_expiry IS NOT NULL ORDER BY claim_expiry,object_id",vec![]),
        };
        // Cap examined claims before any hold lookup. Skipped held candidates
        // still supply the continuation key, so work never scans a held prefix.
        let candidates = self
            .counting
            .query_page::<SessionClaimIdSqlRow>(sql, &params, SESSION_CLAIM_EXAMINE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = candidates
            .iter()
            .map(|row| {
                Ok((
                    row.claim_expiry as u64,
                    fixed(row.object_id.clone(), "object_id")?,
                ))
            })
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == SESSION_CLAIM_EXAMINE_CAP).then(|| {
            let (expiry, id) = decoded.last().unwrap();
            format!("{expiry}|{}", hex_cursor(id))
        });
        Page::new(decoded, next)
    }

    fn earliest_session_claim_expiry(&self) -> R<Option<u64>> {
        session_claim_next_wake(self)
    }

    fn expired_session_claims(&self, now: u64) -> R<Page<ObjectId>> {
        session_claim_due_page(self, now)
    }

    fn expired_reservations(&self, now: u64, after: Option<Cursor>) -> R<Page<ReservationRow>> {
        let after = timed_cursor(after)?;
        let (sql, params) = match after {
            Some((time,id)) => ("SELECT pub_id,state,bytes,unspent_allotment,created_at,expires_at FROM v2_reservations WHERE state=0 AND expires_at<=? AND (expires_at,pub_id)>(?,?) ORDER BY expires_at,pub_id", vec![SqlParam::Integer(sql_i64(now)?), SqlParam::Integer(time), SqlParam::Blob(id.to_vec())]),
            None => ("SELECT pub_id,state,bytes,unspent_allotment,created_at,expires_at FROM v2_reservations WHERE state=0 AND expires_at<=? ORDER BY expires_at,pub_id", vec![SqlParam::Integer(sql_i64(now)?)]),
        };
        let rows = self
            .counting
            .query_page::<V2ReservationSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| {
                Ok(ReservationRow {
                    pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                    state: reservation_state(row.state)?,
                    bytes: row.bytes as u64,
                    unspent_allotment: row.unspent_allotment as u64,
                    created_at: row.created_at as u64,
                    expires_at: row.expires_at as u64,
                })
            })
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP).then(|| {
            let last = decoded.last().expect("full page");
            format!("{}|{}", last.expires_at, hex_cursor(&last.pub_id))
        });
        Page::new(decoded, next)
    }

    fn expired_pins(&self, now: u64, after: Option<Cursor>) -> R<Page<PinRow>> {
        let after = timed_cursor(after)?;
        let (sql, params) = match after {
            Some((time,id)) => ("SELECT pin_id,device,rank,created_at,expires_at FROM v2_pins WHERE expires_at<=? AND (expires_at,pin_id)>(?,?) ORDER BY expires_at,pin_id", vec![SqlParam::Integer(sql_i64(now)?), SqlParam::Integer(time), SqlParam::Blob(id.to_vec())]),
            None => ("SELECT pin_id,device,rank,created_at,expires_at FROM v2_pins WHERE expires_at<=? ORDER BY expires_at,pin_id", vec![SqlParam::Integer(sql_i64(now)?)]),
        };
        let rows = self
            .counting
            .query_page::<V2PinSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| decode_pin_row(row))
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP).then(|| {
            let last = decoded.last().expect("full page");
            format!("{}|{}", last.expires_at, hex_cursor(&last.pin_id))
        });
        Page::new(decoded, next)
    }

    fn delete_claim(&self, id: &ObjectId) -> R<Option<DeleteRow>> {
        let rows = self
            .counting
            .query_typed::<V2DeleteSqlRow>(
                "SELECT object_id,scheduled_at,token FROM v2_deletes WHERE object_id=?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        rows.first()
            .map(|row| {
                Ok(DeleteRow {
                    object_id: fixed(row.object_id.clone(), "object_id")?,
                    scheduled_at: row.scheduled_at as u64,
                    token: serde_json::from_str(&row.deref().token)
                        .map_err(|e| RowsError::Storage(e.to_string()))?,
                })
            })
            .transpose()
    }

    fn pending_deletes(&self, after: Option<Cursor>) -> R<Page<DeleteRow>> {
        let after = cursor_blob::<16>(after)?;
        let (sql, params) = match after {
            Some(id) => ("SELECT object_id,scheduled_at,token FROM v2_deletes WHERE object_id>? ORDER BY object_id", vec![SqlParam::Blob(id.to_vec())]),
            None => ("SELECT object_id,scheduled_at,token FROM v2_deletes ORDER BY object_id", Vec::new()),
        };
        let rows = self
            .counting
            .query_page::<V2DeleteSqlRow>(sql, &params, PAGE_CAP)
            .map_err(RowsError::Storage)?;
        let decoded = rows
            .iter()
            .map(|row| {
                Ok(DeleteRow {
                    object_id: fixed(row.object_id.clone(), "object_id")?,
                    scheduled_at: row.scheduled_at as u64,
                    token: serde_json::from_str(&row.deref().token)
                        .map_err(|e| RowsError::Storage(e.to_string()))?,
                })
            })
            .collect::<R<Vec<_>>>()?;
        let next = (decoded.len() == PAGE_CAP)
            .then(|| hex_cursor(&decoded.last().expect("full page").object_id));
        Page::new(decoded, next)
    }

    fn apply(&mut self, effects: &[Effect]) -> R<()> {
        if effects.iter().any(|e| {
            matches!(
                e,
                Effect::InsertStreamEntry(_) | Effect::SetStreamHead { .. }
            )
        }) {
            self.prepare_stream_schema()?;
        }
        if effects
            .iter()
            .any(|e| matches!(e, Effect::InsertCutReceipt(_)))
        {
            self.prepare_cut_schema()?;
        }
        if effects.iter().any(|e| {
            matches!(
                e,
                Effect::InsertIdentityEntry(_)
                    | Effect::SetIdentityHead(_)
                    | Effect::InsertIdentityReceipt(_)
                    | Effect::UpsertAgentRecord(_)
                    | Effect::InsertAgentRecordReceipt(_)
                    | Effect::PruneAgentRecordReceipts { .. }
            )
        }) {
            self.prepare_agent_sync_schema()?;
        }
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

    fn stream_wire_bytes(&self) -> R<u64> {
        // Quota checks on accounts that never used streams must not create tables.
        if !self.stream_schema_exists()? {
            return Ok(0);
        }
        let mut total = 0u64;
        let mut cursor: Option<(Vec<u8>, Vec<u8>, u64)> = None;
        loop {
            let (predicate, params) = match &cursor {
                Some((writer, tag, seq)) => (
                    "WHERE (writer,module_tag,seq)>(?,?,?)",
                    vec![
                        writer.clone().into(),
                        tag.clone().into(),
                        (*seq).try_into()?,
                    ],
                ),
                None => ("", Vec::new()),
            };
            let page = self.counting.query_typed::<StreamBytesSql>(&format!("SELECT writer,module_tag,seq,length(wire) AS wire_len FROM v2_stream_entries {predicate} ORDER BY writer,module_tag,seq LIMIT {PAGE_CAP}"), &params).map_err(RowsError::Storage)?;
            for row in page.iter() {
                total = total
                    .checked_add(row.wire_len)
                    .ok_or_else(|| RowsError::InvalidInput("stream wire bytes overflow".into()))?;
            }
            if page.len() < PAGE_CAP {
                return Ok(total);
            }
            let last = page.last().unwrap();
            cursor = Some((last.writer.clone(), last.module_tag.clone(), last.seq));
        }
    }
}

/// A staged head commit may still own an expired reservation. Delay retrying
/// its refund instead of repeatedly firing an alarm for the same past expiry.
const RESERVATION_SWEEP_STAGED_RETRY_MS: u64 = 15 * 60 * 1_000;

/// Drain one claim page from one expired, unstaged reservation. Removing each
/// binding in the same transaction as its refund makes retries harmless.
/// Committed reservations are excluded; only expired open allotments refund.
pub fn sweep_reservations_page<S: AccountRows>(rows: &mut S, now: u64) -> R<bool> {
    rows.set_request_time(now);
    if !rows
        .task(TaskKind::ReservationSweep)?
        .is_some_and(|task| task.deadline <= now)
    {
        return Ok(false);
    }
    crate::do_rows::route("reservation-sweep");
    let page = rows.expired_reservations(now, None)?;
    for reservation in page.rows {
        if rows.staged_settlement(&reservation.pub_id)?.is_some() {
            continue;
        }
        let claims = rows.reservation_claims(&reservation.pub_id, None)?;
        let mut refund = reservation.unspent_allotment;
        let mut effects = Vec::new();
        for claim in claims.rows {
            // Stored open reservations are expired in this sweep, so their
            // pending bindings expose DeletePending, never committed Live.
            refund = refund
                .checked_add(claim.wire_len)
                .ok_or_else(|| publish_invalid("reservation refund overflow"))?;
            effects.push(Effect::UpdateObjectState {
                id: claim.object_id,
                state: ObjectState::DeletePending,
            });
            effects.push(Effect::UpdateObjectUnreferencedSince {
                id: claim.object_id,
                at: Some(now),
            });
            effects.push(Effect::SetObjectRefunded {
                id: claim.object_id,
                refunded: true,
            });
            effects.push(Effect::RemovePending(claim.object_id));
        }
        let mut registers = rows.registers()?;
        registers.used_bytes = registers
            .used_bytes
            .checked_sub(refund)
            .ok_or_else(|| publish_invalid("quota accounting underflow"))?;
        effects.push(Effect::UpdateRegisters(registers));
        effects.push(Effect::UpdateReservation {
            pub_id: reservation.pub_id,
            state: if claims.next.is_some() {
                ReservationState::Open
            } else {
                ReservationState::Expired
            },
            unspent: 0,
        });
        if claims.next.is_none() {
            effects.push(Effect::RemoveReservationHolds(reservation.pub_id));
            effects.push(Effect::ClearPublicationReplay(reservation.pub_id));
        }
        rows.apply(&effects)?;
        crate::do_rows::page(false);
        return Ok(true);
    }
    // Session claims that were never settled leave through the same task:
    // one page per alarm, like a reservation above.
    let swept = if let Some(mut effects) =
        engram_core::cloud::rows::sweep_expired_session_claims(&*rows, now)?
    {
        // A claim the sweep expires is `DeletePending`, and one no head ever
        // named is claimable at once: core `claim_delete` waives the grace
        // window for it. The delete-claim task may already be armed for a
        // grace end days away, and arming it only when absent would leave it
        // there, so pull it forward to now.
        if effects.iter().any(|effect| {
            matches!(
                effect,
                Effect::UpdateObjectState {
                    state: ObjectState::DeletePending,
                    ..
                }
            )
        }) {
            let wake_now = reclamation_tasks::arm_effect(&*rows, TaskKind::DeleteClaim, now)?;
            effects.extend(wake_now);
        }
        rows.apply(&effects)?;
        true
    } else {
        false
    };
    let reservation = rows.earliest_open_reservation_expiry()?.map(|deadline| {
        if deadline <= now {
            now.saturating_add(RESERVATION_SWEEP_STAGED_RETRY_MS)
        } else {
            deadline
        }
    });
    let earliest = reservation
        .into_iter()
        .chain(rows.earliest_session_claim_expiry()?)
        .min();
    let effect = match earliest {
        // The session deadline is the persisted page continuation or recheck;
        // only skipped staged reservations are delayed above.
        Some(deadline) => Effect::SetTask(TaskRow {
            kind: TaskKind::ReservationSweep,
            cursor: None,
            deadline,
        }),
        None => Effect::ClearTask(TaskKind::ReservationSweep),
    };
    rows.apply(&[effect])?;
    crate::do_rows::page(earliest.is_none_or(|deadline| deadline > now.saturating_add(1)));
    Ok(swept)
}

/// Materialize at most one page for the publication claim. The page is derived
/// data: visibility is determined by the committed reservation and pending
/// binding, so this task cannot change whether readers see the publication.
pub fn materialize_publication_page<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    after: Option<Cursor>,
    now: u64,
) -> R<Option<Cursor>> {
    rows.set_request_time(now);
    let reservation = rows
        .reservation(&pub_id)?
        .ok_or_else(|| publish_conflict("reservation_missing"))?;
    if !matches!(
        reservation.state,
        ReservationState::Committed | ReservationState::Expired
    ) {
        return Err(publish_conflict("publication_not_settled"));
    }
    let page = rows.reservation_claims(&pub_id, after)?;
    let mut effects = Vec::with_capacity(page.rows.len() * 3 + 1);
    for claim in page.rows {
        effects.push(Effect::UpdateObjectState {
            id: claim.object_id,
            state: if reservation.state == ReservationState::Committed && claim.in_closure {
                ObjectState::Live
            } else {
                ObjectState::DeletePending
            },
        });
        if reservation.state == ReservationState::Expired || !claim.in_closure {
            effects.push(Effect::UpdateObjectUnreferencedSince {
                id: claim.object_id,
                at: Some(now),
            });
        }
        if reservation.state == ReservationState::Expired {
            // An expired staged publication refunded its whole reservation,
            // these uploads' bytes included, when it rolled back.
            effects.push(Effect::SetObjectRefunded {
                id: claim.object_id,
                refunded: true,
            });
        }
        effects.push(Effect::RemovePending(claim.object_id));
    }
    match &page.next {
        Some(cursor) => effects.push(Effect::SetTask(TaskRow {
            kind: TaskKind::PublicationMaterialize,
            cursor: Some(format!(
                "{}:{cursor}",
                engram_core::cloud::rows::object_cursor(&pub_id)
            )),
            deadline: now,
        })),
        None => effects.extend([
            Effect::ClearPublicationReplay(pub_id),
            Effect::ClearTask(TaskKind::PublicationMaterialize),
        ]),
    }
    rows.apply(&effects)?;
    Ok(page.next)
}

/// Roll back one bounded slice of an abandoned staged publication. Support is
/// removed before entry membership and the generation row is removed last, so
/// the open reservation holds every claimed object until rollback completes.
pub fn expire_staged_publication_page<S: AccountRows>(
    rows: &mut S,
    pub_id: PubId,
    phase_cursor: Option<Cursor>,
    now: u64,
) -> R<Option<Cursor>> {
    rows.set_request_time(now);
    let reservation = rows
        .reservation(&pub_id)?
        .ok_or_else(|| publish_conflict("reservation_missing"))?;
    if reservation.state != ReservationState::Expired {
        return Err(publish_conflict("reservation_not_expired"));
    }
    let staged = rows
        .staged_settlement(&pub_id)?
        .ok_or_else(|| publish_conflict("head_cas_not_begun"))?;
    let (phase, after) = match phase_cursor.as_deref() {
        None | Some("support:") => ("support", None),
        Some(cursor) if cursor.starts_with("support:") => {
            ("support", Some(cursor["support:".len()..].to_owned()))
        }
        Some("entries:") => ("entries", None),
        Some(cursor) if cursor.starts_with("entries:") => {
            ("entries", Some(cursor["entries:".len()..].to_owned()))
        }
        Some(_) => return Err(publish_invalid("invalid_expiry_cursor")),
    };
    let task_cursor = |cursor: &str| {
        format!(
            "{}|{cursor}",
            engram_core::cloud::rows::object_cursor(&pub_id)
        )
    };

    if phase == "support" {
        let page = rows.closure_page(&staged.device, staged.rank, after)?;
        let objects = rows.objects(&IdSet::new(page.rows.clone())?)?;
        let mut effects = Vec::with_capacity(page.rows.len() * 3 + 1);
        for (id, object) in page.rows.into_iter().zip(objects) {
            effects.push(Effect::UpdateObjectRefcount { id, delta: -1 });
            // Installing the object's closure record (`HeadCasPage`) cleared
            // its `unreferenced_since`.
            // When this was its last reference, stamp it again exactly as
            // `reclamation::demote_entry` does for a refcount reaching zero:
            // otherwise a reused object nothing else references is never
            // claimed for deletion, because the delete-claim walk only visits
            // stamped objects.
            if object.is_none_or(|object| object.refcount <= 1) {
                effects.push(Effect::UpdateObjectUnreferencedSince { id, at: Some(now) });
            }
            effects.push(Effect::DeleteSupport {
                dev: staged.device,
                rank: staged.rank,
                id,
            });
        }
        let next = page
            .next
            .map(|cursor| format!("support:{cursor}"))
            .unwrap_or_else(|| "entries:".into());
        effects.push(Effect::SetTask(TaskRow {
            kind: TaskKind::ExpirySweep,
            cursor: Some(task_cursor(&next)),
            deadline: now,
        }));
        rows.apply(&effects)?;
        return Ok(Some(next));
    }

    let page = rows.generation_entries(&staged.device, staged.rank, after)?;
    let mut effects = page
        .rows
        .into_iter()
        .map(|entry| Effect::DeleteGenerationEntry {
            dev: staged.device,
            rank: staged.rank,
            entry: entry.entry_pseudonym,
        })
        .collect::<Vec<_>>();
    if let Some(cursor) = page.next {
        let next = format!("entries:{cursor}");
        effects.push(Effect::SetTask(TaskRow {
            kind: TaskKind::ExpirySweep,
            cursor: Some(task_cursor(&next)),
            deadline: now,
        }));
        rows.apply(&effects)?;
        return Ok(Some(next));
    }

    let mut registers = rows.registers()?;
    // A staged publication has not committed: none of its new claims are Live.
    // Reused Live objects have separate charges and never consume the reservation's allotment.
    registers.used_bytes = registers
        .used_bytes
        .checked_sub(reservation.bytes)
        .ok_or_else(|| publish_invalid("quota accounting underflow"))?;
    effects.extend([
        Effect::DeleteGeneration {
            dev: staged.device,
            rank: staged.rank,
        },
        Effect::UpdateReservation {
            pub_id,
            state: ReservationState::Expired,
            unspent: 0,
        },
        Effect::RemoveReservationHolds(pub_id),
        Effect::ClearStagedSettlement(pub_id),
        Effect::ClearPublicationReplay(pub_id),
        Effect::ClearTask(TaskKind::HeadCas),
        Effect::ClearTask(TaskKind::ExpirySweep),
        Effect::SetTask(TaskRow {
            kind: TaskKind::PublicationMaterialize,
            cursor: Some(engram_core::cloud::rows::object_cursor(&pub_id)),
            deadline: now,
        }),
        Effect::UpdateRegisters(registers),
    ]);
    rows.apply(&effects)?;
    Ok(None)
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
mod index_membership_tests {
    use super::*;
    use engram_core::cloud::rows::{
        declare_index, finalize_index, register_index_chunk, IndexChildKind,
    };
    use std::sync::{Arc, Mutex};
    struct IndexSqlEnvironment {
        connection: Mutex<rusqlite::Connection>,
    }

    impl IndexSqlEnvironment {
        fn new() -> Self {
            Self {
                connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
            }
        }
    }

    fn sql_value(value: &SqlParam) -> rusqlite::types::Value {
        match value {
            SqlParam::Integer(value) => (*value).into(),
            SqlParam::Text(value) => value.clone().into(),
            SqlParam::Blob(value) => value.clone().into(),
            SqlParam::Boolean(value) => i64::from(*value).into(),
            SqlParam::Null => rusqlite::types::Value::Null,
        }
    }

    impl SqlBackend for IndexSqlEnvironment {
        fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
            self.connection
                .lock()
                .unwrap()
                .execute(
                    sql,
                    rusqlite::params_from_iter(params.iter().map(sql_value)),
                )
                .map(|count| count as u64)
                .map_err(|error| error.to_string())
        }

        fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
            if params.len() > SQL_BIND_PARAM_CAP {
                return Err("query exceeds the 90-bind cap".into());
            }
            let connection = self.connection.lock().unwrap();
            let mut statement = connection.prepare(sql).map_err(|error| error.to_string())?;
            let names = statement
                .column_names()
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>();
            let rows = statement
                .query_map(
                    rusqlite::params_from_iter(params.iter().map(sql_value)),
                    |row| {
                        let mut object = serde_json::Map::new();
                        for (index, name) in names.iter().enumerate() {
                            let value = match row.get_ref(index)? {
                                rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                                rusqlite::types::ValueRef::Integer(value) => value.into(),
                                rusqlite::types::ValueRef::Real(value) => serde_json::json!(value),
                                rusqlite::types::ValueRef::Text(value) => {
                                    String::from_utf8_lossy(value).into_owned().into()
                                }
                                rusqlite::types::ValueRef::Blob(value) => serde_json::json!(value),
                            };
                            object.insert(name.clone(), value);
                        }
                        Ok(serde_json::to_vec(&object).unwrap())
                    },
                )
                .map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())
        }

        fn query_typed<T: for<'de> serde::Deserialize<'de>>(
            &self,
            sql: &str,
            params: &[SqlParam],
        ) -> Result<(Vec<T>, usize), String> {
            let raw = self.query_rows(sql, params)?;
            let count = raw.len();
            let decoded = raw
                .iter()
                .map(|row| serde_json::from_slice(row).map_err(|error| error.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((decoded, count))
        }
    }

    #[test]
    fn index_membership_schema_is_lazy_for_genesis_and_each_entry_path() {
        for entry in 0..5 {
            let backend = Arc::new(IndexSqlEnvironment::new());
            let mut rows = SqlRows::new(CountingSql::new(
                Arc::clone(&backend),
                RequestCounters::new(Arc::new(InstanceGauge::new("lazy-index-membership".into()))),
            ));
            rows.prepare_unenrolled_schema().unwrap();
            rows.finish_genesis_schema().unwrap();
            rows.prepare_publish_schema().unwrap();
            let schema_count = || -> i64 {
                backend.connection.lock().unwrap().query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name IN ('v2_index_registrations','v2_index_members','v2_index_members_child')",
                    [], |row| row.get(0),
                ).unwrap()
            };
            assert_eq!(
                schema_count(),
                0,
                "genesis must not initialize membership storage"
            );
            match entry {
                0 => assert!(rows.index_registration(&[1; 16]).unwrap().is_none()),
                1 => assert!(rows.index_child(&[1; 16], &[2; 16]).unwrap().is_none()),
                2 => assert!(rows.index_children(&[1; 16], None).unwrap().is_empty()),
                3 => {
                    rows.apply(&[Effect::InsertSessionRoot {
                        session_ref: [3; 16],
                        device: [4; 16],
                        object_id: [1; 16],
                    }])
                    .unwrap();
                    assert!(rows.session_root_protected(&[1; 16]).unwrap());
                    assert!(!rows.session_root_protected(&[2; 16]).unwrap());
                }
                _ => rows
                    .apply(&[Effect::UpsertIndexRegistration(IndexRegistration {
                        declared_at: 0,
                        declared_by: [0; 16],
                        index_id: [1; 16],
                        level: IndexLevel::Leaf,
                        child_count: 0,
                        set_digest: *blake3::hash(&[]).as_bytes(),
                        finalized: false,
                    })])
                    .unwrap(),
            }
            assert_eq!(
                schema_count(),
                if entry == 4 { 3 } else { 0 },
                "only registration writes create membership schema"
            );
        }
    }

    #[test]
    fn c1_host_adapter_refuses_v3_retention() {
        let backend = Arc::new(IndexSqlEnvironment::new());
        backend
            .execute(
                "CREATE TABLE v2_registers(id INTEGER PRIMARY KEY,v3_ready INTEGER)",
                &[],
            )
            .unwrap();
        backend
            .execute("INSERT INTO v2_registers VALUES(1,1)", &[])
            .unwrap();
        let rows = SqlRows::new(CountingSql::new(
            backend,
            RequestCounters::new(Arc::new(InstanceGauge::new("c1-host-refusal".into()))),
        ));
        assert!(rows
            .legacy_retention_enabled()
            .unwrap_err()
            .to_string()
            .contains("v3 retention requires real workerd"));
        let effect = Effect::SetTask(TaskRow {
            kind: TaskKind::Demotion,
            cursor: None,
            deadline: 0,
        });
        assert!(rows
            .apply_publish_effect(&effect, None)
            .unwrap_err()
            .to_string()
            .contains("v3 retention requires real workerd"));
    }

    #[test]
    fn v3_columns_upgrade_preserves_rows_and_current_schema_reads_nothing() {
        let backend = Arc::new(IndexSqlEnvironment::new());
        backend.execute("CREATE TABLE v2_registers (id INTEGER PRIMARY KEY, used_bytes INTEGER NOT NULL, quota_bytes INTEGER NOT NULL, current_rank INTEGER NOT NULL, account_generation INTEGER NOT NULL, delete_episode_seq INTEGER NOT NULL, purging INTEGER NOT NULL, retention_keep_generations INTEGER NOT NULL, retention_keep_days INTEGER)", &[]).unwrap();
        backend
            .execute(
                "INSERT INTO v2_registers VALUES(1,120,999,7,3,2,0,4,30)",
                &[],
            )
            .unwrap();
        backend.execute("CREATE TABLE v2_pins (pin_id BLOB PRIMARY KEY, device BLOB NOT NULL, rank INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)", &[]).unwrap();
        backend
            .execute("INSERT INTO v2_pins VALUES(x'01',x'02',7,10,20)", &[])
            .unwrap();
        let rows = SqlRows::new(CountingSql::new(
            Arc::clone(&backend),
            RequestCounters::new(Arc::new(InstanceGauge::new("v3-column-upgrade".into()))),
        ));
        rows.atomic(|| rows.ensure_v3_columns()).unwrap();
        {
            let db = backend.connection.lock().unwrap();
            let registers = db.query_row(
                "SELECT used_bytes,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,retention_keep_days,stream_bytes,wrapper_bytes,v3_ready,unknown_bytes FROM v2_registers WHERE id=1",
                [],
                |row| (0..12).map(|column| row.get::<_,i64>(column)).collect::<rusqlite::Result<Vec<_>>>(),
            ).unwrap();
            assert_eq!(registers, vec![120, 999, 7, 3, 2, 0, 4, 30, 0, 0, 0, 0]);
            let pin = db.query_row(
                "SELECT hex(pin_id),hex(device),rank,created_at,expires_at,length(scope) FROM v2_pins WHERE pin_id=x'01'",
                [],
                |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,i64>(2)?,row.get::<_,i64>(3)?,row.get::<_,i64>(4)?,row.get::<_,i64>(5)?)),
            ).unwrap();
            assert_eq!(pin, ("01".into(), "02".into(), 7, 10, 20, 0));
            db.execute("UPDATE v2_registers SET wrapper_bytes=19,v3_ready=1", [])
                .unwrap();
            db.execute("UPDATE v2_pins SET scope=x'1234'", []).unwrap();
        }
        let before = rows.counting().counters().snapshot();
        rows.atomic(|| rows.ensure_v3_columns()).unwrap();
        let after = rows.counting().counters().snapshot();
        assert_eq!(after.rows_read, before.rows_read);
        assert_eq!(after.rows_written, before.rows_written);
        let db = backend.connection.lock().unwrap();
        assert_eq!(
            db.query_row(
                "SELECT wrapper_bytes FROM v2_registers WHERE id=1 AND v3_ready=1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            19
        );
        assert_eq!(
            db.query_row(
                "SELECT hex(scope) FROM v2_pins WHERE pin_id=x'01'",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "1234"
        );
    }

    #[test]
    fn v3_fresh_schema_needs_no_column_migration_reads_or_writes() {
        let rows = regression_rows();
        let before = rows.counting().counters().snapshot();
        rows.atomic(|| rows.ensure_v3_columns()).unwrap();
        let after = rows.counting().counters().snapshot();
        assert_eq!(after.rows_read, before.rows_read);
        assert_eq!(after.rows_written, before.rows_written);
    }

    #[test]
    fn backup_wipe_fence_reuses_register_read_only_inside_synchronous_transaction() {
        let mut rows = regression_rows();
        rows.apply(&[Effect::UpdateRegisters(Registers {
            quota_bytes: 100,
            ..Registers::default()
        })])
        .unwrap();
        let before = rows.counting().counters().snapshot().rows_read;
        assert_eq!(rows.registers().unwrap().quota_bytes, 100);
        let ordinary = rows.counting().counters().snapshot().rows_read - before;
        let before = rows.counting().counters().snapshot().rows_read;
        rows.with_backup_wipe_fence(|page| {
            assert_eq!(page.registers()?.quota_bytes, 100);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            rows.counting().counters().snapshot().rows_read - before,
            ordinary,
            "the fence reuses the already-required keyed register read"
        );
        assert!(rows.fence_registers.lock().unwrap().is_none());
        rows.with_backup_wipe_fence(|page| {
            page.counting()
                .exec_direct("UPDATE v2_registers SET quota_bytes=200 WHERE id=1", &[])
                .unwrap();
            assert_eq!(
                page.registers()?.quota_bytes,
                200,
                "an intervening write invalidates the snapshot"
            );
            assert!(page.fork().fence_registers.lock().unwrap().is_none());
            Ok(())
        })
        .unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rows.with_backup_wipe_fence::<()>(|_| panic!("injected fence panic"))
        }));
        assert!(panicked.is_err());
        assert!(rows.fence_registers.lock().unwrap().is_none());
        rows.counting()
            .exec_direct("UPDATE v2_registers SET backup_wiping=1 WHERE id=1", &[])
            .unwrap();
        assert_eq!(rows.account_wipe_state().unwrap(), Some(true));
        assert_eq!(
            rows.with_backup_wipe_fence(|_| panic!("a wiping account must refuse before work")),
            Err::<(), _>(RowsError::Conflict("backup_wipe_in_progress".into()))
        );
        assert!(rows.fence_registers.lock().unwrap().is_none());
    }

    fn regression_rows() -> SqlRows<IndexSqlEnvironment> {
        let mut rows = SqlRows::new(CountingSql::new(
            Arc::new(IndexSqlEnvironment::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("cloud-regressions".into()))),
        ));
        rows.prepare_publish_schema().unwrap();
        rows.set_request_time(1);
        rows
    }

    fn stream_row(writer: u8, tag: u8, seq: u64, bytes: usize) -> StreamEntryRow {
        StreamEntryRow {
            writer: [writer; 16],
            module_tag: [tag; 32],
            seq,
            digest: [seq as u8; 32],
            wire: vec![seq as u8; bytes],
        }
    }

    fn stream_table_count(rows: &SqlRows<IndexSqlEnvironment>) -> i64 {
        rows.counting.backend.connection.lock().unwrap().query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('v2_stream_entries','v2_stream_heads')",
            [], |row| row.get(0),
        ).unwrap()
    }

    #[test]
    fn stream_schema_is_lazy_for_account_creation_and_non_stream_routes() {
        let mut rows = regression_rows();
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &key,
            engram_core::control::RecordBody::Genesis {
                account_id: [3; 16],
                keyset_id: [4; 16],
                device_pseudonym: [4; 16],
                recovery_authority_pubkey: key.verifying_key().to_bytes(),
                bmk_commitment: [6; 32],
                wrapper_locator: [1; 32],
                ts: 1,
            },
        );
        let mut registers = rows.registers().unwrap();
        registers.account_generation = 1;
        let effects = vec![
            Effect::UpdateRegisters(registers),
            Effect::SetControlHead(engram_core::control::record_hash(&record)),
            Effect::InsertChain(ChainRow {
                seq: 0,
                wire: engram_core::control::record_to_bytes(&record),
            }),
            Effect::UpdateRoster(RosterState {
                devices: vec![[4; 16]],
            }),
        ];
        rows.apply(&effects).unwrap();
        rows.finish_genesis_schema().unwrap();
        assert_eq!(
            stream_table_count(&rows),
            0,
            "account creation must not create stream tables"
        );
        rows.prepare_agent_sync_schema().unwrap();
        assert!(rows.agent_record(&[9; 32]).unwrap().is_none());
        assert_eq!(rows.stream_wire_bytes().unwrap(), 0);
        assert_eq!(
            stream_table_count(&rows),
            0,
            "non-stream routes must not create stream tables"
        );
    }

    #[test]
    fn stream_prepare_is_separate_idempotent_and_recovers_after_rollback() {
        let rows = regression_rows();
        let _: R<()> = rows.atomic(|| {
            rows.prepare_stream_schema()?;
            assert_eq!(stream_table_count(&rows), 2);
            Err(RowsError::Storage("roll back schema".into()))
        });
        assert_eq!(stream_table_count(&rows), 0);
        rows.prepare_stream_schema().unwrap();
        assert_eq!(stream_table_count(&rows), 2);
        assert_eq!(
            rows.counting
                .backend
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE name='v2_agent_records'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            0,
            "unfenced streams must not prepare records"
        );
        let writes = rows.counting.counters.snapshot().rows_written;
        rows.prepare_stream_schema().unwrap();
        assert_eq!(rows.counting.counters.snapshot().rows_written, writes);
    }

    #[test]
    fn stream_keyed_reads_isolate_writer_tag_and_preserve_sparse_order() {
        let mut rows = regression_rows();
        rows.prepare_stream_schema().unwrap();
        assert_eq!(rows.stream_head(&[1; 16], &[2; 32]).unwrap(), 0);
        for row in [
            stream_row(1, 2, 3, 3),
            stream_row(9, 2, 2, 8),
            stream_row(1, 9, 2, 8),
            stream_row(1, 2, 1, 1),
        ] {
            rows.apply(&[Effect::InsertStreamEntry(row)]).unwrap();
        }
        rows.apply(&[Effect::SetStreamHead {
            writer: [1; 16],
            module_tag: [2; 32],
            head: 3,
        }])
        .unwrap();
        assert_eq!(rows.stream_head(&[1; 16], &[2; 32]).unwrap(), 3);
        assert_eq!(rows.stream_head(&[1; 16], &[9; 32]).unwrap(), 0);
        assert_eq!(rows.stream_head(&[9; 16], &[2; 32]).unwrap(), 0);
        assert_eq!(
            rows.stream_digests(&[1; 16], &[2; 32], 1, 3).unwrap(),
            vec![(1, [1; 32]), (3, [3; 32])]
        );
        assert_eq!(
            rows.stream_digests(&[1; 16], &[2; 32], 2, 3).unwrap(),
            vec![(3, [3; 32])]
        );
        assert_eq!(
            rows.stream_entries(&[1; 16], &[2; 32], 1, 3, 256).unwrap(),
            vec![
                engram_core::device_stream::StreamPageEntry {
                    seq: 1,
                    wire: vec![1]
                },
                engram_core::device_stream::StreamPageEntry {
                    seq: 3,
                    wire: vec![3; 3]
                },
            ]
        );
        assert_eq!(
            rows.stream_entries(&[1; 16], &[2; 32], 1, 3, 1)
                .unwrap()
                .len(),
            1
        );
        assert!(rows
            .stream_entries(&[1; 16], &[2; 32], 2, 2, 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn stream_read_bounds_reject_unbounded_or_unsafe_ranges() {
        let rows = regression_rows();
        rows.prepare_stream_schema().unwrap();
        for (from, through) in [
            (0, 1),
            (2, 1),
            (1, 257),
            (MAX_SQL_INTEGER as u64, MAX_SQL_INTEGER as u64 + 1),
        ] {
            assert!(rows
                .stream_digests(&[1; 16], &[2; 32], from, through)
                .is_err());
            assert!(rows
                .stream_entries(&[1; 16], &[2; 32], from, through, 256)
                .is_err());
        }
        for limit in [0, 257] {
            assert!(rows
                .stream_entries(&[1; 16], &[2; 32], 1, 1, limit)
                .is_err());
        }
        assert!(rows.stream_heads(&[2; 32], &[]).is_err());
        assert!(rows.stream_heads(&[2; 32], &[[1; 16]; 65]).is_err());
    }

    #[test]
    fn stream_page_caps_wire_before_materialization() {
        let mut rows = regression_rows();
        let cap = engram_core::agent_sync::limits::PAGE_DATA_CAP;
        rows.apply(
            &(1..=17)
                .map(|seq| Effect::InsertStreamEntry(stream_row(1, 2, seq, cap / 16)))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let page = rows.stream_entries(&[1; 16], &[2; 32], 1, 17, 256).unwrap();
        assert_eq!(page.len(), 16, "wire page must stop at the byte cap");
        assert_eq!(page.iter().map(|row| row.wire.len()).sum::<usize>(), cap);
        assert_eq!(page.last().unwrap().seq, 16);
        assert_eq!(
            rows.stream_entries(&[1; 16], &[2; 32], 17, 17, 256)
                .unwrap()[0]
                .seq,
            17
        );
        rows.apply(&[Effect::InsertStreamEntry(stream_row(1, 2, 18, cap + 1))])
            .unwrap();
        assert!(rows
            .stream_entries(&[1; 16], &[2; 32], 18, 18, 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn stream_heads_chunk_under_bind_cap_in_request_order() {
        let mut rows = regression_rows();
        rows.prepare_stream_schema().unwrap();
        let writers: Vec<_> = (1..=64).rev().map(|n| [n; 16]).collect();
        for (index, writer) in writers.iter().enumerate().filter(|(i, _)| i % 2 == 0) {
            rows.apply(&[Effect::SetStreamHead {
                writer: *writer,
                module_tag: [2; 32],
                head: index as u64 + 1,
            }])
            .unwrap();
        }
        rows.apply(&[Effect::SetStreamHead {
            writer: writers[1],
            module_tag: [9; 32],
            head: 999,
        }])
        .unwrap();
        let start = rows
            .counting
            .counters
            .phases
            .sql_statements
            .load(Ordering::SeqCst);
        let heads = rows.stream_heads(&[2; 32], &writers).unwrap();
        assert_eq!(
            rows.counting
                .counters
                .phases
                .sql_statements
                .load(Ordering::SeqCst)
                - start,
            2,
            "64 writer pairs must be split below the 90-bind cap"
        );
        for (index, head) in heads.iter().enumerate() {
            assert_eq!(head.writer, writers[index]);
            assert_eq!(head.head, if index % 2 == 0 { index as u64 + 1 } else { 0 });
        }
    }

    #[test]
    fn stream_effect_batch_rolls_back_entries_heads_registers_and_usage() {
        let mut rows = regression_rows();
        rows.prepare_stream_schema().unwrap();
        let before = rows.registers().unwrap();
        rows.counting.exec_direct("CREATE TRIGGER reject_stream_debit BEFORE INSERT ON v2_registers BEGIN SELECT RAISE(ABORT,'injected register failure'); END", &[]).unwrap();
        let mut registers = before.clone();
        registers.used_bytes += 17;
        rows.set_request_time(3_600_000);
        assert!(rows
            .apply(&[
                Effect::InsertStreamEntry(stream_row(1, 2, 1, 17)),
                Effect::SetStreamHead {
                    writer: [1; 16],
                    module_tag: [2; 32],
                    head: 1
                },
                Effect::UpdateRegisters(registers),
            ])
            .is_err());
        assert_eq!(
            rows.stream_head(&[1; 16], &[2; 32]).unwrap(),
            0,
            "head must roll back with the failed debit"
        );
        assert!(
            rows.stream_entries(&[1; 16], &[2; 32], 1, 1, 1)
                .unwrap()
                .is_empty(),
            "entry must roll back with the failed debit"
        );
        assert_eq!(rows.registers().unwrap(), before);
        assert_eq!(
            rows.counting
                .backend
                .connection
                .lock()
                .unwrap()
                .query_row("SELECT count(*) FROM v2_usage_meta", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn stream_sequences_are_immutable_and_sql_integers_are_checked() {
        let mut rows = regression_rows();
        rows.apply(&[Effect::InsertStreamEntry(stream_row(1, 2, 1, 1))])
            .unwrap();
        assert!(
            rows.apply(&[Effect::InsertStreamEntry(stream_row(1, 2, 1, 2))])
                .is_err(),
            "duplicate sequence must not replace a stream entry"
        );
        assert_eq!(
            rows.stream_entries(&[1; 16], &[2; 32], 1, 1, 1).unwrap()[0].wire,
            vec![1]
        );
        assert!(rows
            .apply(&[Effect::InsertStreamEntry(stream_row(
                1,
                2,
                MAX_SQL_INTEGER as u64 + 1,
                1
            ))])
            .is_err());
        assert!(rows
            .apply(&[Effect::SetStreamHead {
                writer: [1; 16],
                module_tag: [2; 32],
                head: MAX_SQL_INTEGER as u64 + 1
            }])
            .is_err());
    }

    #[test]
    fn stream_wire_bytes_are_paged_and_existing_wipe_clears_both_tables() {
        let mut rows = regression_rows();
        let mut expected = 0;
        for (writer, tag, count, bytes) in [(1, 2, 260, 3), (1, 3, 2, 5), (2, 2, 2, 7)] {
            rows.apply(
                &(1..=count)
                    .map(|seq| Effect::InsertStreamEntry(stream_row(writer, tag, seq, bytes)))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            rows.apply(&[Effect::SetStreamHead {
                writer: [writer; 16],
                module_tag: [tag; 32],
                head: count,
            }])
            .unwrap();
            expected += count * bytes as u64;
        }
        assert_eq!(
            rows.stream_wire_bytes().unwrap(),
            expected,
            "quota observation must count all stored stream wires"
        );
        let mut progress = purge_rows::WipeProgress::default();
        for _ in 0..20 {
            purge_rows::wipe_sql_page(&rows, &mut progress).unwrap();
            if progress.sql_done {
                break;
            }
        }
        assert!(progress.sql_done);
        assert_eq!(rows.stream_wire_bytes().unwrap(), 0);
        for (writer, tag) in [(1, 2), (1, 3), (2, 2)] {
            assert_eq!(rows.stream_head(&[writer; 16], &[tag; 32]).unwrap(), 0);
        }
    }

    #[test]
    fn stream_debit_feeds_storage_byte_hours_not_object_totals() {
        let mut rows = regression_rows().with_product_meters(true, true);
        let mut registers = rows.registers().unwrap();
        rows.set_request_time(3_600_000);
        registers.used_bytes += 17;
        rows.apply(&[
            Effect::InsertStreamEntry(stream_row(1, 2, 1, 17)),
            Effect::SetStreamHead {
                writer: [1; 16],
                module_tag: [2; 32],
                head: 1,
            },
            Effect::UpdateRegisters(registers.clone()),
        ])
        .unwrap();
        assert_eq!(
            rows.usage_meta().unwrap().fold.gauge_at_fold,
            17,
            "stream debit must feed the storage gauge"
        );
        rows.set_request_time(7_200_000);
        rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
        usage_rows::seal_and_fold(&mut rows, 7_200_000).unwrap();
        let facts = usage_rows::pending_batch(&rows, 256).unwrap();
        let storage = facts
            .iter()
            .find(|fact| fact.resource == "r2_storage_byte_hours" && fact.period_start == 3_600_000)
            .unwrap();
        assert_eq!(storage.quantity, "17");
        assert_eq!(
            rows.counting
                .backend
                .connection
                .lock()
                .unwrap()
                .query_row(
                    "SELECT coalesce(sum(objects),0)+coalesce(sum(bytes),0) FROM v2_object_totals",
                    [],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            0,
            "streams are not R2 objects"
        );
        engram_core::cloud::reclamation::assert_quota_invariant(
            &rows,
            &IdSet::new(Vec::new()).unwrap(),
        )
        .unwrap();
    }
    fn regression_object() -> ObjectRow {
        ObjectRow {
            object_id: [3; 16],
            object_type: 9,
            state: ObjectState::Live,
            wire_len: 1,
            wire_b3: [1; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: Some(1),
            session_provenance: None,
            claim_expiry: None,
        }
    }

    const ROOT_SESSION: SessionRef = [0x51; 16];
    const FORMER_HOLDER: Pseudonym = [1; 16];
    const CURRENT_HOLDER: Pseudonym = [2; 16];

    fn roots_object(id: u8) -> ObjectRow {
        ObjectRow {
            object_id: [id; 16],
            object_type: engram_core::envelope::ObjectType::Slab as u8,
            session_provenance: Some(SessionProvenance {
                session_ref: ROOT_SESSION,
                claim_seq: 1,
                first_seq: 1,
                last_seq: 1,
                account_generation: 0,
                key_epoch: 0,
            }),
            ..regression_object()
        }
    }

    fn install_roots_history<S: AccountRows>(rows: &mut S) {
        let mut effects: Vec<_> = [3, 4, 8, 9, 10]
            .into_iter()
            .map(|id| Effect::InsertObject(roots_object(id)))
            .collect();
        for (index, level, children) in [
            (8, IndexLevel::Super, vec![(9, IndexChildKind::LeafIndex)]),
            (
                9,
                IndexLevel::Leaf,
                vec![(3, IndexChildKind::Slab), (4, IndexChildKind::Slab)],
            ),
            (10, IndexLevel::Leaf, vec![(4, IndexChildKind::Slab)]),
        ] {
            effects.push(Effect::UpsertIndexRegistration(IndexRegistration {
                index_id: [index; 16],
                level,
                child_count: children.len() as u64,
                set_digest: [0; 32],
                finalized: true,
                declared_at: 0,
                declared_by: FORMER_HOLDER,
            }));
            for (child, kind) in children {
                effects.push(Effect::InsertIndexChild {
                    index_id: [index; 16],
                    child: IndexChild {
                        child_id: [child; 16],
                        kind,
                    },
                });
            }
        }
        rows.apply(&effects).unwrap();
        attest_roots(rows, FORMER_HOLDER, &[8], 1);
        // Handoff prepares a successor's hold without releasing the source's
        // roots. Only the successor's settled-head attestation may release them.
        rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: ROOT_SESSION,
            holder: CURRENT_HOLDER,
            committed: None,
            provisional: Some(SessionHoldToken {
                candidate_generation: 0,
                seq: 2,
                blob_b3: [2; 32],
                roots: vec![[10; 16]],
            }),
        })])
        .unwrap();
    }

    fn attest_roots<S: AccountRows>(rows: &mut S, device: Pseudonym, ids: &[u8], seq: u64) {
        let roots: Vec<_> = ids.iter().map(|id| [*id; 16]).collect();
        let effects = reclamation_tasks::session_roots_attest_effects(
            rows,
            &ROOT_SESSION,
            &device,
            &roots,
            seq,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
    }

    fn settle_roots_hold<S: AccountRows>(rows: &mut S, device: Pseudonym, seq: u64) {
        rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: ROOT_SESSION,
            holder: device,
            committed: Some(SessionHoldToken {
                candidate_generation: 0,
                seq,
                blob_b3: [seq as u8; 32],
                roots: vec![],
            }),
            provisional: None,
        })])
        .unwrap();
        let effects =
            clear_settled_session_hold(rows, &ROOT_SESSION, &device, (seq, [seq as u8; 32]))
                .unwrap();
        rows.apply(&effects).unwrap();
    }

    fn check_released_roots<S: AccountRows>(rows: &mut S) {
        install_roots_history(rows);
        assert!(rows.session_root_protected(&[3; 16]).unwrap());
        assert_eq!(
            rows.session_roots(&ROOT_SESSION, &FORMER_HOLDER)
                .unwrap()
                .unwrap()
                .roots,
            vec![[8; 16]]
        );
        let effects =
            clear_settled_session_hold(rows, &ROOT_SESSION, &CURRENT_HOLDER, (2, [2; 32])).unwrap();
        rows.apply(&effects).unwrap();
        assert!(
            rows.session_root_protected(&[3; 16]).unwrap(),
            "settlement alone must retain former roots"
        );
        attest_roots(rows, CURRENT_HOLDER, &[10], 2);
        assert_eq!(
            rows.object(&[3; 16]).unwrap().unwrap().unreferenced_since,
            Some(rows.request_time()),
            "former-only slab must start grace at supersession"
        );
        assert!(rows
            .session_roots(&ROOT_SESSION, &FORMER_HOLDER)
            .unwrap()
            .is_none());
        for id in [8, 9, 3] {
            assert!(!rows.session_root_protected(&[id; 16]).unwrap());
            assert_eq!(
                rows.object(&[id; 16]).unwrap().unwrap().unreferenced_since,
                Some(rows.request_time())
            );
        }
        assert!(rows.session_root_protected(&[4; 16]).unwrap());
        assert_eq!(
            rows.object(&[4; 16]).unwrap().unwrap().unreferenced_since,
            Some(1),
            "shared slab must not restart grace while the new root protects it"
        );
        assert_eq!(
            rows.session_roots(&ROOT_SESSION, &CURRENT_HOLDER)
                .unwrap()
                .unwrap()
                .roots,
            vec![[10; 16]]
        );
    }

    #[test]
    fn settled_head_attestation_releases_only_superseded_roots() {
        let mut sql = regression_rows();
        sql.set_request_time(100);
        check_released_roots(&mut sql);
        let mut mem = MemRows::new();
        mem.set_request_time(100);
        check_released_roots(&mut mem);
    }

    fn check_late_attestation<S: AccountRows>(rows: &mut S) {
        install_roots_history(rows);
        settle_roots_hold(rows, CURRENT_HOLDER, 2);
        attest_roots(rows, CURRENT_HOLDER, &[10], 2);
        assert_eq!(
            rows.session_attested_seq(&ROOT_SESSION, &FORMER_HOLDER)
                .unwrap(),
            Some(2),
            "superseded holder must inherit the newer attestation fence"
        );
        assert!(matches!(reclamation_tasks::session_roots_attest_effects(
            rows, &ROOT_SESSION, &FORMER_HOLDER, &[[8; 16]], 1,
        ), Err(RowsError::Conflict(code)) if code == "session_attestation_stale"));
        assert!(rows
            .session_roots(&ROOT_SESSION, &FORMER_HOLDER)
            .unwrap()
            .is_none());
        assert!(rows.session_root_protected(&[4; 16]).unwrap());
    }

    #[test]
    fn superseded_holder_cannot_restore_roots_with_late_attestation() {
        check_late_attestation(&mut regression_rows());
        check_late_attestation(&mut MemRows::new());
    }

    fn check_off_register_attestation<S: AccountRows>(rows: &mut S) {
        install_roots_history(rows);
        // Drop the uncommitted successor hold as a cancelled candidate, not a
        // settlement: it must not advance the settled-head register.
        rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: ROOT_SESSION,
            holder: CURRENT_HOLDER,
            committed: None,
            provisional: None,
        })])
        .unwrap();
        assert_eq!(rows.session_max_settled_seq(&ROOT_SESSION).unwrap(), None);
        attest_roots(rows, CURRENT_HOLDER, &[10], 1);
        assert!(rows.session_root_protected(&[3; 16]).unwrap());
        settle_roots_hold(rows, [3; 16], 3);
        // Below and above the settled register are both insufficient evidence
        // to release another holder, even when they exceed its attested seq.
        for seq in [2, 4] {
            attest_roots(rows, CURRENT_HOLDER, &[10], seq);
            assert_eq!(
                rows.session_roots(&ROOT_SESSION, &FORMER_HOLDER)
                    .unwrap()
                    .map(|row| row.roots),
                Some(vec![[8; 16]]),
                "off-register attestation must retain former roots"
            );
            assert_eq!(
                rows.session_attested_seq(&ROOT_SESSION, &FORMER_HOLDER)
                    .unwrap(),
                Some(1)
            );
            assert_eq!(
                rows.object(&[3; 16]).unwrap().unwrap().unreferenced_since,
                Some(1)
            );
        }
    }

    #[test]
    fn attestation_off_settled_sequence_preserves_other_devices_roots() {
        check_off_register_attestation(&mut regression_rows());
        check_off_register_attestation(&mut MemRows::new());
    }

    fn check_settled_register<S: AccountRows>(rows: &mut S) {
        assert_eq!(rows.session_max_settled_seq(&ROOT_SESSION).unwrap(), None);
        settle_roots_hold(rows, FORMER_HOLDER, 10);
        settle_roots_hold(rows, CURRENT_HOLDER, 8);
        assert_eq!(
            rows.session_max_settled_seq(&ROOT_SESSION).unwrap(),
            Some(10),
            "late settlement must not lower the settled register"
        );
        assert_eq!(rows.session_max_settled_seq(&[0xff; 16]).unwrap(), None);
        assert!(rows
            .apply(&[
                Effect::SetSessionMaxSettledSeq {
                    session_ref: ROOT_SESSION,
                    seq: 11
                },
                Effect::SetSessionMaxSettledSeq {
                    session_ref: ROOT_SESSION,
                    seq: u64::MAX
                },
            ])
            .is_err());
        assert_eq!(
            rows.session_max_settled_seq(&ROOT_SESSION).unwrap(),
            Some(10),
            "failed settlement must roll back its register write"
        );
    }

    #[test]
    fn settled_sequence_register_is_monotonic_transactional_and_session_scoped() {
        check_settled_register(&mut regression_rows());
        check_settled_register(&mut MemRows::new());
    }

    fn check_root_device_pages<S: AccountRows>(rows: &mut S) {
        let device = |n: u16| {
            let mut id = [0; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            id
        };
        let mut effects = vec![Effect::InsertObject(roots_object(10))];
        for n in 0..259 {
            for id in [3, 8] {
                effects.push(Effect::InsertSessionRoot {
                    session_ref: ROOT_SESSION,
                    device: device(n),
                    object_id: [id; 16],
                });
            }
            effects.push(Effect::SetSessionAttestedSeq {
                session_ref: ROOT_SESSION,
                device: device(n),
                seq: if n == 257 {
                    5
                } else if n == 258 {
                    6
                } else {
                    1
                },
            });
        }
        effects.push(Effect::InsertSessionRoot {
            session_ref: [0xff; 16],
            device: FORMER_HOLDER,
            object_id: [3; 16],
        });
        effects.push(Effect::SetSessionMaxSettledSeq {
            session_ref: ROOT_SESSION,
            seq: 5,
        });
        rows.apply(&effects).unwrap();
        let first = rows.session_root_devices(&ROOT_SESSION, None).unwrap();
        assert_eq!(first, (0..256).map(device).collect::<Vec<_>>());
        let second = rows
            .session_root_devices(&ROOT_SESSION, first.last().copied())
            .unwrap();
        assert_eq!(second, vec![device(256), device(257), device(258)]);
        assert!(rows
            .session_root_devices(&ROOT_SESSION, second.last().copied())
            .unwrap()
            .is_empty());
        attest_roots(rows, CURRENT_HOLDER, &[10], 5);
        assert!(
            rows.session_roots(&ROOT_SESSION, &device(256))
                .unwrap()
                .is_none(),
            "supersession must reach the second device page"
        );
        assert_eq!(
            rows.session_attested_seq(&ROOT_SESSION, &device(256))
                .unwrap(),
            Some(5)
        );
        assert_eq!(
            rows.session_root_devices(&ROOT_SESSION, None).unwrap(),
            vec![device(257), device(258), CURRENT_HOLDER]
        );
        assert!(rows
            .session_roots(&[0xff; 16], &FORMER_HOLDER)
            .unwrap()
            .is_some());
    }

    #[test]
    fn session_root_devices_are_keyset_paged_across_all_holders() {
        check_root_device_pages(&mut regression_rows());
        check_root_device_pages(&mut MemRows::new());
    }
    #[test]
    fn sql_earliest_session_claim_expiry_skips_null_rows() {
        let mut rows = regression_rows();
        let mut unknown = regression_object();
        unknown.state = ObjectState::Claimed;
        unknown.session_provenance = Some(SessionProvenance {
            session_ref: [5; 16],
            claim_seq: 1,
            first_seq: 0,
            last_seq: 0,
            account_generation: 1,
            key_epoch: 0,
        });
        let mut dated = unknown.clone();
        dated.object_id = [4; 16];
        dated.claim_expiry = Some(20);
        rows.apply(&[Effect::InsertObject(unknown), Effect::InsertObject(dated)])
            .unwrap();
        assert_eq!(rows.earliest_session_claim_expiry().unwrap(), Some(20));
    }

    #[test]
    fn sql_declared_entry_count_update_preserves_observed_edges() {
        let mut rows = regression_rows();
        rows.apply(&[
            Effect::InsertGenerationEntry(GenerationEntryRow {
                device: [1; 16],
                rank: 1,
                entry_pseudonym: [7; 16],
                disposition: 0,
                object_count: 5,
                entry_state: EntryState::Retained,
            }),
            Effect::UpdateEntryEdgesSeen {
                dev: [1; 16],
                rank: 1,
                entry: [7; 16],
                delta: 1,
            },
            Effect::SetEntryObjectCount {
                dev: [1; 16],
                rank: 1,
                entry: [7; 16],
                count: 6,
            },
        ])
        .unwrap();
        assert!(rows.entry_edge_count_mismatch(&[1; 16], 1).unwrap());
        let actual=rows.counting.query_typed::<V2CountSqlRow>("SELECT edges_seen AS count FROM v2_generation_entries WHERE device=? AND rank=? AND entry_pseudonym=?",&[SqlParam::Blob(vec![1;16]),SqlParam::Integer(1),SqlParam::Blob(vec![7;16])]).unwrap();
        assert_eq!(actual[0].count, Some(1));
    }

    #[test]
    fn sql_counter_underflow_refuses_and_rolls_back() {
        let mut rows = regression_rows();
        rows.apply(&[
            Effect::InsertObject(regression_object()),
            Effect::InsertSupport(SupportRow {
                device: [1; 16],
                rank: 1,
                object_id: [3; 16],
                active_entries: 0,
            }),
        ])
        .unwrap();
        for decrement in [
            Effect::UpdateObjectRefcount {
                id: [3; 16],
                delta: -1,
            },
            Effect::UpdateSupportActiveEntries {
                dev: [1; 16],
                rank: 1,
                id: [3; 16],
                delta: -1,
            },
        ] {
            assert!(rows
                .apply(&[
                    Effect::UpdateObjectState {
                        id: [3; 16],
                        state: ObjectState::DeletePending
                    },
                    decrement
                ])
                .is_err());
            assert_eq!(
                rows.object(&[3; 16]).unwrap().unwrap().state,
                ObjectState::Live
            );
        }
    }
    #[test]
    fn sql_rate_counter_does_not_write_and_record_rate_prunes() {
        let mut rows = regression_rows();
        let key = RateKey { key: "k".into() };
        rows.apply(&[
            Effect::RecordRate {
                key: key.clone(),
                timestamp: 1,
            },
            Effect::RecordNonce {
                nonce: [1; 24],
                seen_at: 1,
            },
        ])
        .unwrap();
        let before = rows.counting().counters().snapshot().rows_written;
        assert_eq!(rows.rate_counter(&key, 300_001).unwrap(), 0);
        assert_eq!(rows.counting().counters().snapshot().rows_written, before);
        assert!(rows.nonce_seen(&[1; 24]).unwrap());
        rows.apply(&[Effect::RecordRate {
            key: key.clone(),
            timestamp: 300_002,
        }])
        .unwrap();
        assert!(!rows.nonce_seen(&[1; 24]).unwrap());
        assert_eq!(rows.rate_counter(&key, 0).unwrap(), 1);
    }
    #[test]
    fn sql_index_root_release_restarts_child_grace() {
        let mut rows = regression_rows();
        let mut declaration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: [8; 16],
            level: IndexLevel::Leaf,
            child_count: 1,
            set_digest: *blake3::hash(&[3; 16]).as_bytes(),
            finalized: false,
        };
        rows.apply(&declare_index(&rows, declaration.clone(), [1; 16]).unwrap())
            .unwrap();
        rows.apply(
            register_index_chunk(
                &rows,
                [8; 16],
                &[IndexChild {
                    child_id: [3; 16],
                    kind: IndexChildKind::Slab,
                }],
            )
            .unwrap()
            .effects(),
        )
        .unwrap();
        rows.apply(finalize_index(&rows, [8; 16]).unwrap().effects())
            .unwrap();
        rows.apply(&[
            Effect::InsertObject(regression_object()),
            Effect::InsertSessionRoot {
                session_ref: [5; 16],
                device: [1; 16],
                object_id: [8; 16],
            },
        ])
        .unwrap();
        // The release instant is an arbitrary time past one grace window.
        let released_at = reclamation_tasks::RECLAMATION_GRACE_MS + 5;
        rows.set_request_time(released_at);
        rows.apply(&[Effect::RemoveSessionRoot {
            session_ref: [5; 16],
            device: [1; 16],
            object_id: [8; 16],
        }])
        .unwrap();
        assert_eq!(
            rows.object(&[3; 16]).unwrap().unwrap().unreferenced_since,
            Some(released_at)
        );
        declaration.index_id = [9; 16];
        rows.apply(&declare_index(&rows, declaration, [1; 16]).unwrap())
            .unwrap();
    }
    #[test]
    fn sql_poisoned_index_cleanup_and_age_sweep_are_recoverable() {
        let mut rows = regression_rows();
        rows.apply(
            &declare_index(
                &rows,
                IndexRegistration {
                    declared_at: 0,
                    declared_by: [0; 16],
                    index_id: [8; 16],
                    level: IndexLevel::Leaf,
                    child_count: 1,
                    set_digest: *blake3::hash(&[3; 16]).as_bytes(),
                    finalized: false,
                },
                [1; 16],
            )
            .unwrap(),
        )
        .unwrap();
        rows.apply(&[Effect::InsertIndexChild {
            index_id: [8; 16],
            child: IndexChild {
                child_id: [4; 16],
                kind: IndexChildKind::Slab,
            },
        }])
        .unwrap();
        let outcome = finalize_index(&rows, [8; 16]).unwrap();
        assert!(matches!(outcome, IndexFinalizeOutcome::ChildrenMismatch(_)));
        rows.apply(outcome.effects()).unwrap();
        assert!(rows.index_children(&[8; 16], None).unwrap().is_empty());
        assert!(session_settle_heads_needed(&rows, &[1; 16], &[[8; 16]], 2).is_err());
        rows.apply(
            register_index_chunk(
                &rows,
                [8; 16],
                &[IndexChild {
                    child_id: [3; 16],
                    kind: IndexChildKind::Slab,
                }],
            )
            .unwrap()
            .effects(),
        )
        .unwrap();
        rows.apply(finalize_index(&rows, [8; 16]).unwrap().effects())
            .unwrap();
        assert!(
            sweep_unfinished_indexes(&rows, UNFINISHED_INDEX_TTL_MS + 1, None)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn sql_membership_is_paged_finalized_and_two_levels_only() {
        let backend = Arc::new(IndexSqlEnvironment::new());
        let mut rows = SqlRows::new(CountingSql::new(
            backend,
            RequestCounters::new(Arc::new(InstanceGauge::new("index-membership".into()))),
        ));
        rows.prepare_publish_schema().unwrap();
        let leaf = [60; 16];
        let super_id = [61; 16];
        let children: Vec<_> = (0..31)
            .map(|n| IndexChild {
                child_id: [n; 16],
                kind: IndexChildKind::Slab,
            })
            .collect();
        let mut hash = blake3::Hasher::new();
        for c in &children {
            hash.update(&c.child_id);
        }
        let declaration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: leaf,
            level: IndexLevel::Leaf,
            child_count: 31,
            set_digest: *hash.finalize().as_bytes(),
            finalized: false,
        };
        rows.apply(&declare_index(&rows, declaration.clone(), [1; 16]).unwrap())
            .unwrap();
        rows.apply(
            register_index_chunk(&rows, leaf, &children[..30])
                .unwrap()
                .effects(),
        )
        .unwrap();
        rows.apply(&[Effect::InsertSessionRoot {
            session_ref: [1; 16],
            device: [2; 16],
            object_id: leaf,
        }])
        .unwrap();
        assert!(!rows.session_root_protected(&[0; 16]).unwrap());
        assert!(finalize_index(&rows, leaf).is_err());
        rows.apply(
            register_index_chunk(&rows, leaf, &children[30..])
                .unwrap()
                .effects(),
        )
        .unwrap();
        assert_eq!(rows.index_children(&leaf, None).unwrap().len(), 31);
        assert_eq!(rows.index_children(&leaf, Some([29; 16])).unwrap().len(), 1);
        for child in &children {
            rows.apply(&[Effect::InsertObject(ObjectRow {
                object_id: child.child_id,
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                state: ObjectState::Live,
                wire_len: 1,
                wire_b3: [1; 32],
                upload_seq: 0,
                refcount: 0,
                unreferenced_since: None,
                session_provenance: None,
                claim_expiry: None,
            })])
            .unwrap();
        }
        rows.apply(finalize_index(&rows, leaf).unwrap().effects())
            .unwrap();
        assert!(declare_index(&rows, declaration, [1; 16])
            .unwrap()
            .is_empty());
        assert!(rows.session_root_protected(&[0; 16]).unwrap());
        rows.apply(&[Effect::RemoveSessionRoot {
            session_ref: [1; 16],
            device: [2; 16],
            object_id: leaf,
        }])
        .unwrap();
        let declaration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: super_id,
            level: IndexLevel::Super,
            child_count: 1,
            set_digest: *blake3::hash(&leaf).as_bytes(),
            finalized: false,
        };
        rows.apply(&declare_index(&rows, declaration, [1; 16]).unwrap())
            .unwrap();
        rows.apply(
            register_index_chunk(
                &rows,
                super_id,
                &[IndexChild {
                    child_id: leaf,
                    kind: IndexChildKind::LeafIndex,
                }],
            )
            .unwrap()
            .effects(),
        )
        .unwrap();
        rows.apply(finalize_index(&rows, super_id).unwrap().effects())
            .unwrap();
        rows.apply(&[Effect::InsertSessionRoot {
            session_ref: [1; 16],
            device: [2; 16],
            object_id: super_id,
        }])
        .unwrap();
        assert!(rows.session_root_protected(&leaf).unwrap());
        assert!(rows.session_root_protected(&[0; 16]).unwrap());
        rows.apply(&[Effect::RemoveSessionRoot {
            session_ref: [1; 16],
            device: [2; 16],
            object_id: super_id,
        }])
        .unwrap();
        assert!(!rows.session_root_protected(&[0; 16]).unwrap());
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
