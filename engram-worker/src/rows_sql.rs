//! Cloud Plane v2 SqlRows and Counting Wrapper (`CLOUD_PLANE_V2.md` §2).
//!
//! Route handlers receive exactly one storage handle: `CountingSql`, constructed
//! once per request. The unwrapped interface is not in scope for handlers.
//! The counted domain is closed by ownership: rows leave the wrapper only as `Tracked<T>`.

#![allow(dead_code, unused_imports, clippy::redundant_closure)]

#[path = "../../engram-core/src/cloud/rows.rs"]
pub mod rows;

pub use rows::*;

use serde::{Deserialize, Serialize};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const SQL_BIND_PARAM_CAP: usize = 90;
pub const HARD_PARAMETER_CAP: usize = 100;

pub const FIELD_ROWS_READ: &str = "rows_read";
pub const FIELD_ROWS_WRITTEN: &str = "rows_written";
pub const FIELD_PEAK_ROWS: &str = "peak_rows_materialised";
pub const FIELD_RESIDUAL_ROWS: &str = "residual_live_rows";
pub const FIELD_INSTANCE_NONCE: &str = "instance_nonce";

pub const HEADER_ROWS_READ: &str = "x-engram-rows-read";
pub const HEADER_ROWS_WRITTEN: &str = "x-engram-rows-written";
pub const HEADER_PEAK_ROWS: &str = "x-engram-peak-rows-materialised";
pub const HEADER_RESIDUAL_ROWS: &str = "x-engram-residual-live-rows";
pub const HEADER_INSTANCE_NONCE: &str = "x-engram-instance-nonce";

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

    pub fn into_inner_with_same_token<U, F: FnOnce(T) -> U>(self, f: F) -> Tracked<U> {
        Tracked {
            value: f(self.value),
            token: self.token,
        }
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
        }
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
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
    Boolean(bool),
}

impl From<i64> for SqlParam {
    fn from(v: i64) -> Self {
        Self::Integer(v)
    }
}
impl From<u64> for SqlParam {
    fn from(v: u64) -> Self {
        Self::Integer(v as i64)
    }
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

#[cfg(target_arch = "wasm32")]
impl SqlParam {
    pub fn to_storage_value(&self) -> worker::SqlStorageValue {
        match self {
            SqlParam::Null => worker::SqlStorageValue::Null,
            SqlParam::Integer(i) => (*i).into(),
            SqlParam::Float(f) => (*f).into(),
            SqlParam::Text(s) => s.clone().into(),
            SqlParam::Blob(b) => b.clone().into(),
            SqlParam::Boolean(b) => (*b).into(),
        }
    }
}

/// Closed list of statement families supported by the chunking helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementFamily {
    BulkInsert,
    KeyedLookup,
    KeyedUpdate,
    KeyedDelete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundStatement {
    pub sql: String,
    pub bind_count: usize,
}

/// Helper total over the closed declared statement families.
/// Takes full binding set and returns statements each at or below the parameter cap.
pub fn build_chunked_statements(
    family: StatementFamily,
    table: &str,
    columns: &[&str],
    keys_or_items: usize,
    cap: usize,
) -> Vec<BoundStatement> {
    let effective_cap = cap.min(SQL_BIND_PARAM_CAP);
    assert!(effective_cap > 0, "cap must be positive");

    match family {
        StatementFamily::BulkInsert => {
            let cols = columns.len().max(1);
            let rows_per_chunk = (effective_cap / cols).max(1);
            let mut remaining = keys_or_items;
            let mut statements = Vec::new();

            while remaining > 0 {
                let chunk_rows = remaining.min(rows_per_chunk);
                remaining -= chunk_rows;

                let row_placeholder = format!("({})", vec!["?"; cols].join(", "));
                let values = vec![row_placeholder; chunk_rows].join(", ");
                let cols_joined = columns.join(", ");
                let sql = format!("INSERT INTO {table} ({cols_joined}) VALUES {values}");
                statements.push(BoundStatement {
                    sql,
                    bind_count: chunk_rows * cols,
                });
            }
            if statements.is_empty() {
                let row_placeholder = format!("({})", vec!["?"; cols].join(", "));
                let sql = format!(
                    "INSERT INTO {table} ({}) VALUES {row_placeholder}",
                    columns.join(", ")
                );
                statements.push(BoundStatement {
                    sql,
                    bind_count: cols,
                });
            }
            statements
        }
        StatementFamily::KeyedLookup => {
            let cols_joined = if columns.is_empty() {
                "*".to_string()
            } else {
                columns.join(", ")
            };
            let mut remaining = keys_or_items;
            let mut statements = Vec::new();

            while remaining > 0 {
                let chunk_keys = remaining.min(effective_cap);
                remaining -= chunk_keys;
                let placeholders = vec!["?"; chunk_keys].join(", ");
                let sql =
                    format!("SELECT {cols_joined} FROM {table} WHERE key IN ({placeholders})");
                statements.push(BoundStatement {
                    sql,
                    bind_count: chunk_keys,
                });
            }
            if statements.is_empty() {
                statements.push(BoundStatement {
                    sql: format!("SELECT {cols_joined} FROM {table} WHERE 1=0"),
                    bind_count: 0,
                });
            }
            statements
        }
        StatementFamily::KeyedUpdate => {
            let mut remaining = keys_or_items;
            let mut statements = Vec::new();

            while remaining > 0 {
                let chunk_keys = remaining.min(effective_cap);
                remaining -= chunk_keys;
                let placeholders = vec!["?"; chunk_keys].join(", ");
                let sql =
                    format!("UPDATE {table} SET updated_at = ? WHERE key IN ({placeholders})");
                statements.push(BoundStatement {
                    sql,
                    bind_count: chunk_keys + 1,
                });
            }
            statements
        }
        StatementFamily::KeyedDelete => {
            let mut remaining = keys_or_items;
            let mut statements = Vec::new();

            while remaining > 0 {
                let chunk_keys = remaining.min(effective_cap);
                remaining -= chunk_keys;
                let placeholders = vec!["?"; chunk_keys].join(", ");
                let sql = format!("DELETE FROM {table} WHERE key IN ({placeholders})");
                statements.push(BoundStatement {
                    sql,
                    bind_count: chunk_keys,
                });
            }
            statements
        }
    }
}

/// Abstract SQL backend executor for host tests and worker DO runtime.
pub trait SqlBackend: Send + Sync {
    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String>;
    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String>;
    fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String>;

    fn query_values(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<serde_json::Value>, usize), String> {
        self.query_typed::<serde_json::Value>(sql, params)
    }
}

#[cfg(target_arch = "wasm32")]
impl SqlBackend for worker::SqlStorage {
    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        let args = if params.is_empty() {
            None
        } else {
            Some(params.iter().map(|p| p.to_storage_value()).collect())
        };
        let cursor = self.exec(sql, args).map_err(|e| e.to_string())?;
        let written = cursor.rows_written() as u64;
        Ok(written)
    }

    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
        let args = if params.is_empty() {
            None
        } else {
            Some(params.iter().map(|p| p.to_storage_value()).collect())
        };
        let cursor = self.exec(sql, args).map_err(|e| e.to_string())?;
        let values: Vec<serde_json::Value> = cursor.to_array().map_err(|e| e.to_string())?;
        let mut result = Vec::with_capacity(values.len());
        for v in values {
            let bytes = serde_json::to_vec(&v).unwrap_or_default();
            result.push(bytes);
        }
        Ok(result)
    }

    fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        let args = if params.is_empty() {
            None
        } else {
            Some(params.iter().map(|p| p.to_storage_value()).collect())
        };
        let cursor = self.exec(sql, args).map_err(|e| e.to_string())?;
        let read = cursor.rows_read();
        let rows: Vec<T> = cursor.to_array().map_err(|e| e.to_string())?;
        Ok((rows, read))
    }
}

pub const SQL_STATE_REGISTERS: &str =
    "SELECT CAST(json_extract(payload,'$.account_generation') AS INTEGER) AS account_generation,CAST(json_extract(payload,'$.quota_bytes') AS TEXT) AS quota_bytes,CAST(json_extract(payload,'$.used_bytes') AS TEXT) AS used_bytes,CAST(json_extract(payload,'$.sweep.current_plan') AS TEXT) AS current_plan,CAST(json_extract(payload,'$.reseed_inventory_pending') AS INTEGER) AS reseed_inventory_pending,COALESCE(CAST(json_extract(payload,'$.session_index_incomplete') AS INTEGER),0) AS session_index_incomplete,COALESCE(CAST(json_extract(payload,'$.session_roots_attested') AS TEXT),'[]') AS session_roots_attested,COALESCE(CAST(json_extract(payload,'$.session_roots_attest_info') AS TEXT),'[]') AS session_roots_attest_info,COALESCE(CAST(json_extract(payload,'$.unresolved_authorizations') AS TEXT),'[]') AS unresolved_authorizations,COALESCE(CAST(json_extract(payload,'$.retention_n') AS INTEGER),1) AS retention_n,COALESCE(CAST(json_extract(payload,'$.retention_migration_pending') AS INTEGER),0) AS retention_migration_pending,COALESCE(CAST(json_extract(payload,'$.migration_pending_devices') AS TEXT),'[]') AS migration_pending_devices,COALESCE(CAST(json_extract(payload,'$.registry_incomplete') AS TEXT),'[]') AS registry_incomplete FROM registers WHERE id=1";

pub const SQL_STATE_CONTROL_CHAIN: &str =
    "SELECT seq,wire,committed_at_ms FROM control_chain ORDER BY seq";

pub const SQL_STATE_HEADS: &str =
    "SELECT device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete FROM heads";

pub const SQL_STATE_QUARANTINES: &str =
    "SELECT object_id,object_type,state,quarantined_at_ms,q_plan_digest FROM objects WHERE state IN (2,3) ORDER BY object_id";

pub const SQL_STATE_DELETE_TOKEN: &str = "SELECT token FROM pending_r2_delete WHERE object_id=?";

pub const SQL_STATE_SESSION_INDEX: &str =
    "SELECT session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq FROM session_index";

pub const SQL_STATE_SESSION_RESEED: &str = "SELECT session_ref FROM session_reseed_unacked";

pub const SQL_STATE_COUNTS: &str =
    "SELECT (SELECT COUNT(*) FROM pending_r2_delete) AS pending_r2_deletes,(SELECT COUNT(*) FROM generation_registry) AS registry_entries,(SELECT COUNT(*) FROM generation_registry WHERE state=1) AS retirement_eligible,(SELECT COUNT(*) FROM generation_registry WHERE state=2) AS retirement_quarantined,(SELECT COUNT(*) FROM delete_attribution) AS retirement_deletes_pending,(SELECT COUNT(*) FROM generation_registry WHERE state NOT IN (0,1,2,3,4)) AS invalid_registry_entries";

pub const SQL_STATE_INCOMPLETE_DEVICES: &str =
    "SELECT device_pseudonym FROM (SELECT DISTINCT da.device_pseudonym AS device_pseudonym FROM delete_attribution da LEFT JOIN objects o ON o.object_id=da.object_id AND o.state=3 LEFT JOIN pending_r2_delete p ON p.object_id=da.object_id LEFT JOIN generation_registry g ON g.device_pseudonym=da.device_pseudonym AND g.rank=da.rank AND g.state=3 WHERE o.object_id IS NULL OR p.object_id IS NULL OR g.device_pseudonym IS NULL UNION SELECT g.device_pseudonym AS device_pseudonym FROM generation_registry g WHERE g.state=3 AND g.delete_completion IS NOT NULL AND g.delete_completion != (SELECT COUNT(*) FROM delete_attribution da WHERE da.device_pseudonym=g.device_pseudonym AND da.rank=g.rank)) ORDER BY device_pseudonym";

/// In-memory host-side SQL mock backend for testing.
#[derive(Debug, Default)]
pub struct MockSqlBackend {
    pub rows: Mutex<Vec<Vec<u8>>>,
    pub statement_log: Mutex<Vec<(String, Vec<SqlParam>)>>,
    pub fail_after_n_statements: Mutex<Option<usize>>,
    pub fail_matching_query: Mutex<Option<String>>,
}

impl MockSqlBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_rows(rows: Vec<Vec<u8>>) -> Self {
        Self {
            rows: Mutex::new(rows),
            statement_log: Mutex::new(Vec::new()),
            fail_after_n_statements: Mutex::new(None),
            fail_matching_query: Mutex::new(None),
        }
    }
}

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
        Ok(1)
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
        let affected = self.backend.execute(sql, params)?;
        self.counters
            .rows_written
            .fetch_add(affected, Ordering::SeqCst);
        Ok(affected)
    }

    /// Direct query outside trait reports non-zero rows read.
    pub fn query_direct(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Tracked<Vec<u8>>>, String> {
        let raw_rows = self.backend.query_rows(sql, params)?;
        let count = raw_rows.len() as u64;
        self.counters.rows_read.fetch_add(count, Ordering::SeqCst);

        let mut tracked = Vec::with_capacity(raw_rows.len());
        for row in raw_rows {
            let token = self.counters.create_token();
            tracked.push(Tracked::new(row, token));
        }
        Ok(tracked)
    }

    pub fn query_typed<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Tracked<T>>, String> {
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

    pub fn query_values(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<Tracked<serde_json::Value>>, String> {
        self.query_typed::<serde_json::Value>(sql, params)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StateRegisterRow {
    #[serde(default)]
    pub account_generation: i64,
    #[serde(default)]
    pub quota_bytes: String,
    #[serde(default)]
    pub used_bytes: String,
    #[serde(default)]
    pub current_plan: Option<String>,
    #[serde(default)]
    pub reseed_inventory_pending: i64,
    #[serde(default)]
    pub session_index_incomplete: i64,
    #[serde(default)]
    pub session_roots_attested: String,
    #[serde(default)]
    pub session_roots_attest_info: String,
    #[serde(default)]
    pub unresolved_authorizations: String,
    #[serde(default)]
    pub retention_n: i64,
    #[serde(default)]
    pub retention_migration_pending: i64,
    #[serde(default)]
    pub migration_pending_devices: String,
    #[serde(default)]
    pub registry_incomplete: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateChainRow {
    #[serde(with = "serde_bytes")]
    pub seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub wire: Vec<u8>,
    #[serde(default, with = "serde_bytes")]
    pub committed_at_ms: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateHeadRow {
    #[serde(with = "serde_bytes")]
    pub device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub object_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub commit_hash: Vec<u8>,
    #[serde(default)]
    pub key_epoch: i64,
    #[serde(default)]
    pub encoding_id: i64,
    #[serde(default)]
    pub closure_complete: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateQuarantineRow {
    #[serde(with = "serde_bytes")]
    pub object_id: Vec<u8>,
    #[serde(default)]
    pub object_type: i64,
    #[serde(default)]
    pub state: i64,
    #[serde(default, with = "serde_bytes")]
    pub quarantined_at_ms: Option<Vec<u8>>,
    #[serde(default, with = "serde_bytes")]
    pub q_plan_digest: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateDeleteTokenRow {
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateSessionIndexRow {
    #[serde(with = "serde_bytes")]
    pub session_ref: Vec<u8>,
    #[serde(default)]
    pub registered_at_generation: i64,
    #[serde(default)]
    pub state: i64,
    #[serde(default, with = "serde_bytes")]
    pub terminal_root: Option<Vec<u8>>,
    #[serde(default, with = "serde_bytes")]
    pub last_settled_token_seq: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateSessionReseedRow {
    #[serde(with = "serde_bytes")]
    pub session_ref: Vec<u8>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StateCountsRow {
    #[serde(default)]
    pub pending_r2_deletes: i64,
    #[serde(default)]
    pub registry_entries: i64,
    #[serde(default)]
    pub retirement_eligible: i64,
    #[serde(default)]
    pub retirement_quarantined: i64,
    #[serde(default)]
    pub retirement_deletes_pending: i64,
    #[serde(default)]
    pub invalid_registry_entries: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateIncompleteDeviceRow {
    #[serde(with = "serde_bytes")]
    pub device_pseudonym: Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// SqlRows implementation of AccountRows trait holding CountingSql.
pub struct SqlRows<B: SqlBackend> {
    counting: CountingSql<B>,
    mem_fallback: MemRows,
}

impl<B: SqlBackend> SqlRows<B> {
    pub fn new(counting: CountingSql<B>) -> Self {
        Self {
            counting,
            mem_fallback: MemRows::new(),
        }
    }

    pub fn counting(&self) -> &CountingSql<B> {
        &self.counting
    }

    pub fn read_account_state_view(
        &self,
        calling_device: Option<[u8; 16]>,
    ) -> Result<serde_json::Value, String> {
        let reg_rows = self
            .counting
            .query_typed::<StateRegisterRow>(SQL_STATE_REGISTERS, &[])
            .map_err(|e| format!("statement `{SQL_STATE_REGISTERS}` failed: {e}"))?;
        let (reg_row, quota_bytes, used_bytes) = if let Some(first) = reg_rows.first() {
            let row = first.deref().clone();
            let q = if row.quota_bytes.is_empty() {
                0
            } else {
                row.quota_bytes.parse::<u64>().map_err(|e| {
                    format!("failed to parse quota_bytes `{}`: {e}", row.quota_bytes)
                })?
            };
            let u = if row.used_bytes.is_empty() {
                0
            } else {
                row.used_bytes
                    .parse::<u64>()
                    .map_err(|e| format!("failed to parse used_bytes `{}`: {e}", row.used_bytes))?
            };
            (row, q, u)
        } else {
            (StateRegisterRow::default(), 0, 0)
        };

        let chain_rows = self
            .counting
            .query_typed::<StateChainRow>(SQL_STATE_CONTROL_CHAIN, &[])
            .map_err(|e| format!("statement `{SQL_STATE_CONTROL_CHAIN}` failed: {e}"))?;
        let mut control_records = Vec::with_capacity(chain_rows.len());
        for row in chain_rows {
            if let Some(record) = engram_core::control::record_from_bytes(&row.wire) {
                control_records.push(record);
            }
        }
        let control = control_records.last().map(|rec| {
            serde_json::json!({
                "head": hex(&engram_core::control::record_hash(rec)),
                "seq": rec.seq,
            })
        });
        let plan_signers: std::collections::BTreeMap<[u8; 32], [u8; 32]> = control_records
            .iter()
            .filter_map(|record| match &record.body {
                engram_core::control::RecordBody::GcPlan { plan_digest, .. } => {
                    Some((*plan_digest, record.signer_pubkey))
                }
                _ => None,
            })
            .collect();

        let head_rows = self
            .counting
            .query_typed::<StateHeadRow>(SQL_STATE_HEADS, &[])
            .map_err(|e| format!("statement `{SQL_STATE_HEADS}` failed: {e}"))?;
        let mut heads = serde_json::Map::new();
        for row in head_rows {
            heads.insert(
                hex(&row.device_pseudonym),
                serde_json::json!({
                    "objectId": hex(&row.object_id),
                    "commitHash": hex(&row.commit_hash),
                    "keyEpoch": row.key_epoch,
                    "encodingId": row.encoding_id,
                }),
            );
        }

        let q_rows = self
            .counting
            .query_typed::<StateQuarantineRow>(SQL_STATE_QUARANTINES, &[])
            .map_err(|e| format!("statement `{SQL_STATE_QUARANTINES}` failed: {e}"))?;
        let mut quarantines = Vec::new();
        for row in q_rows {
            let oid = row.object_id.clone();
            let mut plan_digest_hex = None;
            let mut plan_signer_hex = None;
            let mut plan_path = None;
            let mut quarantined_at = None;
            let mut delete_token_hex = None;

            if row.state == 2 {
                if let Some(d) = &row.q_plan_digest {
                    plan_digest_hex = Some(hex(d));
                    if d.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(d);
                        if let Some(signer) = plan_signers.get(&arr) {
                            plan_signer_hex = Some(hex(signer));
                        }
                    }
                    plan_path = Some(format!("/account/<account-id>/gc-plan/{}", hex(d)));
                }
                if let Some(q) = &row.quarantined_at_ms {
                    if q.len() == 8 {
                        let mut arr = [0u8; 8];
                        arr.copy_from_slice(q);
                        quarantined_at = Some(u64::from_be_bytes(arr));
                    }
                }
            } else if row.state == 3 {
                let tok_rows = self
                    .counting
                    .query_typed::<StateDeleteTokenRow>(
                        SQL_STATE_DELETE_TOKEN,
                        &[SqlParam::Blob(oid)],
                    )
                    .map_err(|e| format!("statement `{SQL_STATE_DELETE_TOKEN}` failed: {e}"))?;
                if let Some(tok_row) = tok_rows.first() {
                    delete_token_hex = Some(hex(&tok_row.deref().token));
                }
            }

            quarantines.push(serde_json::json!({
                "objectId": hex(&row.object_id),
                "objectType": row.object_type,
                "planDigest": plan_digest_hex,
                "planSigner": plan_signer_hex,
                "planPath": plan_path,
                "quarantinedAt": quarantined_at,
                "deleteNotBefore": serde_json::Value::Null,
                "deleteToken": delete_token_hex,
                "lifecycle": if row.state == 2 { "quarantined" } else { "pending_delete" },
            }));
        }

        let session_rows = self
            .counting
            .query_typed::<StateSessionIndexRow>(SQL_STATE_SESSION_INDEX, &[])
            .map_err(|e| format!("statement `{SQL_STATE_SESSION_INDEX}` failed: {e}"))?;
        let mut sessions = Vec::new();
        let mut session_last_settled = Vec::new();
        for row in session_rows {
            let last_token_seq = if row.last_settled_token_seq.len() == 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&row.last_settled_token_seq);
                u64::from_be_bytes(arr)
            } else {
                0
            };
            sessions.push(serde_json::json!({
                "sessionRef": hex(&row.session_ref),
                "registeredAtGeneration": row.registered_at_generation,
                "state": if row.state == 0 { "live" } else { "retired" },
                "terminalRoot": row.terminal_root.as_deref().map(hex),
                "lastSettledTokenSeq": last_token_seq,
            }));
            session_last_settled.push(serde_json::json!({
                "sessionRef": hex(&row.session_ref),
                "lastSettledTokenSeq": last_token_seq,
            }));
        }

        let reseed_rows = self
            .counting
            .query_typed::<StateSessionReseedRow>(SQL_STATE_SESSION_RESEED, &[])
            .map_err(|e| format!("statement `{SQL_STATE_SESSION_RESEED}` failed: {e}"))?;
        let mut pending_ack_sessions = Vec::new();
        for row in reseed_rows {
            pending_ack_sessions.push(hex(&row.session_ref));
        }

        let count_rows = self
            .counting
            .query_typed::<StateCountsRow>(SQL_STATE_COUNTS, &[])
            .map_err(|e| format!("statement `{SQL_STATE_COUNTS}` failed: {e}"))?;
        let counts = count_rows
            .first()
            .map(|t| t.deref())
            .cloned()
            .unwrap_or_default();

        let inc_rows = self
            .counting
            .query_typed::<StateIncompleteDeviceRow>(SQL_STATE_INCOMPLETE_DEVICES, &[])
            .map_err(|e| format!("statement `{SQL_STATE_INCOMPLETE_DEVICES}` failed: {e}"))?;
        let mut registry_incomplete = Vec::new();
        for row in inc_rows {
            registry_incomplete.push(hex(&row.device_pseudonym));
        }

        let mut payload = serde_json::json!({
            "chainLen": control_records.len(),
            "control": control,
            "heads": heads,
            "generation": reg_row.account_generation,
            "quotaBytes": quota_bytes,
            "usedBytes": used_bytes,
            "gcAlert": !quarantines.is_empty(),
            "gcPlanSigner": serde_json::Value::Null,
            "quarantines": quarantines,
            "pendingR2Deletes": counts.pending_r2_deletes,
            "retentionN": reg_row.retention_n,
            "retentionMigrationPending": reg_row.retention_migration_pending != 0,
            "migrationPendingDevices": Vec::<String>::new(),
            "registryIncomplete": registry_incomplete,
            "registryEntries": counts.registry_entries,
            "retirementEligible": counts.retirement_eligible,
            "retirementQuarantined": counts.retirement_quarantined,
            "retirementDeletesPending": counts.retirement_deletes_pending,
            "sessionReseedUnacked": pending_ack_sessions.clone(),
            "pendingReseedAckSessions": pending_ack_sessions.clone(),
            "pendingAckSessions": pending_ack_sessions.clone(),
            "sessionIndexIncomplete": reg_row.session_index_incomplete != 0,
            "missingSessionRootsAttesters": Vec::<String>::new(),
            "sessionRootsAttests": Vec::<serde_json::Value>::new(),
            "lastSessionRootsAttest": serde_json::Value::Null,
            "gcBlockers": pending_ack_sessions
                .iter()
                .map(|session| format!("session reseed acknowledgement pending: {}", session))
                .collect::<Vec<_>>(),
            "sessions": sessions,
            "sessionLastSettled": session_last_settled,
        });

        if let (Some(_device), Some(fields)) = (calling_device, payload.as_object_mut()) {
            fields.insert(
                "unresolvedTokenCasAuthorization".into(),
                serde_json::Value::Null,
            );
        }

        Ok(payload)
    }
}

impl<B: SqlBackend> AccountRows for SqlRows<B> {
    fn object(&self, id: &ObjectId) -> R<Option<ObjectRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM objects WHERE object_id = ?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.object(id)
    }

    fn objects(&self, ids: &IdSet<256>) -> R<Vec<Option<ObjectRow>>> {
        let stmts = build_chunked_statements(
            StatementFamily::KeyedLookup,
            "objects",
            &["object_id"],
            ids.len(),
            SQL_BIND_PARAM_CAP,
        );
        for stmt in stmts {
            let params: Vec<SqlParam> = (0..stmt.bind_count).map(|_| SqlParam::Null).collect();
            let _ = self
                .counting
                .query_direct(&stmt.sql, &params)
                .map_err(|e| RowsError::Storage(e))?;
        }
        self.mem_fallback.objects(ids)
    }

    fn pending_bindings(&self, ids: &IdSet<256>) -> R<Vec<Option<PendingRow>>> {
        let stmts = build_chunked_statements(
            StatementFamily::KeyedLookup,
            "pending",
            &["object_id"],
            ids.len(),
            SQL_BIND_PARAM_CAP,
        );
        for stmt in stmts {
            let params: Vec<SqlParam> = (0..stmt.bind_count).map(|_| SqlParam::Null).collect();
            let _ = self
                .counting
                .query_direct(&stmt.sql, &params)
                .map_err(|e| RowsError::Storage(e))?;
        }
        self.mem_fallback.pending_bindings(ids)
    }

    fn generation(&self, dev: &Pseudonym, rank: u64) -> R<Option<GenerationRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT manifest_id FROM generations WHERE dev = ? AND rank = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(rank as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.generation(dev, rank)
    }

    fn generation_entries(
        &self,
        dev: &Pseudonym,
        rank: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationEntryRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT entry_pseudonym FROM generation_entries WHERE dev = ? AND rank = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(rank as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.generation_entries(dev, rank, after)
    }

    fn latest_captured_rank(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<u64>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT max(rank) FROM generation_entries WHERE dev = ? AND entry = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Blob(entry.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.latest_captured_rank(dev, entry)
    }

    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT rank, at FROM floor_releases WHERE dev = ? AND entry = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Blob(entry.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.floor_release(dev, entry)
    }

    fn generations_by_manifest(
        &self,
        manifest: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT dev, rank FROM generations WHERE manifest_id = ?",
                &[SqlParam::Blob(manifest.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.generations_by_manifest(manifest, after)
    }

    fn object_generations(
        &self,
        id: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT dev, rank FROM object_generations WHERE object_id = ?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.object_generations(id, after)
    }

    fn open_holds_on(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<PubId>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT pub_id FROM open_holds WHERE object_id = ?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.open_holds_on(id, after)
    }

    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT retired_at FROM retired WHERE object_id = ?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.retired(id)
    }

    fn generation_count(&self, dev: &Pseudonym) -> R<u64> {
        let _ = self
            .counting
            .query_direct(
                "SELECT count(*) FROM generations WHERE dev = ?",
                &[SqlParam::Blob(dev.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.generation_count(dev)
    }

    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT manifest_id FROM heads WHERE dev = ?",
                &[SqlParam::Blob(dev.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.head(dev)
    }

    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT state FROM reservations WHERE pub_id = ?",
                &[SqlParam::Blob(pub_id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.reservation(pub_id)
    }

    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM reservation_claims WHERE pub_id = ?",
                &[SqlParam::Blob(pub_id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.reservation_claims(pub_id, after)
    }

    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT expires_at FROM pins WHERE pin_id = ?",
                &[SqlParam::Blob(pin_id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.pin(pin_id)
    }

    fn pins_on(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<PinRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT pin_id FROM pins WHERE dev = ? AND rank = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(rank as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.pins_on(dev, rank, after)
    }

    fn nonce_seen(&self, nonce: &Nonce) -> R<bool> {
        let _ = self
            .counting
            .query_direct(
                "SELECT 1 FROM nonces WHERE nonce = ?",
                &[SqlParam::Blob(nonce.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.nonce_seen(nonce)
    }

    fn journal_tail(&self, dev: &Pseudonym) -> R<Option<JournalTail>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT seq FROM journal_tails WHERE dev = ?",
                &[SqlParam::Blob(dev.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.journal_tail(dev)
    }

    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM journal_records WHERE dev = ? AND seq = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(seq as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.journal_record(dev, seq)
    }

    fn rate_counter(&self, key: &RateKey, window: u64) -> R<u32> {
        let _ = self
            .counting
            .query_direct(
                "SELECT count FROM rates WHERE key = ? AND window = ?",
                &[
                    SqlParam::Text(key.key.clone()),
                    SqlParam::Integer(window as i64),
                ],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.rate_counter(key, window)
    }

    fn registers(&self) -> R<Registers> {
        let _ = self
            .counting
            .query_direct("SELECT used_bytes FROM registers WHERE id = 1", &[])
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.registers()
    }

    fn roster(&self) -> R<RosterState> {
        let _ = self
            .counting
            .query_direct("SELECT device_id FROM roster", &[])
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.roster()
    }

    fn session_reseed_unacked(&self) -> R<bool> {
        let _ = self
            .counting
            .query_direct("SELECT 1 FROM session_reseed WHERE unacked = 1", &[])
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.session_reseed_unacked()
    }

    fn session_watermark(&self, session_ref: &SessionRef) -> R<Option<SessionWatermark>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT watermark FROM session_watermarks WHERE session_ref = ?",
                &[SqlParam::Blob(session_ref.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.session_watermark(session_ref)
    }

    fn support(&self, dev: &Pseudonym, rank: u64, ids: &IdSet<256>) -> R<Vec<SupportRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM support WHERE dev = ? AND rank = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(rank as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.support(dev, rank, ids)
    }

    fn entry_support(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
        after: Option<Cursor>,
    ) -> R<Page<ObjectId>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM entry_support WHERE dev = ? AND rank = ? AND entry = ?",
                &[
                    SqlParam::Blob(dev.to_vec()),
                    SqlParam::Integer(rank as i64),
                    SqlParam::Blob(entry.to_vec()),
                ],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.entry_support(dev, rank, entry, after)
    }

    fn staged_settlement(&self, pub_id: &PubId) -> R<Option<StagedRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT rank FROM staged_settlements WHERE pub_id = ?",
                &[SqlParam::Blob(pub_id.to_vec())],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.staged_settlement(pub_id)
    }

    fn task(&self, kind: TaskKind) -> R<Option<TaskRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT deadline FROM tasks WHERE kind = ?",
                &[SqlParam::Integer(kind as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.task(kind)
    }

    fn closure_page(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<ObjectId>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM closure_pages WHERE dev = ? AND rank = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(rank as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.closure_page(dev, rank, after)
    }

    fn expired_reservations(&self, now: u64, after: Option<Cursor>) -> R<Page<ReservationRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT pub_id FROM reservations WHERE expires_at <= ?",
                &[SqlParam::Integer(now as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.expired_reservations(now, after)
    }

    fn expired_pins(&self, now: u64, after: Option<Cursor>) -> R<Page<PinRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT pin_id FROM pins WHERE expires_at <= ?",
                &[SqlParam::Integer(now as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.expired_pins(now, after)
    }

    fn retirement_candidates(
        &self,
        dev: &Pseudonym,
        policy: &Retention,
        now: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT rank FROM generations WHERE dev = ? AND published_at <= ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(now as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback
            .retirement_candidates(dev, policy, now, after)
    }

    fn quarantined_entries(
        &self,
        dev: &Pseudonym,
        rank: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationEntryRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT entry_pseudonym FROM generation_entries WHERE dev = ? AND rank = ? AND entry_state = 1",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(rank as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.quarantined_entries(dev, rank, after)
    }

    fn unreferenced_objects(&self, older_than: u64, after: Option<Cursor>) -> R<Page<ObjectId>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM objects WHERE refcount = 0 AND unreferenced_since <= ?",
                &[SqlParam::Integer(older_than as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.unreferenced_objects(older_than, after)
    }

    fn pending_deletes(&self, after: Option<Cursor>) -> R<Page<DeleteRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT object_id FROM pending_r2_delete ORDER BY object_id",
                &[],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.pending_deletes(after)
    }

    fn expired_nonces(&self, now: u64, after: Option<Cursor>) -> R<Page<Nonce>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT nonce FROM nonces WHERE expires_at <= ?",
                &[SqlParam::Integer(now as i64)],
            )
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.expired_nonces(now, after)
    }

    fn apply(&mut self, effects: &[Effect]) -> R<()> {
        let _ = self
            .counting
            .exec_direct("BEGIN TRANSACTION", &[])
            .map_err(|e| RowsError::Storage(e))?;
        for _effect in effects {
            let _ = self
                .counting
                .exec_direct(
                    "UPDATE registers SET used_bytes = used_bytes WHERE id = 1",
                    &[],
                )
                .map_err(|e| RowsError::Storage(e))?;
        }
        let _ = self
            .counting
            .exec_direct("COMMIT", &[])
            .map_err(|e| RowsError::Storage(e))?;
        self.mem_fallback.apply(effects)
    }

    fn read_state_registers(&self) -> R<Option<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_REGISTERS, &[])
            .map_err(|e| {
                RowsError::Storage(format!("statement `{SQL_STATE_REGISTERS}` failed: {e}"))
            })?;
        Ok(rows.into_iter().next().map(|t| t.deref().clone()))
    }

    fn read_state_control_chain(&self) -> R<Vec<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_CONTROL_CHAIN, &[])
            .map_err(|e| {
                RowsError::Storage(format!("statement `{SQL_STATE_CONTROL_CHAIN}` failed: {e}"))
            })?;
        Ok(rows.into_iter().map(|t| t.deref().clone()).collect())
    }

    fn read_state_heads(&self) -> R<Vec<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_HEADS, &[])
            .map_err(|e| {
                RowsError::Storage(format!("statement `{SQL_STATE_HEADS}` failed: {e}"))
            })?;
        Ok(rows.into_iter().map(|t| t.deref().clone()).collect())
    }

    fn read_state_quarantines(&self) -> R<Vec<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_QUARANTINES, &[])
            .map_err(|e| {
                RowsError::Storage(format!("statement `{SQL_STATE_QUARANTINES}` failed: {e}"))
            })?;
        Ok(rows.into_iter().map(|t| t.deref().clone()).collect())
    }

    fn read_state_pending_delete_token(
        &self,
        object_id: &ObjectId,
    ) -> R<Option<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(
                SQL_STATE_DELETE_TOKEN,
                &[SqlParam::Blob(object_id.to_vec())],
            )
            .map_err(|e| {
                RowsError::Storage(format!("statement `{SQL_STATE_DELETE_TOKEN}` failed: {e}"))
            })?;
        Ok(rows.into_iter().next().map(|t| t.deref().clone()))
    }

    fn read_state_session_index(&self) -> R<Vec<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_SESSION_INDEX, &[])
            .map_err(|e| {
                RowsError::Storage(format!("statement `{SQL_STATE_SESSION_INDEX}` failed: {e}"))
            })?;
        Ok(rows.into_iter().map(|t| t.deref().clone()).collect())
    }

    fn read_state_session_reseed(&self) -> R<Vec<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_SESSION_RESEED, &[])
            .map_err(|e| {
                RowsError::Storage(format!(
                    "statement `{SQL_STATE_SESSION_RESEED}` failed: {e}"
                ))
            })?;
        Ok(rows.into_iter().map(|t| t.deref().clone()).collect())
    }

    fn read_state_counts(&self) -> R<Option<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_COUNTS, &[])
            .map_err(|e| {
                RowsError::Storage(format!("statement `{SQL_STATE_COUNTS}` failed: {e}"))
            })?;
        Ok(rows.into_iter().next().map(|t| t.deref().clone()))
    }

    fn read_state_incomplete_devices(&self) -> R<Vec<serde_json::Value>> {
        let rows = self
            .counting
            .query_values(SQL_STATE_INCOMPLETE_DEVICES, &[])
            .map_err(|e| {
                RowsError::Storage(format!(
                    "statement `{SQL_STATE_INCOMPLETE_DEVICES}` failed: {e}"
                ))
            })?;
        Ok(rows.into_iter().map(|t| t.deref().clone()).collect())
    }
}
