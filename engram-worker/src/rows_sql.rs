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

impl<B: SqlBackend> crate::sql_state::StateReadSql for CountingSql<B> {
    fn rows<T: serde::de::DeserializeOwned>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> worker::Result<Vec<T>> {
        self.query_typed(sql, params)
            .map(|rows| rows.into_iter().map(Tracked::into_inner).collect())
            .map_err(|error| worker::Error::RustError(format!("statement `{sql}` failed: {error}")))
    }
}

pub const PUBLISH_BATCH_CAP: usize = 256;
pub const PUBLISH_RESERVE_ROWS_READ_MAX: u64 = 3;
pub const PUBLISH_RESERVE_ROWS_WRITTEN_MAX: u64 = 2;
pub const PUBLISH_CLAIM_ROWS_READ_MAX: u64 = 3 + (PUBLISH_BATCH_CAP as u64 * 3);
pub const PUBLISH_CLAIM_ROWS_WRITTEN_MAX: u64 = 1 + (PUBLISH_BATCH_CAP as u64 * 3);
pub const PUBLISH_HEAD_ROWS_READ_MAX: u64 = 3 + (PUBLISH_BATCH_CAP as u64 * 2);
pub const PUBLISH_HEAD_ROWS_WRITTEN_MAX: u64 = 8 + (PUBLISH_BATCH_CAP as u64 * 2);
pub const PUBLISH_JOURNAL_ROWS_READ_MAX: u64 = 3;
pub const PUBLISH_JOURNAL_ROWS_WRITTEN_MAX: u64 = 1;
pub const PUBLISH_RESIDUAL_ROWS: u64 = 0;

pub use engram_core::client_ops::{PublishClaim, PublishEnvelope, PublishRequest};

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
    },
    HeadCasBegun,
    HeadCasPageReady,
    HeadCasCommitted,
    JournalAppended,
}

fn publish_conflict(message: impl Into<String>) -> RowsError {
    RowsError::Conflict(message.into())
}

fn publish_invalid(message: impl Into<String>) -> RowsError {
    RowsError::InvalidInput(message.into())
}

pub fn process_publish<S: AccountRows>(
    rows: &mut S,
    request: PublishRequest,
    now: u64,
) -> R<PublishReply> {
    match request {
        PublishRequest::Reserve {
            pub_id,
            bytes,
            expires_at,
        } => {
            if expires_at <= now {
                return Err(publish_invalid("reservation expiry must be in the future"));
            }
            if let Some(existing) = rows.reservation(&pub_id)? {
                return if existing.bytes == bytes && existing.expires_at == expires_at {
                    Ok(PublishReply::Reserved)
                } else {
                    Err(publish_conflict("pub_id_bound_differently"))
                };
            }
            let mut registers = rows.registers()?;
            if registers.quota_bytes == 0 {
                registers.quota_bytes = 10 << 30;
            }
            let projected = registers
                .used_bytes
                .checked_add(bytes)
                .ok_or_else(|| publish_invalid("quota accounting overflow"))?;
            if projected > registers.quota_bytes {
                return Err(publish_conflict("quota_exceeded"));
            }
            registers.used_bytes = projected;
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
            ])?;
            Ok(PublishReply::Reserved)
        }
        PublishRequest::ClaimBatch { pub_id, claims } => {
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
            let mut effects = Vec::new();
            let mut classifications = Vec::with_capacity(claims.len());
            let mut claimed_bytes = 0u64;
            for ((claim, object), existing_pending) in claims.iter().zip(objects).zip(pending) {
                if !engram_core::cloud::gateway::is_publication_object_type(claim.object_type) {
                    return Err(publish_invalid("not a publication object type"));
                }
                if rows.retired(&claim.object_id)?.is_some() {
                    return Err(publish_conflict("retired_id"));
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
                    return Err(publish_conflict("delete_pending_reuse"));
                }
                if object.is_some() || existing_pending.is_some() {
                    return Err(publish_conflict("object_id_bound_differently"));
                }
                claimed_bytes = claimed_bytes
                    .checked_add(claim.wire_len)
                    .ok_or_else(|| publish_invalid("claim byte total overflow"))?;
                let pending_row = PendingRow {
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
            rows.apply(&effects)?;
            Ok(PublishReply::Claimed { classifications })
        }
        PublishRequest::HeadCasBegin {
            pub_id,
            device,
            rank,
            manifest_id,
            expected_manifest_id,
            head_hash: _,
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
            rows.apply(&[
                Effect::SetStagedSettlement(StagedRow {
                    pub_id,
                    rank,
                    manifest_id,
                    staged_at: now,
                }),
                Effect::SetTask(TaskRow {
                    kind: TaskKind::HeadCas,
                    cursor: None,
                    deadline: reservation.expires_at,
                }),
            ])?;
            Ok(PublishReply::HeadCasBegun)
        }
        PublishRequest::HeadCasPage { pub_id, object_ids } => {
            if object_ids.is_empty() || object_ids.len() > PUBLISH_BATCH_CAP {
                return Err(publish_invalid("head page must contain 1..=256 objects"));
            }
            let staged = rows
                .staged_settlement(&pub_id)?
                .ok_or_else(|| publish_conflict("head_cas_not_begun"))?;
            let ids = IdSet::<PUBLISH_BATCH_CAP>::new(object_ids)?;
            let objects = rows.objects(&ids)?;
            let pending = rows.pending_bindings(&ids)?;
            let mut effects = Vec::new();
            for ((object_id, object), pending) in ids.iter().zip(objects).zip(pending) {
                let object = object.ok_or_else(|| publish_conflict("upload_unverified"))?;
                let is_manifest = *object_id == staged.manifest_id
                    && object.object_type == engram_core::envelope::ObjectType::Manifest as u8;
                if !is_manifest
                    && !engram_core::cloud::gateway::is_closure_member_type(object.object_type)
                {
                    return Err(publish_invalid("not a closure-member type"));
                }
                if object.state != ObjectState::Claimed && object.state != ObjectState::Live {
                    return Err(publish_conflict("upload_unverified"));
                }
                if object.state == ObjectState::Claimed {
                    if pending
                        .as_ref()
                        .is_none_or(|binding| binding.pub_id != pub_id)
                    {
                        return Err(publish_conflict("upload_unverified"));
                    }
                    effects.push(Effect::UpdateObjectState {
                        id: *object_id,
                        state: ObjectState::Live,
                    });
                }
            }
            rows.apply(&effects)?;
            Ok(PublishReply::HeadCasPageReady)
        }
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
            if staged.rank != rank || staged.manifest_id != manifest_id {
                return Err(publish_conflict("head_cas_staging_mismatch"));
            }
            let reservation = rows
                .reservation(&pub_id)?
                .ok_or_else(|| publish_conflict("reservation_missing"))?;
            if reservation.state != ReservationState::Open || reservation.expires_at <= now {
                return Err(publish_conflict("reservation_expired"));
            }
            let mut cursor = None;
            loop {
                let page = rows.reservation_claims(&pub_id, cursor)?;
                for claim in &page.rows {
                    let object = rows
                        .object(&claim.object_id)?
                        .ok_or_else(|| publish_conflict("upload_unverified"))?;
                    if object.state != ObjectState::Live {
                        return Err(publish_conflict("upload_unverified"));
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
            let mut registers = rows.registers()?;
            registers.used_bytes = registers
                .used_bytes
                .checked_sub(reservation.unspent_allotment)
                .ok_or_else(|| publish_invalid("quota accounting underflow"))?;
            registers.current_rank = registers.current_rank.max(rank);
            let claims = rows.reservation_claims(&pub_id, None)?;
            let mut effects = claims
                .rows
                .iter()
                .map(|claim| Effect::RemovePending(claim.object_id))
                .collect::<Vec<_>>();
            effects.extend([
                Effect::UpdateReservation {
                    pub_id,
                    state: ReservationState::Committed,
                    unspent: 0,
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
                Effect::UpdateRegisters(registers),
            ]);
            rows.apply(&effects)?;
            Ok(PublishReply::HeadCasCommitted)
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
                    Ok(PublishReply::JournalAppended)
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
            Ok(PublishReply::JournalAppended)
        }
    }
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
}

#[derive(Debug, Clone, Deserialize)]
struct V2PendingSqlRow {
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
struct V2ReservationSqlRow {
    #[serde(with = "serde_bytes")]
    pub_id: Vec<u8>,
    state: i64,
    bytes: i64,
    unspent_allotment: i64,
    created_at: i64,
    expires_at: i64,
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
    rank: i64,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    staged_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2TaskSqlRow {
    kind: i64,
    cursor: Option<String>,
    deadline: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct V2RegistersSqlRow {
    used_bytes: i64,
    quota_bytes: i64,
    current_rank: i64,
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
        TaskKind::HeadCas => 0,
        TaskKind::Retirement => 1,
        TaskKind::Rescue => 2,
        TaskKind::Reattest => 3,
        TaskKind::Deletion => 4,
        TaskKind::ExpirySweep => 5,
    }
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

    pub fn prepare_publish_schema(&self) -> R<()> {
        self.ensure_publish_schema()
    }

    fn ensure_publish_schema(&self) -> R<()> {
        const SCHEMA: &[&str] = &[
            "CREATE TABLE IF NOT EXISTS v2_objects (object_id BLOB PRIMARY KEY, object_type INTEGER NOT NULL, state INTEGER NOT NULL, wire_len INTEGER NOT NULL, wire_b3 BLOB NOT NULL, upload_seq INTEGER NOT NULL, refcount INTEGER NOT NULL, unreferenced_since INTEGER)",
            "CREATE TABLE IF NOT EXISTS v2_pending (object_id BLOB PRIMARY KEY, pub_id BLOB NOT NULL, object_type INTEGER NOT NULL, wire_len INTEGER NOT NULL, wire_b3 BLOB NOT NULL, state INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_pending_pub_id ON v2_pending(pub_id, object_id)",
            "CREATE TABLE IF NOT EXISTS v2_reservation_holds (pub_id BLOB NOT NULL, object_id BLOB NOT NULL, kind INTEGER NOT NULL, PRIMARY KEY(pub_id, object_id))",
            "CREATE TABLE IF NOT EXISTS v2_retired (object_id BLOB PRIMARY KEY, retired_at INTEGER NOT NULL)",
            "CREATE INDEX IF NOT EXISTS v2_holds_object_id ON v2_reservation_holds(object_id, pub_id)",
            "CREATE TABLE IF NOT EXISTS v2_reservations (pub_id BLOB PRIMARY KEY, state INTEGER NOT NULL, bytes INTEGER NOT NULL, unspent_allotment INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_heads (device BLOB PRIMARY KEY, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, head_hash BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_journal (device BLOB NOT NULL, seq INTEGER NOT NULL, object_id BLOB NOT NULL, kind INTEGER NOT NULL, body_hash BLOB NOT NULL, PRIMARY KEY(device, seq))",
            "CREATE TABLE IF NOT EXISTS v2_staged_settlements (pub_id BLOB PRIMARY KEY, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, staged_at INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_tasks (kind INTEGER PRIMARY KEY, cursor TEXT, deadline INTEGER NOT NULL)",
            "CREATE TABLE IF NOT EXISTS v2_registers (id INTEGER PRIMARY KEY CHECK(id = 1), used_bytes INTEGER NOT NULL, quota_bytes INTEGER NOT NULL, current_rank INTEGER NOT NULL)",
        ];
        for statement in SCHEMA {
            self.counting
                .exec_direct(statement, &[])
                .map_err(RowsError::Storage)?;
        }
        Ok(())
    }

    fn apply_publish_effect(&self, effect: &Effect) -> R<()> {
        let (sql, params) = match effect {
            Effect::InsertObject(row) => (
                "INSERT OR REPLACE INTO v2_objects (object_id, object_type, state, wire_len, wire_b3, upload_seq, refcount, unreferenced_since) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                vec![
                    SqlParam::Blob(row.object_id.to_vec()),
                    SqlParam::Integer(row.object_type as i64),
                    SqlParam::Integer(object_state_code(row.state)),
                    SqlParam::Integer(row.wire_len as i64),
                    SqlParam::Blob(row.wire_b3.to_vec()),
                    SqlParam::Integer(row.upload_seq as i64),
                    SqlParam::Integer(row.refcount as i64),
                    row.unreferenced_since.map_or(SqlParam::Null, |value| SqlParam::Integer(value as i64)),
                ],
            ),
            Effect::InsertPending(row) => (
                "INSERT OR REPLACE INTO v2_pending (pub_id, object_id, object_type, wire_len, wire_b3, state) VALUES (?, ?, ?, ?, ?, ?)",
                vec![
                    SqlParam::Blob(row.pub_id.to_vec()),
                    SqlParam::Blob(row.object_id.to_vec()),
                    SqlParam::Integer(row.object_type as i64),
                    SqlParam::Integer(row.wire_len as i64),
                    SqlParam::Blob(row.wire_b3.to_vec()),
                    SqlParam::Integer(object_state_code(row.state)),
                ],
            ),
            Effect::RemovePending(object_id) => (
                "DELETE FROM v2_pending WHERE object_id = ?",
                vec![SqlParam::Blob(object_id.to_vec())],
            ),
            Effect::InsertReservationHold(hold) => (
                "INSERT OR REPLACE INTO v2_reservation_holds (pub_id, object_id, kind) VALUES (?, ?, ?)",
                vec![
                    SqlParam::Blob(hold.pub_id.to_vec()),
                    SqlParam::Blob(hold.object_id.to_vec()),
                    SqlParam::Integer(hold_kind_code(hold.kind)),
                ],
            ),
            Effect::RemoveReservationHolds(pub_id) => (
                "DELETE FROM v2_reservation_holds WHERE pub_id = ?",
                vec![SqlParam::Blob(pub_id.to_vec())],
            ),
            Effect::UpdateObjectState { id, state } => (
                "UPDATE v2_objects SET state = ? WHERE object_id = ?",
                vec![
                    SqlParam::Integer(object_state_code(*state)),
                    SqlParam::Blob(id.to_vec()),
                ],
            ),
            Effect::UpdateObjectRefcount { id, delta } => (
                "UPDATE v2_objects SET refcount = max(0, refcount + ?) WHERE object_id = ?",
                vec![SqlParam::Integer(*delta), SqlParam::Blob(id.to_vec())],
            ),
            Effect::InsertReservation(row) => (
                "INSERT OR REPLACE INTO v2_reservations (pub_id, state, bytes, unspent_allotment, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
                vec![
                    SqlParam::Blob(row.pub_id.to_vec()),
                    SqlParam::Integer(reservation_state_code(row.state)),
                    SqlParam::Integer(row.bytes as i64),
                    SqlParam::Integer(row.unspent_allotment as i64),
                    SqlParam::Integer(row.created_at as i64),
                    SqlParam::Integer(row.expires_at as i64),
                ],
            ),
            Effect::UpdateReservation {
                pub_id,
                state,
                unspent,
            } => (
                "UPDATE v2_reservations SET state = ?, unspent_allotment = ? WHERE pub_id = ?",
                vec![
                    SqlParam::Integer(reservation_state_code(*state)),
                    SqlParam::Integer(*unspent as i64),
                    SqlParam::Blob(pub_id.to_vec()),
                ],
            ),
            Effect::UpsertHead(row) => (
                "INSERT OR REPLACE INTO v2_heads (device, rank, manifest_id, head_hash) VALUES (?, ?, ?, ?)",
                vec![
                    SqlParam::Blob(row.device.to_vec()),
                    SqlParam::Integer(row.rank as i64),
                    SqlParam::Blob(row.manifest_id.to_vec()),
                    SqlParam::Blob(row.head_hash.to_vec()),
                ],
            ),
            Effect::InsertJournal(row) => (
                "INSERT OR REPLACE INTO v2_journal (device, seq, object_id, kind, body_hash) VALUES (?, ?, ?, ?, ?)",
                vec![
                    SqlParam::Blob(row.device.to_vec()),
                    SqlParam::Integer(row.seq as i64),
                    SqlParam::Blob(row.object_id.to_vec()),
                    SqlParam::Integer(row.kind as i64),
                    SqlParam::Blob(row.body_hash.to_vec()),
                ],
            ),
            Effect::SetStagedSettlement(row) => (
                "INSERT OR REPLACE INTO v2_staged_settlements (pub_id, rank, manifest_id, staged_at) VALUES (?, ?, ?, ?)",
                vec![
                    SqlParam::Blob(row.pub_id.to_vec()),
                    SqlParam::Integer(row.rank as i64),
                    SqlParam::Blob(row.manifest_id.to_vec()),
                    SqlParam::Integer(row.staged_at as i64),
                ],
            ),
            Effect::ClearStagedSettlement(pub_id) => (
                "DELETE FROM v2_staged_settlements WHERE pub_id = ?",
                vec![SqlParam::Blob(pub_id.to_vec())],
            ),
            Effect::UpdateRegisters(row) => (
                "INSERT OR REPLACE INTO v2_registers (id, used_bytes, quota_bytes, current_rank) VALUES (1, ?, ?, ?)",
                vec![
                    SqlParam::Integer(row.used_bytes as i64),
                    SqlParam::Integer(row.quota_bytes as i64),
                    SqlParam::Integer(row.current_rank as i64),
                ],
            ),
            Effect::SetTask(row) => (
                "INSERT OR REPLACE INTO v2_tasks (kind, cursor, deadline) VALUES (?, ?, ?)",
                vec![
                    SqlParam::Integer(task_kind_code(row.kind)),
                    row.cursor.clone().map_or(SqlParam::Null, SqlParam::Text),
                    SqlParam::Integer(row.deadline as i64),
                ],
            ),
            Effect::ClearTask(kind) => (
                "DELETE FROM v2_tasks WHERE kind = ?",
                vec![SqlParam::Integer(task_kind_code(*kind))],
            ),
            _ => (
                "UPDATE v2_registers SET used_bytes = used_bytes WHERE id = 1",
                Vec::new(),
            ),
        };
        self.counting
            .exec_direct(sql, &params)
            .map(|_| ())
            .map_err(RowsError::Storage)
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
        let rows = self
            .counting
            .query_typed::<V2ObjectSqlRow>(
                "SELECT object_id, object_type, state, wire_len, wire_b3, upload_seq, refcount, unreferenced_since FROM v2_objects WHERE object_id = ?",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(ObjectRow {
                object_id: fixed(row.object_id.clone(), "object_id")?,
                object_type: row.object_type as u8,
                state: object_state(row.state)?,
                wire_len: row.wire_len as u64,
                wire_b3: fixed(row.wire_b3.clone(), "wire_b3")?,
                upload_seq: row.upload_seq as u64,
                refcount: row.refcount as u64,
                unreferenced_since: row.unreferenced_since.map(|value| value as u64),
            }));
        }
        self.mem_fallback.object(id)
    }

    fn objects(&self, ids: &IdSet<256>) -> R<Vec<Option<ObjectRow>>> {
        ids.iter().map(|id| self.object(id)).collect()
    }

    fn pending_bindings(&self, ids: &IdSet<256>) -> R<Vec<Option<PendingRow>>> {
        ids.iter()
            .map(|id| {
                let rows = self
                    .counting
                    .query_typed::<V2PendingSqlRow>(
                        "SELECT pub_id, object_id, object_type, wire_len, wire_b3, state FROM v2_pending WHERE object_id = ?",
                        &[SqlParam::Blob(id.to_vec())],
                    )
                    .map_err(RowsError::Storage)?;
                if let Some(row) = rows.first() {
                    let row = row.deref();
                    Ok(Some(PendingRow {
                        pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                        object_id: fixed(row.object_id.clone(), "object_id")?,
                        object_type: row.object_type as u8,
                        wire_len: row.wire_len as u64,
                        wire_b3: fixed(row.wire_b3.clone(), "wire_b3")?,
                        state: object_state(row.state)?,
                    }))
                } else {
                    Ok(self.mem_fallback.pending_rows.get(id).cloned())
                }
            })
            .collect()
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
        let rows = self
            .counting
            .query_typed::<V2HoldSqlRow>(
                "SELECT pub_id FROM v2_reservation_holds WHERE object_id = ? ORDER BY pub_id LIMIT 256",
                &[SqlParam::Blob(id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if rows.is_empty() {
            return self.mem_fallback.open_holds_on(id, after);
        }
        Page::new(
            rows.into_iter()
                .map(|row| fixed(row.pub_id.clone(), "pub_id"))
                .collect::<R<Vec<_>>>()?,
            None,
        )
    }

    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>> {
        let _ = self
            .counting
            .query_direct(
                "SELECT retired_at FROM v2_retired WHERE object_id = ?",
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
        self.mem_fallback.head(dev)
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
            return Ok(Some(ReservationRow {
                pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                state: reservation_state(row.state)?,
                bytes: row.bytes as u64,
                unspent_allotment: row.unspent_allotment as u64,
                created_at: row.created_at as u64,
                expires_at: row.expires_at as u64,
            }));
        }
        self.mem_fallback.reservation(pub_id)
    }

    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>> {
        let rows = self
            .counting
            .query_typed::<V2PendingSqlRow>(
                "SELECT pub_id, object_id, object_type, wire_len, wire_b3, state FROM v2_pending WHERE pub_id = ? ORDER BY object_id LIMIT 256",
                &[SqlParam::Blob(pub_id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if rows.is_empty() {
            return self.mem_fallback.reservation_claims(pub_id, after);
        }
        let decoded = rows
            .into_iter()
            .map(|row| {
                Ok(PendingRow {
                    pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                    object_id: fixed(row.object_id.clone(), "object_id")?,
                    object_type: row.object_type as u8,
                    wire_len: row.wire_len as u64,
                    wire_b3: fixed(row.wire_b3.clone(), "wire_b3")?,
                    state: object_state(row.state)?,
                })
            })
            .collect::<R<Vec<_>>>()?;
        Page::new(decoded, None)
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
        self.mem_fallback.journal_tail(dev)
    }

    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>> {
        let rows = self
            .counting
            .query_typed::<V2JournalSqlRow>(
                "SELECT seq, device, object_id, kind, body_hash FROM v2_journal WHERE device = ? AND seq = ?",
                &[SqlParam::Blob(dev.to_vec()), SqlParam::Integer(seq as i64)],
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
        let rows = self
            .counting
            .query_typed::<V2RegistersSqlRow>(
                "SELECT used_bytes, quota_bytes, current_rank FROM v2_registers WHERE id = 1",
                &[],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Registers {
                used_bytes: row.used_bytes as u64,
                quota_bytes: row.quota_bytes as u64,
                current_rank: row.current_rank as u64,
            });
        }
        self.mem_fallback.registers()
    }

    fn control_head(&self) -> R<[u8; 32]> {
        let rows = self
            .counting
            .query_typed::<ControlHeadSqlRow>(
                "SELECT control_head FROM mint_roster_meta WHERE id = 1",
                &[],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            return fixed(row.control_head.clone(), "control_head");
        }
        self.mem_fallback.control_head()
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
        let rows = self
            .counting
            .query_typed::<V2StagedSqlRow>(
                "SELECT pub_id, rank, manifest_id, staged_at FROM v2_staged_settlements WHERE pub_id = ?",
                &[SqlParam::Blob(pub_id.to_vec())],
            )
            .map_err(RowsError::Storage)?;
        if let Some(row) = rows.first() {
            let row = row.deref();
            return Ok(Some(StagedRow {
                pub_id: fixed(row.pub_id.clone(), "pub_id")?,
                rank: row.rank as u64,
                manifest_id: fixed(row.manifest_id.clone(), "manifest_id")?,
                staged_at: row.staged_at as u64,
            }));
        }
        self.mem_fallback.staged_settlement(pub_id)
    }

    fn task(&self, kind: TaskKind) -> R<Option<TaskRow>> {
        let rows = self
            .counting
            .query_typed::<V2TaskSqlRow>(
                "SELECT kind, cursor, deadline FROM v2_tasks WHERE kind = ?",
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
        self.ensure_publish_schema()?;
        // Durable Object SQL synchronously coalesces writes made before the
        // response output gate. Explicit transaction statements are rejected
        // by the runtime, so validate the whole batch before issuing writes.
        let mut validated = self.mem_fallback.clone();
        validated.apply(effects)?;
        effects
            .iter()
            .try_for_each(|effect| self.apply_publish_effect(effect))?;
        self.mem_fallback = validated;
        Ok(())
    }
}
