//! Row authority for the session Durable Object.

use crate::account_do::rows_sql::{SqlBackend, SqlParam};
use engram_core::cloud::gateway::SESSION_ATTEST_DEVICE_CAP;
use engram_core::cloud::token::MAX_PROTECTED_UNION;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

// Session-local v2 rows are the source of truth for session routing; account
// records are updated only by SessionClaimBatch in the account Durable Object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLeaseRow {
    pub acquire_id: [u8; 16],
    pub holder: [u8; 16],
    pub term: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokenHeadRow {
    pub object_id: [u8; 16],
    pub seq: u64,
    pub blob_b3: [u8; 32],
    pub header_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRootsRow {
    pub device: [u8; 16],
    pub roots: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOutboxRow {
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEffect {
    SetLease(Option<SessionLeaseRow>),
    SetTokenHead(SessionTokenHeadRow),
    SetRoots(SessionRootsRow),
    SetOutbox(SessionOutboxRow),
    RemoveOutbox(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRowsError {
    NotFound(&'static str),
    Conflict(&'static str),
    Storage(String),
}

impl std::fmt::Display for SessionRowsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(code) => write!(formatter, "not found: {code}"),
            Self::Conflict(code) => write!(formatter, "conflict: {code}"),
            Self::Storage(message) => write!(formatter, "storage error: {message}"),
        }
    }
}

impl std::error::Error for SessionRowsError {}

#[allow(dead_code)]
pub trait SessionRows {
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError>;
    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError>;
    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError>;
    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError>;
    /// Number of devices that have a stored root set. Bounded by
    /// `SESSION_ATTEST_DEVICE_CAP`, which `SessionRootsAttest` enforces.
    fn attested_device_count(&self) -> std::result::Result<usize, SessionRowsError>;
    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError>;
}

#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct MemSessionRows {
    pub lease: Option<SessionLeaseRow>,
    pub token_head: Option<SessionTokenHeadRow>,
    pub roots: std::collections::BTreeMap<[u8; 16], SessionRootsRow>,
    pub outbox: std::collections::BTreeMap<u64, SessionOutboxRow>,
}

impl SessionRows for MemSessionRows {
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError> {
        Ok(self.lease.clone())
    }

    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError> {
        Ok(self.token_head.clone())
    }

    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError> {
        Ok(self.roots.get(device).cloned())
    }

    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError> {
        Ok(self.outbox.get(&seq).cloned())
    }

    fn attested_device_count(&self) -> std::result::Result<usize, SessionRowsError> {
        Ok(self.roots.len())
    }

    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError> {
        for effect in effects {
            match effect {
                SessionEffect::SetLease(lease) => self.lease = lease.clone(),
                SessionEffect::SetTokenHead(head) => self.token_head = Some(head.clone()),
                SessionEffect::SetRoots(roots) => {
                    self.roots.insert(roots.device, roots.clone());
                }
                SessionEffect::SetOutbox(row) => {
                    self.outbox.insert(row.seq, row.clone());
                }
                SessionEffect::RemoveOutbox(seq) => {
                    self.outbox.remove(seq);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum SessionRequest {
    LeaseAcquire {
        acquire_id: [u8; 16],
        holder: [u8; 16],
        expires_at: u64,
        force: bool,
    },
    LeaseRead {
        device: Option<[u8; 16]>,
    },
    LeaseRenew {
        holder: [u8; 16],
        term: u64,
        expires_at: u64,
    },
    LeaseRelease {
        holder: [u8; 16],
        term: u64,
    },
    TokenHeadCas {
        object_id: [u8; 16],
        holder: [u8; 16],
        term: u64,
        expected_seq: Option<u64>,
        seq: u64,
        blob_b3: [u8; 32],
        header_hash: [u8; 32],
        outbox_payload: Vec<u8>,
    },
    SessionRootsAttest {
        device: [u8; 16],
        roots: Vec<[u8; 16]>,
    },
    OutboxAck {
        seq: u64,
    },
}

pub fn process_session_request(
    rows: &impl SessionRows,
    request: SessionRequest,
    now: u64,
) -> std::result::Result<Vec<SessionEffect>, SessionRowsError> {
    match request {
        SessionRequest::LeaseAcquire {
            acquire_id,
            holder,
            expires_at,
            force,
        } => {
            if expires_at <= now {
                return Err(SessionRowsError::Conflict("lease_expired"));
            }
            let term = match rows.lease()? {
                Some(existing) if existing.acquire_id == acquire_id => {
                    if existing.holder != holder || existing.expires_at != expires_at {
                        return Err(SessionRowsError::Conflict("acquire_id_conflict"));
                    }
                    return Ok(Vec::new());
                }
                Some(existing)
                    if existing.expires_at > now && existing.holder != holder && !force =>
                {
                    return Err(SessionRowsError::Conflict("lease_held"));
                }
                Some(existing) => existing.term.saturating_add(1),
                None => 1,
            };
            Ok(vec![SessionEffect::SetLease(Some(SessionLeaseRow {
                acquire_id,
                holder,
                term,
                expires_at,
            }))])
        }
        SessionRequest::LeaseRead { .. } => Ok(Vec::new()),
        SessionRequest::LeaseRenew {
            holder,
            term,
            expires_at,
        } => {
            let mut lease = rows.lease()?.ok_or(SessionRowsError::NotFound("lease"))?;
            if lease.holder != holder || lease.term != term || lease.expires_at <= now {
                return Err(SessionRowsError::Conflict("lease_mismatch"));
            }
            if expires_at <= lease.expires_at {
                return Err(SessionRowsError::Conflict("lease_expiry_not_advanced"));
            }
            lease.expires_at = expires_at;
            Ok(vec![SessionEffect::SetLease(Some(lease))])
        }
        SessionRequest::LeaseRelease { holder, term } => {
            let lease = rows.lease()?.ok_or(SessionRowsError::NotFound("lease"))?;
            if lease.holder != holder || lease.term != term {
                return Err(SessionRowsError::Conflict("lease_mismatch"));
            }
            Ok(vec![SessionEffect::SetLease(None)])
        }
        SessionRequest::TokenHeadCas {
            object_id,
            holder,
            term,
            expected_seq,
            seq,
            blob_b3,
            header_hash,
            outbox_payload,
        } => {
            let lease = rows.lease()?.ok_or(SessionRowsError::NotFound("lease"))?;
            if lease.holder != holder || lease.term != term || lease.expires_at <= now {
                return Err(SessionRowsError::Conflict("lease_mismatch"));
            }
            if rows.token_head()?.as_ref().is_some_and(|head| {
                head.object_id == object_id
                    && head.seq == seq
                    && head.blob_b3 == blob_b3
                    && head.header_hash == header_hash
            }) {
                return Ok(Vec::new());
            }
            if rows.token_head()?.as_ref().map(|head| head.seq) != expected_seq {
                return Err(SessionRowsError::Conflict("token_head_mismatch"));
            }
            if expected_seq.map_or(seq != 0, |expected| seq != expected.saturating_add(1)) {
                return Err(SessionRowsError::Conflict("token_sequence_gap"));
            }
            Ok(vec![
                SessionEffect::SetTokenHead(SessionTokenHeadRow {
                    object_id,
                    seq,
                    blob_b3,
                    header_hash,
                }),
                SessionEffect::SetOutbox(SessionOutboxRow {
                    seq,
                    payload: outbox_payload,
                }),
            ])
        }
        SessionRequest::SessionRootsAttest { device, mut roots } => {
            roots.sort_unstable();
            roots.dedup();
            // A device attests its token's protected union, which the session
            // writer already caps at MAX_PROTECTED_UNION ids. Anything larger
            // is not a valid attestation, and refusing it bounds the size of
            // one device's root row.
            if roots.len() > MAX_PROTECTED_UNION {
                return Err(SessionRowsError::Conflict(
                    "session_attest_roots_cap_exceeded",
                ));
            }
            // Replacing an existing device's set never adds a row; only a new
            // device counts against the per-session device cap.
            if rows.roots(&device)?.is_none()
                && rows.attested_device_count()? >= SESSION_ATTEST_DEVICE_CAP
            {
                return Err(SessionRowsError::Conflict(
                    "session_attest_device_cap_exceeded",
                ));
            }
            Ok(vec![SessionEffect::SetRoots(SessionRootsRow {
                device,
                roots,
            })])
        }
        SessionRequest::OutboxAck { seq } => {
            rows.outbox(seq)?
                .ok_or(SessionRowsError::NotFound("outbox"))?;
            Ok(vec![SessionEffect::RemoveOutbox(seq)])
        }
    }
}

pub fn lease_status(
    rows: &impl SessionRows,
    now: u64,
    roots_device: Option<[u8; 16]>,
) -> std::result::Result<serde_json::Value, SessionRowsError> {
    let lease = rows.lease()?;
    let token = rows.token_head()?;
    let attested_roots = roots_device
        .map(|device| rows.roots(&device))
        .transpose()?
        .flatten()
        .map(|row| row.roots);
    Ok(serde_json::json!({
        "currentAcquireId": lease.as_ref().map(|row| hex(&row.acquire_id)),
        "holder": lease.as_ref().map(|row| hex(&row.holder)),
        "term": lease.as_ref().map(|row| row.term),
        "expiryDoMs": lease.as_ref().map(|row| row.expires_at),
        "unexpired": lease.as_ref().is_some_and(|row| row.expires_at > now),
        "tokenSeq": token.as_ref().map_or(0, |row| row.seq),
        "currentObjectId": token.as_ref().map(|row| hex(&row.object_id)),
        "currentBlobB3": token.as_ref().map(|row| hex(&row.blob_b3)),
        "currentHeaderHash": token.as_ref().map(|row| hex(&row.header_hash)),
        "attestedRoots": attested_roots,
    }))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// One row per session fact, keyed so every read is a primary-key lookup:
//   kind `lease`,      row_key [0]            -> the lease, as JSON;
//   kind `token_head`, row_key [0]            -> the token head, as JSON;
//   kind `roots`,      row_key device (16 B)  -> that device's sorted roots,
//                                               as concatenated 16-byte ids;
//   kind `outbox`,     row_key seq (8 B, BE)  -> the raw outbox payload.
// The only non-point read is the count of `roots` rows, which the device cap
// bounds. A root row holds at most MAX_PROTECTED_UNION ids (8 KiB), so no
// single value approaches the 2 MB Durable Object value limit.
const V2_SESSION_FACTS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v2_session_facts (kind TEXT NOT NULL, row_key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(kind,row_key))";

// The previous layout stored the whole session as a single JSON value in
// `v2_session_rows`, which grew with devices, roots and outbox entries. It
// is dropped, not migrated: no session held state in it when the layout
// changed (the release had not shipped).
const DROP_V2_SESSION_SNAPSHOT_TABLE: &str = "DROP TABLE IF EXISTS v2_session_rows";

const KIND_LEASE: &str = "lease";
const KIND_TOKEN_HEAD: &str = "token_head";
const KIND_ROOTS: &str = "roots";
const KIND_OUTBOX: &str = "outbox";
const SINGLETON_KEY: [u8; 1] = [0];

#[derive(Debug, Deserialize)]
struct V2SessionValue {
    #[serde(with = "serde_bytes")]
    value: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct V2SessionCount {
    count: Option<i64>,
}

fn storage_error(error: impl std::fmt::Display) -> SessionRowsError {
    SessionRowsError::Storage(error.to_string())
}

pub struct SqlSessionRows<B: SqlBackend> {
    sql: Arc<B>,
}

impl<B: SqlBackend> SqlSessionRows<B> {
    pub fn new(sql: Arc<B>) -> std::result::Result<Self, SessionRowsError> {
        for statement in [DROP_V2_SESSION_SNAPSHOT_TABLE, V2_SESSION_FACTS_SCHEMA] {
            sql.execute(statement, &[]).map_err(storage_error)?;
        }
        Ok(Self { sql })
    }

    fn read_value(
        &self,
        kind: &str,
        key: &[u8],
    ) -> std::result::Result<Option<Vec<u8>>, SessionRowsError> {
        let (rows, _) = self
            .sql
            .query_typed::<V2SessionValue>(
                "SELECT value FROM v2_session_facts WHERE kind=? AND row_key=?",
                &[SqlParam::Text(kind.into()), SqlParam::Blob(key.to_vec())],
            )
            .map_err(storage_error)?;
        Ok(rows.into_iter().next().map(|row| row.value))
    }

    fn write_value(
        &self,
        kind: &str,
        key: &[u8],
        value: Vec<u8>,
    ) -> std::result::Result<(), SessionRowsError> {
        self.sql
            .execute(
                "INSERT OR REPLACE INTO v2_session_facts(kind,row_key,value) VALUES(?,?,?)",
                &[
                    SqlParam::Text(kind.into()),
                    SqlParam::Blob(key.to_vec()),
                    SqlParam::Blob(value),
                ],
            )
            .map(|_| ())
            .map_err(storage_error)
    }

    fn delete_value(&self, kind: &str, key: &[u8]) -> std::result::Result<(), SessionRowsError> {
        self.sql
            .execute(
                "DELETE FROM v2_session_facts WHERE kind=? AND row_key=?",
                &[SqlParam::Text(kind.into()), SqlParam::Blob(key.to_vec())],
            )
            .map(|_| ())
            .map_err(storage_error)
    }

    fn read_json<T: for<'de> Deserialize<'de>>(
        &self,
        kind: &str,
    ) -> std::result::Result<Option<T>, SessionRowsError> {
        self.read_value(kind, &SINGLETON_KEY)?
            .map(|value| serde_json::from_slice(&value).map_err(storage_error))
            .transpose()
    }

    fn write_json<T: Serialize>(
        &self,
        kind: &str,
        value: &T,
    ) -> std::result::Result<(), SessionRowsError> {
        let value = serde_json::to_vec(value).map_err(storage_error)?;
        self.write_value(kind, &SINGLETON_KEY, value)
    }
}

impl<B: SqlBackend> SessionRows for SqlSessionRows<B> {
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError> {
        self.read_json(KIND_LEASE)
    }

    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError> {
        self.read_json(KIND_TOKEN_HEAD)
    }

    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError> {
        let Some(value) = self.read_value(KIND_ROOTS, device)? else {
            return Ok(None);
        };
        let (ids, remainder) = value.as_chunks::<16>();
        if !remainder.is_empty() {
            return Err(SessionRowsError::Storage(
                "session roots row is not a whole number of ids".into(),
            ));
        }
        let roots = ids.to_vec();
        Ok(Some(SessionRootsRow {
            device: *device,
            roots,
        }))
    }

    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError> {
        Ok(self
            .read_value(KIND_OUTBOX, &seq.to_be_bytes())?
            .map(|payload| SessionOutboxRow { seq, payload }))
    }

    fn attested_device_count(&self) -> std::result::Result<usize, SessionRowsError> {
        let (rows, _) = self
            .sql
            .query_typed::<V2SessionCount>(
                "SELECT COUNT(*) AS count FROM v2_session_facts WHERE kind=?",
                &[SqlParam::Text(KIND_ROOTS.into())],
            )
            .map_err(storage_error)?;
        let count = rows.first().and_then(|row| row.count).unwrap_or(0);
        usize::try_from(count).map_err(storage_error)
    }

    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError> {
        for effect in effects {
            match effect {
                SessionEffect::SetLease(Some(row)) => self.write_json(KIND_LEASE, row)?,
                SessionEffect::SetLease(None) => self.delete_value(KIND_LEASE, &SINGLETON_KEY)?,
                SessionEffect::SetTokenHead(row) => self.write_json(KIND_TOKEN_HEAD, row)?,
                SessionEffect::SetRoots(row) => {
                    self.write_value(KIND_ROOTS, &row.device, row.roots.concat())?
                }
                SessionEffect::SetOutbox(row) => {
                    self.write_value(KIND_OUTBOX, &row.seq.to_be_bytes(), row.payload.clone())?
                }
                SessionEffect::RemoveOutbox(seq) => {
                    self.delete_value(KIND_OUTBOX, &seq.to_be_bytes())?
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod v2_row_tests {
    use super::{
        process_session_request, MemSessionRows, SessionRequest, SessionRows, SessionRowsError,
    };

    #[test]
    fn session_rows_apply_lease_token_roots_and_outbox_atomically() {
        let mut rows = MemSessionRows::default();
        let effects = process_session_request(
            &rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [9; 16],
                holder: [1; 16],
                expires_at: 100,
                force: false,
            },
            1,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        let effects = process_session_request(
            &rows,
            SessionRequest::TokenHeadCas {
                object_id: [8; 16],
                holder: [1; 16],
                term: 1,
                expected_seq: None,
                seq: 0,
                blob_b3: [2; 32],
                header_hash: [3; 32],
                outbox_payload: vec![4],
            },
            2,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(rows.token_head().unwrap().unwrap().seq, 0);
        assert_eq!(rows.outbox(0).unwrap().unwrap().payload, vec![4]);

        let effects = process_session_request(
            &rows,
            SessionRequest::SessionRootsAttest {
                device: [5; 16],
                roots: vec![[7; 16], [6; 16], [7; 16]],
            },
            2,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(
            rows.roots(&[5; 16]).unwrap().unwrap().roots,
            vec![[6; 16], [7; 16]]
        );
        assert_eq!(
            process_session_request(
                &rows,
                SessionRequest::TokenHeadCas {
                    object_id: [10; 16],
                    holder: [1; 16],
                    term: 1,
                    expected_seq: None,
                    seq: 0,
                    blob_b3: [8; 32],
                    header_hash: [9; 32],
                    outbox_payload: vec![],
                },
                3,
            ),
            Err(SessionRowsError::Conflict("token_head_mismatch"))
        );
    }
}

/// The SQL rows are checked against the in-memory oracle over a real SQLite
/// database, and the per-fact layout is checked for its caps, its largest
/// stored value, and the independence of a lease read from the outbox.
#[cfg(test)]
mod sql_fact_row_tests {
    use super::{
        lease_status, process_session_request, MemSessionRows, SessionEffect, SessionOutboxRow,
        SessionRequest, SessionRows, SessionRowsError, SqlSessionRows,
    };
    use crate::account_do::rows_sql::{SqlBackend, SqlParam};
    use engram_core::cloud::gateway::SESSION_ATTEST_DEVICE_CAP;
    use engram_core::cloud::token::{MAX_PROTECTED_UNION, MAX_TOKEN_BLOB_BYTES};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    /// SQLite backend that also reports how much work each query did: the
    /// virtual-machine steps SQLite ran and the bytes it returned.
    struct Sqlite {
        connection: Mutex<rusqlite::Connection>,
        vm_steps: AtomicU64,
        bytes_returned: AtomicU64,
    }

    impl Sqlite {
        fn open() -> Arc<Self> {
            Arc::new(Self {
                connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
                vm_steps: AtomicU64::new(0),
                bytes_returned: AtomicU64::new(0),
            })
        }

        fn work(&self) -> (u64, u64) {
            (
                self.vm_steps.load(Ordering::SeqCst),
                self.bytes_returned.load(Ordering::SeqCst),
            )
        }

        fn largest_value(&self, kind: Option<&str>) -> i64 {
            let connection = self.connection.lock().unwrap();
            match kind {
                Some(kind) => connection.query_row(
                    "SELECT MAX(LENGTH(value)) FROM v2_session_facts WHERE kind=?",
                    [kind],
                    |row| row.get(0),
                ),
                None => connection.query_row(
                    "SELECT MAX(LENGTH(value)) FROM v2_session_facts",
                    [],
                    |row| row.get(0),
                ),
            }
            .unwrap()
        }
    }

    fn sql_value(value: &SqlParam) -> rusqlite::types::Value {
        match value {
            SqlParam::Integer(value) => (*value).into(),
            SqlParam::Float(value) => (*value).into(),
            SqlParam::Text(value) => value.clone().into(),
            SqlParam::Blob(value) => value.clone().into(),
            SqlParam::Boolean(value) => i64::from(*value).into(),
            SqlParam::Null => rusqlite::types::Value::Null,
        }
    }

    impl SqlBackend for Sqlite {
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
            let connection = self.connection.lock().unwrap();
            let mut statement = connection.prepare(sql).map_err(|error| error.to_string())?;
            let names = statement
                .column_names()
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>();
            let mut returned = 0u64;
            let rows = statement
                .query_map(
                    rusqlite::params_from_iter(params.iter().map(sql_value)),
                    |row| {
                        let mut object = serde_json::Map::new();
                        let mut bytes = 0u64;
                        for (index, name) in names.iter().enumerate() {
                            let value = match row.get_ref(index)? {
                                rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                                rusqlite::types::ValueRef::Integer(value) => value.into(),
                                rusqlite::types::ValueRef::Real(value) => {
                                    serde_json::json!(value)
                                }
                                rusqlite::types::ValueRef::Text(value) => {
                                    bytes += value.len() as u64;
                                    String::from_utf8_lossy(value).into_owned().into()
                                }
                                rusqlite::types::ValueRef::Blob(value) => {
                                    bytes += value.len() as u64;
                                    serde_json::json!(value)
                                }
                            };
                            object.insert(name.clone(), value);
                        }
                        Ok((serde_json::to_vec(&object).unwrap(), bytes))
                    },
                )
                .map_err(|error| error.to_string())?
                .map(|row| {
                    row.map(|(encoded, bytes)| {
                        returned += bytes;
                        encoded
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            let steps = statement.get_status(rusqlite::StatementStatus::VmStep);
            self.vm_steps.fetch_add(steps as u64, Ordering::SeqCst);
            self.bytes_returned.fetch_add(returned, Ordering::SeqCst);
            Ok(rows)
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

    fn sql_rows() -> (Arc<Sqlite>, SqlSessionRows<Sqlite>) {
        let backend = Sqlite::open();
        let rows = SqlSessionRows::new(Arc::clone(&backend)).unwrap();
        (backend, rows)
    }

    fn step(
        rows: &mut impl SessionRows,
        request: SessionRequest,
        now: u64,
    ) -> Result<(), SessionRowsError> {
        let effects = process_session_request(rows, request, now)?;
        rows.apply(&effects)
    }

    fn device(index: usize) -> [u8; 16] {
        let mut id = [0xD0; 16];
        id[..8].copy_from_slice(&(index as u64).to_be_bytes());
        id
    }

    fn root(index: usize) -> [u8; 16] {
        let mut id = [0x70; 16];
        id[8..].copy_from_slice(&(index as u64).to_be_bytes());
        id
    }

    fn attest(device: [u8; 16], roots: usize) -> SessionRequest {
        SessionRequest::SessionRootsAttest {
            device,
            roots: (0..roots).map(root).collect(),
        }
    }

    /// A small deterministic generator, so a failing trace replays exactly.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// Draw a request over a small domain of holders, devices and sequence
    /// numbers. Half of the lease and CAS draws reuse the current lease and
    /// head, so successful transitions are common rather than accidental.
    fn draw(rng: &mut Lcg, rows: &MemSessionRows, now: u64) -> SessionRequest {
        let lease = rows.lease.clone();
        let head_seq = rows.token_head.as_ref().map(|head| head.seq);
        let holder = |rng: &mut Lcg| [rng.below(3) as u8; 16];
        let current = rng.below(2) == 0;
        match rng.below(7) {
            0 => SessionRequest::LeaseAcquire {
                acquire_id: [rng.below(4) as u8; 16],
                holder: holder(rng),
                expires_at: now + rng.below(40),
                force: rng.below(3) == 0,
            },
            1 => SessionRequest::LeaseRead {
                device: Some([rng.below(4) as u8; 16]),
            },
            2 => SessionRequest::LeaseRenew {
                holder: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| holder(rng), |lease| lease.holder),
                term: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| rng.below(4), |lease| lease.term),
                expires_at: now + rng.below(60),
            },
            3 => SessionRequest::LeaseRelease {
                holder: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| holder(rng), |lease| lease.holder),
                term: lease
                    .as_ref()
                    .filter(|_| current)
                    .map_or_else(|| rng.below(4), |lease| lease.term),
            },
            4 => {
                let expected_seq = if current {
                    head_seq
                } else {
                    [None, Some(rng.below(5))][rng.below(2) as usize]
                };
                let seq = if current {
                    expected_seq.map_or(0, |seq| seq + 1)
                } else {
                    rng.below(6)
                };
                SessionRequest::TokenHeadCas {
                    object_id: [rng.below(3) as u8; 16],
                    holder: lease
                        .as_ref()
                        .filter(|_| current)
                        .map_or_else(|| holder(rng), |lease| lease.holder),
                    term: lease
                        .as_ref()
                        .filter(|_| current)
                        .map_or_else(|| rng.below(4), |lease| lease.term),
                    expected_seq,
                    seq,
                    blob_b3: [rng.below(2) as u8; 32],
                    header_hash: [rng.below(2) as u8; 32],
                    outbox_payload: vec![rng.below(256) as u8; rng.below(5) as usize],
                }
            }
            5 => SessionRequest::SessionRootsAttest {
                device: [rng.below(4) as u8; 16],
                roots: (0..rng.below(5))
                    .map(|_| [rng.below(6) as u8; 16])
                    .collect(),
            },
            _ => SessionRequest::OutboxAck { seq: rng.below(8) },
        }
    }

    #[test]
    fn sql_fact_rows_follow_the_in_memory_oracle_on_every_trace() {
        // Per request kind: how many were accepted and how many refused, so the
        // traces are shown to reach both outcomes rather than only refusals.
        let mut outcomes = std::collections::BTreeMap::<String, (u32, u32)>::new();
        for seed in 0..40u64 {
            let mut rng = Lcg(seed);
            let mut mem = MemSessionRows::default();
            let (_backend, mut sql) = sql_rows();
            let mut now = 1;
            for index in 0..200 {
                now += rng.below(10);
                let request = draw(&mut rng, &mem, now);
                let expected = step(&mut mem, request.clone(), now);
                let observed = step(&mut sql, request.clone(), now);
                assert_eq!(observed, expected, "seed {seed} step {index}: {request:?}");
                let kind = format!("{request:?}");
                let kind = kind.split([' ', '{']).next().unwrap_or_default().to_owned();
                let tally = outcomes.entry(kind).or_default();
                if observed.is_ok() {
                    tally.0 += 1;
                } else {
                    tally.1 += 1;
                }
                for probe in 0..4u8 {
                    assert_eq!(
                        lease_status(&sql, now, Some([probe; 16])),
                        lease_status(&mem, now, Some([probe; 16])),
                        "seed {seed} step {index}: status for device {probe}"
                    );
                }
                for seq in 0..8 {
                    assert_eq!(sql.outbox(seq), mem.outbox(seq), "seed {seed} step {index}");
                }
                assert_eq!(
                    sql.attested_device_count(),
                    mem.attested_device_count(),
                    "seed {seed} step {index}"
                );
            }
        }
        for kind in [
            "LeaseAcquire",
            "LeaseRenew",
            "LeaseRelease",
            "TokenHeadCas",
            "OutboxAck",
        ] {
            let (accepted, refused) = outcomes.get(kind).copied().unwrap_or_default();
            assert!(
                accepted > 0 && refused > 0,
                "{kind}: {accepted} accepted, {refused} refused"
            );
        }
        assert!(outcomes["SessionRootsAttest"].0 > 0);
        assert!(outcomes["LeaseRead"].0 > 0);
    }

    fn device_cap_refuses_the_next_new_device(rows: &mut impl SessionRows) {
        for index in 0..SESSION_ATTEST_DEVICE_CAP {
            step(rows, attest(device(index), 1), 1).unwrap();
        }
        assert_eq!(
            step(rows, attest(device(SESSION_ATTEST_DEVICE_CAP), 1), 1),
            Err(SessionRowsError::Conflict(
                "session_attest_device_cap_exceeded"
            ))
        );
        assert_eq!(rows.roots(&device(SESSION_ATTEST_DEVICE_CAP)), Ok(None));
        // A device already counted may still replace its own set at the cap.
        step(rows, attest(device(0), 3), 1).unwrap();
        assert_eq!(rows.roots(&device(0)).unwrap().unwrap().roots.len(), 3);
        assert_eq!(rows.attested_device_count(), Ok(SESSION_ATTEST_DEVICE_CAP));
    }

    #[test]
    fn attest_device_cap_refuses_the_next_new_device_by_name() {
        device_cap_refuses_the_next_new_device(&mut MemSessionRows::default());
        device_cap_refuses_the_next_new_device(&mut sql_rows().1);
    }

    fn roots_cap_refuses_one_root_over(rows: &mut impl SessionRows) {
        step(rows, attest(device(0), MAX_PROTECTED_UNION), 1).unwrap();
        assert_eq!(
            step(rows, attest(device(0), MAX_PROTECTED_UNION + 1), 1),
            Err(SessionRowsError::Conflict(
                "session_attest_roots_cap_exceeded"
            ))
        );
        assert_eq!(
            step(rows, attest(device(1), MAX_PROTECTED_UNION + 1), 1),
            Err(SessionRowsError::Conflict(
                "session_attest_roots_cap_exceeded"
            ))
        );
        assert_eq!(
            rows.roots(&device(0)).unwrap().unwrap().roots.len(),
            MAX_PROTECTED_UNION
        );
        assert_eq!(rows.roots(&device(1)), Ok(None));
        // Duplicates collapse before the cap is applied.
        let mut roots: Vec<[u8; 16]> = (0..MAX_PROTECTED_UNION).map(root).collect();
        roots.push(root(0));
        step(
            rows,
            SessionRequest::SessionRootsAttest {
                device: device(2),
                roots,
            },
            1,
        )
        .unwrap();
    }

    #[test]
    fn attest_roots_cap_refuses_one_root_over_by_name() {
        roots_cap_refuses_one_root_over(&mut MemSessionRows::default());
        roots_cap_refuses_one_root_over(&mut sql_rows().1);
    }

    /// The largest outbox payload a real writer sends: an encoded token CAS
    /// request carrying a maximal token blob and a maximal protected union,
    /// plus headroom for its fixed fields.
    const LARGE_OUTBOX_PAYLOAD: usize = MAX_TOKEN_BLOB_BYTES + MAX_PROTECTED_UNION * 16 + 1024;

    #[test]
    fn a_session_at_the_caps_keeps_every_stored_value_far_below_two_megabytes() {
        let (backend, mut rows) = sql_rows();
        step(
            &mut rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder: [2; 16],
                expires_at: 1_000,
                force: false,
            },
            1,
        )
        .unwrap();
        for seq in 0..32u64 {
            step(
                &mut rows,
                SessionRequest::TokenHeadCas {
                    object_id: [3; 16],
                    holder: [2; 16],
                    term: 1,
                    expected_seq: seq.checked_sub(1),
                    seq,
                    blob_b3: [4; 32],
                    header_hash: [5; 32],
                    outbox_payload: vec![0xAB; LARGE_OUTBOX_PAYLOAD],
                },
                2,
            )
            .unwrap();
        }
        for index in 0..SESSION_ATTEST_DEVICE_CAP {
            step(&mut rows, attest(device(index), MAX_PROTECTED_UNION), 2).unwrap();
        }
        // One device's root row is its ids and nothing else: 8 KiB at the cap.
        assert_eq!(
            backend.largest_value(Some("roots")),
            (MAX_PROTECTED_UNION * 16) as i64
        );
        // Every outbox entry is its own row, so thirty-two of them never add up
        // into one value; the largest value is one payload.
        assert_eq!(backend.largest_value(None), LARGE_OUTBOX_PAYLOAD as i64);
        assert!(backend.largest_value(None) < 2_000_000 / 16);
    }

    #[test]
    fn a_lease_read_does_the_same_work_however_many_outbox_rows_exist() {
        let (backend, mut rows) = sql_rows();
        step(
            &mut rows,
            SessionRequest::LeaseAcquire {
                acquire_id: [1; 16],
                holder: [2; 16],
                expires_at: 1_000,
                force: false,
            },
            1,
        )
        .unwrap();
        step(&mut rows, attest(device(0), 4), 1).unwrap();
        let read = |rows: &SqlSessionRows<Sqlite>| {
            let before = backend.work();
            let effects = process_session_request(
                rows,
                SessionRequest::LeaseRead {
                    device: Some(device(0)),
                },
                2,
            )
            .unwrap();
            assert!(effects.is_empty());
            let status = lease_status(rows, 2, Some(device(0))).unwrap();
            let after = backend.work();
            (status, after.0 - before.0, after.1 - before.1)
        };
        let (status_without_outbox, steps_without_outbox, bytes_without_outbox) = read(&rows);

        let effects: Vec<SessionEffect> = (0..1_000u64)
            .map(|seq| {
                SessionEffect::SetOutbox(SessionOutboxRow {
                    seq,
                    payload: vec![0xCD; 4096],
                })
            })
            .collect();
        rows.apply(&effects).unwrap();
        let (status_with_outbox, steps_with_outbox, bytes_with_outbox) = read(&rows);

        assert_eq!(status_with_outbox, status_without_outbox);
        assert_eq!(steps_with_outbox, steps_without_outbox);
        assert_eq!(bytes_with_outbox, bytes_without_outbox);
    }
}
