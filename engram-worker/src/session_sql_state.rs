//! Row authority for the session Durable Object.

use serde::{Deserialize, Serialize};
use worker::{Result, SqlStorage};

fn exec(sql: &SqlStorage, query: &str, args: Vec<worker::SqlStorageValue>) -> Result<()> {
    let _: Vec<serde_json::Value> = sql.exec(query, args)?.to_array()?;
    Ok(())
}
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SessionSnapshot {
    lease: Option<SessionLeaseRow>,
    token_head: Option<SessionTokenHeadRow>,
    roots: Vec<SessionRootsRow>,
    outbox: Vec<SessionOutboxRow>,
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

const V2_SESSION_ROWS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS v2_session_rows (kind TEXT NOT NULL, row_key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(kind,row_key))";

#[derive(Debug, Deserialize)]
struct V2SessionValue {
    #[serde(with = "serde_bytes")]
    value: Vec<u8>,
}

pub struct SqlSessionRows<'a> {
    sql: &'a SqlStorage,
}

impl<'a> SqlSessionRows<'a> {
    pub fn new(sql: &'a SqlStorage) -> std::result::Result<Self, SessionRowsError> {
        exec(sql, V2_SESSION_ROWS_SCHEMA, vec![])
            .map_err(|error| SessionRowsError::Storage(error.to_string()))?;
        Ok(Self { sql })
    }

    fn read<T: for<'de> Deserialize<'de>>(
        &self,
        kind: &str,
        key: Vec<u8>,
    ) -> std::result::Result<Option<T>, SessionRowsError> {
        let rows: Vec<V2SessionValue> = self
            .sql
            .exec(
                "SELECT value FROM v2_session_rows WHERE kind=? AND row_key=?",
                vec![kind.into(), key.into()],
            )
            .map_err(|error| SessionRowsError::Storage(error.to_string()))?
            .to_array()
            .map_err(|error| SessionRowsError::Storage(error.to_string()))?;
        rows.first()
            .map(|row| {
                serde_json::from_slice(&row.value)
                    .map_err(|error| SessionRowsError::Storage(error.to_string()))
            })
            .transpose()
    }

    fn write<T: Serialize>(
        &self,
        kind: &str,
        key: Vec<u8>,
        value: &T,
    ) -> std::result::Result<(), SessionRowsError> {
        let value = serde_json::to_vec(value)
            .map_err(|error| SessionRowsError::Storage(error.to_string()))?;
        exec(
            self.sql,
            "INSERT OR REPLACE INTO v2_session_rows(kind,row_key,value) VALUES(?,?,?)",
            vec![kind.into(), key.into(), value.into()],
        )
        .map_err(|error| SessionRowsError::Storage(error.to_string()))
    }

    fn snapshot(&self) -> std::result::Result<SessionSnapshot, SessionRowsError> {
        Ok(self.read("snapshot", vec![0])?.unwrap_or_default())
    }

    fn write_snapshot(
        &self,
        snapshot: &SessionSnapshot,
    ) -> std::result::Result<(), SessionRowsError> {
        self.write("snapshot", vec![0], snapshot)
    }
}

impl SessionRows for SqlSessionRows<'_> {
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError> {
        Ok(self.snapshot()?.lease)
    }

    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError> {
        Ok(self.snapshot()?.token_head)
    }

    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError> {
        Ok(self
            .snapshot()?
            .roots
            .into_iter()
            .find(|row| &row.device == device))
    }

    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError> {
        Ok(self
            .snapshot()?
            .outbox
            .into_iter()
            .find(|row| row.seq == seq))
    }

    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError> {
        let mut snapshot = self.snapshot()?;
        for effect in effects {
            match effect {
                SessionEffect::SetLease(row) => snapshot.lease = row.clone(),
                SessionEffect::SetTokenHead(row) => snapshot.token_head = Some(row.clone()),
                SessionEffect::SetRoots(row) => {
                    snapshot
                        .roots
                        .retain(|current| current.device != row.device);
                    snapshot.roots.push(row.clone());
                }
                SessionEffect::SetOutbox(row) => {
                    snapshot.outbox.retain(|current| current.seq != row.seq);
                    snapshot.outbox.push(row.clone());
                }
                SessionEffect::RemoveOutbox(seq) => {
                    snapshot.outbox.retain(|current| current.seq != *seq);
                }
            }
        }
        snapshot.roots.sort_by_key(|row| row.device);
        snapshot.outbox.sort_by_key(|row| row.seq);
        self.write_snapshot(&snapshot)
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
