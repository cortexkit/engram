//! SQLite adapter for the session Durable Object.
//!
//! The session gateway owns all state transitions. This module only hydrates
//! rows and drains the immutable state snapshot the gateway prepares for
//! persistence; no request or network await is performed while a storage
//! transaction is committing.

use engram_core::cloud::session_gateway::{
    AcquireLedgerRow, BurnedHandle, DirtySet, ExecutionLedgerRow, HeaderDelta, Hydration,
    PreparedDrain, SessionGateway, SessionRegisters, SessionRetiredOutboxEntry, SessionState,
    SettlementOutboxEntry,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use worker::{Error, Result, SqlStorage, SqlStorageValue, State};

const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Deserialize)]
struct MarkerRow {
    version: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegisterPayload {
    registers: SessionRegisters,
    last_do_ms: u64,
    batch_timestamps: Vec<u64>,
}

#[derive(Debug, Deserialize)]
struct RegisterRow {
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct BlobRow {
    kind: i64,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct HeaderRow {
    #[serde(with = "serde_bytes")]
    archive_id: Option<Vec<u8>>,
    #[allow(dead_code)]
    ordinal: i64,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct BurnedRow {
    #[serde(with = "serde_bytes")]
    handle_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    authorization_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    burned_at_ms: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signer_pseudonym: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct ExecutionRow {
    #[serde(with = "serde_bytes")]
    authorization_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    op_class: i64,
    #[serde(with = "serde_bytes")]
    signer_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signer_pubkey: Vec<u8>,
    #[serde(with = "serde_bytes")]
    request_digest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    result: Vec<u8>,
    acknowledged: i64,
    #[serde(with = "serde_bytes")]
    recorded_at_ms: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct AcquireRow {
    #[serde(with = "serde_bytes")]
    acquire_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    signer_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    granted_term: Option<Vec<u8>>,
    denied_held: i64,
    force: i64,
    #[serde(with = "serde_bytes")]
    created_at_ms: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct OutboxRow {
    #[serde(with = "serde_bytes")]
    token_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    #[serde(with = "serde_bytes")]
    covered_claim_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    protected_union: Vec<u8>,
    #[serde(with = "serde_bytes")]
    term: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct RetirementOutboxRow {
    #[serde(with = "serde_bytes")]
    token_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    #[serde(with = "serde_bytes")]
    do_derived_terminal_root: Vec<u8>,
}

#[derive(Debug, Deserialize)]
struct DeviceRow {
    #[serde(with = "serde_bytes")]
    pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    verifying_key: Vec<u8>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeliveryBatch {
    pub account_id: [u8; 16],
    pub settlements: Vec<SettlementOutboxEntry>,
    pub retirements: Vec<SessionRetiredOutboxEntry>,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_marker (version INTEGER PRIMARY KEY CHECK (version = 1));
CREATE TABLE IF NOT EXISTS registers (id INTEGER PRIMARY KEY CHECK (id = 1), payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS token_blobs (kind INTEGER PRIMARY KEY CHECK (kind IN (0,1)), wire BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS header_interval (ordinal INTEGER PRIMARY KEY, wire BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS header_archives (archive_id BLOB NOT NULL, ordinal INTEGER NOT NULL, wire BLOB NOT NULL, PRIMARY KEY (archive_id,ordinal));
CREATE TABLE IF NOT EXISTS burned_handles (handle_id BLOB PRIMARY KEY, authorization_seq BLOB NOT NULL, signer_pseudonym BLOB NOT NULL, burned_at_ms BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS execution_ledger (authorization_seq BLOB PRIMARY KEY, session_ref BLOB NOT NULL, op_class INTEGER NOT NULL, signer_pseudonym BLOB NOT NULL, signer_pubkey BLOB NOT NULL, request_digest BLOB NOT NULL, result BLOB NOT NULL, acknowledged INTEGER NOT NULL, recorded_at_ms BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS acquire_ledger (acquire_id BLOB PRIMARY KEY, signer_pseudonym BLOB NOT NULL, granted_term BLOB, denied_held INTEGER NOT NULL, force INTEGER NOT NULL, created_at_ms BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS settlement_outbox (token_seq BLOB PRIMARY KEY, session_ref BLOB NOT NULL, covered_claim_seq BLOB NOT NULL, protected_union BLOB NOT NULL, term BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS retirement_outbox (token_seq BLOB PRIMARY KEY, session_ref BLOB NOT NULL, do_derived_terminal_root BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS device_keys (pseudonym BLOB PRIMARY KEY, verifying_key BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS batch_timestamps (ordinal INTEGER PRIMARY KEY, timestamp_ms BLOB NOT NULL);
"#;

fn err(message: impl Into<String>) -> Error {
    Error::RustError(message.into())
}

fn be(value: u64) -> Vec<u8> {
    value.to_be_bytes().to_vec()
}

fn u64be(value: &[u8]) -> Result<u64> {
    value
        .try_into()
        .map(u64::from_be_bytes)
        .map_err(|_| err("invalid session u64 row"))
}

fn id<const N: usize>(value: Vec<u8>, label: &str) -> Result<[u8; N]> {
    value
        .try_into()
        .map_err(|_| err(format!("invalid {label}")))
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| err(format!("session state encoding failed: {e}")))
}

fn decode<T: for<'a> Deserialize<'a>>(value: &[u8]) -> Result<T> {
    serde_json::from_slice(value).map_err(|e| err(format!("session row is corrupt: {e}")))
}

fn encode_register_payload(view: &Hydration) -> Result<Vec<u8>> {
    encode(&RegisterPayload {
        registers: view.registers.clone(),
        last_do_ms: view.last_do_ms,
        batch_timestamps: view.batch_timestamps.iter().copied().collect(),
    })
}

fn exec(sql: &SqlStorage, query: &str, args: Vec<SqlStorageValue>) -> Result<()> {
    let _: Vec<serde_json::Value> = sql.exec(query, args)?.to_array()?;
    Ok(())
}

fn ensure_schema(sql: &SqlStorage) -> Result<()> {
    for statement in SCHEMA.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        exec(sql, statement, vec![])?;
    }
    Ok(())
}

/// Whether a persist must (re)create the durable schema before writing rows.
///
/// A non-empty `schema_marker` row at the current version proves a prior full
/// persist completed and created every table, so re-running the whole DDL batch
/// is pure redundant work. The DDL is needed only when the marker is absent (a
/// fresh session) or a full reset is forced — never on a warm delta persist.
/// Kept pure so the warm-path skip is unit testable without a live `SqlStorage`
/// (the wasm32-only DO binding, which the host test target cannot construct).
fn schema_ddl_required(schema_present: bool, bulk_reset: bool) -> bool {
    !schema_present || bulk_reset
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderWrite {
    ClearInterval,
    InsertInterval {
        ordinal: usize,
        wire: Vec<u8>,
    },
    InsertArchive {
        archive_id: [u8; 16],
        ordinal: usize,
        wire: Vec<u8>,
    },
}

fn full_header_writes(view: &Hydration) -> Vec<HeaderWrite> {
    let mut writes = Vec::with_capacity(
        view.header_interval.len() + view.header_archives.values().map(Vec::len).sum::<usize>(),
    );
    writes.extend(
        view.header_interval
            .iter()
            .enumerate()
            .map(|(ordinal, wire)| HeaderWrite::InsertInterval {
                ordinal,
                wire: wire.clone(),
            }),
    );
    for (archive_id, rows) in &view.header_archives {
        writes.extend(
            rows.iter()
                .enumerate()
                .map(|(ordinal, wire)| HeaderWrite::InsertArchive {
                    archive_id: *archive_id,
                    ordinal,
                    wire: wire.clone(),
                }),
        );
    }
    writes
}

fn delta_header_writes(view: &Hydration, delta: &HeaderDelta) -> Result<Vec<HeaderWrite>> {
    let mut writes = Vec::new();
    // Archive rows cannot change after a fold. Incremental persistence therefore
    // inserts only archives listed in the gateway's prepared delta.
    for archive_id in &delta.archives_added {
        let rows = view
            .header_archives
            .get(archive_id)
            .ok_or_else(|| err("dirty session header archive is absent from snapshot"))?;
        writes.extend(
            rows.iter()
                .enumerate()
                .map(|(ordinal, wire)| HeaderWrite::InsertArchive {
                    archive_id: *archive_id,
                    ordinal,
                    wire: wire.clone(),
                }),
        );
    }

    let interval_from = if delta.interval_replaced {
        writes.push(HeaderWrite::ClearInterval);
        0
    } else if let Some(from) = delta.interval_appended_from {
        from as usize
    } else {
        return Ok(writes);
    };
    if interval_from > view.header_interval.len() {
        return Err(err("dirty session header interval is outside snapshot"));
    }
    writes.extend(
        view.header_interval
            .iter()
            .enumerate()
            .skip(interval_from)
            .map(|(ordinal, wire)| HeaderWrite::InsertInterval {
                ordinal,
                wire: wire.clone(),
            }),
    );
    Ok(writes)
}

fn persist_header_writes(sql: &SqlStorage, writes: Vec<HeaderWrite>) -> Result<()> {
    for write in writes {
        match write {
            HeaderWrite::ClearInterval => exec(sql, "DELETE FROM header_interval", vec![])?,
            HeaderWrite::InsertInterval { ordinal, wire } => exec(
                sql,
                "INSERT INTO header_interval(ordinal,wire) VALUES(?,?)",
                vec![(ordinal as i64).into(), wire.into()],
            )?,
            HeaderWrite::InsertArchive {
                archive_id,
                ordinal,
                wire,
            } => exec(
                sql,
                "INSERT INTO header_archives(archive_id,ordinal,wire) VALUES(?,?,?)",
                vec![
                    archive_id.to_vec().into(),
                    (ordinal as i64).into(),
                    wire.into(),
                ],
            )?,
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProjectionWrite {
    StoreRegister(Vec<u8>),
    ClearDeviceKeys,
    StoreDeviceKey {
        pseudonym: [u8; 16],
        verifying_key: [u8; 32],
    },
    ClearBatchTimestamps,
    StoreBatchTimestamp {
        ordinal: usize,
        timestamp_ms: u64,
    },
}

fn delta_projection_writes(
    view: &Hydration,
    dirty: &DirtySet,
    register_payload: &[u8],
) -> Vec<ProjectionWrite> {
    let mut writes = Vec::new();
    if dirty.registers {
        writes.push(ProjectionWrite::StoreRegister(register_payload.to_vec()));
    }
    if dirty.device_keys {
        writes.push(ProjectionWrite::ClearDeviceKeys);
        writes.extend(view.device_keys.iter().map(|(pseudonym, verifying_key)| {
            ProjectionWrite::StoreDeviceKey {
                pseudonym: *pseudonym,
                verifying_key: *verifying_key,
            }
        }));
    }
    if dirty.batch_timestamps {
        writes.push(ProjectionWrite::ClearBatchTimestamps);
        writes.extend(
            view.batch_timestamps
                .iter()
                .enumerate()
                .map(
                    |(ordinal, timestamp_ms)| ProjectionWrite::StoreBatchTimestamp {
                        ordinal,
                        timestamp_ms: *timestamp_ms,
                    },
                ),
        );
    }
    writes
}

fn persist_projection_writes(sql: &SqlStorage, writes: Vec<ProjectionWrite>) -> Result<()> {
    for write in writes {
        match write {
            ProjectionWrite::StoreRegister(payload) => exec(
                sql,
                "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?)",
                vec![payload.into()],
            )?,
            ProjectionWrite::ClearDeviceKeys => exec(sql, "DELETE FROM device_keys", vec![])?,
            ProjectionWrite::StoreDeviceKey {
                pseudonym,
                verifying_key,
            } => exec(
                sql,
                "INSERT INTO device_keys(pseudonym,verifying_key) VALUES(?,?)",
                vec![pseudonym.to_vec().into(), verifying_key.to_vec().into()],
            )?,
            ProjectionWrite::ClearBatchTimestamps => {
                exec(sql, "DELETE FROM batch_timestamps", vec![])?
            }
            ProjectionWrite::StoreBatchTimestamp {
                ordinal,
                timestamp_ms,
            } => exec(
                sql,
                "INSERT INTO batch_timestamps(ordinal,timestamp_ms) VALUES(?,?)",
                vec![(ordinal as i64).into(), be(timestamp_ms).into()],
            )?,
        }
    }
    Ok(())
}

fn settlement_entry(row: OutboxRow) -> Result<SettlementOutboxEntry> {
    Ok(SettlementOutboxEntry {
        session_ref: id(row.session_ref, "outbox session")?,
        token_seq: u64be(&row.token_seq)?,
        covered_claim_seq: u64be(&row.covered_claim_seq)?,
        protected_union: decode(&row.protected_union)?,
        term: u64be(&row.term)?,
    })
}

fn retirement_entry(row: RetirementOutboxRow) -> Result<SessionRetiredOutboxEntry> {
    Ok(SessionRetiredOutboxEntry {
        token_seq: u64be(&row.token_seq)?,
        session_ref: id(row.session_ref, "retirement session")?,
        do_derived_terminal_root: row.do_derived_terminal_root,
    })
}

/// Read only the durable values needed before settlement delivery opens the DO
/// input gate. This projection deliberately does not construct a gateway: the
/// caller must perform a fresh full checkout after the network awaits.
pub fn load_delivery_batch(state: &State) -> Result<DeliveryBatch> {
    let sql = state.storage().sql();
    let registers: Vec<RegisterRow> = sql
        .exec("SELECT payload FROM registers WHERE id=1", None)?
        .to_array()?;
    let settlement_rows: Vec<OutboxRow> = sql
        .exec("SELECT token_seq,session_ref,covered_claim_seq,protected_union,term FROM settlement_outbox", None)?
        .to_array()?;
    let retirement_rows: Vec<RetirementOutboxRow> = sql
        .exec(
            "SELECT token_seq,session_ref,do_derived_terminal_root FROM retirement_outbox",
            None,
        )?
        .to_array()?;
    if registers.is_empty() && settlement_rows.is_empty() && retirement_rows.is_empty() {
        return Ok(DeliveryBatch::default());
    }
    let account_id = decode::<RegisterPayload>(
        &registers
            .first()
            .ok_or_else(|| err("session registers row is missing"))?
            .payload,
    )?
    .registers
    .account_id;
    Ok(DeliveryBatch {
        account_id,
        settlements: settlement_rows
            .into_iter()
            .map(settlement_entry)
            .collect::<Result<_>>()?,
        retirements: retirement_rows
            .into_iter()
            .map(retirement_entry)
            .collect::<Result<_>>()?,
    })
}

pub async fn load(state: &State) -> Result<SessionState> {
    let sql = state.storage().sql();
    ensure_schema(&sql)?;
    let marker: Vec<MarkerRow> = sql
        .exec("SELECT version FROM schema_marker LIMIT 1", None)?
        .to_array()?;
    if marker.is_empty() {
        return Ok(SessionState::from_hydration(Hydration::default()));
    }
    if marker[0].version != SCHEMA_VERSION {
        return Err(err("session DO schema version mismatch"));
    }
    let rows: Vec<RegisterRow> = sql
        .exec("SELECT payload FROM registers WHERE id=1", None)?
        .to_array()?;
    let payload: RegisterPayload = decode(
        &rows
            .first()
            .ok_or_else(|| err("session registers row is missing"))?
            .payload,
    )?;
    let mut view = Hydration {
        registers: payload.registers,
        batch_timestamps: payload.batch_timestamps.into_iter().collect(),
        last_do_ms: payload.last_do_ms,
        ..Default::default()
    };
    let blobs: Vec<BlobRow> = sql
        .exec("SELECT kind,wire FROM token_blobs", None)?
        .to_array()?;
    for row in blobs {
        match row.kind {
            0 => view.current_blob = Some(row.wire),
            1 => view.predecessor_blob = Some(row.wire),
            _ => return Err(err("invalid token blob kind")),
        }
    }
    let headers: Vec<HeaderRow> = sql
        .exec(
            "SELECT NULL AS archive_id,ordinal,wire FROM header_interval ORDER BY ordinal",
            None,
        )?
        .to_array()?;
    view.header_interval = headers.into_iter().map(|row| row.wire).collect();
    let archives: Vec<HeaderRow> = sql
        .exec(
            "SELECT archive_id,ordinal,wire FROM header_archives ORDER BY archive_id,ordinal",
            None,
        )?
        .to_array()?;
    for row in archives {
        let archive = id(
            row.archive_id.ok_or_else(|| err("archive id missing"))?,
            "archive id",
        )?;
        view.header_archives
            .entry(archive)
            .or_default()
            .push(row.wire);
    }
    let burned: Vec<BurnedRow> = sql
        .exec(
            "SELECT handle_id,authorization_seq,signer_pseudonym,burned_at_ms FROM burned_handles",
            None,
        )?
        .to_array()?;
    for row in burned {
        let handle_id = id(row.handle_id, "burned handle")?;
        view.burned_handles.insert(
            handle_id,
            BurnedHandle {
                authorization_seq: u64be(&row.authorization_seq)?,
                signer_pseudonym: id(row.signer_pseudonym, "burned signer")?,
                burned_at_do_ms: u64be(&row.burned_at_ms)?,
            },
        );
    }
    let execution: Vec<ExecutionRow> = sql.exec("SELECT authorization_seq,session_ref,op_class,signer_pseudonym,signer_pubkey,request_digest,result,acknowledged,recorded_at_ms FROM execution_ledger", None)?.to_array()?;
    for row in execution {
        let seq = u64be(&row.authorization_seq)?;
        view.execution_ledger.insert(
            seq,
            ExecutionLedgerRow {
                authorization_seq: seq,
                session_ref: id(row.session_ref, "execution session")?,
                op_class: u8::try_from(row.op_class).map_err(|_| err("execution class"))?,
                signer_pseudonym: id(row.signer_pseudonym, "execution signer")?,
                signer_pubkey: id(row.signer_pubkey, "execution key")?,
                request_digest: id(row.request_digest, "execution digest")?,
                result: decode(&row.result)?,
                acknowledged: row.acknowledged != 0,
                recorded_at_do_ms: u64be(&row.recorded_at_ms)?,
            },
        );
    }
    let acquires: Vec<AcquireRow> = sql.exec("SELECT acquire_id,signer_pseudonym,granted_term,denied_held,force,created_at_ms FROM acquire_ledger", None)?.to_array()?;
    for row in acquires {
        let id_key = id(row.acquire_id, "acquire id")?;
        view.acquire_ledger.insert(
            id_key,
            AcquireLedgerRow {
                acquire_id: id_key,
                signer_pseudonym: id(row.signer_pseudonym, "acquire signer")?,
                granted_term: row.granted_term.as_deref().map(u64be).transpose()?,
                denied_held: row.denied_held != 0,
                force: row.force != 0,
                created_at_do_ms: u64be(&row.created_at_ms)?,
            },
        );
    }
    let outbox: Vec<OutboxRow> = sql.exec("SELECT token_seq,session_ref,covered_claim_seq,protected_union,term FROM settlement_outbox", None)?.to_array()?;
    for row in outbox {
        let entry = settlement_entry(row)?;
        view.settlement_outbox.insert(entry.token_seq, entry);
    }
    let retirements: Vec<RetirementOutboxRow> = sql
        .exec(
            "SELECT token_seq,session_ref,do_derived_terminal_root FROM retirement_outbox",
            None,
        )?
        .to_array()?;
    for row in retirements {
        let entry = retirement_entry(row)?;
        view.retirement_outbox.insert(entry.token_seq, entry);
    }
    let devices: Vec<DeviceRow> = sql
        .exec("SELECT pseudonym,verifying_key FROM device_keys", None)?
        .to_array()?;
    for row in devices {
        view.device_keys.insert(
            id(row.pseudonym, "device pseudonym")?,
            id(row.verifying_key, "device key")?,
        );
    }
    let timestamps: Vec<RegisterRow> = sql
        .exec(
            "SELECT timestamp_ms AS payload FROM batch_timestamps ORDER BY ordinal",
            None,
        )?
        .to_array()?;
    view.batch_timestamps = timestamps
        .into_iter()
        .map(|row| u64be(&row.payload))
        .collect::<Result<VecDeque<_>>>()?;
    SessionGateway::load(SessionState::from_hydration(view.clone()))
        .map_err(|e| err(format!("session hydrate failed: {e:?}")))?;
    Ok(SessionState::from_hydration(view))
}

pub async fn persist(state: &State, gateway: &mut SessionGateway) -> Result<()> {
    let prepared = gateway.prepared_drain();
    let PreparedDrain {
        snapshot: view,
        dirty,
        ..
    } = prepared;
    let sql = state.storage().sql();
    // load() runs ensure_schema on a cold start, so the marker table exists by
    // the time persist reads it; read the marker first so a warm persist can
    // skip the full DDL batch. A missing row means fresh/reset.
    let marker: Vec<MarkerRow> = sql
        .exec("SELECT version FROM schema_marker LIMIT 1", None)?
        .to_array()?;
    let schema_present = marker.first().is_some_and(|m| m.version == SCHEMA_VERSION);
    let full = marker.is_empty() || dirty.bulk_reset;
    let payload = encode_register_payload(&view)?;
    let snapshot = view;
    state
        .storage()
        .transaction(move |_txn| async move {
            // The durable schema_marker proves the schema exists, so the full
            // DDL batch runs only when it is absent (fresh/reset); a warm delta
            // persist skips it entirely (see schema_ddl_required).
            if schema_ddl_required(schema_present, dirty.bulk_reset) {
                ensure_schema(&sql)?;
            }
            if full {
                for table in [
                    "registers",
                    "token_blobs",
                    "header_interval",
                    "header_archives",
                    "burned_handles",
                    "execution_ledger",
                    "acquire_ledger",
                    "settlement_outbox",
                    "retirement_outbox",
                    "device_keys",
                    "batch_timestamps",
                ] {
                    exec(&sql, &format!("DELETE FROM {table}"), vec![])?;
                }
                persist_all(&sql, &snapshot, &payload)?;
            } else {
                persist_delta(&sql, &snapshot, &dirty, &payload)?;
            }
            exec(
                &sql,
                "INSERT OR REPLACE INTO schema_marker(version) VALUES(1)",
                vec![],
            )
        })
        .await?;
    gateway.drain_committed();
    Ok(())
}

fn persist_all(sql: &SqlStorage, view: &Hydration, payload: &[u8]) -> Result<()> {
    exec(
        sql,
        "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?)",
        vec![payload.to_vec().into()],
    )?;
    for (kind, blob) in [
        (0, view.current_blob.as_ref()),
        (1, view.predecessor_blob.as_ref()),
    ] {
        if let Some(wire) = blob {
            exec(
                sql,
                "INSERT INTO token_blobs(kind,wire) VALUES(?,?)",
                vec![(kind as i64).into(), wire.clone().into()],
            )?;
        }
    }
    persist_header_writes(sql, full_header_writes(view))?;
    for (id_key, row) in &view.burned_handles {
        exec(sql, "INSERT INTO burned_handles(handle_id,authorization_seq,signer_pseudonym,burned_at_ms) VALUES(?,?,?,?)", vec![id_key.to_vec().into(), be(row.authorization_seq).into(), row.signer_pseudonym.to_vec().into(), be(row.burned_at_do_ms).into()])?;
    }
    for row in view.execution_ledger.values() {
        emit_execution(sql, row)?;
    }
    for row in view.acquire_ledger.values() {
        emit_acquire(sql, row)?;
    }
    for row in view.settlement_outbox.values() {
        emit_outbox(sql, row)?;
    }
    for row in view.retirement_outbox.values() {
        emit_retirement(sql, row)?;
    }
    for (pseudonym, key) in &view.device_keys {
        exec(
            sql,
            "INSERT INTO device_keys(pseudonym,verifying_key) VALUES(?,?)",
            vec![pseudonym.to_vec().into(), key.to_vec().into()],
        )?;
    }
    for (ordinal, timestamp) in view.batch_timestamps.iter().enumerate() {
        exec(
            sql,
            "INSERT INTO batch_timestamps(ordinal,timestamp_ms) VALUES(?,?)",
            vec![(ordinal as i64).into(), be(*timestamp).into()],
        )?;
    }
    Ok(())
}

fn persist_delta(
    sql: &SqlStorage,
    view: &Hydration,
    dirty: &DirtySet,
    payload: &[u8],
) -> Result<()> {
    persist_projection_writes(sql, delta_projection_writes(view, dirty, payload))?;
    if dirty.current_token || dirty.predecessor_token {
        for (kind, blob) in [
            (0, view.current_blob.as_ref()),
            (1, view.predecessor_blob.as_ref()),
        ] {
            if (kind == 0 && dirty.current_token) || (kind == 1 && dirty.predecessor_token) {
                exec(
                    sql,
                    "DELETE FROM token_blobs WHERE kind=?",
                    vec![(kind as i64).into()],
                )?;
                if let Some(wire) = blob {
                    exec(
                        sql,
                        "INSERT INTO token_blobs(kind,wire) VALUES(?,?)",
                        vec![(kind as i64).into(), wire.clone().into()],
                    )?;
                }
            }
        }
    }
    persist_header_writes(sql, delta_header_writes(view, &dirty.headers)?)?;
    for id_key in &dirty.burned_handles {
        if let Some(row) = view.burned_handles.get(id_key) {
            exec(sql, "INSERT OR REPLACE INTO burned_handles(handle_id,authorization_seq,signer_pseudonym,burned_at_ms) VALUES(?,?,?,?)", vec![id_key.to_vec().into(), be(row.authorization_seq).into(), row.signer_pseudonym.to_vec().into(), be(row.burned_at_do_ms).into()])?;
        } else {
            exec(
                sql,
                "DELETE FROM burned_handles WHERE handle_id=?",
                vec![id_key.to_vec().into()],
            )?;
        }
    }
    for seq in &dirty.execution_ledger {
        if let Some(row) = view.execution_ledger.get(seq) {
            emit_execution(sql, row)?;
        } else {
            exec(
                sql,
                "DELETE FROM execution_ledger WHERE authorization_seq=?",
                vec![be(*seq).into()],
            )?;
        }
    }
    for id_key in &dirty.acquire_ledger {
        if let Some(row) = view.acquire_ledger.get(id_key) {
            emit_acquire(sql, row)?;
        } else {
            exec(
                sql,
                "DELETE FROM acquire_ledger WHERE acquire_id=?",
                vec![id_key.to_vec().into()],
            )?;
        }
    }
    for seq in &dirty.settlement_outbox {
        if let Some(row) = view.settlement_outbox.get(seq) {
            emit_outbox(sql, row)?;
        } else {
            exec(
                sql,
                "DELETE FROM settlement_outbox WHERE token_seq=?",
                vec![be(*seq).into()],
            )?;
        }
    }
    for seq in &dirty.retirement_outbox {
        if let Some(row) = view.retirement_outbox.get(seq) {
            emit_retirement(sql, row)?;
        } else {
            exec(
                sql,
                "DELETE FROM retirement_outbox WHERE token_seq=?",
                vec![be(*seq).into()],
            )?;
        }
    }
    Ok(())
}

fn emit_execution(sql: &SqlStorage, row: &ExecutionLedgerRow) -> Result<()> {
    exec(sql, "INSERT OR REPLACE INTO execution_ledger(authorization_seq,session_ref,op_class,signer_pseudonym,signer_pubkey,request_digest,result,acknowledged,recorded_at_ms) VALUES(?,?,?,?,?,?,?,?,?)", vec![be(row.authorization_seq).into(), row.session_ref.to_vec().into(), (row.op_class as i64).into(), row.signer_pseudonym.to_vec().into(), row.signer_pubkey.to_vec().into(), row.request_digest.to_vec().into(), encode(&row.result)?.into(), (row.acknowledged as i64).into(), be(row.recorded_at_do_ms).into()])
}

fn emit_acquire(sql: &SqlStorage, row: &AcquireLedgerRow) -> Result<()> {
    exec(sql, "INSERT OR REPLACE INTO acquire_ledger(acquire_id,signer_pseudonym,granted_term,denied_held,force,created_at_ms) VALUES(?,?,?,?,?,?)", vec![row.acquire_id.to_vec().into(), row.signer_pseudonym.to_vec().into(), row.granted_term.map(be).into(), (row.denied_held as i64).into(), (row.force as i64).into(), be(row.created_at_do_ms).into()])
}

fn emit_outbox(sql: &SqlStorage, row: &SettlementOutboxEntry) -> Result<()> {
    exec(sql, "INSERT OR REPLACE INTO settlement_outbox(token_seq,session_ref,covered_claim_seq,protected_union,term) VALUES(?,?,?,?,?)", vec![be(row.token_seq).into(), row.session_ref.to_vec().into(), be(row.covered_claim_seq).into(), encode(&row.protected_union)?.into(), be(row.term).into()])
}

fn emit_retirement(sql: &SqlStorage, row: &SessionRetiredOutboxEntry) -> Result<()> {
    exec(
        sql,
        "INSERT OR REPLACE INTO retirement_outbox(token_seq,session_ref,do_derived_terminal_root) VALUES(?,?,?)",
        vec![
            be(row.token_seq).into(),
            row.session_ref.to_vec().into(),
            row.do_derived_terminal_root.clone().into(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::session_gateway::{
        HeaderDelta, PreparedDrain, SessionGateway, SessionState,
    };
    use engram_core::cloud::token::{AncestryHeader, TokenBody, TokenHints, TOKEN_FMT};
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    #[derive(Debug, Default, PartialEq, Eq)]
    struct HeaderTables {
        interval: BTreeMap<usize, Vec<u8>>,
        archives: BTreeMap<[u8; 16], BTreeMap<usize, Vec<u8>>>,
    }

    #[derive(Debug, Default)]
    struct ProjectionTables {
        register_payload: Option<Vec<u8>>,
        device_keys: BTreeMap<[u8; 16], [u8; 32]>,
        batch_timestamps: BTreeMap<usize, u64>,
    }

    impl ProjectionTables {
        fn from_view(view: &Hydration) -> Self {
            Self {
                register_payload: Some(encode_register_payload(view).unwrap()),
                device_keys: view.device_keys.clone(),
                batch_timestamps: view.batch_timestamps.iter().copied().enumerate().collect(),
            }
        }

        fn apply(&mut self, writes: Vec<ProjectionWrite>) {
            for write in writes {
                match write {
                    ProjectionWrite::StoreRegister(payload) => {
                        self.register_payload = Some(payload);
                    }
                    ProjectionWrite::ClearDeviceKeys => self.device_keys.clear(),
                    ProjectionWrite::StoreDeviceKey {
                        pseudonym,
                        verifying_key,
                    } => {
                        self.device_keys.insert(pseudonym, verifying_key);
                    }
                    ProjectionWrite::ClearBatchTimestamps => self.batch_timestamps.clear(),
                    ProjectionWrite::StoreBatchTimestamp {
                        ordinal,
                        timestamp_ms,
                    } => {
                        self.batch_timestamps.insert(ordinal, timestamp_ms);
                    }
                }
            }
        }

        fn hydrate(&self) -> Hydration {
            let payload: RegisterPayload =
                decode(self.register_payload.as_deref().unwrap()).unwrap();
            Hydration {
                registers: payload.registers,
                device_keys: self.device_keys.clone(),
                batch_timestamps: self.batch_timestamps.values().copied().collect(),
                last_do_ms: payload.last_do_ms,
                ..Default::default()
            }
        }
    }

    impl HeaderTables {
        fn apply(&mut self, writes: Vec<HeaderWrite>) {
            for write in writes {
                match write {
                    HeaderWrite::ClearInterval => self.interval.clear(),
                    HeaderWrite::InsertInterval { ordinal, wire } => {
                        assert!(self.interval.insert(ordinal, wire).is_none());
                    }
                    HeaderWrite::InsertArchive {
                        archive_id,
                        ordinal,
                        wire,
                    } => {
                        assert!(self
                            .archives
                            .entry(archive_id)
                            .or_default()
                            .insert(ordinal, wire)
                            .is_none());
                    }
                }
            }
        }

        fn from_full(view: &Hydration) -> Self {
            let mut tables = Self::default();
            tables.apply(full_header_writes(view));
            tables
        }

        fn hydrate(&self) -> Hydration {
            Hydration {
                header_interval: self.interval.values().cloned().collect(),
                header_archives: self
                    .archives
                    .iter()
                    .map(|(archive_id, rows)| (*archive_id, rows.values().cloned().collect()))
                    .collect(),
                ..Default::default()
            }
        }
    }

    fn renewal_projection_fixture() -> (Hydration, PreparedDrain) {
        let handle_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let holder = [3; 16];
        let initial = Hydration {
            registers: SessionRegisters {
                account_id: [1; 16],
                session_ref: [2; 16],
                term: 1,
                holder,
                expiry_do_ms: 10_000,
                handle_key_generation: 1,
                handle_verifying_key: handle_key.verifying_key().to_bytes(),
                ..Default::default()
            },
            device_keys: BTreeMap::from([
                (
                    holder,
                    ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
                (
                    [4; 16],
                    ed25519_dalek::SigningKey::from_bytes(&[2; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
            ]),
            batch_timestamps: VecDeque::from([10, 20, 30]),
            last_do_ms: 100,
            ..Default::default()
        };
        let mut gateway =
            SessionGateway::load(SessionState::from_hydration(initial.clone())).unwrap();
        gateway.renew(holder, 1, 200).unwrap();
        (initial, gateway.prepared_drain())
    }

    fn token_cas_projection_fixture() -> PreparedDrain {
        use engram_core::cloud::session_gateway::{
            SessionHandle, SessionResult, TokenCasRequest, OP_CLASS_TOKEN_CAS,
        };
        use engram_core::cloud::token::{TokenBlob, TokenBody, TokenHints, TOKEN_FMT};
        use engram_core::envelope::{Encoding, ObjectType};
        use engram_core::signed_req::{sign_req, Operation};

        let device = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let handle_key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let holder = [3; 16];
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session(
                [1; 16],
                [2; 16],
                1,
                1,
                handle_key.verifying_key().to_bytes(),
            )
            .unwrap();
        gateway
            .register_device(holder, device.verifying_key().to_bytes())
            .unwrap();
        gateway.acquire([8; 16], holder, false, 10).unwrap();
        gateway.drain_committed();

        let body = TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: [2; 16],
            term: 1,
            account_generation: 1,
            holder,
            token_seq: 1,
            predecessor_token_hash: [0; 32],
            control_head: [4; 32],
            lineage_id: [5; 16],
            last_seq: 10,
            fence_epoch: 1,
            folded_commit: None,
            tails: Vec::new(),
            hints: TokenHints {
                segment_id: [6; 16],
                end_offset: 10,
                end_hash: [7; 32],
            },
        };
        let object_id = [9; 16];
        let mut wire = Vec::with_capacity(engram_core::fmt::OBJECT_HEADER_LEN);
        wire.extend_from_slice(&engram_core::fmt::OBJECT_MAGIC);
        wire.push(engram_core::fmt::ENGRAM_FMT);
        wire.push(ObjectType::Token as u8);
        wire.extend_from_slice(&1u32.to_le_bytes());
        wire.push(Encoding::Raw as u8);
        wire.extend_from_slice(&[8; 24]);
        wire.extend_from_slice(&0u64.to_le_bytes());
        let blob = TokenBlob::from_wire(object_id, wire).unwrap();
        let header =
            AncestryHeader::sign(body.header_body().unwrap(), blob.wire_b3(), None, &device)
                .unwrap();
        let op_body = TokenCasRequest {
            expected_term: 1,
            expected_blob_b3: [0; 32],
            new_blob: blob,
            ancestry_header: header,
            fold_marker: None,
            protected_union: Vec::new(),
        }
        .encode()
        .unwrap();
        let request = sign_req(
            &device,
            [1; 16],
            Operation::TokenHeadCas,
            [2; 32],
            &op_body,
            [3; 16],
            [4; 24],
            100_000,
            [4; 32],
            1,
        );
        let handle = SessionHandle::sign(
            SessionHandle {
                handle_id: [5; 16],
                authorization_seq: 1,
                signer_pseudonym: holder,
                account_generation: 1,
                op_class: OP_CLASS_TOKEN_CAS,
                session_ref: [2; 16],
                request_digest: SessionHandle::digest_for(&request, &op_body),
                expiry_do_ms: 100_000,
                handle_key_generation: 1,
                sig: [0; 64],
            },
            &handle_key,
        );
        assert_eq!(
            gateway.execute(&request, &op_body, &handle, &device.verifying_key(), 0),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
        gateway.prepared_drain()
    }

    fn test_header(token_seq: u64) -> Vec<u8> {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let body = TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: [2; 16],
            term: 1,
            account_generation: 1,
            holder: [3; 16],
            token_seq,
            predecessor_token_hash: [0; 32],
            control_head: [4; 32],
            lineage_id: [5; 16],
            last_seq: token_seq,
            fence_epoch: 1,
            folded_commit: None,
            tails: Vec::new(),
            hints: TokenHints {
                segment_id: [6; 16],
                end_offset: token_seq,
                end_hash: [8; 32],
            },
        };
        AncestryHeader::sign(body.header_body().unwrap(), [9; 32], None, &key)
            .unwrap()
            .canonical_bytes()
            .unwrap()
    }

    fn append_header(view: &mut Hydration, token_seq: u64) -> HeaderDelta {
        let ordinal = view.header_interval.len() as u32;
        view.header_interval.push(test_header(token_seq));
        HeaderDelta {
            interval_appended_from: Some(ordinal),
            ..Default::default()
        }
    }

    fn fold_header(view: &mut Hydration, archive_id: [u8; 16], token_seq: u64) -> HeaderDelta {
        let archived = std::mem::take(&mut view.header_interval);
        view.header_archives.insert(archive_id, archived);
        view.header_interval.push(test_header(token_seq));
        HeaderDelta {
            interval_replaced: true,
            archives_added: BTreeSet::from([archive_id]),
            ..Default::default()
        }
    }

    fn apply_and_compare_full(tables: &mut HeaderTables, view: &Hydration, delta: &HeaderDelta) {
        tables.apply(delta_header_writes(view, delta).unwrap());
        assert_eq!(*tables, HeaderTables::from_full(view));
    }

    #[test]
    fn renewal_writes_register_without_rewriting_device_or_timestamp_tables() {
        let (_, drain) = renewal_projection_fixture();
        let payload = encode_register_payload(&drain.snapshot).unwrap();
        let writes = delta_projection_writes(&drain.snapshot, &drain.dirty, &payload);
        let register_writes = writes
            .iter()
            .filter(|write| matches!(write, ProjectionWrite::StoreRegister(_)))
            .count();
        let device_writes = writes
            .iter()
            .filter(|write| {
                matches!(
                    write,
                    ProjectionWrite::ClearDeviceKeys | ProjectionWrite::StoreDeviceKey { .. }
                )
            })
            .count();
        let timestamp_writes = writes
            .iter()
            .filter(|write| {
                matches!(
                    write,
                    ProjectionWrite::ClearBatchTimestamps
                        | ProjectionWrite::StoreBatchTimestamp { .. }
                )
            })
            .count();

        assert!(!writes.is_empty(), "renewal persistence did not run");
        assert_eq!(register_writes, 1);
        assert_eq!(device_writes, 0);
        assert_eq!(timestamp_writes, 0);
    }

    #[test]
    fn register_device_persists_device_keys() {
        let mut gateway = SessionGateway::fresh();
        gateway.drain_committed();
        let pseudonym = [3; 16];
        let verifying_key = ed25519_dalek::SigningKey::from_bytes(&[1; 32])
            .verifying_key()
            .to_bytes();
        gateway.register_device(pseudonym, verifying_key).unwrap();
        let drain = gateway.prepared_drain();
        let payload = encode_register_payload(&drain.snapshot).unwrap();
        let writes = delta_projection_writes(&drain.snapshot, &drain.dirty, &payload);

        assert!(writes
            .iter()
            .any(|write| matches!(write, ProjectionWrite::ClearDeviceKeys)));
        assert!(writes.iter().any(|write| {
            matches!(
                write,
                ProjectionWrite::StoreDeviceKey {
                    pseudonym: stored_pseudonym,
                    verifying_key: stored_key,
                } if *stored_pseudonym == pseudonym && *stored_key == verifying_key
            )
        }));
    }

    #[test]
    fn token_cas_that_appends_timestamp_persists_batch_timestamps() {
        let drain = token_cas_projection_fixture();
        assert_eq!(drain.snapshot.batch_timestamps.len(), 1);
        let payload = encode_register_payload(&drain.snapshot).unwrap();
        let writes = delta_projection_writes(&drain.snapshot, &drain.dirty, &payload);

        assert!(writes
            .iter()
            .any(|write| matches!(write, ProjectionWrite::ClearBatchTimestamps)));
        assert!(writes.iter().any(|write| {
            matches!(
                write,
                ProjectionWrite::StoreBatchTimestamp {
                    ordinal: 0,
                    timestamp_ms: 10,
                }
            )
        }));
    }

    #[test]
    fn renewal_projection_roundtrip_preserves_devices_and_timestamps() {
        let (initial, drain) = renewal_projection_fixture();
        let mut tables = ProjectionTables::from_view(&initial);
        let payload = encode_register_payload(&drain.snapshot).unwrap();
        tables.apply(delta_projection_writes(
            &drain.snapshot,
            &drain.dirty,
            &payload,
        ));

        let reloaded = tables.hydrate();
        assert_eq!(reloaded.device_keys, drain.snapshot.device_keys);
        assert_eq!(reloaded.batch_timestamps, drain.snapshot.batch_timestamps);
        assert_eq!(
            reloaded.registers.expiry_do_ms,
            drain.snapshot.registers.expiry_do_ms
        );
        SessionGateway::load(SessionState::from_hydration(reloaded)).unwrap();
    }

    #[test]
    fn ordinary_header_delta_is_one_insert_and_zero_deletes() {
        let existing_archive = [0xA0; 16];
        let mut view = Hydration {
            header_interval: vec![test_header(1), test_header(2)],
            header_archives: BTreeMap::from([(
                existing_archive,
                vec![test_header(10), test_header(11)],
            )]),
            ..Default::default()
        };
        let delta = append_header(&mut view, 3);
        let writes = delta_header_writes(&view, &delta).unwrap();
        let inserts = writes
            .iter()
            .filter(|write| matches!(write, HeaderWrite::InsertInterval { .. }))
            .count();
        let deletes = writes
            .iter()
            .filter(|write| matches!(write, HeaderWrite::ClearInterval))
            .count();
        let archive_writes = writes
            .iter()
            .filter(|write| matches!(write, HeaderWrite::InsertArchive { .. }))
            .count();

        assert!(inserts >= 1, "ordinary header delta did not run");
        assert_eq!(inserts, 1, "ordinary CAS rewrote prior interval rows");
        assert_eq!(deletes, 0, "ordinary CAS cleared the live interval");
        assert_eq!(archive_writes, 0, "ordinary CAS rewrote archive rows");
    }

    #[test]
    fn fold_header_delta_writes_only_one_new_archive() {
        let prior_archive = [0xA0; 16];
        let new_archive = [0xB0; 16];
        let prior_rows = vec![test_header(1), test_header(2)];
        let mut view = Hydration {
            header_interval: vec![test_header(3), test_header(4)],
            header_archives: BTreeMap::from([(prior_archive, prior_rows.clone())]),
            ..Default::default()
        };
        let mut tables = HeaderTables::from_full(&view);
        let delta = fold_header(&mut view, new_archive, 5);
        let writes = delta_header_writes(&view, &delta).unwrap();
        let touched_archives: BTreeSet<_> = writes
            .iter()
            .filter_map(|write| match write {
                HeaderWrite::InsertArchive { archive_id, .. } => Some(*archive_id),
                _ => None,
            })
            .collect();
        let interval_deletes = writes
            .iter()
            .filter(|write| matches!(write, HeaderWrite::ClearInterval))
            .count();

        assert!(
            !touched_archives.is_empty(),
            "fold archive delta did not run"
        );
        assert_eq!(
            touched_archives,
            BTreeSet::from([new_archive]),
            "fold touched an archive other than the one it created"
        );
        assert_eq!(
            interval_deletes, 1,
            "fold must replace the live interval once"
        );
        tables.apply(writes);
        assert_eq!(
            tables.archives[&prior_archive]
                .values()
                .cloned()
                .collect::<Vec<_>>(),
            prior_rows,
            "fold changed a pre-existing archive"
        );
        assert_eq!(tables, HeaderTables::from_full(&view));
    }

    #[test]
    fn session_header_delta_sequence_matches_full_rewrite_and_cold_load() {
        let mut view = Hydration::default();
        let mut delta_tables = HeaderTables::default();
        let mut token_seq = 1;

        for _ in 0..3 {
            let delta = append_header(&mut view, token_seq);
            apply_and_compare_full(&mut delta_tables, &view, &delta);
            token_seq += 1;
        }
        let delta = fold_header(&mut view, [0xA0; 16], token_seq);
        apply_and_compare_full(&mut delta_tables, &view, &delta);
        token_seq += 1;
        for _ in 0..2 {
            let delta = append_header(&mut view, token_seq);
            apply_and_compare_full(&mut delta_tables, &view, &delta);
            token_seq += 1;
        }
        let delta = fold_header(&mut view, [0xB0; 16], token_seq);
        apply_and_compare_full(&mut delta_tables, &view, &delta);
        token_seq += 1;
        let delta = append_header(&mut view, token_seq);
        apply_and_compare_full(&mut delta_tables, &view, &delta);

        let cold = delta_tables.hydrate();
        assert_eq!(cold, view, "cold hydration changed persisted header bytes");
        let reloaded = SessionGateway::load(SessionState::from_hydration(cold.clone())).unwrap();
        assert_eq!(reloaded.snapshot(), cold);
    }

    #[test]
    fn hydration_roundtrip_preserves_session_tables() {
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session(
                [1; 16],
                [2; 16],
                1,
                1,
                ed25519_dalek::SigningKey::from_bytes(&[3; 32])
                    .verifying_key()
                    .to_bytes(),
            )
            .unwrap();
        let view = gateway.snapshot();
        let bytes = encode(&RegisterPayload {
            registers: view.registers.clone(),
            last_do_ms: view.last_do_ms,
            batch_timestamps: view.batch_timestamps.iter().copied().collect(),
        })
        .unwrap();
        let decoded: RegisterPayload = decode(&bytes).unwrap();
        assert_eq!(decoded.registers, view.registers);
        assert_eq!(decoded.last_do_ms, view.last_do_ms);
    }

    #[test]
    fn rejected_session_operation_has_no_drain() {
        let gateway = SessionGateway::fresh();
        assert!(gateway.prepared_drain().dirty.is_empty());
    }

    #[test]
    fn schema_ddl_is_skipped_on_warm_persist_and_run_on_fresh_or_reset() {
        // Warm delta persist: the durable schema_marker is present and no full
        // reset is forced, so re-running the DDL batch is redundant -> skipped
        // (the "ran=false on the second persist" case: the first persist writes
        // the marker, every later warm persist sees schema_present=true).
        assert!(!schema_ddl_required(true, false));
        // Fresh session: no marker row exists yet, so the DDL must create the
        // schema before the first full persist writes any rows (ran=true).
        assert!(schema_ddl_required(false, false));
        // Forced full reset (bulk_reset) re-runs the DDL even with a marker
        // present; harmless (every statement is IF NOT EXISTS) and correct.
        assert!(schema_ddl_required(true, true));
        assert!(schema_ddl_required(false, true));
    }
}

// Session-local v2 rows are the source of truth for session routing; account
// records are updated only by SessionClaimBatch in the account Durable Object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLeaseRow {
    pub holder: [u8; 16],
    pub term: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokenHeadRow {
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
        holder: [u8; 16],
        expires_at: u64,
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
        SessionRequest::LeaseAcquire { holder, expires_at } => {
            if expires_at <= now {
                return Err(SessionRowsError::Conflict("lease_expired"));
            }
            let term = match rows.lease()? {
                Some(existing) if existing.expires_at > now && existing.holder != holder => {
                    return Err(SessionRowsError::Conflict("lease_held"));
                }
                Some(existing) => existing.term.saturating_add(1),
                None => 1,
            };
            Ok(vec![SessionEffect::SetLease(Some(SessionLeaseRow {
                holder,
                term,
                expires_at,
            }))])
        }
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
            if rows.token_head()?.as_ref().map(|head| head.seq) != expected_seq {
                return Err(SessionRowsError::Conflict("token_head_mismatch"));
            }
            if expected_seq.map_or(seq != 0, |expected| seq != expected.saturating_add(1)) {
                return Err(SessionRowsError::Conflict("token_sequence_gap"));
            }
            Ok(vec![
                SessionEffect::SetTokenHead(SessionTokenHeadRow {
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
}

impl SessionRows for SqlSessionRows<'_> {
    fn lease(&self) -> std::result::Result<Option<SessionLeaseRow>, SessionRowsError> {
        self.read("lease", vec![0])
    }

    fn token_head(&self) -> std::result::Result<Option<SessionTokenHeadRow>, SessionRowsError> {
        self.read("token_head", vec![0])
    }

    fn roots(
        &self,
        device: &[u8; 16],
    ) -> std::result::Result<Option<SessionRootsRow>, SessionRowsError> {
        self.read("roots", device.to_vec())
    }

    fn outbox(&self, seq: u64) -> std::result::Result<Option<SessionOutboxRow>, SessionRowsError> {
        self.read("outbox", seq.to_be_bytes().to_vec())
    }

    fn apply(&mut self, effects: &[SessionEffect]) -> std::result::Result<(), SessionRowsError> {
        for effect in effects {
            match effect {
                SessionEffect::SetLease(Some(row)) => self.write("lease", vec![0], row)?,
                SessionEffect::SetLease(None) => exec(
                    self.sql,
                    "DELETE FROM v2_session_rows WHERE kind='lease' AND row_key=?",
                    vec![vec![0].into()],
                )
                .map_err(|error| SessionRowsError::Storage(error.to_string()))?,
                SessionEffect::SetTokenHead(row) => self.write("token_head", vec![0], row)?,
                SessionEffect::SetRoots(row) => self.write("roots", row.device.to_vec(), row)?,
                SessionEffect::SetOutbox(row) => {
                    self.write("outbox", row.seq.to_be_bytes().to_vec(), row)?
                }
                SessionEffect::RemoveOutbox(seq) => exec(
                    self.sql,
                    "DELETE FROM v2_session_rows WHERE kind='outbox' AND row_key=?",
                    vec![seq.to_be_bytes().to_vec().into()],
                )
                .map_err(|error| SessionRowsError::Storage(error.to_string()))?,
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
                holder: [1; 16],
                expires_at: 100,
            },
            1,
        )
        .unwrap();
        rows.apply(&effects).unwrap();
        let effects = process_session_request(
            &rows,
            SessionRequest::TokenHeadCas {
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
