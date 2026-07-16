use engram_core::cloud::gateway::{
    ActiveGcPlan, AppliedPlan, DeleteQueueEntry, Gateway, GatewayHydration, GatewayState, GcLease,
    ObjectState, ReconstructionCursor, ReservationRow, RestorePinRow, SweepState, UploadBinding,
};
use serde::{Deserialize, Serialize};
use worker::{Error, Result, SqlStorage, SqlStorageValue, State};

pub const V3_SCHEMA: i64 = 3;
type StoredReservations =
    std::collections::BTreeMap<String, (Vec<u8>, u64, Vec<String>, u8, u64, Vec<String>)>;
type StoredIntents = std::collections::BTreeMap<String, Vec<(u64, String, u8)>>;
#[derive(Debug, Default, Deserialize)]
struct StoredGcState {
    chain_committed_at: std::collections::BTreeMap<String, u64>,
    heads: std::collections::BTreeMap<String, (Vec<u8>, Vec<u8>, u32, u8)>,
    account_generation: u32,
    reservations: StoredReservations,
    quota: (u64, u64),
    journal_intents: StoredIntents,
    purging: bool,
    reseed_unconfirmed: Option<Vec<String>>,
    objects: std::collections::BTreeMap<String, StoredObject>,
    upload_bindings: std::collections::BTreeMap<String, StoredUploadBinding>,
    upload_seq_hi: u64,
    retired_ids: Vec<String>,
    pending_r2_delete: std::collections::BTreeMap<String, StoredDeleteEntry>,
    sweep_epoch: u64,
    lease: Option<StoredLease>,
    current_plan: Option<StoredPlan>,
    pin_generation: u64,
    gc_protection_generation: u64,
    restore_pins: std::collections::BTreeMap<String, (Vec<String>, u64)>,
    last_do_ms: u64,
    reseed_inventory_pending: bool,
}
#[derive(Debug, Deserialize)]
struct StoredObject {
    bytes: u64,
    pin_count: u32,
    object_type: u8,
    upload_seq: u64,
    wire_b3: String,
    state: u8,
    plan_digest: Option<String>,
    quarantined_at_ms: Option<u64>,
}
#[derive(Debug, Deserialize)]
struct StoredUploadBinding {
    pub_id: Option<String>,
    attempt: u32,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
}
#[derive(Debug, Deserialize)]
struct StoredDeleteEntry {
    account_generation: u32,
    delete_token: String,
    object_type: u8,
    bytes: u64,
    wire_b3: String,
}
#[derive(Debug, Deserialize)]
struct StoredLease {
    lease_id: String,
    owner: String,
    sweep_epoch: u64,
    inventory_cutoff: u64,
    expires_do_ms: u64,
}
#[derive(Debug, Deserialize)]
struct StoredPlan {
    phase: u8,
    plan_digest: String,
    signer: String,
    chain_seq: u64,
    chain_parent: String,
    q_plan_digest: Option<String>,
}

type ObjectSqlRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
type ChainSqlRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
type IntentSqlRow = (Vec<u8>, Vec<u8>, Vec<u8>, i64);
type PlanSqlRow = (Vec<u8>, i64, Vec<u8>, i64, Vec<u8>);

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_marker (version INTEGER PRIMARY KEY CHECK (version = 3));
CREATE TABLE IF NOT EXISTS registers (id INTEGER PRIMARY KEY CHECK (id = 1), payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS objects (object_id BLOB PRIMARY KEY, object_type INTEGER NOT NULL, state INTEGER NOT NULL CHECK (state IN (0,1,2,3)), wire_bytes BLOB NOT NULL, wire_b3 BLOB NOT NULL, upload_seq BLOB NOT NULL, pin_count INTEGER NOT NULL DEFAULT 0, quarantined_at_ms BLOB, q_plan_digest BLOB, binding BLOB, payload BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS objects_by_state ON objects(state);
CREATE TABLE IF NOT EXISTS retired_ids (object_id BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS control_chain (seq BLOB PRIMARY KEY, wire BLOB NOT NULL, committed_at_ms BLOB);
CREATE TABLE IF NOT EXISTS nonces (nonce BLOB PRIMARY KEY, expires_at_ms BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS nonces_by_expiry ON nonces(expires_at_ms);
CREATE TABLE IF NOT EXISTS heads (device_pseudonym BLOB PRIMARY KEY, object_id BLOB NOT NULL, commit_hash BLOB NOT NULL, key_epoch INTEGER NOT NULL, encoding_id INTEGER NOT NULL, closure_complete INTEGER NOT NULL DEFAULT 1, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS reservations (pub_id BLOB NOT NULL, attempt INTEGER NOT NULL, intent_digest BLOB NOT NULL, reserved_bytes BLOB NOT NULL, state INTEGER NOT NULL, expires_at_ms BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (pub_id, attempt));
CREATE TABLE IF NOT EXISTS reservation_pins (pub_id BLOB NOT NULL, attempt INTEGER NOT NULL, ordinal INTEGER NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (pub_id, attempt, ordinal));
CREATE INDEX IF NOT EXISTS reservation_pins_by_object ON reservation_pins(object_id);
CREATE TABLE IF NOT EXISTS reservation_uploads (pub_id BLOB NOT NULL, attempt INTEGER NOT NULL, ordinal INTEGER NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (pub_id, attempt, ordinal));
CREATE INDEX IF NOT EXISTS reservation_uploads_by_object ON reservation_uploads(object_id);
CREATE TABLE IF NOT EXISTS head_closures (device_pseudonym BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (device_pseudonym, object_id));
CREATE INDEX IF NOT EXISTS head_closures_by_object ON head_closures(object_id);
CREATE TABLE IF NOT EXISTS journal_intents (device_id BLOB NOT NULL, intent_seq BLOB NOT NULL, object_id BLOB NOT NULL, kind INTEGER NOT NULL, PRIMARY KEY (device_id, intent_seq));
CREATE TABLE IF NOT EXISTS pending_r2_delete (object_id BLOB PRIMARY KEY, token BLOB NOT NULL, object_type INTEGER NOT NULL, wire_b3 BLOB NOT NULL, account_generation INTEGER NOT NULL, wire_bytes BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS restore_pins (pin_id BLOB NOT NULL, object_id BLOB NOT NULL, expires_at_ms BLOB NOT NULL, PRIMARY KEY (pin_id, object_id));
CREATE INDEX IF NOT EXISTS restore_pins_by_object ON restore_pins(object_id);
CREATE TABLE IF NOT EXISTS reseed_unconfirmed (device_pseudonym BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS applied_plans (plan_digest BLOB PRIMARY KEY, phase INTEGER NOT NULL, chain_seq BLOB NOT NULL, affected_count INTEGER NOT NULL, applied_at_ms BLOB NOT NULL);
"#;

#[derive(Debug, Serialize, Deserialize)]
struct ReservationParent {
    intent_digest: [u8; 32],
    bytes: u64,
    state: u8,
    expires_do_ms: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegisterState {
    account_generation: u32,
    quota_bytes: u64,
    used_bytes: u64,
    sweep: engram_core::cloud::gateway::SweepState,
    upload_seq_hi: u64,
    pin_generation: u64,
    gc_protection_generation: u64,
    last_do_ms: u64,
    purging: bool,
    reseed_inventory_pending: bool,
    reconstruction_cursor: Option<ReconstructionCursor>,
}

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
        .map_err(|_| err("invalid u64 SQL blob"))
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| err(format!("state encoding failed: {e}")))
}
fn decode<T: for<'a> Deserialize<'a>>(value: &[u8]) -> Result<T> {
    serde_json::from_slice(value).map_err(|e| err(format!("state row is corrupt: {e}")))
}
fn exec(sql: &SqlStorage, query: &str, args: Vec<SqlStorageValue>) -> Result<()> {
    let cursor = sql.exec(query, args)?;
    let _: Vec<serde_json::Value> = cursor.to_array()?;
    Ok(())
}
fn ensure_schema(sql: &SqlStorage) -> Result<()> {
    for statement in SCHEMA.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        exec(sql, statement, vec![])?;
    }
    Ok(())
}
fn hex_id<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        return Err(err(format!("bad {label}")));
    }
    let mut out = [0u8; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| err(format!("bad {label}")))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| err(format!("bad {label}")))?;
        out[index] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}
fn id<const N: usize>(value: Vec<u8>, label: &str) -> Result<[u8; N]> {
    value.try_into().map_err(|_| err(format!("bad {label}")))
}

pub async fn load(state: &State) -> Result<GatewayState> {
    let storage = state.storage();
    let sql = storage.sql();
    ensure_schema(&sql)?;
    let marker: Vec<(i64,)> = sql
        .exec("SELECT version FROM schema_marker LIMIT 1", None)?
        .to_array()?;
    if marker.is_empty() {
        if storage
            .get::<serde_json::Value>("gc_state")
            .await?
            .is_some()
        {
            return migrate_v2(state).await;
        }
        return Ok(GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 10 << 30,
            ..Default::default()
        }));
    }
    if marker[0].0 != V3_SCHEMA {
        return Err(err("account DO schema version mismatch"));
    }
    let rows: Vec<(Vec<u8>,)> = sql
        .exec("SELECT payload FROM registers WHERE id=1", None)?
        .to_array()?;
    let register: RegisterState = decode(
        rows.first()
            .ok_or_else(|| err("v3 registers row is missing"))?
            .0
            .as_slice(),
    )?;
    let mut view = GatewayHydration {
        account_generation: register.account_generation,
        quota_bytes: register.quota_bytes,
        used_bytes: register.used_bytes,
        sweep: register.sweep,
        upload_seq_hi: register.upload_seq_hi,
        pin_generation: register.pin_generation,
        gc_protection_generation: register.gc_protection_generation,
        last_do_ms: register.last_do_ms,
        purging: register.purging,
        reseed_inventory_pending: register.reseed_inventory_pending,
        reconstruction_cursor: register.reconstruction_cursor,
        ..Default::default()
    };
    let object_rows: Vec<ObjectSqlRow> = sql
        .exec("SELECT object_id,payload,binding FROM objects", None)?
        .to_array()?;
    view.objects.clear();
    view.upload_bindings.clear();
    for (key, payload, binding) in object_rows {
        let key = id(key, "object id")?;
        view.objects.insert(key, decode(&payload)?);
        if let Some(binding) = binding {
            view.upload_bindings.insert(key, decode(&binding)?);
        }
    }
    let retired: Vec<(Vec<u8>,)> = sql
        .exec("SELECT object_id FROM retired_ids", None)?
        .to_array()?;
    view.retired_ids.clear();
    for (key,) in retired {
        view.retired_ids.insert(id(key, "retired id")?);
    }
    let chain: Vec<ChainSqlRow> = sql
        .exec(
            "SELECT seq,wire,committed_at_ms FROM control_chain ORDER BY seq",
            None,
        )?
        .to_array()?;
    view.chain.clear();
    view.chain_committed_at.clear();
    for (seq, wire, at) in chain {
        let seq = u64be(&seq)?;
        view.chain.push(wire);
        if let Some(at) = at {
            view.chain_committed_at.insert(seq, u64be(&at)?);
        }
    }
    let nonces: Vec<(Vec<u8>, Vec<u8>)> = sql
        .exec("SELECT nonce,expires_at_ms FROM nonces", None)?
        .to_array()?;
    view.nonces.clear();
    for (key, at) in nonces {
        view.nonces.insert(id(key, "nonce")?, u64be(&at)?);
    }
    let heads: Vec<(Vec<u8>, Vec<u8>, i64)> = sql
        .exec(
            "SELECT device_pseudonym,payload,closure_complete FROM heads",
            None,
        )?
        .to_array()?;
    view.heads.clear();
    view.closure_incomplete.clear();
    for (key, payload, complete) in heads {
        let key = id(key, "head")?;
        view.heads.insert(key, decode(&payload)?);
        if complete == 0 {
            view.closure_incomplete.insert(key);
        }
    }
    let closures: Vec<(Vec<u8>, Vec<u8>)> = sql
        .exec("SELECT device_pseudonym,object_id FROM head_closures", None)?
        .to_array()?;
    view.head_closures.clear();
    for (device, object) in closures {
        view.head_closures
            .entry(id(device, "closure device")?)
            .or_default()
            .insert(id(object, "closure object")?);
    }
    let reservations: Vec<(Vec<u8>, i64, Vec<u8>)> = sql
        .exec("SELECT pub_id,attempt,payload FROM reservations", None)?
        .to_array()?;
    view.reservations.clear();
    for (key, attempt, payload) in reservations {
        let pub_id = id(key, "reservation")?;
        let parent: ReservationParent = decode(&payload)?;
        view.reservations.insert(
            (pub_id, attempt as u32),
            ReservationRow {
                pub_id,
                attempt: attempt as u32,
                intent_digest: parent.intent_digest,
                bytes: parent.bytes,
                pins: Vec::new(),
                upload_ids: Vec::new(),
                state: parent.state,
                expires_do_ms: parent.expires_do_ms,
            },
        );
    }
    let pin_rows: Vec<(Vec<u8>, i64, i64, Vec<u8>)> = sql.exec("SELECT pub_id,attempt,ordinal,object_id FROM reservation_pins ORDER BY pub_id,attempt,ordinal", None)?.to_array()?;
    for (pub_id, attempt, _ordinal, object_id) in pin_rows {
        if let Some(row) = view
            .reservations
            .get_mut(&(id(pub_id, "reservation")?, attempt as u32))
        {
            row.pins.push(id(object_id, "reservation pin")?);
        }
    }
    let upload_rows: Vec<(Vec<u8>, i64, i64, Vec<u8>)> = sql.exec("SELECT pub_id,attempt,ordinal,object_id FROM reservation_uploads ORDER BY pub_id,attempt,ordinal", None)?.to_array()?;
    for (pub_id, attempt, _ordinal, object_id) in upload_rows {
        if let Some(row) = view
            .reservations
            .get_mut(&(id(pub_id, "reservation")?, attempt as u32))
        {
            row.upload_ids.push(id(object_id, "reservation upload")?);
        }
    }
    let queues: Vec<(Vec<u8>, Vec<u8>)> = sql
        .exec("SELECT object_id,payload FROM pending_r2_delete", None)?
        .to_array()?;
    view.pending_r2_delete.clear();
    for (key, payload) in queues {
        view.pending_r2_delete
            .insert(id(key, "delete queue")?, decode(&payload)?);
    }
    let pins: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = sql
        .exec(
            "SELECT pin_id,object_id,expires_at_ms FROM restore_pins",
            None,
        )?
        .to_array()?;
    view.restore_pins.clear();
    for (pin, key, at) in pins {
        let pin = id(pin, "restore pin")?;
        let key = id(key, "restore object")?;
        view.restore_pins
            .entry(pin)
            .or_insert(RestorePinRow {
                object_ids: Default::default(),
                expires_do_ms: u64be(&at)?,
            })
            .object_ids
            .insert(key);
    }
    let intents: Vec<IntentSqlRow> = sql.exec("SELECT device_id,intent_seq,object_id,kind FROM journal_intents ORDER BY device_id,intent_seq", None)?.to_array()?;
    view.journal_intents.clear();
    for (device, seq, key, kind) in intents {
        view.journal_intents
            .entry(id(device, "intent device")?)
            .or_default()
            .push((u64be(&seq)?, id(key, "intent object")?, kind as u8));
    }
    let unconfirmed: Vec<(Vec<u8>,)> = sql
        .exec("SELECT device_pseudonym FROM reseed_unconfirmed", None)?
        .to_array()?;
    view.reseed_unconfirmed = if unconfirmed.is_empty() {
        None
    } else {
        Some(
            unconfirmed
                .into_iter()
                .map(|(key,)| id(key, "reseed device"))
                .collect::<Result<_>>()?,
        )
    };
    let plans: Vec<PlanSqlRow> = sql
        .exec(
            "SELECT plan_digest,phase,chain_seq,affected_count,applied_at_ms FROM applied_plans",
            None,
        )?
        .to_array()?;
    view.applied_plans.clear();
    for (digest, phase, seq, count, at) in plans {
        view.applied_plans.insert(
            id(digest, "plan digest")?,
            AppliedPlan {
                phase: phase as u8,
                chain_seq: u64be(&seq)?,
                affected_count: count as u32,
                applied_at_ms: u64be(&at)?,
            },
        );
    }
    let state = GatewayState::from_hydration(view);
    Gateway::load(state.clone()).map_err(|e| err(format!("gateway hydrate failed: {e:?}")))?;
    Ok(state)
}

async fn migrate_v2(state: &State) -> Result<GatewayState> {
    let storage = state.storage();
    let version: Option<u64> = storage.get("SCHEMA_VERSION").await?;
    if version != Some(2) {
        return Err(err("unknown account DO schema version"));
    }
    let chain_len: u64 = storage.get("chain_len").await?.unwrap_or(0);
    let mut view = GatewayHydration::default();
    for seq in 0..chain_len {
        view.chain.push(
            storage
                .get(&format!("chain_{seq}"))
                .await?
                .ok_or_else(|| err("v2 chain record missing"))?,
        );
    }
    let nonces: std::collections::BTreeMap<String, u64> =
        storage.get("nonces").await?.unwrap_or_default();
    for (key, expiry) in nonces {
        view.nonces.insert(hex_id(&key, "nonce")?, expiry);
    }
    let stored: StoredGcState = storage
        .get("gc_state")
        .await?
        .ok_or_else(|| err("v2 state missing"))?;
    view.account_generation = stored.account_generation;
    view.quota_bytes = stored.quota.0;
    view.used_bytes = stored.quota.1;
    view.upload_seq_hi = stored.upload_seq_hi;
    view.pin_generation = stored.pin_generation;
    view.gc_protection_generation = stored.gc_protection_generation;
    view.last_do_ms = stored.last_do_ms;
    view.purging = stored.purging;
    view.reseed_inventory_pending = stored.reseed_inventory_pending;
    view.chain_committed_at = stored
        .chain_committed_at
        .into_iter()
        .map(|(key, value)| {
            key.parse::<u64>()
                .map(|seq| (seq, value))
                .map_err(|_| err("bad v2 chain sequence"))
        })
        .collect::<Result<_>>()?;
    for (key, (object, hash, epoch, encoding)) in stored.heads {
        view.heads.insert(
            hex_id(&key, "head")?,
            (
                object.try_into().map_err(|_| err("bad head object"))?,
                hash.try_into().map_err(|_| err("bad head hash"))?,
                epoch,
                encoding,
            ),
        );
    }
    for (key, (intent, bytes, pins, row_state, expires, uploads)) in stored.reservations {
        let (publication, attempt_text) = key
            .split_once(':')
            .ok_or_else(|| err("bad reservation key"))?;
        let pub_id = hex_id(publication, "reservation publication")?;
        let attempt = attempt_text
            .parse::<u32>()
            .map_err(|_| err("bad reservation attempt"))?;
        let pins = pins
            .into_iter()
            .map(|v| hex_id(&v, "reservation pin"))
            .collect::<Result<Vec<_>>>()?;
        let uploads = uploads
            .into_iter()
            .map(|v| hex_id(&v, "reservation upload"))
            .collect::<Result<Vec<_>>>()?;
        view.reservations.insert(
            (pub_id, attempt),
            ReservationRow {
                pub_id,
                attempt,
                intent_digest: intent
                    .try_into()
                    .map_err(|_| err("bad reservation digest"))?,
                bytes,
                pins,
                upload_ids: uploads,
                state: row_state,
                expires_do_ms: expires,
            },
        );
    }
    for (key, row) in stored.objects {
        let object_id = hex_id(&key, "object")?;
        let state = match row.state {
            0 => ObjectState::UploadPending,
            1 => ObjectState::Live,
            2 => ObjectState::Quarantined {
                plan_digest: hex_id(
                    row.plan_digest.as_deref().unwrap_or_default(),
                    "quarantine digest",
                )?,
                quarantined_at_ms: row
                    .quarantined_at_ms
                    .ok_or_else(|| err("missing quarantine timestamp"))?,
            },
            3 => ObjectState::DeletePending,
            _ => return Err(err("unknown v2 object state")),
        };
        view.objects.insert(
            object_id,
            engram_core::cloud::gateway::ObjectRow {
                bytes: row.bytes,
                pin_count: row.pin_count,
                object_type: row.object_type,
                upload_seq: row.upload_seq,
                wire_b3: hex_id(&row.wire_b3, "object digest")?,
                state,
            },
        );
    }
    for (key, row) in stored.upload_bindings {
        let object_id = hex_id(&key, "binding object")?;
        view.upload_bindings.insert(
            object_id,
            UploadBinding {
                pub_id: row
                    .pub_id
                    .as_deref()
                    .map(|v| hex_id(v, "binding publication"))
                    .transpose()?,
                attempt: row.attempt,
                object_type: row.object_type,
                bytes: row.bytes,
                wire_b3: hex_id(&row.wire_b3, "binding digest")?,
            },
        );
    }
    for key in stored.retired_ids {
        view.retired_ids.insert(hex_id(&key, "retired id")?);
    }
    for (key, row) in stored.pending_r2_delete {
        view.pending_r2_delete.insert(
            hex_id(&key, "delete object")?,
            DeleteQueueEntry {
                account_generation: row.account_generation,
                delete_token: hex_id(&row.delete_token, "delete token")?,
                object_type: row.object_type,
                bytes: row.bytes,
                wire_b3: hex_id(&row.wire_b3, "delete digest")?,
            },
        );
    }
    view.sweep = SweepState {
        sweep_epoch: stored.sweep_epoch,
        lease: stored
            .lease
            .map(|v| {
                Ok::<GcLease, Error>(GcLease {
                    lease_id: hex_id(&v.lease_id, "lease id")?,
                    owner: hex_id(&v.owner, "lease owner")?,
                    sweep_epoch: v.sweep_epoch,
                    inventory_cutoff: v.inventory_cutoff,
                    expires_do_ms: v.expires_do_ms,
                })
            })
            .transpose()?,
        current_plan: stored
            .current_plan
            .map(|v| {
                Ok::<ActiveGcPlan, Error>(ActiveGcPlan {
                    phase: v.phase,
                    plan_digest: hex_id(&v.plan_digest, "plan digest")?,
                    signer: hex_id(&v.signer, "plan signer")?,
                    chain_seq: v.chain_seq,
                    chain_parent: hex_id(&v.chain_parent, "plan parent")?,
                    q_plan_digest: v
                        .q_plan_digest
                        .as_deref()
                        .map(|x| hex_id(x, "Q plan digest"))
                        .transpose()?,
                })
            })
            .transpose()?,
    };
    for (key, (ids, expiry)) in stored.restore_pins {
        let pin = hex_id(&key, "restore pin")?;
        let ids = ids
            .into_iter()
            .map(|v| hex_id(&v, "restore object"))
            .collect::<Result<_>>()?;
        view.restore_pins.insert(
            pin,
            RestorePinRow {
                object_ids: ids,
                expires_do_ms: expiry,
            },
        );
    }
    for (key, rows) in stored.journal_intents {
        let device = hex_id(&key, "intent device")?;
        view.journal_intents.insert(
            device,
            rows.into_iter()
                .map(|(seq, id, kind)| Ok((seq, hex_id(&id, "intent object")?, kind)))
                .collect::<Result<_>>()?,
        );
    }
    view.reseed_unconfirmed = stored
        .reseed_unconfirmed
        .map(|rows| {
            rows.into_iter()
                .map(|v| hex_id(&v, "reseed device"))
                .collect::<Result<_>>()
        })
        .transpose()?;
    // v2 has no applied-plan receipts and no reliable closure rows. Mark
    // every migrated head incomplete so GC stays fail-closed until CAS.
    view.closure_incomplete.extend(view.heads.keys().copied());
    let migrated = GatewayState::from_hydration(view);
    let gateway = Gateway::load(migrated.clone())
        .map_err(|e| err(format!("v2 state failed validation: {e:?}")))?;
    persist(state, &gateway).await?;
    for key in [
        "gc_state",
        "chain_len",
        "nonces",
        "heads",
        "generation",
        "reservations",
        "quota",
        "journal_intents",
        "purging",
        "reseed_unconfirmed",
        "SCHEMA_VERSION",
    ] {
        let _ = storage.delete(key).await;
    }
    for seq in 0..chain_len {
        let _ = storage.delete(&format!("chain_{seq}")).await;
    }
    Ok(migrated)
}

pub async fn persist(state: &State, gateway: &Gateway) -> Result<()> {
    let prepared = gateway.prepared_drain();
    if !prepared.audit_ran {
        return Err(err("gateway drain audit did not run"));
    }
    let view = prepared.snapshot;
    let register = RegisterState {
        account_generation: view.account_generation,
        quota_bytes: view.quota_bytes,
        used_bytes: view.used_bytes,
        sweep: view.sweep.clone(),
        upload_seq_hi: view.upload_seq_hi,
        pin_generation: view.pin_generation,
        gc_protection_generation: view.gc_protection_generation,
        last_do_ms: view.last_do_ms,
        purging: view.purging,
        reseed_inventory_pending: view.reseed_inventory_pending,
        reconstruction_cursor: view.reconstruction_cursor.clone(),
    };
    let register_payload = encode(&register)?;
    let sql = state.storage().sql();
    exec(&sql, "BEGIN IMMEDIATE", vec![])?;
    let result = persist_rows(&sql, &view, &register_payload);
    match result {
        Ok(()) => exec(&sql, "COMMIT", vec![]),
        Err(e) => {
            let _ = exec(&sql, "ROLLBACK", vec![]);
            Err(e)
        }
    }
}

fn persist_rows(sql: &SqlStorage, view: &GatewayHydration, register_payload: &[u8]) -> Result<()> {
    ensure_schema(sql)?;
    for table in [
        "registers",
        "objects",
        "retired_ids",
        "control_chain",
        "nonces",
        "heads",
        "reservations",
        "reservation_pins",
        "reservation_uploads",
        "head_closures",
        "journal_intents",
        "pending_r2_delete",
        "restore_pins",
        "reseed_unconfirmed",
        "applied_plans",
    ] {
        exec(sql, &format!("DELETE FROM {table}"), vec![])?;
    }
    exec(
        sql,
        "INSERT INTO registers(id,payload) VALUES(1,?)",
        vec![register_payload.to_vec().into()],
    )?;
    for (key, row) in &view.objects {
        let (state, q_at, q_digest) = match row.state {
            ObjectState::UploadPending => (0, None, None),
            ObjectState::Live => (1, None, None),
            ObjectState::Quarantined {
                plan_digest,
                quarantined_at_ms,
            } => (2, Some(be(quarantined_at_ms)), Some(plan_digest.to_vec())),
            ObjectState::DeletePending => (3, None, None),
        };
        exec(sql,"INSERT INTO objects(object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?)",vec![key.to_vec().into(),(row.object_type as i64).into(),(state as i64).into(),be(row.bytes).into(),row.wire_b3.to_vec().into(),be(row.upload_seq).into(),(row.pin_count as i64).into(),q_at.into(),q_digest.into(),view.upload_bindings.get(key).map(encode).transpose()?.into(),encode(row)?.into()])?;
    }
    for key in &view.retired_ids {
        exec(
            sql,
            "INSERT INTO retired_ids(object_id) VALUES(?)",
            vec![key.to_vec().into()],
        )?;
    }
    for (seq, wire) in view.chain.iter().enumerate() {
        exec(
            sql,
            "INSERT INTO control_chain(seq,wire,committed_at_ms) VALUES(?,?,?)",
            vec![
                be(seq as u64).into(),
                wire.clone().into(),
                view.chain_committed_at
                    .get(&(seq as u64))
                    .copied()
                    .map(be)
                    .into(),
            ],
        )?;
    }
    for (key, at) in &view.nonces {
        exec(
            sql,
            "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?,?)",
            vec![key.to_vec().into(), be(*at).into()],
        )?;
    }
    for (key, head) in &view.heads {
        exec(sql,"INSERT INTO heads(device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete,payload) VALUES(?,?,?,?,?,?,?)",vec![key.to_vec().into(),head.0.to_vec().into(),head.1.to_vec().into(),(head.2 as i64).into(),(head.3 as i64).into(),(!view.closure_incomplete.contains(key) as i64).into(),encode(head)?.into()])?;
    }
    for ((pub_id, attempt), row) in &view.reservations {
        let parent = ReservationParent {
            intent_digest: row.intent_digest,
            bytes: row.bytes,
            state: row.state,
            expires_do_ms: row.expires_do_ms,
        };
        exec(sql,"INSERT INTO reservations(pub_id,attempt,intent_digest,reserved_bytes,state,expires_at_ms,payload) VALUES(?,?,?,?,?,?,?)",vec![pub_id.to_vec().into(),(*attempt as i64).into(),row.intent_digest.to_vec().into(),be(row.bytes).into(),(row.state as i64).into(),be(row.expires_do_ms).into(),encode(&parent)?.into()])?;
        for (ordinal, key) in row.pins.iter().enumerate() {
            exec(
                sql,
                "INSERT INTO reservation_pins(pub_id,attempt,ordinal,object_id) VALUES(?,?,?,?)",
                vec![
                    pub_id.to_vec().into(),
                    (*attempt as i64).into(),
                    (ordinal as i64).into(),
                    key.to_vec().into(),
                ],
            )?;
        }
        for (ordinal, key) in row.upload_ids.iter().enumerate() {
            exec(
                sql,
                "INSERT INTO reservation_uploads(pub_id,attempt,ordinal,object_id) VALUES(?,?,?,?)",
                vec![
                    pub_id.to_vec().into(),
                    (*attempt as i64).into(),
                    (ordinal as i64).into(),
                    key.to_vec().into(),
                ],
            )?;
        }
    }
    for (device, keys) in &view.head_closures {
        for key in keys {
            exec(
                sql,
                "INSERT INTO head_closures(device_pseudonym,object_id) VALUES(?,?)",
                vec![device.to_vec().into(), key.to_vec().into()],
            )?;
        }
    }
    for (device, rows) in &view.journal_intents {
        for (seq, key, kind) in rows {
            exec(
                sql,
                "INSERT INTO journal_intents(device_id,intent_seq,object_id,kind) VALUES(?,?,?,?)",
                vec![
                    device.to_vec().into(),
                    be(*seq).into(),
                    key.to_vec().into(),
                    (*kind as i64).into(),
                ],
            )?;
        }
    }
    for (key, row) in &view.pending_r2_delete {
        exec(sql,"INSERT INTO pending_r2_delete(object_id,token,object_type,wire_b3,account_generation,wire_bytes,payload) VALUES(?,?,?,?,?,?,?)",vec![key.to_vec().into(),row.delete_token.to_vec().into(),(row.object_type as i64).into(),row.wire_b3.to_vec().into(),(row.account_generation as i64).into(),be(row.bytes).into(),encode(row)?.into()])?;
    }
    for (pin, row) in &view.restore_pins {
        for key in &row.object_ids {
            exec(
                sql,
                "INSERT INTO restore_pins(pin_id,object_id,expires_at_ms) VALUES(?,?,?)",
                vec![
                    pin.to_vec().into(),
                    key.to_vec().into(),
                    be(row.expires_do_ms).into(),
                ],
            )?;
        }
    }
    if let Some(set) = &view.reseed_unconfirmed {
        for key in set {
            exec(
                sql,
                "INSERT INTO reseed_unconfirmed(device_pseudonym) VALUES(?)",
                vec![key.to_vec().into()],
            )?;
        }
    }
    for (digest, row) in &view.applied_plans {
        exec(sql,"INSERT INTO applied_plans(plan_digest,phase,chain_seq,affected_count,applied_at_ms) VALUES(?,?,?,?,?)",vec![digest.to_vec().into(),(row.phase as i64).into(),be(row.chain_seq).into(),(row.affected_count as i64).into(),be(row.applied_at_ms).into()])?;
    }
    exec(
        sql,
        "INSERT OR REPLACE INTO schema_marker(version) VALUES(3)",
        vec![],
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn u64_storage_is_big_endian() {
        assert_eq!(super::be(0x0102), vec![0, 0, 0, 0, 0, 0, 1, 2]);
    }
}
