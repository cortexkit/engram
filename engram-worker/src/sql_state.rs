use crate::account_do::rows_sql;
use crate::metering::{
    self, MeterDelta, StorageFoldState, UsageFactKind, UsageFactRow, UsageResource,
};
use engram_core::cloud::gateway::{
    expired_reservation_delete_entry, expired_reservation_refund, gc_snapshot_page_digest,
    mint_device_auth, parse_object_reserve_request, verify_account_purge_envelope_fences,
    verify_account_purge_request, verify_device_auth_fences, verify_head_cas_envelope_fences,
    verify_head_cas_fences, verify_head_cas_request, verify_journal_intent_envelope_fences,
    verify_journal_intent_fences, verify_journal_intent_request,
    verify_object_reserve_authorization, verify_object_reserve_envelope_fences,
    verify_object_reserve_fences, verify_put_claim_fences, verify_put_finalize_fences,
    verify_quota_adjust_envelope_fences, verify_quota_adjust_request,
    verify_register_historical_envelope_fences, verify_register_historical_fences,
    verify_register_historical_request, verify_registration_complete_envelope_fences,
    verify_registration_complete_fences, verify_registration_complete_request,
    verify_retained_closure_revalidation, ActiveGcPlan, AppliedPlan, DeleteQueueEntry,
    DeviceAuthMint, EntryState, Gateway, GatewayError, GatewayHydration, GatewayState, GcLease,
    GcSnapshotDigestBuilder, GcSnapshotPage, GcSnapshotRow, GenerationEntry, HeadCasFenceInput,
    HeadCasRequest, IssuedToken, JournalIntentAppendFenceInput, JournalIntentAppendTransition,
    ObjectReserveFenceInput, ObjectReservePinRefusal, ObjectReserveTransition,
    ObjectReserveUploadRefusal, ObjectRow, ObjectState, PutClaimFenceInput, PutClaimObjectAction,
    PutClaimOk, PutFinalizeFenceInput, PutReservationFence, QuarantineView, ReconstructionCursor,
    RegisterHistoricalFenceInput, RegisterHistoricalObject, RegistrationCompleteFenceInput,
    RegistryProjectionEntry, ReservationRow, RestorePinRow, RetireReceipt, SessionIndexRow,
    SessionRootsAttestInfo, SessionTailLedgerRow, SweepState, UploadBinding, GC_GRACE_MS,
    GC_SNAPSHOT_PAGE_SIZE, MAX_RETIRE_BATCH, SESSION_PROTECTION_PROVISIONAL,
    SESSION_PROTECTION_RELEASED, SESSION_UPLOAD_CLAIMED, SESSION_UPLOAD_FINALIZED,
};
use engram_core::control::{
    record_from_bytes, record_hash, verify_chain, ControlRecord, RosterFold, RosterState,
};
use engram_core::signed_req::SignedReq;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use worker::{console_error, Error, Result, SqlStorage, SqlStorageValue, State};

pub const V3_SCHEMA: i64 = 3;
pub const V4_SCHEMA: i64 = 4;
/// The database schema version before applying the reclamation migrations
/// (versions 5–7).
pub const CURRENT_MIGRATIONS_HEAD: i64 = V4_SCHEMA;
/// Migration versions 5–7 reserved for incoming reclamation feature updates.
/// New reclamation migrations consume their designated version in sequence
/// rather than allocating a higher version.
pub const MIGRATIONS: &[i64] = &[5, 6, 7];
pub const MIGRATIONS_HEAD: i64 = 7;
/// Cloudflare Durable Object SQLite rejects prepared statements with more than
/// 100 bound parameters. Variable-length keyed statements reserve their other
/// fixed bindings before spending the remaining slots on keys.
const DURABLE_OBJECT_SQLITE_BOUND_PARAMETER_LIMIT: usize = 100;
const KEYED_OBJECT_LOOKUP_FIXED_BINDINGS: usize = 0;
const KEYED_OBJECT_LOOKUP_KEY_CAPACITY: usize =
    DURABLE_OBJECT_SQLITE_BOUND_PARAMETER_LIMIT - KEYED_OBJECT_LOOKUP_FIXED_BINDINGS;
const _: () = {
    assert!(MIGRATIONS[0] == CURRENT_MIGRATIONS_HEAD + 1);
    assert!(MIGRATIONS[MIGRATIONS.len() - 1] == MIGRATIONS_HEAD);
    assert!(KEYED_OBJECT_LOOKUP_FIXED_BINDINGS < DURABLE_OBJECT_SQLITE_BOUND_PARAMETER_LIMIT);
};
type StoredReservations =
    std::collections::BTreeMap<String, (Vec<u8>, u64, Vec<String>, u8, u64, Vec<String>)>;
type StoredIntents = std::collections::BTreeMap<String, Vec<(u64, String, u8)>>;
type StoredUnresolvedAuthorizations = Vec<(Vec<u8>, u8, u64)>;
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

// SqlCursor::to_array deserializes each row as a JS OBJECT keyed by
// column name (never a positional tuple), so every row type is a struct
// whose field names match the SELECT column list exactly.
#[derive(Deserialize)]
struct MarkerSqlRow {
    version: i64,
}
#[derive(Deserialize)]
struct RegisterSqlRow {
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
}
#[derive(Deserialize)]
struct ObjectSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    object_type: i64,
    state: i64,
    #[serde(with = "serde_bytes")]
    wire_bytes: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire_b3: Vec<u8>,
    #[serde(with = "serde_bytes")]
    upload_seq: Vec<u8>,
    pin_count: i64,
    #[serde(with = "serde_bytes")]
    quarantined_at_ms: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    q_plan_digest: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    binding: Option<Vec<u8>>,
}
#[derive(Deserialize)]
struct DeleteTokenSqlRow {
    #[serde(with = "serde_bytes")]
    token: Vec<u8>,
}

#[derive(Deserialize)]
struct IdSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
}
#[derive(Deserialize)]
struct HeadSqlRow {
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    commit_hash: Vec<u8>,
    key_epoch: i64,
    encoding_id: i64,
    closure_complete: i64,
}
#[derive(Deserialize)]
struct ClosureSqlRow {
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
}
#[derive(Deserialize)]
struct ChainSqlRow {
    #[serde(with = "serde_bytes")]
    seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
    #[serde(with = "serde_bytes")]
    committed_at_ms: Option<Vec<u8>>,
}
#[derive(Deserialize)]
struct NonceSqlRow {
    #[serde(with = "serde_bytes")]
    nonce: Vec<u8>,
    #[serde(with = "serde_bytes")]
    expires_at_ms: Vec<u8>,
}
#[derive(Deserialize)]
struct IntentSqlRow {
    #[serde(with = "serde_bytes")]
    device_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    intent_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    kind: i64,
}
#[derive(Deserialize)]
struct PlanSqlRow {
    #[serde(with = "serde_bytes")]
    plan_digest: Vec<u8>,
    phase: i64,
    #[serde(with = "serde_bytes")]
    chain_seq: Vec<u8>,
    affected_count: i64,
    #[serde(with = "serde_bytes")]
    applied_at_ms: Vec<u8>,
}
#[derive(Deserialize)]
struct ReservationSqlRow {
    #[serde(with = "serde_bytes")]
    pub_id: Vec<u8>,
    attempt: i64,
    #[serde(with = "serde_bytes")]
    intent_digest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    reserved_bytes: Vec<u8>,
    state: i64,
    #[serde(with = "serde_bytes")]
    expires_at_ms: Vec<u8>,
}
#[derive(Deserialize)]
struct ReservationChildSqlRow {
    #[serde(with = "serde_bytes")]
    pub_id: Vec<u8>,
    attempt: i64,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
}
#[derive(Deserialize)]
struct QueueSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    token: Vec<u8>,
    object_type: i64,
    #[serde(with = "serde_bytes")]
    wire_b3: Vec<u8>,
    account_generation: i64,
    #[serde(with = "serde_bytes")]
    wire_bytes: Vec<u8>,
}
#[derive(Deserialize)]
struct RestorePinSqlRow {
    #[serde(with = "serde_bytes")]
    pin_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    expires_at_ms: Vec<u8>,
}
#[derive(Deserialize)]
struct DeviceSqlRow {
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
}
#[derive(Deserialize)]
struct SessionIndexSqlRow {
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    registered_at_generation: i64,
    state: i64,
    #[serde(with = "serde_bytes")]
    terminal_root: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    last_settled_token_seq: Vec<u8>,
}
#[derive(Deserialize)]
struct SessionTailSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    #[serde(with = "serde_bytes")]
    claim_seq: Vec<u8>,
    upload: i64,
    protection: i64,
}
#[derive(Deserialize)]
struct SessionReseedSqlRow {
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
}
#[derive(Deserialize)]
struct SessionRecoverySqlRow {
    #[serde(with = "serde_bytes")]
    session_ref: Vec<u8>,
    registered_at_generation: i64,
    state: i64,
    #[serde(with = "serde_bytes")]
    terminal_root: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    last_settled_token_seq: Vec<u8>,
}
#[derive(Deserialize)]
struct GenerationRegistrySqlRow {
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    rank: Vec<u8>,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    parent_manifest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    closure: Vec<u8>,
    #[serde(with = "serde_bytes")]
    closure_bytes: Vec<u8>,
    state: i64,
    #[serde(with = "serde_bytes")]
    registered_at_ms: Vec<u8>,
    #[serde(with = "serde_bytes")]
    quarantined_at_ms: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    q_plan_digest: Option<Vec<u8>>,
    delete_completion: Option<i64>,
}
#[derive(Deserialize)]
struct DeleteAttributionSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    rank: Vec<u8>,
}
#[derive(Deserialize)]
struct RetireReceiptSqlRow {
    #[serde(with = "serde_bytes")]
    plan_digest: Vec<u8>,
    phase: i64,
    candidate_count: i64,
    #[serde(with = "serde_bytes")]
    recorded_at_ms: Vec<u8>,
}
#[derive(Deserialize)]
struct RankHiSqlRow {
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    rank_hi: Vec<u8>,
}

#[derive(Deserialize)]
struct BindingSqlRow {
    #[serde(with = "serde_bytes")]
    binding: Vec<u8>,
}

#[derive(Deserialize)]
struct ClaimSeqSqlRow {
    #[serde(with = "serde_bytes")]
    claim_seq: Vec<u8>,
}

#[derive(Deserialize)]
struct PutRegisterSqlRow {
    account_generation: i64,
    quota_bytes: String,
    used_bytes: String,
    upload_seq_hi: String,
    pin_generation: String,
    last_do_ms: String,
    purging: i64,
    reseed_inventory_pending: i64,
    session_protection_generation: String,
    usage_fold: String,
}

#[derive(Deserialize)]
struct MintStateSqlRow {
    account_generation: i64,
    #[serde(with = "serde_bytes")]
    last_do_ms: Vec<u8>,
    purging: i64,
    reseed_inventory_pending: i64,
    #[serde(with = "serde_bytes")]
    issued_tokens: Vec<u8>,
}

#[derive(Deserialize)]
struct LegacyMintStateSqlRow {
    account_generation: i64,
    last_do_ms: i64,
    purging: i64,
    reseed_inventory_pending: i64,
    issued_tokens: String,
}

#[derive(Deserialize)]
struct PurgeStateSqlRow {
    purging: i64,
}

#[derive(Deserialize)]
struct MintRosterMetaSqlRow {
    #[serde(with = "serde_bytes")]
    account_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    control_head: Vec<u8>,
    #[serde(with = "serde_bytes")]
    head_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    roster_digest: Vec<u8>,
}

#[derive(Deserialize)]
struct MintRosterDeviceSqlRow {
    #[serde(with = "serde_bytes")]
    signer_pubkey: Vec<u8>,
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
}

#[derive(Deserialize)]
struct MintChainSqlRow {
    #[serde(with = "serde_bytes")]
    seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}
#[derive(Deserialize)]
struct ChainReadSqlRow {
    #[serde(with = "serde_bytes")]
    seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}
#[derive(Deserialize)]
struct SeqSqlRow {
    #[serde(with = "serde_bytes")]
    seq: Vec<u8>,
}
#[derive(Deserialize)]
struct CountSqlRow {
    count: i64,
}
#[derive(Deserialize)]
struct AccountStateRegisterSqlRow {
    account_generation: i64,
    quota_bytes: String,
    used_bytes: String,
    current_plan: Option<String>,
    reseed_inventory_pending: i64,
    session_index_incomplete: i64,
    session_roots_attested: String,
    session_roots_attest_info: String,
    unresolved_authorizations: String,
    retention_n: i64,
    retention_migration_pending: i64,
    migration_pending_devices: String,
    registry_incomplete: String,
}
#[derive(Deserialize)]
struct AccountStateCountSqlRow {
    pending_r2_deletes: i64,
    registry_entries: i64,
    retirement_eligible: i64,
    retirement_quarantined: i64,
    retirement_deletes_pending: i64,
    invalid_registry_entries: i64,
}
#[derive(Deserialize)]
struct QuarantineSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    object_type: i64,
    state: i64,
    #[serde(with = "serde_bytes")]
    quarantined_at_ms: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    q_plan_digest: Option<Vec<u8>>,
}
#[derive(Deserialize)]
struct RegistryProjectionSqlRow {
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    rank: Vec<u8>,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    parent_manifest: Vec<u8>,
    #[serde(with = "serde_bytes")]
    closure_bytes: Vec<u8>,
    state: i64,
    #[serde(with = "serde_bytes")]
    registered_at_ms: Vec<u8>,
    #[serde(with = "serde_bytes")]
    quarantined_at_ms: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    q_plan_digest: Option<Vec<u8>>,
    delete_completion: Option<i64>,
}
#[derive(Deserialize)]
struct GcSnapshotSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    object_type: i64,
    state: i64,
    #[serde(with = "serde_bytes")]
    wire_bytes: Vec<u8>,
    #[serde(with = "serde_bytes")]
    upload_seq: Vec<u8>,
    #[serde(with = "serde_bytes")]
    quarantined_at_ms: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    q_plan_digest: Option<Vec<u8>>,
    gc_protected: i64,
}
#[derive(Deserialize)]
struct WireSqlRow {
    #[serde(with = "serde_bytes")]
    wire: Vec<u8>,
}
#[derive(Deserialize)]
struct ExistsSqlRow {
    present: i64,
}

#[derive(Deserialize)]
struct JournalIntentTailSqlRow {
    #[serde(with = "serde_bytes")]
    intent_seq: Vec<u8>,
}

#[derive(Deserialize)]
struct JournalIntentBindingSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    kind: i64,
}

#[derive(Deserialize)]
struct HistoricalObjectSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    object_type: i64,
    state: i64,
    #[serde(with = "serde_bytes")]
    wire_bytes: Vec<u8>,
}

#[derive(Deserialize)]
struct RetainedClosureObjectSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    state: i64,
}

#[derive(Deserialize)]
struct RetainedClosureSqlRow {
    #[serde(with = "serde_bytes")]
    closure: Vec<u8>,
}

#[derive(Deserialize)]
struct HistoricalParentLinkSqlRow {
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    parent_manifest: Vec<u8>,
}

#[derive(Deserialize)]
struct HistoricalRankSqlRow {
    #[serde(with = "serde_bytes")]
    rank_hi: Vec<u8>,
}

#[derive(Deserialize)]
struct ObjectReserveRefusalSqlRow {
    reason: i64,
}

#[derive(Deserialize)]
struct ObjectReserveExpiryCandidateSqlRow {
    ordinal: i64,
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    object_type: i64,
    state: i64,
    #[serde(with = "serde_bytes")]
    wire_bytes: Vec<u8>,
    #[serde(with = "serde_bytes")]
    wire_b3: Vec<u8>,
    #[serde(with = "serde_bytes")]
    upload_seq: Vec<u8>,
    pin_count: i64,
    #[serde(with = "serde_bytes")]
    quarantined_at_ms: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    q_plan_digest: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    binding: Option<Vec<u8>>,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct UsageFactSqlRow {
    fact_id: String,
    schema_version: String,
    account_id: String,
    service: String,
    resource: String,
    quantity: String,
    unit: String,
    period_start: String,
    period_end: String,
    emitted_at: String,
    meter_version: String,
    kind: String,
    supersedes: Option<String>,
    reason: Option<String>,
    state: String,
    created_at: i64,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_marker (version INTEGER PRIMARY KEY CHECK (version = 4));
CREATE TABLE IF NOT EXISTS registers (id INTEGER PRIMARY KEY CHECK (id = 1), payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS objects (object_id BLOB PRIMARY KEY, object_type INTEGER NOT NULL, state INTEGER NOT NULL CHECK (state IN (0,1,2,3)), wire_bytes BLOB NOT NULL, wire_b3 BLOB NOT NULL, upload_seq BLOB NOT NULL, pin_count INTEGER NOT NULL DEFAULT 0, quarantined_at_ms BLOB, q_plan_digest BLOB, binding BLOB);
CREATE INDEX IF NOT EXISTS objects_by_state ON objects(state);
CREATE INDEX IF NOT EXISTS objects_by_upload_seq ON objects(upload_seq);
CREATE TABLE IF NOT EXISTS retired_ids (object_id BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS control_chain (seq BLOB PRIMARY KEY, wire BLOB NOT NULL, committed_at_ms BLOB);
CREATE TABLE IF NOT EXISTS nonces (nonce BLOB PRIMARY KEY, expires_at_ms BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS nonces_by_expiry ON nonces(expires_at_ms);
CREATE TABLE IF NOT EXISTS mint_state (id INTEGER PRIMARY KEY CHECK (id = 1), account_generation INTEGER NOT NULL, last_do_ms BLOB NOT NULL, purging INTEGER NOT NULL, reseed_inventory_pending INTEGER NOT NULL, issued_tokens BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS mint_roster_meta (id INTEGER PRIMARY KEY CHECK (id = 1), account_id BLOB NOT NULL, control_head BLOB NOT NULL, head_seq BLOB NOT NULL, roster_digest BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS mint_roster_devices (signer_pubkey BLOB PRIMARY KEY, device_pseudonym BLOB NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS heads (device_pseudonym BLOB PRIMARY KEY, object_id BLOB NOT NULL, commit_hash BLOB NOT NULL, key_epoch INTEGER NOT NULL, encoding_id INTEGER NOT NULL, closure_complete INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS reservations (pub_id BLOB NOT NULL, attempt INTEGER NOT NULL, intent_digest BLOB NOT NULL, reserved_bytes BLOB NOT NULL, state INTEGER NOT NULL, expires_at_ms BLOB NOT NULL, PRIMARY KEY (pub_id, attempt));
CREATE INDEX IF NOT EXISTS reservations_by_expiry ON reservations(state, expires_at_ms);
CREATE TABLE IF NOT EXISTS reservation_pins (pub_id BLOB NOT NULL, attempt INTEGER NOT NULL, ordinal INTEGER NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (pub_id, attempt, ordinal));
CREATE INDEX IF NOT EXISTS reservation_pins_by_object ON reservation_pins(object_id);
CREATE TABLE IF NOT EXISTS reservation_uploads (pub_id BLOB NOT NULL, attempt INTEGER NOT NULL, ordinal INTEGER NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (pub_id, attempt, ordinal));
CREATE INDEX IF NOT EXISTS reservation_uploads_by_object ON reservation_uploads(object_id);
CREATE INDEX IF NOT EXISTS reservation_uploads_by_reservation_object ON reservation_uploads(pub_id, attempt, object_id);
CREATE INDEX IF NOT EXISTS reservation_pins_by_reservation_object ON reservation_pins(pub_id, attempt, object_id);
CREATE TABLE IF NOT EXISTS head_closures (device_pseudonym BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (device_pseudonym, object_id));
CREATE INDEX IF NOT EXISTS head_closures_by_object ON head_closures(object_id);
CREATE TABLE IF NOT EXISTS journal_intents (device_id BLOB NOT NULL, intent_seq BLOB NOT NULL, object_id BLOB NOT NULL, kind INTEGER NOT NULL, PRIMARY KEY (device_id, intent_seq));
CREATE INDEX IF NOT EXISTS journal_intents_by_object ON journal_intents(object_id);
CREATE TABLE IF NOT EXISTS pending_r2_delete (object_id BLOB PRIMARY KEY, token BLOB NOT NULL, object_type INTEGER NOT NULL, wire_b3 BLOB NOT NULL, account_generation INTEGER NOT NULL, wire_bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS restore_pins (pin_id BLOB NOT NULL, object_id BLOB NOT NULL, expires_at_ms BLOB NOT NULL, PRIMARY KEY (pin_id, object_id));
CREATE INDEX IF NOT EXISTS restore_pins_by_object ON restore_pins(object_id);
CREATE TABLE IF NOT EXISTS reseed_unconfirmed (device_pseudonym BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS applied_plans (plan_digest BLOB PRIMARY KEY, phase INTEGER NOT NULL, chain_seq BLOB NOT NULL, affected_count INTEGER NOT NULL, applied_at_ms BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS session_index (session_ref BLOB PRIMARY KEY, registered_at_generation INTEGER NOT NULL, state INTEGER NOT NULL, terminal_root BLOB, last_settled_token_seq BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS session_tail_ledger (object_id BLOB PRIMARY KEY, session_ref BLOB NOT NULL, claim_seq BLOB NOT NULL, upload INTEGER NOT NULL, protection INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS session_tail_by_session_claim ON session_tail_ledger(session_ref, claim_seq);
CREATE TABLE IF NOT EXISTS session_reseed_unacked (session_ref BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS session_recovery_records (ordinal INTEGER PRIMARY KEY, session_ref BLOB NOT NULL, registered_at_generation INTEGER NOT NULL, state INTEGER NOT NULL, terminal_root BLOB, last_settled_token_seq BLOB NOT NULL);
-- Retention registry rows are additive to the v4 schema. The migration
-- reservation constants above assign their ceremony versions centrally.
CREATE TABLE IF NOT EXISTS generation_registry (device_pseudonym BLOB NOT NULL, rank BLOB NOT NULL, manifest_id BLOB NOT NULL, parent_manifest BLOB NOT NULL, closure BLOB NOT NULL, closure_bytes BLOB NOT NULL, state INTEGER NOT NULL, registered_at_ms BLOB NOT NULL, quarantined_at_ms BLOB, q_plan_digest BLOB, delete_completion INTEGER, PRIMARY KEY (device_pseudonym, rank));
CREATE INDEX IF NOT EXISTS generation_registry_by_manifest ON generation_registry(manifest_id);
CREATE INDEX IF NOT EXISTS generation_registry_by_state_entry ON generation_registry(state, device_pseudonym, rank);
CREATE TABLE IF NOT EXISTS generation_registry_closures (device_pseudonym BLOB NOT NULL, rank BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (device_pseudonym, rank, object_id));
CREATE INDEX IF NOT EXISTS generation_registry_closures_by_object ON generation_registry_closures(object_id, device_pseudonym, rank);
CREATE TABLE IF NOT EXISTS generation_registry_closure_index_state (id INTEGER PRIMARY KEY CHECK (id = 1));
CREATE TABLE IF NOT EXISTS generation_registry_closure_blob_state (id INTEGER PRIMARY KEY CHECK (id = 1));
CREATE TABLE IF NOT EXISTS delete_attribution (object_id BLOB PRIMARY KEY, device_pseudonym BLOB NOT NULL, rank BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS retire_receipts (plan_digest BLOB PRIMARY KEY, phase INTEGER NOT NULL, candidate_count INTEGER NOT NULL, recorded_at_ms BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS rank_hi (device_pseudonym BLOB PRIMARY KEY, rank_hi BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS usage_facts (
    fact_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    account_id TEXT NOT NULL,
    service TEXT NOT NULL CHECK (service = 'engram'),
    resource TEXT NOT NULL,
    quantity TEXT NOT NULL,
    unit TEXT NOT NULL,
    period_start TEXT NOT NULL,
    period_end TEXT NOT NULL,
    emitted_at TEXT NOT NULL,
    meter_version TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('emission','correction')),
    supersedes TEXT,
    reason TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending','flagged')),
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS usage_facts_by_state ON usage_facts(state, created_at);
"#;

const NARROW_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS reservations_by_expiry ON reservations(state, expires_at_ms);
CREATE INDEX IF NOT EXISTS reservation_uploads_by_reservation_object ON reservation_uploads(pub_id, attempt, object_id);
CREATE INDEX IF NOT EXISTS reservation_pins_by_reservation_object ON reservation_pins(pub_id, attempt, object_id);
CREATE INDEX IF NOT EXISTS session_tail_by_session_claim ON session_tail_ledger(session_ref, claim_seq);
CREATE INDEX IF NOT EXISTS journal_intents_by_object ON journal_intents(object_id);
CREATE INDEX IF NOT EXISTS objects_by_upload_seq ON objects(upload_seq);
CREATE TABLE IF NOT EXISTS generation_registry_closures (device_pseudonym BLOB NOT NULL, rank BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (device_pseudonym, rank, object_id));
CREATE INDEX IF NOT EXISTS generation_registry_closures_by_object ON generation_registry_closures(object_id, device_pseudonym, rank);
CREATE TABLE IF NOT EXISTS generation_registry_closure_index_state (id INTEGER PRIMARY KEY CHECK (id = 1));
CREATE TABLE IF NOT EXISTS generation_registry_closure_blob_state (id INTEGER PRIMARY KEY CHECK (id = 1));
"#;

const JOURNAL_OBJECT_IS_LIVE: &str = "SELECT EXISTS(SELECT 1 FROM objects WHERE object_id=?1 AND object_type=?2 AND state=?3 LIMIT 1) AS present";
const JOURNAL_CHAIN_TAIL: &str =
    "SELECT intent_seq FROM journal_intents WHERE device_id=?1 ORDER BY intent_seq DESC LIMIT 1";
const JOURNAL_EXISTING_BINDING: &str =
    "SELECT object_id,kind FROM journal_intents WHERE device_id=?1 AND intent_seq=?2";
const GC_SNAPSHOT_SCAN: &str = "SELECT o.object_id,o.object_type,o.state,o.wire_bytes,o.upload_seq,o.quarantined_at_ms,o.q_plan_digest,CASE WHEN o.pin_count!=0 OR EXISTS(SELECT 1 FROM head_closures h WHERE h.object_id=o.object_id) OR EXISTS(SELECT 1 FROM restore_pins p WHERE p.object_id=o.object_id) OR EXISTS(SELECT 1 FROM reservation_pins rp JOIN reservations r ON r.pub_id=rp.pub_id AND r.attempt=rp.attempt WHERE rp.object_id=o.object_id AND r.state=0) OR EXISTS(SELECT 1 FROM reservation_uploads ru JOIN reservations r ON r.pub_id=ru.pub_id AND r.attempt=ru.attempt WHERE ru.object_id=o.object_id AND r.state=0) OR EXISTS(SELECT 1 FROM journal_intents j WHERE j.object_id=o.object_id) OR EXISTS(SELECT 1 FROM session_tail_ledger s WHERE s.object_id=o.object_id AND s.protection!=?1) OR EXISTS(SELECT 1 FROM generation_registry gr JOIN generation_registry_closures grc ON grc.device_pseudonym=gr.device_pseudonym AND grc.rank=gr.rank WHERE gr.state IN (0,1,2) AND grc.object_id=o.object_id) THEN 1 ELSE 0 END AS gc_protected FROM objects o WHERE +o.upload_seq>?2 AND +o.upload_seq<=?3 AND o.object_id>COALESCE(?4,x'') ORDER BY o.object_id LIMIT ?5";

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
    #[serde(default)]
    session_claim_seq_hi: Vec<(Vec<u8>, u64)>,
    #[serde(default)]
    handle_signing_key: [u8; 32],
    #[serde(default)]
    handle_key_generation: u32,
    #[serde(default)]
    authorization_seq_hi: u64,
    #[serde(default)]
    session_protection_generation: u64,
    #[serde(default)]
    session_index_incomplete: bool,
    #[serde(default)]
    session_roots_attested: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    #[serde(default)]
    session_roots_attest_info: Vec<(Vec<u8>, engram_core::cloud::gateway::SessionRootsAttestInfo)>,
    #[serde(default)]
    unresolved_authorizations: StoredUnresolvedAuthorizations,
    #[serde(default)]
    issued_tokens: Vec<engram_core::cloud::gateway::IssuedToken>,
    #[serde(default)]
    usage_emitted_watermark: u64,
    #[serde(default)]
    usage_fold: StorageFoldState,
    #[serde(default = "default_retention_n")]
    retention_n: u8,
    #[serde(default)]
    retention_migration_pending: bool,
    #[serde(default)]
    migration_pending_devices: Vec<Vec<u8>>,
    #[serde(default)]
    migration_registration_frontiers: Vec<(Vec<u8>, Vec<u8>)>,
    #[serde(default)]
    retention_registry_generation: Vec<(Vec<u8>, u64)>,
    #[serde(default)]
    last_retire_executed_at_ms: Vec<(Vec<u8>, u64)>,
    #[serde(default)]
    registry_incomplete: Vec<Vec<u8>>,
}

fn default_retention_n() -> u8 {
    1
}

#[derive(Debug, PartialEq, Eq)]
enum MigrationDecision {
    Fresh,
    V2,
    Unknown,
}

fn migrate_v3_schema(sql: &SqlStorage) -> Result<()> {
    exec(sql, "DROP TABLE schema_marker", vec![])?;
    exec(
        sql,
        "CREATE TABLE schema_marker (version INTEGER PRIMARY KEY CHECK (version = 4))",
        vec![],
    )?;
    exec(sql, "INSERT INTO schema_marker(version) VALUES(4)", vec![])
}

fn migration_decision(version: Option<u64>, has_gc_state: bool) -> MigrationDecision {
    match (version, has_gc_state) {
        (Some(2), true) => MigrationDecision::V2,
        (Some(_), _) => MigrationDecision::Unknown,
        (None, true) => MigrationDecision::Unknown,
        (None, false) => MigrationDecision::Fresh,
    }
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
thread_local! {
    static LAST_LOAD_ROWS: Cell<u64> = const { Cell::new(0) };
}

fn reset_load_rows() {
    LAST_LOAD_ROWS.with(|rows| rows.set(0));
}

fn add_load_rows(count: usize) {
    LAST_LOAD_ROWS.with(|rows| rows.set(rows.get().saturating_add(count as u64)));
}

pub fn take_last_load_rows() -> u64 {
    LAST_LOAD_ROWS.with(|rows| rows.replace(0))
}

fn ensure_statements(sql: &SqlStorage, statements: &str) -> Result<()> {
    for statement in statements
        .split(';')
        .map(str::trim)
        .filter(|statement| !statement.is_empty())
    {
        exec(sql, statement, vec![])?;
    }
    Ok(())
}

fn ensure_schema(sql: &SqlStorage) -> Result<()> {
    ensure_statements(sql, SCHEMA)
}

fn ensure_narrow_indexes(sql: &SqlStorage) -> Result<()> {
    ensure_statements(sql, NARROW_INDEXES)
}

/// Whether a persist must (re)create the durable schema before writing rows.
///
/// A non-empty `schema_marker` row at the current version proves a prior FULL
/// persist (`persist_full_rows`) completed and created every table and index,
/// so re-running the whole DDL batch is pure redundant work. The DDL is needed
/// only when the marker is absent (a fresh account) or a full reset is forced —
/// never on a warm delta persist. Kept pure so the warm-path skip is unit
/// testable without a live `SqlStorage` (the wasm32-only DO binding, which the
/// host test target cannot construct).
fn schema_ddl_required(schema_present: bool, bulk_reset: bool) -> bool {
    !schema_present || bulk_reset
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PersistMode {
    Full,
    Delta,
}

fn persist_mode(schema_present: bool, bulk_reset: bool) -> PersistMode {
    if schema_ddl_required(schema_present, bulk_reset) {
        PersistMode::Full
    } else {
        PersistMode::Delta
    }
}

fn schema_marker_version_to_write(mode: PersistMode) -> Option<i64> {
    match mode {
        PersistMode::Full => Some(V4_SCHEMA),
        PersistMode::Delta => None,
    }
}

fn migrated_commitment(coverage: &BTreeMap<String, u64>, seq: u64) -> Option<u64> {
    coverage.get(&seq.to_string()).copied()
}

fn hex_id<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        return Err(err(format!("bad {label}")));
    }
    let mut out = [0u8; N];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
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
fn u8_sql(value: i64, label: &str) -> Result<u8> {
    u8::try_from(value).map_err(|_| err(format!("invalid {label}")))
}
fn u32_sql(value: i64, label: &str) -> Result<u32> {
    u32::try_from(value).map_err(|_| err(format!("invalid {label}")))
}

fn bool_sql(value: i64, label: &str) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(err(format!("invalid {label}"))),
    }
}

#[derive(Debug, Clone)]
struct MintState {
    account_generation: u32,
    last_do_ms: u64,
    purging: bool,
    reseed_inventory_pending: bool,
    issued_tokens: Vec<IssuedToken>,
}

#[derive(Debug, Clone)]
struct PutRegister {
    account_generation: u32,
    quota_bytes: u64,
    used_bytes: u64,
    upload_seq_hi: u64,
    pin_generation: u64,
    last_do_ms: u64,
    purging: bool,
    reseed_inventory_pending: bool,
    session_protection_generation: u64,
    usage_fold: StorageFoldState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedPutMutation {
    Claim(PutClaimOk),
    Finalize(u64),
}

#[derive(Debug, Clone)]
pub struct PutMutation {
    pub account_generation: u32,
    pub object_id: [u8; 16],
    pub binding: UploadBinding,
    pub now_do_ms: u64,
    pub session_ref: Option<[u8; 16]>,
    pub claim_seq: Option<u64>,
    pub finalize: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedHeadCas;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedJournalIntentAppend {
    pub intent_seq: u64,
}

pub struct CommittedRegisterHistorical {
    pub registered: u32,
}

pub struct CommittedRegistrationComplete {
    pub device: [u8; 16],
    pub migration_complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedObjectReserve {
    Reserved,
    ReservationState(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub struct HeadCasRefusal {
    pub error: GatewayError,
    pub offenders: Vec<[u8; 16]>,
}

#[derive(Debug)]
pub struct CommittedDeviceAuth {
    pub token: String,
    pub now_do_ms: u64,
    pub receipt: IssuedToken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedAccountPurgeRequest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedQuotaAdjust {
    pub quota_bytes: u64,
}

const MAX_CONTROL_RECORD_BYTES: usize = 1024 * 1024;
const GC_SNAPSHOT_SCAN_BATCH_SIZE: usize = GC_SNAPSHOT_PAGE_SIZE;

struct AccountStateRegisters {
    account_generation: u32,
    quota_bytes: u64,
    used_bytes: u64,
    current_plan: Option<ActiveGcPlan>,
    reseed_inventory_pending: bool,
    session_index_incomplete: bool,
    session_roots_attested: BTreeMap<[u8; 16], BTreeSet<[u8; 16]>>,
    session_roots_attest_info: BTreeMap<[u8; 16], SessionRootsAttestInfo>,
    unresolved_authorizations: BTreeMap<([u8; 16], u8), u64>,
    retention_n: u8,
    retention_migration_pending: bool,
    migration_pending_devices: BTreeSet<[u8; 16]>,
    registry_incomplete: BTreeSet<[u8; 16]>,
}

impl Default for AccountStateRegisters {
    fn default() -> Self {
        Self {
            account_generation: 0,
            quota_bytes: 10 << 30,
            used_bytes: 0,
            current_plan: None,
            reseed_inventory_pending: false,
            session_index_incomplete: false,
            session_roots_attested: BTreeMap::new(),
            session_roots_attest_info: BTreeMap::new(),
            unresolved_authorizations: BTreeMap::new(),
            retention_n: default_retention_n(),
            retention_migration_pending: false,
            migration_pending_devices: BTreeSet::new(),
            registry_incomplete: BTreeSet::new(),
        }
    }
}

/// One device's head cell: manifest object id, commit hash, rank, and state.
///
/// Named because a four-tuple of two same-shaped ids and two small integers is
/// a positional trap for every reader after the author.
pub type HeadCell = ([u8; 16], [u8; 32], u32, u8);

#[derive(Debug, Clone)]
pub struct AccountStateRead {
    pub account_id: Option<[u8; 16]>,
    pub control_records: Vec<ControlRecord>,
    pub heads: BTreeMap<[u8; 16], HeadCell>,
    pub quarantines: Vec<QuarantineView>,
    pub current_plan: Option<ActiveGcPlan>,
    pub reseed_inventory_pending: bool,
    pub account_generation: u32,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub pending_r2_deletes: u64,
    pub retention_n: u8,
    pub retention_migration_pending: bool,
    pub migration_pending_devices: BTreeSet<[u8; 16]>,
    pub registry_incomplete: BTreeSet<[u8; 16]>,
    pub registry_entries: u64,
    pub retirement_eligible: u64,
    pub retirement_quarantined: u64,
    pub retirement_deletes_pending: u64,
    pub pending_session_reseed: BTreeSet<[u8; 16]>,
    pub session_index_incomplete: bool,
    pub missing_session_roots_attesters: Vec<[u8; 16]>,
    pub session_roots_attest_info: BTreeMap<[u8; 16], SessionRootsAttestInfo>,
    pub session_index: BTreeMap<[u8; 16], SessionIndexRow>,
    pub unresolved_authorizations: BTreeMap<([u8; 16], u8), u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryProjectionRead {
    pub account_id: Option<[u8; 16]>,
    pub entries: Vec<RegistryProjectionEntry>,
    pub next_rank: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct GcSnapshotRead {
    pub account_id: Option<[u8; 16]>,
    pub result: std::result::Result<GcSnapshotPage, GatewayError>,
}

pub struct ChainRead {
    sql: SqlStorage,
    next_seq: u64,
    last_seq: Option<u64>,
    quarantine_count: u64,
}

impl ChainRead {
    pub fn quarantine_count(&self) -> u64 {
        self.quarantine_count
    }

    fn next_chunk(mut self) -> Result<Option<(Vec<u8>, Self)>> {
        let Some(last_seq) = self.last_seq else {
            return Ok(None);
        };
        if self.next_seq > last_seq {
            return Ok(None);
        }
        let rows: Vec<ChainReadSqlRow> = self
            .sql
            .exec(
                "SELECT seq,substr(wire,1,?) AS wire FROM control_chain WHERE seq>=? AND seq<=? ORDER BY seq LIMIT 1",
                vec![
                    i64::try_from(MAX_CONTROL_RECORD_BYTES + 1)
                        .map_err(|_| err("control-record limit is not representable"))?
                        .into(),
                    be(self.next_seq).into(),
                    be(last_seq).into(),
                ],
            )?
            .to_array()?;
        let Some(row) = rows.into_iter().next() else {
            return Ok(None);
        };
        let seq = u64be(&row.seq)?;
        if seq > last_seq {
            return Err(err("control-chain cursor exceeded its read snapshot"));
        }
        if let Some(next_seq) = seq.checked_add(1) {
            self.next_seq = next_seq;
        } else {
            self.last_seq = None;
        }
        Ok(Some((frame_chain_wire(row.wire)?, self)))
    }

    pub fn into_stream(self) -> impl futures_util::Stream<Item = Result<Vec<u8>>> {
        futures_util::stream::try_unfold(self, |read| async move { read.next_chunk() })
    }
}

fn frame_chain_wire(wire: Vec<u8>) -> Result<Vec<u8>> {
    if wire.len() > MAX_CONTROL_RECORD_BYTES {
        return Err(err("control-chain record exceeds the wire limit"));
    }
    let length = u32::try_from(wire.len()).map_err(|_| err("control-chain record is too large"))?;
    let mut framed = Vec::with_capacity(4 + wire.len());
    framed.extend_from_slice(&length.to_le_bytes());
    framed.extend_from_slice(&wire);
    Ok(framed)
}

fn validate_issued_tokens(tokens: &[IssuedToken]) -> Result<()> {
    if tokens.len() > 64
        || tokens
            .windows(2)
            .any(|pair| pair[0].iat_ms > pair[1].iat_ms)
    {
        Err(err("mint receipt state is corrupt"))
    } else {
        Ok(())
    }
}

fn read_mint_state(sql: &SqlStorage) -> Result<Option<MintState>> {
    let rows: Vec<MintStateSqlRow> = sql
        .exec(
            "SELECT account_generation,last_do_ms,purging,reseed_inventory_pending,issued_tokens FROM mint_state WHERE id=1",
            None,
        )?
        .to_array()?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let issued_tokens: Vec<IssuedToken> = decode(&row.issued_tokens)?;
    validate_issued_tokens(&issued_tokens)?;
    Ok(Some(MintState {
        account_generation: u32_sql(row.account_generation, "mint account generation")?,
        last_do_ms: u64be(&row.last_do_ms)?,
        purging: bool_sql(row.purging, "mint purge flag")?,
        reseed_inventory_pending: bool_sql(
            row.reseed_inventory_pending,
            "mint inventory-reseed flag",
        )?,
        issued_tokens,
    }))
}

fn write_mint_state(sql: &SqlStorage, state: &MintState) -> Result<()> {
    exec(
        sql,
        "INSERT OR REPLACE INTO mint_state(id,account_generation,last_do_ms,purging,reseed_inventory_pending,issued_tokens) VALUES(1,?,?,?,?,?)",
        vec![
            (state.account_generation as i64).into(),
            be(state.last_do_ms).into(),
            (state.purging as i64).into(),
            (state.reseed_inventory_pending as i64).into(),
            encode(&state.issued_tokens)?.into(),
        ],
    )
}

fn parse_u64_text(value: &str, label: &str) -> Result<u64> {
    value.parse().map_err(|_| err(format!("invalid {label}")))
}

fn read_put_register(sql: &SqlStorage) -> Result<Option<PutRegister>> {
    let rows: Vec<PutRegisterSqlRow> = sql
        .exec(
            "SELECT CAST(json_extract(payload,'$.account_generation') AS INTEGER) AS account_generation,CAST(json_extract(payload,'$.quota_bytes') AS TEXT) AS quota_bytes,CAST(json_extract(payload,'$.used_bytes') AS TEXT) AS used_bytes,CAST(json_extract(payload,'$.upload_seq_hi') AS TEXT) AS upload_seq_hi,CAST(json_extract(payload,'$.pin_generation') AS TEXT) AS pin_generation,CAST(json_extract(payload,'$.last_do_ms') AS TEXT) AS last_do_ms,CAST(json_extract(payload,'$.purging') AS INTEGER) AS purging,CAST(json_extract(payload,'$.reseed_inventory_pending') AS INTEGER) AS reseed_inventory_pending,CAST(json_extract(payload,'$.session_protection_generation') AS TEXT) AS session_protection_generation,CAST(json_extract(payload,'$.usage_fold') AS TEXT) AS usage_fold FROM registers WHERE id=1",
            None,
        )?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(|row| {
            Ok(PutRegister {
                account_generation: u32_sql(row.account_generation, "put account generation")?,
                quota_bytes: parse_u64_text(&row.quota_bytes, "put quota")?,
                used_bytes: parse_u64_text(&row.used_bytes, "put used bytes")?,
                upload_seq_hi: parse_u64_text(&row.upload_seq_hi, "put upload sequence")?,
                pin_generation: parse_u64_text(&row.pin_generation, "put pin generation")?,
                last_do_ms: parse_u64_text(&row.last_do_ms, "put clock")?,
                purging: bool_sql(row.purging, "put purge flag")?,
                reseed_inventory_pending: bool_sql(
                    row.reseed_inventory_pending,
                    "put inventory-reseed flag",
                )?,
                session_protection_generation: parse_u64_text(
                    &row.session_protection_generation,
                    "put session protection generation",
                )?,
                usage_fold: serde_json::from_str(&row.usage_fold)
                    .map_err(|error| err(format!("put usage fold is corrupt: {error}")))?,
            })
        })
        .transpose()
}

fn write_put_register(sql: &SqlStorage, register: &PutRegister) -> Result<()> {
    exec(
        sql,
        "UPDATE registers SET payload=CAST(json_set(CAST(payload AS TEXT),'$.used_bytes',json(?),'$.upload_seq_hi',json(?),'$.pin_generation',json(?),'$.last_do_ms',json(?),'$.session_protection_generation',json(?),'$.usage_fold',json(?)) AS BLOB) WHERE id=1",
        vec![
            register.used_bytes.to_string().into(),
            register.upload_seq_hi.to_string().into(),
            register.pin_generation.to_string().into(),
            register.last_do_ms.to_string().into(),
            register.session_protection_generation.to_string().into(),
            serde_json::to_string(&register.usage_fold)
                .map_err(|error| err(format!("put usage fold encoding failed: {error}")))?
                .into(),
        ],
    )
}

fn read_session_claim_watermark(sql: &SqlStorage, session_ref: [u8; 16]) -> Result<Option<u64>> {
    let rows: Vec<ClaimSeqSqlRow> = sql
        .exec(
            "SELECT claim_seq FROM session_tail_ledger WHERE session_ref=? ORDER BY claim_seq DESC LIMIT 1",
            vec![session_ref.to_vec().into()],
        )?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(|row| u64be(&row.claim_seq))
        .transpose()
}

fn backfill_mint_state(sql: &SqlStorage) -> Result<Option<MintState>> {
    // SQLite extracts only the four scalar fence fields and the capped token
    // receipt list. The unbounded maps in the registers JSON never cross into
    // the Durable Object isolate on this path.
    let rows: Vec<LegacyMintStateSqlRow> = sql
        .exec(
            "SELECT CAST(json_extract(payload,'$.account_generation') AS INTEGER) AS account_generation,CAST(json_extract(payload,'$.last_do_ms') AS INTEGER) AS last_do_ms,CAST(json_extract(payload,'$.purging') AS INTEGER) AS purging,CAST(json_extract(payload,'$.reseed_inventory_pending') AS INTEGER) AS reseed_inventory_pending,COALESCE(CAST(json_extract(payload,'$.issued_tokens') AS TEXT),'[]') AS issued_tokens FROM registers WHERE id=1",
            None,
        )?
        .to_array()?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let issued_tokens: Vec<IssuedToken> = serde_json::from_str(&row.issued_tokens)
        .map_err(|error| err(format!("mint receipt state is corrupt: {error}")))?;
    validate_issued_tokens(&issued_tokens)?;
    let state = MintState {
        account_generation: u32_sql(row.account_generation, "mint account generation")?,
        last_do_ms: u64::try_from(row.last_do_ms).map_err(|_| err("invalid mint clock"))?,
        purging: bool_sql(row.purging, "mint purge flag")?,
        reseed_inventory_pending: bool_sql(
            row.reseed_inventory_pending,
            "mint inventory-reseed flag",
        )?,
        issued_tokens,
    };
    write_mint_state(sql, &state)?;
    Ok(Some(state))
}

fn read_purge_requested(sql: &SqlStorage) -> Result<bool> {
    let rows: Vec<PurgeStateSqlRow> = sql
        .exec(
            "SELECT CAST(json_extract(payload,'$.purging') AS INTEGER) AS purging FROM registers WHERE id=1",
            None,
        )?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(|row| bool_sql(row.purging, "purge flag"))
        .unwrap_or(Ok(false))
}

fn write_purge_register(sql: &SqlStorage, now_do_ms: u64) -> Result<()> {
    exec(
        sql,
        "UPDATE registers SET payload=CAST(json_set(CAST(payload AS TEXT),'$.purging',json('true'),'$.last_do_ms',json(?1)) AS BLOB) WHERE id=1",
        vec![now_do_ms.to_string().into()],
    )
}

pub fn purge_requested(state: &State) -> Result<bool> {
    let sql = state.storage().sql();
    prepare_narrow_schema(&sql)?;
    read_purge_requested(&sql)
}

fn roster_digest(roster: &RosterState) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"engram/mint-roster/v1");
    hasher.update(&roster.account_id);
    hasher.update(&roster.head);
    hasher.update(&roster.head_seq.to_be_bytes());
    for (key, pseudonym) in &roster.devices {
        hasher.update(key);
        hasher.update(pseudonym);
    }
    *hasher.finalize().as_bytes()
}

fn emit_roster_projection(sql: &SqlStorage, roster: Option<&RosterState>) -> Result<()> {
    exec(sql, "DELETE FROM mint_roster_devices", vec![])?;
    exec(sql, "DELETE FROM mint_roster_meta", vec![])?;
    let Some(roster) = roster else {
        return Ok(());
    };
    for (key, pseudonym) in &roster.devices {
        exec(
            sql,
            "INSERT INTO mint_roster_devices(signer_pubkey,device_pseudonym) VALUES(?,?)",
            vec![key.to_vec().into(), pseudonym.to_vec().into()],
        )?;
    }
    exec(
        sql,
        "INSERT INTO mint_roster_meta(id,account_id,control_head,head_seq,roster_digest) VALUES(1,?,?,?,?)",
        vec![
            roster.account_id.to_vec().into(),
            roster.head.to_vec().into(),
            be(roster.head_seq).into(),
            roster_digest(roster).to_vec().into(),
        ],
    )
}

fn latest_chain_head(sql: &SqlStorage) -> Result<Option<(u64, [u8; 32])>> {
    let rows: Vec<MintChainSqlRow> = sql
        .exec(
            "SELECT seq,wire FROM control_chain ORDER BY seq DESC LIMIT 1",
            None,
        )?
        .to_array()?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let seq = u64be(&row.seq)?;
    let record = record_from_bytes(&row.wire).ok_or_else(|| err("control head row is corrupt"))?;
    if record.seq != seq {
        return Err(err("control head sequence is corrupt"));
    }
    Ok(Some((seq, record_hash(&record))))
}

fn read_roster_projection(
    sql: &SqlStorage,
    latest: (u64, [u8; 32]),
) -> Result<Option<RosterState>> {
    let rows: Vec<MintRosterMetaSqlRow> = sql
        .exec(
            "SELECT account_id,control_head,head_seq,roster_digest FROM mint_roster_meta WHERE id=1",
            None,
        )?
        .to_array()?;
    let Some(meta) = rows.into_iter().next() else {
        return Ok(None);
    };
    let (Ok(account_id), Ok(control_head), Ok(head_seq), Ok(expected_digest)) = (
        meta.account_id.try_into(),
        meta.control_head.try_into(),
        u64be(&meta.head_seq),
        <Vec<u8> as TryInto<[u8; 32]>>::try_into(meta.roster_digest),
    ) else {
        return Ok(None);
    };
    // Ordinary control appends call DirtySet::mark_chain, which makes
    // generate_delta_plan emit RosterProjection in the same transaction as the
    // new chain row. Keep this comparison anyway: it is the fail-closed defence
    // for accounts created before roster projections existed, and for any
    // interrupted or externally repaired state where the derived cache did not
    // advance with its source chain.
    if (head_seq, control_head) != latest {
        return Ok(None);
    }
    let device_rows: Vec<MintRosterDeviceSqlRow> = sql
        .exec(
            "SELECT signer_pubkey,device_pseudonym FROM mint_roster_devices ORDER BY signer_pubkey",
            None,
        )?
        .to_array()?;
    let mut roster = RosterState {
        account_id,
        head: control_head,
        head_seq,
        ..Default::default()
    };
    for row in device_rows {
        let (Ok(key), Ok(pseudonym)) = (
            row.signer_pubkey.try_into(),
            row.device_pseudonym.try_into(),
        ) else {
            return Ok(None);
        };
        if roster.devices.insert(key, pseudonym).is_some() {
            return Ok(None);
        }
    }
    if roster.devices.is_empty() || roster_digest(&roster) != expected_digest {
        return Ok(None);
    }
    Ok(Some(roster))
}

fn rebuild_roster_projection(sql: &SqlStorage, latest: (u64, [u8; 32])) -> Result<RosterState> {
    let mut fold = RosterFold::default();
    // This exact SELECT rebuilds a missing roster projection, including for
    // accounts written before that cache existed. SqlCursor::next folds and
    // drops each control record, so the one-time replay is O(roster) memory and
    // never calls load() or reads the objects table.
    let cursor = sql.exec("SELECT seq,wire FROM control_chain ORDER BY seq", None)?;
    for row in cursor.next::<MintChainSqlRow>() {
        let row = row?;
        let seq = u64be(&row.seq)?;
        let record = record_from_bytes(&row.wire)
            .ok_or_else(|| err("control chain row is corrupt during roster backfill"))?;
        if record.seq != seq {
            return Err(err(
                "control chain sequence is corrupt during roster backfill",
            ));
        }
        fold.push(&record)
            .map_err(|error| err(format!("control chain backfill failed: {error:?}")))?;
    }
    let roster = fold
        .finish()
        .map_err(|error| err(format!("control chain backfill failed: {error:?}")))?;
    if (roster.head_seq, roster.head) != latest {
        return Err(err("control chain changed during roster backfill"));
    }
    emit_roster_projection(sql, Some(&roster))?;
    Ok(roster)
}

fn load_or_rebuild_roster(sql: &SqlStorage) -> Result<Option<RosterState>> {
    let Some(latest) = latest_chain_head(sql)? else {
        return Ok(None);
    };
    if let Some(roster) = read_roster_projection(sql, latest)? {
        return Ok(Some(roster));
    }
    rebuild_roster_projection(sql, latest).map(Some)
}

fn row_exists(sql: &SqlStorage, query: &str, args: Vec<SqlStorageValue>) -> Result<bool> {
    let rows: Vec<ExistsSqlRow> = sql.exec(query, args)?.to_array()?;
    match rows.first().map(|row| row.present) {
        Some(0) | None => Ok(false),
        Some(1) => Ok(true),
        _ => Err(err("invalid SQL existence result")),
    }
}

const HEAD_CAS_NEW_HEAD_MEMBER_COUNT: &str =
    "SELECT COUNT(*) AS count FROM reservation_uploads WHERE pub_id=?1 AND attempt=?2 AND object_id=?3";
const HEAD_CAS_UPLOAD_UNREGISTERED_COUNT: &str = "SELECT COUNT(*) AS count FROM reservation_uploads AS u LEFT JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND (o.object_id IS NULL OR o.binding IS NULL)";
const HEAD_CAS_UPLOAD_UNREGISTERED_OFFENDERS: &str = "SELECT u.object_id FROM reservation_uploads AS u LEFT JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND (o.object_id IS NULL OR o.binding IS NULL) ORDER BY u.object_id LIMIT 8";
const HEAD_CAS_UPLOAD_INVALID_BINDING_COUNT: &str = "SELECT COUNT(*) AS count FROM reservation_uploads AS u JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND o.binding IS NOT NULL AND json_valid(CAST(o.binding AS TEXT))=0";
const HEAD_CAS_UPLOAD_INVALID_BINDING_OFFENDERS: &str = "SELECT u.object_id FROM reservation_uploads AS u JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND o.binding IS NOT NULL AND json_valid(CAST(o.binding AS TEXT))=0 ORDER BY u.object_id LIMIT 8";
const HEAD_CAS_UPLOAD_BINDING_MISMATCH_COUNT: &str = "SELECT COUNT(*) AS count FROM reservation_uploads AS u JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND o.binding IS NOT NULL AND json_valid(CAST(o.binding AS TEXT))=1 AND (json_extract(CAST(o.binding AS TEXT),'$.pub_id') IS NOT json(?3) OR json_extract(CAST(o.binding AS TEXT),'$.attempt') IS NOT ?2)";
const HEAD_CAS_UPLOAD_BINDING_MISMATCH_OFFENDERS: &str = "SELECT u.object_id FROM reservation_uploads AS u JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND o.binding IS NOT NULL AND json_valid(CAST(o.binding AS TEXT))=1 AND (json_extract(CAST(o.binding AS TEXT),'$.pub_id') IS NOT json(?3) OR json_extract(CAST(o.binding AS TEXT),'$.attempt') IS NOT ?2) ORDER BY u.object_id LIMIT 8";
const HEAD_CAS_UPLOAD_NON_LIVE_COUNT: &str = "SELECT COUNT(*) AS count FROM reservation_uploads AS u LEFT JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND (o.object_id IS NULL OR o.state!=1)";
const HEAD_CAS_UPLOAD_NON_LIVE_OFFENDERS: &str = "SELECT u.object_id FROM reservation_uploads AS u LEFT JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND (o.object_id IS NULL OR o.state!=1) ORDER BY u.object_id LIMIT 8";
const HEAD_CAS_LOST_PIN_COUNT: &str = "SELECT COUNT(*) AS count FROM reservation_pins AS p LEFT JOIN objects AS o ON o.object_id=p.object_id WHERE p.pub_id=?1 AND p.attempt=?2 AND (o.object_id IS NULL OR o.state!=1 OR o.pin_count<=0)";
const HEAD_CAS_LOST_PIN_OFFENDERS: &str = "SELECT p.object_id FROM reservation_pins AS p LEFT JOIN objects AS o ON o.object_id=p.object_id WHERE p.pub_id=?1 AND p.attempt=?2 AND (o.object_id IS NULL OR o.state!=1 OR o.pin_count<=0) ORDER BY p.object_id LIMIT 8";
const HEAD_CAS_NEW_HEAD_MISSING_COUNT: &str =
    "SELECT COUNT(*) AS count FROM objects WHERE object_id=?1";
const HEAD_CAS_NEW_HEAD_WRONG_TYPE_COUNT: &str =
    "SELECT COUNT(*) AS count FROM objects WHERE object_id=?1 AND object_type!=?2";
const HEAD_CAS_CLOSURE_COUNT: &str = "WITH closure_ids(object_id) AS (SELECT object_id FROM reservation_pins INDEXED BY reservation_pins_by_reservation_object WHERE pub_id=?1 AND attempt=?2 GROUP BY object_id UNION ALL SELECT u.object_id FROM reservation_uploads AS u INDEXED BY reservation_uploads_by_reservation_object WHERE u.pub_id=?1 AND u.attempt=?2 AND NOT EXISTS (SELECT 1 FROM reservation_pins AS p INDEXED BY reservation_pins_by_reservation_object WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=u.object_id) GROUP BY u.object_id) SELECT COUNT(*) AS count FROM closure_ids";
const HEAD_CAS_CLOSURE_SAMPLE: &str = "WITH closure_ids(object_id) AS (SELECT object_id FROM reservation_pins INDEXED BY reservation_pins_by_reservation_object WHERE pub_id=?1 AND attempt=?2 GROUP BY object_id UNION ALL SELECT u.object_id FROM reservation_uploads AS u INDEXED BY reservation_uploads_by_reservation_object WHERE u.pub_id=?1 AND u.attempt=?2 AND NOT EXISTS (SELECT 1 FROM reservation_pins AS p INDEXED BY reservation_pins_by_reservation_object WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=u.object_id) GROUP BY u.object_id) SELECT object_id FROM closure_ids LIMIT 8";
const HEAD_CAS_CLOSURE_MISSING_COUNT: &str = "WITH closure_ids(object_id) AS (SELECT object_id FROM reservation_pins INDEXED BY reservation_pins_by_reservation_object WHERE pub_id=?1 AND attempt=?2 GROUP BY object_id UNION ALL SELECT u.object_id FROM reservation_uploads AS u INDEXED BY reservation_uploads_by_reservation_object WHERE u.pub_id=?1 AND u.attempt=?2 AND NOT EXISTS (SELECT 1 FROM reservation_pins AS p INDEXED BY reservation_pins_by_reservation_object WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=u.object_id) GROUP BY u.object_id) SELECT COUNT(*) AS count FROM closure_ids AS c LEFT JOIN objects AS o ON o.object_id=c.object_id WHERE c.object_id!=?3 AND o.object_id IS NULL";
const HEAD_CAS_CLOSURE_MISSING_OFFENDERS: &str = "WITH closure_ids(object_id) AS (SELECT object_id FROM reservation_pins INDEXED BY reservation_pins_by_reservation_object WHERE pub_id=?1 AND attempt=?2 GROUP BY object_id UNION ALL SELECT u.object_id FROM reservation_uploads AS u INDEXED BY reservation_uploads_by_reservation_object WHERE u.pub_id=?1 AND u.attempt=?2 AND NOT EXISTS (SELECT 1 FROM reservation_pins AS p INDEXED BY reservation_pins_by_reservation_object WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=u.object_id) GROUP BY u.object_id) SELECT c.object_id FROM closure_ids AS c LEFT JOIN objects AS o ON o.object_id=c.object_id WHERE c.object_id!=?3 AND o.object_id IS NULL LIMIT 8";
const HEAD_CAS_CLOSURE_NONCOLLECTIBLE_COUNT: &str = "WITH closure_ids(object_id) AS (SELECT object_id FROM reservation_pins INDEXED BY reservation_pins_by_reservation_object WHERE pub_id=?1 AND attempt=?2 GROUP BY object_id UNION ALL SELECT u.object_id FROM reservation_uploads AS u INDEXED BY reservation_uploads_by_reservation_object WHERE u.pub_id=?1 AND u.attempt=?2 AND NOT EXISTS (SELECT 1 FROM reservation_pins AS p INDEXED BY reservation_pins_by_reservation_object WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=u.object_id) GROUP BY u.object_id) SELECT COUNT(*) AS count FROM closure_ids AS c JOIN objects AS o ON o.object_id=c.object_id WHERE c.object_id!=?3 AND o.object_type NOT IN (0,1)";
const HEAD_CAS_CLOSURE_NONCOLLECTIBLE_OFFENDERS: &str = "WITH closure_ids(object_id) AS (SELECT object_id FROM reservation_pins INDEXED BY reservation_pins_by_reservation_object WHERE pub_id=?1 AND attempt=?2 GROUP BY object_id UNION ALL SELECT u.object_id FROM reservation_uploads AS u INDEXED BY reservation_uploads_by_reservation_object WHERE u.pub_id=?1 AND u.attempt=?2 AND NOT EXISTS (SELECT 1 FROM reservation_pins AS p INDEXED BY reservation_pins_by_reservation_object WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=u.object_id) GROUP BY u.object_id) SELECT c.object_id FROM closure_ids AS c JOIN objects AS o ON o.object_id=c.object_id WHERE c.object_id!=?3 AND o.object_type NOT IN (0,1) LIMIT 8";

const OBJECT_RESERVE_READ_RESERVATION: &str = "SELECT pub_id,attempt,intent_digest,reserved_bytes,state,expires_at_ms FROM reservations WHERE pub_id=?1 AND attempt=?2";
const OBJECT_RESERVE_READ_OBJECT: &str = "SELECT object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding FROM objects WHERE object_id=?1";
const OBJECT_RESERVE_INTENT_MISMATCH_COUNT: &str =
    "SELECT COUNT(*) AS count FROM reservations WHERE pub_id=?1 AND intent_digest!=?2";
const OBJECT_RESERVE_PIN_REFUSAL: &str = "SELECT CASE WHEN o.state=3 THEN 1 WHEN o.state=1 THEN 2 ELSE 3 END AS reason FROM reservation_pins AS p LEFT JOIN objects AS o ON o.object_id=p.object_id WHERE p.pub_id=?1 AND p.attempt=?2 AND (o.object_id IS NULL OR NOT (o.state=1 AND (o.object_type IN (0,1) OR (o.object_type=2 AND EXISTS (SELECT 1 FROM reservation_uploads AS u INDEXED BY reservation_uploads_by_reservation_object WHERE u.pub_id=p.pub_id AND u.attempt=p.attempt AND u.object_id=p.object_id LIMIT 1))))) ORDER BY p.ordinal LIMIT 1";
const OBJECT_RESERVE_UPLOAD_REFUSAL: &str = "SELECT CASE WHEN r.object_id IS NOT NULL THEN 1 WHEN o.state=3 THEN 2 ELSE 1 END AS reason FROM reservation_uploads AS u LEFT JOIN retired_ids AS r ON r.object_id=u.object_id LEFT JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND (r.object_id IS NOT NULL OR o.state=2 OR o.state=3 OR (o.state=1 AND o.object_type!=2)) ORDER BY u.ordinal LIMIT 1";
const OBJECT_RESERVE_PIN_OVERFLOW_COUNT: &str = "SELECT COUNT(*) AS count FROM (SELECT p.object_id FROM reservation_pins AS p INDEXED BY reservation_pins_by_reservation_object JOIN objects AS o ON o.object_id=p.object_id WHERE p.pub_id=?1 AND p.attempt=?2 GROUP BY p.object_id HAVING o.pin_count>4294967295-COUNT(*))";
const OBJECT_RESERVE_INCREMENT_PINS: &str = "UPDATE objects SET pin_count=pin_count+(SELECT COUNT(*) FROM reservation_pins AS p WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=objects.object_id) WHERE object_id IN (SELECT object_id FROM reservation_pins WHERE pub_id=?1 AND attempt=?2)";
const OBJECT_RESERVE_EXPIRE_RESERVATION: &str =
    "UPDATE reservations SET state=3 WHERE pub_id=?1 AND attempt=?2";
const OBJECT_RESERVE_EXPIRY_PENDING_BATCH: &str = "SELECT u.ordinal,o.object_id,o.object_type,o.state,o.wire_bytes,o.wire_b3,o.upload_seq,o.pin_count,o.quarantined_at_ms,o.q_plan_digest,o.binding FROM reservation_uploads AS u JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND u.ordinal>?3 AND o.state=0 AND o.pin_count=0 AND o.binding IS NOT NULL ORDER BY u.ordinal LIMIT 128";
const OBJECT_RESERVE_RELEASE_EXPIRED_PINS: &str = "UPDATE objects SET pin_count=MAX(pin_count-(SELECT COUNT(*) FROM reservation_pins AS p WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=objects.object_id),0) WHERE object_id IN (SELECT object_id FROM reservation_pins WHERE pub_id=?1 AND attempt=?2)";
const OBJECT_RESERVE_EXPIRED_RESERVATIONS: &str = "SELECT pub_id,attempt,intent_digest,reserved_bytes,state,expires_at_ms FROM reservations INDEXED BY reservations_by_expiry WHERE state=0 AND expires_at_ms<=?1";

fn query_count(sql: &SqlStorage, query: &str, args: Vec<SqlStorageValue>) -> Result<u64> {
    let row: CountSqlRow = sql.exec(query, args)?.one()?;
    u64::try_from(row.count).map_err(|_| err("invalid SQL predicate count"))
}

fn read_historical_objects(
    sql: &SqlStorage,
    object_ids: &BTreeSet<[u8; 16]>,
) -> Result<BTreeMap<[u8; 16], RegisterHistoricalObject>> {
    let mut objects = BTreeMap::new();
    let ids = object_ids.iter().copied().collect::<Vec<_>>();
    for batch in ids.chunks(KEYED_OBJECT_LOOKUP_KEY_CAPACITY) {
        let first_key_binding = KEYED_OBJECT_LOOKUP_FIXED_BINDINGS + 1;
        let placeholders = (first_key_binding..first_key_binding + batch.len())
            .map(|position| format!("?{position}"))
            .collect::<Vec<_>>()
            .join(",");
        let query = format!(
            "SELECT object_id,object_type,state,wire_bytes FROM objects WHERE object_id IN ({placeholders})"
        );
        let args = batch
            .iter()
            .map(|object_id| object_id.to_vec().into())
            .collect::<Vec<SqlStorageValue>>();
        let rows: Vec<HistoricalObjectSqlRow> = sql.exec(&query, args)?.to_array()?;
        for row in rows {
            let object_id = id(row.object_id, "historical object id")?;
            let live = match row.state {
                0 | 2 | 3 => false,
                1 => true,
                _ => return Err(err("unknown historical object lifecycle")),
            };
            objects.insert(
                object_id,
                RegisterHistoricalObject {
                    live,
                    object_type: u8_sql(row.object_type, "historical object type")?,
                    bytes: u64be(&row.wire_bytes)?,
                },
            );
        }
    }
    Ok(objects)
}

fn read_retained_closure_members_live(
    sql: &SqlStorage,
    object_ids: &BTreeSet<[u8; 16]>,
) -> Result<bool> {
    let ids = object_ids.iter().copied().collect::<Vec<_>>();
    let mut all_live = true;
    for batch in ids.chunks(KEYED_OBJECT_LOOKUP_KEY_CAPACITY) {
        let first_key_binding = KEYED_OBJECT_LOOKUP_FIXED_BINDINGS + 1;
        let placeholders = (first_key_binding..first_key_binding + batch.len())
            .map(|position| format!("?{position}"))
            .collect::<Vec<_>>()
            .join(",");
        let query =
            format!("SELECT object_id,state FROM objects WHERE object_id IN ({placeholders})");
        let args = batch
            .iter()
            .map(|object_id| object_id.to_vec().into())
            .collect::<Vec<SqlStorageValue>>();
        let rows: Vec<RetainedClosureObjectSqlRow> = sql.exec(&query, args)?.to_array()?;
        if rows.len() != batch.len() {
            all_live = false;
        }
        for row in rows {
            id::<16>(row.object_id, "retained closure object id")?;
            match row.state {
                1 => {}
                0 | 2 | 3 => all_live = false,
                _ => return Err(err("unknown retained closure object lifecycle")),
            }
        }
    }
    Ok(all_live)
}

fn query_offenders(
    sql: &SqlStorage,
    query: &str,
    args: Vec<SqlStorageValue>,
) -> Result<Vec<[u8; 16]>> {
    let rows: Vec<IdSqlRow> = sql.exec(query, args)?.to_array()?;
    rows.into_iter()
        .map(|row| id(row.object_id, "head CAS offending object"))
        .collect()
}

fn object_reserve_refusal_reason(
    sql: &SqlStorage,
    query: &str,
    pub_id: [u8; 16],
    attempt: u32,
) -> Result<Option<i64>> {
    let rows: Vec<ObjectReserveRefusalSqlRow> = sql
        .exec(query, vec![pub_id.to_vec().into(), (attempt as i64).into()])?
        .to_array()?;
    Ok(rows.into_iter().next().map(|row| row.reason))
}

fn sql_blob_u64_expression(column: &str) -> String {
    const POWERS: [u64; 16] = [
        1_152_921_504_606_846_976,
        72_057_594_037_927_936,
        4_503_599_627_370_496,
        281_474_976_710_656,
        17_592_186_044_416,
        1_099_511_627_776,
        68_719_476_736,
        4_294_967_296,
        268_435_456,
        16_777_216,
        1_048_576,
        65_536,
        4_096,
        256,
        16,
        1,
    ];
    POWERS
        .iter()
        .enumerate()
        .map(|(index, power)| {
            format!(
                "(instr('0123456789ABCDEF',substr(hex({column}),{},1))-1)*{power}",
                index + 1
            )
        })
        .collect::<Vec<_>>()
        .join("+")
}

fn sql_object_id_json_expression(column: &str) -> String {
    let bytes = (0..16)
        .map(|index| {
            let high = index * 2 + 1;
            let low = high + 1;
            format!(
                "(instr('0123456789ABCDEF',substr(hex({column}),{high},1))-1)*16+(instr('0123456789ABCDEF',substr(hex({column}),{low},1))-1)"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("json_array({bytes})")
}

const REGISTRY_CLOSURE_TABLE: &str = "generation_registry_closures";
const REGISTRY_CLOSURE_BLOB_TABLE: &str = "generation_registry_closures_blob";
const REGISTRY_CLOSURE_TEXT_TABLE: &str = "generation_registry_closures_text";
const REGISTRY_CLOSURE_OBJECT_INDEX: &str = "generation_registry_closures_by_object";
const REGISTRY_CLOSURE_BLOB_STATE: &str = "generation_registry_closure_blob_state";

fn table_exists_count_sql(table: &str) -> String {
    format!("SELECT COUNT(*) AS count FROM sqlite_schema WHERE type='table' AND name='{table}'")
}

fn closure_object_declared_type_count_sql(table: &str, declared_type: &str) -> String {
    format!(
        "SELECT COUNT(*) AS count FROM pragma_table_info('{table}') WHERE name='object_id' AND upper(type)='{declared_type}'"
    )
}

fn invalid_text_closure_ids_count_sql(table: &str) -> String {
    format!(
        "SELECT COUNT(*) AS count FROM {table} WHERE typeof(object_id)!='text' OR length(object_id)!=32 OR object_id GLOB '*[^0-9A-Fa-f]*' OR unhex(object_id) IS NULL OR length(unhex(object_id))!=16"
    )
}

fn invalid_blob_closure_ids_count_sql(table: &str) -> String {
    format!(
        "SELECT COUNT(*) AS count FROM {table} WHERE typeof(object_id)!='blob' OR length(object_id)!=16"
    )
}

fn missing_converted_closure_ids_count_sql(source: &str, target: &str) -> String {
    format!(
        "SELECT COUNT(*) AS count FROM {source} AS old WHERE NOT EXISTS (SELECT 1 FROM {target} AS new WHERE new.device_pseudonym=old.device_pseudonym AND new.rank=old.rank AND new.object_id=unhex(old.object_id))"
    )
}

fn registry_closure_table_sql(table: &str) -> String {
    format!(
        "CREATE TABLE {table} (device_pseudonym BLOB NOT NULL, rank BLOB NOT NULL, object_id BLOB NOT NULL, PRIMARY KEY (device_pseudonym, rank, object_id))"
    )
}

// Convert the durable projection itself rather than reconstructing it from the
// registry JSON. Keeping the renamed TEXT table until count and membership
// checks pass makes the exact previously protected set the migration authority
// and leaves an intact retry source if the cutover is interrupted.
fn run_registry_closure_blob_migration<E>(
    execute: &mut impl FnMut(&str) -> std::result::Result<(), E>,
    count: &mut impl FnMut(&str) -> std::result::Result<u64, E>,
    migration_error: impl Fn(&str) -> E,
) -> std::result::Result<(), E> {
    let legacy_exists = count(&table_exists_count_sql(REGISTRY_CLOSURE_TEXT_TABLE))? != 0;
    let source = if legacy_exists {
        REGISTRY_CLOSURE_TEXT_TABLE
    } else if count(&closure_object_declared_type_count_sql(
        REGISTRY_CLOSURE_TABLE,
        "BLOB",
    ))? == 1
    {
        if count(&invalid_blob_closure_ids_count_sql(REGISTRY_CLOSURE_TABLE))? != 0 {
            return Err(migration_error(
                "generation registry closure BLOB index contains an invalid object id",
            ));
        }
        return Ok(());
    } else {
        if count(&closure_object_declared_type_count_sql(
            REGISTRY_CLOSURE_TABLE,
            "TEXT",
        ))? != 1
        {
            return Err(migration_error(
                "generation registry closure object id has an unknown declared type",
            ));
        }
        REGISTRY_CLOSURE_TABLE
    };

    if count(&closure_object_declared_type_count_sql(source, "TEXT"))? != 1 {
        return Err(migration_error(
            "generation registry closure migration source is not the expected TEXT table",
        ));
    }
    if count(&invalid_text_closure_ids_count_sql(source))? != 0 {
        return Err(migration_error(
            "generation registry closure object id cannot be converted to a 16-byte BLOB",
        ));
    }

    let source_count = count(&format!("SELECT COUNT(*) AS count FROM {source}"))?;
    execute(&format!(
        "DROP TABLE IF EXISTS {REGISTRY_CLOSURE_BLOB_TABLE}"
    ))?;
    execute(&registry_closure_table_sql(REGISTRY_CLOSURE_BLOB_TABLE))?;
    execute(&format!(
        "INSERT INTO {REGISTRY_CLOSURE_BLOB_TABLE}(device_pseudonym,rank,object_id) SELECT device_pseudonym,rank,unhex(object_id) FROM {source}"
    ))?;
    if count(&format!(
        "SELECT COUNT(*) AS count FROM {REGISTRY_CLOSURE_BLOB_TABLE}"
    ))? != source_count
        || count(&invalid_blob_closure_ids_count_sql(
            REGISTRY_CLOSURE_BLOB_TABLE,
        ))? != 0
        || count(&missing_converted_closure_ids_count_sql(
            source,
            REGISTRY_CLOSURE_BLOB_TABLE,
        ))? != 0
    {
        return Err(migration_error(
            "generation registry closure BLOB candidate does not preserve every source row",
        ));
    }

    execute(&format!(
        "DROP INDEX IF EXISTS {REGISTRY_CLOSURE_OBJECT_INDEX}"
    ))?;
    if source == REGISTRY_CLOSURE_TABLE {
        execute(&format!(
            "ALTER TABLE {REGISTRY_CLOSURE_TABLE} RENAME TO {REGISTRY_CLOSURE_TEXT_TABLE}"
        ))?;
    } else {
        execute(&format!("DROP TABLE IF EXISTS {REGISTRY_CLOSURE_TABLE}"))?;
    }
    execute(&format!(
        "ALTER TABLE {REGISTRY_CLOSURE_BLOB_TABLE} RENAME TO {REGISTRY_CLOSURE_TABLE}"
    ))?;
    execute(&format!(
        "CREATE INDEX {REGISTRY_CLOSURE_OBJECT_INDEX} ON {REGISTRY_CLOSURE_TABLE}(object_id, device_pseudonym, rank)"
    ))?;

    if count(&format!(
        "SELECT COUNT(*) AS count FROM {REGISTRY_CLOSURE_TABLE}"
    ))? != source_count
        || count(&invalid_blob_closure_ids_count_sql(REGISTRY_CLOSURE_TABLE))? != 0
        || count(&missing_converted_closure_ids_count_sql(
            REGISTRY_CLOSURE_TEXT_TABLE,
            REGISTRY_CLOSURE_TABLE,
        ))? != 0
    {
        return Err(migration_error(
            "generation registry closure BLOB cutover failed membership verification",
        ));
    }
    execute(&format!("DROP TABLE {REGISTRY_CLOSURE_TEXT_TABLE}"))
}

fn migrate_registry_closure_object_ids(sql: &SqlStorage) -> Result<()> {
    if row_exists(
        sql,
        &format!(
            "SELECT EXISTS(SELECT 1 FROM {REGISTRY_CLOSURE_BLOB_STATE} WHERE id=1) AS present"
        ),
        vec![],
    )? {
        return Ok(());
    }
    run_registry_closure_blob_migration(
        &mut |statement| exec(sql, statement, vec![]),
        &mut |query| query_count(sql, query, vec![]),
        |message| err(message),
    )?;
    exec(
        sql,
        &format!("INSERT INTO {REGISTRY_CLOSURE_BLOB_STATE}(id) VALUES(1)"),
        vec![],
    )
}

fn registry_closure_member_blob_expression(column: &str) -> String {
    let format = "%02X".repeat(16);
    let bytes = (0..16)
        .map(|index| format!("json_extract({column},'$[{index}]')"))
        .collect::<Vec<_>>()
        .join(",");
    format!("unhex(printf('{format}',{bytes}))")
}

fn invalid_registry_closure_members_count_sql(restrict_to_entry: bool) -> String {
    let restriction = if restrict_to_entry {
        "g.device_pseudonym=?1 AND g.rank=?2 AND "
    } else {
        ""
    };
    format!(
        "SELECT COUNT(*) AS count FROM generation_registry AS g,json_each(CAST(g.closure AS TEXT)) AS member WHERE {restriction}(json_type(member.value)!='array' OR json_array_length(member.value)!=16 OR EXISTS(SELECT 1 FROM json_each(member.value) AS byte WHERE byte.type!='integer' OR byte.value<0 OR byte.value>255))"
    )
}

fn registry_closure_backfill_sql(restrict_to_entry: bool) -> String {
    let object_id = registry_closure_member_blob_expression("member.value");
    let restriction = if restrict_to_entry {
        " WHERE g.device_pseudonym=?1 AND g.rank=?2"
    } else {
        ""
    };
    format!(
        "INSERT OR IGNORE INTO generation_registry_closures(object_id,device_pseudonym,rank) SELECT {object_id},g.device_pseudonym,g.rank FROM generation_registry AS g,json_each(CAST(g.closure AS TEXT)) AS member{restriction}"
    )
}

fn backfill_registry_closures(sql: &SqlStorage, entry: Option<([u8; 16], u64)>) -> Result<()> {
    let args = entry
        .map(|(device, rank)| vec![device.to_vec().into(), be(rank).into()])
        .unwrap_or_default();
    if query_count(
        sql,
        &invalid_registry_closure_members_count_sql(entry.is_some()),
        args.clone(),
    )? != 0
    {
        return Err(err(
            "generation registry closure JSON contains an invalid object id",
        ));
    }
    exec(sql, &registry_closure_backfill_sql(entry.is_some()), args)
}

fn rebuild_registry_closure_index(sql: &SqlStorage) -> Result<()> {
    exec(sql, "DELETE FROM generation_registry_closures", vec![])?;
    backfill_registry_closures(sql, None)?;
    exec(
        sql,
        "INSERT OR REPLACE INTO generation_registry_closure_index_state(id) VALUES(1)",
        vec![],
    )
}

fn ensure_registry_closure_index(sql: &SqlStorage) -> Result<()> {
    migrate_registry_closure_object_ids(sql)?;
    let ready = row_exists(
        sql,
        "SELECT EXISTS(SELECT 1 FROM generation_registry_closure_index_state WHERE id=1) AS present",
        vec![],
    )?;
    if ready {
        Ok(())
    } else {
        // Older v4 accounts stored each closure only as JSON. Expand that data
        // once so inventory rows can use an indexed point lookup thereafter.
        rebuild_registry_closure_index(sql)
    }
}

fn prepare_narrow_schema(sql: &SqlStorage) -> Result<()> {
    let mut marker: Vec<MarkerSqlRow> = sql
        .exec("SELECT version FROM schema_marker LIMIT 1", None)
        .and_then(|cursor| cursor.to_array())
        .unwrap_or_default();
    if marker.is_empty() {
        ensure_schema(sql)?;
        marker = sql
            .exec("SELECT version FROM schema_marker LIMIT 1", None)?
            .to_array()?;
    } else {
        // Existing v4 accounts can predate the narrow lookup indexes. Creating
        // only those indexes avoids replaying the full DDL batch on every
        // per-object leg.
        ensure_narrow_indexes(sql)?;
    }
    if let Some(marker) = marker.first() {
        if marker.version == V3_SCHEMA {
            migrate_v3_schema(sql)?;
        } else if marker.version != V4_SCHEMA {
            return Err(err("account DO schema version mismatch"));
        }
        ensure_registry_closure_index(sql)?;
    }
    Ok(())
}

fn read_register_state(sql: &SqlStorage) -> Result<RegisterState> {
    let rows: Vec<RegisterSqlRow> = sql
        .exec("SELECT payload FROM registers WHERE id=1", None)?
        .to_array()?;
    decode(
        rows.first()
            .ok_or_else(|| err("v4 registers row is missing"))?
            .payload
            .as_slice(),
    )
}

fn persist_register_payload(sql: &SqlStorage, payload: &[u8]) -> Result<()> {
    exec(
        sql,
        "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?)",
        vec![payload.to_vec().into()],
    )
}

fn persist_register_state(sql: &SqlStorage, register: &RegisterState) -> Result<()> {
    persist_register_payload(sql, &encode(register)?)
}

fn read_account_id(sql: &SqlStorage) -> Result<Option<[u8; 16]>> {
    let rows: Vec<WireSqlRow> = sql
        .exec("SELECT wire FROM control_chain ORDER BY seq LIMIT 1", None)?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(|row| {
            let record = record_from_bytes(&row.wire)
                .ok_or_else(|| err("account genesis is missing or malformed"))?;
            match record.body {
                engram_core::control::RecordBody::Genesis { account_id, .. } => Ok(account_id),
                _ => Err(err("account genesis is missing or malformed")),
            }
        })
        .transpose()
}

fn entry_state_from_sql(state: i64) -> Result<EntryState> {
    match state {
        0 => Ok(EntryState::ActiveRetained),
        1 => Ok(EntryState::RetirementEligible),
        2 => Ok(EntryState::Quarantined),
        3 => Ok(EntryState::DeletePending),
        4 => Ok(EntryState::RetiredMetadata),
        _ => Err(err("unknown generation registry lifecycle")),
    }
}

fn registry_projection_from_sql_row(
    row: RegistryProjectionSqlRow,
    registry_generation: u64,
) -> Result<RegistryProjectionEntry> {
    Ok(RegistryProjectionEntry {
        device: id(row.device_pseudonym, "registry projection device")?,
        rank: u64be(&row.rank)?,
        manifest_id: id(row.manifest_id, "registry projection manifest")?,
        parent_manifest: id(row.parent_manifest, "registry projection parent manifest")?,
        state: entry_state_from_sql(row.state)?,
        closure_bytes: u64be(&row.closure_bytes)?,
        registered_at_ms: u64be(&row.registered_at_ms)?,
        quarantined_at_ms: row.quarantined_at_ms.as_deref().map(u64be).transpose()?,
        q_plan_digest: row
            .q_plan_digest
            .map(|digest| id(digest, "registry projection Q digest"))
            .transpose()?,
        delete_completion: row
            .delete_completion
            .map(|count| u32_sql(count, "registry projection delete completion"))
            .transpose()?,
        registry_generation,
    })
}

fn gc_snapshot_from_sql_row(row: GcSnapshotSqlRow) -> Result<GcSnapshotRow> {
    let state = match row.state {
        0 => ObjectState::UploadPending,
        1 => ObjectState::Live,
        2 => ObjectState::Quarantined {
            plan_digest: id(
                row.q_plan_digest
                    .clone()
                    .ok_or_else(|| err("missing snapshot quarantine digest"))?,
                "snapshot quarantine digest",
            )?,
            quarantined_at_ms: u64be(
                row.quarantined_at_ms
                    .as_deref()
                    .ok_or_else(|| err("missing snapshot quarantine timestamp"))?,
            )?,
        },
        3 => ObjectState::DeletePending,
        _ => return Err(err("unknown snapshot object lifecycle")),
    };
    let (q_plan_digest, quarantined_at_ms) = match &state {
        ObjectState::Quarantined {
            plan_digest,
            quarantined_at_ms,
        } => (Some(*plan_digest), Some(*quarantined_at_ms)),
        _ => (None, None),
    };
    Ok(GcSnapshotRow {
        object_id: id(row.object_id, "snapshot object id")?,
        object_type: u8_sql(row.object_type, "snapshot object type")?,
        state,
        wire_bytes: u64be(&row.wire_bytes)?,
        upload_seq: u64be(&row.upload_seq)?,
        gc_protected: bool_sql(row.gc_protected, "snapshot protection flag")?,
        q_plan_digest,
        quarantined_at_ms,
        delete_not_before_ms: quarantined_at_ms.map(|at| at.saturating_add(GC_GRACE_MS)),
    })
}

fn object_from_sql_row(row: ObjectSqlRow) -> Result<([u8; 16], ObjectRow, Option<UploadBinding>)> {
    let object_id = id(row.object_id, "object id")?;
    let state = match row.state {
        0 => ObjectState::UploadPending,
        1 => ObjectState::Live,
        2 => ObjectState::Quarantined {
            plan_digest: id(
                row.q_plan_digest
                    .ok_or_else(|| err("missing quarantine digest"))?,
                "quarantine digest",
            )?,
            quarantined_at_ms: u64be(
                &row.quarantined_at_ms
                    .ok_or_else(|| err("missing quarantine timestamp"))?,
            )?,
        },
        3 => ObjectState::DeletePending,
        _ => return Err(err("unknown object lifecycle")),
    };
    let object = ObjectRow {
        bytes: u64be(&row.wire_bytes)?,
        pin_count: u32_sql(row.pin_count, "pin count")?,
        object_type: u8_sql(row.object_type, "object type")?,
        upload_seq: u64be(&row.upload_seq)?,
        wire_b3: id(row.wire_b3, "object digest")?,
        state,
    };
    let binding = row.binding.map(|binding| decode(&binding)).transpose()?;
    Ok((object_id, object, binding))
}

fn read_object(
    sql: &SqlStorage,
    object_id: [u8; 16],
) -> Result<Option<(ObjectRow, Option<UploadBinding>)>> {
    let rows: Vec<ObjectSqlRow> = sql
        .exec(OBJECT_RESERVE_READ_OBJECT, vec![object_id.to_vec().into()])?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(object_from_sql_row)
        .transpose()
        .map(|row| row.map(|(_, object, binding)| (object, binding)))
}

fn write_object(
    sql: &SqlStorage,
    object_id: [u8; 16],
    object: &ObjectRow,
    binding: Option<&UploadBinding>,
) -> Result<()> {
    let (state, quarantined_at_ms, q_plan_digest) = match object.state {
        ObjectState::UploadPending => (0, None, None),
        ObjectState::Live => (1, None, None),
        ObjectState::Quarantined {
            plan_digest,
            quarantined_at_ms,
        } => (2, Some(be(quarantined_at_ms)), Some(plan_digest.to_vec())),
        ObjectState::DeletePending => (3, None, None),
    };
    exec(
        sql,
        "INSERT OR REPLACE INTO objects(object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding) VALUES(?,?,?,?,?,?,?,?,?,?)",
        vec![
            object_id.to_vec().into(),
            (object.object_type as i64).into(),
            state.into(),
            be(object.bytes).into(),
            object.wire_b3.to_vec().into(),
            be(object.upload_seq).into(),
            (object.pin_count as i64).into(),
            quarantined_at_ms.into(),
            q_plan_digest.into(),
            binding.map(encode).transpose()?.into(),
        ],
    )
}

fn read_reservation(
    sql: &SqlStorage,
    pub_id: [u8; 16],
    attempt: u32,
) -> Result<Option<ReservationRow>> {
    let rows: Vec<ReservationSqlRow> = sql
        .exec(
            OBJECT_RESERVE_READ_RESERVATION,
            vec![pub_id.to_vec().into(), (attempt as i64).into()],
        )?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(|row| {
            Ok(ReservationRow {
                pub_id: id(row.pub_id, "reservation")?,
                attempt: u32_sql(row.attempt, "reservation attempt")?,
                intent_digest: id(row.intent_digest, "reservation digest")?,
                bytes: u64be(&row.reserved_bytes)?,
                pins: Vec::new(),
                upload_ids: Vec::new(),
                state: u8_sql(row.state, "reservation state")?,
                expires_do_ms: u64be(&row.expires_at_ms)?,
            })
        })
        .transpose()
}

fn reservation_authorizes_object(
    sql: &SqlStorage,
    pub_id: [u8; 16],
    attempt: u32,
    object_id: [u8; 16],
) -> Result<bool> {
    row_exists(
        sql,
        "SELECT EXISTS(SELECT 1 FROM reservation_uploads WHERE pub_id=? AND attempt=? AND object_id=? LIMIT 1) AS present",
        vec![
            pub_id.to_vec().into(),
            (attempt as i64).into(),
            object_id.to_vec().into(),
        ],
    )
}

fn read_reservation_claimed_bytes(sql: &SqlStorage, pub_id: [u8; 16], attempt: u32) -> Result<u64> {
    // The byte-total fence is scoped to this reservation's bounded upload set.
    // Selecting only binding blobs avoids decoding the objects' wire lengths or
    // touching any unrelated object row.
    let bindings: Vec<BindingSqlRow> = sql
        .exec(
            "SELECT o.binding AS binding FROM reservation_uploads AS r JOIN objects AS o ON o.object_id=r.object_id WHERE r.pub_id=? AND r.attempt=? AND o.binding IS NOT NULL",
            vec![pub_id.to_vec().into(), (attempt as i64).into()],
        )?
        .to_array()?;
    bindings.into_iter().try_fold(0u64, |claimed_bytes, row| {
        let binding: UploadBinding = decode(&row.binding)?;
        if binding.pub_id == Some(pub_id) && binding.attempt == attempt {
            claimed_bytes
                .checked_add(binding.bytes)
                .ok_or_else(|| err("publication byte total overflow"))
        } else {
            Ok(claimed_bytes)
        }
    })
}

fn read_session_state(sql: &SqlStorage, session_ref: [u8; 16]) -> Result<Option<u8>> {
    let rows: Vec<SessionIndexSqlRow> = sql
        .exec(
            "SELECT session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq FROM session_index WHERE session_ref=?",
            vec![session_ref.to_vec().into()],
        )?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(|row| u8_sql(row.state, "session state"))
        .transpose()
}

fn read_session_tail(
    sql: &SqlStorage,
    object_id: [u8; 16],
) -> Result<Option<SessionTailLedgerRow>> {
    let rows: Vec<SessionTailSqlRow> = sql
        .exec(
            "SELECT object_id,session_ref,claim_seq,upload,protection FROM session_tail_ledger WHERE object_id=?",
            vec![object_id.to_vec().into()],
        )?
        .to_array()?;
    rows.into_iter()
        .next()
        .map(|row| {
            Ok(SessionTailLedgerRow {
                object_id: id(row.object_id, "session tail object")?,
                session_ref: id(row.session_ref, "session tail session")?,
                claim_seq: u64be(&row.claim_seq)?,
                upload: u8_sql(row.upload, "session upload state")?,
                protection: u8_sql(row.protection, "session protection state")?,
            })
        })
        .transpose()
}

#[derive(Default)]
struct PutExpiryPlan {
    objects: BTreeMap<[u8; 16], (ObjectRow, Option<UploadBinding>)>,
    delete_queue: BTreeMap<[u8; 16], DeleteQueueEntry>,
    reservations: Vec<([u8; 16], u32)>,
    freed_bytes: u64,
    released_pins: bool,
}

fn reservation_children(
    sql: &SqlStorage,
    table: &str,
    pub_id: [u8; 16],
    attempt: u32,
) -> Result<Vec<[u8; 16]>> {
    let rows: Vec<ReservationChildSqlRow> = sql
        .exec(
            &format!(
                "SELECT pub_id,attempt,object_id FROM {table} WHERE pub_id=? AND attempt=? ORDER BY ordinal"
            ),
            vec![pub_id.to_vec().into(), (attempt as i64).into()],
        )?
        .to_array()?;
    rows.into_iter()
        .map(|row| id(row.object_id, "reservation child"))
        .collect()
}

fn plan_expired_reservations(
    sql: &SqlStorage,
    account_generation: u32,
    now_do_ms: u64,
) -> Result<PutExpiryPlan> {
    let expired: Vec<ReservationSqlRow> = sql
        .exec(
            OBJECT_RESERVE_EXPIRED_RESERVATIONS,
            vec![be(now_do_ms).into()],
        )?
        .to_array()?;
    let mut expired = expired
        .into_iter()
        .map(|row| {
            Ok((
                id(row.pub_id, "expired reservation")?,
                u32_sql(row.attempt, "expired reservation attempt")?,
                row.reserved_bytes,
            ))
        })
        .collect::<Result<Vec<([u8; 16], u32, Vec<u8>)>>>()?;
    // The hydrated model visits the BTreeMap in key order. Sorting the bounded
    // expired set in Rust preserves which reservation owns a corrupt shared
    // upload binding without asking SQLite for a temporary sort.
    expired.sort_unstable_by_key(|(pub_id, attempt, _)| (*pub_id, *attempt));
    let mut plan = PutExpiryPlan::default();
    for (pub_id, attempt, reserved_bytes) in expired {
        let reserved_bytes = u64be(&reserved_bytes)?;
        let uploads = reservation_children(sql, "reservation_uploads", pub_id, attempt)?;
        let pins = reservation_children(sql, "reservation_pins", pub_id, attempt)?;
        let mut live_bytes = 0u64;
        for object_id in uploads {
            if let std::collections::btree_map::Entry::Vacant(slot) = plan.objects.entry(object_id)
            {
                if let Some(object) = read_object(sql, object_id)? {
                    slot.insert(object);
                }
            }
            let Some((object, binding)) = plan.objects.get_mut(&object_id) else {
                continue;
            };
            if matches!(object.state, ObjectState::Live) {
                live_bytes = live_bytes.saturating_add(object.bytes);
                continue;
            }
            let reservation = ReservationRow {
                pub_id,
                attempt,
                intent_digest: [0; 32],
                bytes: reserved_bytes,
                pins: Vec::new(),
                upload_ids: Vec::new(),
                state: 0,
                expires_do_ms: 0,
            };
            if let Some(entry) = expired_reservation_delete_entry(
                account_generation,
                &reservation,
                object_id,
                object,
                binding.as_ref(),
            )
            .map_err(|_| err("expired reservation state is corrupt"))?
            {
                object.state = ObjectState::DeletePending;
                plan.delete_queue.insert(object_id, entry);
            }
        }
        for object_id in pins {
            if let std::collections::btree_map::Entry::Vacant(slot) = plan.objects.entry(object_id)
            {
                if let Some(object) = read_object(sql, object_id)? {
                    slot.insert(object);
                }
            }
            if let Some((object, _)) = plan.objects.get_mut(&object_id) {
                object.pin_count = object.pin_count.saturating_sub(1);
            }
            plan.released_pins = true;
        }
        plan.freed_bytes = plan
            .freed_bytes
            .saturating_add(expired_reservation_refund(reserved_bytes, live_bytes));
        plan.reservations.push((pub_id, attempt));
    }
    Ok(plan)
}

fn apply_expiry_plan(sql: &SqlStorage, plan: &PutExpiryPlan) -> Result<()> {
    for (object_id, (object, binding)) in &plan.objects {
        write_object(sql, *object_id, object, binding.as_ref())?;
    }
    for (object_id, entry) in &plan.delete_queue {
        exec(
            sql,
            "INSERT OR REPLACE INTO pending_r2_delete(object_id,token,object_type,wire_b3,account_generation,wire_bytes) VALUES(?,?,?,?,?,?)",
            vec![
                object_id.to_vec().into(),
                entry.delete_token.to_vec().into(),
                (entry.object_type as i64).into(),
                entry.wire_b3.to_vec().into(),
                (entry.account_generation as i64).into(),
                be(entry.bytes).into(),
            ],
        )?;
    }
    for (pub_id, attempt) in &plan.reservations {
        exec(
            sql,
            OBJECT_RESERVE_EXPIRE_RESERVATION,
            vec![pub_id.to_vec().into(), (*attempt as i64).into()],
        )?;
    }
    Ok(())
}

#[derive(Default)]
struct ObjectReserveExpiryEffect {
    freed_bytes: u64,
    released_pins: bool,
    rows_written: u64,
}

fn apply_object_reserve_expiry(
    sql: &SqlStorage,
    account_generation: u32,
    now_do_ms: u64,
) -> Result<ObjectReserveExpiryEffect> {
    let expired: Vec<ReservationSqlRow> = sql
        .exec(
            OBJECT_RESERVE_EXPIRED_RESERVATIONS,
            vec![be(now_do_ms).into()],
        )?
        .to_array()?;
    let mut expired = expired
        .into_iter()
        .map(|row| {
            Ok((
                id(row.pub_id, "expired reservation")?,
                u32_sql(row.attempt, "expired reservation attempt")?,
                id(row.intent_digest, "expired reservation intent")?,
                u64be(&row.reserved_bytes)?,
                u64be(&row.expires_at_ms)?,
            ))
        })
        .collect::<Result<Vec<([u8; 16], u32, [u8; 32], u64, u64)>>>()?;
    expired.sort_unstable_by_key(|(pub_id, attempt, _, _, _)| (*pub_id, *attempt));
    let mut effect = ObjectReserveExpiryEffect::default();
    let live_bytes_query = format!(
        "SELECT COALESCE(SUM({}),0) AS count FROM reservation_uploads AS u JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND o.state=1",
        sql_blob_u64_expression("o.wire_bytes")
    );
    for (pub_id, attempt, intent_digest, reserved_bytes, expires_do_ms) in expired {
        let live_bytes = query_count(
            sql,
            &live_bytes_query,
            vec![pub_id.to_vec().into(), (attempt as i64).into()],
        )?;
        let reservation = ReservationRow {
            pub_id,
            attempt,
            intent_digest,
            bytes: reserved_bytes,
            pins: Vec::new(),
            upload_ids: Vec::new(),
            state: 0,
            expires_do_ms,
        };
        let mut after_ordinal = -1i64;
        loop {
            let candidates: Vec<ObjectReserveExpiryCandidateSqlRow> = sql
                .exec(
                    OBJECT_RESERVE_EXPIRY_PENDING_BATCH,
                    vec![
                        pub_id.to_vec().into(),
                        (attempt as i64).into(),
                        after_ordinal.into(),
                    ],
                )?
                .to_array()?;
            if candidates.is_empty() {
                break;
            }
            for candidate in candidates {
                if candidate.ordinal <= after_ordinal {
                    return Err(err("expired reservation upload ordinal is not monotonic"));
                }
                after_ordinal = candidate.ordinal;
                let object_id = id(candidate.object_id.clone(), "expired upload object")?;
                let row = ObjectSqlRow {
                    object_id: candidate.object_id,
                    object_type: candidate.object_type,
                    state: candidate.state,
                    wire_bytes: candidate.wire_bytes,
                    wire_b3: candidate.wire_b3,
                    upload_seq: candidate.upload_seq,
                    pin_count: candidate.pin_count,
                    quarantined_at_ms: candidate.quarantined_at_ms,
                    q_plan_digest: candidate.q_plan_digest,
                    binding: candidate.binding,
                };
                let (_, mut object, binding) = object_from_sql_row(row)?;
                let Some(entry) = expired_reservation_delete_entry(
                    account_generation,
                    &reservation,
                    object_id,
                    &object,
                    binding.as_ref(),
                )
                .map_err(|_| err("expired reservation state is corrupt"))?
                else {
                    continue;
                };
                object.state = ObjectState::DeletePending;
                write_object(sql, object_id, &object, binding.as_ref())?;
                exec(
                    sql,
                    "INSERT OR REPLACE INTO pending_r2_delete(object_id,token,object_type,wire_b3,account_generation,wire_bytes) VALUES(?,?,?,?,?,?)",
                    vec![
                        object_id.to_vec().into(),
                        entry.delete_token.to_vec().into(),
                        (entry.object_type as i64).into(),
                        entry.wire_b3.to_vec().into(),
                        (entry.account_generation as i64).into(),
                        be(entry.bytes).into(),
                    ],
                )?;
                effect.rows_written = effect.rows_written.saturating_add(2);
            }
        }
        let has_pins = row_exists(
            sql,
            "SELECT EXISTS(SELECT 1 FROM reservation_pins WHERE pub_id=?1 AND attempt=?2 LIMIT 1) AS present",
            vec![pub_id.to_vec().into(), (attempt as i64).into()],
        )?;
        if has_pins {
            exec(
                sql,
                OBJECT_RESERVE_RELEASE_EXPIRED_PINS,
                vec![pub_id.to_vec().into(), (attempt as i64).into()],
            )?;
            effect.released_pins = true;
            effect.rows_written = effect.rows_written.saturating_add(1);
        }
        exec(
            sql,
            OBJECT_RESERVE_EXPIRE_RESERVATION,
            vec![pub_id.to_vec().into(), (attempt as i64).into()],
        )?;
        effect.freed_bytes = effect
            .freed_bytes
            .saturating_add(expired_reservation_refund(reserved_bytes, live_bytes));
        effect.rows_written = effect.rows_written.saturating_add(1);
    }
    Ok(effect)
}

fn decode_account_state_json<T: for<'a> Deserialize<'a>>(value: &str, label: &str) -> Result<T> {
    serde_json::from_str(value).map_err(|error| err(format!("{label} is corrupt: {error}")))
}

fn decode_account_state_devices(values: Vec<Vec<u8>>, label: &str) -> Result<BTreeSet<[u8; 16]>> {
    values.into_iter().map(|value| id(value, label)).collect()
}

fn account_state_registers(row: AccountStateRegisterSqlRow) -> Result<AccountStateRegisters> {
    let retention_n = u8_sql(row.retention_n, "state retention window")?;
    if retention_n > 8 {
        return Err(err("retention window is outside the supported range"));
    }
    let session_roots_attested: Vec<(Vec<u8>, Vec<Vec<u8>>)> =
        decode_account_state_json(&row.session_roots_attested, "session roots attestations")?;
    let session_roots_attested = session_roots_attested
        .into_iter()
        .map(|(pseudonym, session_refs)| {
            Ok((
                id(pseudonym, "roots attesting device pseudonym")?,
                session_refs
                    .into_iter()
                    .map(|session_ref| id(session_ref, "attested live session reference"))
                    .collect::<Result<_>>()?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let session_roots_attest_info: Vec<(Vec<u8>, SessionRootsAttestInfo)> =
        decode_account_state_json(&row.session_roots_attest_info, "session roots summaries")?;
    let session_roots_attest_info = session_roots_attest_info
        .into_iter()
        .map(|(pseudonym, info)| {
            let pseudonym = id(pseudonym, "roots attest summary pseudonym")?;
            if info.signer_pseudonym != pseudonym {
                return Err(err("session roots summary signer is inconsistent"));
            }
            Ok((pseudonym, info))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    if session_roots_attest_info.len() != session_roots_attested.len()
        || session_roots_attested
            .keys()
            .any(|pseudonym| !session_roots_attest_info.contains_key(pseudonym))
    {
        return Err(err("session roots summaries are inconsistent"));
    }
    let unresolved_authorizations: StoredUnresolvedAuthorizations =
        decode_account_state_json(&row.unresolved_authorizations, "unresolved authorizations")?;
    let unresolved_authorizations = unresolved_authorizations
        .into_iter()
        .map(|(signer, op_class, seq)| {
            Ok((
                (id(signer, "unresolved authorization signer")?, op_class),
                seq,
            ))
        })
        .collect::<Result<_>>()?;
    Ok(AccountStateRegisters {
        account_generation: u32_sql(row.account_generation, "state account generation")?,
        quota_bytes: parse_u64_text(&row.quota_bytes, "state quota")?,
        used_bytes: parse_u64_text(&row.used_bytes, "state used bytes")?,
        current_plan: row
            .current_plan
            .map(|plan| decode_account_state_json(&plan, "current GC plan"))
            .transpose()?,
        reseed_inventory_pending: bool_sql(
            row.reseed_inventory_pending,
            "state inventory-reseed flag",
        )?,
        session_index_incomplete: bool_sql(
            row.session_index_incomplete,
            "state session-index flag",
        )?,
        session_roots_attested,
        session_roots_attest_info,
        unresolved_authorizations,
        retention_n,
        retention_migration_pending: bool_sql(
            row.retention_migration_pending,
            "state retention-migration flag",
        )?,
        migration_pending_devices: decode_account_state_devices(
            decode_account_state_json(&row.migration_pending_devices, "pending migration devices")?,
            "pending migration device",
        )?,
        registry_incomplete: decode_account_state_devices(
            decode_account_state_json(&row.registry_incomplete, "incomplete registry devices")?,
            "incomplete registry device",
        )?,
    })
}

fn account_state_count(value: i64, label: &str) -> Result<u64> {
    u64::try_from(value).map_err(|_| err(format!("invalid {label}")))
}

fn account_state_roster(records: &[ControlRecord]) -> Result<Option<RosterState>> {
    if records.is_empty() {
        Ok(None)
    } else {
        verify_chain(records)
            .map(Some)
            .map_err(|error| err(format!("control chain verification failed: {error:?}")))
    }
}

/// Fetches typed account-state rows through either raw or request-counted SQL.
pub trait StateReadSql {
    fn rows<T: DeserializeOwned>(&self, sql: &str, params: &[rows_sql::SqlParam])
        -> Result<Vec<T>>;
}

impl StateReadSql for SqlStorage {
    fn rows<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: &[rows_sql::SqlParam],
    ) -> Result<Vec<T>> {
        let params = if params.is_empty() {
            None
        } else {
            Some(
                params
                    .iter()
                    .map(rows_sql::SqlParam::to_storage_value)
                    .collect(),
            )
        };
        self.exec(sql, params)?.to_array()
    }
}

/// Read every value served by the account state route from its narrow SQL
/// projection. Keep this complete source list in sync with
/// `account_state_payload`:
/// - `control_chain`: account identity, chain length/head, GC-plan signers, and
///   the roster used to find missing session-root attesters;
/// - `heads` and the indexed `objects` lifecycle rows in states 2 and 3;
/// - `pending_r2_delete`, `generation_registry`, and `delete_attribution`,
///   including the cross-table consistency contribution to registry-incomplete;
/// - `session_index` and `session_reseed_unacked`;
/// - register fields `account_generation`, `quota_bytes`, `used_bytes`,
///   `sweep.current_plan`, `reseed_inventory_pending`, `retention_n`,
///   `retention_migration_pending`, `migration_pending_devices`,
///   `registry_incomplete`, `session_index_incomplete`,
///   `session_roots_attested`, `session_roots_attest_info`, and
///   `unresolved_authorizations`.
///
/// The object read is bounded by the quarantine index; this path never hydrates
/// or clones the full object map. Native tests use a schema marker because a
/// Workers `SqlStorage` can only be constructed inside the wasm runtime; wasm
/// callers always prepare the schema on the raw handle before reading rows.
pub fn read_account_state_with<R: StateReadSql>(
    #[cfg(target_arch = "wasm32")] schema: &SqlStorage,
    #[cfg(not(target_arch = "wasm32"))] _schema: &impl Sized,
    reader: &R,
) -> Result<AccountStateRead> {
    reset_load_rows();
    #[cfg(target_arch = "wasm32")]
    prepare_narrow_schema(schema)?;

    let register_rows: Vec<AccountStateRegisterSqlRow> = reader.rows(
        "SELECT CAST(json_extract(payload,'$.account_generation') AS INTEGER) AS account_generation,CAST(json_extract(payload,'$.quota_bytes') AS TEXT) AS quota_bytes,CAST(json_extract(payload,'$.used_bytes') AS TEXT) AS used_bytes,CAST(json_extract(payload,'$.sweep.current_plan') AS TEXT) AS current_plan,CAST(json_extract(payload,'$.reseed_inventory_pending') AS INTEGER) AS reseed_inventory_pending,COALESCE(CAST(json_extract(payload,'$.session_index_incomplete') AS INTEGER),0) AS session_index_incomplete,COALESCE(CAST(json_extract(payload,'$.session_roots_attested') AS TEXT),'[]') AS session_roots_attested,COALESCE(CAST(json_extract(payload,'$.session_roots_attest_info') AS TEXT),'[]') AS session_roots_attest_info,COALESCE(CAST(json_extract(payload,'$.unresolved_authorizations') AS TEXT),'[]') AS unresolved_authorizations,COALESCE(CAST(json_extract(payload,'$.retention_n') AS INTEGER),1) AS retention_n,COALESCE(CAST(json_extract(payload,'$.retention_migration_pending') AS INTEGER),0) AS retention_migration_pending,COALESCE(CAST(json_extract(payload,'$.migration_pending_devices') AS TEXT),'[]') AS migration_pending_devices,COALESCE(CAST(json_extract(payload,'$.registry_incomplete') AS TEXT),'[]') AS registry_incomplete FROM registers WHERE id=1",
        &[],
    )?;
    let register_row_count = register_rows.len();
    let mut registers = register_rows
        .into_iter()
        .next()
        .map(account_state_registers)
        .transpose()?
        .unwrap_or_default();

    let chain_rows: Vec<ChainSqlRow> = reader.rows(
        "SELECT seq,wire,committed_at_ms FROM control_chain ORDER BY seq",
        &[],
    )?;
    let chain_row_count = chain_rows.len();
    let mut control_records = Vec::with_capacity(chain_rows.len());
    for row in chain_rows {
        let seq = u64be(&row.seq)?;
        let record = record_from_bytes(&row.wire)
            .ok_or_else(|| err("control chain row is corrupt during state read"))?;
        if record.seq != seq {
            return Err(err("control chain sequence is corrupt during state read"));
        }
        control_records.push(record);
    }
    let roster = account_state_roster(&control_records)?;
    let account_id = roster.as_ref().map(|roster| roster.account_id);

    let head_rows: Vec<HeadSqlRow> = reader.rows(
        "SELECT device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete FROM heads",
        &[],
    )?;
    let head_row_count = head_rows.len();
    let mut heads = BTreeMap::new();
    for row in head_rows {
        heads.insert(
            id(row.device_pseudonym, "state head device")?,
            (
                id(row.object_id, "state head object")?,
                id(row.commit_hash, "state head hash")?,
                u32_sql(row.key_epoch, "state head epoch")?,
                u8_sql(row.encoding_id, "state head encoding")?,
            ),
        );
    }

    // Bounded, index-backed reads of active lifecycle rows are safe here. The
    // expensive operation is hydrating or cloning every object, not selecting
    // the small state IN (2,3) population through objects_by_state.
    let quarantine_rows: Vec<QuarantineSqlRow> = reader.rows(
        "SELECT object_id,object_type,state,quarantined_at_ms,q_plan_digest FROM objects WHERE state IN (2,3) ORDER BY object_id",
        &[],
    )?;
    let quarantine_row_count = quarantine_rows.len();
    let mut quarantines = Vec::with_capacity(quarantine_rows.len());
    for row in quarantine_rows {
        let object_id = id(row.object_id, "state quarantine object")?;
        let object_type = u8_sql(row.object_type, "state quarantine object type")?;
        let quarantine = match row.state {
            2 => {
                let plan_digest = id(
                    row.q_plan_digest
                        .ok_or_else(|| err("quarantined object is missing its plan digest"))?,
                    "state quarantine plan digest",
                )?;
                let quarantined_at_ms = u64be(
                    row.quarantined_at_ms
                        .as_deref()
                        .ok_or_else(|| err("quarantined object is missing its timestamp"))?,
                )?;
                QuarantineView::quarantined(object_id, object_type, plan_digest, quarantined_at_ms)
            }
            // The token is the pending delete's real provenance, so it is read
            // rather than reconstructed. An absent row is reported as absent:
            // the previous code borrowed whatever plan was loaded and emitted
            // zeroes when none was, which reads as a plan digest.
            3 => {
                let token: Option<DeleteTokenSqlRow> = reader
                    .rows(
                        "SELECT token FROM pending_r2_delete WHERE object_id=?",
                        &[rows_sql::SqlParam::Blob(object_id.to_vec())],
                    )?
                    .into_iter()
                    .next();
                let delete_token = match token {
                    Some(row) => Some(id(row.token, "pending delete token")?),
                    None => None,
                };
                QuarantineView::pending_delete(object_id, object_type, delete_token)
            }
            _ => return Err(err("invalid quarantine lifecycle")),
        };
        quarantines.push(quarantine);
    }

    let session_rows: Vec<SessionIndexSqlRow> = reader.rows(
        "SELECT session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq FROM session_index",
        &[],
    )?;
    let session_row_count = session_rows.len();
    let mut session_index = BTreeMap::new();
    for row in session_rows {
        let session_ref = id(row.session_ref, "state session reference")?;
        let state = u8_sql(row.state, "state session lifecycle")?;
        if state > 1 {
            return Err(err("invalid session index state"));
        }
        let terminal_root = row
            .terminal_root
            .map(|root| {
                if root.len() == 48 {
                    Ok(root)
                } else {
                    Err(err("invalid terminal session root"))
                }
            })
            .transpose()?;
        session_index.insert(
            session_ref,
            SessionIndexRow {
                session_ref,
                registered_at_generation: u32_sql(
                    row.registered_at_generation,
                    "state session generation",
                )?,
                state,
                terminal_root,
                last_settled_token_seq: u64be(&row.last_settled_token_seq)?,
            },
        );
    }

    let pending_rows: Vec<SessionReseedSqlRow> =
        reader.rows("SELECT session_ref FROM session_reseed_unacked", &[])?;
    let pending_row_count = pending_rows.len();
    let pending_session_reseed: BTreeSet<[u8; 16]> = pending_rows
        .into_iter()
        .map(|row| id(row.session_ref, "pending state session reference"))
        .collect::<Result<_>>()?;
    if pending_session_reseed.iter().any(|session_ref| {
        !session_index
            .get(session_ref)
            .is_some_and(|session| session.state == 0)
    }) {
        return Err(err("pending session reseed state is inconsistent"));
    }

    let counts: AccountStateCountSqlRow = reader
        .rows(
            "SELECT (SELECT COUNT(*) FROM pending_r2_delete) AS pending_r2_deletes,(SELECT COUNT(*) FROM generation_registry) AS registry_entries,(SELECT COUNT(*) FROM generation_registry WHERE state=1) AS retirement_eligible,(SELECT COUNT(*) FROM generation_registry WHERE state=2) AS retirement_quarantined,(SELECT COUNT(*) FROM delete_attribution) AS retirement_deletes_pending,(SELECT COUNT(*) FROM generation_registry WHERE state NOT IN (0,1,2,3,4)) AS invalid_registry_entries",
            &[],
        )?
        .into_iter()
        .next()
        .ok_or_else(|| err("account state count query returned no row"))?;
    if counts.invalid_registry_entries != 0 {
        return Err(err("unknown generation registry lifecycle"));
    }

    let incomplete_rows: Vec<DeviceSqlRow> = reader.rows(
        "SELECT device_pseudonym FROM (SELECT DISTINCT da.device_pseudonym AS device_pseudonym FROM delete_attribution da LEFT JOIN objects o ON o.object_id=da.object_id AND o.state=3 LEFT JOIN pending_r2_delete p ON p.object_id=da.object_id LEFT JOIN generation_registry g ON g.device_pseudonym=da.device_pseudonym AND g.rank=da.rank AND g.state=3 WHERE o.object_id IS NULL OR p.object_id IS NULL OR g.device_pseudonym IS NULL UNION SELECT g.device_pseudonym AS device_pseudonym FROM generation_registry g WHERE g.state=3 AND g.delete_completion IS NOT NULL AND g.delete_completion != (SELECT COUNT(*) FROM delete_attribution da WHERE da.device_pseudonym=g.device_pseudonym AND da.rank=g.rank)) ORDER BY device_pseudonym",
        &[],
    )?;
    let incomplete_row_count = incomplete_rows.len();
    for row in incomplete_rows {
        registers.registry_incomplete.insert(id(
            row.device_pseudonym,
            "derived incomplete registry device",
        )?);
    }

    let missing_session_roots_attesters = if registers.session_index_incomplete {
        roster
            .as_ref()
            .map(|roster| {
                roster
                    .devices
                    .values()
                    .copied()
                    .filter(|pseudonym| !registers.session_roots_attested.contains_key(pseudonym))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    add_load_rows(
        register_row_count
            + chain_row_count
            + head_row_count
            + quarantine_row_count
            + session_row_count
            + pending_row_count
            + incomplete_row_count
            + 1,
    );
    Ok(AccountStateRead {
        account_id,
        control_records,
        heads,
        quarantines,
        current_plan: registers.current_plan,
        reseed_inventory_pending: registers.reseed_inventory_pending,
        account_generation: registers.account_generation,
        quota_bytes: registers.quota_bytes,
        used_bytes: registers.used_bytes,
        pending_r2_deletes: account_state_count(
            counts.pending_r2_deletes,
            "pending R2 delete count",
        )?,
        retention_n: registers.retention_n,
        retention_migration_pending: registers.retention_migration_pending,
        migration_pending_devices: registers.migration_pending_devices,
        registry_incomplete: registers.registry_incomplete,
        registry_entries: account_state_count(counts.registry_entries, "registry entry count")?,
        retirement_eligible: account_state_count(
            counts.retirement_eligible,
            "retirement eligible count",
        )?,
        retirement_quarantined: account_state_count(
            counts.retirement_quarantined,
            "retirement quarantine count",
        )?,
        retirement_deletes_pending: account_state_count(
            counts.retirement_deletes_pending,
            "retirement delete count",
        )?,
        pending_session_reseed,
        session_index_incomplete: registers.session_index_incomplete,
        missing_session_roots_attesters,
        session_roots_attest_info: registers.session_roots_attest_info,
        session_index,
        unresolved_authorizations: registers.unresolved_authorizations,
    })
}

pub fn read_account_state(state: &State) -> Result<AccountStateRead> {
    let sql = state.storage().sql();
    read_account_state_with(&sql, &sql)
}

#[cfg(test)]
pub fn account_state_read_from_hydration(view: GatewayHydration) -> Result<AccountStateRead> {
    let control_records = view
        .chain
        .iter()
        .map(|wire| {
            record_from_bytes(wire).ok_or_else(|| err("test account control chain is corrupt"))
        })
        .collect::<Result<Vec<_>>>()?;
    let roster = account_state_roster(&control_records)?;
    let current_plan = view.sweep.current_plan.clone();
    let quarantines = view
        .objects
        .iter()
        .filter_map(|(object_id, row)| match row.state {
            ObjectState::Quarantined {
                plan_digest,
                quarantined_at_ms,
            } => Some(QuarantineView::quarantined(
                *object_id,
                row.object_type,
                plan_digest,
                quarantined_at_ms,
            )),
            ObjectState::DeletePending => Some(QuarantineView::pending_delete(
                *object_id,
                row.object_type,
                view.pending_r2_delete
                    .get(object_id)
                    .map(|entry| entry.delete_token),
            )),
            ObjectState::UploadPending | ObjectState::Live => None,
        })
        .collect();
    let missing_session_roots_attesters = if view.session_index_incomplete {
        roster
            .as_ref()
            .map(|roster| {
                roster
                    .devices
                    .values()
                    .copied()
                    .filter(|pseudonym| !view.session_roots_attested.contains_key(pseudonym))
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(AccountStateRead {
        account_id: roster.as_ref().map(|roster| roster.account_id),
        control_records,
        heads: view.heads,
        quarantines,
        current_plan,
        reseed_inventory_pending: view.reseed_inventory_pending,
        account_generation: view.account_generation,
        quota_bytes: view.quota_bytes,
        used_bytes: view.used_bytes,
        pending_r2_deletes: view.pending_r2_delete.len() as u64,
        retention_n: view.retention_n,
        retention_migration_pending: view.retention_migration_pending,
        migration_pending_devices: view.migration_pending_devices,
        registry_incomplete: view.registry_incomplete,
        registry_entries: view.generation_registry.len() as u64,
        retirement_eligible: view
            .generation_registry
            .values()
            .filter(|entry| entry.state == EntryState::RetirementEligible)
            .count() as u64,
        retirement_quarantined: view
            .generation_registry
            .values()
            .filter(|entry| entry.state == EntryState::Quarantined)
            .count() as u64,
        retirement_deletes_pending: view.delete_attribution.len() as u64,
        pending_session_reseed: view.session_reseed_unacked,
        session_index_incomplete: view.session_index_incomplete,
        missing_session_roots_attesters,
        session_roots_attest_info: view.session_roots_attest_info,
        session_index: view.session_index,
        unresolved_authorizations: view.unresolved_authorizations,
    })
}

#[cfg(test)]
pub fn registry_projection_read_from_hydration(
    view: &GatewayHydration,
    device: [u8; 16],
    after_rank: Option<u64>,
    limit: usize,
) -> RegistryProjectionRead {
    let limit = limit.clamp(1, MAX_RETIRE_BATCH);
    let registry_generation = view
        .retention_registry_generation
        .get(&device)
        .copied()
        .unwrap_or(0);
    let mut entries = view
        .generation_registry
        .iter()
        .filter(|((entry_device, rank), _)| {
            *entry_device == device && after_rank.map(|after| *rank > after).unwrap_or(true)
        })
        .map(|((_, rank), entry)| RegistryProjectionEntry {
            device: entry.device,
            rank: *rank,
            manifest_id: entry.manifest_id,
            parent_manifest: entry.parent_manifest,
            state: entry.state,
            closure_bytes: entry.closure_bytes,
            registered_at_ms: entry.registered_at_ms,
            quarantined_at_ms: entry.quarantined_at_ms,
            q_plan_digest: entry.q_plan_digest,
            delete_completion: entry.delete_completion,
            registry_generation,
        })
        .take(limit + 1)
        .collect::<Vec<_>>();
    let next_rank = if entries.len() > limit {
        entries.pop();
        entries.last().map(|entry| entry.rank)
    } else {
        None
    };
    RegistryProjectionRead {
        account_id: genesis_account_id(view),
        entries,
        next_rank,
    }
}

#[cfg(test)]
pub fn gc_snapshot_read_from_hydration(
    view: &GatewayHydration,
    lease_id: Option<[u8; 16]>,
    cursor: Option<[u8; 16]>,
    previous_page_digest: [u8; 32],
    page_size: usize,
    wall_now_ms: u64,
) -> GcSnapshotRead {
    let server_now_ms = wall_now_ms.max(view.last_do_ms);
    let (sweep_epoch, inventory_cutoff) =
        match lease_id {
            Some(lease_id) => {
                let Some(lease) = view.sweep.lease.as_ref().filter(|lease| {
                    lease.lease_id == lease_id && lease.expires_do_ms > server_now_ms
                }) else {
                    return GcSnapshotRead {
                        account_id: genesis_account_id(view),
                        result: Err(GatewayError::Precondition("no matching active GC lease")),
                    };
                };
                (lease.sweep_epoch, lease.inventory_cutoff)
            }
            None => (view.sweep.sweep_epoch, view.upload_seq_hi),
        };
    let mut protected = view
        .head_closures
        .values()
        .flat_map(|objects| objects.iter().copied())
        .collect::<BTreeSet<_>>();
    protected.extend(
        view.restore_pins
            .values()
            .flat_map(|pin| pin.object_ids.iter().copied()),
    );
    protected.extend(
        view.reservations
            .values()
            .filter(|reservation| reservation.state == 0)
            .flat_map(|reservation| {
                reservation
                    .pins
                    .iter()
                    .chain(reservation.upload_ids.iter())
                    .copied()
            }),
    );
    protected.extend(
        view.journal_intents
            .values()
            .flat_map(|intents| intents.iter().map(|(_, object_id, _)| *object_id)),
    );
    protected.extend(
        view.objects
            .iter()
            .filter(|(_, row)| row.pin_count != 0)
            .map(|(object_id, _)| *object_id),
    );
    protected.extend(
        view.session_tail_ledger
            .iter()
            .filter(|(_, row)| row.protection != SESSION_PROTECTION_RELEASED)
            .map(|(object_id, _)| *object_id),
    );
    protected.extend(
        view.generation_registry
            .values()
            .filter(|entry| {
                matches!(
                    entry.state,
                    EntryState::ActiveRetained
                        | EntryState::RetirementEligible
                        | EntryState::Quarantined
                )
            })
            .flat_map(|entry| entry.closure.iter().copied()),
    );
    let rows = view
        .objects
        .iter()
        .filter(|(_, row)| row.upload_seq != 0 && row.upload_seq <= inventory_cutoff)
        .map(|(object_id, row)| {
            let (q_plan_digest, quarantined_at_ms) = match &row.state {
                ObjectState::Quarantined {
                    plan_digest,
                    quarantined_at_ms,
                } => (Some(*plan_digest), Some(*quarantined_at_ms)),
                _ => (None, None),
            };
            GcSnapshotRow {
                object_id: *object_id,
                object_type: row.object_type,
                state: row.state.clone(),
                wire_bytes: row.bytes,
                upload_seq: row.upload_seq,
                gc_protected: protected.contains(object_id),
                q_plan_digest,
                quarantined_at_ms,
                delete_not_before_ms: quarantined_at_ms.map(|at| at.saturating_add(GC_GRACE_MS)),
            }
        })
        .collect::<Vec<_>>();
    let start = match cursor {
        Some(cursor) => {
            let Some(position) = rows.iter().position(|row| row.object_id == cursor) else {
                return GcSnapshotRead {
                    account_id: genesis_account_id(view),
                    result: Err(GatewayError::Precondition(
                        "snapshot cursor is not a row boundary",
                    )),
                };
            };
            position + 1
        }
        None => 0,
    };
    let page_size = page_size.clamp(1, GC_SNAPSHOT_PAGE_SIZE);
    let end = (start + page_size).min(rows.len());
    let page_rows = rows[start..end].to_vec();
    let next_cursor = (end < rows.len()).then(|| rows[end - 1].object_id);
    let mut digest = GcSnapshotDigestBuilder::new(
        sweep_epoch,
        inventory_cutoff,
        view.pin_generation,
        view.gc_protection_generation,
        view.session_protection_generation,
        &view.heads,
        rows.len() as u64,
    );
    for row in &rows {
        digest.append(row);
    }
    GcSnapshotRead {
        account_id: genesis_account_id(view),
        result: Ok(GcSnapshotPage {
            pin_generation: view.pin_generation,
            gc_protection_generation: view.gc_protection_generation,
            session_protection_generation: view.session_protection_generation,
            sweep_epoch,
            inventory_cutoff,
            server_now_ms,
            heads: view.heads.clone(),
            rows: page_rows.clone(),
            next_cursor,
            terminal: next_cursor.is_none(),
            total_count: rows.len() as u64,
            page_digest: gc_snapshot_page_digest(previous_page_digest, &page_rows),
            snapshot_digest: digest.finish(),
        }),
    }
}

/// Read one bounded registry page without decoding entry closures or any object
/// row. Rank is stored as fixed-width big-endian bytes, so SQL byte ordering is
/// identical to the gateway's `BTreeMap<u64, _>` ordering.
pub fn read_registry_projection(
    state: &State,
    device: [u8; 16],
    after_rank: Option<u64>,
    limit: usize,
) -> Result<Option<RegistryProjectionRead>> {
    reset_load_rows();
    let sql = state.storage().sql();
    prepare_narrow_schema(&sql)?;
    let register = read_register_state(&sql)?;
    if register.reseed_inventory_pending {
        return Ok(None);
    }
    let mut registry_generation = 0;
    for (stored_device, generation) in &register.retention_registry_generation {
        if stored_device.as_slice() == device {
            registry_generation = *generation;
        }
    }
    let limit = limit.clamp(1, MAX_RETIRE_BATCH);
    let row_limit = i64::try_from(limit + 1)
        .map_err(|_| err("registry projection limit is not representable"))?;
    let after_rank = after_rank.map(be);
    let rows: Vec<RegistryProjectionSqlRow> = sql
        .exec(
            "SELECT device_pseudonym,rank,manifest_id,parent_manifest,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion FROM generation_registry WHERE device_pseudonym=?1 AND rank>COALESCE(?2,x'') ORDER BY rank LIMIT ?3",
            vec![device.to_vec().into(), after_rank.into(), row_limit.into()],
        )?
        .to_array()?;
    let row_count = rows.len();
    let mut entries = rows
        .into_iter()
        .map(|row| registry_projection_from_sql_row(row, registry_generation))
        .collect::<Result<Vec<_>>>()?;
    let next_rank = if entries.len() > limit {
        entries.pop();
        entries.last().map(|entry| entry.rank)
    } else {
        None
    };
    let account_id = read_account_id(&sql)?;
    add_load_rows(row_count + 2);
    Ok(Some(RegistryProjectionRead {
        account_id,
        entries,
        next_rank,
    }))
}

/// Scan admitted object rows in bounded ID-ordered batches to recompute the
/// complete snapshot digest while retaining only the requested page. The full
/// scan makes omitted pages inadmissible without materializing the complete
/// object map.
pub fn read_gc_snapshot(
    state: &State,
    lease_id: Option<[u8; 16]>,
    cursor: Option<[u8; 16]>,
    previous_page_digest: [u8; 32],
    page_size: usize,
    wall_now_ms: u64,
) -> Result<Option<GcSnapshotRead>> {
    reset_load_rows();
    let sql = state.storage().sql();
    prepare_narrow_schema(&sql)?;
    let register = read_register_state(&sql)?;
    if register.reseed_inventory_pending {
        return Ok(None);
    }
    let mut server_now_ms = wall_now_ms.max(register.last_do_ms);
    if let Some(mint_state) = read_mint_state(&sql)? {
        if mint_state.account_generation != register.account_generation
            || mint_state.purging != register.purging
            || mint_state.reseed_inventory_pending != register.reseed_inventory_pending
        {
            return Err(err("mint fence projection disagrees with registers"));
        }
        server_now_ms = server_now_ms.max(mint_state.last_do_ms);
    }
    let account_id = read_account_id(&sql)?;
    let (sweep_epoch, inventory_cutoff) =
        match lease_id {
            Some(lease_id) => {
                let Some(lease) = register.sweep.lease.as_ref().filter(|lease| {
                    lease.lease_id == lease_id && lease.expires_do_ms > server_now_ms
                }) else {
                    add_load_rows(3);
                    return Ok(Some(GcSnapshotRead {
                        account_id,
                        result: Err(GatewayError::Precondition("no matching active GC lease")),
                    }));
                };
                (lease.sweep_epoch, lease.inventory_cutoff)
            }
            None => (register.sweep.sweep_epoch, register.upload_seq_hi),
        };
    let page_size = page_size.clamp(1, GC_SNAPSHOT_PAGE_SIZE);
    let zero_sequence = be(0);
    let cutoff_sequence = be(inventory_cutoff);

    if let Some(cursor) = cursor {
        let present = row_exists(
            &sql,
            "SELECT EXISTS(SELECT 1 FROM objects WHERE object_id=? AND upload_seq>? AND upload_seq<=?) AS present",
            vec![
                cursor.to_vec().into(),
                zero_sequence.clone().into(),
                cutoff_sequence.clone().into(),
            ],
        )?;
        if !present {
            add_load_rows(4);
            return Ok(Some(GcSnapshotRead {
                account_id,
                result: Err(GatewayError::Precondition(
                    "snapshot cursor is not a row boundary",
                )),
            }));
        }
    }

    let head_rows: Vec<HeadSqlRow> = sql
        .exec(
            "SELECT device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete FROM heads ORDER BY device_pseudonym",
            None,
        )?
        .to_array()?;
    let head_row_count = head_rows.len();
    let mut heads = BTreeMap::new();
    for row in head_rows {
        heads.insert(
            id(row.device_pseudonym, "snapshot head device")?,
            (
                id(row.object_id, "snapshot head object")?,
                id(row.commit_hash, "snapshot head hash")?,
                u32_sql(row.key_epoch, "snapshot head epoch")?,
                u8_sql(row.encoding_id, "snapshot head encoding")?,
            ),
        );
    }
    let count: CountSqlRow = sql
        .exec(
            "SELECT COUNT(*) AS count FROM objects WHERE upload_seq>? AND upload_seq<=?",
            vec![zero_sequence.clone().into(), cutoff_sequence.clone().into()],
        )?
        .one()?;
    let total_count = u64::try_from(count.count).map_err(|_| err("invalid snapshot row count"))?;
    let mut digest = GcSnapshotDigestBuilder::new(
        sweep_epoch,
        inventory_cutoff,
        register.pin_generation,
        register.gc_protection_generation,
        register.session_protection_generation,
        &heads,
        total_count,
    );

    let mut page_rows = Vec::with_capacity(page_size);
    let mut past_cursor = cursor.is_none();
    let mut last_page_row_id = None;
    let mut has_row_after_page = false;
    let mut last_scanned_id: Option<[u8; 16]> = None;
    let mut scanned_count = 0u64;
    loop {
        let lower_bound = last_scanned_id.map(|object_id| object_id.to_vec());
        let rows: Vec<GcSnapshotSqlRow> = sql
            .exec(
                GC_SNAPSHOT_SCAN,
                vec![
                    (SESSION_PROTECTION_RELEASED as i64).into(),
                    zero_sequence.clone().into(),
                    cutoff_sequence.clone().into(),
                    lower_bound.into(),
                    (GC_SNAPSHOT_SCAN_BATCH_SIZE as i64).into(),
                ],
            )?
            .to_array()?;
        let batch_len = rows.len();
        if batch_len == 0 {
            break;
        }
        for raw_row in rows {
            let row = gc_snapshot_from_sql_row(raw_row)?;
            last_scanned_id = Some(row.object_id);
            scanned_count = scanned_count.saturating_add(1);
            digest.append(&row);
            if !past_cursor {
                if Some(row.object_id) == cursor {
                    past_cursor = true;
                }
                continue;
            }
            if page_rows.len() < page_size {
                last_page_row_id = Some(row.object_id);
                page_rows.push(row);
            } else {
                has_row_after_page = true;
            }
        }
        if batch_len < GC_SNAPSHOT_SCAN_BATCH_SIZE {
            break;
        }
    }
    if scanned_count != total_count {
        return Err(err("snapshot row count changed during ordered scan"));
    }
    if !past_cursor {
        return Err(err("snapshot cursor disappeared during ordered scan"));
    }
    let next_cursor = if has_row_after_page {
        last_page_row_id
    } else {
        None
    };
    let terminal = next_cursor.is_none();
    let page_digest = gc_snapshot_page_digest(previous_page_digest, &page_rows);
    let snapshot_digest = digest.finish();
    add_load_rows(usize::try_from(scanned_count).unwrap_or(usize::MAX) + head_row_count + 4);
    Ok(Some(GcSnapshotRead {
        account_id,
        result: Ok(GcSnapshotPage {
            pin_generation: register.pin_generation,
            gc_protection_generation: register.gc_protection_generation,
            session_protection_generation: register.session_protection_generation,
            sweep_epoch,
            inventory_cutoff,
            server_now_ms,
            heads,
            rows: page_rows,
            next_cursor,
            terminal,
            total_count,
            page_digest,
            snapshot_digest,
        }),
    }))
}

/// Read only the requested control-chain suffix and compute the GC-alert
/// population without materializing any object row. The high-water sequence is
/// fixed before streaming so concurrent appends belong to the next request.
/// Each SQL page contains one record truncated to one byte over the wire limit,
/// bounding both the SQL result and the response chunk even for corrupt storage.
pub fn read_chain(state: &State, from_seq: u64) -> Result<ChainRead> {
    let sql = state.storage().sql();
    prepare_narrow_schema(&sql)?;
    // Gateway::active_quarantines includes both lifecycle states: state 2 is
    // awaiting a GC decision and state 3 is awaiting durable R2 deletion.
    let count: CountSqlRow = sql
        .exec(
            "SELECT COUNT(*) AS count FROM objects WHERE state IN (2,3)",
            None,
        )?
        .one()?;
    let quarantine_count =
        u64::try_from(count.count).map_err(|_| err("invalid quarantine count"))?;
    let last_seq: Vec<SeqSqlRow> = sql
        .exec(
            "SELECT seq FROM control_chain ORDER BY seq DESC LIMIT 1",
            None,
        )?
        .to_array()?;
    let last_seq = last_seq
        .into_iter()
        .next()
        .map(|row| u64be(&row.seq))
        .transpose()?;
    Ok(ChainRead {
        sql,
        next_seq: from_seq,
        last_seq,
        quarantine_count,
    })
}

pub async fn process_device_auth(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    worker_token_seed: Option<[u8; 32]>,
) -> Result<std::result::Result<CommittedDeviceAuth, GatewayError>> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => state,
                None => match backfill_mint_state(&sql)? {
                    Some(state) => state,
                    None => {
                        *transaction_outcome.borrow_mut() =
                            Some(Err(GatewayError::Precondition("no account")));
                        return Ok(());
                    }
                },
            };
            let now_do_ms = mint_state.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=? LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_device_auth_fences(
                &req,
                now_do_ms,
                mint_state.account_generation,
                nonce_seen,
                mint_state.purging,
                mint_state.reseed_inventory_pending || reseed_unconfirmed || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("no account")));
                return Ok(());
            };
            let DeviceAuthMint { token, receipt } = match mint_device_auth(
                &req,
                &op_body,
                &roster,
                mint_state.account_generation,
                now_do_ms,
                worker_token_seed,
            ) {
                Ok(minted) => minted,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };

            mint_state.last_do_ms = now_do_ms;
            mint_state.issued_tokens.push(receipt.clone());
            if mint_state.issued_tokens.len() > 64 {
                let remove = mint_state.issued_tokens.len() - 64;
                mint_state.issued_tokens.drain(..remove);
            }
            write_mint_state(&sql, &mint_state)?;
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?,?)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?",
                vec![be(now_do_ms).into()],
            )?;
            *transaction_outcome.borrow_mut() = Some(Ok(CommittedDeviceAuth {
                token,
                now_do_ms,
                receipt,
            }));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("device-auth transaction produced no outcome"))
}

/// Mark an account for purge from scalar register fields and the shared roster
/// projection, without materializing any object or registry rows.
pub async fn process_account_purge_request(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
) -> Result<std::result::Result<CommittedAccountPurgeRequest, GatewayError>> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => state,
                None => match backfill_mint_state(&sql)? {
                    Some(state) => state,
                    None => {
                        *transaction_outcome.borrow_mut() =
                            Some(Err(GatewayError::Precondition("no account")));
                        return Ok(());
                    }
                },
            };
            let now_do_ms = mint_state.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_account_purge_envelope_fences(
                &req,
                now_do_ms,
                mint_state.account_generation,
                nonce_seen,
                mint_state.purging,
                mint_state.reseed_inventory_pending || reseed_unconfirmed || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("no account")));
                return Ok(());
            };
            if let Err(error) =
                verify_account_purge_request(&req, &op_body, &roster, mint_state.account_generation)
            {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }

            mint_state.last_do_ms = now_do_ms;
            mint_state.purging = true;
            write_mint_state(&sql, &mint_state)?;
            write_purge_register(&sql, now_do_ms)?;
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?1",
                vec![be(now_do_ms).into()],
            )?;
            *transaction_outcome.borrow_mut() = Some(Ok(CommittedAccountPurgeRequest));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("account-purge transaction produced no outcome"))
}

/// Adjust the account quota from the durable register and roster projection,
/// without materializing object, closure, or registry rows.
pub async fn process_quota_adjust(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    mut meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<CommittedQuotaAdjust, GatewayError>> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("no account")));
                return Ok(());
            };
            let mut register = read_register_state(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => Some(state),
                None => backfill_mint_state(&sql)?,
            };
            if let Some(mint) = mint_state.as_ref() {
                if mint.account_generation != register.account_generation
                    || mint.purging != register.purging
                    || mint.reseed_inventory_pending != register.reseed_inventory_pending
                {
                    return Err(err("quota-adjust fence register disagrees with mint state"));
                }
                register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
            }
            let now_do_ms = register.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_quota_adjust_envelope_fences(
                &req,
                now_do_ms,
                register.account_generation,
                nonce_seen,
                register.purging,
                register.reseed_inventory_pending || reseed_unconfirmed || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }
            let new_quota = match verify_quota_adjust_request(
                &req,
                &op_body,
                &roster,
                register.account_generation,
                register.used_bytes,
            ) {
                Ok(new_quota) => new_quota,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };

            register.quota_bytes = new_quota;
            register.last_do_ms = now_do_ms;
            if let Some(mint) = mint_state.as_mut() {
                mint.last_do_ms = now_do_ms;
                write_mint_state(&sql, mint)?;
            }
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?1",
                vec![be(now_do_ms).into()],
            )?;
            meter.do_sql_rows_written = meter
                .do_sql_rows_written
                .saturating_add(3 + u64::from(mint_state.is_some()));
            let mut facts = Vec::new();
            for folded in
                metering::fold_storage(&mut register.usage_fold, register.used_bytes, meter_now_ms)
            {
                facts.push(metering::fact_for(
                    roster.account_id,
                    UsageResource::R2StorageByteHours,
                    folded.quantity,
                    folded.period_start_ms,
                    meter_now_ms,
                    UsageFactKind::Emission,
                    None,
                    folded.reason,
                ));
            }
            facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
            persist_register_state(&sql, &register)?;
            write_usage_facts_fail_open(&sql, &facts);
            *transaction_outcome.borrow_mut() = Some(Ok(CommittedQuotaAdjust {
                quota_bytes: new_quota,
            }));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("quota-adjust transaction produced no outcome"))
}

/// Append one journal record through exact indexed lookups. Envelope checks,
/// roster authorization, chain-tail validation, the append, nonce consumption,
/// and register updates commit in one Durable Object storage transaction.
pub async fn process_journal_intent_append(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    mut meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<CommittedJournalIntentAppend, GatewayError>> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("no account")));
                return Ok(());
            };
            let mut register = read_register_state(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => Some(state),
                None => backfill_mint_state(&sql)?,
            };
            if let Some(mint) = mint_state.as_ref() {
                if mint.account_generation != register.account_generation
                    || mint.purging != register.purging
                    || mint.reseed_inventory_pending != register.reseed_inventory_pending
                {
                    return Err(err("journal append fence register disagrees with mint state"));
                }
                register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
            }
            let now_do_ms = register.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_journal_intent_envelope_fences(
                &req,
                now_do_ms,
                register.account_generation,
                nonce_seen,
                register.purging,
                register.reseed_inventory_pending
                    || reseed_unconfirmed
                    || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }
            let request = match verify_journal_intent_request(
                &req,
                &op_body,
                Some(&roster),
                register.account_generation,
            ) {
                Ok(request) => request,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };
            let object_is_live_journal = row_exists(
                &sql,
                JOURNAL_OBJECT_IS_LIVE,
                vec![
                    request.object_id.to_vec().into(),
                    (engram_core::envelope::ObjectType::JournalIntent as u8 as i64).into(),
                    1i64.into(),
                ],
            )?;
            let tail_rows: Vec<JournalIntentTailSqlRow> = sql
                .exec(
                    JOURNAL_CHAIN_TAIL,
                    vec![request.pseudonym.to_vec().into()],
                )?
                .to_array()?;
            let tail_seq = tail_rows
                .into_iter()
                .next()
                .map(|row| u64be(&row.intent_seq))
                .transpose()?;
            let binding_rows: Vec<JournalIntentBindingSqlRow> = sql
                .exec(
                    JOURNAL_EXISTING_BINDING,
                    vec![
                        request.pseudonym.to_vec().into(),
                        be(request.intent_seq).into(),
                    ],
                )?
                .to_array()?;
            let existing = binding_rows
                .into_iter()
                .next()
                .map(|row| {
                    Ok::<_, Error>((
                        id(row.object_id, "journal intent object")?,
                        u8_sql(row.kind, "journal intent kind")?,
                    ))
                })
                .transpose()?;
            let input = JournalIntentAppendFenceInput {
                object_is_live_journal,
                tail_seq,
                existing,
            };
            let transition = match verify_journal_intent_fences(&input, &request) {
                Ok(transition) => transition,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };
            if transition == JournalIntentAppendTransition::Append {
                exec(
                    &sql,
                    "INSERT INTO journal_intents(device_id,intent_seq,object_id,kind) VALUES(?1,?2,?3,?4)",
                    vec![
                        request.pseudonym.to_vec().into(),
                        be(request.intent_seq).into(),
                        request.object_id.to_vec().into(),
                        (request.kind as i64).into(),
                    ],
                )?;
            }

            register.last_do_ms = now_do_ms;
            if let Some(mint) = mint_state.as_mut() {
                mint.last_do_ms = now_do_ms;
                write_mint_state(&sql, mint)?;
            }
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?1",
                vec![be(now_do_ms).into()],
            )?;
            meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add(
                3 + u64::from(mint_state.is_some())
                    + u64::from(transition == JournalIntentAppendTransition::Append),
            );
            let mut facts = Vec::new();
            for folded in metering::fold_storage(
                &mut register.usage_fold,
                register.used_bytes,
                meter_now_ms,
            ) {
                facts.push(metering::fact_for(
                    roster.account_id,
                    UsageResource::R2StorageByteHours,
                    folded.quantity,
                    folded.period_start_ms,
                    meter_now_ms,
                    UsageFactKind::Emission,
                    None,
                    folded.reason,
                ));
            }
            facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
            exec(
                &sql,
                "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?1)",
                vec![encode(&register)?.into()],
            )?;
            write_usage_facts_fail_open(&sql, &facts);
            *transaction_outcome.borrow_mut() = Some(Ok(CommittedJournalIntentAppend {
                intent_seq: request.intent_seq,
            }));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("journal append transaction produced no outcome"))
}

#[derive(Deserialize)]
struct RestorePinObjectSqlRow {
    #[serde(with = "serde_bytes")]
    object_id: Vec<u8>,
    state: i64,
    pin_count: i64,
}

#[derive(Deserialize)]
struct RestorePinRegistrySqlRow {
    #[serde(with = "serde_bytes")]
    device_pseudonym: Vec<u8>,
    #[serde(with = "serde_bytes")]
    rank: Vec<u8>,
    #[serde(with = "serde_bytes")]
    manifest_id: Vec<u8>,
    state: i64,
}

fn restore_pin_key_args(ids: &[[u8; 16]]) -> (String, Vec<SqlStorageValue>) {
    let placeholders = (1..=ids.len())
        .map(|n| format!("?{n}"))
        .collect::<Vec<_>>()
        .join(",");
    (
        placeholders,
        ids.iter().map(|id| id.to_vec().into()).collect(),
    )
}

fn read_restore_pin(sql: &SqlStorage, pin_id: [u8; 16]) -> Result<Option<RestorePinRow>> {
    let rows: Vec<RestorePinSqlRow> = sql
        .exec(
            "SELECT pin_id,object_id,expires_at_ms FROM restore_pins WHERE pin_id=?1",
            vec![pin_id.to_vec().into()],
        )?
        .to_array()?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let expires_do_ms = u64be(&first.expires_at_ms)?;
    let object_ids = rows
        .into_iter()
        .map(|row| id(row.object_id, "restore pin object"))
        .collect::<Result<_>>()?;
    Ok(Some(RestorePinRow {
        object_ids,
        expires_do_ms,
    }))
}

fn update_restore_pin_counts(
    sql: &SqlStorage,
    ids: &BTreeSet<[u8; 16]>,
    increment: bool,
) -> Result<()> {
    let ids = ids.iter().copied().collect::<Vec<_>>();
    for chunk in ids.chunks(KEYED_OBJECT_LOOKUP_KEY_CAPACITY) {
        let (keys, args) = restore_pin_key_args(chunk);
        let expression = if increment {
            "pin_count+1"
        } else {
            "MAX(pin_count-1,0)"
        };
        exec(
            sql,
            &format!("UPDATE objects SET pin_count={expression} WHERE object_id IN ({keys})"),
            args,
        )?;
    }
    Ok(())
}

/// Registry rows are selected by manifest first, then by affected device only.
/// Remaining pin membership is an indexed probe after the release has been staged.
fn update_restore_pin_registry(
    sql: &SqlStorage,
    register: &mut RegisterState,
    ids: &BTreeSet<[u8; 16]>,
    promote: bool,
    meter: &mut MeterDelta,
) -> Result<Option<GatewayError>> {
    use engram_core::cloud::gateway::{restore_pin_demotes, restore_pin_promotes};
    let ids = ids.iter().copied().collect::<Vec<_>>();
    let mut affected: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut promotions = Vec::new();
    for chunk in ids.chunks(KEYED_OBJECT_LOOKUP_KEY_CAPACITY) {
        let (keys, args) = restore_pin_key_args(chunk);
        let rows: Vec<RestorePinRegistrySqlRow> = sql.exec(
            &format!("SELECT device_pseudonym,rank,manifest_id,state FROM generation_registry WHERE manifest_id IN ({keys})"), args,
        )?.to_array()?;
        for row in rows {
            let state = entry_state_from_sql(row.state)?;
            if (promote && restore_pin_promotes(state))
                || (!promote && state == EntryState::ActiveRetained)
            {
                let device = id(row.device_pseudonym, "restore registry device")?;
                affected.insert(device);
                if promote {
                    promotions.push((device, u64be(&row.rank)?));
                }
            }
        }
    }
    let mut changes = promotions;
    for device in &affected {
        if !promote {
            let rows: Vec<RestorePinRegistrySqlRow> = sql.exec(
                "SELECT device_pseudonym,rank,manifest_id,state FROM generation_registry WHERE device_pseudonym=?1",
                vec![device.to_vec().into()],
            )?.to_array()?;
            let head_rank = rows
                .iter()
                .map(|row| u64be(&row.rank))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .max()
                .unwrap_or(0);
            for row in rows {
                let pinned = row_exists(
                    sql,
                    "SELECT EXISTS(SELECT 1 FROM restore_pins WHERE object_id=?1) AS present",
                    vec![row.manifest_id.into()],
                )?;
                let rank = u64be(&row.rank)?;
                if restore_pin_demotes(
                    rank,
                    head_rank,
                    register.retention_n,
                    entry_state_from_sql(row.state)?,
                    pinned,
                ) {
                    changes.push((*device, rank));
                }
            }
        }
        let current = register
            .retention_registry_generation
            .iter_mut()
            .find(|(key, _)| key.as_slice() == device);
        if let Some((_, generation)) = current {
            let Some(next) = generation.checked_add(1) else {
                return Ok(Some(GatewayError::Precondition(
                    "registry generation exhausted",
                )));
            };
            *generation = next;
        } else {
            register
                .retention_registry_generation
                .push((device.to_vec(), 1));
        }
    }
    meter.do_sql_rows_written = meter
        .do_sql_rows_written
        .saturating_add(changes.len() as u64);
    for (device, rank) in changes {
        exec(
            sql,
            "UPDATE generation_registry SET state=?3 WHERE device_pseudonym=?1 AND rank=?2",
            vec![
                device.to_vec().into(),
                be(rank).into(),
                (if promote { 0i64 } else { 1i64 }).into(),
            ],
        )?;
    }
    Ok(None)
}

pub async fn process_restore_pin(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<engram_core::cloud::gateway::GatewayOk, GatewayError>> {
    process_restore_pin_mutation(
        state,
        req,
        op_body,
        platform_now_ms,
        meter,
        meter_now_ms,
        false,
    )
    .await
}

pub async fn process_restore_pin_release(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<engram_core::cloud::gateway::GatewayOk, GatewayError>> {
    process_restore_pin_mutation(
        state,
        req,
        op_body,
        platform_now_ms,
        meter,
        meter_now_ms,
        true,
    )
    .await
}

/// Keyed pin validation, expiry, and registry changes commit together. Any typed
/// refusal rolls the expiry sweep back as well as the requested mutation.
async fn process_restore_pin_mutation(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    mut meter: MeterDelta,
    meter_now_ms: i64,
    release: bool,
) -> Result<std::result::Result<engram_core::cloud::gateway::GatewayOk, GatewayError>> {
    use engram_core::cloud::gateway::{
        parse_restore_pin_request, restore_pin_generation_transition, verify_restore_pin_fences,
        verify_restore_pin_release_fences, GatewayOk, RestorePinFenceInput,
    };
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    macro_rules! admit {
        ($value:expr) => {
            match $value {
                Ok(value) => value,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Err(err("restore pin transaction refused"));
                }
            }
        };
    }
    let transaction_result = storage.transaction(move |_txn| async move {
        prepare_narrow_schema(&sql)?;
        let roster = admit!(load_or_rebuild_roster(&sql)?.ok_or(GatewayError::Precondition("no account")));
        let mut register = read_register_state(&sql)?;
        let mut mint_state = match read_mint_state(&sql)? { Some(state) => Some(state), None => backfill_mint_state(&sql)? };
        if let Some(mint) = mint_state.as_ref() {
            if mint.account_generation != register.account_generation || mint.purging != register.purging || mint.reseed_inventory_pending != register.reseed_inventory_pending {
                return Err(err("restore pin fence register disagrees with mint state"));
            }
            register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
        }
        let now_do_ms = register.last_do_ms.max(platform_now_ms);
        let nonce_seen = row_exists(&sql, "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present", vec![req.nonce.to_vec().into()])?;
        let reseed_unconfirmed = row_exists(&sql, "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present", vec![])?;
        let session_reseed_unacked = row_exists(&sql, "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present", vec![])?;
        admit!(verify_object_reserve_envelope_fences(&req, now_do_ms, register.account_generation, nonce_seen, register.purging, register.reseed_inventory_pending || reseed_unconfirmed || session_reseed_unacked));
        admit!(verify_object_reserve_authorization(&req, &op_body, &roster, register.account_generation));
        let expired: Vec<RestorePinSqlRow> = sql.exec("SELECT pin_id,object_id,expires_at_ms FROM restore_pins WHERE expires_at_ms<=?1", vec![be(now_do_ms).into()])?.to_array()?;
        let mut expired_pins: BTreeMap<[u8; 16], BTreeSet<[u8; 16]>> = BTreeMap::new();
        for row in expired { expired_pins.entry(id(row.pin_id, "expired pin")?).or_default().insert(id(row.object_id, "expired pin object")?); }
        let mut released = BTreeSet::new();
        for (pin_id, ids) in &expired_pins {
            update_restore_pin_counts(&sql, ids, false)?;
            exec(&sql, "DELETE FROM restore_pins WHERE pin_id=?1", vec![pin_id.to_vec().into()])?;
            released.extend(ids.iter().copied());
            meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add(2 * ids.len() as u64);
        }
        if !expired_pins.is_empty() {
            let transition = admit!(restore_pin_generation_transition(register.pin_generation, register.gc_protection_generation, 0));
            register.pin_generation = transition.pin_generation;
            register.gc_protection_generation = transition.gc_protection_generation;
            if let Some(error) = update_restore_pin_registry(&sql, &mut register, &released, false, &mut meter)? { admit!(Err::<(), _>(error)); }
        }
        let committed = if release {
            if op_body.len() != 16 { admit!(Err::<(), _>(GatewayError::Malformed)); }
            let pin_id = op_body.as_slice().try_into().unwrap();
            let existing = read_restore_pin(&sql, pin_id)?;
            let transition = admit!(verify_restore_pin_release_fences(&op_body, existing.as_ref(), register.pin_generation, register.gc_protection_generation));
            let pin = existing.unwrap();
            update_restore_pin_counts(&sql, &pin.object_ids, false)?;
            exec(&sql, "DELETE FROM restore_pins WHERE pin_id=?1", vec![pin_id.to_vec().into()])?;
            if let Some(error) = update_restore_pin_registry(&sql, &mut register, &pin.object_ids, false, &mut meter)? { admit!(Err::<(), _>(error)); }
            register.pin_generation = transition.pin_generation;
            register.gc_protection_generation = transition.gc_protection_generation;
            meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add(2 * pin.object_ids.len() as u64);
            GatewayOk::PinReleased { pin_generation: transition.pin_generation }
        } else {
            let pending_delete = row_exists(&sql, "SELECT EXISTS(SELECT 1 FROM pending_r2_delete LIMIT 1) AS present", vec![])?;
            if pending_delete { admit!(Err::<(), _>(GatewayError::Precondition("delete_pending_reuse"))); }
            let request = admit!(parse_restore_pin_request(&op_body));
            let existing = read_restore_pin(&sql, request.pin_id)?;
            let mut objects = BTreeMap::new();
            let ids = request.object_ids.iter().copied().collect::<Vec<_>>();
            for chunk in ids.chunks(KEYED_OBJECT_LOOKUP_KEY_CAPACITY) {
                let (keys, args) = restore_pin_key_args(chunk);
                let rows: Vec<RestorePinObjectSqlRow> = sql.exec(&format!("SELECT object_id,state,pin_count FROM objects WHERE object_id IN ({keys})"), args)?.to_array()?;
                for row in rows {
                    let state = match row.state { 1 => ObjectState::Live, 2 => ObjectState::Quarantined { plan_digest: [0;32], quarantined_at_ms: 0 }, 3 => ObjectState::DeletePending, 0 => ObjectState::UploadPending, _ => return Err(err("unknown restore object lifecycle")) };
                    objects.insert(id(row.object_id, "restore object")?, (state, u32::try_from(row.pin_count).map_err(|_| err("invalid restore pin count"))?));
                }
            }
            let transition = admit!(verify_restore_pin_fences(&RestorePinFenceInput { pending_delete, existing: existing.as_ref(), pin_generation: register.pin_generation, gc_protection_generation: register.gc_protection_generation }, &request, now_do_ms, |id| objects.get(id).cloned()));
            if request.action == 0 {
                update_restore_pin_counts(&sql, &request.object_ids, true)?;
                for object_id in &request.object_ids {
                    exec(&sql, "INSERT INTO restore_pins(pin_id,object_id,expires_at_ms) VALUES(?1,?2,?3)", vec![request.pin_id.to_vec().into(), object_id.to_vec().into(), be(transition.expires_do_ms).into()])?;
                }
                if let Some(error) = update_restore_pin_registry(&sql, &mut register, &request.object_ids, true, &mut meter)? { admit!(Err::<(), _>(error)); }
            } else {
                exec(&sql, "UPDATE restore_pins SET expires_at_ms=?2 WHERE pin_id=?1", vec![request.pin_id.to_vec().into(), be(transition.expires_do_ms).into()])?;
            }
            register.pin_generation = transition.pin_generation;
            register.gc_protection_generation = transition.gc_protection_generation;
            meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add((if request.action == 0 { 2 } else { 1 }) * request.object_ids.len() as u64);
            GatewayOk::PinSet { pin_id: request.pin_id, pin_generation: transition.pin_generation }
        };
        register.last_do_ms = now_do_ms;
        if let Some(mint) = mint_state.as_mut() { mint.last_do_ms = now_do_ms; write_mint_state(&sql, mint)?; }
        exec(&sql, "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)", vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()])?;
        exec(&sql, "DELETE FROM nonces WHERE expires_at_ms<=?1", vec![be(now_do_ms).into()])?;
        meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add(4);
        let mut facts = Vec::new();
        for folded in metering::fold_storage(&mut register.usage_fold, register.used_bytes, meter_now_ms) {
            facts.push(metering::fact_for(roster.account_id, UsageResource::R2StorageByteHours, folded.quantity, folded.period_start_ms, meter_now_ms, UsageFactKind::Emission, None, folded.reason));
        }
        facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
        exec(&sql, "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?1)", vec![encode(&register)?.into()])?;
        write_usage_facts_fail_open(&sql, &facts);
        *transaction_outcome.borrow_mut() = Some(Ok(committed));
        Ok(())
    }).await;
    let outcome = outcome.borrow_mut().take();
    match outcome {
        Some(Err(error)) => Ok(Err(error)),
        Some(Ok(committed)) => {
            transaction_result?;
            Ok(Ok(committed))
        }
        None => {
            transaction_result?;
            Err(err("restore pin transaction produced no outcome"))
        }
    }
}

type ObjectReserveOutcome = std::result::Result<CommittedObjectReserve, GatewayError>;

fn stage_object_reserve_children(
    sql: &SqlStorage,
    request: &engram_core::cloud::gateway::ObjectReserveRequest,
) -> Result<()> {
    for (ordinal, object_id) in request.pins.iter().enumerate() {
        exec(
            sql,
            "INSERT INTO reservation_pins(pub_id,attempt,ordinal,object_id) VALUES(?1,?2,?3,?4)",
            vec![
                request.pub_id.to_vec().into(),
                (request.attempt as i64).into(),
                (ordinal as i64).into(),
                object_id.to_vec().into(),
            ],
        )?;
    }
    for (ordinal, object_id) in request.upload_ids.iter().enumerate() {
        exec(
            sql,
            "INSERT INTO reservation_uploads(pub_id,attempt,ordinal,object_id) VALUES(?1,?2,?3,?4)",
            vec![
                request.pub_id.to_vec().into(),
                (request.attempt as i64).into(),
                (ordinal as i64).into(),
                object_id.to_vec().into(),
            ],
        )?;
    }
    Ok(())
}

/// Admit a reservation and its expiry sweep in one Durable Object storage
/// transaction. The staged child rows let every set predicate use the existing
/// reservation indexes; a typed refusal returns an error from the callback so
/// the transaction rolls the staging and sweep back together.
pub async fn process_object_reserve(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    mut meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<ObjectReserveOutcome> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome: Rc<RefCell<Option<ObjectReserveOutcome>>> = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    let transaction_result = storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("no account")));
                return Ok(());
            };
            let mut register = read_register_state(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => Some(state),
                None => backfill_mint_state(&sql)?,
            };
            if let Some(mint) = mint_state.as_ref() {
                if mint.account_generation != register.account_generation
                    || mint.purging != register.purging
                    || mint.reseed_inventory_pending != register.reseed_inventory_pending
                {
                    return Err(err("object reserve fence register disagrees with mint state"));
                }
                register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
            }
            let now_do_ms = register.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_object_reserve_envelope_fences(
                &req,
                now_do_ms,
                register.account_generation,
                nonce_seen,
                register.purging,
                register.reseed_inventory_pending
                    || reseed_unconfirmed
                    || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }
            if let Err(error) = verify_object_reserve_authorization(
                &req,
                &op_body,
                &roster,
                register.account_generation,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }

            let expiry_effect =
                apply_object_reserve_expiry(&sql, register.account_generation, now_do_ms)?;
            let (expiry_pin_generation, expiry_gc_generation) = if expiry_effect.released_pins {
                let Some(pin_generation) = register.pin_generation.checked_add(1) else {
                    *transaction_outcome.borrow_mut() = Some(Err(GatewayError::Precondition(
                        "pin generation exhausted",
                    )));
                    return Err(err("object reserve expiry pin generation refused"));
                };
                let Some(gc_generation) = register.gc_protection_generation.checked_add(1) else {
                    *transaction_outcome.borrow_mut() = Some(Err(GatewayError::Precondition(
                        "protection generation exhausted",
                    )));
                    return Err(err("object reserve expiry protection generation refused"));
                };
                (pin_generation, gc_generation)
            } else {
                (register.pin_generation, register.gc_protection_generation)
            };
            register.last_do_ms = now_do_ms;
            register.used_bytes = register
                .used_bytes
                .saturating_sub(expiry_effect.freed_bytes);
            register.pin_generation = expiry_pin_generation;
            register.gc_protection_generation = expiry_gc_generation;

            let request = match parse_object_reserve_request(&op_body) {
                Ok(request) => request,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Err(err("object reserve refused after expiry staging"));
                }
            };
            let existing = read_reservation(&sql, request.pub_id, request.attempt)?;
            if existing.is_none() {
                stage_object_reserve_children(&sql, &request)?;
            }
            let intent_mismatches = query_count(
                &sql,
                OBJECT_RESERVE_INTENT_MISMATCH_COUNT,
                vec![
                    request.pub_id.to_vec().into(),
                    request.intent_digest.to_vec().into(),
                ],
            )?;
            let pin_refusal = if existing.is_some() {
                None
            } else {
                match object_reserve_refusal_reason(
                    &sql,
                    OBJECT_RESERVE_PIN_REFUSAL,
                    request.pub_id,
                    request.attempt,
                )? {
                    None => None,
                    Some(1) => Some(ObjectReservePinRefusal::DeletePendingReuse),
                    Some(2) => Some(ObjectReservePinRefusal::WrongType),
                    Some(3) => Some(ObjectReservePinRefusal::Refused),
                    Some(_) => return Err(err("invalid object reserve pin refusal")),
                }
            };
            let upload_refusal = if existing.is_some() {
                None
            } else {
                match object_reserve_refusal_reason(
                    &sql,
                    OBJECT_RESERVE_UPLOAD_REFUSAL,
                    request.pub_id,
                    request.attempt,
                )? {
                    None => None,
                    Some(1) => Some(ObjectReserveUploadRefusal::CannotReuse),
                    Some(2) => Some(ObjectReserveUploadRefusal::DeletePendingReuse),
                    Some(_) => return Err(err("invalid object reserve upload refusal")),
                }
            };
            let pin_counts_available = existing.is_some()
                || query_count(
                    &sql,
                    OBJECT_RESERVE_PIN_OVERFLOW_COUNT,
                    vec![
                        request.pub_id.to_vec().into(),
                        (request.attempt as i64).into(),
                    ],
                )? == 0;
            let input = ObjectReserveFenceInput {
                existing: existing
                    .as_ref()
                    .map(|row| (row.intent_digest, row.state)),
                pub_id_intent_matches: intent_mismatches == 0,
                pin_refusal,
                upload_refusal,
                pin_counts_available,
                used_bytes: register.used_bytes,
                quota_bytes: register.quota_bytes,
                pin_generation: register.pin_generation,
                gc_protection_generation: register.gc_protection_generation,
            };
            let committed = match verify_object_reserve_fences(&input, &request, now_do_ms) {
                Ok(ObjectReserveTransition::Existing(state)) => {
                    CommittedObjectReserve::ReservationState(state)
                }
                Ok(ObjectReserveTransition::Create {
                    used_bytes,
                    pin_generation,
                    gc_protection_generation,
                    expires_do_ms,
                }) => {
                    exec(
                        &sql,
                        OBJECT_RESERVE_INCREMENT_PINS,
                        vec![
                            request.pub_id.to_vec().into(),
                            (request.attempt as i64).into(),
                        ],
                    )?;
                    exec(
                        &sql,
                        "INSERT INTO reservations(pub_id,attempt,intent_digest,reserved_bytes,state,expires_at_ms) VALUES(?1,?2,?3,?4,0,?5)",
                        vec![
                            request.pub_id.to_vec().into(),
                            (request.attempt as i64).into(),
                            request.intent_digest.to_vec().into(),
                            be(request.bytes).into(),
                            be(expires_do_ms).into(),
                        ],
                    )?;
                    register.used_bytes = used_bytes;
                    register.pin_generation = pin_generation;
                    register.gc_protection_generation = gc_protection_generation;
                    CommittedObjectReserve::Reserved
                }
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Err(err("object reserve refused after expiry staging"));
                }
            };

            if let Some(mint) = mint_state.as_mut() {
                mint.last_do_ms = now_do_ms;
                write_mint_state(&sql, mint)?;
            }
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?1",
                vec![be(now_do_ms).into()],
            )?;
            meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add(
                (request.pins.len() + request.upload_ids.len()) as u64
                    + expiry_effect.rows_written
                    + 4,
            );
            let mut facts = Vec::new();
            for folded in metering::fold_storage(
                &mut register.usage_fold,
                register.used_bytes,
                meter_now_ms,
            ) {
                facts.push(metering::fact_for(
                    roster.account_id,
                    UsageResource::R2StorageByteHours,
                    folded.quantity,
                    folded.period_start_ms,
                    meter_now_ms,
                    UsageFactKind::Emission,
                    None,
                    folded.reason,
                ));
            }
            facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
            exec(
                &sql,
                "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?1)",
                vec![encode(&register)?.into()],
            )?;
            write_usage_facts_fail_open(&sql, &facts);
            *transaction_outcome.borrow_mut() = Some(Ok(committed));
            Ok(())
        })
        .await;
    let outcome = outcome.borrow_mut().take();
    match outcome {
        Some(Err(error)) => Ok(Err(error)),
        Some(Ok(committed)) => {
            transaction_result?;
            Ok(Ok(committed))
        }
        None => {
            transaction_result?;
            Err(err("object reserve transaction produced no outcome"))
        }
    }
}

fn head_cas_query_args(request: &HeadCasRequest) -> Vec<SqlStorageValue> {
    vec![
        request.pub_id.to_vec().into(),
        (request.attempt as i64).into(),
    ]
}

fn head_cas_closure_query_args(request: &HeadCasRequest) -> Vec<SqlStorageValue> {
    vec![
        request.pub_id.to_vec().into(),
        (request.attempt as i64).into(),
        request.new_ref.0.to_vec().into(),
    ]
}

fn head_cas_offenders(
    sql: &SqlStorage,
    request: &HeadCasRequest,
    error: &GatewayError,
) -> Result<Vec<[u8; 16]>> {
    let (query, args) = match error {
        GatewayError::Precondition("new head is outside publication")
        | GatewayError::Precondition("new head object row missing")
        | GatewayError::Precondition("new head is not manifest-typed") => {
            return Ok(vec![request.new_ref.0]);
        }
        GatewayError::Precondition("publication member not registered") => (
            HEAD_CAS_UPLOAD_UNREGISTERED_OFFENDERS,
            head_cas_query_args(request),
        ),
        GatewayError::Precondition("publication member binding mismatch") => {
            let mut args = head_cas_query_args(request);
            args.push(
                serde_json::to_string(&request.pub_id)
                    .map_err(|error| err(format!("encode publication id: {error}")))?
                    .into(),
            );
            (HEAD_CAS_UPLOAD_BINDING_MISMATCH_OFFENDERS, args)
        }
        GatewayError::Precondition("publication member is not live") => (
            HEAD_CAS_UPLOAD_NON_LIVE_OFFENDERS,
            head_cas_query_args(request),
        ),
        GatewayError::Precondition("publication reuse pin was lost") => {
            (HEAD_CAS_LOST_PIN_OFFENDERS, head_cas_query_args(request))
        }
        GatewayError::Precondition("publication closure exceeds configured cap") => {
            (HEAD_CAS_CLOSURE_SAMPLE, head_cas_query_args(request))
        }
        GatewayError::Precondition("closure member object row missing") => (
            HEAD_CAS_CLOSURE_MISSING_OFFENDERS,
            head_cas_closure_query_args(request),
        ),
        GatewayError::Precondition("closure member is not Chunk or Slab typed") => (
            HEAD_CAS_CLOSURE_NONCOLLECTIBLE_OFFENDERS,
            head_cas_closure_query_args(request),
        ),
        _ => return Ok(Vec::new()),
    };
    query_offenders(sql, query, args)
}

/// Commit a manifest head move using aggregate predicates and set-based SQL.
/// Every check and mutation runs inside one Durable Object storage transaction,
/// so no pin or object state can change between admission and the head move.
pub async fn process_head_cas(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    mut meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<CommittedHeadCas, HeadCasRefusal>> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() = Some(Err(HeadCasRefusal {
                    error: GatewayError::Precondition("no account"),
                    offenders: Vec::new(),
                }));
                return Ok(());
            };
            let mut register = read_register_state(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => Some(state),
                None => backfill_mint_state(&sql)?,
            };
            if let Some(mint) = mint_state.as_ref() {
                if mint.account_generation != register.account_generation
                    || mint.purging != register.purging
                    || mint.reseed_inventory_pending != register.reseed_inventory_pending
                {
                    return Err(err("head CAS fence register disagrees with mint state"));
                }
                register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
            }
            let now_do_ms = register.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_head_cas_envelope_fences(
                &req,
                now_do_ms,
                register.account_generation,
                nonce_seen,
                register.purging,
                register.reseed_inventory_pending
                    || reseed_unconfirmed
                    || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(HeadCasRefusal {
                    error,
                    offenders: Vec::new(),
                }));
                return Ok(());
            }
            let request = match verify_head_cas_request(
                &req,
                &op_body,
                &roster,
                register.account_generation,
            ) {
                Ok(request) => request,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(HeadCasRefusal {
                        error,
                        offenders: Vec::new(),
                    }));
                    return Ok(());
                }
            };
            let reservation = read_reservation(&sql, request.pub_id, request.attempt)?;
            let reservation_fence = reservation.as_ref().map(|row| PutReservationFence {
                bytes: row.bytes,
                state: row.state,
                expires_do_ms: row.expires_do_ms,
            });
            let new_head_is_upload = query_count(
                &sql,
                HEAD_CAS_NEW_HEAD_MEMBER_COUNT,
                vec![
                    request.pub_id.to_vec().into(),
                    (request.attempt as i64).into(),
                    request.new_ref.0.to_vec().into(),
                ],
            )? != 0;
            let upload_unregistered = query_count(
                &sql,
                HEAD_CAS_UPLOAD_UNREGISTERED_COUNT,
                head_cas_query_args(&request),
            )?;
            let invalid_bindings = query_count(
                &sql,
                HEAD_CAS_UPLOAD_INVALID_BINDING_COUNT,
                head_cas_query_args(&request),
            )?;
            if invalid_bindings != 0 {
                let offenders = query_offenders(
                    &sql,
                    HEAD_CAS_UPLOAD_INVALID_BINDING_OFFENDERS,
                    head_cas_query_args(&request),
                )?;
                *transaction_outcome.borrow_mut() = Some(Err(HeadCasRefusal {
                    error: GatewayError::CorruptState,
                    offenders,
                }));
                return Ok(());
            }
            let mut binding_args = head_cas_query_args(&request);
            binding_args.push(
                serde_json::to_string(&request.pub_id)
                    .map_err(|error| err(format!("encode publication id: {error}")))?
                    .into(),
            );
            let binding_mismatches = query_count(
                &sql,
                HEAD_CAS_UPLOAD_BINDING_MISMATCH_COUNT,
                binding_args,
            )?;
            let non_live_uploads = query_count(
                &sql,
                HEAD_CAS_UPLOAD_NON_LIVE_COUNT,
                head_cas_query_args(&request),
            )?;
            let lost_pins = query_count(
                &sql,
                HEAD_CAS_LOST_PIN_COUNT,
                head_cas_query_args(&request),
            )?;
            let pin_count = query_count(
                &sql,
                "SELECT COUNT(*) AS count FROM reservation_pins WHERE pub_id=?1 AND attempt=?2",
                head_cas_query_args(&request),
            )?;
            let closure_count = query_count(
                &sql,
                HEAD_CAS_CLOSURE_COUNT,
                head_cas_query_args(&request),
            )?;
            let new_head_rows = query_count(
                &sql,
                HEAD_CAS_NEW_HEAD_MISSING_COUNT,
                vec![request.new_ref.0.to_vec().into()],
            )?;
            let wrong_head_type = query_count(
                &sql,
                HEAD_CAS_NEW_HEAD_WRONG_TYPE_COUNT,
                vec![
                    request.new_ref.0.to_vec().into(),
                    (engram_core::envelope::ObjectType::Manifest as u8 as i64).into(),
                ],
            )?;
            let missing_closure_members = query_count(
                &sql,
                HEAD_CAS_CLOSURE_MISSING_COUNT,
                head_cas_closure_query_args(&request),
            )?;
            let noncollectible_closure_members = query_count(
                &sql,
                HEAD_CAS_CLOSURE_NONCOLLECTIBLE_COUNT,
                head_cas_closure_query_args(&request),
            )?;
            let current_heads: Vec<HeadSqlRow> = sql
                .exec(
                    "SELECT device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete FROM heads WHERE device_pseudonym=?1",
                    vec![request.pseudonym.to_vec().into()],
                )?
                .to_array()?;
            let current_head = current_heads
                .into_iter()
                .next()
                .map(|row| {
                    Ok::<_, Error>((
                        id(row.object_id, "head object")?,
                        id(row.commit_hash, "head hash")?,
                        u32_sql(row.key_epoch, "head epoch")?,
                        u8_sql(row.encoding_id, "head encoding")?,
                    ))
                })
                .transpose()?;
            let rank_rows: Vec<RankHiSqlRow> = sql
                .exec(
                    "SELECT device_pseudonym,rank_hi FROM rank_hi WHERE device_pseudonym=?1",
                    vec![request.pseudonym.to_vec().into()],
                )?
                .to_array()?;
            let rank_hi = rank_rows
                .into_iter()
                .next()
                .map(|row| u64be(&row.rank_hi))
                .transpose()?;
            let registry_entry_count = query_count(
                &sql,
                "SELECT COUNT(*) AS count FROM generation_registry WHERE device_pseudonym=?1",
                vec![request.pseudonym.to_vec().into()],
            )?;
            let retention_registry_generation = register
                .retention_registry_generation
                .iter()
                .find_map(|(device, generation)| {
                    (device.as_slice() == request.pseudonym).then_some(*generation)
                })
                .unwrap_or(0);
            let input = HeadCasFenceInput {
                reservation: reservation_fence,
                new_head_is_upload,
                publication_members_registered: upload_unregistered == 0,
                publication_member_bindings_match: binding_mismatches == 0,
                publication_members_live: non_live_uploads == 0,
                reuse_pins_held: lost_pins == 0,
                current_head,
                pin_generation: register.pin_generation,
                gc_protection_generation: register.gc_protection_generation,
                pin_count,
                closure_count,
                migration_pending: register
                    .migration_pending_devices
                    .iter()
                    .any(|device| device.as_slice() == request.pseudonym),
                new_head_object_type: if new_head_rows == 0 {
                    None
                } else if wrong_head_type == 0 {
                    Some(engram_core::envelope::ObjectType::Manifest as u8)
                } else {
                    Some(u8::MAX)
                },
                closure_members_present: missing_closure_members == 0,
                closure_members_collectible: noncollectible_closure_members == 0,
                rank_hi,
                registry_entry_count,
                last_retire_executed_at_ms: register
                    .last_retire_executed_at_ms
                    .iter()
                    .find_map(|(device, timestamp)| {
                        (device.as_slice() == request.pseudonym).then_some(*timestamp)
                    }),
                retention_registry_generation,
                retention_n: register.retention_n,
            };
            let transition = match verify_head_cas_fences(&input, &request, now_do_ms) {
                Ok(transition) => transition,
                Err(error) => {
                    let offenders = head_cas_offenders(&sql, &request, &error)?;
                    *transaction_outcome.borrow_mut() = Some(Err(HeadCasRefusal {
                        error,
                        offenders,
                    }));
                    return Ok(());
                }
            };
            let parent_manifest = current_head.map(|head| head.0).unwrap_or([0; 16]);

            exec(
                &sql,
                "DELETE FROM head_closures WHERE device_pseudonym=?1",
                vec![request.pseudonym.to_vec().into()],
            )?;
            exec(
                &sql,
                "INSERT OR IGNORE INTO head_closures(device_pseudonym,object_id) SELECT ?1,object_id FROM reservation_pins WHERE pub_id=?2 AND attempt=?3",
                vec![
                    request.pseudonym.to_vec().into(),
                    request.pub_id.to_vec().into(),
                    (request.attempt as i64).into(),
                ],
            )?;
            exec(
                &sql,
                "INSERT OR IGNORE INTO head_closures(device_pseudonym,object_id) SELECT ?1,object_id FROM reservation_uploads WHERE pub_id=?2 AND attempt=?3",
                vec![
                    request.pseudonym.to_vec().into(),
                    request.pub_id.to_vec().into(),
                    (request.attempt as i64).into(),
                ],
            )?;
            let closure_bytes_query = format!(
                "SELECT COALESCE(SUM({}),0) AS count FROM head_closures AS h JOIN objects AS o ON o.object_id=h.object_id WHERE h.device_pseudonym=?1",
                sql_blob_u64_expression("o.wire_bytes")
            );
            let closure_bytes = query_count(
                &sql,
                &closure_bytes_query,
                vec![request.pseudonym.to_vec().into()],
            )?;
            exec(
                &sql,
                "INSERT OR REPLACE INTO heads(device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete) VALUES(?1,?2,?3,?4,?5,1)",
                vec![
                    request.pseudonym.to_vec().into(),
                    request.new_ref.0.to_vec().into(),
                    request.new_ref.1.to_vec().into(),
                    (request.new_ref.2 as i64).into(),
                    (request.new_ref.3 as i64).into(),
                ],
            )?;
            exec(
                &sql,
                "UPDATE objects SET pin_count=pin_count-(SELECT COUNT(*) FROM reservation_pins AS p WHERE p.pub_id=?1 AND p.attempt=?2 AND p.object_id=objects.object_id) WHERE object_id IN (SELECT object_id FROM reservation_pins WHERE pub_id=?1 AND attempt=?2)",
                head_cas_query_args(&request),
            )?;
            exec(
                &sql,
                "UPDATE reservations SET state=1 WHERE pub_id=?1 AND attempt=?2",
                head_cas_query_args(&request),
            )?;
            exec(
                &sql,
                "DELETE FROM reservation_pins WHERE pub_id=?1 AND attempt=?2",
                head_cas_query_args(&request),
            )?;
            exec(
                &sql,
                "DELETE FROM reservation_uploads WHERE pub_id=?1 AND attempt=?2",
                head_cas_query_args(&request),
            )?;
            let object_json = sql_object_id_json_expression("object_id");
            let registry_insert = format!(
                "INSERT INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) SELECT ?1,?2,?3,?4,CAST(COALESCE((SELECT json_group_array(json(object_json)) FROM (SELECT {object_json} AS object_json FROM head_closures WHERE device_pseudonym=?1 ORDER BY object_id)),'[]') AS BLOB),?5,0,?6,NULL,NULL,NULL"
            );
            exec(
                &sql,
                &registry_insert,
                vec![
                    request.pseudonym.to_vec().into(),
                    be(transition.new_rank).into(),
                    request.new_ref.0.to_vec().into(),
                    parent_manifest.to_vec().into(),
                    be(closure_bytes).into(),
                    be(now_do_ms).into(),
                ],
            )?;
            exec(
                &sql,
                "INSERT OR REPLACE INTO rank_hi(device_pseudonym,rank_hi) VALUES(?1,?2)",
                vec![
                    request.pseudonym.to_vec().into(),
                    be(transition.new_rank).into(),
                ],
            )?;
            exec(
                &sql,
                "UPDATE generation_registry SET state=1 WHERE device_pseudonym=?1 AND rank<?2 AND state=0 AND NOT EXISTS (SELECT 1 FROM restore_pins WHERE object_id=generation_registry.manifest_id LIMIT 1)",
                vec![
                    request.pseudonym.to_vec().into(),
                    be(transition.demote_before_rank).into(),
                ],
            )?;

            register.last_do_ms = now_do_ms;
            register.pin_generation = transition.next_pin_generation;
            register.gc_protection_generation = transition.next_gc_protection_generation;
            if let Some((_, generation)) = register
                .retention_registry_generation
                .iter_mut()
                .find(|(device, _)| device.as_slice() == request.pseudonym)
            {
                *generation = transition.next_retention_registry_generation;
            } else {
                register.retention_registry_generation.push((
                    request.pseudonym.to_vec(),
                    transition.next_retention_registry_generation,
                ));
            }
            if let Some(mint) = mint_state.as_mut() {
                mint.last_do_ms = now_do_ms;
                write_mint_state(&sql, mint)?;
            }
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?1",
                vec![be(now_do_ms).into()],
            )?;
            meter.do_sql_rows_written = meter
                .do_sql_rows_written
                .saturating_add(pin_count.saturating_add(10));
            let mut facts = Vec::new();
            for folded in metering::fold_storage(
                &mut register.usage_fold,
                register.used_bytes,
                meter_now_ms,
            ) {
                facts.push(metering::fact_for(
                    roster.account_id,
                    UsageResource::R2StorageByteHours,
                    folded.quantity,
                    folded.period_start_ms,
                    meter_now_ms,
                    UsageFactKind::Emission,
                    None,
                    folded.reason,
                ));
            }
            facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
            let register_payload = encode(&register)?;
            exec(
                &sql,
                "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?1)",
                vec![register_payload.into()],
            )?;
            write_usage_facts_fail_open(&sql, &facts);
            *transaction_outcome.borrow_mut() = Some(Ok(CommittedHeadCas));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("head CAS transaction produced no outcome"))
}

/// Execute one claim or finalize against indexed rows in a single Durable
/// Object storage transaction. The full object table, control chain, and other
/// account-wide ledgers are never materialized on the steady-state path.
pub async fn process_put_mutation(
    state: &State,
    mutation: &PutMutation,
    mut meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<CommittedPutMutation, GatewayError>> {
    let storage = state.storage();
    let sql = storage.sql();
    let mutation = mutation.clone();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let mint_state = match read_mint_state(&sql)? {
                Some(state) => Some(state),
                None => backfill_mint_state(&sql)?,
            };
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("account does not exist")));
                return Ok(());
            };
            let Some(mut register) = read_put_register(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("account does not exist")));
                return Ok(());
            };
            if let Some(mint) = mint_state.as_ref() {
                if register.account_generation != mint.account_generation
                    || register.purging != mint.purging
                    || register.reseed_inventory_pending != mint.reseed_inventory_pending
                {
                    return Err(err("put fence register disagrees with mint state"));
                }
                register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
            }

            let now_do_ms = register.last_do_ms.max(mutation.now_do_ms);
            let expiry_plan = if mutation.finalize {
                PutExpiryPlan::default()
            } else {
                plan_expired_reservations(&sql, register.account_generation, now_do_ms)?
            };
            if !mutation.finalize {
                register.last_do_ms = now_do_ms;
                register.used_bytes = register
                    .used_bytes
                    .saturating_sub(expiry_plan.freed_bytes);
                if expiry_plan.released_pins {
                    register.pin_generation = match register.pin_generation.checked_add(1) {
                        Some(generation) => generation,
                        None => {
                            *transaction_outcome.borrow_mut() = Some(Err(
                                GatewayError::Precondition("pin generation exhausted"),
                            ));
                            return Ok(());
                        }
                    };
                }
            }

            let planned_object = expiry_plan.objects.get(&mutation.object_id).cloned();
            let (object, existing_binding) = match planned_object {
                Some(row) => (Some(row.0), row.1),
                None => read_object(&sql, mutation.object_id)?
                    .map_or((None, None), |(object, binding)| (Some(object), binding)),
            };
            let retired = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM retired_ids WHERE object_id=? LIMIT 1) AS present",
                vec![mutation.object_id.to_vec().into()],
            )?;
            let mut reservation = match mutation.binding.pub_id {
                Some(pub_id) => read_reservation(&sql, pub_id, mutation.binding.attempt)?,
                None => None,
            };
            if let Some(row) = reservation.as_mut() {
                if expiry_plan
                    .reservations
                    .contains(&(row.pub_id, row.attempt))
                {
                    row.state = 3;
                }
            }
            let reservation_fence = reservation.as_ref().map(|row| PutReservationFence {
                bytes: row.bytes,
                state: row.state,
                expires_do_ms: row.expires_do_ms,
            });
            let existing_session_tail = read_session_tail(&sql, mutation.object_id)?;

            let committed = if mutation.finalize {
                let input = PutFinalizeFenceInput {
                    account_generation: register.account_generation,
                    reseed_inventory_pending: register.reseed_inventory_pending,
                    upload_seq_hi: register.upload_seq_hi,
                    last_do_ms: register.last_do_ms,
                    retired,
                    object: object.clone(),
                    existing_binding: existing_binding.clone(),
                    reservation: reservation_fence,
                    existing_session_tail: existing_session_tail.clone(),
                    session_protection_generation: register.session_protection_generation,
                };
                let transition = match verify_put_finalize_fences(
                    &input,
                    mutation.account_generation,
                    &mutation.binding,
                    mutation.now_do_ms,
                ) {
                    Ok(transition) => transition,
                    Err(error) => {
                        *transaction_outcome.borrow_mut() = Some(Err(error));
                        return Ok(());
                    }
                };
                let mut object = object.expect("verified finalize has an object row");
                if transition.mark_live {
                    object.upload_seq = transition.upload_seq;
                    object.state = ObjectState::Live;
                    register.upload_seq_hi = transition.upload_seq;
                    if let Some(last_do_ms) = transition.last_do_ms {
                        register.last_do_ms = last_do_ms;
                    }
                    meter.r2_class_a_ops = meter.r2_class_a_ops.saturating_add(1);
                    if transition.finalize_session_tail {
                        let mut tail = existing_session_tail
                            .expect("verified session finalize has its ledger row");
                        tail.upload = SESSION_UPLOAD_FINALIZED;
                        exec(
                            &sql,
                            "INSERT OR REPLACE INTO session_tail_ledger(object_id,session_ref,claim_seq,upload,protection) VALUES(?,?,?,?,?)",
                            vec![
                                tail.object_id.to_vec().into(),
                                tail.session_ref.to_vec().into(),
                                be(tail.claim_seq).into(),
                                (tail.upload as i64).into(),
                                (tail.protection as i64).into(),
                            ],
                        )?;
                        register.session_protection_generation = transition
                            .session_protection_generation
                            .expect("session finalize transition carries its generation");
                    }
                }
                write_object(
                    &sql,
                    mutation.object_id,
                    &object,
                    Some(&mutation.binding),
                )?;
                CommittedPutMutation::Finalize(transition.upload_seq)
            } else {
                let (reservation_authorizes_object, reservation_claimed_bytes) =
                    match mutation.binding.pub_id {
                        Some(pub_id) => (
                            reservation_authorizes_object(
                                &sql,
                                pub_id,
                                mutation.binding.attempt,
                                mutation.object_id,
                            )?,
                            read_reservation_claimed_bytes(
                                &sql,
                                pub_id,
                                mutation.binding.attempt,
                            )?,
                        ),
                        None => (false, 0),
                    };
                let (session_state, session_claim_seq_hi) = match mutation.session_ref {
                    Some(session_ref) => (
                        read_session_state(&sql, session_ref)?,
                        read_session_claim_watermark(&sql, session_ref)?,
                    ),
                    None => (None, None),
                };
                let reseed_unconfirmed = row_exists(
                    &sql,
                    "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                    vec![],
                )?;
                let input = PutClaimFenceInput {
                    account_exists: true,
                    account_generation: register.account_generation,
                    quota_bytes: register.quota_bytes,
                    used_bytes: register.used_bytes,
                    purging: register.purging,
                    reseed_inventory_pending: register.reseed_inventory_pending,
                    reseed_unconfirmed,
                    retired,
                    object: object.clone(),
                    existing_binding: existing_binding.clone(),
                    reservation: reservation_fence,
                    reservation_authorizes_object,
                    reservation_claimed_bytes,
                    session_state,
                    session_claim_seq_hi,
                    existing_session_tail,
                    session_protection_generation: register.session_protection_generation,
                };
                let transition = match verify_put_claim_fences(
                    &input,
                    mutation.account_generation,
                    &mutation.binding,
                    now_do_ms,
                    mutation.session_ref,
                    mutation.claim_seq,
                ) {
                    Ok(transition) => transition,
                    Err(error) => {
                        *transaction_outcome.borrow_mut() = Some(Err(error));
                        return Ok(());
                    }
                };

                apply_expiry_plan(&sql, &expiry_plan)?;
                if let Some(used_bytes) = transition.used_bytes {
                    register.used_bytes = used_bytes;
                }
                match transition.object_action {
                    PutClaimObjectAction::None => {}
                    PutClaimObjectAction::BindExistingLive => {
                        let object = object.expect("verified live reuse has an object row");
                        write_object(
                            &sql,
                            mutation.object_id,
                            &object,
                            Some(&mutation.binding),
                        )?;
                    }
                    PutClaimObjectAction::InsertPending => {
                        let object = ObjectRow {
                            bytes: mutation.binding.bytes,
                            pin_count: 0,
                            object_type: mutation.binding.object_type,
                            upload_seq: 0,
                            wire_b3: mutation.binding.wire_b3,
                            state: ObjectState::UploadPending,
                        };
                        write_object(
                            &sql,
                            mutation.object_id,
                            &object,
                            Some(&mutation.binding),
                        )?;
                        if let Some((session_ref, claim_seq)) = transition.session_claim {
                            exec(
                                &sql,
                                "INSERT OR REPLACE INTO session_tail_ledger(object_id,session_ref,claim_seq,upload,protection) VALUES(?,?,?,?,?)",
                                vec![
                                    mutation.object_id.to_vec().into(),
                                    session_ref.to_vec().into(),
                                    be(claim_seq).into(),
                                    (SESSION_UPLOAD_CLAIMED as i64).into(),
                                    (SESSION_PROTECTION_PROVISIONAL as i64).into(),
                                ],
                            )?;
                            register.session_protection_generation = transition
                                .session_protection_generation
                                .expect("session claim transition carries its generation");
                        }
                    }
                }
                CommittedPutMutation::Claim(transition.result)
            };

            if let Some(mut mint_state) = mint_state {
                mint_state.last_do_ms = mint_state.last_do_ms.max(register.last_do_ms);
                write_mint_state(&sql, &mint_state)?;
            }
            let mut fold = register.usage_fold.clone();
            let mut facts = Vec::new();
            for folded in metering::fold_storage(&mut fold, register.used_bytes, meter_now_ms) {
                facts.push(metering::fact_for(
                    roster.account_id,
                    UsageResource::R2StorageByteHours,
                    folded.quantity,
                    folded.period_start_ms,
                    meter_now_ms,
                    UsageFactKind::Emission,
                    None,
                    folded.reason,
                ));
            }
            facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
            register.usage_fold = fold;
            write_put_register(&sql, &register)?;
            write_usage_facts_fail_open(&sql, &facts);
            *transaction_outcome.borrow_mut() = Some(Ok(committed));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("put transaction produced no outcome"))
}

/// Register historical generations by selecting only the roster, scalar
/// registers, one device's head and registry links, and object facts named by
/// the submitted batch. All keyed object chunks are read before any registry
/// row is written. Validation and mutation remain in one storage transaction,
/// so an object row cannot change between its check and the registry insertion.
pub async fn process_register_historical(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    mut meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<CommittedRegisterHistorical, GatewayError>> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("no account")));
                return Ok(());
            };
            let mut register = read_register_state(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => Some(state),
                None => backfill_mint_state(&sql)?,
            };
            if let Some(mint) = mint_state.as_ref() {
                if mint.account_generation != register.account_generation
                    || mint.purging != register.purging
                    || mint.reseed_inventory_pending != register.reseed_inventory_pending
                {
                    return Err(err(
                        "historical registration fence register disagrees with mint state",
                    ));
                }
                register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
            }
            let now_do_ms = register.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_register_historical_envelope_fences(
                &req,
                now_do_ms,
                register.account_generation,
                nonce_seen,
                register.purging,
                register.reseed_inventory_pending
                    || reseed_unconfirmed
                    || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }
            let request = match verify_register_historical_request(
                &req,
                &op_body,
                &roster,
                register.account_generation,
            ) {
                Ok(request) => request,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };

            let parent_rows: Vec<HistoricalParentLinkSqlRow> = sql
                .exec(
                    "SELECT manifest_id,parent_manifest FROM generation_registry WHERE device_pseudonym=?1",
                    vec![request.device.to_vec().into()],
                )?
                .to_array()?;
            let registered_parent_links = parent_rows
                .into_iter()
                .map(|row| {
                    Ok::<_, Error>((
                        id(row.manifest_id, "historical registered manifest")?,
                        id(row.parent_manifest, "historical registered parent")?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let head_rows: Vec<IdSqlRow> = sql
                .exec(
                    "SELECT object_id FROM heads WHERE device_pseudonym=?1",
                    vec![request.device.to_vec().into()],
                )?
                .to_array()?;
            let current_head_id = head_rows
                .into_iter()
                .next()
                .map(|row| id(row.object_id, "historical current head"))
                .transpose()?;
            let rank_rows: Vec<HistoricalRankSqlRow> = sql
                .exec(
                    "SELECT rank_hi FROM rank_hi WHERE device_pseudonym=?1",
                    vec![request.device.to_vec().into()],
                )?
                .to_array()?;
            let rank_hi = rank_rows
                .into_iter()
                .next()
                .map(|row| u64be(&row.rank_hi))
                .transpose()?;
            let migration_frontier = register
                .migration_registration_frontiers
                .iter()
                .find_map(|(device, frontier)| {
                    (device.as_slice() == request.device)
                        .then(|| id(frontier.clone(), "historical migration frontier"))
                })
                .transpose()?;
            let retention_registry_generation = register
                .retention_registry_generation
                .iter()
                .find_map(|(device, generation)| {
                    (device.as_slice() == request.device).then_some(*generation)
                })
                .unwrap_or(0);
            let mut object_ids = BTreeSet::new();
            for entry in &request.entries {
                object_ids.insert(entry.manifest_id);
                object_ids.extend(entry.closure.iter().copied());
            }
            let objects = read_historical_objects(&sql, &object_ids)?;
            let input = RegisterHistoricalFenceInput {
                existing_entry_count: registered_parent_links.len(),
                current_head_id,
                migration_frontier,
                rank_hi,
                retention_registry_generation,
                registered_parent_links,
            };
            let transition = match verify_register_historical_fences(&input, &request, |object_id| {
                objects.get(object_id).copied()
            }) {
                Ok(transition) => transition,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };

            let mut pending_devices = register
                .migration_pending_devices
                .iter()
                .map(|device| id(device.clone(), "migration pending device"))
                .collect::<Result<BTreeSet<_>>>()?;
            if !register.retention_migration_pending {
                let registered_rows: Vec<DeviceSqlRow> = sql
                    .exec(
                        "SELECT DISTINCT device_pseudonym FROM generation_registry",
                        None,
                    )?
                    .to_array()?;
                let registered_devices = registered_rows
                    .into_iter()
                    .map(|row| id(row.device_pseudonym, "registered migration device"))
                    .collect::<Result<BTreeSet<_>>>()?;
                pending_devices = roster
                    .devices
                    .values()
                    .copied()
                    .filter(|device| !registered_devices.contains(device))
                    .collect();
                register.retention_migration_pending = true;
            }
            pending_devices.insert(request.device);
            register.migration_pending_devices = pending_devices
                .into_iter()
                .map(|device| device.to_vec())
                .collect();

            for (index, (entry, closure_bytes)) in request
                .entries
                .iter()
                .zip(&transition.closure_bytes)
                .enumerate()
            {
                let rank = transition.start_rank + index as u64;
                let closure = encode(&entry.closure)?;
                let closure_unchanged = row_exists(
                    &sql,
                    "SELECT EXISTS(SELECT 1 FROM generation_registry WHERE device_pseudonym=?1 AND rank=?2 AND closure=?3) AS present",
                    vec![
                        request.device.to_vec().into(),
                        be(rank).into(),
                        closure.clone().into(),
                    ],
                )?;
                if !closure_unchanged {
                    exec(
                        &sql,
                        "DELETE FROM generation_registry_closures WHERE device_pseudonym=?1 AND rank=?2",
                        vec![request.device.to_vec().into(), be(rank).into()],
                    )?;
                }
                exec(
                    &sql,
                    "INSERT OR REPLACE INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?1,?2,?3,?4,?5,?6,0,?7,NULL,NULL,NULL)",
                    vec![
                        request.device.to_vec().into(),
                        be(rank).into(),
                        entry.manifest_id.to_vec().into(),
                        entry.parent_manifest.to_vec().into(),
                        closure.into(),
                        be(*closure_bytes).into(),
                        be(now_do_ms).into(),
                    ],
                )?;
                if !closure_unchanged {
                    backfill_registry_closures(&sql, Some((request.device, rank)))?;
                }
            }
            exec(
                &sql,
                "INSERT OR REPLACE INTO rank_hi(device_pseudonym,rank_hi) VALUES(?1,?2)",
                vec![
                    request.device.to_vec().into(),
                    be(transition.last_rank).into(),
                ],
            )?;
            if let Some((_, frontier)) = register
                .migration_registration_frontiers
                .iter_mut()
                .find(|(device, _)| device.as_slice() == request.device)
            {
                *frontier = transition.frontier.to_vec();
            } else {
                register.migration_registration_frontiers.push((
                    request.device.to_vec(),
                    transition.frontier.to_vec(),
                ));
            }
            if let Some((_, generation)) = register
                .retention_registry_generation
                .iter_mut()
                .find(|(device, _)| device.as_slice() == request.device)
            {
                *generation = transition.next_retention_registry_generation;
            } else {
                register.retention_registry_generation.push((
                    request.device.to_vec(),
                    transition.next_retention_registry_generation,
                ));
            }

            register.last_do_ms = now_do_ms;
            if let Some(mint) = mint_state.as_mut() {
                mint.last_do_ms = now_do_ms;
                write_mint_state(&sql, mint)?;
            }
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?1",
                vec![be(now_do_ms).into()],
            )?;
            let closure_rows = request
                .entries
                .iter()
                .map(|entry| entry.closure.len() as u64)
                .sum::<u64>();
            meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add(
                closure_rows
                    .saturating_add(request.entries.len() as u64)
                    .saturating_add(4)
                    .saturating_add(u64::from(mint_state.is_some())),
            );
            let mut facts = Vec::new();
            for folded in metering::fold_storage(
                &mut register.usage_fold,
                register.used_bytes,
                meter_now_ms,
            ) {
                facts.push(metering::fact_for(
                    roster.account_id,
                    UsageResource::R2StorageByteHours,
                    folded.quantity,
                    folded.period_start_ms,
                    meter_now_ms,
                    UsageFactKind::Emission,
                    None,
                    folded.reason,
                ));
            }
            facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
            exec(
                &sql,
                "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?1)",
                vec![encode(&register)?.into()],
            )?;
            write_usage_facts_fail_open(&sql, &facts);
            *transaction_outcome.borrow_mut() = Some(Ok(CommittedRegisterHistorical {
                registered: request.entries.len() as u32,
            }));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("historical registration transaction produced no outcome"))
}

/// Complete one device's historical registration without materializing the
/// object table. The persisted frontier remains the completeness anchor, and a
/// final completion reads every retained closure member in bounded keyed
/// batches before changing any migration register.
pub async fn process_registration_complete(
    state: &State,
    req: &SignedReq,
    op_body: &[u8],
    platform_now_ms: u64,
    mut meter: MeterDelta,
    meter_now_ms: i64,
) -> Result<std::result::Result<CommittedRegistrationComplete, GatewayError>> {
    let storage = state.storage();
    let sql = storage.sql();
    let req = req.clone();
    let op_body = op_body.to_vec();
    let outcome = Rc::new(RefCell::new(None));
    let transaction_outcome = Rc::clone(&outcome);
    storage
        .transaction(move |_txn| async move {
            prepare_narrow_schema(&sql)?;
            let Some(roster) = load_or_rebuild_roster(&sql)? else {
                *transaction_outcome.borrow_mut() =
                    Some(Err(GatewayError::Precondition("no account")));
                return Ok(());
            };
            let mut register = read_register_state(&sql)?;
            let mut mint_state = match read_mint_state(&sql)? {
                Some(state) => Some(state),
                None => backfill_mint_state(&sql)?,
            };
            if let Some(mint) = mint_state.as_ref() {
                if mint.account_generation != register.account_generation
                    || mint.purging != register.purging
                    || mint.reseed_inventory_pending != register.reseed_inventory_pending
                {
                    return Err(err(
                        "registration completion fence register disagrees with mint state",
                    ));
                }
                register.last_do_ms = register.last_do_ms.max(mint.last_do_ms);
            }
            let now_do_ms = register.last_do_ms.max(platform_now_ms);
            let nonce_seen = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM nonces WHERE nonce=?1 LIMIT 1) AS present",
                vec![req.nonce.to_vec().into()],
            )?;
            let reseed_unconfirmed = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM reseed_unconfirmed LIMIT 1) AS present",
                vec![],
            )?;
            let session_reseed_unacked = row_exists(
                &sql,
                "SELECT EXISTS(SELECT 1 FROM session_reseed_unacked LIMIT 1) AS present",
                vec![],
            )?;
            if let Err(error) = verify_registration_complete_envelope_fences(
                &req,
                now_do_ms,
                register.account_generation,
                nonce_seen,
                register.purging,
                register.reseed_inventory_pending || reseed_unconfirmed || session_reseed_unacked,
            ) {
                *transaction_outcome.borrow_mut() = Some(Err(error));
                return Ok(());
            }
            let device = match verify_registration_complete_request(
                &req,
                &op_body,
                &roster,
                register.account_generation,
            ) {
                Ok(device) => device,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };
            let mut pending_devices = register
                .migration_pending_devices
                .iter()
                .map(|device| id(device.clone(), "migration pending device"))
                .collect::<Result<BTreeSet<_>>>()?;
            let head_rows: Vec<IdSqlRow> = sql
                .exec(
                    "SELECT object_id FROM heads WHERE device_pseudonym=?1",
                    vec![device.to_vec().into()],
                )?
                .to_array()?;
            let current_head_id = head_rows
                .into_iter()
                .next()
                .map(|row| id(row.object_id, "registration completion current head"))
                .transpose()?;
            let migration_frontier = register
                .migration_registration_frontiers
                .iter()
                .find_map(|(registered_device, frontier)| {
                    (registered_device.as_slice() == device)
                        .then(|| id(frontier.clone(), "registration completion frontier"))
                })
                .transpose()?;
            let retention_registry_generation = register
                .retention_registry_generation
                .iter()
                .find_map(|(registered_device, generation)| {
                    (registered_device.as_slice() == device).then_some(*generation)
                })
                .unwrap_or(0);
            let input = RegistrationCompleteFenceInput {
                migration_pending: pending_devices.contains(&device),
                current_head_id,
                migration_frontier,
                retention_registry_generation,
                migration_pending_device_count: pending_devices.len(),
            };
            let transition = match verify_registration_complete_fences(&input) {
                Ok(transition) => transition,
                Err(error) => {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            };

            if transition.migration_complete {
                let closure_rows: Vec<RetainedClosureSqlRow> = sql
                    .exec(
                        "SELECT closure FROM generation_registry WHERE state IN (0,1)",
                        None,
                    )?
                    .to_array()?;
                let mut retained_object_ids = BTreeSet::new();
                for row in closure_rows {
                    retained_object_ids.extend(decode::<BTreeSet<[u8; 16]>>(&row.closure)?);
                }
                let retained_closure_members_live =
                    read_retained_closure_members_live(&sql, &retained_object_ids)?;
                if let Err(error) =
                    verify_retained_closure_revalidation(retained_closure_members_live)
                {
                    *transaction_outcome.borrow_mut() = Some(Err(error));
                    return Ok(());
                }
            }

            pending_devices.remove(&device);
            register.migration_pending_devices = pending_devices
                .into_iter()
                .map(|pending_device| pending_device.to_vec())
                .collect();
            register
                .migration_registration_frontiers
                .retain(|(registered_device, _)| registered_device.as_slice() != device);
            if let Some((_, generation)) = register
                .retention_registry_generation
                .iter_mut()
                .find(|(registered_device, _)| registered_device.as_slice() == device)
            {
                *generation = transition.next_retention_registry_generation;
            } else {
                register.retention_registry_generation.push((
                    device.to_vec(),
                    transition.next_retention_registry_generation,
                ));
            }
            register
                .registry_incomplete
                .retain(|registered_device| registered_device.as_slice() != device);
            if transition.migration_complete {
                register.retention_migration_pending = false;
            }
            register.last_do_ms = now_do_ms;
            if let Some(mint) = mint_state.as_mut() {
                mint.last_do_ms = now_do_ms;
                write_mint_state(&sql, mint)?;
            }
            exec(
                &sql,
                "INSERT INTO nonces(nonce,expires_at_ms) VALUES(?1,?2)",
                vec![req.nonce.to_vec().into(), be(req.expiry_do_ms).into()],
            )?;
            exec(
                &sql,
                "DELETE FROM nonces WHERE expires_at_ms<=?1",
                vec![be(now_do_ms).into()],
            )?;
            meter.do_sql_rows_written = meter
                .do_sql_rows_written
                .saturating_add(3 + u64::from(mint_state.is_some()));
            let mut facts = Vec::new();
            for folded in
                metering::fold_storage(&mut register.usage_fold, register.used_bytes, meter_now_ms)
            {
                facts.push(metering::fact_for(
                    roster.account_id,
                    UsageResource::R2StorageByteHours,
                    folded.quantity,
                    folded.period_start_ms,
                    meter_now_ms,
                    UsageFactKind::Emission,
                    None,
                    folded.reason,
                ));
            }
            facts.extend(counted_facts(roster.account_id, meter, meter_now_ms));
            exec(
                &sql,
                "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?1)",
                vec![encode(&register)?.into()],
            )?;
            write_usage_facts_fail_open(&sql, &facts);
            *transaction_outcome.borrow_mut() = Some(Ok(CommittedRegistrationComplete {
                device,
                migration_complete: transition.migration_complete,
            }));
            Ok(())
        })
        .await?;
    let outcome = outcome.borrow_mut().take();
    outcome.ok_or_else(|| err("registration completion transaction produced no outcome"))
}

pub async fn load(state: &State) -> Result<GatewayState> {
    reset_load_rows();
    let storage = state.storage();
    let sql = storage.sql();
    ensure_schema(&sql)?;
    let marker: Vec<MarkerSqlRow> = sql
        .exec("SELECT version FROM schema_marker LIMIT 1", None)?
        .to_array()?;
    if marker.is_empty() {
        let legacy_version: Option<u64> = storage.get("SCHEMA_VERSION").await?;
        let has_gc_state = storage
            .get::<serde_json::Value>("gc_state")
            .await?
            .is_some();
        match migration_decision(legacy_version, has_gc_state) {
            MigrationDecision::V2 => return migrate_v2(state).await,
            MigrationDecision::Unknown => return Err(err("unknown account DO schema version")),
            MigrationDecision::Fresh => {
                return Ok(GatewayState::from_hydration(GatewayHydration {
                    quota_bytes: 10 << 30,
                    ..Default::default()
                }))
            }
        }
    }
    if marker[0].version == V3_SCHEMA {
        migrate_v3_schema(&sql)?;
    } else if marker[0].version != V4_SCHEMA {
        return Err(err("account DO schema version mismatch"));
    }
    ensure_registry_closure_index(&sql)?;
    let rows: Vec<RegisterSqlRow> = sql
        .exec("SELECT payload FROM registers WHERE id=1", None)?
        .to_array()?;
    let register: RegisterState = decode(
        rows.first()
            .ok_or_else(|| err("v4 registers row is missing"))?
            .payload
            .as_slice(),
    )?;
    if register.retention_n > 8 {
        return Err(err("retention window is outside the supported range"));
    }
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
        session_claim_seq_hi: register
            .session_claim_seq_hi
            .into_iter()
            .map(|(key, value)| Ok((id(key, "session claim watermark")?, value)))
            .collect::<Result<_>>()?,
        handle_signing_key: register.handle_signing_key,
        handle_key_generation: register.handle_key_generation,
        authorization_seq_hi: register.authorization_seq_hi,
        session_protection_generation: register.session_protection_generation,
        session_index_incomplete: register.session_index_incomplete,
        session_roots_attested: register
            .session_roots_attested
            .into_iter()
            .map(|(pseudonym, live_refs)| {
                Ok((
                    id(pseudonym, "roots attesting device pseudonym")?,
                    live_refs
                        .into_iter()
                        .map(|session_ref| id(session_ref, "attested live session reference"))
                        .collect::<Result<_>>()?,
                ))
            })
            .collect::<Result<_>>()?,
        session_roots_attest_info: register
            .session_roots_attest_info
            .into_iter()
            .map(|(pseudonym, info)| Ok((id(pseudonym, "roots attest summary pseudonym")?, info)))
            .collect::<Result<_>>()?,
        unresolved_authorizations: register
            .unresolved_authorizations
            .into_iter()
            .map(|(signer, op_class, seq)| {
                Ok((
                    (id(signer, "unresolved authorization signer")?, op_class),
                    seq,
                ))
            })
            .collect::<Result<_>>()?,
        issued_tokens: register.issued_tokens,
        retention_n: register.retention_n,
        retention_migration_pending: register.retention_migration_pending,
        migration_pending_devices: register
            .migration_pending_devices
            .into_iter()
            .map(|device| id(device, "pending migration device"))
            .collect::<Result<_>>()?,
        migration_registration_frontiers: register
            .migration_registration_frontiers
            .into_iter()
            .map(|(device, manifest)| {
                Ok((
                    id(device, "migration tail device")?,
                    id(manifest, "migration tail manifest")?,
                ))
            })
            .collect::<Result<_>>()?,
        retention_registry_generation: register
            .retention_registry_generation
            .into_iter()
            .map(|(device, generation)| Ok((id(device, "registry generation device")?, generation)))
            .collect::<Result<_>>()?,
        last_retire_executed_at_ms: register
            .last_retire_executed_at_ms
            .into_iter()
            .map(|(device, timestamp)| Ok((id(device, "retire progress device")?, timestamp)))
            .collect::<Result<_>>()?,
        registry_incomplete: register
            .registry_incomplete
            .into_iter()
            .map(|device| id(device, "incomplete registry device"))
            .collect::<Result<_>>()?,
        ..Default::default()
    };
    // Narrow DeviceAuth commits its monotonic clock and capped receipts without
    // rewriting the large registers JSON. A later full hydrate overlays those
    // two fields while requiring the static fence projection to agree exactly.
    if let Some(mint_state) = read_mint_state(&sql)? {
        if mint_state.account_generation != view.account_generation
            || mint_state.purging != view.purging
            || mint_state.reseed_inventory_pending != view.reseed_inventory_pending
        {
            return Err(err("mint fence projection disagrees with registers"));
        }
        view.last_do_ms = view.last_do_ms.max(mint_state.last_do_ms);
        view.issued_tokens = mint_state.issued_tokens;
    }
    let object_rows: Vec<ObjectSqlRow> = sql
        .exec("SELECT object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding FROM objects", None)?
        .to_array()?;
    view.objects.clear();
    view.upload_bindings.clear();
    for row in object_rows {
        let (key, object, binding) = object_from_sql_row(row)?;
        view.objects.insert(key, object);
        if let Some(binding) = binding {
            view.upload_bindings.insert(key, binding);
        }
    }
    let retired: Vec<IdSqlRow> = sql
        .exec("SELECT object_id FROM retired_ids", None)?
        .to_array()?;
    view.retired_ids.clear();
    for row in retired {
        view.retired_ids.insert(id(row.object_id, "retired id")?);
    }
    let chain: Vec<ChainSqlRow> = sql
        .exec(
            "SELECT seq,wire,committed_at_ms FROM control_chain ORDER BY seq",
            None,
        )?
        .to_array()?;
    view.chain.clear();
    view.chain_committed_at.clear();
    for row in chain {
        let seq = u64be(&row.seq)?;
        view.chain.push(row.wire);
        if let Some(at) = row.committed_at_ms {
            view.chain_committed_at.insert(seq, u64be(&at)?);
        }
    }
    let nonces: Vec<NonceSqlRow> = sql
        .exec("SELECT nonce,expires_at_ms FROM nonces", None)?
        .to_array()?;
    view.nonces.clear();
    for row in nonces {
        view.nonces
            .insert(id(row.nonce, "nonce")?, u64be(&row.expires_at_ms)?);
    }
    let heads: Vec<HeadSqlRow> = sql
        .exec("SELECT device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete FROM heads", None)?
        .to_array()?;
    view.heads.clear();
    view.closure_incomplete.clear();
    for row in heads {
        let key = id(row.device_pseudonym, "head")?;
        view.heads.insert(
            key,
            (
                id(row.object_id, "head object")?,
                id(row.commit_hash, "head hash")?,
                u32_sql(row.key_epoch, "head epoch")?,
                u8_sql(row.encoding_id, "head encoding")?,
            ),
        );
        if row.closure_complete == 0 {
            view.closure_incomplete.insert(key);
        }
    }
    let closures: Vec<ClosureSqlRow> = sql
        .exec("SELECT device_pseudonym,object_id FROM head_closures", None)?
        .to_array()?;
    view.head_closures.clear();
    for row in closures {
        view.head_closures
            .entry(id(row.device_pseudonym, "closure device")?)
            .or_default()
            .insert(id(row.object_id, "closure object")?);
    }
    let reservations: Vec<ReservationSqlRow> = sql
        .exec("SELECT pub_id,attempt,intent_digest,reserved_bytes,state,expires_at_ms FROM reservations", None)?
        .to_array()?;
    view.reservations.clear();
    for row in reservations {
        let pub_id = id(row.pub_id, "reservation")?;
        let attempt = u32_sql(row.attempt, "reservation attempt")?;
        view.reservations.insert(
            (pub_id, attempt),
            ReservationRow {
                pub_id,
                attempt,
                intent_digest: id(row.intent_digest, "reservation digest")?,
                bytes: u64be(&row.reserved_bytes)?,
                pins: Vec::new(),
                upload_ids: Vec::new(),
                state: u8_sql(row.state, "reservation state")?,
                expires_do_ms: u64be(&row.expires_at_ms)?,
            },
        );
    }
    let pin_rows: Vec<ReservationChildSqlRow> = sql.exec("SELECT pub_id,attempt,ordinal,object_id FROM reservation_pins ORDER BY pub_id,attempt,ordinal", None)?.to_array()?;
    for child in pin_rows {
        if let Some(row) = view.reservations.get_mut(&(
            id(child.pub_id, "reservation")?,
            u32_sql(child.attempt, "reservation attempt")?,
        )) {
            row.pins.push(id(child.object_id, "reservation pin")?);
        }
    }
    let upload_rows: Vec<ReservationChildSqlRow> = sql.exec("SELECT pub_id,attempt,ordinal,object_id FROM reservation_uploads ORDER BY pub_id,attempt,ordinal", None)?.to_array()?;
    for child in upload_rows {
        if let Some(row) = view.reservations.get_mut(&(
            id(child.pub_id, "reservation")?,
            u32_sql(child.attempt, "reservation attempt")?,
        )) {
            row.upload_ids
                .push(id(child.object_id, "reservation upload")?);
        }
    }
    let queues: Vec<QueueSqlRow> = sql
        .exec("SELECT object_id,token,object_type,wire_b3,account_generation,wire_bytes FROM pending_r2_delete", None)?
        .to_array()?;
    view.pending_r2_delete.clear();
    for row in queues {
        view.pending_r2_delete.insert(
            id(row.object_id, "delete queue")?,
            DeleteQueueEntry {
                account_generation: u32_sql(row.account_generation, "delete generation")?,
                delete_token: id(row.token, "delete token")?,
                object_type: u8_sql(row.object_type, "delete object type")?,
                bytes: u64be(&row.wire_bytes)?,
                wire_b3: id(row.wire_b3, "delete digest")?,
            },
        );
    }
    let pins: Vec<RestorePinSqlRow> = sql
        .exec(
            "SELECT pin_id,object_id,expires_at_ms FROM restore_pins",
            None,
        )?
        .to_array()?;
    view.restore_pins.clear();
    for row in pins {
        let pin = id(row.pin_id, "restore pin")?;
        let key = id(row.object_id, "restore object")?;
        let expires = u64be(&row.expires_at_ms)?;
        view.restore_pins
            .entry(pin)
            .or_insert(RestorePinRow {
                object_ids: Default::default(),
                expires_do_ms: expires,
            })
            .object_ids
            .insert(key);
    }
    let intents: Vec<IntentSqlRow> = sql.exec("SELECT device_id,intent_seq,object_id,kind FROM journal_intents ORDER BY device_id,intent_seq", None)?.to_array()?;
    view.journal_intents.clear();
    for row in intents {
        view.journal_intents
            .entry(id(row.device_id, "intent device")?)
            .or_default()
            .push((
                u64be(&row.intent_seq)?,
                id(row.object_id, "intent object")?,
                u8_sql(row.kind, "intent kind")?,
            ));
    }
    let unconfirmed: Vec<DeviceSqlRow> = sql
        .exec("SELECT device_pseudonym FROM reseed_unconfirmed", None)?
        .to_array()?;
    view.reseed_unconfirmed = if unconfirmed.is_empty() {
        None
    } else {
        Some(
            unconfirmed
                .into_iter()
                .map(|row| id(row.device_pseudonym, "reseed device"))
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
    for row in plans {
        view.applied_plans.insert(
            id(row.plan_digest, "plan digest")?,
            AppliedPlan {
                phase: u8_sql(row.phase, "plan phase")?,
                chain_seq: u64be(&row.chain_seq)?,
                affected_count: u32_sql(row.affected_count, "plan count")?,
                applied_at_ms: u64be(&row.applied_at_ms)?,
            },
        );
    }
    let sessions: Vec<SessionIndexSqlRow> = sql
        .exec("SELECT session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq FROM session_index", None)?
        .to_array()?;
    for row in sessions {
        let session_ref = id(row.session_ref, "session reference")?;
        let state = u8_sql(row.state, "session state")?;
        if state > 1 {
            return Err(err("invalid session index state"));
        }
        let terminal_root = row
            .terminal_root
            .map(|root| {
                if root.len() != 48 {
                    Err(err("invalid terminal session root"))
                } else {
                    Ok(root)
                }
            })
            .transpose()?;
        view.session_index.insert(
            session_ref,
            SessionIndexRow {
                session_ref,
                registered_at_generation: u32_sql(
                    row.registered_at_generation,
                    "session generation",
                )?,
                state,
                terminal_root,
                last_settled_token_seq: u64be(&row.last_settled_token_seq)?,
            },
        );
    }
    let tails: Vec<SessionTailSqlRow> = sql
        .exec(
            "SELECT object_id,session_ref,claim_seq,upload,protection FROM session_tail_ledger",
            None,
        )?
        .to_array()?;
    view.session_claim_seq_hi.clear();
    for row in tails {
        let object_id = id(row.object_id, "session tail object")?;
        let session_ref = id(row.session_ref, "session tail session")?;
        let claim_seq = u64be(&row.claim_seq)?;
        view.session_claim_seq_hi
            .entry(session_ref)
            .and_modify(|high| *high = (*high).max(claim_seq))
            .or_insert(claim_seq);
        view.session_tail_ledger.insert(
            object_id,
            SessionTailLedgerRow {
                object_id,
                session_ref,
                claim_seq,
                upload: u8_sql(row.upload, "session upload state")?,
                protection: u8_sql(row.protection, "session protection state")?,
            },
        );
    }
    let pending: Vec<SessionReseedSqlRow> = sql
        .exec("SELECT session_ref FROM session_reseed_unacked", None)?
        .to_array()?;
    view.session_reseed_unacked = pending
        .into_iter()
        .map(|row| id(row.session_ref, "pending session reference"))
        .collect::<Result<_>>()?;
    let recovery: Vec<SessionRecoverySqlRow> = sql
        .exec("SELECT session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq FROM session_recovery_records ORDER BY ordinal", None)?
        .to_array()?;
    for row in recovery {
        view.session_recovery_records.push(SessionIndexRow {
            session_ref: id(row.session_ref, "recovery session reference")?,
            registered_at_generation: u32_sql(row.registered_at_generation, "recovery generation")?,
            state: u8_sql(row.state, "recovery session state")?,
            terminal_root: row.terminal_root,
            last_settled_token_seq: u64be(&row.last_settled_token_seq)?,
        });
    }
    let registry_rows: Vec<GenerationRegistrySqlRow> = sql
        .exec("SELECT device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion FROM generation_registry ORDER BY device_pseudonym,rank", None)?
        .to_array()?;
    view.generation_registry.clear();
    for row in registry_rows {
        let device = id(row.device_pseudonym, "generation registry device")?;
        let rank = u64be(&row.rank)?;
        let state = match row.state {
            0 => EntryState::ActiveRetained,
            1 => EntryState::RetirementEligible,
            2 => EntryState::Quarantined,
            3 => EntryState::DeletePending,
            4 => EntryState::RetiredMetadata,
            _ => return Err(err("unknown generation registry lifecycle")),
        };
        let entry = GenerationEntry {
            device,
            rank,
            manifest_id: id(row.manifest_id, "generation manifest")?,
            parent_manifest: id(row.parent_manifest, "generation parent manifest")?,
            closure: decode(&row.closure)?,
            closure_bytes: u64be(&row.closure_bytes)?,
            state,
            registered_at_ms: u64be(&row.registered_at_ms)?,
            quarantined_at_ms: row.quarantined_at_ms.as_deref().map(u64be).transpose()?,
            q_plan_digest: row
                .q_plan_digest
                .map(|digest| id(digest, "generation Q digest"))
                .transpose()?,
            delete_completion: row
                .delete_completion
                .map(|count| u32_sql(count, "generation delete completion"))
                .transpose()?,
        };
        view.generation_registry.insert((device, rank), entry);
    }
    let attribution_rows: Vec<DeleteAttributionSqlRow> = sql
        .exec(
            "SELECT object_id,device_pseudonym,rank FROM delete_attribution",
            None,
        )?
        .to_array()?;
    view.delete_attribution.clear();
    for row in attribution_rows {
        view.delete_attribution.insert(
            id(row.object_id, "delete attribution object")?,
            (
                id(row.device_pseudonym, "delete attribution device")?,
                u64be(&row.rank)?,
            ),
        );
    }
    let receipt_rows: Vec<RetireReceiptSqlRow> = sql
        .exec(
            "SELECT plan_digest,phase,candidate_count,recorded_at_ms FROM retire_receipts",
            None,
        )?
        .to_array()?;
    view.retire_receipts.clear();
    for row in receipt_rows {
        view.retire_receipts.insert(
            id(row.plan_digest, "retirement receipt digest")?,
            RetireReceipt {
                phase: u8_sql(row.phase, "retirement receipt phase")?,
                candidate_count: u32_sql(row.candidate_count, "retirement receipt count")?,
                recorded_at_ms: u64be(&row.recorded_at_ms)?,
            },
        );
    }
    let rank_rows: Vec<RankHiSqlRow> = sql
        .exec("SELECT device_pseudonym,rank_hi FROM rank_hi", None)?
        .to_array()?;
    view.rank_hi.clear();
    for row in rank_rows {
        view.rank_hi.insert(
            id(row.device_pseudonym, "rank high-water device")?,
            u64be(&row.rank_hi)?,
        );
    }
    // A DeletePending entry is safe to serve only when its durable
    // attribution is complete. Reseed cannot infer ownership from R2 bytes;
    // mark the affected device incomplete instead of guessing and widening
    // either deletion or generic-GC authority.
    let pending_registry: Vec<([u8; 16], u64, u32)> = view
        .generation_registry
        .values()
        .filter_map(|entry| {
            (entry.state == EntryState::DeletePending).then_some((
                entry.device,
                entry.rank,
                entry.delete_completion?,
            ))
        })
        .collect();
    for (device, rank, completion) in pending_registry {
        let attributed = view
            .delete_attribution
            .values()
            .filter(|(owner, owner_rank)| *owner == device && *owner_rank == rank)
            .count() as u32;
        if attributed != completion {
            view.registry_incomplete.insert(device);
        }
    }
    add_load_rows(
        view.objects.len()
            + view.retired_ids.len()
            + view.chain.len()
            + view.nonces.len()
            + view.heads.len()
            + view
                .head_closures
                .values()
                .map(|rows| rows.len())
                .sum::<usize>()
            + view.reservations.len()
            + view.pending_r2_delete.len()
            + view.restore_pins.len()
            + view.journal_intents.values().map(Vec::len).sum::<usize>()
            + view.applied_plans.len()
            + view.session_index.len()
            + view.session_tail_ledger.len()
            + view.session_reseed_unacked.len()
            + view.session_recovery_records.len()
            + view.generation_registry.len()
            + view.delete_attribution.len()
            + view.retire_receipts.len()
            + view.rank_hi.len(),
    );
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
    let coverage: BTreeMap<String, u64> = stored.chain_committed_at;
    for seq in 0..chain_len {
        if let Some(at) = migrated_commitment(&coverage, seq) {
            view.chain_committed_at.insert(seq, at);
        }
    }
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
    // v2 has no applied-plan receipts and no reliable closure rows. Every
    // migrated head is closure-incomplete by design; GC stays frozen until
    // each device republishes its closure through head CAS.
    view.closure_incomplete.extend(view.heads.keys().copied());
    let migrated = GatewayState::from_hydration(view);
    let mut gateway = Gateway::load(migrated.clone())
        .map_err(|e| err(format!("v2 state failed validation: {e:?}")))?;
    persist(state, &mut gateway).await?;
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

pub async fn persist(state: &State, gateway: &mut Gateway) -> Result<()> {
    persist_with_meter(state, gateway, MeterDelta::default(), None).await
}

/// Persist a gateway drain and its measurement in one DO storage transaction.
/// `account_id` is optional because a fresh account has no genesis record yet.
pub async fn persist_with_meter(
    state: &State,
    gateway: &mut Gateway,
    mut meter: MeterDelta,
    now_ms: Option<i64>,
) -> Result<()> {
    let sql = state.storage().sql();
    let marker: Vec<MarkerSqlRow> = sql
        .exec("SELECT version FROM schema_marker LIMIT 1", None)?
        .to_array()?;
    // Capture the verified, chain-derived roster before draining the Gateway.
    // SQL stores it only as a head-bound cache for the narrow mint path.
    let roster_projection = gateway.roster_projection();
    // The schema marker decides whether persistence needs every table row.
    // Decide it before preparing the drain so ordinary mutations copy only
    // their dirty rows, while a missing marker still receives the full reset.
    let prepared = if marker.is_empty() {
        gateway.prepared_full_drain()
    } else {
        gateway.prepared_drain()
    };
    if !prepared.audit_ran {
        return Err(err("gateway drain audit did not run"));
    }
    let view = prepared.snapshot;
    let chain_start = prepared.chain_start;
    let mut dirty = prepared.dirty;
    // A non-empty marker proves the durable schema already exists; persist_rows
    // uses this to skip the redundant DDL batch on warm (delta) persists.
    let schema_present = !marker.is_empty();
    if marker.is_empty() {
        dirty.bulk_reset = true;
    }
    // Generate the delta plan once and share it between the row meter and the
    // write below: the meter counts plan.len() here, and the storage transaction
    // iterates this same Vec in persist_delta_rows. Building the plan there as
    // well would enumerate the whole dirty set a second time for an identical plan.
    let plan = generate_delta_plan(&view, &dirty, chain_start);
    meter.do_sql_rows_written = meter.do_sql_rows_written.saturating_add(plan.len() as u64);
    meter.add_gateway(dirty.usage);
    let now_ms = now_ms.unwrap_or(view.last_do_ms as i64);
    let prior = match load_meter_register(&sql) {
        Ok(prior) => prior,
        Err(error) => {
            console_error!("usage register load skipped: {error}");
            (StorageFoldState::default(), 0)
        }
    };
    let mut fold = prior.0;
    let account_id = genesis_account_id(&view);
    let mut facts = Vec::new();
    if let Some(account_id) = account_id {
        for folded in metering::fold_storage(&mut fold, view.used_bytes, now_ms) {
            facts.push(metering::fact_for(
                account_id,
                UsageResource::R2StorageByteHours,
                folded.quantity,
                folded.period_start_ms,
                now_ms,
                UsageFactKind::Emission,
                None,
                folded.reason,
            ));
        }
        facts.extend(counted_facts(account_id, meter, now_ms));
    }
    let register = register_state(&view, fold, prior.1);
    let register_payload = encode(&register)?;
    let result = state
        .storage()
        .transaction(move |_txn| async move {
            persist_rows(
                &sql,
                &view,
                &dirty,
                chain_start,
                &register_payload,
                &facts,
                schema_present,
                &plan,
                roster_projection.as_ref(),
            )
        })
        .await;
    match result {
        Ok(()) => {
            gateway.drain_committed();
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn register_state(
    view: &GatewayHydration,
    usage_fold: StorageFoldState,
    usage_emitted_watermark: u64,
) -> RegisterState {
    RegisterState {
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
        session_claim_seq_hi: view
            .session_claim_seq_hi
            .iter()
            .map(|(key, value)| (key.to_vec(), *value))
            .collect(),
        handle_signing_key: view.handle_signing_key,
        handle_key_generation: view.handle_key_generation,
        authorization_seq_hi: view.authorization_seq_hi,
        session_protection_generation: view.session_protection_generation,
        session_index_incomplete: view.session_index_incomplete,
        session_roots_attested: view
            .session_roots_attested
            .iter()
            .map(|(pseudonym, live_refs)| {
                (
                    pseudonym.to_vec(),
                    live_refs
                        .iter()
                        .map(|session_ref| session_ref.to_vec())
                        .collect(),
                )
            })
            .collect(),
        session_roots_attest_info: view
            .session_roots_attest_info
            .iter()
            .map(|(pseudonym, info)| (pseudonym.to_vec(), info.clone()))
            .collect(),
        unresolved_authorizations: view
            .unresolved_authorizations
            .iter()
            .map(|((signer, op_class), seq)| (signer.to_vec(), *op_class, *seq))
            .collect(),
        issued_tokens: view.issued_tokens.clone(),
        usage_emitted_watermark,
        usage_fold,
        retention_n: view.retention_n,
        retention_migration_pending: view.retention_migration_pending,
        migration_pending_devices: view
            .migration_pending_devices
            .iter()
            .map(|device| device.to_vec())
            .collect(),
        migration_registration_frontiers: view
            .migration_registration_frontiers
            .iter()
            .map(|(device, manifest)| (device.to_vec(), manifest.to_vec()))
            .collect(),
        retention_registry_generation: view
            .retention_registry_generation
            .iter()
            .map(|(device, generation)| (device.to_vec(), *generation))
            .collect(),
        last_retire_executed_at_ms: view
            .last_retire_executed_at_ms
            .iter()
            .map(|(device, timestamp)| (device.to_vec(), *timestamp))
            .collect(),
        registry_incomplete: view
            .registry_incomplete
            .iter()
            .map(|device| device.to_vec())
            .collect(),
    }
}

fn entry_state_sql(state: EntryState) -> i64 {
    match state {
        EntryState::ActiveRetained => 0,
        EntryState::RetirementEligible => 1,
        EntryState::Quarantined => 2,
        EntryState::DeletePending => 3,
        EntryState::RetiredMetadata => 4,
    }
}

fn emit_generation_registry_entry(
    sql: &SqlStorage,
    view: &GatewayHydration,
    device: [u8; 16],
    rank: u64,
) -> Result<()> {
    let key_args = vec![device.to_vec().into(), be(rank).into()];
    if let Some(entry) = view.generation_registry.get(&(device, rank)) {
        let closure = encode(&entry.closure)?;
        let closure_unchanged = row_exists(
            sql,
            "SELECT EXISTS(SELECT 1 FROM generation_registry WHERE device_pseudonym=?1 AND rank=?2 AND closure=?3) AS present",
            vec![
                device.to_vec().into(),
                be(rank).into(),
                closure.clone().into(),
            ],
        )?;
        if !closure_unchanged {
            exec(
                sql,
                "DELETE FROM generation_registry_closures WHERE device_pseudonym=?1 AND rank=?2",
                key_args.clone(),
            )?;
        }
        exec(sql, "INSERT OR REPLACE INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?,?,?,?,?,?,?,?,?,?,?)", vec![
            device.to_vec().into(), be(rank).into(), entry.manifest_id.to_vec().into(),
            entry.parent_manifest.to_vec().into(), closure.into(),
            be(entry.closure_bytes).into(), entry_state_sql(entry.state).into(),
            be(entry.registered_at_ms).into(), entry.quarantined_at_ms.map(be).into(),
            entry.q_plan_digest.map(|digest| digest.to_vec()).into(),
            entry.delete_completion.map(|count| count as i64).into(),
        ])?;
        if !closure_unchanged {
            backfill_registry_closures(sql, Some((device, rank)))?;
        }
    } else {
        exec(
            sql,
            "DELETE FROM generation_registry_closures WHERE device_pseudonym=?1 AND rank=?2",
            key_args.clone(),
        )?;
        exec(
            sql,
            "DELETE FROM generation_registry WHERE device_pseudonym=?1 AND rank=?2",
            key_args,
        )?;
    }
    Ok(())
}

fn genesis_account_id(view: &GatewayHydration) -> Option<[u8; 16]> {
    view.chain.first().and_then(|wire| {
        engram_core::control::record_from_bytes(wire).and_then(|record| match record.body {
            engram_core::control::RecordBody::Genesis { account_id, .. } => Some(account_id),
            _ => None,
        })
    })
}

fn load_meter_register(sql: &SqlStorage) -> Result<(StorageFoldState, u64)> {
    let rows: Vec<RegisterSqlRow> = sql
        .exec("SELECT payload FROM registers WHERE id=1", None)?
        .to_array()?;
    let Some(row) = rows.first() else {
        return Ok((StorageFoldState::default(), 0));
    };
    let register: RegisterState = decode(&row.payload)?;
    Ok((register.usage_fold, register.usage_emitted_watermark))
}

fn counted_facts(account_id: [u8; 16], meter: MeterDelta, now_ms: i64) -> Vec<UsageFactRow> {
    meter
        .values()
        .into_iter()
        .filter(|(_, quantity)| *quantity != 0)
        .map(|(resource, quantity)| {
            metering::fact_for(
                account_id,
                resource,
                quantity.to_string(),
                now_ms.div_euclid(metering::HOUR_MS) * metering::HOUR_MS,
                now_ms,
                UsageFactKind::Emission,
                None,
                None,
            )
        })
        .collect()
}

/// Record metering for a read-only request without changing gateway state.
/// Read-only routes use this to persist counters and apply deferred storage
/// updates without creating a separate in-memory gateway state.
pub async fn record_metering(
    state: &State,
    account_id: [u8; 16],
    meter: MeterDelta,
    now_ms: i64,
) -> Result<()> {
    let sql = state.storage().sql();
    // Fast path: a durable schema_marker at the current version proves the
    // schema exists, so the full DDL batch is redundant. Read the marker first,
    // tolerating a missing table on a fresh DO (a standalone /meter request can
    // precede any load) by treating an unreadable marker as absent and falling
    // back to the DDL — preserving the original fail-open behavior. ensure_schema
    // then runs only when the schema is not known to be present.
    let marker: Vec<MarkerSqlRow> = sql
        .exec("SELECT version FROM schema_marker LIMIT 1", None)
        .and_then(|cursor| cursor.to_array())
        .unwrap_or_default();
    let schema_present = marker
        .first()
        .is_some_and(|marker| marker.version == V4_SCHEMA);
    if schema_ddl_required(schema_present, false) {
        if let Err(error) = ensure_schema(&sql) {
            console_error!("usage schema unavailable: {error}");
            return Ok(());
        }
    }
    if marker
        .first()
        .is_some_and(|marker| marker.version == V3_SCHEMA)
    {
        if let Err(error) = migrate_v3_schema(&sql) {
            console_error!("usage schema migration skipped: {error}");
            return Ok(());
        }
    }
    let rows: Vec<RegisterSqlRow> = sql
        .exec("SELECT payload FROM registers WHERE id=1", None)?
        .to_array()?;
    let Some(row) = rows.first() else {
        return Ok(());
    };
    let mut register: RegisterState = match decode(&row.payload) {
        Ok(register) => register,
        Err(error) => {
            console_error!("usage register decode skipped: {error}");
            return Ok(());
        }
    };
    let mut fold = register.usage_fold.clone();
    let mut facts = Vec::new();
    for folded in metering::fold_storage(&mut fold, register.used_bytes, now_ms) {
        facts.push(metering::fact_for(
            account_id,
            UsageResource::R2StorageByteHours,
            folded.quantity,
            folded.period_start_ms,
            now_ms,
            UsageFactKind::Emission,
            None,
            folded.reason,
        ));
    }
    facts.extend(counted_facts(account_id, meter, now_ms));
    register.usage_fold = fold;
    let register_payload = match encode(&register) {
        Ok(payload) => payload,
        Err(error) => {
            console_error!("usage register encoding skipped: {error}");
            return Ok(());
        }
    };
    let result = state
        .storage()
        .transaction(move |_txn| async move {
            exec(
                &sql,
                "INSERT OR REPLACE INTO registers(id,payload) VALUES(1,?)",
                vec![register_payload.into()],
            )?;
            write_usage_facts_fail_open(&sql, &facts);
            Ok(())
        })
        .await;
    if let Err(error) = result {
        console_error!("usage-only transaction skipped: {error}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn persist_rows(
    sql: &SqlStorage,
    view: &GatewayHydration,
    dirty: &engram_core::cloud::gateway::DirtySet,
    chain_start: Option<u64>,
    register_payload: &[u8],
    facts: &[UsageFactRow],
    schema_present: bool,
    plan: &[DeltaOp],
    roster_projection: Option<&RosterState>,
) -> Result<()> {
    // The durable schema_marker proves the schema exists, so the full DDL batch
    // runs only when it is absent (fresh account) or a full reset is forced; a
    // warm delta persist skips it entirely (see schema_ddl_required).
    let mode = persist_mode(schema_present, dirty.bulk_reset);
    if mode == PersistMode::Full {
        ensure_schema(sql)?;
        persist_full_rows(sql, view, register_payload, roster_projection)?;
    } else {
        persist_delta_rows(
            sql,
            view,
            chain_start,
            register_payload,
            plan,
            roster_projection,
        )?;
    }
    if let Some(version) = schema_marker_version_to_write(mode) {
        exec(
            sql,
            "INSERT OR REPLACE INTO schema_marker(version) VALUES(?)",
            vec![version.into()],
        )?;
    }
    write_usage_facts_fail_open(sql, facts);
    Ok(())
}

fn persist_full_rows(
    sql: &SqlStorage,
    view: &GatewayHydration,
    register_payload: &[u8],
    roster_projection: Option<&RosterState>,
) -> Result<()> {
    // The caller (persist_rows) already ran the DDL batch when it was required;
    // this full reset only rewrites every table row.
    for table in [
        "registers",
        "objects",
        "retired_ids",
        "control_chain",
        "nonces",
        "mint_state",
        "mint_roster_devices",
        "mint_roster_meta",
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
        "session_index",
        "session_tail_ledger",
        "session_reseed_unacked",
        "session_recovery_records",
        "generation_registry_closures",
        "generation_registry_closure_index_state",
        "generation_registry_closure_blob_state",
        "generation_registry",
        "delete_attribution",
        "retire_receipts",
        "rank_hi",
    ] {
        exec(sql, &format!("DELETE FROM {table}"), vec![])?;
    }
    exec(
        sql,
        "INSERT INTO registers(id,payload) VALUES(1,?)",
        vec![register_payload.to_vec().into()],
    )?;
    write_mint_state(
        sql,
        &MintState {
            account_generation: view.account_generation,
            last_do_ms: view.last_do_ms,
            purging: view.purging,
            reseed_inventory_pending: view.reseed_inventory_pending,
            issued_tokens: view.issued_tokens.clone(),
        },
    )?;
    emit_roster_projection(sql, roster_projection)?;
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
        exec(sql,"INSERT OR REPLACE INTO objects(object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding) VALUES(?,?,?,?,?,?,?,?,?,?)",vec![key.to_vec().into(),(row.object_type as i64).into(),(state as i64).into(),be(row.bytes).into(),row.wire_b3.to_vec().into(),be(row.upload_seq).into(),(row.pin_count as i64).into(),q_at.into(),q_digest.into(),view.upload_bindings.get(key).map(encode).transpose()?.into()])?;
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
        exec(sql,"INSERT OR REPLACE INTO heads(device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete) VALUES(?,?,?,?,?,?)",vec![key.to_vec().into(),head.0.to_vec().into(),head.1.to_vec().into(),(head.2 as i64).into(),(head.3 as i64).into(),(!view.closure_incomplete.contains(key) as i64).into()])?;
    }
    for ((pub_id, attempt), row) in &view.reservations {
        exec(sql,"INSERT OR REPLACE INTO reservations(pub_id,attempt,intent_digest,reserved_bytes,state,expires_at_ms) VALUES(?,?,?,?,?,?)",vec![pub_id.to_vec().into(),(*attempt as i64).into(),row.intent_digest.to_vec().into(),be(row.bytes).into(),(row.state as i64).into(),be(row.expires_do_ms).into()])?;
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
        exec(sql,"INSERT OR REPLACE INTO pending_r2_delete(object_id,token,object_type,wire_b3,account_generation,wire_bytes) VALUES(?,?,?,?,?,?)",vec![key.to_vec().into(),row.delete_token.to_vec().into(),(row.object_type as i64).into(),row.wire_b3.to_vec().into(),(row.account_generation as i64).into(),be(row.bytes).into()])?;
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
    for (session_ref, row) in &view.session_index {
        exec(sql, "INSERT INTO session_index(session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq) VALUES(?,?,?,?,?)", vec![session_ref.to_vec().into(), (row.registered_at_generation as i64).into(), (row.state as i64).into(), row.terminal_root.clone().into(), be(row.last_settled_token_seq).into()])?;
    }
    for (object_id, row) in &view.session_tail_ledger {
        exec(sql, "INSERT INTO session_tail_ledger(object_id,session_ref,claim_seq,upload,protection) VALUES(?,?,?,?,?)", vec![object_id.to_vec().into(), row.session_ref.to_vec().into(), be(row.claim_seq).into(), (row.upload as i64).into(), (row.protection as i64).into()])?;
    }
    for session_ref in &view.session_reseed_unacked {
        exec(
            sql,
            "INSERT INTO session_reseed_unacked(session_ref) VALUES(?)",
            vec![session_ref.to_vec().into()],
        )?;
    }
    for (ordinal, row) in view.session_recovery_records.iter().enumerate() {
        exec(sql, "INSERT INTO session_recovery_records(ordinal,session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq) VALUES(?,?,?,?,?,?)", vec![(ordinal as i64).into(), row.session_ref.to_vec().into(), (row.registered_at_generation as i64).into(), (row.state as i64).into(), row.terminal_root.clone().into(), be(row.last_settled_token_seq).into()])?;
    }
    for ((device, rank), entry) in &view.generation_registry {
        exec(sql, "INSERT INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?,?,?,?,?,?,?,?,?,?,?)", vec![
            device.to_vec().into(), be(*rank).into(), entry.manifest_id.to_vec().into(),
            entry.parent_manifest.to_vec().into(), encode(&entry.closure)?.into(),
            be(entry.closure_bytes).into(), entry_state_sql(entry.state).into(),
            be(entry.registered_at_ms).into(), entry.quarantined_at_ms.map(be).into(),
            entry.q_plan_digest.map(|digest| digest.to_vec()).into(),
            entry.delete_completion.map(|count| count as i64).into(),
        ])?;
    }
    ensure_registry_closure_index(sql)?;
    for (object_id, (device, rank)) in &view.delete_attribution {
        exec(
            sql,
            "INSERT INTO delete_attribution(object_id,device_pseudonym,rank) VALUES(?,?,?)",
            vec![
                object_id.to_vec().into(),
                device.to_vec().into(),
                be(*rank).into(),
            ],
        )?;
    }
    for (digest, receipt) in &view.retire_receipts {
        exec(sql, "INSERT INTO retire_receipts(plan_digest,phase,candidate_count,recorded_at_ms) VALUES(?,?,?,?)", vec![digest.to_vec().into(), (receipt.phase as i64).into(), (receipt.candidate_count as i64).into(), be(receipt.recorded_at_ms).into()])?;
    }
    for (device, rank) in &view.rank_hi {
        exec(
            sql,
            "INSERT INTO rank_hi(device_pseudonym,rank_hi) VALUES(?,?)",
            vec![device.to_vec().into(), be(*rank).into()],
        )?;
    }
    Ok(())
}

fn emit_object(sql: &SqlStorage, view: &GatewayHydration, key: &[u8; 16]) -> Result<()> {
    if let Some(row) = view.objects.get(key) {
        let (state, q_at, q_digest) = match row.state {
            ObjectState::UploadPending => (0, None, None),
            ObjectState::Live => (1, None, None),
            ObjectState::Quarantined {
                plan_digest,
                quarantined_at_ms,
            } => (2, Some(be(quarantined_at_ms)), Some(plan_digest.to_vec())),
            ObjectState::DeletePending => (3, None, None),
        };
        exec(sql, "INSERT OR REPLACE INTO objects(object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding) VALUES(?,?,?,?,?,?,?,?,?,?)", vec![key.to_vec().into(), (row.object_type as i64).into(), (state as i64).into(), be(row.bytes).into(), row.wire_b3.to_vec().into(), be(row.upload_seq).into(), (row.pin_count as i64).into(), q_at.into(), q_digest.into(), view.upload_bindings.get(key).map(encode).transpose()?.into()])
    } else {
        exec(
            sql,
            "DELETE FROM objects WHERE object_id=?",
            vec![key.to_vec().into()],
        )
    }
}

fn emit_head(sql: &SqlStorage, view: &GatewayHydration, key: &[u8; 16]) -> Result<()> {
    // Keep unchanged closure rows in place. This makes head publication a
    // bounded SET-DIFF in SQL instead of briefly removing every protection
    // row during a large-head replacement.
    let existing: Vec<ClosureSqlRow> = sql
        .exec(
            "SELECT device_pseudonym,object_id FROM head_closures WHERE device_pseudonym=?",
            vec![key.to_vec().into()],
        )?
        .to_array()?;
    let existing = existing
        .into_iter()
        .map(|row| id(row.object_id, "head closure object"))
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    let desired = view.head_closures.get(key).cloned().unwrap_or_default();
    for object in existing.difference(&desired) {
        exec(
            sql,
            "DELETE FROM head_closures WHERE device_pseudonym=? AND object_id=?",
            vec![key.to_vec().into(), object.to_vec().into()],
        )?;
    }
    for object in desired.difference(&existing) {
        exec(
            sql,
            "INSERT OR REPLACE INTO head_closures(device_pseudonym,object_id) VALUES(?,?)",
            vec![key.to_vec().into(), object.to_vec().into()],
        )?;
    }
    if let Some(head) = view.heads.get(key) {
        exec(sql, "INSERT OR REPLACE INTO heads(device_pseudonym,object_id,commit_hash,key_epoch,encoding_id,closure_complete) VALUES(?,?,?,?,?,?)", vec![key.to_vec().into(), head.0.to_vec().into(), head.1.to_vec().into(), (head.2 as i64).into(), (head.3 as i64).into(), (!view.closure_incomplete.contains(key) as i64).into()])?;
    } else {
        exec(
            sql,
            "DELETE FROM heads WHERE device_pseudonym=?",
            vec![key.to_vec().into()],
        )?;
        exec(
            sql,
            "DELETE FROM head_closures WHERE device_pseudonym=?",
            vec![key.to_vec().into()],
        )?;
    }
    Ok(())
}

fn emit_reservation_parent(
    sql: &SqlStorage,
    view: &GatewayHydration,
    key: &([u8; 16], u32),
) -> Result<()> {
    if let Some(row) = view.reservations.get(key) {
        exec(sql, "INSERT OR REPLACE INTO reservations(pub_id,attempt,intent_digest,reserved_bytes,state,expires_at_ms) VALUES(?,?,?,?,?,?)", vec![key.0.to_vec().into(), (key.1 as i64).into(), row.intent_digest.to_vec().into(), be(row.bytes).into(), (row.state as i64).into(), be(row.expires_do_ms).into()])
    } else {
        exec(
            sql,
            "DELETE FROM reservations WHERE pub_id=? AND attempt=?",
            vec![key.0.to_vec().into(), (key.1 as i64).into()],
        )
    }
}

fn emit_reservation_children(
    sql: &SqlStorage,
    view: &GatewayHydration,
    key: &([u8; 16], u32),
) -> Result<()> {
    exec(
        sql,
        "DELETE FROM reservation_pins WHERE pub_id=? AND attempt=?",
        vec![key.0.to_vec().into(), (key.1 as i64).into()],
    )?;
    exec(
        sql,
        "DELETE FROM reservation_uploads WHERE pub_id=? AND attempt=?",
        vec![key.0.to_vec().into(), (key.1 as i64).into()],
    )?;
    if let Some(row) = view.reservations.get(key) {
        for (ordinal, object) in row.pins.iter().enumerate() {
            exec(
                sql,
                "INSERT INTO reservation_pins(pub_id,attempt,ordinal,object_id) VALUES(?,?,?,?)",
                vec![
                    key.0.to_vec().into(),
                    (key.1 as i64).into(),
                    (ordinal as i64).into(),
                    object.to_vec().into(),
                ],
            )?;
        }
        for (ordinal, object) in row.upload_ids.iter().enumerate() {
            exec(
                sql,
                "INSERT INTO reservation_uploads(pub_id,attempt,ordinal,object_id) VALUES(?,?,?,?)",
                vec![
                    key.0.to_vec().into(),
                    (key.1 as i64).into(),
                    (ordinal as i64).into(),
                    object.to_vec().into(),
                ],
            )?;
        }
    }
    Ok(())
}

fn emit_intent(sql: &SqlStorage, view: &GatewayHydration, key: &([u8; 16], u64)) -> Result<()> {
    let row = view
        .journal_intents
        .get(&key.0)
        .and_then(|rows| rows.iter().find(|(seq, _, _)| *seq == key.1));
    if let Some((_, object, kind)) = row {
        exec(sql, "INSERT OR REPLACE INTO journal_intents(device_id,intent_seq,object_id,kind) VALUES(?,?,?,?)", vec![key.0.to_vec().into(), be(key.1).into(), object.to_vec().into(), (*kind as i64).into()])
    } else {
        exec(
            sql,
            "DELETE FROM journal_intents WHERE device_id=? AND intent_seq=?",
            vec![key.0.to_vec().into(), be(key.1).into()],
        )
    }
}

fn emit_pin(sql: &SqlStorage, view: &GatewayHydration, pin: &[u8; 16]) -> Result<()> {
    exec(
        sql,
        "DELETE FROM restore_pins WHERE pin_id=?",
        vec![pin.to_vec().into()],
    )?;
    if let Some(row) = view.restore_pins.get(pin) {
        for object in &row.object_ids {
            exec(
                sql,
                "INSERT OR REPLACE INTO restore_pins(pin_id,object_id,expires_at_ms) VALUES(?,?,?)",
                vec![
                    pin.to_vec().into(),
                    object.to_vec().into(),
                    be(row.expires_do_ms).into(),
                ],
            )?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DeltaOp {
    Registers,
    MintState,
    RosterProjection,
    Object([u8; 16]),
    Retired([u8; 16]),
    Head([u8; 16]),
    ReservationParent(([u8; 16], u32)),
    ReservationChildren(([u8; 16], u32)),
    Intent(([u8; 16], u64)),
    Chain(u64),
    Nonce([u8; 24]),
    DeleteQueue([u8; 16]),
    Pin([u8; 16]),
    ReseedUnconfirmed,
    AppliedPlan([u8; 32]),
    SessionIndex([u8; 16]),
    SessionTail([u8; 16]),
    SessionReseed,
    SessionRecovery,
    GenerationRegistry(([u8; 16], u64)),
    DeleteAttribution([u8; 16]),
    RetireReceipt([u8; 32]),
    RankHi([u8; 16]),
}

fn generate_delta_plan(
    view: &GatewayHydration,
    dirty: &engram_core::cloud::gateway::DirtySet,
    chain_start: Option<u64>,
) -> Vec<DeltaOp> {
    let mut plan = vec![DeltaOp::Registers, DeltaOp::MintState];
    plan.extend(dirty.objects.iter().copied().map(DeltaOp::Object));
    plan.extend(dirty.retired.iter().copied().map(DeltaOp::Retired));
    plan.extend(dirty.heads.iter().copied().map(DeltaOp::Head));
    plan.extend(
        dirty
            .reservation_parents
            .iter()
            .copied()
            .map(DeltaOp::ReservationParent),
    );
    plan.extend(
        dirty
            .session_index
            .iter()
            .copied()
            .map(DeltaOp::SessionIndex),
    );
    plan.extend(
        dirty
            .session_tail_ledger
            .iter()
            .copied()
            .map(DeltaOp::SessionTail),
    );
    if dirty.session_reseed_touched {
        plan.push(DeltaOp::SessionReseed);
    }
    if dirty.session_recovery_touched {
        plan.push(DeltaOp::SessionRecovery);
    }
    plan.extend(
        dirty
            .generation_registry
            .iter()
            .copied()
            .map(DeltaOp::GenerationRegistry),
    );
    plan.extend(
        dirty
            .delete_attribution
            .iter()
            .copied()
            .map(DeltaOp::DeleteAttribution),
    );
    plan.extend(
        dirty
            .retire_receipts
            .iter()
            .copied()
            .map(DeltaOp::RetireReceipt),
    );
    plan.extend(dirty.rank_hi.iter().copied().map(DeltaOp::RankHi));
    plan.extend(
        dirty
            .reservation_children
            .iter()
            .copied()
            .map(DeltaOp::ReservationChildren),
    );
    plan.extend(dirty.intents.iter().copied().map(DeltaOp::Intent));
    if let Some(start) = chain_start {
        plan.extend((0..view.chain.len()).map(|offset| DeltaOp::Chain(start + offset as u64)));
    } else if let Some(from) = dirty.chain_appended_from {
        plan.extend((from as usize..view.chain.len()).map(|seq| DeltaOp::Chain(seq as u64)));
    }
    if chain_start.is_some() || dirty.chain_appended_from.is_some() {
        plan.push(DeltaOp::RosterProjection);
    }
    plan.extend(dirty.nonces_touched.iter().copied().map(DeltaOp::Nonce));
    plan.extend(dirty.delete_queue.iter().copied().map(DeltaOp::DeleteQueue));
    plan.extend(dirty.pins.iter().copied().map(DeltaOp::Pin));
    if dirty.reseed_unconfirmed_touched {
        plan.push(DeltaOp::ReseedUnconfirmed);
    }
    plan.extend(
        dirty
            .applied_plans
            .iter()
            .copied()
            .map(DeltaOp::AppliedPlan),
    );
    plan
}

fn persist_delta_rows(
    sql: &SqlStorage,
    view: &GatewayHydration,
    chain_start: Option<u64>,
    register_payload: &[u8],
    plan: &[DeltaOp],
    roster_projection: Option<&RosterState>,
) -> Result<()> {
    // The caller (persist_with_meter) already generated this plan for the row
    // meter; iterate that same Vec instead of regenerating an identical one.
    for operation in plan.iter().cloned() {
        match operation {
            DeltaOp::Registers => persist_register_payload(sql, register_payload)?,
            DeltaOp::MintState => write_mint_state(
                sql,
                &MintState {
                    account_generation: view.account_generation,
                    last_do_ms: view.last_do_ms,
                    purging: view.purging,
                    reseed_inventory_pending: view.reseed_inventory_pending,
                    issued_tokens: view.issued_tokens.clone(),
                },
            )?,
            DeltaOp::RosterProjection => emit_roster_projection(sql, roster_projection)?,
            DeltaOp::Object(key) => emit_object(sql, view, &key)?,
            DeltaOp::Retired(key) => {
                if view.retired_ids.contains(&key) {
                    exec(
                        sql,
                        "INSERT OR REPLACE INTO retired_ids(object_id) VALUES(?)",
                        vec![key.to_vec().into()],
                    )?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM retired_ids WHERE object_id=?",
                        vec![key.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::Head(key) => emit_head(sql, view, &key)?,
            DeltaOp::ReservationParent(key) => emit_reservation_parent(sql, view, &key)?,
            DeltaOp::ReservationChildren(key) => emit_reservation_children(sql, view, &key)?,
            DeltaOp::Intent(key) => emit_intent(sql, view, &key)?,
            DeltaOp::Chain(seq) => exec(
                sql,
                "INSERT OR REPLACE INTO control_chain(seq,wire,committed_at_ms) VALUES(?,?,?)",
                vec![
                    be(seq).into(),
                    view.chain[chain_start.map_or(seq, |start| seq - start) as usize]
                        .clone()
                        .into(),
                    view.chain_committed_at.get(&seq).copied().map(be).into(),
                ],
            )?,
            DeltaOp::Nonce(key) => {
                if let Some(expiry) = view.nonces.get(&key) {
                    exec(
                        sql,
                        "INSERT OR REPLACE INTO nonces(nonce,expires_at_ms) VALUES(?,?)",
                        vec![key.to_vec().into(), be(*expiry).into()],
                    )?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM nonces WHERE nonce=?",
                        vec![key.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::DeleteQueue(key) => {
                if let Some(row) = view.pending_r2_delete.get(&key) {
                    exec(sql, "INSERT OR REPLACE INTO pending_r2_delete(object_id,token,object_type,wire_b3,account_generation,wire_bytes) VALUES(?,?,?,?,?,?)", vec![key.to_vec().into(), row.delete_token.to_vec().into(), (row.object_type as i64).into(), row.wire_b3.to_vec().into(), (row.account_generation as i64).into(), be(row.bytes).into()])?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM pending_r2_delete WHERE object_id=?",
                        vec![key.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::Pin(key) => emit_pin(sql, view, &key)?,
            DeltaOp::ReseedUnconfirmed => {
                exec(sql, "DELETE FROM reseed_unconfirmed", vec![])?;
                if let Some(set) = &view.reseed_unconfirmed {
                    for key in set {
                        exec(
                            sql,
                            "INSERT INTO reseed_unconfirmed(device_pseudonym) VALUES(?)",
                            vec![key.to_vec().into()],
                        )?;
                    }
                }
            }
            DeltaOp::AppliedPlan(digest) => {
                if let Some(row) = view.applied_plans.get(&digest) {
                    exec(sql, "INSERT OR REPLACE INTO applied_plans(plan_digest,phase,chain_seq,affected_count,applied_at_ms) VALUES(?,?,?,?,?)", vec![digest.to_vec().into(), (row.phase as i64).into(), be(row.chain_seq).into(), (row.affected_count as i64).into(), be(row.applied_at_ms).into()])?;
                }
            }
            DeltaOp::SessionIndex(session_ref) => {
                if let Some(row) = view.session_index.get(&session_ref) {
                    exec(sql, "INSERT OR REPLACE INTO session_index(session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq) VALUES(?,?,?,?,?)", vec![session_ref.to_vec().into(), (row.registered_at_generation as i64).into(), (row.state as i64).into(), row.terminal_root.clone().into(), be(row.last_settled_token_seq).into()])?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM session_index WHERE session_ref=?",
                        vec![session_ref.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::SessionTail(object_id) => {
                if let Some(row) = view.session_tail_ledger.get(&object_id) {
                    exec(sql, "INSERT OR REPLACE INTO session_tail_ledger(object_id,session_ref,claim_seq,upload,protection) VALUES(?,?,?,?,?)", vec![object_id.to_vec().into(), row.session_ref.to_vec().into(), be(row.claim_seq).into(), (row.upload as i64).into(), (row.protection as i64).into()])?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM session_tail_ledger WHERE object_id=?",
                        vec![object_id.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::SessionReseed => {
                exec(sql, "DELETE FROM session_reseed_unacked", vec![])?;
                for session_ref in &view.session_reseed_unacked {
                    exec(
                        sql,
                        "INSERT INTO session_reseed_unacked(session_ref) VALUES(?)",
                        vec![session_ref.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::SessionRecovery => {
                exec(sql, "DELETE FROM session_recovery_records", vec![])?;
                for (ordinal, row) in view.session_recovery_records.iter().enumerate() {
                    exec(sql, "INSERT INTO session_recovery_records(ordinal,session_ref,registered_at_generation,state,terminal_root,last_settled_token_seq) VALUES(?,?,?,?,?,?)", vec![(ordinal as i64).into(), row.session_ref.to_vec().into(), (row.registered_at_generation as i64).into(), (row.state as i64).into(), row.terminal_root.clone().into(), be(row.last_settled_token_seq).into()])?;
                }
            }
            DeltaOp::GenerationRegistry((device, rank)) => {
                emit_generation_registry_entry(sql, view, device, rank)?;
            }
            DeltaOp::DeleteAttribution(object_id) => {
                if let Some((device, rank)) = view.delete_attribution.get(&object_id) {
                    exec(sql, "INSERT OR REPLACE INTO delete_attribution(object_id,device_pseudonym,rank) VALUES(?,?,?)", vec![object_id.to_vec().into(), device.to_vec().into(), be(*rank).into()])?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM delete_attribution WHERE object_id=?",
                        vec![object_id.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::RetireReceipt(digest) => {
                if let Some(receipt) = view.retire_receipts.get(&digest) {
                    exec(sql, "INSERT OR REPLACE INTO retire_receipts(plan_digest,phase,candidate_count,recorded_at_ms) VALUES(?,?,?,?)", vec![digest.to_vec().into(), (receipt.phase as i64).into(), (receipt.candidate_count as i64).into(), be(receipt.recorded_at_ms).into()])?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM retire_receipts WHERE plan_digest=?",
                        vec![digest.to_vec().into()],
                    )?;
                }
            }
            DeltaOp::RankHi(device) => {
                if let Some(rank) = view.rank_hi.get(&device) {
                    exec(
                        sql,
                        "INSERT OR REPLACE INTO rank_hi(device_pseudonym,rank_hi) VALUES(?,?)",
                        vec![device.to_vec().into(), be(*rank).into()],
                    )?;
                } else {
                    exec(
                        sql,
                        "DELETE FROM rank_hi WHERE device_pseudonym=?",
                        vec![device.to_vec().into()],
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn decimal_add(left: &str, right: &str) -> Result<String> {
    fn split(value: &str) -> Result<(u128, usize)> {
        let mut parts = value.split('.');
        let whole = parts.next().ok_or_else(|| err("empty decimal"))?;
        let fraction = parts.next().unwrap_or_default();
        if parts.next().is_some()
            || whole.is_empty()
            || !whole.bytes().all(|byte| byte.is_ascii_digit())
            || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(err("invalid decimal quantity"));
        }
        let scale = fraction.len();
        let digits = format!("{whole}{fraction}");
        let value = digits
            .parse::<u128>()
            .map_err(|_| err("decimal overflow"))?;
        Ok((value, scale))
    }
    let (left, left_scale) = split(left)?;
    let (right, right_scale) = split(right)?;
    let scale = left_scale.max(right_scale);
    let left = left
        .checked_mul(10u128.pow((scale - left_scale) as u32))
        .ok_or_else(|| err("decimal overflow"))?;
    let right = right
        .checked_mul(10u128.pow((scale - right_scale) as u32))
        .ok_or_else(|| err("decimal overflow"))?;
    let total = left
        .checked_add(right)
        .ok_or_else(|| err("decimal overflow"))?;
    if scale == 0 {
        return Ok(total.to_string());
    }
    let divisor = 10u128.pow(scale as u32);
    let whole = total / divisor;
    let mut fraction = format!("{:0width$}", total % divisor, width = scale);
    while fraction.ends_with('0') {
        fraction.pop();
    }
    if fraction.is_empty() {
        Ok(whole.to_string())
    } else {
        Ok(format!("{whole}.{fraction}"))
    }
}

fn write_usage_facts_fail_open(sql: &SqlStorage, facts: &[UsageFactRow]) {
    for row in facts {
        if let Err(error) = write_usage_fact(sql, row) {
            console_error!("usage fact skipped: {error}");
        }
    }
}

fn write_usage_fact(sql: &SqlStorage, row: &UsageFactRow) -> Result<()> {
    let existing: Vec<UsageFactSqlRow> = sql
        .exec(
            "SELECT fact_id,schema_version,account_id,service,resource,quantity,unit,period_start,period_end,emitted_at,meter_version,kind,supersedes,reason,state,created_at FROM usage_facts WHERE fact_id=?",
            vec![row.fact.fact_id.clone().into()],
        )?
        .to_array()?;
    let quantity = match existing.first() {
        Some(existing) if existing.state == "pending" && existing.kind == "emission" => {
            decimal_add(&existing.quantity, &row.fact.quantity)?
        }
        Some(_) => return Ok(()),
        None => row.fact.quantity.clone(),
    };
    exec(
        sql,
        "INSERT OR REPLACE INTO usage_facts(fact_id,schema_version,account_id,service,resource,quantity,unit,period_start,period_end,emitted_at,meter_version,kind,supersedes,reason,state,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        vec![
            row.fact.fact_id.clone().into(),
            row.fact.schema_version.clone().into(),
            row.fact.account_id.clone().into(),
            row.fact.service.clone().into(),
            row.fact.resource.clone().into(),
            quantity.into(),
            row.fact.unit.clone().into(),
            row.fact.period_start.clone().into(),
            row.fact.period_end.clone().into(),
            row.fact.emitted_at.clone().into(),
            row.fact.meter_version.clone().into(),
            row.kind.as_str().into(),
            row.supersedes.clone().into(),
            row.reason.clone().into(),
            row.state.clone().into(),
            row.created_at.into(),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::cloud::gateway::{
        AppliedPlan, DeleteQueueEntry, DirtySet, GatewayOk, ObjectRow, ObjectState, PutClaimOk,
        ReservationRow, RestorePinRow,
    };
    use rusqlite::Connection;
    use std::collections::{BTreeMap, BTreeSet};

    fn explain_plan(connection: &Connection, query: &str) -> Vec<String> {
        let sql = format!("EXPLAIN QUERY PLAN {query}");
        let mut statement = connection.prepare(&sql).unwrap();
        let parameter_count = statement.parameter_count();
        let values: Vec<rusqlite::types::Value> = match parameter_count {
            1 => vec![vec![1u8; 16].into()],
            2 => vec![vec![1u8; 16].into(), 0i64.into()],
            3 if query.contains("json(?3)") => vec![
                vec![1u8; 16].into(),
                0i64.into(),
                serde_json::to_string(&[1u8; 16]).unwrap().into(),
            ],
            3 => vec![vec![1u8; 16].into(), 0i64.into(), vec![2u8; 16].into()],
            count => panic!("unexpected predicate parameter count {count}"),
        };
        statement
            .query_map(rusqlite::params_from_iter(values), |row| row.get(3))
            .unwrap()
            .collect::<std::result::Result<Vec<String>, _>>()
            .unwrap()
    }

    #[test]
    fn head_cas_predicates_use_indexed_plans_without_temp_sorts() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE objects(object_id BLOB PRIMARY KEY, object_type INTEGER, state INTEGER, pin_count INTEGER, binding BLOB, wire_bytes BLOB);\
                 CREATE TABLE reservation_pins(pub_id BLOB, attempt INTEGER, ordinal INTEGER, object_id BLOB, PRIMARY KEY(pub_id,attempt,ordinal));\
                 CREATE INDEX reservation_pins_by_reservation_object ON reservation_pins(pub_id,attempt,object_id);\
                 CREATE TABLE reservation_uploads(pub_id BLOB, attempt INTEGER, ordinal INTEGER, object_id BLOB, PRIMARY KEY(pub_id,attempt,ordinal));\
                 CREATE INDEX reservation_uploads_by_reservation_object ON reservation_uploads(pub_id,attempt,object_id);\
                 CREATE TABLE head_closures(device_pseudonym BLOB, object_id BLOB, PRIMARY KEY(device_pseudonym,object_id));",
            )
            .unwrap();
        let predicates = [
            ("new_head_member", HEAD_CAS_NEW_HEAD_MEMBER_COUNT),
            ("upload_unregistered", HEAD_CAS_UPLOAD_UNREGISTERED_COUNT),
            (
                "upload_invalid_binding",
                HEAD_CAS_UPLOAD_INVALID_BINDING_COUNT,
            ),
            (
                "upload_binding_mismatch",
                HEAD_CAS_UPLOAD_BINDING_MISMATCH_COUNT,
            ),
            ("upload_non_live", HEAD_CAS_UPLOAD_NON_LIVE_COUNT),
            ("lost_pin", HEAD_CAS_LOST_PIN_COUNT),
            ("new_head_exists", HEAD_CAS_NEW_HEAD_MISSING_COUNT),
            ("new_head_type", HEAD_CAS_NEW_HEAD_WRONG_TYPE_COUNT),
            ("closure_count", HEAD_CAS_CLOSURE_COUNT),
            ("closure_missing", HEAD_CAS_CLOSURE_MISSING_COUNT),
            ("closure_collectible", HEAD_CAS_CLOSURE_NONCOLLECTIBLE_COUNT),
        ];
        for (name, query) in predicates {
            let plan = explain_plan(&connection, query);
            eprintln!("head_cas predicate {name}: {}", plan.join(" | "));
            let normalized = plan.join(" ").to_ascii_uppercase();
            assert!(!normalized.contains("SCAN OBJECTS"), "{name}: {plan:?}");
            assert!(!normalized.contains("TEMP B-TREE"), "{name}: {plan:?}");
        }
        let diagnostics = [
            (
                "upload_unregistered_offenders",
                HEAD_CAS_UPLOAD_UNREGISTERED_OFFENDERS,
            ),
            (
                "upload_invalid_binding_offenders",
                HEAD_CAS_UPLOAD_INVALID_BINDING_OFFENDERS,
            ),
            (
                "upload_binding_mismatch_offenders",
                HEAD_CAS_UPLOAD_BINDING_MISMATCH_OFFENDERS,
            ),
            (
                "upload_non_live_offenders",
                HEAD_CAS_UPLOAD_NON_LIVE_OFFENDERS,
            ),
            ("lost_pin_offenders", HEAD_CAS_LOST_PIN_OFFENDERS),
            ("closure_cap_sample", HEAD_CAS_CLOSURE_SAMPLE),
            (
                "closure_missing_offenders",
                HEAD_CAS_CLOSURE_MISSING_OFFENDERS,
            ),
            (
                "closure_collectible_offenders",
                HEAD_CAS_CLOSURE_NONCOLLECTIBLE_OFFENDERS,
            ),
        ];
        for (name, query) in diagnostics {
            let plan = explain_plan(&connection, query);
            eprintln!("head_cas diagnostic {name}: {}", plan.join(" | "));
            let normalized = plan.join(" ").to_ascii_uppercase();
            assert!(!normalized.contains("SCAN OBJECTS"), "{name}: {plan:?}");
            assert!(!normalized.contains("TEMP B-TREE"), "{name}: {plan:?}");
        }
        let closure_bytes_query = format!(
            "SELECT COALESCE(SUM({}),0) AS count FROM head_closures AS h JOIN objects AS o ON o.object_id=h.object_id WHERE h.device_pseudonym=?1",
            sql_blob_u64_expression("o.wire_bytes")
        );
        let closure_bytes_plan = explain_plan(&connection, &closure_bytes_query);
        eprintln!(
            "head_cas aggregate closure_bytes: {}",
            closure_bytes_plan.join(" | ")
        );
        let normalized = closure_bytes_plan.join(" ").to_ascii_uppercase();
        assert!(!normalized.contains("SCAN OBJECTS"));
        assert!(!normalized.contains("TEMP B-TREE"));

        let deliberately_unindexed =
            explain_plan(&connection, "SELECT COUNT(*) FROM objects WHERE state=?1");
        assert!(
            deliberately_unindexed
                .join(" ")
                .to_ascii_uppercase()
                .contains("SCAN OBJECTS"),
            "plan guard must detect a full object-table scan"
        );
    }

    #[test]
    fn object_reserve_predicates_use_indexed_plans_without_temp_sorts() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE objects(object_id BLOB PRIMARY KEY, object_type INTEGER, state INTEGER, wire_bytes BLOB, wire_b3 BLOB, upload_seq BLOB, pin_count INTEGER, quarantined_at_ms BLOB, q_plan_digest BLOB, binding BLOB);\
                 CREATE TABLE retired_ids(object_id BLOB PRIMARY KEY);\
                 CREATE TABLE reservations(pub_id BLOB, attempt INTEGER, intent_digest BLOB, reserved_bytes BLOB, state INTEGER, expires_at_ms BLOB, PRIMARY KEY(pub_id,attempt));\
                 CREATE INDEX reservations_by_expiry ON reservations(state,expires_at_ms);\
                 CREATE TABLE reservation_pins(pub_id BLOB, attempt INTEGER, ordinal INTEGER, object_id BLOB, PRIMARY KEY(pub_id,attempt,ordinal));\
                 CREATE INDEX reservation_pins_by_reservation_object ON reservation_pins(pub_id,attempt,object_id);\
                 CREATE TABLE reservation_uploads(pub_id BLOB, attempt INTEGER, ordinal INTEGER, object_id BLOB, PRIMARY KEY(pub_id,attempt,ordinal));\
                 CREATE INDEX reservation_uploads_by_reservation_object ON reservation_uploads(pub_id,attempt,object_id);",
            )
            .unwrap();
        let predicates = [
            ("read_reservation", OBJECT_RESERVE_READ_RESERVATION),
            ("read_object", OBJECT_RESERVE_READ_OBJECT),
            ("intent_mismatch", OBJECT_RESERVE_INTENT_MISMATCH_COUNT),
            ("pin_refusal", OBJECT_RESERVE_PIN_REFUSAL),
            ("upload_refusal", OBJECT_RESERVE_UPLOAD_REFUSAL),
            ("pin_overflow", OBJECT_RESERVE_PIN_OVERFLOW_COUNT),
            ("increment_pins", OBJECT_RESERVE_INCREMENT_PINS),
            ("expired_reservations", OBJECT_RESERVE_EXPIRED_RESERVATIONS),
            ("expire_reservation", OBJECT_RESERVE_EXPIRE_RESERVATION),
            (
                "expiry_pins",
                "SELECT pub_id,attempt,object_id FROM reservation_pins WHERE pub_id=?1 AND attempt=?2 ORDER BY ordinal",
            ),
            (
                "expiry_uploads",
                "SELECT pub_id,attempt,object_id FROM reservation_uploads WHERE pub_id=?1 AND attempt=?2 ORDER BY ordinal",
            ),
            (
                "expiry_live_bytes",
                &format!(
                    "SELECT COALESCE(SUM({}),0) AS count FROM reservation_uploads AS u JOIN objects AS o ON o.object_id=u.object_id WHERE u.pub_id=?1 AND u.attempt=?2 AND o.state=1",
                    sql_blob_u64_expression("o.wire_bytes")
                ),
            ),
            ("expiry_pending_batch", OBJECT_RESERVE_EXPIRY_PENDING_BATCH),
            (
                "expiry_has_pins",
                "SELECT EXISTS(SELECT 1 FROM reservation_pins WHERE pub_id=?1 AND attempt=?2 LIMIT 1) AS present",
            ),
            (
                "expiry_release_pins",
                OBJECT_RESERVE_RELEASE_EXPIRED_PINS,
            ),
        ];
        for (name, query) in predicates {
            let plan = explain_plan(&connection, query);
            eprintln!("object_reserve predicate {name}: {}", plan.join(" | "));
            let normalized = plan.join(" ").to_ascii_uppercase();
            assert!(!normalized.contains("SCAN OBJECTS"), "{name}: {plan:?}");
            assert!(!normalized.contains("TEMP B-TREE"), "{name}: {plan:?}");
        }

        let deliberately_unindexed = explain_plan(
            &connection,
            "SELECT COUNT(*) FROM objects WHERE object_type=?1",
        );
        assert!(
            deliberately_unindexed
                .join(" ")
                .to_ascii_uppercase()
                .contains("SCAN OBJECTS"),
            "object-reserve plan guard must detect a full object-table scan"
        );
    }

    #[test]
    fn journal_append_predicates_use_primary_key_plans_without_temp_sorts() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE objects(object_id BLOB PRIMARY KEY, object_type INTEGER, state INTEGER);\
                 CREATE TABLE journal_intents(device_id BLOB, intent_seq BLOB, object_id BLOB, kind INTEGER, PRIMARY KEY(device_id,intent_seq));",
            )
            .unwrap();
        let predicates = [
            ("live_journal_object", JOURNAL_OBJECT_IS_LIVE),
            ("device_chain_tail", JOURNAL_CHAIN_TAIL),
            ("existing_binding", JOURNAL_EXISTING_BINDING),
        ];
        for (name, query) in predicates {
            let plan = explain_plan(&connection, query);
            eprintln!("journal_append predicate {name}: {}", plan.join(" | "));
            let normalized = plan.join(" ").to_ascii_uppercase();
            assert!(!normalized.contains("SCAN OBJECTS"), "{name}: {plan:?}");
            assert!(!normalized.contains("TEMP B-TREE"), "{name}: {plan:?}");
            assert!(normalized.contains("SEARCH"), "{name}: {plan:?}");
        }

        let deliberately_unindexed =
            explain_plan(&connection, "SELECT COUNT(*) FROM objects WHERE state=?1");
        assert!(
            deliberately_unindexed
                .join(" ")
                .to_ascii_uppercase()
                .contains("SCAN OBJECTS"),
            "journal plan guard must detect a full object-table scan"
        );
    }

    #[test]
    fn chain_wire_framing_is_length_prefixed_and_record_bounded() {
        let framed = frame_chain_wire(vec![0xA5; 17]).unwrap();
        assert_eq!(&framed[..4], &17u32.to_le_bytes());
        assert_eq!(&framed[4..], &[0xA5; 17]);

        assert!(frame_chain_wire(vec![0; MAX_CONTROL_RECORD_BYTES + 1]).is_err());
    }

    #[derive(Clone)]
    struct SqlSim {
        view: GatewayHydration,
        usage_facts: BTreeMap<String, UsageFactRow>,
    }

    impl SqlSim {
        fn new(view: GatewayHydration) -> Self {
            Self {
                view,
                usage_facts: BTreeMap::new(),
            }
        }

        fn apply_usage_facts(&mut self, facts: &[UsageFactRow]) {
            for fact in facts {
                let key = fact.fact.fact_id.clone();
                if let Some(existing) = self.usage_facts.get_mut(&key) {
                    existing.fact.quantity =
                        decimal_add(&existing.fact.quantity, &fact.fact.quantity)
                            .expect("SqlSim quantity is canonical");
                } else {
                    self.usage_facts.insert(key, fact.clone());
                }
            }
        }

        fn apply(&mut self, plan: &[DeltaOp], source: &GatewayHydration, chain_start: Option<u64>) {
            for operation in plan {
                match operation {
                    DeltaOp::MintState | DeltaOp::RosterProjection => {}
                    DeltaOp::Registers => {
                        self.view.account_generation = source.account_generation;
                        self.view.quota_bytes = source.quota_bytes;
                        self.view.used_bytes = source.used_bytes;
                        self.view.sweep = source.sweep.clone();
                        self.view.upload_seq_hi = source.upload_seq_hi;
                        self.view.pin_generation = source.pin_generation;
                        self.view.gc_protection_generation = source.gc_protection_generation;
                        self.view.last_do_ms = source.last_do_ms;
                        self.view.purging = source.purging;
                        self.view.reseed_inventory_pending = source.reseed_inventory_pending;
                        self.view.reconstruction_cursor = source.reconstruction_cursor.clone();
                        self.view.session_claim_seq_hi = source.session_claim_seq_hi.clone();
                        self.view.handle_signing_key = source.handle_signing_key;
                        self.view.handle_key_generation = source.handle_key_generation;
                        self.view.authorization_seq_hi = source.authorization_seq_hi;
                        self.view.session_protection_generation =
                            source.session_protection_generation;
                        self.view.session_index_incomplete = source.session_index_incomplete;
                        self.view.session_roots_attested = source.session_roots_attested.clone();
                        self.view.session_roots_attest_info =
                            source.session_roots_attest_info.clone();
                        self.view.unresolved_authorizations =
                            source.unresolved_authorizations.clone();
                        self.view.issued_tokens = source.issued_tokens.clone();
                        self.view.retention_n = source.retention_n;
                        self.view.retention_migration_pending = source.retention_migration_pending;
                        self.view.migration_pending_devices =
                            source.migration_pending_devices.clone();
                        self.view.migration_registration_frontiers =
                            source.migration_registration_frontiers.clone();
                        self.view.retention_registry_generation =
                            source.retention_registry_generation.clone();
                        self.view.registry_incomplete = source.registry_incomplete.clone();
                    }
                    DeltaOp::Object(key) => {
                        match source.objects.get(key) {
                            Some(row) => {
                                self.view.objects.insert(*key, row.clone());
                            }
                            None => {
                                self.view.objects.remove(key);
                            }
                        }
                        match source.upload_bindings.get(key) {
                            Some(row) => {
                                self.view.upload_bindings.insert(*key, row.clone());
                            }
                            None => {
                                self.view.upload_bindings.remove(key);
                            }
                        }
                    }
                    DeltaOp::Retired(key) => {
                        if source.retired_ids.contains(key) {
                            self.view.retired_ids.insert(*key);
                        } else {
                            self.view.retired_ids.remove(key);
                        }
                    }
                    DeltaOp::Head(key) => {
                        match source.heads.get(key) {
                            Some(row) => {
                                self.view.heads.insert(*key, *row);
                            }
                            None => {
                                self.view.heads.remove(key);
                            }
                        }
                        match source.head_closures.get(key) {
                            Some(row) => {
                                self.view.head_closures.insert(*key, row.clone());
                            }
                            None => {
                                self.view.head_closures.remove(key);
                            }
                        }
                        if source.closure_incomplete.contains(key) {
                            self.view.closure_incomplete.insert(*key);
                        } else {
                            self.view.closure_incomplete.remove(key);
                        }
                    }
                    DeltaOp::ReservationParent(key) => {
                        if let Some(row) = source.reservations.get(key) {
                            let mut row = row.clone();
                            if let Some(old) = self.view.reservations.get(key) {
                                row.pins = old.pins.clone();
                                row.upload_ids = old.upload_ids.clone();
                            } else {
                                row.pins.clear();
                                row.upload_ids.clear();
                            }
                            self.view.reservations.insert(*key, row);
                        } else {
                            self.view.reservations.remove(key);
                        }
                    }
                    DeltaOp::ReservationChildren(key) => match source.reservations.get(key) {
                        Some(row) => {
                            if let Some(old) = self.view.reservations.get_mut(key) {
                                old.pins = row.pins.clone();
                                old.upload_ids = row.upload_ids.clone();
                            }
                        }
                        None => {
                            self.view.reservations.remove(key);
                        }
                    },
                    DeltaOp::Intent((device, seq)) => {
                        let rows = self.view.journal_intents.entry(*device).or_default();
                        rows.retain(|(old, _, _)| old != seq);
                        if let Some(row) = source
                            .journal_intents
                            .get(device)
                            .and_then(|rows| rows.iter().find(|(old, _, _)| old == seq))
                        {
                            rows.push(*row);
                            rows.sort_by_key(|(old, _, _)| *old);
                        }
                        if rows.is_empty() {
                            self.view.journal_intents.remove(device);
                        }
                    }
                    DeltaOp::Chain(seq) => {
                        let source_index = chain_start.map_or(*seq, |start| *seq - start) as usize;
                        let target_index = *seq as usize;
                        if let Some(wire) = source.chain.get(source_index) {
                            if self.view.chain.len() <= target_index {
                                self.view.chain.resize(target_index + 1, Vec::new());
                            }
                            self.view.chain[target_index] = wire.clone();
                            if let Some(at) = source.chain_committed_at.get(seq) {
                                self.view.chain_committed_at.insert(*seq, *at);
                            }
                        }
                    }
                    DeltaOp::Nonce(key) => match source.nonces.get(key) {
                        Some(value) => {
                            self.view.nonces.insert(*key, *value);
                        }
                        None => {
                            self.view.nonces.remove(key);
                        }
                    },
                    DeltaOp::DeleteQueue(key) => match source.pending_r2_delete.get(key) {
                        Some(row) => {
                            self.view.pending_r2_delete.insert(*key, row.clone());
                        }
                        None => {
                            self.view.pending_r2_delete.remove(key);
                        }
                    },
                    DeltaOp::Pin(key) => match source.restore_pins.get(key) {
                        Some(row) => {
                            self.view.restore_pins.insert(*key, row.clone());
                        }
                        None => {
                            self.view.restore_pins.remove(key);
                        }
                    },
                    DeltaOp::ReseedUnconfirmed => {
                        self.view.reseed_unconfirmed = source.reseed_unconfirmed.clone();
                    }
                    DeltaOp::AppliedPlan(key) => {
                        if let Some(row) = source.applied_plans.get(key) {
                            self.view.applied_plans.insert(*key, row.clone());
                        }
                    }
                    DeltaOp::SessionIndex(key) => {
                        if let Some(row) = source.session_index.get(key) {
                            self.view.session_index.insert(*key, row.clone());
                        } else {
                            self.view.session_index.remove(key);
                        }
                    }
                    DeltaOp::SessionTail(key) => {
                        if let Some(row) = source.session_tail_ledger.get(key) {
                            self.view.session_tail_ledger.insert(*key, row.clone());
                        } else {
                            self.view.session_tail_ledger.remove(key);
                        }
                    }
                    DeltaOp::SessionReseed => {
                        self.view.session_reseed_unacked = source.session_reseed_unacked.clone();
                    }
                    DeltaOp::SessionRecovery => {
                        self.view.session_recovery_records =
                            source.session_recovery_records.clone();
                    }
                    DeltaOp::GenerationRegistry((device, rank)) => {
                        let key = (*device, *rank);
                        if let Some(entry) = source.generation_registry.get(&key) {
                            self.view.generation_registry.insert(key, entry.clone());
                        } else {
                            self.view.generation_registry.remove(&key);
                        }
                    }
                    DeltaOp::DeleteAttribution(object_id) => {
                        if let Some(attribution) = source.delete_attribution.get(object_id) {
                            self.view
                                .delete_attribution
                                .insert(*object_id, *attribution);
                        } else {
                            self.view.delete_attribution.remove(object_id);
                        }
                    }
                    DeltaOp::RetireReceipt(digest) => {
                        if let Some(receipt) = source.retire_receipts.get(digest) {
                            self.view.retire_receipts.insert(*digest, *receipt);
                        } else {
                            self.view.retire_receipts.remove(digest);
                        }
                    }
                    DeltaOp::RankHi(device) => {
                        if let Some(rank) = source.rank_hi.get(device) {
                            self.view.rank_hi.insert(*device, *rank);
                        } else {
                            self.view.rank_hi.remove(device);
                        }
                    }
                }
            }
        }

        fn hydrate(&self) -> GatewayHydration {
            self.view.clone()
        }
    }

    fn roundtrip(gateway: &mut Gateway, sim: &mut SqlSim) {
        let prepared = gateway.prepared_drain();
        sim.apply(
            &super::generate_delta_plan(&prepared.snapshot, &prepared.dirty, prepared.chain_start),
            &prepared.snapshot,
            prepared.chain_start,
        );
        gateway.drain_committed();
        assert_eq!(sim.hydrate(), gateway.snapshot());
    }

    #[test]
    fn sqlsim_tracks_usage_fact_upserts_by_fact_id() {
        let mut sim = SqlSim::new(GatewayHydration::default());
        let first = metering::fact_for(
            [1; 16],
            UsageResource::R2ClassAOps,
            "2".into(),
            10 * metering::HOUR_MS,
            10 * metering::HOUR_MS,
            UsageFactKind::Emission,
            None,
            None,
        );
        let second = metering::fact_for(
            [1; 16],
            UsageResource::R2ClassAOps,
            "3".into(),
            10 * metering::HOUR_MS,
            10 * metering::HOUR_MS,
            UsageFactKind::Emission,
            None,
            None,
        );
        sim.apply_usage_facts(&[first, second]);
        assert_eq!(sim.usage_facts.len(), 1);
        assert_eq!(sim.usage_facts.values().next().unwrap().fact.quantity, "5");
    }

    #[test]
    fn schema_ddl_is_skipped_on_warm_persist_and_run_on_fresh_or_reset() {
        // Warm delta persist: the durable schema_marker is present and no full
        // reset is forced, so re-running the DDL batch is redundant -> skipped
        // (this is the "ran=false on the second persist" case: the first persist
        // writes the marker, every later warm persist sees schema_present=true).
        assert!(!schema_ddl_required(true, false));
        // Fresh account: no marker row exists yet, so the DDL must create the
        // schema before the first full persist writes any rows (ran=true).
        assert!(schema_ddl_required(false, false));
        // Forced full reset (bulk_reset) re-runs the DDL even with a marker
        // present; harmless (every statement is IF NOT EXISTS) and keeps the
        // reset path correct.
        assert!(schema_ddl_required(true, true));
        assert!(schema_ddl_required(false, true));
    }

    #[test]
    fn fresh_full_persist_seeds_marker_and_warm_delta_preserves_it_without_rewrite() {
        let full = persist_mode(false, false);
        assert_eq!(full, PersistMode::Full);
        let marker = schema_marker_version_to_write(full);
        assert_eq!(marker, Some(V4_SCHEMA));

        let delta = persist_mode(true, false);
        assert_eq!(delta, PersistMode::Delta);
        assert_eq!(schema_marker_version_to_write(delta), None);
        assert_eq!(marker, Some(V4_SCHEMA));

        let object_id = [7; 16];
        let object = ObjectRow {
            bytes: 11,
            pin_count: 0,
            object_type: 0,
            upload_seq: 1,
            wire_b3: [9; 32],
            state: ObjectState::Live,
        };
        let mut source = GatewayHydration::default();
        source.objects.insert(object_id, object.clone());
        let dirty = DirtySet {
            objects: [object_id].into_iter().collect(),
            ..Default::default()
        };
        let plan = generate_delta_plan(&source, &dirty, None);
        assert!(plan
            .iter()
            .any(|operation| matches!(operation, DeltaOp::Object(id) if *id == object_id)));

        let mut sim = SqlSim::new(GatewayHydration::default());
        sim.apply(&plan, &source, None);
        assert_eq!(sim.hydrate().objects.get(&object_id), Some(&object));
    }

    #[test]
    fn delta_drain_matches_full_drain_for_put_claim() {
        use ed25519_dalek::SigningKey;
        use engram_core::control::{record_to_bytes, sign_record, RecordBody};
        use engram_core::envelope::ObjectType;

        let device = SigningKey::from_bytes(&[1; 32]);
        let recovery = SigningKey::from_bytes(&[9; 32]);
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0xCC; 32],
                ts: 1,
            },
        );
        let object_id = [0x20; 16];
        let reservation = ReservationRow {
            pub_id: [0x10; 16],
            attempt: 0,
            intent_digest: [0x77; 32],
            bytes: 4096,
            pins: Vec::new(),
            upload_ids: vec![object_id],
            state: 0,
            expires_do_ms: 10_000,
        };
        let mut gateway = Gateway::load(GatewayState::from_hydration(GatewayHydration {
            chain: vec![record_to_bytes(&genesis)],
            quota_bytes: 1 << 30,
            reservations: BTreeMap::from([(
                (reservation.pub_id, reservation.attempt),
                reservation,
            )]),
            ..Default::default()
        }))
        .unwrap();
        gateway.drain_committed();
        let before = gateway.snapshot();
        let binding = UploadBinding {
            pub_id: Some([0x10; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 4096,
            wire_b3: [3; 32],
        };
        assert!(matches!(
            gateway.put_claim(0, object_id, binding, 100),
            Ok(PutClaimOk::Claimed)
        ));

        let full = gateway.prepared_full_drain();
        let delta = gateway.prepared_drain();
        let mut full_sim = SqlSim::new(before.clone());
        let full_plan = generate_delta_plan(&full.snapshot, &full.dirty, full.chain_start);
        full_sim.apply(&full_plan, &full.snapshot, full.chain_start);
        let mut delta_sim = SqlSim::new(before);
        let delta_plan = generate_delta_plan(&delta.snapshot, &delta.dirty, delta.chain_start);
        delta_sim.apply(&delta_plan, &delta.snapshot, delta.chain_start);

        assert_eq!(delta_sim.hydrate(), full_sim.hydrate());
    }

    #[test]
    fn command_prefix_roundtrip_and_rejected_drop() {
        let mut gateway = Gateway::load(GatewayState::from_hydration(GatewayHydration {
            account_generation: 7,
            reseed_inventory_pending: true,
            session_roots_attested: std::collections::BTreeMap::from([(
                [6; 16],
                std::collections::BTreeSet::new(),
            )]),
            session_roots_attest_info: std::collections::BTreeMap::from([(
                [6; 16],
                engram_core::cloud::gateway::SessionRootsAttestInfo {
                    signer_pseudonym: [6; 16],
                    received_at_ms: 9,
                    live_count: 0,
                    retired_count: 0,
                    roots_digest: [8; 32],
                },
            )]),
            ..Default::default()
        }))
        .unwrap();
        let mut sim = SqlSim::new(gateway.snapshot());
        gateway
            .reseed_register_object(
                7,
                [1; 16],
                Some(engram_core::envelope::ObjectType::Token as u8),
                10,
                [2; 32],
                1,
            )
            .unwrap();
        roundtrip(&mut gateway, &mut sim);
        assert!(sim.hydrate().session_index_incomplete);
        assert_eq!(
            sim.hydrate().session_roots_attested,
            gateway.snapshot().session_roots_attested
        );
        assert_eq!(
            sim.hydrate().session_roots_attest_info,
            gateway.snapshot().session_roots_attest_info
        );
        gateway.reseed_register_retired(7, [3; 16]).unwrap();
        roundtrip(&mut gateway, &mut sim);
        assert!(gateway
            .reseed_register_object(8, [4; 16], None, 1, [5; 32], 2)
            .is_err());
        assert_eq!(sim.hydrate(), gateway.snapshot());
        gateway.complete_reseed_inventory(7).unwrap();
        roundtrip(&mut gateway, &mut sim);
    }

    #[test]
    fn real_process_command_prefix_roundtrip() {
        use ed25519_dalek::SigningKey;
        use engram_core::client_ops::{
            control_append, gc_plan, genesis_create, journal_intent_append, lease_acquire,
            manifest_head_cas, object_reserve, restore_pin_release, restore_pin_set, OpContext,
            WireRef,
        };
        use engram_core::cloud::gateway::{GcCandidate, GcPlan, GC_GRACE_MS};
        use engram_core::control::{record_to_bytes, sign_record, RecordBody};
        use engram_core::envelope::ObjectType;

        let device = SigningKey::from_bytes(&[1; 32]);
        let recovery = SigningKey::from_bytes(&[9; 32]);
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0xCC; 32],
                ts: 1,
            },
        );
        let mut initial = GatewayHydration {
            quota_bytes: 1 << 30,
            used_bytes: 256,
            upload_seq_hi: 1,
            ..Default::default()
        };
        initial.objects.insert(
            [0x32; 16],
            ObjectRow {
                bytes: 256,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                wire_b3: [6; 32],
                state: ObjectState::Live,
            },
        );
        let mut gateway = Gateway::load(GatewayState::from_hydration(initial)).unwrap();
        let mut sim = SqlSim::new(gateway.snapshot());
        let mut context = OpContext {
            account_id: [0xAA; 16],
            control_head: [0; 32],
            account_generation: 0,
            // In-window for the simulated clock (the gateway caps the
            // declared freshness window server-side).
            expiry_do_ms: 120_000,
        };
        let mut nonce = 0u8;
        let mut next_nonce = || {
            nonce = nonce.wrapping_add(1);
            [nonce; 24]
        };

        let body = genesis_create(&device, &context, record_to_bytes(&genesis), next_nonce());
        let GatewayOk::GenesisCreated { head } = gateway.process(&body, 100).unwrap() else {
            panic!("genesis")
        };
        context.control_head = head;
        roundtrip(&mut gateway, &mut sim);

        let device2 = SigningKey::from_bytes(&[2; 32]);
        let add = sign_record(
            head,
            1,
            &device,
            RecordBody::RosterAdd {
                new_pubkey: device2.verifying_key().to_bytes(),
                device_pseudonym: [2; 16],
                ts: 2,
            },
        );
        let body = control_append(&device, &context, record_to_bytes(&add), next_nonce());
        let GatewayOk::ControlAppended { head, .. } = gateway.process(&body, 100).unwrap() else {
            panic!("roster add")
        };
        context.control_head = head;
        roundtrip(&mut gateway, &mut sim);

        let body = object_reserve(
            &device,
            &context,
            [0x10; 16],
            0,
            [0x77; 32],
            4096,
            &[],
            &[[0x20; 16]],
            next_nonce(),
        );
        assert_eq!(gateway.process(&body, 100).unwrap(), GatewayOk::Reserved);
        roundtrip(&mut gateway, &mut sim);
        let binding = UploadBinding {
            pub_id: Some([0x10; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 4096,
            wire_b3: [3; 32],
        };
        assert_eq!(
            gateway
                .put_claim(0, [0x20; 16], binding.clone(), 100)
                .unwrap(),
            PutClaimOk::Claimed
        );
        roundtrip(&mut gateway, &mut sim);
        gateway.put_finalize(0, [0x20; 16], &binding, 100).unwrap();
        assert_eq!(gateway.prepared_drain().dirty.usage.r2_class_a_ops, 1);
        roundtrip(&mut gateway, &mut sim);

        let body = manifest_head_cas(
            &device,
            &context,
            [1; 16],
            [0x10; 16],
            0,
            None,
            &WireRef {
                object_id: [0x20; 16],
                commit_hash: [0x21; 32],
                key_epoch: 0,
                encoding_id: 1,
            },
            next_nonce(),
        );
        assert_eq!(gateway.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        roundtrip(&mut gateway, &mut sim);
        assert_eq!(
            sim.hydrate().head_closures.get(&[1; 16]).unwrap(),
            &BTreeSet::from([[0x20; 16]])
        );

        let body = object_reserve(
            &device,
            &context,
            [0x11; 16],
            0,
            [0x78; 32],
            128,
            &[],
            &[[0x30; 16]],
            next_nonce(),
        );
        assert_eq!(gateway.process(&body, 100).unwrap(), GatewayOk::Reserved);
        roundtrip(&mut gateway, &mut sim);
        let journal_binding = UploadBinding {
            pub_id: None,
            attempt: 0,
            object_type: ObjectType::JournalIntent as u8,
            bytes: 128,
            wire_b3: [4; 32],
        };
        assert_eq!(
            gateway
                .put_claim(0, [0x30; 16], journal_binding.clone(), 100)
                .unwrap(),
            PutClaimOk::Claimed
        );
        roundtrip(&mut gateway, &mut sim);
        gateway
            .put_finalize(0, [0x30; 16], &journal_binding, 100)
            .unwrap();
        roundtrip(&mut gateway, &mut sim);
        let body =
            journal_intent_append(&device, &context, [1; 16], 0, [0x30; 16], 1, next_nonce());
        assert!(matches!(
            gateway.process(&body, 100),
            Ok(GatewayOk::IntentRegistered { .. })
        ));
        roundtrip(&mut gateway, &mut sim);
        let body = restore_pin_set(
            &device,
            &context,
            [0x44; 16],
            3_600_000,
            &[[0x20; 16]],
            next_nonce(),
        );
        assert!(matches!(
            gateway.process(&body, 100),
            Ok(GatewayOk::PinSet { .. })
        ));
        roundtrip(&mut gateway, &mut sim);
        let body = restore_pin_release(&device, &context, [0x44; 16], next_nonce());
        assert!(matches!(
            gateway.process(&body, 100),
            Ok(GatewayOk::PinReleased { .. })
        ));
        roundtrip(&mut gateway, &mut sim);
        let body = lease_acquire(&device, &context, [0x55; 16], next_nonce());
        assert!(matches!(
            gateway.process(&body, 100),
            Ok(GatewayOk::LeaseAcquired { .. })
        ));
        roundtrip(&mut gateway, &mut sim);
        let current = sim.hydrate();
        let lease = current.sweep.lease.clone().unwrap();
        let mut quarantine = GcPlan {
            snapshot_digest: gateway.snapshot_digest(lease.lease_id).unwrap(),
            phase: 1,
            lease_id: lease.lease_id,
            sweep_epoch: lease.sweep_epoch,
            inventory_cutoff: lease.inventory_cutoff,
            chain_seq: 2,
            chain_parent: context.control_head,
            gc_protection_generation: current.gc_protection_generation,
            session_protection_generation: current.session_protection_generation,
            expected_pin_generation: current.pin_generation,
            expected_heads: current.heads.clone(),
            candidates: vec![GcCandidate {
                object_id: [0x32; 16],
                object_type: ObjectType::Chunk as u8,
                upload_seq: current.objects[&[0x32; 16]].upload_seq,
                quarantined_at_ms: None,
                q_plan_digest: None,
            }],
            client_live_set_digest: [0; 32],
            q_plan_digest: None,
            plan_digest: [0; 32],
        };
        quarantine.plan_digest = quarantine
            .compute_digest(
                context.account_id,
                context.account_generation,
                device.verifying_key().to_bytes(),
            )
            .unwrap();
        let gc_record = sign_record(
            quarantine.chain_parent,
            2,
            &device,
            RecordBody::GcPlan {
                plan_digest: quarantine.plan_digest,
                sweep_epoch: quarantine.sweep_epoch,
                ts: 3,
            },
        );
        let body = control_append(&device, &context, record_to_bytes(&gc_record), next_nonce());
        let GatewayOk::ControlAppended { head, .. } = gateway.process(&body, 100).unwrap() else {
            panic!("gc record")
        };
        context.control_head = head;
        roundtrip(&mut gateway, &mut sim);
        let body = gc_plan(&device, &context, &quarantine, next_nonce()).unwrap();
        let quarantine_result = gateway.process(&body, 100);
        assert!(
            matches!(quarantine_result, Ok(GatewayOk::Quarantined { .. })),
            "{quarantine_result:?}"
        );
        roundtrip(&mut gateway, &mut sim);
        let body = object_reserve(
            &device,
            &context,
            [0x13; 16],
            0,
            [0x80; 32],
            1,
            &[],
            &[[0x40; 16]],
            next_nonce(),
        );
        assert_eq!(gateway.process(&body, 100).unwrap(), GatewayOk::Reserved);
        roundtrip(&mut gateway, &mut sim);
        let future = 100 + GC_GRACE_MS + 100;
        // The clock jumps past the GC grace; stamp an envelope expiry
        // that is fresh RELATIVE to that clock (server-capped window).
        context.expiry_do_ms = future + 120_000;
        let body = lease_acquire(&device, &context, [0x56; 16], next_nonce());
        assert!(matches!(
            gateway.process(&body, future),
            Ok(GatewayOk::LeaseAcquired { .. })
        ));
        roundtrip(&mut gateway, &mut sim);
        let current = sim.hydrate();
        let lease = current.sweep.lease.clone().unwrap();
        let q_row = current.objects[&[0x32; 16]].state.clone();
        let (quarantined_at_ms, q_plan_digest) = match q_row {
            ObjectState::Quarantined {
                quarantined_at_ms,
                plan_digest,
            } => (quarantined_at_ms, plan_digest),
            _ => panic!("Q state"),
        };
        let mut deletion = GcPlan {
            snapshot_digest: gateway.snapshot_digest(lease.lease_id).unwrap(),
            phase: 2,
            lease_id: lease.lease_id,
            sweep_epoch: lease.sweep_epoch,
            inventory_cutoff: lease.inventory_cutoff,
            chain_seq: 3,
            chain_parent: context.control_head,
            gc_protection_generation: current.gc_protection_generation,
            session_protection_generation: current.session_protection_generation,
            expected_pin_generation: current.pin_generation,
            expected_heads: current.heads.clone(),
            candidates: vec![GcCandidate {
                object_id: [0x32; 16],
                object_type: ObjectType::Chunk as u8,
                upload_seq: current.objects[&[0x32; 16]].upload_seq,
                quarantined_at_ms: Some(quarantined_at_ms),
                q_plan_digest: Some(q_plan_digest),
            }],
            client_live_set_digest: [0; 32],
            q_plan_digest: Some(q_plan_digest),
            plan_digest: [0; 32],
        };
        deletion.plan_digest = deletion
            .compute_digest(
                context.account_id,
                context.account_generation,
                device.verifying_key().to_bytes(),
            )
            .unwrap();
        let gc_record = sign_record(
            deletion.chain_parent,
            3,
            &device,
            RecordBody::GcPlan {
                plan_digest: deletion.plan_digest,
                sweep_epoch: deletion.sweep_epoch,
                ts: future,
            },
        );
        let body = control_append(&device, &context, record_to_bytes(&gc_record), next_nonce());
        let GatewayOk::ControlAppended { head, .. } = gateway.process(&body, future).unwrap()
        else {
            panic!("D gc record")
        };
        context.control_head = head;
        roundtrip(&mut gateway, &mut sim);
        let body = gc_plan(&device, &context, &deletion, next_nonce()).unwrap();
        assert!(matches!(
            gateway.process(&body, future),
            Ok(GatewayOk::DeletePending { .. })
        ));
        roundtrip(&mut gateway, &mut sim);
        let entry = sim.hydrate().pending_r2_delete[&[0x32; 16]].clone();
        gateway
            .validate_delete_token(context.account_generation, [0x32; 16], &entry)
            .unwrap();
        gateway
            .confirm_r2_delete(context.account_generation, [0x32; 16], &entry)
            .unwrap();
        roundtrip(&mut gateway, &mut sim);

        let bad_context = OpContext {
            account_generation: 99,
            ..context
        };
        let bad = object_reserve(
            &device,
            &bad_context,
            [0x99; 16],
            0,
            [0x88; 32],
            4096,
            &[],
            &[[0x30; 16]],
            next_nonce(),
        );
        assert!(gateway.process(&bad, 100).is_err());
        let committed = sim.hydrate();
        gateway = Gateway::load(GatewayState::from_hydration(committed.clone())).unwrap();
        assert_eq!(gateway.snapshot(), committed);
    }

    #[test]
    fn suppressing_each_dirty_projection_is_detected() {
        let object = ObjectRow {
            bytes: 1,
            pin_count: 0,
            object_type: 1,
            upload_seq: 1,
            wire_b3: [2; 32],
            state: ObjectState::Live,
        };
        let reservation = ReservationRow {
            pub_id: [4; 16],
            attempt: 1,
            intent_digest: [5; 32],
            bytes: 3,
            pins: vec![[1; 16]],
            upload_ids: vec![[2; 16]],
            state: 0,
            expires_do_ms: 9,
        };
        let mut target = GatewayHydration {
            account_generation: 1,
            chain: vec![vec![9]],
            chain_committed_at: BTreeMap::from([(0, 10)]),
            nonces: BTreeMap::from([([6; 24], 11)]),
            heads: BTreeMap::from([([3; 16], ([1; 16], [7; 32], 1, 1))]),
            reservations: BTreeMap::from([(([4; 16], 1), reservation)]),
            objects: BTreeMap::from([([1; 16], object)]),
            retired_ids: BTreeSet::from([[2; 16]]),
            pending_r2_delete: BTreeMap::from([(
                [7; 16],
                DeleteQueueEntry {
                    account_generation: 1,
                    delete_token: [8; 16],
                    object_type: 1,
                    bytes: 1,
                    wire_b3: [2; 32],
                },
            )]),
            restore_pins: BTreeMap::from([(
                [8; 16],
                RestorePinRow {
                    object_ids: BTreeSet::from([[1; 16]]),
                    expires_do_ms: 12,
                },
            )]),
            journal_intents: BTreeMap::from([([5; 16], vec![(0, [1; 16], 1)])]),
            reseed_unconfirmed: Some(BTreeSet::from([[10; 16]])),
            applied_plans: BTreeMap::from([(
                [9; 32],
                AppliedPlan {
                    phase: 1,
                    chain_seq: 0,
                    affected_count: 1,
                    applied_at_ms: 10,
                },
            )]),
            ..Default::default()
        };
        target
            .head_closures
            .insert([3; 16], BTreeSet::from([[1; 16]]));
        let base = GatewayHydration::default();
        let mut dirty = DirtySet::default();
        dirty.objects.insert([1; 16]);
        dirty.retired.insert([2; 16]);
        dirty.heads.insert([3; 16]);
        dirty.reservation_parents.insert(([4; 16], 1));
        dirty.reservation_children.insert(([4; 16], 1));
        dirty.intents.insert(([5; 16], 0));
        dirty.chain_appended_from = Some(0);
        dirty.nonces_touched.insert([6; 24]);
        dirty.delete_queue.insert([7; 16]);
        dirty.pins.insert([8; 16]);
        dirty.applied_plans.insert([9; 32]);
        dirty.reseed_unconfirmed_touched = true;
        dirty.registers = true;
        let cases = [
            "objects",
            "retired",
            "heads",
            "reservation_parents",
            "reservation_children",
            "intents",
            "chain",
            "nonces",
            "delete_queue",
            "pins",
            "applied_plans",
            "reseed_unconfirmed",
            "registers",
        ];
        for case in cases {
            let mut omitted = dirty.clone();
            match case {
                "objects" => omitted.objects.clear(),
                "retired" => omitted.retired.clear(),
                "heads" => omitted.heads.clear(),
                "reservation_parents" => omitted.reservation_parents.clear(),
                "reservation_children" => omitted.reservation_children.clear(),
                "intents" => omitted.intents.clear(),
                "chain" => omitted.chain_appended_from = None,
                "nonces" => omitted.nonces_touched.clear(),
                "delete_queue" => omitted.delete_queue.clear(),
                "pins" => omitted.pins.clear(),
                "applied_plans" => omitted.applied_plans.clear(),
                "reseed_unconfirmed" => omitted.reseed_unconfirmed_touched = false,
                "registers" => omitted.registers = false,
                _ => unreachable!(),
            }
            let mut sim = SqlSim::new(base.clone());
            let mut plan = super::generate_delta_plan(&target, &omitted, None);
            if case == "registers" {
                plan.retain(|operation| !matches!(operation, super::DeltaOp::Registers));
            }
            sim.apply(&plan, &target, None);
            assert_ne!(
                sim.hydrate(),
                target,
                "journal omission {case} was not detected"
            );
        }
    }

    #[test]
    fn migrated_register_json_defaults_new_usage_and_migration_tail_state() {
        let mut old = serde_json::to_value(register_state(
            &GatewayHydration::default(),
            StorageFoldState::default(),
            0,
        ))
        .unwrap();
        old.as_object_mut()
            .unwrap()
            .remove("usage_emitted_watermark");
        old.as_object_mut().unwrap().remove("usage_fold");
        old.as_object_mut()
            .unwrap()
            .remove("migration_registration_frontiers");
        let register: RegisterState = decode(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(register.usage_emitted_watermark, 0);
        assert_eq!(register.usage_fold, StorageFoldState::default());
        assert!(register.migration_registration_frontiers.is_empty());
    }

    #[test]
    fn migration_decision_table_is_fail_closed() {
        assert_eq!(
            super::migration_decision(None, false),
            super::MigrationDecision::Fresh
        );
        assert_eq!(
            super::migration_decision(Some(2), true),
            super::MigrationDecision::V2
        );
        assert_eq!(
            super::migration_decision(Some(4), true),
            super::MigrationDecision::Unknown
        );
        assert_eq!(
            super::migration_decision(None, true),
            super::MigrationDecision::Unknown
        );
    }

    #[test]
    fn trailing_chain_keys_have_null_commitment() {
        let coverage = BTreeMap::from([(String::from("0"), 10u64)]);
        assert_eq!(super::migrated_commitment(&coverage, 0), Some(10));
        assert_eq!(super::migrated_commitment(&coverage, 1), None);
    }

    #[test]
    fn u64_storage_is_big_endian() {
        assert_eq!(super::be(0x0102), vec![0, 0, 0, 0, 0, 0, 1, 2]);
    }

    #[test]
    fn delta_plan_is_proportional_to_dirty_keys() {
        let view = engram_core::cloud::gateway::GatewayHydration::default();
        let mut dirty = engram_core::cloud::gateway::DirtySet::default();
        dirty.objects.insert([7; 16]);
        dirty.nonces_touched.insert([8; 24]);
        // Registers and the bounded mint-state singleton are fixed overhead;
        // the remaining operations stay proportional to the two dirty keys.
        assert_eq!(super::generate_delta_plan(&view, &dirty, None).len(), 4);
    }

    #[test]
    fn reclamation_migrations_are_reserved_after_the_recorded_v4_head() {
        assert_eq!(CURRENT_MIGRATIONS_HEAD, V4_SCHEMA);
        assert_eq!(MIGRATIONS, &[5, 6, 7]);
        assert_eq!(MIGRATIONS_HEAD, *MIGRATIONS.last().unwrap());
    }

    #[test]
    fn registry_rows_round_trip_through_the_sealed_delta_plan() {
        let device = [1; 16];
        let manifest = [2; 16];
        let key = (device, 9);
        let entry = GenerationEntry {
            device,
            rank: key.1,
            manifest_id: manifest,
            parent_manifest: [3; 16],
            closure: BTreeSet::from([[4; 16], manifest]),
            closure_bytes: 44,
            state: EntryState::DeletePending,
            registered_at_ms: 55,
            quarantined_at_ms: Some(66),
            q_plan_digest: Some([7; 32]),
            delete_completion: Some(2),
        };
        let mut target = GatewayHydration::default();
        target.generation_registry.insert(key, entry.clone());
        target.delete_attribution.insert([4; 16], (device, key.1));
        target.retire_receipts.insert(
            [8; 32],
            RetireReceipt {
                phase: 2,
                candidate_count: 1,
                recorded_at_ms: 77,
            },
        );
        target.rank_hi.insert(device, key.1);
        target.retention_n = 1;
        target.retention_migration_pending = true;
        target.migration_pending_devices.insert(device);
        target
            .migration_registration_frontiers
            .insert(device, manifest);
        target.retention_registry_generation.insert(device, 3);
        target.registry_incomplete.insert(device);

        let mut dirty = DirtySet::default();
        dirty.generation_registry.insert(key);
        dirty.delete_attribution.insert([4; 16]);
        dirty.retire_receipts.insert([8; 32]);
        dirty.rank_hi.insert(device);
        let plan = super::generate_delta_plan(&target, &dirty, None);
        assert!(plan
            .iter()
            .any(|op| matches!(op, DeltaOp::GenerationRegistry(key) if *key == (device, 9))));
        assert!(plan
            .iter()
            .any(|op| matches!(op, DeltaOp::DeleteAttribution(id) if *id == [4; 16])));
        assert!(plan
            .iter()
            .any(|op| matches!(op, DeltaOp::RetireReceipt(digest) if *digest == [8; 32])));
        assert!(plan
            .iter()
            .any(|op| matches!(op, DeltaOp::RankHi(id) if *id == device)));

        let mut sim = SqlSim::new(GatewayHydration::default());
        sim.apply(&plan, &target, None);
        assert_eq!(sim.hydrate().generation_registry.get(&key), Some(&entry));
        assert_eq!(sim.hydrate().delete_attribution[&[4; 16]], (device, key.1));
        assert_eq!(sim.hydrate().retire_receipts[&[8; 32]].phase, 2);
        assert_eq!(sim.hydrate().rank_hi[&device], key.1);
        assert!(sim.hydrate().retention_migration_pending);
        assert_eq!(
            sim.hydrate().migration_registration_frontiers[&device],
            manifest
        );
        assert!(sim.hydrate().registry_incomplete.contains(&device));
    }

    #[test]
    fn scale_probe_keeps_delta_plan_small() {
        let mut target = GatewayHydration::default();
        for index in 0..50_000u32 {
            let mut object_id = [0u8; 16];
            object_id[..4].copy_from_slice(&index.to_be_bytes());
            target.objects.insert(
                object_id,
                ObjectRow {
                    bytes: 1,
                    pin_count: 1,
                    object_type: 1,
                    upload_seq: index as u64,
                    wire_b3: [index as u8; 32],
                    state: ObjectState::Live,
                },
            );
        }
        let reservation_key = ([4; 16], 1);
        let reservation = ReservationRow {
            pub_id: reservation_key.0,
            attempt: 1,
            intent_digest: [5; 32],
            bytes: 1 << 20,
            pins: vec![[1; 16]],
            upload_ids: (0..(1 << 20))
                .map(|value| {
                    let mut id = [0u8; 16];
                    id[..4].copy_from_slice(&(value as u32).to_be_bytes());
                    id
                })
                .collect(),
            state: 0,
            expires_do_ms: 10,
        };
        target.reservations.insert(reservation_key, reservation);
        target.heads.insert([3; 16], ([1; 16], [7; 32], 1, 1));
        target
            .head_closures
            .insert([3; 16], BTreeSet::from([[1; 16], [2; 16]]));
        let mut dirty = DirtySet::default();
        dirty.objects.insert([1; 16]);
        dirty.reservation_parents.insert(reservation_key);
        dirty.reservation_children.insert(reservation_key);
        dirty.heads.insert([3; 16]);
        let plan = super::generate_delta_plan(&target, &dirty, None);
        assert!(
            plan.len() < 10,
            "delta plan unexpectedly scales with state: {}",
            plan.len()
        );
        let mut sim = SqlSim::new(GatewayHydration::default());
        sim.apply(&plan, &target, None);
        assert_eq!(
            sim.hydrate().objects.get(&[1; 16]),
            target.objects.get(&[1; 16])
        );
        assert_eq!(
            sim.hydrate().reservations.get(&reservation_key),
            target.reservations.get(&reservation_key)
        );
        assert_eq!(sim.hydrate().head_closures, target.head_closures);
    }

    #[test]
    fn finalized_reservation_children_are_deleted_during_delta_hydration() {
        let key = ([4; 16], 1);
        let mut source = GatewayHydration::default();
        source.reservations.insert(
            key,
            ReservationRow {
                pub_id: key.0,
                attempt: key.1,
                intent_digest: [5; 32],
                bytes: 1,
                pins: Vec::new(),
                upload_ids: Vec::new(),
                state: 1,
                expires_do_ms: 10,
            },
        );
        source
            .head_closures
            .insert([3; 16], BTreeSet::from([[7; 16]]));
        let mut hydrated = GatewayHydration::default();
        hydrated.reservations.insert(
            key,
            ReservationRow {
                pins: vec![[1; 16]],
                upload_ids: vec![[2; 16]],
                ..source.reservations[&key].clone()
            },
        );
        let mut dirty = DirtySet::default();
        dirty.reservation_parents.insert(key);
        dirty.reservation_children.insert(key);
        dirty.heads.insert([3; 16]);
        let plan = super::generate_delta_plan(&source, &dirty, None);
        let mut sim = SqlSim::new(hydrated);
        sim.apply(&plan, &source, None);
        let result = sim.hydrate();
        assert!(result.reservations[&key].pins.is_empty());
        assert!(result.reservations[&key].upload_ids.is_empty());
        assert_eq!(result.head_closures, source.head_closures);
    }

    #[test]
    fn delta_plan_covers_every_journal_projection() {
        let mut view = engram_core::cloud::gateway::GatewayHydration::default();
        view.chain.push(vec![1]);
        let mut dirty = engram_core::cloud::gateway::DirtySet::default();
        dirty.objects.insert([1; 16]);
        dirty.retired.insert([2; 16]);
        dirty.heads.insert([3; 16]);
        dirty.reservation_parents.insert(([4; 16], 1));
        dirty.reservation_children.insert(([4; 16], 1));
        dirty.intents.insert(([5; 16], 2));
        dirty.chain_appended_from = Some(0);
        dirty.nonces_touched.insert([6; 24]);
        dirty.delete_queue.insert([7; 16]);
        dirty.pins.insert([8; 16]);
        dirty.reseed_unconfirmed_touched = true;
        dirty.applied_plans.insert([9; 32]);
        let plan = super::generate_delta_plan(&view, &dirty, None);
        assert!(plan
            .iter()
            .any(|op| matches!(op, super::DeltaOp::ReseedUnconfirmed)));
        assert!(plan.iter().any(|op| matches!(op, super::DeltaOp::Chain(0))));
        assert!(plan
            .iter()
            .any(|op| matches!(op, super::DeltaOp::MintState)));
        assert!(plan
            .iter()
            .any(|op| matches!(op, super::DeltaOp::RosterProjection)));
        assert_eq!(plan.len(), 15);
    }
}

#[cfg(test)]
mod gc_scan_plan_tests {
    use super::*;
    use engram_core::cloud::gateway::{GatewayState, SweepState};
    use rusqlite::{params, Connection};

    fn scan_plan(connection: &Connection) -> Vec<String> {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {GC_SNAPSHOT_SCAN}"))
            .expect("the shipped GC scan must be valid SQL");
        statement
            .query_map(
                params![
                    SESSION_PROTECTION_RELEASED as i64,
                    be(0),
                    be(u64::MAX),
                    Option::<Vec<u8>>::None,
                    GC_SNAPSHOT_SCAN_BATCH_SIZE as i64,
                ],
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap()
    }

    fn migrate_registry_closures(connection: &Connection) -> std::result::Result<(), String> {
        run_registry_closure_blob_migration(
            &mut |statement| {
                connection
                    .execute_batch(statement)
                    .map_err(|error| error.to_string())
            },
            &mut |query| {
                connection
                    .query_row(query, [], |row| row.get::<_, i64>(0))
                    .map(|count| count as u64)
                    .map_err(|error| error.to_string())
            },
            str::to_owned,
        )
    }

    fn old_registry_closure_schema(connection: &Connection) {
        connection
            .execute_batch(
                "DROP INDEX IF EXISTS generation_registry_closures_by_object;
                 DROP TABLE IF EXISTS generation_registry_closures;
                 CREATE TABLE generation_registry_closures (device_pseudonym BLOB NOT NULL, rank BLOB NOT NULL, object_id TEXT NOT NULL, PRIMARY KEY (device_pseudonym, rank, object_id));
                 CREATE INDEX generation_registry_closures_by_object ON generation_registry_closures(object_id, device_pseudonym, rank);",
            )
            .unwrap();
    }

    fn gc_rows(connection: &Connection, query: &str, upload_seq_hi: u64) -> Vec<GcSnapshotRow> {
        let mut statement = connection.prepare(query).unwrap();
        statement
            .query_map(
                params![
                    SESSION_PROTECTION_RELEASED as i64,
                    be(0),
                    be(upload_seq_hi),
                    Option::<Vec<u8>>::None,
                    GC_SNAPSHOT_SCAN_BATCH_SIZE as i64,
                ],
                |row| {
                    let object_id: Vec<u8> = row.get(0)?;
                    let state: i64 = row.get(2)?;
                    Ok(GcSnapshotRow {
                        object_id: object_id.try_into().unwrap(),
                        object_type: row.get::<_, i64>(1)? as u8,
                        state: match state {
                            0 => ObjectState::UploadPending,
                            1 => ObjectState::Live,
                            2 => ObjectState::Quarantined {
                                plan_digest: row
                                    .get::<_, Option<Vec<u8>>>(6)?
                                    .unwrap()
                                    .try_into()
                                    .unwrap(),
                                quarantined_at_ms: u64be(
                                    &row.get::<_, Option<Vec<u8>>>(5)?.unwrap(),
                                )
                                .unwrap(),
                            },
                            3 => ObjectState::DeletePending,
                            _ => unreachable!(),
                        },
                        wire_bytes: u64be(&row.get::<_, Vec<u8>>(3)?).unwrap(),
                        upload_seq: u64be(&row.get::<_, Vec<u8>>(4)?).unwrap(),
                        gc_protected: row.get::<_, i64>(7)? != 0,
                        q_plan_digest: None,
                        quarantined_at_ms: None,
                        delete_not_before_ms: None,
                    })
                },
            )
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap()
    }

    #[test]
    fn text_closure_migration_preserves_count_and_logical_membership() {
        let db = Connection::open_in_memory().unwrap();
        old_registry_closure_schema(&db);
        let source = [
            ([0xA1; 16], be(1), [0x01; 16]),
            ([0xA1; 16], be(1), [0x7F; 16]),
            ([0xB2; 16], be(9), [0xE3; 16]),
        ];
        for (device, rank, object_id) in &source {
            db.execute(
                "INSERT INTO generation_registry_closures(device_pseudonym,rank,object_id) VALUES(?1,?2,?3)",
                params![
                    device.to_vec(),
                    rank,
                    object_id
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect::<String>(),
                ],
            )
            .unwrap();
        }

        migrate_registry_closures(&db).expect("valid TEXT rows must migrate");

        let declared_type: String = db
            .query_row(
                "SELECT type FROM pragma_table_info('generation_registry_closures') WHERE name='object_id'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(declared_type, "BLOB");
        let count: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM generation_registry_closures",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, source.len() as i64);
        let mut rows = db
            .prepare("SELECT device_pseudonym,rank,object_id FROM generation_registry_closures")
            .unwrap();
        let membership = rows
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .unwrap()
            .collect::<std::result::Result<BTreeSet<_>, _>>()
            .unwrap();
        let expected = source
            .iter()
            .map(|(device, rank, object_id)| (device.to_vec(), rank.clone(), object_id.to_vec()))
            .collect::<BTreeSet<_>>();
        assert_eq!(membership, expected);
    }

    #[test]
    fn text_closure_migration_rejects_an_unconvertible_row_without_dropping_it() {
        let db = Connection::open_in_memory().unwrap();
        old_registry_closure_schema(&db);
        db.execute(
            "INSERT INTO generation_registry_closures(device_pseudonym,rank,object_id) VALUES(?1,?2,'not-a-16-byte-object-id')",
            params![vec![0xA1u8; 16], be(1)],
        )
        .unwrap();

        let error = migrate_registry_closures(&db).unwrap_err();
        assert!(
            error.contains("cannot be converted"),
            "unexpected migration refusal: {error}"
        );
        let surviving: String = db
            .query_row(
                "SELECT object_id FROM generation_registry_closures",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(surviving, "not-a-16-byte-object-id");
    }

    #[test]
    fn registry_closure_backfill_writes_blob_object_ids() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).expect("schema must build");
        let object_id = [0xD4; 16];
        db.execute(
            "INSERT INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?1,?2,?3,?4,?5,?6,0,?7,NULL,NULL,NULL)",
            params![
                vec![0xA1u8; 16],
                be(1),
                vec![0xB2u8; 16],
                vec![0u8; 16],
                encode(&BTreeSet::from([object_id])).unwrap(),
                be(1),
                be(1),
            ],
        )
        .unwrap();
        let invalid: i64 = db
            .query_row(
                &invalid_registry_closure_members_count_sql(false),
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(invalid, 0, "the fixture must reach the backfill write");
        db.execute(&registry_closure_backfill_sql(false), [])
            .expect("registry closure index must backfill");

        let (storage_type, stored): (String, Vec<u8>) = db
            .query_row(
                "SELECT typeof(object_id),object_id FROM generation_registry_closures",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(storage_type, "blob");
        assert_eq!(stored, object_id);
    }

    /// The GC inventory scan must never sort or scan a closure table. It is
    /// executed once per 256-row batch and there are ~1,864 batches on a
    /// 477k-row account, so either operation would exceed the Durable Object's
    /// CPU ceiling.
    #[test]
    fn gc_inventory_scan_uses_indexed_registry_lookup_without_sorting() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).expect("schema must build");
        let plan = scan_plan(&db);
        let plan_text = plan.join("\n");
        println!("{plan_text}");

        assert!(
            plan_text.contains("SEARCH") || plan_text.contains("SCAN"),
            "EXPLAIN returned no access path; the instrument failed rather than the query passing:\n{plan_text}"
        );
        assert!(
            !plan_text.contains("TEMP B-TREE"),
            "the GC inventory scan must not sort:\n{plan_text}"
        );
        assert!(
            plan_text.contains("object_id>"),
            "the inventory must be driven by object ID order:\n{plan_text}"
        );
        assert!(
            !GC_SNAPSHOT_SCAN.contains("hex(o.object_id)")
                && GC_SNAPSHOT_SCAN.contains("grc.object_id=o.object_id"),
            "registry closure membership must compare BLOB ids directly"
        );
        assert!(
            plan_text.contains("generation_registry_by_state_entry (state=?)"),
            "registry protection must start from the three protected lifecycle states:\n{plan_text}"
        );
        assert!(
            plan_text.contains("sqlite_autoindex_generation_registry_closures_1 (device_pseudonym=? AND rank=? AND object_id=?)"),
            "registry membership must use the closure primary-key index:\n{plan_text}"
        );
        assert!(
            !plan_text.contains("SCAN grc")
                && !plan_text.contains("SCAN generation_registry_closures"),
            "registry closure membership must not scan per inventory row:\n{plan_text}"
        );
    }

    #[test]
    fn sql_and_gateway_registry_protection_sets_and_digests_match_before_and_after_blob_migration()
    {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).expect("schema must build");
        old_registry_closure_schema(&db);
        let device = [0xA0; 16];
        let states = [
            EntryState::ActiveRetained,
            EntryState::RetirementEligible,
            EntryState::Quarantined,
            EntryState::DeletePending,
            EntryState::RetiredMetadata,
        ];
        let mut view = GatewayHydration {
            upload_seq_hi: 6,
            sweep: SweepState {
                sweep_epoch: 9,
                ..Default::default()
            },
            ..Default::default()
        };

        for (index, state) in states.into_iter().enumerate() {
            let rank = index as u64;
            let object_id = [0x10 + index as u8; 16];
            let object = ObjectRow {
                bytes: 100 + rank,
                pin_count: 0,
                object_type: 0,
                upload_seq: rank + 1,
                wire_b3: [0x80 + index as u8; 32],
                state: ObjectState::Live,
            };
            let entry = GenerationEntry {
                device,
                rank,
                manifest_id: [0x30 + index as u8; 16],
                parent_manifest: [0; 16],
                closure: BTreeSet::from([object_id]),
                closure_bytes: object.bytes,
                state,
                registered_at_ms: 1,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            };
            view.objects.insert(object_id, object.clone());
            view.generation_registry
                .insert((device, rank), entry.clone());
            db.execute(
                "INSERT INTO objects(object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding) VALUES(?1,?2,?3,?4,?5,?6,?7,NULL,NULL,NULL)",
                params![
                    object_id.to_vec(),
                    object.object_type as i64,
                    1i64,
                    be(object.bytes),
                    object.wire_b3.to_vec(),
                    be(object.upload_seq),
                    0i64,
                ],
            )
            .unwrap();
            db.execute(
                "INSERT INTO generation_registry(device_pseudonym,rank,manifest_id,parent_manifest,closure,closure_bytes,state,registered_at_ms,quarantined_at_ms,q_plan_digest,delete_completion) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,NULL)",
                params![
                    device.to_vec(),
                    be(rank),
                    entry.manifest_id.to_vec(),
                    entry.parent_manifest.to_vec(),
                    encode(&entry.closure).unwrap(),
                    be(entry.closure_bytes),
                    entry_state_sql(entry.state),
                    be(entry.registered_at_ms),
                ],
            )
            .unwrap();
            db.execute(
                "INSERT INTO generation_registry_closures(device_pseudonym,rank,object_id) VALUES(?1,?2,?3)",
                params![
                    device.to_vec(),
                    be(rank),
                    object_id
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect::<String>(),
                ],
            )
            .unwrap();
        }
        let dead_id = [0x20; 16];
        let dead = ObjectRow {
            bytes: 200,
            pin_count: 0,
            object_type: 0,
            upload_seq: 6,
            wire_b3: [0x90; 32],
            state: ObjectState::Live,
        };
        view.objects.insert(dead_id, dead.clone());
        db.execute(
            "INSERT INTO objects(object_id,object_type,state,wire_bytes,wire_b3,upload_seq,pin_count,quarantined_at_ms,q_plan_digest,binding) VALUES(?1,?2,1,?3,?4,?5,0,NULL,NULL,NULL)",
            params![
                dead_id.to_vec(),
                dead.object_type as i64,
                be(dead.bytes),
                dead.wire_b3.to_vec(),
                be(dead.upload_seq),
            ],
        )
        .unwrap();
        let text_scan = GC_SNAPSHOT_SCAN.replace(
            "grc.object_id=o.object_id",
            "grc.object_id=hex(o.object_id)",
        );
        let text_rows = gc_rows(&db, &text_scan, view.upload_seq_hi);
        migrate_registry_closures(&db).expect("TEXT projection must migrate");
        let rows = gc_rows(&db, GC_SNAPSHOT_SCAN, view.upload_seq_hi);
        assert_eq!(
            rows, text_rows,
            "BLOB migration changed the SQL snapshot projection"
        );
        let protected = rows
            .iter()
            .filter(|row| row.gc_protected)
            .map(|row| row.object_id)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            protected,
            BTreeSet::from([[0x10; 16], [0x11; 16], [0x12; 16]]),
            "only ActiveRetained, RetirementEligible, and Quarantined closures protect"
        );

        let previous_page_digest = [0xA7; 32];
        let gateway = Gateway::load(GatewayState::from_hydration(view.clone())).unwrap();
        let pure = gateway
            .gc_preview(None, previous_page_digest, 256, 4_000)
            .unwrap();
        let snapshot_digest = |snapshot_rows: &[GcSnapshotRow]| {
            let mut digest = GcSnapshotDigestBuilder::new(
                view.sweep.sweep_epoch,
                view.upload_seq_hi,
                view.pin_generation,
                view.gc_protection_generation,
                view.session_protection_generation,
                &view.heads,
                snapshot_rows.len() as u64,
            );
            for row in snapshot_rows {
                digest.append(row);
            }
            digest.finish()
        };
        let text_digest = snapshot_digest(&text_rows);
        let blob_digest = snapshot_digest(&rows);
        assert_eq!(
            blob_digest.as_slice(),
            text_digest.as_slice(),
            "the snapshot digest moved during the TEXT-to-BLOB migration"
        );
        assert_eq!(rows, pure.rows, "SQL and pure protected sets diverged");
        assert_eq!(
            blob_digest.as_slice(),
            pure.snapshot_digest.as_slice(),
            "SQL and pure snapshot digests diverged as bytes"
        );
        assert_eq!(
            gc_snapshot_page_digest(previous_page_digest, &rows).as_slice(),
            pure.page_digest.as_slice(),
            "SQL and pure page digests diverged as bytes"
        );
    }
}
