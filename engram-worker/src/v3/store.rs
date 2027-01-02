//! Synchronous SQL snapshots and atomic effects for the core v3 decisions.
//! No R2 await or admission rule belongs in this adapter.

use super::set_store::{storage_error, SetStore};
use crate::rows_sql::{SqlBackend, SqlParam, SqlRows, SQL_BIND_PARAM_CAP};
use engram_core::client_ops::PublishClaim;
use engram_core::cloud::v3::{
    closure::{Index, IndexKind},
    idset::OwnerKey,
    refusal::Refusal,
    session::{Head, Hex},
    store::*,
    Id,
};
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

const PAGE: usize = 256;
pub(crate) const BLOB_CHUNK: usize = 512 * 1024;
const MEMBERS_PER_CHUNK: usize = 8192;
const UNCHARGED_RETAIN_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Ids that one statement of `prefetch_indexes` looks up. Each adds a level to
/// the statement's expression, and Cloudflare allows 100 levels.
const INDEX_PROBES: usize = 64;

mod activation;
#[cfg(test)]
mod audit_tests;
mod claims;
mod cleanup;
#[cfg(test)]
mod cleanup_tests;
#[cfg(test)]
mod commit_floors_tests;
#[cfg(feature = "test-hooks")]
pub(super) mod cost_fixture;
#[cfg(test)]
mod memory_tests;
mod replacement;
pub(super) use replacement::set_aside_key;
pub(super) use replacement::{ReplacementOp, ReplacementReceipt};
mod stream;
#[cfg(test)]
mod stream_tests;
mod tails;
mod uncharged;

const ENTRY_FLOOR_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS v3_entry_floors (device BLOB NOT NULL, entry BLOB NOT NULL, rank INTEGER NOT NULL, released INTEGER NOT NULL, PRIMARY KEY(device,entry)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_floor_migration (id INTEGER PRIMARY KEY CHECK(id=1), device BLOB, entry BLOB) WITHOUT ROWID",
    "CREATE INDEX IF NOT EXISTS v3_entry_floors_active_rank ON v3_entry_floors(device,rank) WHERE rank<>released",
    "CREATE INDEX IF NOT EXISTS v3_entry_floors_active_entry ON v3_entry_floors(device,entry) WHERE rank>released",
];

pub(crate) use activation::{activate_claim_schema, prepare_genesis_claim_schema};

fn install_legacy_floor_schema<B: SqlBackend>(rows: &SqlRows<B>) -> crate::rows_sql::R<()> {
    if let Err(error) = rows
        .counting()
        .query_typed::<serde::de::IgnoredAny>("SELECT id FROM v3_floor_migration LIMIT 0", &[])
    {
        if !error.contains("no such table") {
            return Err(crate::rows_sql::RowsError::Storage(error));
        }
        rows.atomic(|| {
            let store = SqlStore::existing(rows);
            for ddl in ENTRY_FLOOR_SCHEMA {
                store
                    .exec(ddl, &[])
                    .map_err(|error| crate::rows_sql::RowsError::Storage(error.code().into()))?;
            }
            super::retention::begin_floor_migration(rows)
        })?;
    }
    Ok(())
}

pub const SCHEMA: &[&str] = &[
    super::set_store::SCHEMA,
    "CREATE TABLE IF NOT EXISTS v3_generations (device BLOB NOT NULL, rank INTEGER NOT NULL, manifest_id BLOB NOT NULL, commit_hash BLOB, head_hash BLOB, published_at INTEGER NOT NULL DEFAULT 0, state INTEGER NOT NULL, quarantined_at INTEGER, set_version INTEGER NOT NULL DEFAULT 0, object_count INTEGER NOT NULL, mirror_state INTEGER NOT NULL DEFAULT 0, payload BLOB NOT NULL, new_bytes INTEGER, size_bytes INTEGER, PRIMARY KEY(device,rank)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_floors (device BLOB PRIMARY KEY, floors BLOB NOT NULL DEFAULT x'', head BLOB) WITHOUT ROWID",
    ENTRY_FLOOR_SCHEMA[0],
    ENTRY_FLOOR_SCHEMA[1],
    ENTRY_FLOOR_SCHEMA[2],
    ENTRY_FLOOR_SCHEMA[3],
    "CREATE TABLE IF NOT EXISTS v3_reservations (pub_id BLOB PRIMARY KEY, device BLOB NOT NULL, state INTEGER NOT NULL, bytes INTEGER NOT NULL, unspent_allotment INTEGER NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL, sources BLOB NOT NULL, payload BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_claim_batches (domain INTEGER NOT NULL, owner BLOB NOT NULL, seq_key BLOB NOT NULL, batch_id BLOB NOT NULL, device BLOB NOT NULL, named_seq INTEGER NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL, state INTEGER NOT NULL, claims BLOB NOT NULL, states BLOB NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(domain,owner,seq_key)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_open_batches (id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_staging (pub_id BLOB NOT NULL, page INTEGER NOT NULL, bytes BLOB NOT NULL, running_hash BLOB NOT NULL, PRIMARY KEY(pub_id,page)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_sweep (id INTEGER PRIMARY KEY CHECK(id=1), epoch BLOB, phase INTEGER NOT NULL DEFAULT 0, event_seq INTEGER NOT NULL DEFAULT 0, watermark INTEGER NOT NULL DEFAULT 0, mark_time INTEGER, mark_seq INTEGER, mark_owner BLOB, candidate_owner BLOB, completed_candidate_owner BLOB, scan_cursor TEXT, output_buffer BLOB, counters BLOB, payload BLOB) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_candidates (epoch INTEGER NOT NULL, chunk INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY(epoch,chunk)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_abandoned (chunk INTEGER PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_deletion_batches (epoch BLOB NOT NULL, seq INTEGER NOT NULL, batch_id BLOB NOT NULL, state INTEGER NOT NULL, members BLOB NOT NULL, bytes INTEGER NOT NULL, decremented INTEGER NOT NULL, claimed_at INTEGER, deleted_at INTEGER, PRIMARY KEY(epoch,seq)) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_pin_events (event_seq INTEGER PRIMARY KEY, pin_id BLOB, device BLOB, rank INTEGER, payload BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_uncharged (chunk INTEGER PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_device_leases (device BLOB PRIMARY KEY, term INTEGER NOT NULL, instance_id BLOB NOT NULL, expires_at INTEGER NOT NULL, renewed_at INTEGER NOT NULL DEFAULT 0, payload BLOB NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS v3_containers (session_ref BLOB PRIMARY KEY, holder_device BLOB NOT NULL, holder_term INTEGER NOT NULL, released INTEGER NOT NULL, bind_gen INTEGER NOT NULL, token_seq INTEGER NOT NULL, token_object_id BLOB, token_digest BLOB, header_hash BLOB, set_version INTEGER NOT NULL, closure_digest BLOB NOT NULL, plane INTEGER NOT NULL DEFAULT 3, handoff_to BLOB, cut_id BLOB, parked INTEGER NOT NULL DEFAULT 0, forked INTEGER NOT NULL DEFAULT 0, payload BLOB NOT NULL, moved INTEGER, replacement_deadline INTEGER, replacement_attempt BLOB) WITHOUT ROWID",
    super::journals::TAIL_SCHEMA,
    "CREATE TABLE IF NOT EXISTS v3_index_sets (index_id BLOB PRIMARY KEY, session_ref BLOB NOT NULL, kind INTEGER NOT NULL, finalized INTEGER NOT NULL, declared_at INTEGER NOT NULL DEFAULT 0, expected_digest BLOB, expected_count INTEGER NOT NULL, last_named_at INTEGER, payload BLOB NOT NULL) WITHOUT ROWID",
    crate::rows_sql::DEVICE_NAMES_SCHEMA,
];

/// Advances the sequence the sweep's quota audit compares across an R2
/// listing. A changed value means a reservation or claim batch was written
/// while the listing was in flight, so the listed bytes cannot be compared with
/// the registers. Every writer of `v3_reservations` or `v3_claim_batches` runs
/// it once per transaction: `SqlStore::apply`, the settlement prune page and
/// the backup wipe page.
pub(crate) const ADVANCE_AUDIT_SEQUENCE: &str =
    "UPDATE v2_registers SET audit_mutation_seq=audit_mutation_seq+1 WHERE id=1";

/// Whether an effect writes `v3_reservations` or `v3_claim_batches` rows. No
/// wildcard arm: a new effect must decide here before it compiles, because a
/// missed step lets the quota audit compare a listing against registers that
/// moved under it.
fn changes_audited_rows(effect: &Effect) -> bool {
    match effect {
        Effect::Reservation(_) | Effect::Batches { .. } => true,
        Effect::Registers(_)
        | Effect::NamedUploads { .. }
        | Effect::Generation(_)
        | Effect::RemoveGenerationFloors { .. }
        | Effect::Head(_, _)
        | Effect::Container(_)
        | Effect::ChatTail(..)
        | Effect::RemoveContainer { .. }
        | Effect::Index(_, _)
        | Effect::Pin(_)
        | Effect::PinEvent(_)
        | Effect::PrunePinEvents(_)
        | Effect::Uncharged(_, _)
        | Effect::RemoveUncharged(_)
        | Effect::Candidate(_)
        | Effect::ScanCandidate(_)
        | Effect::CompleteCandidates
        | Effect::RemoveCandidate(_)
        | Effect::Deletion(_)
        | Effect::RemoveDeletion(_)
        | Effect::Mark(_)
        | Effect::MarkReset
        | Effect::MarkChunk { .. }
        | Effect::MarkStored { .. } => false,
    }
}

/// Borrows the account's counting backend, including its transactionSync bridge.
/// Call `transaction` around a load/decide/apply sequence; it cannot suspend.
pub struct SqlStore<'a, B: SqlBackend> {
    rows: &'a SqlRows<B>,
    decision: RefCell<Option<DecisionSnapshot>>,
}

#[derive(Default)]
struct DecisionSnapshot {
    active: Option<BTreeSet<Id>>,
    batches: BTreeMap<BatchKey, Option<std::sync::Arc<Batch>>>,
    uncharged_page: Option<uncharged::Interval>,
    scan_uncharged: BTreeMap<Id, bool>,
    /// Ids that `prefetch_indexes` looked up and that name no index.
    not_indexes: BTreeSet<Id>,
    /// Prefetched ids that name an index, with its record once it was read.
    /// Only prefetched ids are kept, so a cleanup that walks every session of
    /// the account does not collect all their members here.
    indexes: BTreeMap<Id, Option<std::sync::Arc<Index>>>,
}

impl<'a, B: SqlBackend> SqlStore<'a, B> {
    /// Bind to existing tables without schema changes or data writes. Missing
    /// tables remain errors rather than being recreated for read-only access.
    pub fn existing(rows: &'a SqlRows<B>) -> Self {
        Self {
            rows,
            decision: RefCell::new(None),
        }
    }

    pub fn new(rows: &'a SqlRows<B>) -> Result<Self> {
        rows.prepare_publish_schema().map_err(storage_error)?;
        let store = Self::existing(rows);
        store.prepare_store_schema()?;
        #[cfg(all(test, not(target_arch = "wasm32")))]
        activation::prepare_claim_schema(rows, 0, 0).map_err(storage_error)?;
        Ok(store)
    }

    fn prepare_store_schema(&self) -> Result<()> {
        if self.rows.v3_store_schema_ready() {
            return Ok(());
        }
        let nested = self.rows.in_usage_meta_transaction();
        self.transaction(|| {
            for statement in SCHEMA {
                self.exec(statement, &[])?;
            }
            self.check_chat_tail_schema()
        })?;
        // A savepoint may succeed even if its enclosing transaction rolls
        // back. Only publish readiness for committed schema changes.
        if !nested {
            self.rows.confirm_v3_store_schema_ready();
        }
        Ok(())
    }

    pub(crate) fn rows(&self) -> &'a SqlRows<B> {
        self.rows
    }

    pub fn transaction<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        // A decision reads one consistent transaction snapshot. Nested writes
        // invalidate it rather than restoring facts from before those writes.
        struct Reset<'a>(&'a RefCell<Option<DecisionSnapshot>>, bool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.replace(self.1.then(DecisionSnapshot::default));
            }
        }
        let was_active = self
            .decision
            .replace(Some(DecisionSnapshot::default()))
            .is_some();
        let _reset = Reset(&self.decision, was_active);
        self.rows.with_usage_meta_transaction(work, storage_error)
    }

    fn exec(&self, sql: &str, params: &[SqlParam]) -> Result<()> {
        if params.len() > SQL_BIND_PARAM_CAP {
            return Err(Refusal::SetCorrupt);
        }
        let before = read_count(self.rows);
        let written = self
            .rows
            .counting()
            .exec_direct(sql, params)
            .map_err(storage_error)?;
        note_write(self.rows, sql, written);
        note_reads(self.rows, sql, before);
        Ok(())
    }

    fn query<T: for<'de> Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<Vec<T>> {
        if params.len() > SQL_BIND_PARAM_CAP {
            return Err(Refusal::SetCorrupt);
        }
        let before = read_count(self.rows);
        let result = self
            .rows
            .counting()
            .query_typed::<T>(sql, params)
            .map(|rows| rows.into_iter().map(|row| row.into_inner()).collect())
            .map_err(storage_error);
        note_reads(self.rows, sql, before);
        result
    }

    fn one<T: Binary>(&self, sql: &str, params: &[SqlParam]) -> Result<Option<T>> {
        let mut rows = self.query::<PayloadRow>(sql, params)?;
        rows.pop()
            .map(|row| self.decode_record(&row.payload))
            .transpose()
    }

    // The descriptor caps reads to exactly the number of chunks written for this
    // owner/version; a missing chunk is corruption, never an empty collection.
    fn encode_record<T: Binary>(
        &self,
        owner: OwnerKey,
        value: &T,
        chunks: bool,
    ) -> Result<Vec<u8>> {
        let bytes = encode(value);
        self.encode_record_bytes(owner, bytes, chunks)
    }

    fn encode_record_bytes(
        &self,
        owner: OwnerKey,
        bytes: Vec<u8>,
        chunks: bool,
    ) -> Result<Vec<u8>> {
        if !chunks && bytes.len() <= BLOB_CHUNK {
            SetStore::prepared(self.rows).delete_set(owner)?;
            return Ok([&[0], bytes.as_slice()].concat());
        }
        let pieces: Vec<_> = bytes.chunks(BLOB_CHUNK).collect();
        SetStore::prepared(self.rows).put_chunks(owner, &pieces)?;
        let mut descriptor = vec![1];
        owner.kind.write(&mut descriptor);
        owner.id.write(&mut descriptor);
        owner.version.write(&mut descriptor);
        (pieces.len() as u32).write(&mut descriptor);
        (bytes.len() as u64).write(&mut descriptor);
        let digest: [u8; 32] = *blake3::hash(&bytes).as_bytes();
        digest.write(&mut descriptor);
        Ok(descriptor)
    }

    fn decode_record<T: Binary>(&self, bytes: &[u8]) -> Result<T> {
        let bytes = super::retention::record_payload(bytes)?;
        let mut input = bytes;
        match u8::read(&mut input)? {
            0 => decode(input),
            1 => {
                let owner = OwnerKey {
                    kind: u8::read(&mut input)?,
                    id: Id::read(&mut input)?,
                    version: u32::read(&mut input)?,
                };
                let count = u32::read(&mut input)?;
                let len = u64::read(&mut input)?;
                let digest = <[u8; 32]>::read(&mut input)?;
                if !input.is_empty()
                    || count == 0
                    || len == 0
                    || len.div_ceil(BLOB_CHUNK as u64) != u64::from(count)
                {
                    return Err(Refusal::SetCorrupt);
                }
                let sets = SetStore::prepared(self.rows);
                // A commit loads the generation it reuses beside its own, close to
                // the memory limit. A growing vector would briefly hold twice as
                // much as it needs.
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(usize::try_from(len).map_err(storage_error)?)
                    .map_err(storage_error)?;
                for index in 0..count {
                    let chunk = sets.get_chunk(owner, index)?.ok_or(Refusal::SetCorrupt)?;
                    let expected = if index + 1 == count {
                        len - u64::from(index) * BLOB_CHUNK as u64
                    } else {
                        BLOB_CHUNK as u64
                    };
                    if chunk.len() as u64 != expected {
                        return Err(Refusal::SetCorrupt);
                    }
                    bytes.extend(chunk);
                }
                if blake3::hash(&bytes).as_bytes() != &digest {
                    return Err(Refusal::SetCorrupt);
                }
                decode(&bytes)
            }
            _ => Err(Refusal::SetCorrupt),
        }
    }

    fn pages<T: Binary>(
        &self,
        table: &str,
        keys: &[(&str, KeyColumn)],
        predicate: &str,
        params: &[SqlParam],
    ) -> Result<Vec<T>> {
        let columns = keys
            .iter()
            .map(|(name, kind)| format!("{name} AS {}", kind.alias()))
            .collect::<Vec<_>>()
            .join(",");
        let order = keys
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(",");
        let mut cursor: Option<Vec<SqlParam>> = None;
        let mut out = Vec::new();
        loop {
            let mut bindings = params.to_vec();
            let after = if let Some(cursor) = &cursor {
                bindings.extend(cursor.clone());
                format!(" AND ({order}) > ({})", vec!["?"; keys.len()].join(","))
            } else {
                String::new()
            };
            let page = self.query::<PageRow>(&format!("SELECT payload,{columns} FROM {table} WHERE {predicate}{after} ORDER BY {order} LIMIT {PAGE}"), &bindings)?;
            for row in &page {
                out.push(self.decode_record(&row.payload)?);
            }
            if page.len() < PAGE {
                return Ok(out);
            }
            let last = page.last().ok_or(Refusal::SetCorrupt)?;
            cursor = Some(
                keys.iter()
                    .map(|(_, kind)| kind.param(last))
                    .collect::<Result<_>>()?,
            );
        }
    }

    fn batches_page(&self, predicate: &str, params: &[SqlParam]) -> Result<Vec<Batch>> {
        // Batch payloads live in claims; aliasing keeps the general keyset reader
        // shared with the other row families without a second copy of the BLOB.
        self.pages(
            "(SELECT domain,owner,seq_key,claims AS payload FROM v3_claim_batches)",
            &[
                ("domain", KeyColumn::Number),
                ("owner", KeyColumn::BlobA),
                ("seq_key", KeyColumn::BlobB),
            ],
            predicate,
            params,
        )
    }

    fn decode_pin(&self, row: &PinPayload) -> Result<Pin> {
        let mut pin = self.decode_record::<Pin>(&row.scope)?;
        // The column contains the current deadline; renewals leave the
        // original deadline inside the immutable scope encoding alone.
        pin.expires_at = row.expires_at;
        Ok(pin)
    }

    pub(crate) fn pin_by_id(&self, pin_id: Id) -> Result<Option<Pin>> {
        self.query::<PinPayload>(
            "SELECT pin_id,expires_at,scope FROM v2_pins WHERE pin_id=? AND length(scope)>0",
            &[blob(pin_id)],
        )?
        .first()
        .map(|row| self.decode_pin(row))
        .transpose()
    }

    fn visit_pin_payloads(&self, mut visit: impl FnMut(&PinPayload) -> Result<()>) -> Result<()> {
        let mut after = None;
        loop {
            let (filter, params) = match after.take() {
                Some(cursor) => (" AND pin_id>?", vec![SqlParam::Blob(cursor)]),
                None => ("", vec![]),
            };
            let page = self.query::<PinPayload>(
                &format!("SELECT pin_id,expires_at,scope FROM v2_pins WHERE length(scope)>0{filter} ORDER BY pin_id LIMIT {PAGE}"),
                &params,
            )?;
            for row in &page {
                visit(row)?;
            }
            if page.len() < PAGE {
                return Ok(());
            }
            after = page.last().map(|row| row.pin_id.clone());
        }
    }
}

#[derive(Deserialize)]
struct PinPayload {
    #[serde(with = "serde_bytes")]
    pin_id: Vec<u8>,
    expires_at: u64,
    #[serde(with = "serde_bytes")]
    scope: Vec<u8>,
}

#[derive(Deserialize)]
struct PayloadRow {
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
}
#[derive(Deserialize)]
struct PageRow {
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
    #[serde(default)]
    a: Option<serde_bytes::ByteBuf>,
    #[serde(default)]
    b: Option<serde_bytes::ByteBuf>,
    #[serde(default)]
    n: Option<i64>,
}
#[derive(Clone, Copy)]
enum KeyColumn {
    BlobA,
    BlobB,
    Number,
}
impl KeyColumn {
    fn alias(self) -> &'static str {
        match self {
            Self::BlobA => "a",
            Self::BlobB => "b",
            Self::Number => "n",
        }
    }
    fn param(self, row: &PageRow) -> Result<SqlParam> {
        Ok(match self {
            Self::BlobA => SqlParam::Blob(row.a.as_ref().ok_or(Refusal::SetCorrupt)?.to_vec()),
            Self::BlobB => SqlParam::Blob(row.b.as_ref().ok_or(Refusal::SetCorrupt)?.to_vec()),
            Self::Number => SqlParam::Integer(row.n.ok_or(Refusal::SetCorrupt)?),
        })
    }
}
fn blob(bytes: impl AsRef<[u8]>) -> SqlParam {
    SqlParam::Blob(bytes.as_ref().to_vec())
}
fn number(n: u64) -> Result<SqlParam> {
    // SQLite integers must also survive the runtime's JavaScript Number bridge.
    if n > (1u64 << 53) - 1 {
        return Err(Refusal::SetCorrupt);
    }
    Ok(SqlParam::Integer(n as i64))
}
fn domain(d: Domain) -> SqlParam {
    SqlParam::Integer(match d {
        Domain::Publish => 0,
        Domain::Session => 1,
        Domain::Journal => 2,
    })
}
fn seq_key(key: SeqKey) -> Vec<u8> {
    match key {
        SeqKey::BatchSeq(seq) => [&[0][..], &seq.to_be_bytes()].concat(),
        SeqKey::ClientKey(id) => [&[1][..], &id].concat(),
    }
}
fn batch_params(key: BatchKey) -> Vec<SqlParam> {
    vec![
        domain(key.domain),
        blob(key.owner),
        blob(seq_key(key.seq_key)),
    ]
}
fn owner(kind: u8, id: Id) -> OwnerKey {
    OwnerKey {
        kind,
        id,
        version: 0,
    }
}

// The persistence codec is local to this adapter, not a client wire format.
// Lengths are checked against remaining input before allocating collections.
trait Binary: Sized {
    fn write(&self, out: &mut Vec<u8>);
    fn read(input: &mut &[u8]) -> Result<Self>;
}
fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (head, tail) = input.split_at_checked(len).ok_or(Refusal::SetCorrupt)?;
    *input = tail;
    Ok(head)
}
fn encode<T: Binary>(value: &T) -> Vec<u8> {
    let mut out = vec![1];
    value.write(&mut out);
    out
}

fn immutable_generation_bytes(g: &Generation) -> Vec<u8> {
    // Serialize the existing Generation layout directly from its borrowed ID
    // vectors, avoiding a deep clone of every section. Mutable state and floors
    // live in keyed SQL rows, so the payload uses Retained and an empty floor set.
    // Fixed fields occupy 82 bytes, each section adds a 16-byte key and 8-byte
    // count, and each full/root/section object ID occupies another 16 bytes.
    let ids = g.full.len()
        + g.generation_section.len()
        + g.sections.values().map(Vec::len).sum::<usize>();
    let mut bytes = Vec::with_capacity(82 + 24 * g.sections.len() + 16 * ids);
    bytes.push(1);
    g.key.write(&mut bytes);
    GenerationState::Retained.write(&mut bytes);
    g.manifest.write(&mut bytes);
    g.full.write(&mut bytes);
    g.generation_section.write(&mut bytes);
    g.sections.write(&mut bytes);
    BTreeSet::<Id>::new().write(&mut bytes);
    bytes
}
fn decode<T: Binary>(bytes: &[u8]) -> Result<T> {
    let mut input = bytes;
    if u8::read(&mut input)? != 1 {
        return Err(Refusal::SetCorrupt);
    }
    let value = T::read(&mut input)?;
    if !input.is_empty() {
        return Err(Refusal::SetCorrupt);
    }
    Ok(value)
}
macro_rules! integer {
    ($($ty:ty),*) => {$ (impl Binary for $ty {
        fn write(&self, out: &mut Vec<u8>) { out.extend(self.to_le_bytes()); }
        fn read(input: &mut &[u8]) -> Result<Self> { Ok(Self::from_le_bytes(take(input, std::mem::size_of::<Self>())?.try_into().map_err(storage_error)?)) }
    })*};
}
integer!(u8, u32, u64);
impl<A: Binary, B: Binary> Binary for (A, B) {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out);
        self.1.write(out);
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        Ok((A::read(input)?, B::read(input)?))
    }
}
impl Binary for bool {
    fn write(&self, out: &mut Vec<u8>) {
        u8::from(*self).write(out);
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        match u8::read(input)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Refusal::SetCorrupt),
        }
    }
}
impl<const N: usize> Binary for [u8; N] {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self);
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        take(input, N)?.try_into().map_err(storage_error)
    }
}
impl<const N: usize> Binary for Hex<N> {
    fn write(&self, out: &mut Vec<u8>) {
        self.0.write(out)
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        Ok(Self(Binary::read(input)?))
    }
}
impl<T: Binary> Binary for Vec<T> {
    fn write(&self, out: &mut Vec<u8>) {
        (self.len() as u64).write(out);
        for v in self {
            v.write(out)
        }
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        let n = usize::try_from(u64::read(input)?).map_err(storage_error)?;
        if n > input.len() {
            return Err(Refusal::SetCorrupt);
        }
        (0..n).map(|_| T::read(input)).collect()
    }
}
impl<T: Binary> Binary for Option<T> {
    fn write(&self, out: &mut Vec<u8>) {
        self.is_some().write(out);
        if let Some(v) = self {
            v.write(out)
        }
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        if bool::read(input)? {
            Ok(Some(T::read(input)?))
        } else {
            Ok(None)
        }
    }
}
impl<T: Binary + Ord> Binary for BTreeSet<T> {
    fn write(&self, out: &mut Vec<u8>) {
        (self.len() as u64).write(out);
        for v in self {
            v.write(out)
        }
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        let values = Vec::<T>::read(input)?;
        let n = values.len();
        let set: Self = values.into_iter().collect();
        if set.len() != n {
            return Err(Refusal::SetCorrupt);
        }
        Ok(set)
    }
}
impl<K: Binary + Ord, V: Binary> Binary for BTreeMap<K, V> {
    fn write(&self, out: &mut Vec<u8>) {
        (self.len() as u64).write(out);
        for (k, v) in self {
            k.write(out);
            v.write(out)
        }
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        let n = usize::try_from(u64::read(input)?).map_err(storage_error)?;
        if n > input.len() {
            return Err(Refusal::SetCorrupt);
        }
        let mut map = Self::new();
        for _ in 0..n {
            if map.insert(K::read(input)?, V::read(input)?).is_some() {
                return Err(Refusal::SetCorrupt);
            }
        }
        Ok(map)
    }
}
macro_rules! record {
    ($ty:ident {$($field:ident),*}) => {impl Binary for $ty {
        fn write(&self,out:&mut Vec<u8>){$(self.$field.write(out);)*}
        fn read(input:&mut &[u8])->Result<Self>{Ok(Self{$($field:Binary::read(input)?),*})}
    }};
}
macro_rules! variants {
    ($ty:ident {$($tag:literal=>$variant:ident),*}) => {impl Binary for $ty {
        fn write(&self,out:&mut Vec<u8>){let tag:u8=match self{$(Self::$variant=>$tag),*};tag.write(out)}
        fn read(input:&mut &[u8])->Result<Self>{match u8::read(input)?{$($tag=>Ok(Self::$variant),)*_=>Err(Refusal::SetCorrupt)}}
    }};
}
variants!(Domain{0=>Publish,1=>Session,2=>Journal});
variants!(Settlement{0=>Pending,1=>Named,2=>Refunded,3=>Kept});
variants!(BatchState{0=>Open,1=>Committed,2=>Resolving,3=>Resolved});
variants!(ReservationState{0=>Open,1=>Committed,2=>Expired});
variants!(DeleteState{0=>Claimed,1=>IntentWritten,2=>Deleted});
variants!(IndexKind{0=>Leaf,1=>Super});
impl Binary for SeqKey {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::BatchSeq(n) => {
                0u8.write(out);
                n.write(out)
            }
            Self::ClientKey(id) => {
                1u8.write(out);
                id.write(out)
            }
        }
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        match u8::read(input)? {
            0 => Ok(Self::BatchSeq(Binary::read(input)?)),
            1 => Ok(Self::ClientKey(Binary::read(input)?)),
            _ => Err(Refusal::SetCorrupt),
        }
    }
}
impl Binary for GenerationState {
    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Retained => 0u8.write(out),
            Self::Quarantined(at) => {
                1u8.write(out);
                at.write(out)
            }
            Self::Retired => 2u8.write(out),
            Self::Removing => 3u8.write(out),
        }
    }
    fn read(input: &mut &[u8]) -> Result<Self> {
        match u8::read(input)? {
            0 => Ok(Self::Retained),
            1 => Ok(Self::Quarantined(Binary::read(input)?)),
            2 => Ok(Self::Retired),
            3 => Ok(Self::Removing),
            _ => Err(Refusal::SetCorrupt),
        }
    }
}
record!(BatchKey {
    domain,
    owner,
    seq_key
});
record!(Batch {
    key,
    batch_id,
    device,
    expires_at,
    claims,
    settlements,
    state,
    named_seq
});
record!(PublishClaim {
    object_id,
    object_type,
    wire_len,
    wire_b3
});
record!(GenerationKey { device, rank });
record!(Generation {
    key,
    state,
    manifest,
    full,
    generation_section,
    sections,
    floors
});
record!(Reservation {
    pub_id,
    device,
    expires_at,
    unspent,
    sources,
    state
});
record!(Lease {
    term,
    instance,
    expires_at
});
record!(Head {
    seq,
    token_object_id,
    token_digest,
    header_hash
});
record!(Container {
    session_ref,
    holder_device,
    holder_term,
    released,
    bind_gen,
    head,
    set,
    set_version,
    closure_digest,
    handoff_to
});
struct ContainerRecord {
    metadata: Container,
    chunks: u32,
    digest: Id,
}
record!(ContainerRecord {
    metadata,
    chunks,
    digest
});
record!(Index {
    session_ref,
    kind,
    finalized,
    members
});
struct IndexRecord {
    metadata: Index,
    chunks: u32,
    digest: Id,
}
record!(IndexRecord {
    metadata,
    chunks,
    digest
});
record!(Pin {
    pin_id,
    generation,
    expires_at,
    scope
});
record!(PinEvent { seq, scope });
record!(Object {
    id,
    wire_len,
    uploaded_at
});
record!(Candidate {
    object,
    first_seen,
    uncharged,
    abandoned
});
record!(Deletion {
    batch_id,
    members,
    state,
    decremented,
    deleted_at
});
record!(Mark { at, seq, ids });

impl<B: SqlBackend> Store for SqlStore<'_, B> {
    fn registers(&self) -> Result<Registers> {
        // SQLite exposes booleans as integers; JSON's boolean expression keeps
        // the core register shape independent of that storage representation.
        #[derive(Deserialize)]
        struct Row {
            payload: String,
        }
        let row = self.query::<Row>("SELECT json_object('used_bytes',used_bytes,'quota_bytes',quota_bytes,'wrapper_bytes',wrapper_bytes,'unspent_allotment',unspent_allotment,'claimed_bytes',claimed_bytes,'claimed_objects',claimed_objects,'pending_claim_bytes',pending_claim_bytes,'pending_claim_objects',pending_claim_objects,'abandoned_kept_bytes',abandoned_kept_bytes,'abandoned_kept_objects',abandoned_kept_objects,'deleting_bytes',deleting_bytes,'deleting_objects',deleting_objects,'uploaded_bytes',uploaded_bytes,'event_seq',event_seq,'watermark',watermark,'halted',json(CASE WHEN halted=0 THEN 'false' ELSE 'true' END)) AS payload FROM v2_registers WHERE id=1", &[])?;
        row.first()
            .map(|r| serde_json::from_str(&r.payload).map_err(|_| Refusal::SetCorrupt))
            .unwrap_or_else(|| Ok(Registers::default()))
    }
    fn reservation(&self, id: Id) -> Result<Option<Reservation>> {
        self.one(
            "SELECT payload FROM v3_reservations WHERE pub_id=?",
            &[blob(id)],
        )
    }
    fn open_batches(&self) -> Result<BTreeSet<BatchKey>> {
        Ok(self
            .one("SELECT payload FROM v3_open_batches WHERE id=1", &[])?
            .unwrap_or_default())
    }
    fn batch(&self, key: BatchKey) -> Result<Option<Batch>> {
        self.batch_snapshot(key)
            .map(|batch| batch.map(|batch| (*batch).clone()))
    }
    fn batch_snapshot(&self, key: BatchKey) -> Result<Option<std::sync::Arc<Batch>>> {
        if let Some(batch) = self
            .decision
            .borrow()
            .as_ref()
            .and_then(|s| s.batches.get(&key))
        {
            return Ok(batch.clone());
        }
        let batch = self.one("SELECT claims AS payload FROM v3_claim_batches WHERE domain=? AND owner=? AND seq_key=?",&batch_params(key))?.map(std::sync::Arc::new);
        if let Some(s) = self.decision.borrow_mut().as_mut() {
            s.batches.insert(key, batch.clone());
        }
        Ok(batch)
    }
    fn owner_batches(&self, d: Domain, id: Id) -> Result<Vec<Batch>> {
        let batches = self.batches_page("domain=? AND owner=?", &[domain(d), blob(id)])?;
        if let Some(snapshot) = self.decision.borrow_mut().as_mut() {
            for batch in &batches {
                snapshot
                    .batches
                    .insert(batch.key, Some(std::sync::Arc::new(batch.clone())));
            }
        }
        Ok(batches)
    }
    fn event_batches(&self) -> Result<Vec<Batch>> {
        self.batches_page("1", &[])
    }
    fn generation_state(&self, key: GenerationKey) -> Result<Option<GenerationState>> {
        super::retention::read_generation_state(self.rows, key)
    }
    fn generation(&self, key: GenerationKey) -> Result<Option<Generation>> {
        self.one(
            "SELECT payload FROM v3_generations WHERE device=? AND rank=?",
            &[blob(key.device), number(key.rank)?],
        )?
        .map(|g| super::retention::overlay_generation(self.rows, g))
        .transpose()
    }
    fn generation_for_commit(&self, key: GenerationKey) -> Result<Option<Generation>> {
        self.one(
            "SELECT payload FROM v3_generations WHERE device=? AND rank=?",
            &[blob(key.device), number(key.rank)?],
        )?
        .map(|mut generation: Generation| {
            generation.state = super::retention::stored_generation_state(self.rows, key)?;
            generation.floors.clear();
            Ok(generation)
        })
        .transpose()
    }
    fn generation_floor_owners(
        &self,
        device: Id,
        entries: &BTreeSet<Id>,
    ) -> Result<Vec<GenerationFloorOwner>> {
        super::retention::generation_floor_owners(self.rows, device, entries)
    }
    fn commit_floor_owners(
        &self,
        device: Id,
        entries: &BTreeSet<Id>,
    ) -> Result<BTreeMap<GenerationKey, BTreeSet<Id>>> {
        super::retention::commit_floor_owners(self.rows, device, entries)
    }
    fn generations(&self) -> Result<Vec<Generation>> {
        self.pages(
            "v3_generations",
            &[("device", KeyColumn::BlobA), ("rank", KeyColumn::Number)],
            "1",
            &[],
        )?
        .into_iter()
        .map(|g| super::retention::overlay_generation(self.rows, g))
        .collect()
    }
    fn head(&self, device: Id) -> Result<Option<Id>> {
        #[derive(Deserialize)]
        struct Row {
            #[serde(with = "serde_bytes")]
            head: Vec<u8>,
        }
        self.query::<Row>(
            "SELECT head FROM v3_floors WHERE device=? AND head IS NOT NULL",
            &[blob(device)],
        )?
        .pop()
        .map(|r| r.head.try_into().map_err(storage_error))
        .transpose()
    }
    fn lease(&self, device: Id) -> Result<Option<Lease>> {
        self.one(
            "SELECT payload FROM v3_device_leases WHERE device=?",
            &[blob(device)],
        )
    }
    fn container(&self, id: Id) -> Result<Option<Container>> {
        let container = self.one::<ContainerRecord>(
            "SELECT payload FROM v3_containers WHERE session_ref=?",
            &[blob(id)],
        )?;
        container.map(|c| self.container_set(c)).transpose()
    }
    fn journal_container(&self, id: Id) -> Result<Option<Container>> {
        Ok(self
            .one::<ContainerRecord>(
                "SELECT payload FROM v3_containers WHERE session_ref=?",
                &[blob(id)],
            )?
            .map(|row| row.metadata))
    }
    fn set_aside(&self, session: Id) -> Result<Option<Container>> {
        let record = self.one::<ContainerRecord>(
            "SELECT payload FROM v3_containers WHERE session_ref=?",
            &[blob(set_aside_key(session))],
        )?;
        record.map(|c| self.container_set(c)).transpose()
    }
    fn has_set_aside(&self, session: Id) -> Result<bool> {
        Ok(!self
            .query::<serde::de::IgnoredAny>(
                "SELECT session_ref FROM v3_containers WHERE session_ref=?",
                &[blob(set_aside_key(session))],
            )?
            .is_empty())
    }
    fn containers(&self) -> Result<Vec<Container>> {
        self.pages::<ContainerRecord>(
            "v3_containers",
            &[("session_ref", KeyColumn::BlobA)],
            "1",
            &[],
        )?
        .into_iter()
        .map(|c| self.container_set(c))
        .collect()
    }
    fn chat_tail(&self, session: Id) -> Result<Option<ChatTail>> {
        self.chat_tail_key(&session)
    }
    fn tail_objects(&self) -> Result<Vec<Id>> {
        let mut ids = BTreeSet::new();
        self.visit_tails(&mut |id| {
            ids.insert(id);
            Ok(())
        })?;
        Ok(ids.into_iter().collect())
    }
    fn index(&self, id: Id) -> Result<Option<Index>> {
        let mut prefetched = false;
        if let Some(snapshot) = self.decision.borrow().as_ref() {
            if snapshot.not_indexes.contains(&id) {
                return Ok(None);
            }
            if let Some(known) = snapshot.indexes.get(&id) {
                if let Some(index) = known {
                    return Ok(Some((**index).clone()));
                }
                prefetched = true;
            }
        }
        let index = self.read_index(id)?;
        if let Some(index) = index.as_ref().filter(|_| prefetched) {
            if let Some(snapshot) = self.decision.borrow_mut().as_mut() {
                snapshot
                    .indexes
                    .insert(id, Some(std::sync::Arc::new(index.clone())));
            }
        }
        Ok(index)
    }
    fn prefetch_indexes(&self, ids: &[Id]) -> Result<()> {
        // Outside a transaction there is no snapshot that could hold the
        // answers, so every lookup has to read the current row.
        let unknown: Vec<Id> = match self.decision.borrow().as_ref() {
            Some(snapshot) => ids
                .iter()
                .filter(|id| {
                    !snapshot.not_indexes.contains(*id) && !snapshot.indexes.contains_key(*id)
                })
                .copied()
                .collect(),
            None => return Ok(()),
        };
        #[derive(Deserialize)]
        struct Row {
            found: String,
        }
        for ids in unknown.chunks(INDEX_PROBES) {
            // One EXISTS per id and not one `IN` list: SQLite walks an `IN`
            // list through a temporary table, and Cloudflare bills each of its
            // entries as a row read. An EXISTS that finds nothing reads no
            // row, and nearly all of these ids are not indexes.
            let probes = vec!["EXISTS(SELECT 1 FROM v3_index_sets WHERE index_id=?)"; ids.len()];
            // The empty string keeps the result a string for a single id too.
            let row = self
                .query::<Row>(
                    &format!("SELECT ''||{} AS found", probes.join("||")),
                    &ids.iter().map(blob).collect::<Vec<_>>(),
                )?
                .pop()
                .filter(|row| row.found.len() == ids.len())
                .ok_or(Refusal::SetCorrupt)?;
            let mut decision = self.decision.borrow_mut();
            let snapshot = decision.as_mut().ok_or(Refusal::SetCorrupt)?;
            for (id, found) in ids.iter().zip(row.found.bytes()) {
                match found {
                    b'0' => {
                        snapshot.not_indexes.insert(*id);
                    }
                    b'1' => {
                        snapshot.indexes.insert(*id, None);
                    }
                    _ => return Err(Refusal::SetCorrupt),
                }
            }
        }
        Ok(())
    }
    fn pins(&self) -> Result<Vec<Pin>> {
        let mut pins = Vec::new();
        self.visit_pin_payloads(|row| {
            pins.push(self.decode_pin(row)?);
            Ok(())
        })?;
        Ok(pins)
    }
    fn pin_events(&self) -> Result<Vec<PinEvent>> {
        self.pages(
            "v3_pin_events",
            &[("event_seq", KeyColumn::Number)],
            "1",
            &[],
        )
    }
    fn uncharged(&self, id: Id) -> Result<bool> {
        self.uncharged_member(id)
    }
    fn active_deletion(&self, id: Id) -> Result<bool> {
        if let Some(active) = self
            .decision
            .borrow()
            .as_ref()
            .and_then(|s| s.active.as_ref())
        {
            return Ok(active.contains(&id));
        }
        // The sweep drains pending batches before creating more and opens at
        // most MAX_BATCHES per epoch. claim_deletion caps members at
        // MEMBERS_PER_DELETION_BATCH (1,000), so the snapshot holds at most
        // 20,000 ids, never Deleted history. Check both bounds before retaining
        // the transaction-local membership set.
        const MEMBERS_PER_DELETION_BATCH: usize = 1000;
        let rows = self.query::<PayloadRow>(
            &format!(
                "SELECT members AS payload FROM v3_deletion_batches WHERE state!=2 LIMIT {}",
                super::sweep::MAX_BATCHES + 1
            ),
            &[],
        )?;
        if rows.len() > super::sweep::MAX_BATCHES as usize {
            return Err(Refusal::SetCorrupt);
        }
        let mut active = BTreeSet::new();
        for row in rows {
            let deletion = self.decode_record::<Deletion>(&row.payload)?;
            if deletion.members.len() > MEMBERS_PER_DELETION_BATCH {
                return Err(Refusal::SetCorrupt);
            }
            if deletion.state != DeleteState::Deleted {
                active.extend(deletion.members.into_iter().map(|m| m.object.id));
            }
        }
        let found = active.contains(&id);
        if let Some(s) = self.decision.borrow_mut().as_mut() {
            s.active = Some(active);
        }
        Ok(found)
    }
    fn deletions(&self) -> Result<Vec<Deletion>> {
        self.pages(
            "(SELECT epoch,seq,members AS payload FROM v3_deletion_batches)",
            &[("epoch", KeyColumn::BlobA), ("seq", KeyColumn::Number)],
            "1",
            &[],
        )
    }
    fn deletion(&self, id: Id) -> Result<Option<Deletion>> {
        self.one(
            "SELECT members AS payload FROM v3_deletion_batches WHERE epoch=? AND seq=0",
            &[blob(id)],
        )
    }
    fn deletion_page(&self, after: Option<Id>, deleted: bool) -> Result<Option<Deletion>> {
        let (predicate, params) = if let Some(id) = after {
            (" AND epoch>?", vec![blob(id)])
        } else {
            ("", vec![])
        };
        self.one(&format!("SELECT members AS payload FROM v3_deletion_batches WHERE state{}{predicate} ORDER BY epoch,seq LIMIT 1", if deleted {"=2"} else {"!=2"}), &params)
    }
    fn deletion_facts(&self, ids: &[Id]) -> Result<DeletionFacts> {
        self.history_projection(ids)
    }
    fn candidates(&self) -> Result<Vec<Candidate>> {
        let mut values = self.read_chunks::<Candidate>("v3_candidates", Some(0))?;
        values.extend(self.read_chunks::<Candidate>("v3_abandoned", None)?);
        values.sort_by_key(|c| c.object.id);
        Ok(values)
    }
    fn scan_candidates(&self) -> Result<Vec<Candidate>> {
        self.read_chunks("v3_candidates", Some(1))
    }
    fn candidate_page(&self, after: Option<Id>, limit: usize) -> Result<Vec<Candidate>> {
        self.candidate_range(false, after, limit.min(CLEANUP_WINDOW + 1))
    }
    fn candidates_for(&self, ids: &[Id]) -> Result<Vec<Candidate>> {
        self.candidate_projection(false, ids)
    }
    fn scanned_for(&self, ids: &[Id]) -> Result<BTreeSet<Id>> {
        Ok(self
            .candidate_projection(true, ids)?
            .into_iter()
            .map(|c| c.object.id)
            .collect())
    }
    fn mark(&self) -> Result<Option<Mark>> {
        self.one(
            "SELECT payload FROM v3_sweep WHERE id=1 AND payload IS NOT NULL",
            &[],
        )
    }
    fn mark_for(&self, ids: &[Id]) -> Result<Option<Mark>> {
        self.project_mark(ids)
    }
    fn visit_live(
        &self,
        now: u64,
        emit: &mut dyn FnMut(engram_core::cloud::v3::decide::ContributorKind, Id) -> Result<()>,
    ) -> Result<()> {
        self.stream_live(now, emit)
    }
}

impl<B: SqlBackend> SqlStore<'_, B> {
    fn read_index(&self, id: Id) -> Result<Option<Index>> {
        self.one::<IndexRecord>(
            "SELECT payload FROM v3_index_sets WHERE index_id=?",
            &[blob(id)],
        )?
        .map(|record| {
            let mut index = record.metadata;
            if index.finalized {
                let key = OwnerKey::index(id);
                index.members = engram_core::cloud::v3::idset::read(
                    key,
                    0,
                    record.chunks,
                    record.digest,
                    |chunk| {
                        SetStore::prepared(self.rows)
                            .get_chunk(key, chunk)
                            .ok()
                            .flatten()
                    },
                )
                .map_err(storage_error)?;
            }
            Ok(index)
        })
        .transpose()
    }
    fn put_index(&self, id: Id, index: &Index) -> Result<()> {
        if let Some(old) = self.index(id)? {
            if old.finalized {
                return if old == *index {
                    Ok(())
                } else {
                    Err(Refusal::InvalidInput)
                };
            }
        }
        let chunks = u32::try_from(
            index
                .members
                .len()
                .div_ceil(engram_core::cloud::v3::idset::IDSET_CHUNK_IDS)
                .max(1),
        )
        .map_err(storage_error)?;
        if index.finalized {
            let key = OwnerKey::index(id);
            SetStore::prepared(self.rows).put_chunks(
                key,
                &engram_core::cloud::v3::idset::encode(key, 0, &index.members)
                    .map_err(storage_error)?,
            )?;
        } else if !index.members.is_empty() {
            return Err(Refusal::InvalidInput);
        }
        let mut metadata = index.clone();
        metadata.members.clear();
        let record = IndexRecord {
            metadata,
            chunks,
            digest: engram_core::cloud::v3::idset::content_digest(&index.members),
        };
        let payload = [&[0], encode(&record).as_slice()].concat();
        self.exec("INSERT INTO v3_index_sets(index_id,session_ref,kind,finalized,expected_count,payload) VALUES(?,?,?,?,?,?) ON CONFLICT(index_id) DO UPDATE SET session_ref=excluded.session_ref,kind=excluded.kind,finalized=excluded.finalized,expected_count=excluded.expected_count,payload=excluded.payload",&[blob(id),blob(index.session_ref),SqlParam::Integer(match index.kind{IndexKind::Leaf=>0,IndexKind::Super=>1}),SqlParam::Integer(i64::from(index.finalized)),number(index.members.len() as u64)?,blob(payload)])
    }
    fn container_set(&self, record: ContainerRecord) -> Result<Container> {
        let mut c = record.metadata;
        let key = OwnerKey::container(c.session_ref, c.set_version);
        let sets = SetStore::prepared(self.rows);
        c.set =
            engram_core::cloud::v3::idset::read(key, 0, record.chunks, record.digest, |chunk| {
                sets.get_chunk(key, chunk).ok().flatten()
            })
            .map_err(storage_error)?;
        Ok(c)
    }

    fn put_container(&self, c: &Container) -> Result<()> {
        let old = self.one::<ContainerRecord>(
            "SELECT payload FROM v3_containers WHERE session_ref=?",
            &[blob(c.session_ref)],
        )?;
        let sets = SetStore::prepared(self.rows);
        if old
            .as_ref()
            .is_none_or(|old| old.metadata.set_version != c.set_version)
        {
            let key = OwnerKey::container(c.session_ref, c.set_version);
            sets.put_chunks(
                key,
                &engram_core::cloud::v3::idset::encode(key, 0, &c.set).map_err(storage_error)?,
            )?;
            if let Some(old) = &old {
                sets.delete_set(OwnerKey::container(c.session_ref, old.metadata.set_version))?;
            }
        }
        // Binding-only changes must not rewrite the protected set. The small
        // container payload holds metadata; immutable IdSet chunks hold its ids.
        let mut metadata = c.clone();
        metadata.set.clear();
        let record = ContainerRecord {
            metadata,
            chunks: u32::try_from(
                c.set
                    .len()
                    .div_ceil(engram_core::cloud::v3::idset::IDSET_CHUNK_IDS)
                    .max(1),
            )
            .map_err(storage_error)?,
            digest: engram_core::cloud::v3::idset::content_digest(&c.set),
        };
        if let Some(old) = old.filter(|old| old.metadata.set_version == c.set_version) {
            if old.chunks != record.chunks || old.digest != record.digest {
                return Err(Refusal::SetCorrupt);
            }
        }
        let payload = [&[0], encode(&record).as_slice()].concat();
        // Every change of the holder or the head ends a move that was noted.
        self.exec("INSERT INTO v3_containers(session_ref,holder_device,holder_term,released,bind_gen,token_seq,token_object_id,token_digest,header_hash,set_version,closure_digest,handoff_to,payload) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(session_ref) DO UPDATE SET holder_device=excluded.holder_device,holder_term=excluded.holder_term,released=excluded.released,bind_gen=excluded.bind_gen,token_seq=excluded.token_seq,token_object_id=excluded.token_object_id,token_digest=excluded.token_digest,header_hash=excluded.header_hash,set_version=excluded.set_version,closure_digest=excluded.closure_digest,handoff_to=excluded.handoff_to,payload=excluded.payload,moved=NULL",&[blob(c.session_ref),blob(c.holder_device),number(c.holder_term)?,SqlParam::Integer(i64::from(c.released)),number(c.bind_gen)?,number(c.head.seq)?,c.head.token_object_id.map_or(SqlParam::Null,|id|blob(id.0)),c.head.token_digest.map_or(SqlParam::Null,|id|blob(id.0)),c.head.header_hash.map_or(SqlParam::Null,|id|blob(id.0)),number(u64::from(c.set_version))?,blob(c.closure_digest),c.handoff_to.map_or(SqlParam::Null,blob),blob(payload)])
    }

    fn read_chunks<T: Binary>(&self, table: &str, epoch: Option<i64>) -> Result<Vec<T>> {
        #[derive(Deserialize)]
        struct Row {
            chunk: i64,
            #[serde(with = "serde_bytes")]
            bytes: Vec<u8>,
        }
        let mut cursor = -1;
        let mut out = Vec::new();
        loop {
            let mut params = vec![SqlParam::Integer(cursor)];
            let predicate = if let Some(epoch) = epoch {
                params.push(SqlParam::Integer(epoch));
                " AND epoch=?"
            } else {
                ""
            };
            let page=self.query::<Row>(&format!("SELECT chunk,bytes FROM {table} WHERE chunk>?{predicate} ORDER BY chunk LIMIT {PAGE}"),&params)?;
            for row in &page {
                out.extend(decode::<Vec<T>>(&row.bytes)?);
            }
            if page.len() < PAGE {
                return Ok(out);
            }
            cursor = page.last().ok_or(Refusal::SetCorrupt)?.chunk;
        }
    }
    fn write_chunks<T: Binary>(&self, table: &str, epoch: Option<i64>, values: &[T]) -> Result<()> {
        let predicate = if epoch.is_some() {
            " WHERE epoch=?"
        } else {
            ""
        };
        let params = epoch.into_iter().map(SqlParam::Integer).collect::<Vec<_>>();
        self.exec(&format!("DELETE FROM {table}{predicate}"), &params)?;
        for (index, chunk) in values.chunks(MEMBERS_PER_CHUNK).enumerate() {
            let mut bytes = vec![1];
            (chunk.len() as u64).write(&mut bytes);
            for value in chunk {
                value.write(&mut bytes)
            }
            let mut params = vec![number(index as u64)?, blob(bytes)];
            let (columns, slots) = if let Some(epoch) = epoch {
                params.push(SqlParam::Integer(epoch));
                ("chunk,bytes,epoch", "?,?,?")
            } else {
                ("chunk,bytes", "?,?")
            };
            self.exec(
                &format!("INSERT INTO {table}({columns}) VALUES({slots})"),
                &params,
            )?;
        }
        Ok(())
    }
    /// Lease lifecycle handlers persist a row after the core has admitted it.
    /// The core Effect enum intentionally contains no lease-admission decision.
    pub fn put_lease(&self, device: Id, lease: &Lease, renewed_at: u64) -> Result<()> {
        self.transaction(||self.exec("INSERT INTO v3_device_leases(device,term,instance_id,expires_at,renewed_at,payload) VALUES(?,?,?,?,?,?) ON CONFLICT(device) DO UPDATE SET term=excluded.term,instance_id=excluded.instance_id,expires_at=excluded.expires_at,renewed_at=excluded.renewed_at,payload=excluded.payload",&[blob(device),number(lease.term)?,blob(lease.instance),number(lease.expires_at)?,number(renewed_at)?,blob(self.encode_record(owner(16,device),lease,false)?)]))
    }

    pub fn apply(&self, effects: &[Effect]) -> Result<()> {
        self.transaction(|| {
            // One audit-sequence step per effect batch that writes reservation
            // or claim-batch rows. It rides on this batch's register write when
            // there is one, so the common admission paths pay no extra row.
            let mut audit_pending = effects.iter().any(changes_audited_rows);
            let uploaded_before = if effects.iter().any(|e|matches!(e,Effect::Registers(_))) { Some(self.registers()?.uploaded_bytes) } else { None };
            // The mark must cover the latest receipt of every active batch,
            // including one whose reservation was extended. Fold the expiries
            // into the register write regardless of effect order.
            let issued_until = if uploaded_before.is_some() {
                effects.iter().flat_map(|effect| match effect {
                    Effect::Batches { put, .. } => put.as_slice(),
                    _ => &[],
                }).filter(|b| matches!(b.state, BatchState::Open | BatchState::Resolving))
                    .map(|b| b.expires_at).max().unwrap_or(0)
            } else {
                0
            };
            super::retention::generation_effect_floors(self.rows,effects)?;
            let mut uncharged = BTreeMap::new();
            for effect in effects {
                match effect {
                    // The edge meters the actual R2 operations, not claims named at commit.
                    Effect::NamedUploads { .. } => {}
                    Effect::Candidate(_)|Effect::RemoveCandidate(_)|Effect::ScanCandidate(_)|Effect::CompleteCandidates=>{}
                    Effect::RemoveGenerationFloors { .. } => {} // Already applied to entry floors.
                    Effect::Uncharged(id, at) => { uncharged.insert(*id, Some(*at)); }
                    Effect::RemoveUncharged(id) => { uncharged.insert(*id, None); }
                    Effect::Mark(mark)=>{
                        self.drop_previous("v3_sweep", "id=1", &[])?;
                        let mut epoch=[0;16];epoch[..8].copy_from_slice(&mark.seq.to_be_bytes());
                        let payload=self.encode_record(owner(4,epoch),mark,true)?;
                        self.exec("INSERT INTO v3_sweep(id,mark_time,mark_seq,payload) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET mark_time=excluded.mark_time,mark_seq=excluded.mark_seq,payload=excluded.payload",&[number(mark.at)?,number(mark.seq)?,blob(payload)])?;
                    }
                    Effect::MarkReset => {
                        self.drop_previous("v3_sweep", "id=1", &[])?;
                    }
                    Effect::MarkChunk {seq,chunk,bytes} => {
                        let mut epoch=[0;16]; epoch[..8].copy_from_slice(&seq.to_be_bytes());
                        self.exec("INSERT INTO v3_set_chunks(owner_key,chunk,first_id,last_id,bytes) VALUES(?,?,NULL,NULL,?)", &[blob(owner(4,epoch).encode()),number(u64::from(*chunk))?,blob(bytes)])?;
                    }
                    Effect::MarkStored {at,seq,chunks,len,digest} => {
                        let mut epoch=[0;16]; epoch[..8].copy_from_slice(&seq.to_be_bytes());
                        let key=owner(4,epoch);
                        let mut payload=vec![1]; key.kind.write(&mut payload); key.id.write(&mut payload); key.version.write(&mut payload);
                        chunks.write(&mut payload); len.write(&mut payload); digest.write(&mut payload);
                        self.exec("INSERT INTO v3_sweep(id,mark_time,mark_seq,payload) VALUES(1,?,?,?) ON CONFLICT(id) DO UPDATE SET mark_time=excluded.mark_time,mark_seq=excluded.mark_seq,payload=excluded.payload", &[number(*at)?,number(*seq)?,blob(payload)])?;
                    }
                    _=>{
                        let audit_step = audit_pending && matches!(effect, Effect::Registers(_));
                        self.apply_row(effect, issued_until, audit_step)?;
                        audit_pending &= !audit_step;
                    }
                }
            }
            if audit_pending {
                self.exec(ADVANCE_AUDIT_SEQUENCE, &[])?;
            }
            self.apply_candidates(effects)?;
            self.apply_uncharged(uncharged)?;
            if let Some(before) = uploaded_before {
                crate::rows_sql::usage_rows::product::v3_changed(self.rows, before).map_err(storage_error)?;
            }
            Ok(())
        })
    }
}

impl<B: SqlBackend> SqlStore<'_, B> {
    fn drop_previous(&self, table: &str, predicate: &str, params: &[SqlParam]) -> Result<()> {
        for row in self.query::<PayloadRow>(
            &format!("SELECT payload FROM {table} WHERE {predicate} AND payload IS NOT NULL"),
            params,
        )? {
            self.drop_record(&row.payload)?;
        }
        Ok(())
    }

    fn drop_record(&self, payload: &[u8]) -> Result<()> {
        let payload = super::retention::record_payload(payload)?;
        let mut input = payload;
        if u8::read(&mut input)? == 1 {
            let key = OwnerKey {
                kind: u8::read(&mut input)?,
                id: Id::read(&mut input)?,
                version: u32::read(&mut input)?,
            };
            SetStore::prepared(self.rows).delete_set(key)?;
        }
        Ok(())
    }
    fn delete_records(
        &self,
        table: &str,
        payload_column: &str,
        predicate: &str,
        params: &[SqlParam],
    ) -> Result<()> {
        // Deletion predicates here select one row, or a keyset-paged event prefix.
        // Remove owned BLOBs before deleting the descriptors in the same transaction.
        let mut cursor = -1;
        loop {
            #[derive(Deserialize)]
            struct Row {
                #[serde(with = "serde_bytes")]
                payload: Vec<u8>,
                n: i64,
            }
            let mut bindings = params.to_vec();
            bindings.push(SqlParam::Integer(cursor));
            let rows=self.query::<Row>(&format!("SELECT {payload_column} AS payload,{} AS n FROM {table} WHERE {predicate} AND {}>? ORDER BY {} LIMIT {PAGE}",if table=="v3_pin_events"{"event_seq"}else{"seq"},if table=="v3_pin_events"{"event_seq"}else{"seq"},if table=="v3_pin_events"{"event_seq"}else{"seq"}),&bindings)?;
            for row in &rows {
                self.drop_record(&row.payload)?;
            }
            if rows.len() < PAGE {
                break;
            }
            cursor = rows.last().ok_or(Refusal::SetCorrupt)?.n;
        }
        self.exec(&format!("DELETE FROM {table} WHERE {predicate}"), params)
    }
    fn apply_row(&self, effect: &Effect, issued_until: u64, audit_step: bool) -> Result<()> {
        if let Effect::Registers(registers) = effect {
            // Fold the previous gauge before changing it, inside the register
            // transaction, so each completed storage hour has the right bytes.
            crate::rows_sql::usage_rows::observe_gauge(
                self.rows,
                registers.used_bytes,
                crate::rows_sql::AccountRows::request_time(self.rows),
            )
            .map_err(storage_error)?;
        }
        match effect {
            Effect::Registers(r)=>self.apply_registers(r, issued_until, audit_step),
            Effect::Reservation(r)=>{
                let payload=self.encode_record(owner(15,r.pub_id),r,false)?;
                self.exec("INSERT INTO v3_reservations(pub_id,device,state,bytes,unspent_allotment,expires_at,sources,payload) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(pub_id) DO UPDATE SET device=excluded.device,state=excluded.state,bytes=excluded.bytes,unspent_allotment=excluded.unspent_allotment,expires_at=excluded.expires_at,sources=excluded.sources,payload=excluded.payload",&[blob(r.pub_id),blob(r.device),SqlParam::Integer(match r.state{ReservationState::Open=>0,ReservationState::Committed=>1,ReservationState::Expired=>2}),number(r.unspent)?,number(r.unspent)?,number(r.expires_at)?,blob(encode(&r.sources)),blob(payload)])
            }
            Effect::Batches{put,remove,open}=>self.apply_batches(put,remove,open,issued_until != 0),
            Effect::Generation(g)=>{
                let mut key=OwnerKey::generation(g.key.device,g.key.rank,0);key.kind|=128;
                let previous=self.generation(g.key)?;
                if previous.as_ref()==Some(g) {return Ok(());}
                // The payload encodes the immutable snapshot; mutable state
                // and floors are read from keyed SQL rows.
                let same_snapshot=previous.is_some_and(|old| old.key==g.key && old.manifest==g.manifest && old.full==g.full && old.generation_section==g.generation_section && old.sections==g.sections);
                let payload=if same_snapshot {
                    #[derive(Deserialize)] struct Payload {#[serde(with="serde_bytes")] payload:Vec<u8>}
                    self.query::<Payload>("SELECT payload FROM v3_generations WHERE device=? AND rank=?",&[blob(g.key.device),number(g.key.rank)?])?.pop().ok_or(Refusal::SetCorrupt)?.payload
                } else {
                    let payload=self.encode_record_bytes(key,immutable_generation_bytes(g),true)?;
                    super::retention::preserve_generation_metadata(self.rows,g.key,payload)?
                };
                let (state,at)=match g.state{GenerationState::Retained=>(0,SqlParam::Null),GenerationState::Quarantined(at)=>(1,number(at)?),GenerationState::Retired=>(2,SqlParam::Null),GenerationState::Removing=>(3,SqlParam::Null)};
                self.exec("INSERT INTO v3_generations(device,rank,manifest_id,state,quarantined_at,object_count,payload) VALUES(?,?,?,?,?,?,?) ON CONFLICT(device,rank) DO UPDATE SET manifest_id=excluded.manifest_id,state=excluded.state,quarantined_at=excluded.quarantined_at,object_count=excluded.object_count,payload=excluded.payload",&[blob(g.key.device),number(g.key.rank)?,blob(g.manifest),SqlParam::Integer(state),at,number(g.full.len() as u64)?,blob(payload)])
            }
            Effect::Head(device,id)=>self.exec("INSERT INTO v3_floors(device,head) VALUES(?,?) ON CONFLICT(device) DO UPDATE SET head=excluded.head",&[blob(device),blob(id)]),
            Effect::Container(c)=>self.put_container(c),
            Effect::ChatTail(session, tail) => self.put_chat_tail(session, *tail),
            Effect::RemoveContainer{session_ref,set_version,indexes}=>{
                self.delete_chat_tail(session_ref)?;
                let sets=SetStore::prepared(self.rows);
                sets.delete_set(OwnerKey::container(*session_ref,*set_version))?;
                self.exec("DELETE FROM v3_containers WHERE session_ref=?",&[blob(session_ref)])?;
                for id in indexes {
                    sets.delete_set(OwnerKey::index(*id))?;
                    self.exec("DELETE FROM v3_index_sets WHERE index_id=?",&[blob(id)])?;
                }
                Ok(())
            }
            Effect::Index(id,index)=>self.put_index(*id,index),
            Effect::Pin(p)=>{
                let payload=self.encode_record(owner(132,p.pin_id),p,true)?;
                self.exec("INSERT INTO v2_pins(pin_id,device,rank,created_at,expires_at,scope) VALUES(?,?,?,0,?,?) ON CONFLICT(pin_id) DO UPDATE SET device=excluded.device,rank=excluded.rank,expires_at=excluded.expires_at,scope=excluded.scope",&[blob(p.pin_id),blob(p.generation.device),number(p.generation.rank)?,number(p.expires_at)?,blob(payload)])
            }
            Effect::PinEvent(event)=>{
                let mut id=[0;16];id[..8].copy_from_slice(&event.seq.to_be_bytes());
                let payload=self.encode_record(owner(133,id),event,true)?;
                self.exec("INSERT INTO v3_pin_events(event_seq,payload) VALUES(?,?) ON CONFLICT(event_seq) DO UPDATE SET payload=excluded.payload",&[number(event.seq)?,blob(payload)])
            }
            Effect::PrunePinEvents(seq)=>self.delete_records("v3_pin_events","payload","event_seq<=?",&[number(*seq)?]),
            Effect::Deletion(d)=>{
                let payload=self.encode_record(owner(134,d.batch_id),d,false)?;
                let bytes=d.members.iter().try_fold(0u64,|n,c|n.checked_add(c.object.wire_len).ok_or(Refusal::SetCorrupt))?;
                // The core Store identifies deletion batches by random id, not sweep epoch/seq.
                // Keep that id in the epoch slot and a fixed sequence until the
                // sweep driver supplies its separate progress metadata.
                self.exec("INSERT INTO v3_deletion_batches(epoch,seq,batch_id,state,members,bytes,decremented,deleted_at) VALUES(?,0,?,?,?,?,?,?) ON CONFLICT(epoch,seq) DO UPDATE SET batch_id=excluded.batch_id,state=excluded.state,members=excluded.members,bytes=excluded.bytes,decremented=excluded.decremented,deleted_at=excluded.deleted_at",&[blob(d.batch_id),blob(d.batch_id),SqlParam::Integer(match d.state{DeleteState::Claimed=>0,DeleteState::IntentWritten=>1,DeleteState::Deleted=>2}),blob(payload),number(bytes)?,SqlParam::Integer(i64::from(d.decremented)),d.deleted_at.map_or(Ok(SqlParam::Null),number)?])
            }
            Effect::RemoveDeletion(id)=>self.delete_records("v3_deletion_batches","members","epoch=? AND seq=0",&[blob(id)]),
            Effect::NamedUploads {..}|Effect::RemoveGenerationFloors {..}|Effect::Uncharged(_,_)|Effect::RemoveUncharged(_)|Effect::Candidate(_)|Effect::ScanCandidate(_)|Effect::CompleteCandidates|Effect::RemoveCandidate(_)|Effect::Mark(_)|Effect::MarkReset|Effect::MarkChunk {..}|Effect::MarkStored {..}=>unreachable!("handled by apply"),
        }
    }
}

/// Names each billed SQL write so a cost measurement can say which row it
/// touched. Production builds drop the record; the counter itself is unchanged.
#[cfg(feature = "test-hooks")]
mod write_trace {
    use crate::rows_sql::RequestCounters;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, serde::Serialize)]
    pub struct Hit {
        pub request: u64,
        pub table: String,
        pub kind: &'static str,
        pub statement: String,
        pub written: u64,
    }

    static HITS: Mutex<Vec<Hit>> = Mutex::new(Vec::new());
    type Reads = BTreeMap<u64, BTreeMap<String, (u64, u64)>>;
    static READS: Mutex<Reads> = Mutex::new(BTreeMap::new());
    static SCOPES: Mutex<(u64, BTreeMap<usize, u64>)> = Mutex::new((0, BTreeMap::new()));

    fn key(counters: &RequestCounters) -> usize {
        Arc::as_ptr(&counters.rows_read) as usize
    }
    pub struct Scope(usize);
    impl Drop for Scope {
        fn drop(&mut self) {
            SCOPES
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .1
                .remove(&self.0);
        }
    }
    pub fn scope(counters: &RequestCounters) -> Scope {
        let mut state = SCOPES.lock().unwrap_or_else(|p| p.into_inner());
        state.0 += 1;
        let id = state.0;
        state.1.insert(key(counters), id);
        Scope(key(counters))
    }
    pub fn id(counters: &RequestCounters) -> Option<u64> {
        SCOPES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .1
            .get(&key(counters))
            .copied()
    }

    pub fn reads(counters: &RequestCounters, sql: &str, rows: u64) {
        let Some(request) = id(counters) else {
            return;
        };
        let mut reads = READS.lock().unwrap_or_else(|p| p.into_inner());
        let entry = reads
            .entry(request)
            .or_default()
            .entry(sql.to_string())
            .or_default();
        entry.0 += 1;
        entry.1 += rows;
    }

    pub fn take_reads() -> Reads {
        std::mem::take(&mut *READS.lock().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn note(counters: &RequestCounters, sql: &str, written: u64) {
        let Some(request) = id(counters) else {
            return;
        };
        if written == 0 {
            return;
        }
        let lower = sql.trim_start().to_ascii_lowercase();
        let kind = if lower.contains("on conflict") {
            "upsert"
        } else if lower.starts_with("insert") {
            "insert"
        } else if lower.starts_with("update") {
            "update"
        } else if lower.starts_with("delete") {
            "delete"
        } else if lower.starts_with("create") {
            "create"
        } else {
            "other"
        };
        let table = [
            "insert into ",
            "update ",
            "delete from ",
            "create table if not exists ",
            "create table ",
        ]
        .iter()
        .find_map(|key| {
            let start = lower.find(key)? + key.len();
            let rest = sql.trim_start()[start..].trim_start();
            Some(
                rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("unknown")
                    .to_string(),
            )
        })
        .unwrap_or_else(|| "unknown".to_string());
        HITS.lock().unwrap_or_else(|p| p.into_inner()).push(Hit {
            request,
            table,
            kind,
            statement: sql.to_owned(),
            written,
        });
    }

    pub fn take() -> Vec<Hit> {
        std::mem::take(&mut *HITS.lock().unwrap_or_else(|p| p.into_inner()))
    }

    pub fn clear() {
        HITS.lock().unwrap_or_else(|p| p.into_inner()).clear();
        READS.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
}

#[cfg(feature = "test-hooks")]
pub(crate) use write_trace::{id as trace_id, scope as trace_scope};

#[cfg(feature = "test-hooks")]
pub(crate) fn note_write<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, written: u64) {
    write_trace::note(rows.counting().counters(), sql, written);
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) fn note_write<B: SqlBackend>(_rows: &SqlRows<B>, _sql: &str, _written: u64) {}

#[cfg(feature = "test-hooks")]
pub(crate) fn take_writes() -> serde_json::Value {
    serde_json::json!({"writes": write_trace::take(), "reads_by_statement_calls_rows": write_trace::take_reads()})
}

pub(crate) fn read_count<B: SqlBackend>(_rows: &SqlRows<B>) -> u64 {
    #[cfg(feature = "test-hooks")]
    return if trace_id(_rows.counting().counters()).is_some() {
        _rows.counting().counters().metered_usage().do_sql_rows_read
    } else {
        0
    };
    #[cfg(not(feature = "test-hooks"))]
    0
}

pub(crate) fn note_reads<B: SqlBackend>(_rows: &SqlRows<B>, _sql: &str, _before: u64) {
    #[cfg(feature = "test-hooks")]
    write_trace::reads(
        _rows.counting().counters(),
        _sql,
        read_count(_rows).saturating_sub(_before),
    );
}

#[cfg(feature = "test-hooks")]
pub(crate) fn clear_writes() {
    write_trace::clear();
}

#[cfg(test)]
mod snapshot_tests {
    #[test]
    fn immutable_generation_encoding_matches_existing_codec() {
        use super::*;
        let mut generation = Generation {
            key: GenerationKey {
                device: [1; 16],
                rank: 7,
            },
            state: GenerationState::Quarantined(123),
            manifest: [2; 16],
            full: vec![[2; 16], [3; 16]],
            generation_section: vec![[2; 16]],
            sections: BTreeMap::from([([4; 16], vec![[3; 16]])]),
            floors: BTreeSet::from([[4; 16]]),
        };
        let borrowed = immutable_generation_bytes(&generation);
        generation.state = GenerationState::Retained;
        generation.floors.clear();
        assert_eq!(borrowed, encode(&generation));
        assert_eq!(decode::<Generation>(&borrowed), Ok(generation));
    }
    use super::*;
    use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
    use engram_core::cloud::v3::decide::{self, ClaimRequest};
    use engram_core::envelope::ObjectType;
    use std::sync::Arc;

    #[test]
    fn named_upload_effect_does_not_record_operation_costs() {
        use crate::metering::{MeterDelta, HOUR_MS};
        let now = HOUR_MS as u64 + 10;
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("upload-costs".into()))),
        ))
        .with_request_time(now);
        let store = SqlStore::new(&rows).unwrap();
        crate::rows_sql::usage_rows::record_counts(
            &rows,
            MeterDelta {
                worker_requests: 1,
                ..Default::default()
            },
            now,
        )
        .unwrap();
        store
            .apply(&[Effect::NamedUploads { count: 2, at: now }])
            .unwrap();

        let counts = store
            .query::<serde_json::Value>(
                "SELECT hour,r2_class_a_ops,r2_class_b_ops,worker_requests FROM v2_usage_open",
                &[],
            )
            .unwrap();
        assert_eq!(
            counts,
            [
                serde_json::json!({"hour":HOUR_MS,"r2_class_a_ops":0,"r2_class_b_ops":0,"worker_requests":1})
            ]
        );
    }

    #[test]
    fn baseline_account_sized_mark_and_purge_structures() {
        for count in [50_000usize, 500_000] {
            let backend = Arc::new(crate::test_sqlite::Sqlite::new());
            let rows = SqlRows::new(CountingSql::new(
                backend,
                RequestCounters::new(Arc::new(InstanceGauge::new("memory-baseline".into()))),
            ));
            let sql = SqlStore::new(&rows).unwrap();
            let ids: Vec<Id> = (0..count as u128).map(u128::to_be_bytes).collect();
            sql.apply(&[Effect::Generation(Generation {
                key: GenerationKey {
                    device: [1; 16],
                    rank: 1,
                },
                state: GenerationState::Retained,
                manifest: ids[0],
                full: ids.clone(),
                generation_section: ids,
                sections: Default::default(),
                floors: Default::default(),
            })])
            .unwrap();
            let effects = decide::mark(&sql, 100).unwrap();
            let Effect::Mark(mark) = &effects[0] else {
                panic!("expected mark")
            };
            let mark_bytes = mark.ids.capacity() * std::mem::size_of::<Id>();
            let generations = sql.generations().unwrap();
            let purge_bytes: usize = generations
                .iter()
                .map(|g| {
                    (g.full.capacity() + g.generation_section.capacity())
                        * std::mem::size_of::<Id>()
                })
                .sum();
            eprintln!("BASELINE objects={count} mark_ids_bytes={mark_bytes} purge_generations_id_vectors_bytes={purge_bytes}");
            assert_eq!(mark.ids.len(), count);
            assert_eq!(generations[0].full.len(), count);
        }
    }

    #[test]
    fn deletion_and_uncharged_snapshot_matches_memstore() {
        let backend = Arc::new(crate::test_sqlite::Sqlite::new());
        let rows = SqlRows::new(CountingSql::new(
            backend,
            RequestCounters::new(Arc::new(InstanceGauge::new("snapshot-parity".into()))),
        ));
        let sql = SqlStore::new(&rows).unwrap();
        let mut mem = MemStore::default();
        let id = [42; 16];
        let base = [
            Effect::Registers(Registers {
                unspent_allotment: 64,
                quota_bytes: 1000,
                used_bytes: 64,
                ..Default::default()
            }),
            Effect::Reservation(Reservation {
                pub_id: [1; 16],
                device: [2; 16],
                state: ReservationState::Open,
                unspent: 64,
                expires_at: 100,
                sources: vec![],
            }),
        ];
        sql.apply(&base).unwrap();
        mem.apply(&base).unwrap();
        for state in [
            Some(DeleteState::Claimed),
            Some(DeleteState::IntentWritten),
            Some(DeleteState::Deleted),
            None,
        ] {
            for uncharged in [false, true] {
                let deletion = match state {
                    Some(state) => Effect::Deletion(Deletion {
                        batch_id: [3; 16],
                        members: vec![Candidate {
                            object: Object {
                                id,
                                wire_len: 64,
                                uploaded_at: 1,
                            },
                            first_seen: 1,
                            uncharged: false,
                            abandoned: false,
                        }],
                        state,
                        decremented: state == DeleteState::Deleted,
                        deleted_at: (state == DeleteState::Deleted).then_some(2),
                    }),
                    None => Effect::RemoveDeletion([3; 16]),
                };
                let change = [
                    deletion,
                    if uncharged {
                        Effect::Uncharged(id, 100)
                    } else {
                        Effect::RemoveUncharged(id)
                    },
                ];
                sql.apply(&change).unwrap();
                mem.apply(&change).unwrap();
                let request = ClaimRequest {
                    key: BatchKey {
                        domain: Domain::Publish,
                        owner: [1; 16],
                        seq_key: SeqKey::BatchSeq(1),
                    },
                    batch_id: [4; 16],
                    device: [2; 16],
                    writer: None,
                    claims: vec![PublishClaim {
                        object_id: id,
                        object_type: ObjectType::Slab as u8,
                        wire_b3: [5; 32],
                        wire_len: 64,
                    }],
                };
                let expected = decide::claim_admission(&mem, request.clone(), 3);
                let actual = sql.transaction(|| decide::claim_admission(&sql, request, 3));
                assert_eq!(actual, expected, "state={state:?}, uncharged={uncharged}");
                if matches!(
                    state,
                    Some(DeleteState::Claimed | DeleteState::IntentWritten)
                ) {
                    assert_eq!(actual, Err(Refusal::ObjectBeingDeleted));
                } else if uncharged {
                    assert_eq!(actual, Err(Refusal::ObjectExists));
                } else {
                    assert!(actual.is_ok());
                }
            }
        }
        sql.transaction(|| {
            assert!(!sql.active_deletion(id)?);
            sql.apply(&[Effect::Deletion(Deletion {
                batch_id: [3; 16],
                members: vec![Candidate {
                    object: Object {
                        id,
                        wire_len: 64,
                        uploaded_at: 1,
                    },
                    first_seen: 1,
                    uncharged: false,
                    abandoned: false,
                }],
                state: DeleteState::Claimed,
                decremented: false,
                deleted_at: None,
            })])?;
            assert!(sql.active_deletion(id)?);
            sql.apply(&[Effect::RemoveDeletion([3; 16])])?;
            assert!(!sql.active_deletion(id)?);
            sql.apply(&[Effect::Uncharged(id, 100)])?;
            assert!(sql.uncharged(id)?);
            sql.apply(&[Effect::RemoveUncharged(id)])?;
            assert!(!sql.uncharged(id)?);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn claim_batch_snapshot_matches_memstore_and_refreshes() {
        let backend = Arc::new(crate::test_sqlite::Sqlite::new());
        let rows = SqlRows::new(CountingSql::new(
            backend,
            RequestCounters::new(Arc::new(InstanceGauge::new("batch-snapshot-parity".into()))),
        ));
        let sql = SqlStore::new(&rows).unwrap();
        let mut mem = MemStore::default();
        let key = BatchKey {
            domain: Domain::Publish,
            owner: [1; 16],
            seq_key: SeqKey::BatchSeq(1),
        };
        for state in [
            BatchState::Open,
            BatchState::Committed,
            BatchState::Resolving,
            BatchState::Resolved,
        ] {
            let batch = Batch {
                key,
                batch_id: [3; 16],
                device: [2; 16],
                expires_at: 100,
                claims: vec![PublishClaim {
                    object_id: [4; 16],
                    object_type: ObjectType::Slab as u8,
                    wire_len: 64,
                    wire_b3: [5; 32],
                }],
                settlements: vec![Settlement::Pending],
                state,
                named_seq: 0,
            };
            let effect = [Effect::Batches {
                put: vec![batch],
                remove: vec![],
                open: if matches!(state, BatchState::Open | BatchState::Resolving) {
                    BTreeSet::from([key])
                } else {
                    BTreeSet::new()
                },
            }];
            sql.apply(&effect).unwrap();
            mem.apply(&effect).unwrap();
            sql.transaction(|| {
                let first = sql.batch_snapshot(key)?.unwrap();
                assert_eq!(Some(first.clone()), mem.batch_snapshot(key)?);
                assert!(
                    Arc::ptr_eq(&first, &sql.batch_snapshot(key)?.unwrap()),
                    "one immutable batch per decision"
                );
                Ok(())
            })
            .unwrap();
        }
        sql.transaction(|| {
            assert!(sql.batch_snapshot(key)?.is_some());
            sql.apply(&[Effect::Batches {
                put: vec![],
                remove: vec![key],
                open: BTreeSet::new(),
            }])?;
            assert!(
                sql.batch_snapshot(key)?.is_none(),
                "writes invalidate the decision snapshot"
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn uncharged_split_at_the_chunk_ceiling_matches_dense_membership() {
        let backend = Arc::new(crate::test_sqlite::Sqlite::new());
        let rows = SqlRows::new(CountingSql::new(
            backend,
            RequestCounters::new(Arc::new(InstanceGauge::new("uncharged-split".into()))),
        ));
        let sql = SqlStore::new(&rows).unwrap();
        let mut mem = MemStore::default();
        let id = |n: u32| {
            let mut id = [0; 16];
            id[12..].copy_from_slice(&n.to_be_bytes());
            id
        };
        let initial = (0..32_768)
            .map(|n| Effect::Uncharged(id(n * 2), 100))
            .collect::<Vec<_>>();
        sql.apply(&initial).unwrap();
        mem.apply(&initial).unwrap();
        let middle = Effect::Uncharged(id(32_767), 101);
        sql.apply(std::slice::from_ref(&middle)).unwrap();
        mem.apply(&[middle]).unwrap();
        let chunks = sql
            .query::<serde_json::Value>("SELECT length(bytes) AS size FROM v3_uncharged", &[])
            .unwrap();
        assert_eq!(chunks.len(), 2);
        assert!(chunks
            .iter()
            .all(|row| row["size"].as_u64().unwrap() <= 9 + 24 * 32_768));

        let mut rng = 12345u32;
        for i in 0..128 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let object = id(rng % 70_000);
            let effect = if rng & 8 == 0 {
                Effect::RemoveUncharged(object)
            } else {
                Effect::Uncharged(object, 200 + i)
            };
            sql.apply(std::slice::from_ref(&effect)).unwrap();
            mem.apply(&[effect]).unwrap();
            assert_eq!(sql.uncharged(object), mem.uncharged(object));
        }
        // Materialize the same final set with the former dense writer and
        // compare its decoded members independently of the new page bounds.
        sql.exec(
            "CREATE TABLE dense_uncharged (chunk INTEGER PRIMARY KEY, bytes BLOB NOT NULL)",
            &[],
        )
        .unwrap();
        sql.write_chunks(
            "dense_uncharged",
            None,
            &mem.uncharged
                .iter()
                .copied()
                .map(|id| (id, 100u64))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let dense = sql
            .read_chunks::<(Id, u64)>("dense_uncharged", None)
            .unwrap();
        sql.transaction(|| {
            for n in (0..70_000).step_by(101) {
                let id = id(n);
                assert_eq!(
                    sql.uncharged(id)?,
                    dense.binary_search_by_key(&id, |entry| entry.0).is_ok()
                );
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn uncharged_membership_uses_bounded_keyed_pages() {
        let backend = Arc::new(crate::test_sqlite::Sqlite::new());
        let rows = SqlRows::new(CountingSql::new(
            backend,
            RequestCounters::new(Arc::new(InstanceGauge::new("uncharged-pages".into()))),
        ));
        let sql = SqlStore::new(&rows).unwrap();
        let id = |n: u32| {
            let mut id = [0; 16];
            id[12..].copy_from_slice(&n.to_be_bytes());
            id
        };
        sql.apply(
            &(0..25_000)
                .map(|n| Effect::Uncharged(id(n * 2), 100))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        sql.transaction(|| {
            for n in [0, 16_382, 16_384, 32_768, 49_998] {
                assert!(sql.uncharged(id(n))?);
                assert!(!sql.uncharged(id(n + 1))?);
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn scan_uncharged_range_reads_predecessor_and_interior_pages() {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("scan-uncharged-pages".into()))),
        ));
        let sql = SqlStore::new(&rows).unwrap();
        for (chunk, ids) in [(0, [1, 2]), (7, [4, 6]), (3, [8, 9]), (9, [11, 12])] {
            sql.exec(
                "INSERT INTO v3_uncharged(chunk,first_id,bytes,min_deadline) VALUES(?,?,?,100)",
                &[
                    SqlParam::Integer(chunk),
                    blob([ids[0]; 16]),
                    blob(encode(&ids.map(|id| ([id; 16], 10u64)).to_vec())),
                ],
            )
            .unwrap();
        }
        let objects = [2, 3, 5, 6, 8, 10].map(|id| Object {
            id: [id; 16],
            wire_len: 1,
            uploaded_at: 1,
        });
        sql.transaction(|| {
            sql.cache_scan_uncharged(&objects)?;
            assert_eq!(
                sql.decision.borrow().as_ref().unwrap().scan_uncharged,
                BTreeMap::from([
                    ([2; 16], true),
                    ([3; 16], false),
                    ([5; 16], false),
                    ([6; 16], true),
                    ([8; 16], true),
                    ([10; 16], false),
                ])
            );
            assert!(
                sql.uncharged([11; 16])?,
                "unlisted ids still use keyed lookup"
            );
            Ok(())
        })
        .unwrap();
    }
}

#[cfg(feature = "test-hooks")]
#[path = "../../tests/v3_store.rs"]
mod conformance;

#[cfg(feature = "test-hooks")]
impl<B: SqlBackend> conformance::ApplyStore for SqlStore<'_, B> {
    fn apply_case(&mut self, effects: &[Effect]) -> Result<()> {
        self.apply(effects)
    }
}

#[cfg(feature = "test-hooks")]
pub(super) fn conformance_response<B: SqlBackend>(
    rows: &SqlRows<B>,
) -> worker::Result<worker::Response> {
    let result = (|| -> std::result::Result<(), String> {
        let mut store = SqlStore::new(rows).map_err(|e| e.code().to_owned())?;
        conformance::run(&mut store)?;
        sql_conformance(&store).map_err(|e| format!("SQL conformance: {}", e.code()))?;
        let reopened = SqlStore::new(rows).map_err(|e| e.code().to_owned())?;
        if reopened.generations() != store.generations()
            || reopened.open_batches() != store.open_batches()
        {
            return Err("reopened store differs".into());
        }
        Ok(())
    })();
    match result {
        Ok(()) => worker::Response::from_json(&serde_json::json!({"store_conformance":"passed"})),
        Err(error) => worker::Response::from_json(
            &serde_json::json!({"store_conformance":"failed","error":error}),
        )
        .map(|r| r.with_status(500)),
    }
}

#[cfg(feature = "test-hooks")]
fn sql_conformance<B: SqlBackend>(store: &SqlStore<B>) -> Result<()> {
    use engram_core::cloud::v3::idset;
    #[derive(Deserialize)]
    struct SchemaRow {
        name: String,
        sql: String,
    }
    let schema=store.query::<SchemaRow>("SELECT name,sql FROM sqlite_master WHERE type='table' AND name>='v3_' AND name<'v3`' ORDER BY name LIMIT 256",&[])?;
    const CREATE_INDEX: &str = "CREATE INDEX IF NOT EXISTS ";
    let (inline_indexes, tables): (Vec<_>, Vec<_>) = SCHEMA
        .iter()
        .chain(super::sessions::SCHEMA)
        .copied()
        .partition(|sql| sql.starts_with(CREATE_INDEX));
    let expected_tables = tables
        .into_iter()
        .map(|sql| {
            sql.strip_prefix("CREATE TABLE IF NOT EXISTS ")
                .and_then(|ddl| ddl.split_whitespace().next())
                .ok_or(Refusal::SetCorrupt)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if schema
        .iter()
        .map(|r| r.name.as_str())
        .collect::<BTreeSet<_>>()
        != expected_tables
        || schema.iter().any(|r| !r.sql.contains("WITHOUT ROWID"))
    {
        return Err(Refusal::SetCorrupt);
    }
    #[derive(Deserialize)]
    struct Name {
        name: String,
    }
    let indexes = store.query::<Name>(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name>='v3_' AND tbl_name<'v3`'",
        &[],
    )?;
    let mut expected_indexes = activation::INDEXES
        .iter()
        .chain(activation::ALARM_INDEXES)
        .map(|(name, _)| *name)
        .collect::<BTreeSet<_>>();
    let replacement_indexes = [
        activation::REPLACEMENT_DEADLINE_INDEX,
        activation::REPLACEMENT_RECEIPT_INDEX,
    ];
    for sql in inline_indexes.into_iter().chain(replacement_indexes) {
        let name = sql
            .strip_prefix(CREATE_INDEX)
            .and_then(|ddl| ddl.split_whitespace().next())
            .ok_or(Refusal::SetCorrupt)?;
        expected_indexes.insert(name);
    }
    if indexes
        .iter()
        .map(|r| r.name.as_str())
        .collect::<BTreeSet<_>>()
        != expected_indexes
    {
        return Err(Refusal::SetCorrupt);
    }
    #[derive(Deserialize)]
    struct Column {
        name: String,
        pk: i64,
    }
    let keys = store.query::<Column>(
        "SELECT name,pk FROM pragma_table_info('v3_claim_batches') WHERE pk>0 ORDER BY pk LIMIT 4",
        &[],
    )?;
    if keys
        .iter()
        .map(|r| (r.name.as_str(), r.pk))
        .collect::<Vec<_>>()
        != vec![("domain", 1), ("owner", 2), ("seq_key", 3)]
    {
        return Err(Refusal::SetCorrupt);
    }
    let registers = store.registers()?;
    let result: Result<()> = store.transaction(|| {
        let mut changed = registers.clone();
        changed.used_bytes += 1;
        store.apply(&[Effect::Registers(changed), Effect::Head([90; 16], [91; 16])])?;
        Err(Refusal::SetCorrupt)
    });
    if result != Err(Refusal::SetCorrupt)
        || store.registers()? != registers
        || store.head([90; 16])?.is_some()
    {
        return Err(Refusal::SetCorrupt);
    }
    // Register updates from the kept v2 product families must not reset new fields.
    store.exec(
        "UPDATE v2_registers SET v3_ready=1,pending_claim_bytes=27 WHERE id=1",
        &[],
    )?;
    let registers = store.registers()?;
    store.apply(&[Effect::Registers(registers)])?;
    let legacy = crate::rows_sql::AccountRows::registers(store.rows).map_err(storage_error)?;
    crate::rows_sql::AccountRows::apply(
        &mut store.rows.fork(),
        &[crate::rows_sql::Effect::UpdateRegisters(legacy)],
    )
    .map_err(storage_error)?;
    #[derive(Deserialize)]
    struct Kept {
        v3_ready: i64,
        pending_claim_bytes: i64,
        unknown_bytes: i64,
    }
    let kept = store
        .query::<Kept>(
            "SELECT v3_ready,pending_claim_bytes,unknown_bytes FROM v2_registers WHERE id=1",
            &[],
        )?
        .pop()
        .ok_or(Refusal::SetCorrupt)?;
    if kept.v3_ready != 1 || kept.pending_claim_bytes != 27 || kept.unknown_bytes != 0 {
        return Err(Refusal::SetCorrupt);
    }
    if store
        .exec("UPDATE v2_registers SET unknown_bytes=1 WHERE id=1", &[])
        .is_ok()
    {
        return Err(Refusal::SetCorrupt);
    }
    let mut ids = Vec::new();
    for n in 0u64..32_769 {
        let mut id = [0; 16];
        id[..8].copy_from_slice(&n.to_be_bytes());
        ids.push(id)
    }
    let a = OwnerKey::container([80; 16], 1);
    let b = OwnerKey::container([80; 16], 2);
    let c = OwnerKey::container([81; 16], 1);
    let sets = SetStore::prepared(store.rows);
    let mut session_ref = [0; 16];
    session_ref[..8].copy_from_slice(&12u64.to_be_bytes());
    let old = OwnerKey::container(session_ref, 9);
    let mut current = old;
    current.version = 10;
    if sets.get_chunk(old, 0)?.is_some() || sets.get_chunk(current, 0)?.is_none() {
        return Err(Refusal::SetCorrupt);
    }
    if !store.query::<PayloadRow>("SELECT bytes AS payload FROM v3_set_chunks WHERE substr(owner_key,1,1)=x'82' AND substr(owner_key,5,16)=? LIMIT 1", &[blob(session_ref)])?.is_empty() {
        return Err(Refusal::SetCorrupt);
    }
    let chunks = idset::encode(a, 2, &ids).map_err(storage_error)?;
    sets.put_chunks(a, &chunks)?;
    sets.put_chunks(b, &idset::encode(b, 2, &[]).map_err(storage_error)?)?;
    sets.put_chunks(c, &idset::encode(c, 2, &ids).map_err(storage_error)?)?;
    let read = |key, chunk_count, digest| {
        idset::read(key, 2, chunk_count, digest, |index| {
            sets.get_chunk(key, index).ok().flatten()
        })
        .map_err(storage_error)
    };
    if read(a, 2, idset::content_digest(&ids))? != ids {
        return Err(Refusal::SetCorrupt);
    }
    if !read(b, 1, idset::content_digest(&[]))?.is_empty() {
        return Err(Refusal::SetCorrupt);
    }
    let empty = idset::encode(a, 2, &[]).map_err(storage_error)?;
    sets.put_chunks(a, &empty)?;
    if sets.get_chunk(a, 1)?.is_some() || sets.get_chunk(c, 1)?.is_none() {
        return Err(Refusal::SetCorrupt);
    }
    let failed: Result<()> = store.transaction(|| {
        sets.delete_set(c)?;
        Err(Refusal::SetCorrupt)
    });
    if failed.is_ok() || sets.get_chunk(c, 1)?.is_none() {
        return Err(Refusal::SetCorrupt);
    }
    sets.delete_set(c)?;
    if read(c, 2, idset::content_digest(&ids)).is_ok() {
        return Err(Refusal::SetCorrupt);
    }
    // A failed multi-page chunk write must restore the old owner version.
    let failed: Result<()> = store.transaction(|| {
        sets.put_chunks(a, &vec![vec![1]; SQL_BIND_PARAM_CAP + 1])?;
        Err(Refusal::SetCorrupt)
    });
    if failed.is_ok()
        || sets.get_chunk(a, 0)? != Some(empty[0].clone())
        || sets.get_chunk(a, 1)?.is_some()
    {
        return Err(Refusal::SetCorrupt);
    }
    let lease = Lease {
        term: 5,
        instance: [7; 16],
        expires_at: 100,
    };
    store.put_lease([8; 16], &lease, 40)?;
    if store.lease([8; 16])? != Some(lease) {
        return Err(Refusal::SetCorrupt);
    }
    // Reading the open-batch directory and its rows must not scan historical batches.
    let before = store.rows.counting().counters().snapshot().rows_read;
    let open = store.open_batches()?;
    for key in &open {
        store.batch(*key)?;
    }
    let after = store.rows.counting().counters().snapshot().rows_read;
    if after - before > 1 + open.len() as u64 {
        return Err(Refusal::SetCorrupt);
    }
    // Missing large-set chunks fail closed through the production Store method.
    let generation = store.generations()?.pop().ok_or(Refusal::SetCorrupt)?;
    let mut key = OwnerKey::generation(generation.key.device, generation.key.rank, 0);
    key.kind |= 128;
    let failed: Result<()> = store.transaction(|| {
        store.exec(
            "DELETE FROM v3_set_chunks WHERE owner_key=? AND chunk=0",
            &[blob(key.encode())],
        )?;
        if store.generation(generation.key).is_ok() {
            return Ok(());
        }
        Err(Refusal::SetCorrupt)
    });
    if failed.is_ok() || store.generation(generation.key)? != Some(generation) {
        return Err(Refusal::SetCorrupt);
    }
    let _ = store
        .query::<Name>(
            "SELECT name FROM pragma_table_info('v2_pins') WHERE name='scope' LIMIT 1",
            &[],
        )?
        .pop()
        .ok_or(Refusal::SetCorrupt)?
        .name;
    Ok(())
}
