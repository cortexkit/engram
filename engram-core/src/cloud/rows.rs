//! Cloud Plane v2 Row Storage Model (`CLOUD_PLANE_V2.md` §2).
//!
//! One trait, two implementations:
//! - `MemRows` (engram-core): in-memory BTreeMap state machine for test and schedule suites.
//! - `SqlRows` (engram-worker): prepared statements chunked inside the implementation.
//!
//! Bounds are enforced in types (`IdSet<CAP>`, `Page<T>`), not arbitrary runtime truncation.

#![allow(dead_code, unused_imports)]

use std::collections::{BTreeMap, BTreeSet};

pub type ObjectId = [u8; 16];
pub type Pseudonym = [u8; 16];
pub type EntryPseudonym = [u8; 16];
pub type PubId = [u8; 16];
pub type PinId = [u8; 16];
pub type Nonce = [u8; 24];
pub type Cursor = String;
pub type SessionRef = [u8; 16];

pub const PAGE_CAP: usize = 256;
pub const CHAIN_PAGE_RECORDS: usize = 16;
pub const GENERATIONS_PAGE_ROWS: usize = PAGE_CAP;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRow {
    pub seq: u64,
    pub wire: Vec<u8>,
}

/// Identify the page's last record by sequence and wire hash. Readers verify
/// both against stored data before accepting a continuation cursor.
pub fn chain_cursor(row: &ChainRow) -> Cursor {
    format!("{:016x}{}", row.seq, blake3::hash(&row.wire).to_hex())
}

pub fn decode_chain_cursor(cursor: &str) -> R<(u64, [u8; 32])> {
    if cursor.len() != 80 || !cursor.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RowsError::InvalidInput("invalid_chain_cursor".into()));
    }
    let seq = u64::from_str_radix(&cursor[..16], 16)
        .map_err(|_| RowsError::InvalidInput("invalid_chain_cursor".into()))?;
    let mut hash = [0; 32];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&cursor[16 + index * 2..18 + index * 2], 16)
            .map_err(|_| RowsError::InvalidInput("invalid_chain_cursor".into()))?;
    }
    Ok((seq, hash))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowsError {
    CapacityExceeded { cap: usize, actual: usize },
    NotFound(String),
    Conflict(String),
    InvalidInput(String),
    Unimplemented(&'static str),
    Storage(String),
}

impl std::fmt::Display for RowsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CapacityExceeded { cap, actual } => {
                write!(f, "capacity exceeded: cap {cap}, actual {actual}")
            }
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Unimplemented(method) => write!(f, "unimplemented row read: {method}"),
            Self::Storage(msg) => write!(f, "storage error: {msg}"),
        }
    }
}

impl std::error::Error for RowsError {}

pub type R<T> = Result<T, RowsError>;

pub fn generation_cursor(row: &GenerationRow) -> Cursor {
    let device: String = row
        .device
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{device}{:016x}", row.rank)
}

/// The same cursor as [`generation_cursor`], from a bare (device, rank) key.
pub fn generation_key_cursor(device: &Pseudonym, rank: u64) -> Cursor {
    let device: String = device.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{device}{rank:016x}")
}

pub fn decode_generation_cursor(cursor: &str) -> R<(Pseudonym, u64)> {
    if cursor.len() != 48 || !cursor.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RowsError::InvalidInput("invalid_generation_cursor".into()));
    }
    let mut device = [0; 16];
    for (index, byte) in device.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&cursor[index * 2..index * 2 + 2], 16)
            .map_err(|_| RowsError::InvalidInput("invalid_generation_cursor".into()))?;
    }
    let rank = u64::from_str_radix(&cursor[32..], 16)
        .map_err(|_| RowsError::InvalidInput("invalid_generation_cursor".into()))?;
    Ok((device, rank))
}

pub fn object_cursor(id: &ObjectId) -> Cursor {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn decode_object_cursor(cursor: &str) -> R<ObjectId> {
    if cursor.len() != 32 || !cursor.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RowsError::InvalidInput("invalid_object_cursor".into()));
    }
    let mut id = [0; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&cursor[index * 2..index * 2 + 2], 16)
            .map_err(|_| RowsError::InvalidInput("invalid_object_cursor".into()))?;
    }
    Ok(id)
}

/// Bounded ID set: constructor refuses more than `CAP` IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdSet<const CAP: usize> {
    ids: Vec<ObjectId>,
}

impl<const CAP: usize> IdSet<CAP> {
    pub const CAP: usize = CAP;

    pub fn new(ids: Vec<ObjectId>) -> R<Self> {
        if ids.len() > CAP {
            return Err(RowsError::CapacityExceeded {
                cap: CAP,
                actual: ids.len(),
            });
        }
        Ok(Self { ids })
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn as_slice(&self) -> &[ObjectId] {
        &self.ids
    }

    pub fn iter(&self) -> std::slice::Iter<'_, ObjectId> {
        self.ids.iter()
    }
}

impl<const CAP: usize> TryFrom<Vec<ObjectId>> for IdSet<CAP> {
    type Error = RowsError;

    fn try_from(value: Vec<ObjectId>) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Bounded page: `rows.len() <= PAGE_CAP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub rows: Vec<T>,
    pub next: Option<Cursor>,
}

impl<T> Page<T> {
    pub fn new(rows: Vec<T>, next: Option<Cursor>) -> R<Self> {
        if rows.len() > PAGE_CAP {
            return Err(RowsError::CapacityExceeded {
                cap: PAGE_CAP,
                actual: rows.len(),
            });
        }
        Ok(Self { rows, next })
    }

    pub fn empty() -> Self {
        Self {
            rows: Vec::new(),
            next: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ObjectState {
    Claimed,
    Live,
    DeletePending,
    ProtectedUnknown,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionProvenance {
    pub session_ref: SessionRef,
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub account_generation: u64,
    pub key_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectRow {
    pub object_id: ObjectId,
    pub object_type: u8,
    pub state: ObjectState,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
    pub upload_seq: u64,
    pub refcount: u64,
    pub unreferenced_since: Option<u64>,
    pub session_provenance: Option<SessionProvenance>,
    pub claim_expiry: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRow {
    pub in_closure: bool,
    pub pub_id: PubId,
    pub object_id: ObjectId,
    pub object_type: u8,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
    pub state: ObjectState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationHoldKind {
    Upload,
    Reuse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationHoldRow {
    pub pub_id: PubId,
    pub object_id: ObjectId,
    pub kind: ReservationHoldKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerationState {
    Staged,
    Retained,
    Deleting(Option<Cursor>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationRow {
    pub device: Pseudonym,
    pub rank: u64,
    pub manifest_id: ObjectId,
    pub commit_hash: [u8; 32],
    pub parent_manifest_id: Option<ObjectId>,
    pub published_at: u64,
    pub key_epoch: u32,
    pub state: GenerationState,
    pub retire_after: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryState {
    Retained,
    Quarantined(u64),
    Retiring(Option<Cursor>),
    Rescuing(Option<Cursor>),
    Retired,
    Lost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationEntryRow {
    pub device: Pseudonym,
    pub rank: u64,
    pub entry_pseudonym: EntryPseudonym,
    pub disposition: u8,
    pub object_count: u64,
    pub entry_state: EntryState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorRelease {
    pub rank: u64,
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredRow {
    pub object_id: ObjectId,
    pub retired_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadRow {
    pub device: Pseudonym,
    pub rank: u64,
    pub manifest_id: ObjectId,
    pub head_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationState {
    Open,
    Committed,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationRow {
    pub pub_id: PubId,
    pub state: ReservationState,
    pub bytes: u64,
    pub unspent_allotment: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

/// Use the caller-provided request time so a delayed expiration alarm cannot
/// extend a publication's lifetime. This function never reads the system clock.
pub fn publication_at(mut row: ReservationRow, now: u64) -> ReservationRow {
    if row.state == ReservationState::Open && row.expires_at <= now {
        row.state = ReservationState::Expired;
    }
    row
}

/// Publication visibility is determined by one committed reservation cell.
/// A verified membership bit lives on the keyed pending binding, so reads never
/// scan the declaration or depend on when physical cleanup happens to run.
pub fn effective_state(
    object: &ObjectRow,
    binding: Option<&PendingRow>,
    publication: Option<&ReservationRow>,
) -> R<ObjectState> {
    if !matches!(object.state, ObjectState::Claimed | ObjectState::Live) {
        return Ok(object.state);
    }
    let Some(binding) = binding else {
        return Ok(object.state);
    };
    let publication =
        publication.ok_or_else(|| RowsError::NotFound("publication_missing".into()))?;
    if binding.pub_id != publication.pub_id || binding.object_id != object.object_id {
        return Err(RowsError::Conflict("publication_binding_mismatch".into()));
    }
    Ok(match publication.state {
        ReservationState::Open => ObjectState::Claimed,
        ReservationState::Committed if binding.in_closure => ObjectState::Live,
        ReservationState::Committed | ReservationState::Expired => ObjectState::DeletePending,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRow {
    pub pin_id: PinId,
    pub device: Pseudonym,
    pub rank: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalTail {
    pub seq: u64,
    pub object_id: ObjectId,
    pub kind: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalRow {
    pub seq: u64,
    pub device: Pseudonym,
    pub object_id: ObjectId,
    pub kind: u8,
    pub body_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RateKey {
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registers {
    pub account_generation: u64,
    pub delete_episode_seq: u64,
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub current_rank: u64,
    pub purging: bool,
    pub retention_keep_generations: u64,
    pub retention_keep_days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RosterState {
    pub devices: Vec<Pseudonym>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionWatermark {
    pub session_ref: SessionRef,
    pub watermark: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRootsRow {
    pub session_ref: SessionRef,
    pub device: Pseudonym,
    pub roots: Vec<ObjectId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapperRow {
    pub locator: [u8; 32],
    pub wire_b3: [u8; 32],
    pub wire_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportRow {
    pub device: Pseudonym,
    pub rank: u64,
    pub object_id: ObjectId,
    pub active_entries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedRow {
    pub pub_id: PubId,
    pub device: Pseudonym,
    pub rank: u64,
    pub manifest_id: ObjectId,
    pub head_hash: [u8; 32],
    pub parent_manifest_id: Option<ObjectId>,
    pub cursor: u64,
    pub staged_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaskKind {
    Reconstruction,
    Freeze,
    Rescue,
    Retirement,
    ExpirySweep,
    Demotion,
    DeleteClaim,
    DeleteExecute,
    IntentRevoke,
    GenerationGc,
    ReattestAbort,
    HeadCas,
    PublicationMaterialize,
    Reattest,
    ReservationSweep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRow {
    pub kind: TaskKind,
    pub cursor: Option<Cursor>,
    pub deadline: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Retention {
    pub keep_generations: u64,
    pub keep_days: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeleteToken {
    pub object_id: ObjectId,
    pub wire_b3: [u8; 32],
    pub account_generation: u64,
    pub episode_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteRow {
    pub object_id: ObjectId,
    pub scheduled_at: u64,
    pub token: DeleteToken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    InsertObject(ObjectRow),
    InsertPending(PendingRow),
    RemovePending(ObjectId),
    InsertReservationHold(ReservationHoldRow),
    RemoveReservationHolds(PubId),
    UpdateObjectState {
        id: ObjectId,
        state: ObjectState,
    },
    UpdateObjectRefcount {
        id: ObjectId,
        delta: i64,
    },
    UpdateObjectUnreferencedSince {
        id: ObjectId,
        at: Option<u64>,
    },
    InsertGeneration(GenerationRow),
    UpdateGenerationState {
        dev: Pseudonym,
        rank: u64,
        state: GenerationState,
    },
    DeleteGeneration {
        dev: Pseudonym,
        rank: u64,
    },
    InsertGenerationEntry(GenerationEntryRow),
    UpdateEntryState {
        dev: Pseudonym,
        rank: u64,
        entry: EntryPseudonym,
        state: EntryState,
    },
    DeleteGenerationEntry {
        dev: Pseudonym,
        rank: u64,
        entry: EntryPseudonym,
    },
    SetFloorRelease {
        dev: Pseudonym,
        entry: EntryPseudonym,
        release: FloorRelease,
    },
    InsertReservation(ReservationRow),
    UpdateReservation {
        pub_id: PubId,
        state: ReservationState,
        unspent: u64,
    },
    UpsertHead(HeadRow),
    InsertJournal(JournalRow),
    InsertPublicationDeclaration {
        pub_id: PubId,
        declaration: crate::client_ops::PublicationDeclaration,
    },
    DeletePublicationDeclaration(PubId),
    SetStagedSettlement(StagedRow),
    ClearStagedSettlement(PubId),
    InsertPin(PinRow),
    DeletePin(PinId),
    InsertSupport(SupportRow),
    DeleteSupport {
        dev: Pseudonym,
        rank: u64,
        id: ObjectId,
    },
    InsertEntrySupport {
        dev: Pseudonym,
        rank: u64,
        entry: EntryPseudonym,
        id: ObjectId,
    },
    UpdateSupportActiveEntries {
        dev: Pseudonym,
        rank: u64,
        id: ObjectId,
        delta: i64,
    },
    RecordNonce {
        nonce: Nonce,
        seen_at: u64,
    },
    RecordRate {
        key: RateKey,
        timestamp: u64,
    },
    UpdateRegisters(Registers),
    SetControlHead([u8; 32]),
    InsertChain(ChainRow),
    UpdateRoster(RosterState),
    /// Replace the set of devices that must still confirm the latest reseed.
    /// Writes are frozen (`session_reseed_unacked`) exactly while it is
    /// non-empty.
    SetReseedPending(Vec<Pseudonym>),
    UpsertWrapper(WrapperRow),
    UpsertSessionWatermark(SessionWatermark),
    RemoveSessionRoot {
        session_ref: SessionRef,
        device: Pseudonym,
        object_id: ObjectId,
    },
    InsertSessionRoot {
        session_ref: SessionRef,
        device: Pseudonym,
        object_id: ObjectId,
    },
    InsertDelete(DeleteRow),
    RemoveDelete(ObjectId),
    RecordRetired(RetiredRow),
    SetTask(TaskRow),
    ClearTask(TaskKind),
    /// Record whether an object's bytes were already returned to `used_bytes`
    /// when its publication expired. Expiry refunds an abandoned upload's bytes
    /// immediately, so its later delete-confirm must not subtract them again.
    SetObjectRefunded {
        id: ObjectId,
        refunded: bool,
    },
    /// Queue an R2 delete of a delete-intent object (`pending_revokes`, §7.3),
    /// keyed by its full R2 key. Drained by the `intent_revoke` task.
    QueueIntentRevoke(String),
    /// Remove a drained entry from `pending_revokes`.
    ClearIntentRevoke(String),
}

/// Largest slice of a serialized publication declaration stored in one row.
///
/// Cloudflare's SQLite-backed Durable Objects refuse any single string, BLOB
/// or table row larger than 2 MB with `SQLITE_TOOBIG`
/// (<https://developers.cloudflare.com/durable-objects/platform/limits/>,
/// "SQL storage limits"). A production-sized declaration of ~29k closure
/// members serializes to roughly 11 MB, so it cannot be one value. Storing it
/// as ordered 512 KiB slices keeps every row at a quarter of the cap, which
/// leaves room for the row's key and header columns and for any future
/// tightening of the limit, while a declaration at the signed-request ceiling
/// (16 MiB) still needs only ~33 rows.
pub const DECLARATION_CHUNK_BYTES: usize = 512 * 1024;

/// One stored slice of a serialized publication declaration.
///
/// Every slice repeats the slice count and the total serialized length so a
/// reader can prove the set it read is complete instead of assuming it: a
/// missing trailing slice is otherwise indistinguishable from a shorter
/// declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationChunk {
    pub seq: u32,
    pub chunk_count: u32,
    pub total_len: u64,
    pub bytes: Vec<u8>,
}

/// Serialize a declaration and split it into ordered slices of at most
/// [`DECLARATION_CHUNK_BYTES`]. Always yields at least one slice.
pub fn declaration_chunks(
    declaration: &crate::client_ops::PublicationDeclaration,
) -> R<Vec<DeclarationChunk>> {
    split_declaration(declaration, DECLARATION_CHUNK_BYTES)
}

fn split_declaration(
    declaration: &crate::client_ops::PublicationDeclaration,
    chunk_bytes: usize,
) -> R<Vec<DeclarationChunk>> {
    let bytes =
        serde_json::to_vec(declaration).map_err(|e| RowsError::InvalidInput(e.to_string()))?;
    let total_len = bytes.len() as u64;
    // A serialized struct is never empty (`{...}`), so this yields at least one slice.
    let pieces = bytes.chunks(chunk_bytes.max(1)).collect::<Vec<_>>();
    let chunk_count = u32::try_from(pieces.len())
        .map_err(|_| RowsError::InvalidInput("publication declaration too large".into()))?;
    Ok(pieces
        .into_iter()
        .enumerate()
        .map(|(seq, piece)| DeclarationChunk {
            seq: seq as u32,
            chunk_count,
            total_len,
            bytes: piece.to_vec(),
        })
        .collect())
}

/// Rebuild a declaration from its stored slices, given in ascending `seq`
/// order as storage returns them.
///
/// Refuses rather than decoding a partial set: a missing slice is
/// `publication_declaration_chunk_gap`, a repeated one
/// `publication_declaration_chunk_duplicate`, and missing trailing slices
/// `publication_declaration_incomplete`. The JSON parser alone is not enough:
/// dropping a middle slice that happens to hold whole array elements leaves
/// valid JSON describing a smaller membership graph, and a storage fault must
/// never be read as a smaller declaration.
pub fn reassemble_declaration(
    chunks: &[DeclarationChunk],
) -> R<crate::client_ops::PublicationDeclaration> {
    let refuse = |name: &str| RowsError::Storage(name.to_owned());
    let first = chunks
        .first()
        .ok_or_else(|| refuse("publication_declaration_incomplete"))?;
    let (chunk_count, total_len) = (first.chunk_count, first.total_len);
    let mut bytes = Vec::with_capacity(usize::try_from(total_len).unwrap_or(0));
    for (index, chunk) in chunks.iter().enumerate() {
        if chunk.chunk_count != chunk_count || chunk.total_len != total_len {
            return Err(refuse("publication_declaration_chunk_header_mismatch"));
        }
        match (chunk.seq as usize).cmp(&index) {
            std::cmp::Ordering::Less => {
                return Err(refuse("publication_declaration_chunk_duplicate"))
            }
            std::cmp::Ordering::Greater => return Err(refuse("publication_declaration_chunk_gap")),
            std::cmp::Ordering::Equal => {}
        }
        if index >= chunk_count as usize {
            return Err(refuse("publication_declaration_chunk_overflow"));
        }
        bytes.extend_from_slice(&chunk.bytes);
    }
    if chunks.len() != chunk_count as usize {
        return Err(refuse("publication_declaration_incomplete"));
    }
    if bytes.len() as u64 != total_len {
        return Err(refuse("publication_declaration_length_mismatch"));
    }
    serde_json::from_slice(&bytes).map_err(|e| {
        let message = e.to_string();
        // A declaration stored before byte fields moved to hex (see
        // `wire_hex`) is refused by name so the operator can tell it from
        // corruption; it is never reinterpreted.
        if crate::wire_hex::is_legacy_encoding_error(&message) {
            RowsError::Conflict(crate::wire_hex::LEGACY_ENCODING.to_owned())
        } else {
            RowsError::Storage(format!("invalid publication declaration: {message}"))
        }
    })
}

/// Entry states in the protective set (CLOUD_PLANE_V2.md §2). `Retired` and
/// `Lost` entries no longer protect the objects they reference.
pub fn entry_state_is_protective(state: &EntryState) -> bool {
    matches!(
        state,
        EntryState::Retained
            | EntryState::Quarantined(_)
            | EntryState::Retiring(_)
            | EntryState::Rescuing(_)
    )
}

/// The AccountRows trait: CP2 §2 normative interface.
pub trait AccountRows {
    fn set_request_time(&mut self, now: u64);
    fn request_time(&self) -> u64;
    fn chain_page(&self, _from: u64, _after: Option<Cursor>) -> R<Page<ChainRow>> {
        Err(RowsError::Unimplemented("chain_page"))
    }
    fn generations_page(&self, _after: Option<Cursor>) -> R<Page<GenerationRow>> {
        Err(RowsError::Unimplemented("generations_page"))
    }
    fn object(&self, id: &ObjectId) -> R<Option<ObjectRow>>;
    fn objects(&self, ids: &IdSet<256>) -> R<Vec<Option<ObjectRow>>>;
    fn pending_bindings(&self, ids: &IdSet<256>) -> R<Vec<Option<PendingRow>>>;
    fn generation(&self, dev: &Pseudonym, rank: u64) -> R<Option<GenerationRow>>;
    fn generation_entries(
        &self,
        dev: &Pseudonym,
        rank: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationEntryRow>>;
    fn latest_captured_rank(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<u64>>;
    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>>;
    fn generations_by_manifest(
        &self,
        manifest: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>>;
    fn object_generations(&self, id: &ObjectId, after: Option<Cursor>)
        -> R<Page<(Pseudonym, u64)>>;
    fn open_holds_on(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<PubId>>;
    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>>;
    fn generation_count(&self, dev: &Pseudonym) -> R<u64>;
    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>>;
    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>>;
    /// Earliest deadline still owed by an open publication reservation.
    fn earliest_open_reservation_expiry(&self) -> R<Option<u64>>;
    /// Earliest claim expiry among session objects still `Claimed`: the
    /// next moment the reservation sweep has a session claim to retire.
    fn earliest_session_claim_expiry(&self) -> R<Option<u64>>;
    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>>;
    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>>;
    fn pins_on(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<PinRow>>;
    fn nonce_seen(&self, nonce: &Nonce) -> R<bool>;
    fn journal_tail(&self, dev: &Pseudonym) -> R<Option<JournalTail>>;
    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>>;
    fn rate_counter(&self, key: &RateKey, window: u64) -> R<u32>;
    fn registers(&self) -> R<Registers>;
    fn control_head(&self) -> R<[u8; 32]>;
    fn roster(&self) -> R<RosterState>;
    fn session_reseed_unacked(&self) -> R<bool>;
    /// The devices that must still confirm the latest reseed, sorted.
    fn reseed_pending(&self) -> R<Vec<Pseudonym>>;
    fn wrapper(&self, _locator: &[u8; 32]) -> R<Option<WrapperRow>> {
        Err(RowsError::Unimplemented("wrapper"))
    }
    fn session_watermark(&self, session_ref: &SessionRef) -> R<Option<SessionWatermark>>;
    fn session_roots(
        &self,
        _session_ref: &SessionRef,
        _device: &Pseudonym,
    ) -> R<Option<SessionRootsRow>> {
        Err(RowsError::Unimplemented("session_roots"))
    }
    fn session_root_protected(&self, _object_id: &ObjectId) -> R<bool> {
        Err(RowsError::Unimplemented("session_root_protected"))
    }
    fn support(&self, dev: &Pseudonym, rank: u64, ids: &IdSet<256>) -> R<Vec<SupportRow>>;
    fn entry_support(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
        after: Option<Cursor>,
    ) -> R<Page<ObjectId>>;
    fn publication_declaration(
        &self,
        pub_id: &PubId,
    ) -> R<Option<crate::client_ops::PublicationDeclaration>>;
    fn publication_declaration_page(
        &self,
        pub_id: &PubId,
        cursor: u64,
    ) -> R<Option<Vec<crate::client_ops::PublicationRecord>>>;
    fn staged_settlement(&self, pub_id: &PubId) -> R<Option<StagedRow>>;
    fn task(&self, kind: TaskKind) -> R<Option<TaskRow>>;

    // Bounded scans: every scan paged, every page call carries an optional cursor
    fn closure_page(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<ObjectId>>;
    fn expired_reservations(&self, now: u64, after: Option<Cursor>) -> R<Page<ReservationRow>>;
    /// Session objects still `Claimed` whose claim expiry is at or before
    /// `now`, at most one page. Sweeping a row takes it out of this set, so
    /// the sweep needs no cursor.
    fn expired_session_claims(&self, now: u64) -> R<Page<ObjectId>>;
    fn expired_pins(&self, now: u64, after: Option<Cursor>) -> R<Page<PinRow>>;
    fn retirement_candidates(
        &self,
        dev: &Pseudonym,
        policy: &Retention,
        now: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationRow>>;
    fn quarantined_entries(
        &self,
        dev: &Pseudonym,
        rank: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationEntryRow>>;
    fn unreferenced_objects(&self, older_than: u64, after: Option<Cursor>) -> R<Page<ObjectId>>;
    fn delete_claim(&self, id: &ObjectId) -> R<Option<DeleteRow>>;
    /// True when the object's bytes were refunded at publication expiry and so
    /// are no longer counted in `used_bytes` (see [`Effect::SetObjectRefunded`]).
    fn object_refunded(&self, _id: &ObjectId) -> R<bool> {
        Err(RowsError::Unimplemented("object_refunded"))
    }
    /// True when a row in the PROTECTIVE SET (CLOUD_PLANE_V2.md §2) references
    /// the object: an entry in {Retained, Quarantined, Retiring, Rescuing} of a
    /// generation in {Staged, Retained} that lists it in `entry_support`, or a
    /// generation in {Staged, Retained} whose manifest it is. The delete claim
    /// and the delete executor both refuse such an object (§7.3).
    fn protective_reference(&self, _id: &ObjectId) -> R<bool> {
        Err(RowsError::Unimplemented("protective_reference"))
    }
    fn pending_deletes(&self, after: Option<Cursor>) -> R<Page<DeleteRow>>;
    fn expired_nonces(&self, now: u64, after: Option<Cursor>) -> R<Page<Nonce>>;

    // Atomic effect application
    fn apply(&mut self, effects: &[Effect]) -> R<()>;

    // State query methods for /state inspection
    fn read_state_registers(&self) -> R<Option<serde_json::Value>> {
        Ok(None)
    }
    fn read_state_control_chain(&self) -> R<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
    fn read_state_heads(&self) -> R<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
    fn read_state_quarantines(&self) -> R<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
    fn read_state_pending_delete_token(
        &self,
        _object_id: &ObjectId,
    ) -> R<Option<serde_json::Value>> {
        Ok(None)
    }
    fn read_state_session_index(&self) -> R<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
    fn read_state_session_reseed(&self) -> R<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
    fn read_state_counts(&self) -> R<Option<serde_json::Value>> {
        Ok(None)
    }
    fn read_state_incomplete_devices(&self) -> R<Vec<serde_json::Value>> {
        Ok(Vec::new())
    }
}

/// In-memory implementation of AccountRows using BTreeMaps.
#[derive(Debug, Clone, Default)]
pub struct MemRows {
    pub request_now: u64,
    pub control_chain: BTreeMap<u64, Vec<u8>>,
    pub objects: BTreeMap<ObjectId, ObjectRow>,
    pub pending_rows: BTreeMap<ObjectId, PendingRow>,
    pub generations: BTreeMap<(Pseudonym, u64), GenerationRow>,
    pub generation_entries: BTreeMap<(Pseudonym, u64, EntryPseudonym), GenerationEntryRow>,
    pub floor_releases: BTreeMap<(Pseudonym, EntryPseudonym), FloorRelease>,
    pub manifest_generations: BTreeMap<ObjectId, BTreeSet<(Pseudonym, u64)>>,
    pub object_gen_index: BTreeMap<ObjectId, BTreeSet<(Pseudonym, u64)>>,
    pub open_holds: BTreeMap<ObjectId, BTreeSet<PubId>>,
    pub reservation_holds: BTreeMap<(PubId, ObjectId), ReservationHoldRow>,
    pub retired_ids: BTreeMap<ObjectId, RetiredRow>,
    pub heads: BTreeMap<Pseudonym, HeadRow>,
    pub reservations: BTreeMap<PubId, ReservationRow>,
    pub reservation_claims_map: BTreeMap<PubId, Vec<PendingRow>>,
    pub pins: BTreeMap<PinId, PinRow>,
    pub nonces: BTreeMap<Nonce, u64>,
    pub journal_tails: BTreeMap<Pseudonym, JournalTail>,
    pub journal_records: BTreeMap<(Pseudonym, u64), JournalRow>,
    pub rate_records: BTreeMap<RateKey, Vec<u64>>,
    pub reg: Registers,
    pub control_head: [u8; 32],
    pub roster_state: RosterState,
    pub session_reseed_unacknowledged: bool,
    pub reseed_pending: Vec<Pseudonym>,
    pub wrappers: BTreeMap<[u8; 32], WrapperRow>,
    pub session_watermarks: BTreeMap<SessionRef, SessionWatermark>,
    pub session_roots_rows: BTreeMap<(SessionRef, Pseudonym), SessionRootsRow>,
    pub support_rows: BTreeMap<(Pseudonym, u64, ObjectId), SupportRow>,
    pub entry_supports: BTreeMap<(Pseudonym, u64, EntryPseudonym), Vec<ObjectId>>,
    /// Stored exactly as `SqlRows` stores them (ordered slices with a count and
    /// total length) so both implementations share the completeness refusal.
    pub publication_declarations: BTreeMap<PubId, Vec<DeclarationChunk>>,
    pub staged_settlements: BTreeMap<PubId, StagedRow>,
    pub tasks: BTreeMap<TaskKind, TaskRow>,
    pub deletes: BTreeMap<ObjectId, DeleteRow>,
    /// Objects whose bytes were refunded when their publication expired; see
    /// [`Effect::SetObjectRefunded`].
    pub refunded_objects: BTreeSet<ObjectId>,
    pub pending_revokes: BTreeSet<String>,
}

impl MemRows {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountRows for MemRows {
    fn set_request_time(&mut self, now: u64) {
        self.request_now = now;
    }
    fn request_time(&self) -> u64 {
        self.request_now
    }
    fn chain_page(&self, from: u64, after: Option<Cursor>) -> R<Page<ChainRow>> {
        let start = match after {
            Some(cursor) => {
                let (seq, hash) = decode_chain_cursor(&cursor)?;
                let wire = self
                    .control_chain
                    .get(&seq)
                    .ok_or_else(|| RowsError::InvalidInput("invalid_chain_cursor".into()))?;
                if seq < from || blake3::hash(wire).as_bytes() != &hash {
                    return Err(RowsError::InvalidInput("invalid_chain_cursor".into()));
                }
                match seq.checked_add(1) {
                    Some(next) => next,
                    None => return Ok(Page::empty()),
                }
            }
            None => from,
        };
        let rows: Vec<_> = self
            .control_chain
            .range(start..)
            .take(CHAIN_PAGE_RECORDS)
            .map(|(&seq, wire)| ChainRow {
                seq,
                wire: wire.clone(),
            })
            .collect();
        let next = (rows.len() == CHAIN_PAGE_RECORDS)
            .then(|| chain_cursor(rows.last().expect("full page")));
        Page::new(rows, next)
    }

    fn generations_page(&self, after: Option<Cursor>) -> R<Page<GenerationRow>> {
        let after = after.as_deref().map(decode_generation_cursor).transpose()?;
        let rows: Vec<_> = self
            .generations
            .iter()
            .filter(|(key, row)| {
                row.state != GenerationState::Staged && after.is_none_or(|after| **key > after)
            })
            .take(GENERATIONS_PAGE_ROWS)
            .map(|(_, row)| row.clone())
            .collect();
        let next = (rows.len() == GENERATIONS_PAGE_ROWS)
            .then(|| generation_cursor(rows.last().expect("full page")));
        Page::new(rows, next)
    }

    fn object(&self, id: &ObjectId) -> R<Option<ObjectRow>> {
        let Some(mut object) = self.objects.get(id).cloned() else {
            return Ok(None);
        };
        let binding = self.pending_rows.get(id);
        let publication = binding
            .map(|binding| self.reservation(&binding.pub_id))
            .transpose()?
            .flatten();
        object.state = effective_state(&object, binding, publication.as_ref())?;
        Ok(Some(object))
    }

    fn objects(&self, ids: &IdSet<256>) -> R<Vec<Option<ObjectRow>>> {
        ids.iter().map(|id| self.object(id)).collect()
    }

    fn pending_bindings(&self, ids: &IdSet<256>) -> R<Vec<Option<PendingRow>>> {
        Ok(ids
            .iter()
            .map(|id| self.pending_rows.get(id).cloned())
            .collect())
    }

    fn generation(&self, dev: &Pseudonym, rank: u64) -> R<Option<GenerationRow>> {
        Ok(self.generations.get(&(*dev, rank)).cloned())
    }

    fn generation_entries(
        &self,
        dev: &Pseudonym,
        rank: u64,
        after: Option<Cursor>,
    ) -> R<Page<GenerationEntryRow>> {
        let mut rows = Vec::new();
        let prefix = (*dev, rank);
        let mut passed = after.is_none();
        for ((d, r, entry), entry_row) in &self.generation_entries {
            if (*d, *r) != prefix {
                continue;
            }
            let key_str = format!("{:02x?}", entry);
            if !passed {
                if let Some(ref cur) = after {
                    if &key_str == cur {
                        passed = true;
                    }
                }
                continue;
            }
            rows.push(entry_row.clone());
            if rows.len() == PAGE_CAP {
                return Page::new(rows, Some(key_str));
            }
        }
        Page::new(rows, None)
    }

    fn latest_captured_rank(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<u64>> {
        let mut latest = None;
        for (d, rank, e) in self.generation_entries.keys() {
            if d == dev && e == entry {
                latest = Some(latest.map_or(*rank, |prev: u64| prev.max(*rank)));
            }
        }
        Ok(latest)
    }

    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>> {
        Ok(self.floor_releases.get(&(*dev, *entry)).cloned())
    }

    fn generations_by_manifest(
        &self,
        manifest: &ObjectId,
        _after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>> {
        let rows = self
            .manifest_generations
            .get(manifest)
            .map(|set| set.iter().copied().take(PAGE_CAP).collect())
            .unwrap_or_default();
        Page::new(rows, None)
    }

    fn object_generations(
        &self,
        id: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>> {
        let after = after.as_deref().map(decode_generation_cursor).transpose()?;
        let rows: Vec<(Pseudonym, u64)> = self
            .object_gen_index
            .get(id)
            .map(|set| {
                set.iter()
                    .copied()
                    .filter(|key| after.is_none_or(|after| *key > after))
                    .take(PAGE_CAP)
                    .collect()
            })
            .unwrap_or_default();
        let next = (rows.len() == PAGE_CAP).then(|| {
            let (device, rank) = rows.last().expect("full page");
            generation_key_cursor(device, *rank)
        });
        Page::new(rows, next)
    }

    fn open_holds_on(&self, id: &ObjectId, _after: Option<Cursor>) -> R<Page<PubId>> {
        let rows = self
            .open_holds
            .get(id)
            .map(|set| set.iter().copied().take(PAGE_CAP).collect())
            .unwrap_or_default();
        Page::new(rows, None)
    }

    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>> {
        Ok(self.retired_ids.get(id).cloned())
    }

    fn generation_count(&self, dev: &Pseudonym) -> R<u64> {
        let count = self.generations.keys().filter(|(d, _)| d == dev).count() as u64;
        Ok(count)
    }

    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>> {
        Ok(self.heads.get(dev).cloned())
    }

    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>> {
        Ok(self
            .reservations
            .get(pub_id)
            .cloned()
            .map(|row| publication_at(row, self.request_now)))
    }

    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let mut rows = self
            .reservation_claims_map
            .get(pub_id)
            .cloned()
            .unwrap_or_default();
        rows.sort_by_key(|row| row.object_id);
        rows.retain(|row| after.is_none_or(|cursor| row.object_id > cursor));
        rows.truncate(PAGE_CAP);
        let next = (rows.len() == PAGE_CAP)
            .then(|| object_cursor(&rows.last().expect("full page").object_id));
        Page::new(rows, next)
    }

    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>> {
        Ok(self.pins.get(pin_id).cloned())
    }

    fn pins_on(&self, dev: &Pseudonym, rank: u64, _after: Option<Cursor>) -> R<Page<PinRow>> {
        let rows: Vec<PinRow> = self
            .pins
            .values()
            .filter(|p| p.device == *dev && p.rank == rank)
            .take(PAGE_CAP)
            .cloned()
            .collect();
        Page::new(rows, None)
    }

    fn nonce_seen(&self, nonce: &Nonce) -> R<bool> {
        Ok(self.nonces.contains_key(nonce))
    }

    fn journal_tail(&self, dev: &Pseudonym) -> R<Option<JournalTail>> {
        Ok(self.journal_tails.get(dev).cloned())
    }

    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>> {
        Ok(self.journal_records.get(&(*dev, seq)).cloned())
    }

    fn rate_counter(&self, key: &RateKey, window: u64) -> R<u32> {
        let now = 1_000_000_000;
        let count = self
            .rate_records
            .get(key)
            .map(|timestamps| timestamps.iter().filter(|&&ts| ts + window >= now).count())
            .unwrap_or(0) as u32;
        Ok(count)
    }

    fn registers(&self) -> R<Registers> {
        Ok(self.reg.clone())
    }

    fn control_head(&self) -> R<[u8; 32]> {
        Ok(self.control_head)
    }

    fn roster(&self) -> R<RosterState> {
        Ok(self.roster_state.clone())
    }

    fn session_reseed_unacked(&self) -> R<bool> {
        Ok(self.session_reseed_unacknowledged)
    }

    fn reseed_pending(&self) -> R<Vec<Pseudonym>> {
        Ok(self.reseed_pending.clone())
    }

    fn wrapper(&self, locator: &[u8; 32]) -> R<Option<WrapperRow>> {
        Ok(self.wrappers.get(locator).cloned())
    }

    fn session_watermark(&self, session_ref: &SessionRef) -> R<Option<SessionWatermark>> {
        Ok(self.session_watermarks.get(session_ref).cloned())
    }

    fn session_roots(
        &self,
        session_ref: &SessionRef,
        device: &Pseudonym,
    ) -> R<Option<SessionRootsRow>> {
        Ok(self
            .session_roots_rows
            .get(&(*session_ref, *device))
            .cloned())
    }

    fn session_root_protected(&self, object_id: &ObjectId) -> R<bool> {
        Ok(self
            .session_roots_rows
            .values()
            .any(|row| row.roots.contains(object_id)))
    }

    fn support(&self, dev: &Pseudonym, rank: u64, ids: &IdSet<256>) -> R<Vec<SupportRow>> {
        let mut result = Vec::new();
        for id in ids.iter() {
            if let Some(row) = self.support_rows.get(&(*dev, rank, *id)) {
                result.push(row.clone());
            }
        }
        Ok(result)
    }

    fn entry_support(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
        _after: Option<Cursor>,
    ) -> R<Page<ObjectId>> {
        let rows = self
            .entry_supports
            .get(&(*dev, rank, *entry))
            .cloned()
            .unwrap_or_default();
        Page::new(rows, None)
    }

    fn publication_declaration(
        &self,
        pub_id: &PubId,
    ) -> R<Option<crate::client_ops::PublicationDeclaration>> {
        self.publication_declarations
            .get(pub_id)
            .map(|chunks| reassemble_declaration(chunks))
            .transpose()
    }

    fn publication_declaration_page(
        &self,
        pub_id: &PubId,
        cursor: u64,
    ) -> R<Option<Vec<crate::client_ops::PublicationRecord>>> {
        self.publication_declaration(pub_id)?
            .map(|declaration| {
                declaration
                    .page(cursor)
                    .map_err(|message| RowsError::InvalidInput(message.into()))
            })
            .transpose()
    }

    fn staged_settlement(&self, pub_id: &PubId) -> R<Option<StagedRow>> {
        Ok(self.staged_settlements.get(pub_id).cloned())
    }

    fn task(&self, kind: TaskKind) -> R<Option<TaskRow>> {
        Ok(self.tasks.get(&kind).cloned())
    }

    fn closure_page(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<ObjectId>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let mut rows = self
            .support_rows
            .keys()
            .filter(|(row_dev, row_rank, id)| {
                row_dev == dev && *row_rank == rank && after.is_none_or(|cursor| *id > cursor)
            })
            .map(|(_, _, id)| *id)
            .take(PAGE_CAP)
            .collect::<Vec<_>>();
        rows.sort_unstable();
        let next = (rows.len() == PAGE_CAP).then(|| object_cursor(rows.last().expect("full page")));
        Page::new(rows, next)
    }

    fn earliest_open_reservation_expiry(&self) -> R<Option<u64>> {
        Ok(self
            .reservations
            .values()
            .filter(|reservation| reservation.state == ReservationState::Open)
            .map(|reservation| reservation.expires_at)
            .min())
    }

    fn earliest_session_claim_expiry(&self) -> R<Option<u64>> {
        Ok(self
            .objects
            .values()
            .filter(|object| {
                object.state == ObjectState::Claimed && object.session_provenance.is_some()
            })
            .filter_map(|object| object.claim_expiry)
            .min())
    }

    fn expired_session_claims(&self, now: u64) -> R<Page<ObjectId>> {
        let rows: Vec<ObjectId> = self
            .objects
            .values()
            .filter(|object| {
                object.state == ObjectState::Claimed
                    && object.session_provenance.is_some()
                    && object.claim_expiry.is_some_and(|expiry| expiry <= now)
            })
            .take(PAGE_CAP)
            .map(|object| object.object_id)
            .collect();
        Page::new(rows, None)
    }

    fn expired_reservations(&self, now: u64, _after: Option<Cursor>) -> R<Page<ReservationRow>> {
        let rows: Vec<ReservationRow> = self
            .reservations
            .values()
            .filter(|r| r.state == ReservationState::Open && r.expires_at <= now)
            .take(PAGE_CAP)
            .cloned()
            .collect();
        Page::new(rows, None)
    }

    fn expired_pins(&self, now: u64, _after: Option<Cursor>) -> R<Page<PinRow>> {
        let rows: Vec<PinRow> = self
            .pins
            .values()
            .filter(|p| p.expires_at <= now)
            .take(PAGE_CAP)
            .cloned()
            .collect();
        Page::new(rows, None)
    }

    fn retirement_candidates(
        &self,
        dev: &Pseudonym,
        policy: &Retention,
        _now: u64,
        _after: Option<Cursor>,
    ) -> R<Page<GenerationRow>> {
        let mut candidates = Vec::new();
        let gen_count = self.generation_count(dev)?;
        if gen_count > policy.keep_generations {
            let overage = gen_count - policy.keep_generations;
            let mut list: Vec<&GenerationRow> = self
                .generations
                .values()
                .filter(|g| g.device == *dev)
                .collect();
            list.sort_by_key(|g| g.rank);
            for g in list.into_iter().take(overage as usize) {
                candidates.push(g.clone());
            }
        }
        Page::new(candidates, None)
    }

    fn quarantined_entries(
        &self,
        dev: &Pseudonym,
        rank: u64,
        _after: Option<Cursor>,
    ) -> R<Page<GenerationEntryRow>> {
        let rows: Vec<GenerationEntryRow> = self
            .generation_entries
            .values()
            .filter(|e| {
                e.device == *dev
                    && e.rank == rank
                    && matches!(e.entry_state, EntryState::Quarantined(_))
            })
            .take(PAGE_CAP)
            .cloned()
            .collect();
        Page::new(rows, None)
    }

    fn unreferenced_objects(&self, older_than: u64, _after: Option<Cursor>) -> R<Page<ObjectId>> {
        let rows: Vec<ObjectId> = self
            .objects
            .values()
            .filter(|o| o.refcount == 0 && o.unreferenced_since.is_some_and(|ts| ts <= older_than))
            .map(|o| o.object_id)
            .take(PAGE_CAP)
            .collect();
        Page::new(rows, None)
    }

    fn delete_claim(&self, id: &ObjectId) -> R<Option<DeleteRow>> {
        Ok(self.deletes.get(id).cloned())
    }

    fn pending_deletes(&self, _after: Option<Cursor>) -> R<Page<DeleteRow>> {
        let rows: Vec<DeleteRow> = self.deletes.values().take(PAGE_CAP).cloned().collect();
        Page::new(rows, None)
    }

    fn expired_nonces(&self, now: u64, _after: Option<Cursor>) -> R<Page<Nonce>> {
        let rows: Vec<Nonce> = self
            .nonces
            .iter()
            .filter(|(_, &seen_at)| seen_at <= now)
            .map(|(&nonce, _)| nonce)
            .take(PAGE_CAP)
            .collect();
        Page::new(rows, None)
    }

    fn object_refunded(&self, id: &ObjectId) -> R<bool> {
        Ok(self.refunded_objects.contains(id))
    }

    fn protective_reference(&self, id: &ObjectId) -> R<bool> {
        let generation_protective = |dev: &Pseudonym, rank: u64| {
            self.generations.get(&(*dev, rank)).is_some_and(|row| {
                matches!(
                    row.state,
                    GenerationState::Staged | GenerationState::Retained
                )
            })
        };
        let by_entry = self.entry_supports.iter().any(|((dev, rank, entry), ids)| {
            ids.contains(id)
                && generation_protective(dev, *rank)
                && self
                    .generation_entries
                    .get(&(*dev, *rank, *entry))
                    .is_some_and(|row| entry_state_is_protective(&row.entry_state))
        });
        let by_manifest = self.generations.values().any(|row| {
            row.manifest_id == *id
                && matches!(
                    row.state,
                    GenerationState::Staged | GenerationState::Retained
                )
        });
        Ok(by_entry || by_manifest)
    }

    fn read_state_counts(&self) -> R<Option<serde_json::Value>> {
        Ok(Some(serde_json::json!({
            "pending_deletion": self
                .objects
                .values()
                .filter(|row| row.state == ObjectState::DeletePending)
                .count(),
            "migration_pending_count": 0,
        })))
    }

    fn apply(&mut self, effects: &[Effect]) -> R<()> {
        let mut declarations = BTreeMap::new();
        // Serialize before mutating anything so a failure leaves no partial apply.
        // Consumed in the same effect order by the mutation pass below.
        let mut prepared_declarations = std::collections::VecDeque::new();
        for effect in effects {
            match effect {
                Effect::InsertPublicationDeclaration {
                    pub_id,
                    declaration,
                } => {
                    prepared_declarations.push_back(declaration_chunks(declaration)?);
                    let present = declarations
                        .entry(*pub_id)
                        .or_insert_with(|| self.publication_declarations.contains_key(pub_id));
                    if *present {
                        return Err(RowsError::Conflict("publication_declaration_exists".into()));
                    }
                    *present = true;
                }
                Effect::DeletePublicationDeclaration(pub_id)
                | Effect::UpdateReservation {
                    pub_id,
                    state: ReservationState::Expired,
                    ..
                } => {
                    declarations.insert(*pub_id, false);
                }
                _ => {}
            }
        }
        for effect in effects {
            match effect {
                Effect::InsertObject(obj) => {
                    self.objects.insert(obj.object_id, obj.clone());
                }
                Effect::InsertPending(pending) => {
                    self.pending_rows.insert(pending.object_id, pending.clone());
                    self.reservation_claims_map
                        .entry(pending.pub_id)
                        .or_default()
                        .retain(|row| row.object_id != pending.object_id);
                    self.reservation_claims_map
                        .entry(pending.pub_id)
                        .or_default()
                        .push(pending.clone());
                }
                Effect::RemovePending(object_id) => {
                    self.pending_rows.remove(object_id);
                    for rows in self.reservation_claims_map.values_mut() {
                        rows.retain(|row| row.object_id != *object_id);
                    }
                }
                Effect::InsertReservationHold(hold) => {
                    self.reservation_holds
                        .insert((hold.pub_id, hold.object_id), hold.clone());
                    self.open_holds
                        .entry(hold.object_id)
                        .or_default()
                        .insert(hold.pub_id);
                }
                Effect::RemoveReservationHolds(pub_id) => {
                    let object_ids = self
                        .reservation_holds
                        .keys()
                        .filter(|(held_by, _)| held_by == pub_id)
                        .map(|(_, object_id)| *object_id)
                        .collect::<Vec<_>>();
                    self.reservation_holds
                        .retain(|(held_by, _), _| held_by != pub_id);
                    for object_id in object_ids {
                        if let Some(holds) = self.open_holds.get_mut(&object_id) {
                            holds.remove(pub_id);
                            if holds.is_empty() {
                                self.open_holds.remove(&object_id);
                            }
                        }
                    }
                }
                Effect::UpdateObjectState { id, state } => {
                    if let Some(obj) = self.objects.get_mut(id) {
                        obj.state = *state;
                    }
                }
                Effect::UpdateObjectRefcount { id, delta } => {
                    if let Some(obj) = self.objects.get_mut(id) {
                        if *delta < 0 {
                            obj.refcount = obj.refcount.saturating_sub((-*delta) as u64);
                        } else {
                            obj.refcount = obj.refcount.saturating_add(*delta as u64);
                        }
                    }
                }
                Effect::UpdateObjectUnreferencedSince { id, at } => {
                    if let Some(obj) = self.objects.get_mut(id) {
                        obj.unreferenced_since = *at;
                    }
                }
                Effect::InsertGeneration(gen) => {
                    self.generations.insert((gen.device, gen.rank), gen.clone());
                    self.manifest_generations
                        .entry(gen.manifest_id)
                        .or_default()
                        .insert((gen.device, gen.rank));
                    self.object_gen_index
                        .entry(gen.manifest_id)
                        .or_default()
                        .insert((gen.device, gen.rank));
                }
                Effect::UpdateGenerationState { dev, rank, state } => {
                    if let Some(g) = self.generations.get_mut(&(*dev, *rank)) {
                        g.state = state.clone();
                    }
                }
                Effect::DeleteGeneration { dev, rank } => {
                    if let Some(generation) = self.generations.remove(&(*dev, *rank)) {
                        if let Some(rows) =
                            self.manifest_generations.get_mut(&generation.manifest_id)
                        {
                            rows.remove(&(*dev, *rank));
                            if rows.is_empty() {
                                self.manifest_generations.remove(&generation.manifest_id);
                            }
                        }
                        if let Some(rows) = self.object_gen_index.get_mut(&generation.manifest_id) {
                            rows.remove(&(*dev, *rank));
                            if rows.is_empty() {
                                self.object_gen_index.remove(&generation.manifest_id);
                            }
                        }
                    }
                }
                Effect::InsertGenerationEntry(entry) => {
                    self.generation_entries.insert(
                        (entry.device, entry.rank, entry.entry_pseudonym),
                        entry.clone(),
                    );
                }
                Effect::UpdateEntryState {
                    dev,
                    rank,
                    entry,
                    state,
                } => {
                    if let Some(e) = self.generation_entries.get_mut(&(*dev, *rank, *entry)) {
                        e.entry_state = state.clone();
                    }
                }
                Effect::DeleteGenerationEntry { dev, rank, entry } => {
                    self.generation_entries.remove(&(*dev, *rank, *entry));
                    self.entry_supports.remove(&(*dev, *rank, *entry));
                }
                Effect::SetFloorRelease {
                    dev,
                    entry,
                    release,
                } => {
                    self.floor_releases.insert((*dev, *entry), release.clone());
                }
                Effect::InsertReservation(res) => {
                    self.reservations.insert(res.pub_id, res.clone());
                }
                Effect::UpdateReservation {
                    pub_id,
                    state,
                    unspent,
                } => {
                    if let Some(r) = self.reservations.get_mut(pub_id) {
                        r.state = *state;
                        r.unspent_allotment = *unspent;
                    }
                    if *state == ReservationState::Expired {
                        self.publication_declarations.remove(pub_id);
                    }
                }
                Effect::UpsertHead(head) => {
                    self.heads.insert(head.device, head.clone());
                }
                Effect::InsertJournal(journal) => {
                    self.journal_records
                        .insert((journal.device, journal.seq), journal.clone());
                    self.journal_tails.insert(
                        journal.device,
                        JournalTail {
                            seq: journal.seq,
                            object_id: journal.object_id,
                            kind: journal.kind,
                        },
                    );
                }
                Effect::InsertPublicationDeclaration { pub_id, .. } => {
                    let chunks = prepared_declarations
                        .pop_front()
                        .expect("declaration serialized in the validation pass");
                    self.publication_declarations.insert(*pub_id, chunks);
                }
                Effect::DeletePublicationDeclaration(pub_id) => {
                    self.publication_declarations.remove(pub_id);
                }
                Effect::SetStagedSettlement(staged) => {
                    self.staged_settlements
                        .insert(staged.pub_id, staged.clone());
                }
                Effect::ClearStagedSettlement(pub_id) => {
                    self.staged_settlements.remove(pub_id);
                }
                Effect::InsertPin(pin) => {
                    self.pins.insert(pin.pin_id, pin.clone());
                }
                Effect::DeletePin(pin_id) => {
                    self.pins.remove(pin_id);
                }
                Effect::InsertSupport(support) => {
                    self.support_rows.insert(
                        (support.device, support.rank, support.object_id),
                        support.clone(),
                    );
                    self.object_gen_index
                        .entry(support.object_id)
                        .or_default()
                        .insert((support.device, support.rank));
                }
                Effect::DeleteSupport { dev, rank, id } => {
                    self.support_rows.remove(&(*dev, *rank, *id));
                    if let Some(rows) = self.object_gen_index.get_mut(id) {
                        rows.remove(&(*dev, *rank));
                        if rows.is_empty() {
                            self.object_gen_index.remove(id);
                        }
                    }
                }
                Effect::InsertEntrySupport {
                    dev,
                    rank,
                    entry,
                    id,
                } => {
                    let rows = self
                        .entry_supports
                        .entry((*dev, *rank, *entry))
                        .or_default();
                    if !rows.contains(id) {
                        rows.push(*id);
                        rows.sort_unstable();
                    }
                }
                Effect::UpdateSupportActiveEntries {
                    dev,
                    rank,
                    id,
                    delta,
                } => {
                    if let Some(s) = self.support_rows.get_mut(&(*dev, *rank, *id)) {
                        if *delta < 0 {
                            s.active_entries = s.active_entries.saturating_sub((-*delta) as u64);
                        } else {
                            s.active_entries = s.active_entries.saturating_add(*delta as u64);
                        }
                    }
                }
                Effect::RecordNonce { nonce, seen_at } => {
                    self.nonces.insert(*nonce, *seen_at);
                }
                Effect::RecordRate { key, timestamp } => {
                    self.rate_records
                        .entry(key.clone())
                        .or_default()
                        .push(*timestamp);
                }
                Effect::UpdateRegisters(regs) => {
                    self.reg = regs.clone();
                }
                Effect::SetControlHead(head) => {
                    self.control_head = *head;
                }
                Effect::InsertChain(row) => {
                    self.control_chain.insert(row.seq, row.wire.clone());
                }
                Effect::UpdateRoster(roster) => {
                    self.roster_state = roster.clone();
                }
                Effect::UpsertWrapper(row) => {
                    self.wrappers.insert(row.locator, row.clone());
                }
                Effect::SetReseedPending(devices) => {
                    let mut devices = devices.clone();
                    devices.sort_unstable();
                    devices.dedup();
                    self.session_reseed_unacknowledged = !devices.is_empty();
                    self.reseed_pending = devices;
                }
                Effect::UpsertSessionWatermark(watermark) => {
                    self.session_watermarks
                        .insert(watermark.session_ref, watermark.clone());
                }
                Effect::RemoveSessionRoot {
                    session_ref,
                    device,
                    object_id,
                } => {
                    if let Some(row) = self.session_roots_rows.get_mut(&(*session_ref, *device)) {
                        row.roots.retain(|root| root != object_id);
                    }
                    if self
                        .session_roots_rows
                        .get(&(*session_ref, *device))
                        .is_some_and(|row| row.roots.is_empty())
                    {
                        self.session_roots_rows.remove(&(*session_ref, *device));
                    }
                }
                Effect::InsertSessionRoot {
                    session_ref,
                    device,
                    object_id,
                } => {
                    let row = self
                        .session_roots_rows
                        .entry((*session_ref, *device))
                        .or_insert_with(|| SessionRootsRow {
                            session_ref: *session_ref,
                            device: *device,
                            roots: vec![],
                        });
                    if !row.roots.contains(object_id) {
                        row.roots.push(*object_id);
                        row.roots.sort_unstable();
                    }
                }
                Effect::InsertDelete(del) => {
                    self.deletes.insert(del.object_id, del.clone());
                }
                Effect::RemoveDelete(id) => {
                    self.deletes.remove(id);
                }
                Effect::RecordRetired(ret) => {
                    self.retired_ids.insert(ret.object_id, ret.clone());
                }
                Effect::SetTask(task) => {
                    self.tasks.insert(task.kind, task.clone());
                }
                Effect::ClearTask(kind) => {
                    self.tasks.remove(kind);
                }
                Effect::SetObjectRefunded { id, refunded } => {
                    if *refunded {
                        self.refunded_objects.insert(*id);
                    } else {
                        self.refunded_objects.remove(id);
                    }
                }
                Effect::QueueIntentRevoke(key) => {
                    self.pending_revokes.insert(key.clone());
                }
                Effect::ClearIntentRevoke(key) => {
                    self.pending_revokes.remove(key);
                }
            }
        }
        Ok(())
    }
}

/// Compute the row changes that admit a session object's upload claim.
/// The caller must read and apply these changes in one account transaction:
/// checking quota separately in each session's Durable Object could let two
/// writers spend the same remaining account capacity.
pub fn session_claim<S: AccountRows>(
    rows: &S,
    mut claim: ObjectRow,
    now_ms: u64,
) -> R<Vec<Effect>> {
    let provenance = claim
        .session_provenance
        .as_ref()
        .ok_or_else(|| RowsError::InvalidInput("session_provenance_missing".into()))?;
    if claim.claim_expiry.is_none_or(|expiry| expiry <= now_ms) {
        return Err(RowsError::Conflict("claim_expired".into()));
    }
    let mut registers = rows.registers()?;
    if provenance.account_generation != registers.account_generation {
        return Err(RowsError::Conflict("object_id_bound_differently".into()));
    }
    if rows.retired(&claim.object_id)?.is_some() {
        return Err(RowsError::Conflict("retired_id".into()));
    }
    if let Some(existing) = rows.object(&claim.object_id)? {
        if existing.state == ObjectState::Deleted {
            return Err(RowsError::Conflict("retired_id".into()));
        }
        if rows.delete_claim(&claim.object_id)?.is_some() {
            return Err(RowsError::Conflict("delete_pending_reuse".into()));
        }
        if existing.session_provenance != claim.session_provenance
            || existing.wire_b3 != claim.wire_b3
            || existing.wire_len != claim.wire_len
            || existing.object_type != claim.object_type
        {
            return Err(RowsError::Conflict("object_id_bound_differently".into()));
        }
        claim.refcount = existing.refcount;
        claim.upload_seq = existing.upload_seq;
        claim.state = if existing.state == ObjectState::Live {
            ObjectState::Live
        } else {
            ObjectState::Claimed
        };
        claim.unreferenced_since = None;
        let mut effects = Vec::with_capacity(2);
        if claim.state == ObjectState::Claimed {
            // A re-adopted claim carries a fresh expiry the sweep must meet.
            effects.push(arm_session_claim_sweep(rows, claim.claim_expiry)?);
        }
        effects.insert(0, Effect::InsertObject(claim));
        return Ok(effects);
    }
    if rows
        .session_watermark(&provenance.session_ref)?
        .is_some_and(|watermark| provenance.claim_seq <= watermark.watermark)
    {
        return Err(RowsError::Conflict("claim_seq_conflict".into()));
    }
    registers.used_bytes = registers
        .used_bytes
        .checked_add(claim.wire_len)
        .filter(|used| *used <= registers.quota_bytes)
        .ok_or_else(|| RowsError::Conflict("quota_exceeded".into()))?;
    let watermark = SessionWatermark {
        session_ref: provenance.session_ref,
        watermark: provenance.claim_seq,
    };
    claim.state = ObjectState::Claimed;
    claim.upload_seq = provenance.claim_seq;
    claim.refcount = 0;
    claim.unreferenced_since = None;
    let arm = arm_session_claim_sweep(rows, claim.claim_expiry)?;
    Ok(vec![
        Effect::InsertObject(claim),
        Effect::UpdateRegisters(registers),
        Effect::UpsertSessionWatermark(watermark),
        arm,
    ])
}

/// Bring the reservation sweep's deadline forward to `expiry` when it is
/// earlier. Session claims that are never settled are retired by the same
/// sweep that retires expired publication reservations, on the same alarm,
/// so a claim arms that task exactly as `Reserve` does.
fn arm_session_claim_sweep<S: AccountRows>(rows: &S, expiry: Option<u64>) -> R<Effect> {
    let expiry = expiry.ok_or_else(|| RowsError::InvalidInput("claim_expiry_missing".into()))?;
    let deadline = rows
        .task(TaskKind::ReservationSweep)?
        .map_or(expiry, |task| task.deadline.min(expiry));
    Ok(Effect::SetTask(TaskRow {
        kind: TaskKind::ReservationSweep,
        cursor: None,
        deadline,
    }))
}

/// One page of the sweep of expired, never-settled session claims: every
/// session object still `Claimed` whose claim expiry has passed takes the
/// session-expiry transition. That covers a claim whose outbox entry was never
/// delivered, and one refused `upload_unverified` that no later delivery
/// settled. Returns the effects, or `None` when nothing is due. The caller
/// runs this from the reservation sweep's alarm slot and re-arms that task
/// from [`AccountRows::earliest_session_claim_expiry`].
pub fn sweep_expired_session_claims<S: AccountRows>(
    rows: &S,
    now_ms: u64,
) -> R<Option<Vec<Effect>>> {
    let page = rows.expired_session_claims(now_ms)?;
    if page.rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        page.rows
            .iter()
            .flat_map(|object_id| session_claim_expiry_effects(*object_id, now_ms))
            .collect(),
    ))
}

/// The session-expiry transition (§5.8): a session claim that will never be
/// settled goes from `Claimed` to `DeletePending` and becomes a delete
/// candidate from now. Its bytes stay counted. There is no refund here and no
/// refund marker, so delete-confirm charges them off exactly once. Used by
/// settlement's refusals and by the sweep of expired, unsettled claims.
pub fn session_claim_expiry_effects(object_id: ObjectId, now_ms: u64) -> [Effect; 2] {
    [
        Effect::UpdateObjectState {
            id: object_id,
            state: ObjectState::DeletePending,
        },
        Effect::UpdateObjectUnreferencedSince {
            id: object_id,
            at: Some(now_ms),
        },
    ]
}

/// One session claim's recorded type, length and digest. The object stored in
/// R2 (the object store) must match them before settlement may make the claim
/// `Live`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionSettleBinding {
    pub object_id: ObjectId,
    pub object_type: u8,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
}

/// The result of an R2 HEAD request for one [`SessionSettleBinding`]:
/// `matched` is true only when the object exists in R2 with exactly that size
/// and `b3` digest metadata.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionSettleHead {
    pub binding: SessionSettleBinding,
    pub matched: bool,
}

/// A claim settlement refused for good. Retrying the same delivery gives the
/// same answer, so the session object records it instead of retrying.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionSettleRefusal {
    pub object_id: ObjectId,
    pub code: String,
}

/// The outcome of one settlement delivery, per object id.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionSettleReport {
    /// Claims this delivery moved from `Claimed` to `Live`.
    pub settled: Vec<ObjectId>,
    /// This session's claims that were already `Live` (or protected by
    /// reconstruction): a replayed delivery lands here and changes nothing.
    pub already_settled: Vec<ObjectId>,
    /// Ids in the token's protected union that are not this session's
    /// claims, such as a folded commit the publish plane owns. Settlement
    /// leaves them alone.
    pub not_session_claims: Vec<ObjectId>,
    pub refused: Vec<SessionSettleRefusal>,
}

enum SettleDecision {
    AlreadySettled,
    NotSessionClaim,
    /// A `Claimed` row that can settle only once an R2 HEAD confirms its bytes.
    NeedsHead(SessionSettleBinding),
    /// A terminal refusal; `expire` also retires a still-`Claimed` row.
    Refuse {
        code: &'static str,
        expire: bool,
    },
}

fn settle_decision<S: AccountRows>(
    rows: &S,
    session_ref: &SessionRef,
    object_id: &ObjectId,
    account_generation: u64,
    now_ms: u64,
) -> R<SettleDecision> {
    let Some(object) = rows.object(object_id)? else {
        return Ok(SettleDecision::Refuse {
            code: "session_claim_missing",
            expire: false,
        });
    };
    let Some(provenance) = object
        .session_provenance
        .as_ref()
        .filter(|provenance| provenance.session_ref == *session_ref)
    else {
        return Ok(SettleDecision::NotSessionClaim);
    };
    Ok(match object.state {
        ObjectState::Live | ObjectState::ProtectedUnknown => SettleDecision::AlreadySettled,
        ObjectState::DeletePending | ObjectState::Deleted => SettleDecision::Refuse {
            code: "claim_expired",
            expire: false,
        },
        // A reseed revokes authority issued under the previous account
        // generation, so a tail claimed before it is never settled after it.
        ObjectState::Claimed if provenance.account_generation != account_generation => {
            SettleDecision::Refuse {
                code: "claim_generation_superseded",
                expire: true,
            }
        }
        ObjectState::Claimed if object.claim_expiry.is_none_or(|expiry| expiry <= now_ms) => {
            SettleDecision::Refuse {
                code: "claim_expired",
                expire: true,
            }
        }
        ObjectState::Claimed => SettleDecision::NeedsHead(SessionSettleBinding {
            object_id: *object_id,
            object_type: object.object_type,
            wire_len: object.wire_len,
            wire_b3: object.wire_b3,
        }),
    })
}

/// The claims whose bytes a settlement delivery must confirm with an R2 HEAD
/// request before it can decide:
/// this session's `Claimed`, unexpired, current-generation rows among `ids`.
/// Read outside the write transaction; [`session_settle`] re-reads every
/// row inside it, because the heads are awaited in between.
pub fn session_settle_heads_needed<S: AccountRows>(
    rows: &S,
    session_ref: &SessionRef,
    ids: &[ObjectId],
    now_ms: u64,
) -> R<Vec<SessionSettleBinding>> {
    let generation = rows.registers()?.account_generation;
    let mut needed = Vec::new();
    for object_id in ids.iter().collect::<BTreeSet<_>>() {
        if let SettleDecision::NeedsHead(binding) =
            settle_decision(rows, session_ref, object_id, generation, now_ms)?
        {
            needed.push(binding);
        }
    }
    Ok(needed)
}

/// Settle a session's tail claims, delivered by its session object from the
/// outbox row its token CAS wrote (`CLOUD_PLANE_V2.md` §5, step 7).
///
/// `ids` is the token's protected union. Each id is decided on its own
/// account row, keyed by the row's `(session_ref, claim_seq)` and exact
/// binding `(object_type, wire_len, wire_b3)`: only a row of THIS session is
/// settled, and only when R2's head for that exact binding matched. The
/// result is idempotent: a replay finds the rows `Live` and reports them as
/// already settled, with no effects.
///
/// Quota (§5.8): settlement never changes `used_bytes`. The bytes were
/// charged once at `SessionClaimBatch`, and the only decrement is
/// delete-confirm. A refused claim that is still `Claimed` (expired, or
/// claimed under a superseded account generation) takes the session-expiry
/// transition `Claimed -> DeletePending` and stays counted until the delete
/// executor confirms it gone; there is no refund here.
///
/// An `Err` is transient: nothing is applied and the delivery is retried.
/// That covers a head result that no longer matches the row (the row
/// changed while the heads were awaited) and a root set that is full.
pub fn session_settle<S: AccountRows>(
    rows: &S,
    session_ref: &SessionRef,
    holder: &Pseudonym,
    ids: &[ObjectId],
    heads: &[SessionSettleHead],
    now_ms: u64,
) -> R<(Vec<Effect>, SessionSettleReport)> {
    let generation = rows.registers()?.account_generation;
    let mut effects = Vec::new();
    let mut report = SessionSettleReport::default();
    for object_id in ids.iter().collect::<BTreeSet<_>>() {
        match settle_decision(rows, session_ref, object_id, generation, now_ms)? {
            SettleDecision::AlreadySettled => report.already_settled.push(*object_id),
            SettleDecision::NotSessionClaim => report.not_session_claims.push(*object_id),
            SettleDecision::Refuse { code, expire } => {
                if expire {
                    effects.extend(session_claim_expiry_effects(*object_id, now_ms));
                }
                report.refused.push(SessionSettleRefusal {
                    object_id: *object_id,
                    code: code.into(),
                });
            }
            SettleDecision::NeedsHead(binding) => {
                let head = heads
                    .iter()
                    .find(|head| head.binding == binding)
                    .ok_or_else(|| RowsError::Conflict("session_settle_head_stale".into()))?;
                if head.matched {
                    report.settled.push(*object_id);
                } else {
                    // R2 holds no object with this exact size and digest, so
                    // the claim stays `Claimed`: a pending row is never
                    // evidence that bytes landed.
                    report.refused.push(SessionSettleRefusal {
                        object_id: *object_id,
                        code: "upload_unverified".into(),
                    });
                }
            }
        }
    }
    if report.settled.is_empty() {
        return Ok((effects, report));
    }
    // Settled objects become roots of the token holder's set in the same
    // transaction, so protection is continuous from the moment they are
    // `Live`. Settlement only inserts: the device's next SessionRootsAttest
    // replaces the whole set and stays authoritative. The cost is that a
    // delivery arriving after a newer attestation dropped some of these ids
    // protects them again until the following attestation; that errs toward
    // keeping data.
    let existing = rows
        .session_roots(session_ref, holder)?
        .map_or_else(Vec::new, |row| row.roots);
    let added = report
        .settled
        .iter()
        .filter(|id| !existing.contains(id))
        .count();
    if existing.len().saturating_add(added) > crate::cloud::token::MAX_PROTECTED_UNION {
        // Transient, not terminal: the device's next attestation shrinks the
        // set, and the retried delivery then fits.
        return Err(RowsError::Conflict(
            "session_settle_roots_cap_exceeded".into(),
        ));
    }
    for object_id in &report.settled {
        effects.push(Effect::UpdateObjectState {
            id: *object_id,
            state: ObjectState::Live,
        });
        effects.push(Effect::UpdateObjectUnreferencedSince {
            id: *object_id,
            at: Some(now_ms),
        });
        if !existing.contains(object_id) {
            effects.push(Effect::InsertSessionRoot {
                session_ref: *session_ref,
                device: *holder,
                object_id: *object_id,
            });
        }
    }
    Ok((effects, report))
}

#[cfg(test)]
mod session_settle_tests {
    use super::*;
    use crate::cloud::reclamation::{claim_delete, confirm_delete};

    const SESSION: SessionRef = [0x51; 16];
    const HOLDER: Pseudonym = [0x52; 16];
    const TAIL: ObjectId = [0x53; 16];
    const WIRE_LEN: u64 = 40;
    const EXPIRY: u64 = 10_000;

    fn account() -> MemRows {
        let mut rows = MemRows::new();
        rows.apply(&[Effect::UpdateRegisters(Registers {
            account_generation: 1,
            quota_bytes: 1_000,
            ..Registers::default()
        })])
        .unwrap();
        rows
    }

    fn claim(rows: &mut MemRows, object_id: ObjectId, claim_seq: u64) -> SessionSettleBinding {
        let row = ObjectRow {
            object_id,
            object_type: crate::envelope::ObjectType::Slab as u8,
            state: ObjectState::Claimed,
            wire_len: WIRE_LEN,
            wire_b3: [object_id[0]; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: None,
            session_provenance: Some(SessionProvenance {
                session_ref: SESSION,
                claim_seq,
                first_seq: claim_seq,
                last_seq: claim_seq,
                account_generation: 1,
                key_epoch: 0,
            }),
            claim_expiry: Some(EXPIRY),
        };
        let effects = session_claim(rows, row.clone(), 1).unwrap();
        rows.apply(&effects).unwrap();
        SessionSettleBinding {
            object_id,
            object_type: row.object_type,
            wire_len: row.wire_len,
            wire_b3: row.wire_b3,
        }
    }

    fn heads(rows: &MemRows, ids: &[ObjectId], now: u64, matched: bool) -> Vec<SessionSettleHead> {
        session_settle_heads_needed(rows, &SESSION, ids, now)
            .unwrap()
            .into_iter()
            .map(|binding| SessionSettleHead { binding, matched })
            .collect()
    }

    fn settle(
        rows: &mut MemRows,
        ids: &[ObjectId],
        now: u64,
        matched: bool,
    ) -> SessionSettleReport {
        let heads = heads(rows, ids, now, matched);
        let (effects, report) = session_settle(rows, &SESSION, &HOLDER, ids, &heads, now).unwrap();
        rows.apply(&effects).unwrap();
        report
    }

    fn refusal(code: &str) -> Vec<SessionSettleRefusal> {
        vec![SessionSettleRefusal {
            object_id: TAIL,
            code: code.into(),
        }]
    }

    /// Drive a retired claim through the delete executor's claim and confirm,
    /// the only place its bytes leave `used_bytes`.
    fn delete_through_reclamation(rows: &mut MemRows) {
        let now = EXPIRY + 200_000;
        rows.apply(&claim_delete(rows, TAIL, now).unwrap()).unwrap();
        let token = rows.delete_claim(&TAIL).unwrap().unwrap().token;
        rows.apply(&confirm_delete(rows, &token, now).unwrap())
            .unwrap();
    }

    #[test]
    fn a_verified_claim_becomes_live_and_rooted_and_a_replay_changes_nothing() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let used = rows.registers().unwrap().used_bytes;
        let report = settle(&mut rows, &[TAIL], 5, true);
        assert_eq!(report.settled, vec![TAIL]);
        assert!(report.refused.is_empty());
        let object = rows.object(&TAIL).unwrap().unwrap();
        assert_eq!(object.state, ObjectState::Live);
        assert_eq!(object.unreferenced_since, Some(5));
        assert!(rows.session_root_protected(&TAIL).unwrap());
        assert_eq!(
            rows.session_roots(&SESSION, &HOLDER)
                .unwrap()
                .unwrap()
                .roots,
            vec![TAIL]
        );
        assert_eq!(rows.registers().unwrap().used_bytes, used);

        let heads = heads(&rows, &[TAIL], 6, true);
        assert!(heads.is_empty(), "a settled claim needs no second head");
        let (effects, report) =
            session_settle(&rows, &SESSION, &HOLDER, &[TAIL], &heads, 6).unwrap();
        assert!(effects.is_empty());
        assert_eq!(report.already_settled, vec![TAIL]);
        assert!(report.settled.is_empty() && report.refused.is_empty());
    }

    #[test]
    fn a_claim_whose_bytes_r2_does_not_hold_is_refused_and_stays_claimed() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let report = settle(&mut rows, &[TAIL], 5, false);
        assert_eq!(report.refused, refusal("upload_unverified"));
        assert!(report.settled.is_empty());
        assert_eq!(
            rows.object(&TAIL).unwrap().unwrap().state,
            ObjectState::Claimed
        );
        assert!(!rows.session_root_protected(&TAIL).unwrap());
    }

    #[test]
    fn a_head_for_a_different_binding_is_a_transient_refusal() {
        let mut rows = account();
        let mut binding = claim(&mut rows, TAIL, 1);
        binding.wire_b3 = [0xEE; 32];
        let heads = [SessionSettleHead {
            binding,
            matched: true,
        }];
        assert_eq!(
            session_settle(&rows, &SESSION, &HOLDER, &[TAIL], &heads, 5).map(|(_, report)| report),
            Err(RowsError::Conflict("session_settle_head_stale".into()))
        );
    }

    #[test]
    fn an_expired_claim_is_refused_without_a_refund_and_charged_off_once_at_delete() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let used = rows.registers().unwrap().used_bytes;
        assert_eq!(used, WIRE_LEN);
        let report = settle(&mut rows, &[TAIL], EXPIRY, true);
        assert_eq!(report.refused, refusal("claim_expired"));
        let object = rows.object(&TAIL).unwrap().unwrap();
        assert_eq!(object.state, ObjectState::DeletePending);
        assert_eq!(object.unreferenced_since, Some(EXPIRY));
        assert_eq!(
            rows.registers().unwrap().used_bytes,
            used,
            "no refund at refusal"
        );
        assert!(!rows.object_refunded(&TAIL).unwrap());

        // A later delivery naming the same tail is refused again and still
        // refunds nothing.
        let report = settle(&mut rows, &[TAIL], EXPIRY + 1, true);
        assert_eq!(report.refused, refusal("claim_expired"));
        assert_eq!(rows.registers().unwrap().used_bytes, used);

        delete_through_reclamation(&mut rows);
        assert_eq!(rows.registers().unwrap().used_bytes, used - WIRE_LEN);
    }

    #[test]
    fn an_unsettled_claim_past_expiry_is_swept_and_charged_off_once_at_delete() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let used = rows.registers().unwrap().used_bytes;
        // The claim armed the shared reservation sweep for its expiry.
        assert_eq!(
            rows.task(TaskKind::ReservationSweep)
                .unwrap()
                .unwrap()
                .deadline,
            EXPIRY
        );
        assert_eq!(rows.earliest_session_claim_expiry(), Ok(Some(EXPIRY)));
        assert_eq!(sweep_expired_session_claims(&rows, EXPIRY - 1), Ok(None));

        let effects = sweep_expired_session_claims(&rows, EXPIRY)
            .unwrap()
            .unwrap();
        rows.apply(&effects).unwrap();
        let object = rows.object(&TAIL).unwrap().unwrap();
        assert_eq!(object.state, ObjectState::DeletePending);
        assert_eq!(object.unreferenced_since, Some(EXPIRY));
        assert_eq!(
            rows.registers().unwrap().used_bytes,
            used,
            "no refund at the sweep"
        );
        assert!(!rows.object_refunded(&TAIL).unwrap());
        assert_eq!(rows.earliest_session_claim_expiry(), Ok(None));
        assert_eq!(sweep_expired_session_claims(&rows, EXPIRY + 1), Ok(None));

        delete_through_reclamation(&mut rows);
        assert_eq!(rows.registers().unwrap().used_bytes, used - WIRE_LEN);
    }

    #[test]
    fn an_unverified_claim_is_swept_once_it_expires() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let report = settle(&mut rows, &[TAIL], 5, false);
        assert_eq!(report.refused, refusal("upload_unverified"));
        let effects = sweep_expired_session_claims(&rows, EXPIRY)
            .unwrap()
            .unwrap();
        rows.apply(&effects).unwrap();
        assert_eq!(
            rows.object(&TAIL).unwrap().unwrap().state,
            ObjectState::DeletePending
        );
    }

    #[test]
    fn a_readopted_claim_rearms_the_sweep_for_its_fresh_expiry() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        rows.apply(
            &sweep_expired_session_claims(&rows, EXPIRY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        rows.apply(&[Effect::SetTask(TaskRow {
            kind: TaskKind::ReservationSweep,
            cursor: None,
            deadline: 1_000_000,
        })])
        .unwrap();
        let mut again = rows.object(&TAIL).unwrap().unwrap();
        again.claim_expiry = Some(EXPIRY * 3);
        rows.apply(&session_claim(&rows, again, EXPIRY + 1).unwrap())
            .unwrap();
        assert_eq!(
            rows.object(&TAIL).unwrap().unwrap().state,
            ObjectState::Claimed
        );
        assert_eq!(
            rows.task(TaskKind::ReservationSweep)
                .unwrap()
                .unwrap()
                .deadline,
            EXPIRY * 3
        );
    }

    #[test]
    fn a_claim_from_before_a_reseed_is_refused_and_charged_off_once_at_delete() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let used = rows.registers().unwrap().used_bytes;
        let mut registers = rows.registers().unwrap();
        registers.account_generation = 2;
        rows.apply(&[
            Effect::UpdateRegisters(registers),
            Effect::SetReseedPending(vec![HOLDER]),
        ])
        .unwrap();
        // Settlement does not wait for the devices to confirm the reseed.
        assert!(rows.session_reseed_unacked().unwrap());
        let report = settle(&mut rows, &[TAIL], 5, true);
        assert_eq!(report.refused, refusal("claim_generation_superseded"));
        assert_eq!(
            rows.object(&TAIL).unwrap().unwrap().state,
            ObjectState::DeletePending
        );
        assert_eq!(
            rows.registers().unwrap().used_bytes,
            used,
            "no refund at refusal"
        );

        delete_through_reclamation(&mut rows);
        assert_eq!(rows.registers().unwrap().used_bytes, used - WIRE_LEN);
    }

    #[test]
    fn ids_that_are_not_this_sessions_claims_are_left_alone() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let publish_object = [0x60; 16];
        rows.apply(&[Effect::InsertObject(ObjectRow {
            object_id: publish_object,
            object_type: crate::envelope::ObjectType::Slab as u8,
            state: ObjectState::Live,
            wire_len: 9,
            wire_b3: [9; 32],
            upload_seq: 0,
            refcount: 1,
            unreferenced_since: None,
            session_provenance: None,
            claim_expiry: None,
        })])
        .unwrap();
        let missing = [0x61; 16];
        let report = settle(&mut rows, &[TAIL, publish_object, missing], 5, true);
        assert_eq!(report.settled, vec![TAIL]);
        assert_eq!(report.not_session_claims, vec![publish_object]);
        assert_eq!(
            report.refused,
            vec![SessionSettleRefusal {
                object_id: missing,
                code: "session_claim_missing".into(),
            }]
        );
        assert_eq!(
            rows.session_roots(&SESSION, &HOLDER)
                .unwrap()
                .unwrap()
                .roots,
            vec![TAIL]
        );
        // Another session's delivery never settles this session's claim.
        let other = [0x70; 16];
        let (effects, report) = session_settle(&rows, &other, &HOLDER, &[TAIL], &[], 5).unwrap();
        assert!(effects.is_empty());
        assert_eq!(report.not_session_claims, vec![TAIL]);
    }

    #[test]
    fn a_full_holder_root_set_fails_the_delivery_transiently_until_attestation_shrinks_it() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let full: Vec<Effect> = (0..crate::cloud::token::MAX_PROTECTED_UNION as u64)
            .map(|index| {
                let mut object_id = [0x80; 16];
                object_id[8..].copy_from_slice(&index.to_be_bytes());
                Effect::InsertSessionRoot {
                    session_ref: SESSION,
                    device: HOLDER,
                    object_id,
                }
            })
            .collect();
        rows.apply(&full).unwrap();
        let heads = heads(&rows, &[TAIL], 5, true);
        assert_eq!(
            session_settle(&rows, &SESSION, &HOLDER, &[TAIL], &heads, 5).map(|(_, report)| report),
            Err(RowsError::Conflict(
                "session_settle_roots_cap_exceeded".into()
            ))
        );
        assert_eq!(
            rows.object(&TAIL).unwrap().unwrap().state,
            ObjectState::Claimed
        );

        // The device's next attestation replaces its set with a smaller one;
        // the retried delivery then settles.
        let Effect::InsertSessionRoot { object_id, .. } = full[0] else {
            unreachable!()
        };
        rows.apply(&[Effect::RemoveSessionRoot {
            session_ref: SESSION,
            device: HOLDER,
            object_id,
        }])
        .unwrap();
        let report = settle(&mut rows, &[TAIL], 5, true);
        assert_eq!(report.settled, vec![TAIL]);
        assert_eq!(
            rows.session_roots(&SESSION, &HOLDER)
                .unwrap()
                .unwrap()
                .roots
                .len(),
            crate::cloud::token::MAX_PROTECTED_UNION
        );
    }
}

#[cfg(test)]
mod paged_read_tests {
    use super::*;

    #[test]
    fn chain_page_at_bound_continues_and_past_end_finishes() {
        let mut rows = MemRows::default();
        for seq in 0..CHAIN_PAGE_RECORDS as u64 {
            rows.control_chain.insert(seq, seq.to_be_bytes().to_vec());
        }
        let page = rows.chain_page(0, None).unwrap();
        assert_eq!(page.rows.len(), CHAIN_PAGE_RECORDS);
        assert!(page.next.is_some());
        let end = rows.chain_page(0, page.next).unwrap();
        assert!(end.rows.is_empty());
        assert!(end.next.is_none());
    }

    #[test]
    fn chain_page_refuses_forged_or_cross_range_cursor() {
        let mut rows = MemRows::default();
        rows.control_chain.insert(0, vec![1, 2, 3]);
        let authentic = chain_cursor(&ChainRow {
            seq: 0,
            wire: vec![1, 2, 3],
        });
        let forged = chain_cursor(&ChainRow {
            seq: 0,
            wire: vec![4],
        });
        assert!(rows.chain_page(0, Some(forged)).is_err());
        assert!(rows.chain_page(1, Some(authentic)).is_err());
        assert!(decode_chain_cursor(&"é".repeat(40)).is_err());
    }

    #[test]
    fn generations_page_preserves_device_rank_cursor_and_finishes() {
        let mut rows = MemRows::default();
        for rank in 0..GENERATIONS_PAGE_ROWS as u64 {
            rows.apply(&[Effect::InsertGeneration(GenerationRow {
                device: [1; 16],
                rank,
                manifest_id: [2; 16],
                commit_hash: [3; 32],
                parent_manifest_id: None,
                published_at: 4,
                key_epoch: 0,
                state: GenerationState::Retained,
                retire_after: None,
            })])
            .unwrap();
        }
        let page = rows.generations_page(None).unwrap();
        assert_eq!(page.rows.len(), GENERATIONS_PAGE_ROWS);
        assert!(page.next.is_some());
        let end = rows.generations_page(page.next).unwrap();
        assert!(end.rows.is_empty());
        assert!(end.next.is_none());
        assert!(rows.generations_page(Some("bad".into())).is_err());
    }
}

#[cfg(test)]
mod declaration_chunk_tests {
    use super::*;
    use crate::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim,
    };

    /// A declaration shaped like a production publication: `members` closure
    /// objects, each supported by exactly one of `entries` captured entries.
    fn production_shape(members: u32, entries: u32) -> PublicationDeclaration {
        let entry_id = |index: u32| {
            let mut id = [0xe0; 16];
            id[..4].copy_from_slice(&index.to_be_bytes());
            id
        };
        let object_id = |index: u32| {
            let mut id = [0x0b; 16];
            id[..4].copy_from_slice(&index.to_be_bytes());
            id
        };
        let mut counts = vec![0u64; entries as usize];
        let support = (0..members)
            .map(|index| {
                counts[(index % entries) as usize] += 1;
                PublicationSupport {
                    entry_pseudonym: entry_id(index % entries),
                    object_id: object_id(index),
                }
            })
            .collect();
        PublicationDeclaration {
            entries: (0..entries)
                .map(|index| PublicationEntry {
                    entry_pseudonym: entry_id(index),
                    disposition: PublicationDisposition::Captured,
                    object_count: counts[index as usize],
                })
                .collect(),
            closure: (0..members)
                .map(|index| PublishClaim {
                    object_id: object_id(index),
                    object_type: 3,
                    wire_len: 4_096 + u64::from(index),
                    wire_b3: [(index % 251) as u8; 32],
                })
                .collect(),
            support,
        }
    }

    fn refusal(name: &str) -> RowsError {
        RowsError::Storage(name.to_owned())
    }

    #[test]
    fn production_shape_declaration_splits_under_the_value_cap_and_round_trips() {
        let declaration = production_shape(30_000, 512);
        declaration.validate().unwrap();
        let chunks = declaration_chunks(&declaration).unwrap();
        let total = serde_json::to_vec(&declaration).unwrap().len();
        // The single-value form is what Durable Object SQLite refused.
        assert!(
            total > 2_000_000,
            "fixture must exceed the 2 MB cap: {total}"
        );
        assert!(chunks.len() > 1);
        for (seq, chunk) in chunks.iter().enumerate() {
            assert_eq!(chunk.seq as usize, seq);
            assert_eq!(chunk.chunk_count as usize, chunks.len());
            assert_eq!(chunk.total_len as usize, total);
            assert!(chunk.bytes.len() <= DECLARATION_CHUNK_BYTES);
        }
        assert_eq!(reassemble_declaration(&chunks).unwrap(), declaration);
    }

    #[test]
    fn reassembly_refuses_a_dropped_middle_chunk_even_when_the_rest_still_parses() {
        let declaration = production_shape(3, 1);
        let member = |index: usize| serde_json::to_string(&declaration.closure[index]).unwrap();
        let head = format!(
            "{{\"entries\":{},\"closure\":[{}",
            serde_json::to_string(&declaration.entries).unwrap(),
            member(0)
        );
        let middle = format!(",{}", member(1));
        let tail = format!(
            ",{}],\"support\":{}}}",
            member(2),
            serde_json::to_string(&declaration.support).unwrap()
        );
        let total_len = (head.len() + middle.len() + tail.len()) as u64;
        let chunk = |seq: u32, text: &str| DeclarationChunk {
            seq,
            chunk_count: 3,
            total_len,
            bytes: text.as_bytes().to_vec(),
        };
        let chunks = [chunk(0, &head), chunk(1, &middle), chunk(2, &tail)];
        assert_eq!(reassemble_declaration(&chunks).unwrap(), declaration);

        // Without the middle slice the bytes are still a well-formed, smaller
        // declaration: only the completeness check stands between a storage
        // fault and a silently shrunken membership graph.
        let spliced = format!("{head}{tail}");
        let parsed: PublicationDeclaration = serde_json::from_str(&spliced).unwrap();
        assert_eq!(parsed.closure.len(), 2);
        assert_eq!(
            reassemble_declaration(&[chunks[0].clone(), chunks[2].clone()]),
            Err(refusal("publication_declaration_chunk_gap"))
        );
    }

    #[test]
    fn reassembly_refuses_missing_last_duplicate_and_absent_first_chunks() {
        let declaration = production_shape(40, 4);
        let chunks = split_declaration(&declaration, 256).unwrap();
        assert!(chunks.len() >= 4);
        let last = chunks.len() - 1;
        assert_eq!(
            reassemble_declaration(&chunks[..last]),
            Err(refusal("publication_declaration_incomplete"))
        );
        assert_eq!(
            reassemble_declaration(&chunks[1..]),
            Err(refusal("publication_declaration_chunk_gap"))
        );
        let mut duplicated = chunks.clone();
        duplicated.insert(2, chunks[1].clone());
        assert_eq!(
            reassemble_declaration(&duplicated),
            Err(refusal("publication_declaration_chunk_duplicate"))
        );
        assert_eq!(
            reassemble_declaration(&[]),
            Err(refusal("publication_declaration_incomplete"))
        );
        assert_eq!(reassemble_declaration(&chunks).unwrap(), declaration);
    }

    /// Rewrite every 16- or 32-byte hex string in `value` back into the
    /// JSON number-array spelling serde used for byte fields before they
    /// moved to hex, producing a declaration as an older client stored it.
    fn to_number_arrays(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::String(text)
                if matches!(text.len(), 32 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                let bytes = (0..text.len())
                    .step_by(2)
                    .map(|i| {
                        serde_json::Value::from(u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                    })
                    .collect();
                *value = serde_json::Value::Array(bytes);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(to_number_arrays),
            serde_json::Value::Object(fields) => fields.values_mut().for_each(to_number_arrays),
            _ => {}
        }
    }

    #[test]
    fn stored_declaration_in_the_number_array_encoding_is_refused_by_name() {
        let declaration = production_shape(3_000, 16);
        let mut legacy = serde_json::to_value(&declaration).unwrap();
        to_number_arrays(&mut legacy);
        let legacy = serde_json::to_vec(&legacy).unwrap();
        // The fixture really is the old spelling: an object id as numbers.
        assert!(legacy.windows(13).any(|w| w == b"\"object_id\":["));
        let total_len = legacy.len() as u64;
        let pieces = legacy.chunks(DECLARATION_CHUNK_BYTES).collect::<Vec<_>>();
        let chunks = pieces
            .iter()
            .enumerate()
            .map(|(seq, piece)| DeclarationChunk {
                seq: seq as u32,
                chunk_count: pieces.len() as u32,
                total_len,
                bytes: piece.to_vec(),
            })
            .collect::<Vec<_>>();
        assert_eq!(
            reassemble_declaration(&chunks),
            Err(RowsError::Conflict(
                "declaration_encoding_unsupported".into()
            ))
        );
        // Truncated JSON is corruption, not the old encoding, and keeps the
        // generic storage refusal.
        let mut corrupt = declaration_chunks(&declaration).unwrap();
        let last = corrupt.last_mut().unwrap();
        last.bytes[0] = b'#';
        assert!(matches!(
            reassemble_declaration(&corrupt),
            Err(RowsError::Storage(message)) if message.starts_with("invalid publication declaration")
        ));
    }

    #[test]
    fn mem_rows_refuses_a_declaration_missing_a_middle_or_last_chunk() {
        let pub_id = [0x5a; 16];
        let declaration = production_shape(8_000, 64);
        let mut rows = MemRows::default();
        rows.apply(&[Effect::InsertPublicationDeclaration {
            pub_id,
            declaration: declaration.clone(),
        }])
        .unwrap();
        let stored = rows.publication_declarations[&pub_id].clone();
        assert!(stored.len() >= 3, "fixture must span at least three chunks");
        assert_eq!(
            rows.publication_declaration(&pub_id).unwrap(),
            Some(declaration)
        );

        let mut missing_middle = rows.clone();
        missing_middle
            .publication_declarations
            .get_mut(&pub_id)
            .unwrap()
            .remove(1);
        assert_eq!(
            missing_middle.publication_declaration(&pub_id),
            Err(refusal("publication_declaration_chunk_gap"))
        );
        assert_eq!(
            missing_middle.publication_declaration_page(&pub_id, 0),
            Err(refusal("publication_declaration_chunk_gap"))
        );

        let mut missing_last = rows.clone();
        missing_last
            .publication_declarations
            .get_mut(&pub_id)
            .unwrap()
            .pop();
        assert_eq!(
            missing_last.publication_declaration(&pub_id),
            Err(refusal("publication_declaration_incomplete"))
        );
        assert_eq!(
            missing_last.publication_declaration_page(&pub_id, 0),
            Err(refusal("publication_declaration_incomplete"))
        );
    }
}
