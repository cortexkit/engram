//! Shared account rows for control, identity sync, streams and receipts.
//!
//! Backup publication, containers and reclamation use the set-based v3 store.
//! `MemRows` mirrors the shared SQL adapter's atomic effect application.

use std::collections::BTreeMap;

pub type ObjectId = [u8; 16];
pub type Pseudonym = [u8; 16];
pub type EntryPseudonym = [u8; 16];
pub type PubId = [u8; 16];
pub type PinId = [u8; 16];
pub type Nonce = [u8; 24];
pub type Cursor = String;
pub type SessionRef = [u8; 16];

pub const PAGE_CAP: usize = 256;
/// Largest exactly representable integer in the Worker SQL binding API.
pub const MAX_SQL_INTEGER: u64 = (1u64 << 53) - 1;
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

/// Continuation cursor for a generation listing, ordered by device and rank.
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

pub fn require_sql_integer(name: &str, value: u64) -> R<u64> {
    if value > MAX_SQL_INTEGER {
        return Err(RowsError::InvalidInput(format!(
            "{name}_outside_sql_integer_range"
        )));
    }
    Ok(value)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorRelease {
    pub rank: u64,
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadRow {
    pub device: Pseudonym,
    pub rank: u64,
    pub manifest_id: ObjectId,
    pub head_hash: [u8; 32],
}

/// Metadata for the kept restore-pin table; v3 owns each pin's set scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRow {
    pub pin_id: PinId,
    pub device: Pseudonym,
    pub rank: u64,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum IndexChildKind {
    Slab,
    HeaderArchive,
    LeafIndex,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IndexChild {
    pub child_id: ObjectId,
    pub kind: IndexChildKind,
}

pub const INDEX_ROWS_PER_CHUNK: usize = 30;

/// Encodes up to `INDEX_ROWS_PER_CHUNK` children of a session index as fixed
/// 17-byte rows (16-byte object id, then a kind byte). The daemon stores
/// these rows with each pending fold, the step that packs a session's uploads
/// into slabs and indexes, so that a fold retried after a crash declares
/// exactly the same index membership to the cloud.
pub fn encode_index_chunk(children: &[IndexChild]) -> R<Vec<u8>> {
    if children.len() > INDEX_ROWS_PER_CHUNK {
        return Err(RowsError::InvalidInput("index_chunk_too_large".into()));
    }
    let mut bytes = Vec::with_capacity(children.len() * 17);
    for child in children {
        bytes.extend_from_slice(&child.child_id);
        bytes.push(match child.kind {
            IndexChildKind::Slab => 0,
            IndexChildKind::HeaderArchive => 1,
            IndexChildKind::LeafIndex => 2,
        });
    }
    Ok(bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedDeviceHead {
    pub device: Pseudonym,
    pub number: u64,
    pub at_ms: u64,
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

/// A stored zero quota uses the publish path's established 10 GiB fallback.
/// This does not replace the explicit quota provisioned by client enrollment.
pub const DEFAULT_QUOTA_BYTES: u64 = 10 << 30;

pub fn effective_quota(quota_bytes: u64) -> u64 {
    if quota_bytes == 0 {
        DEFAULT_QUOTA_BYTES
    } else {
        quota_bytes
    }
}

/// Refusal code for a write that would take the account's `used_bytes` past
/// its `quota_bytes`. That register is a fixed, operator-set hard safety
/// ceiling set far above any hosted plan; plan storage allowances are soft,
/// evaluated by the account service, and never refuse a write. The code says
/// "ceiling" so that neither users nor other services read this refusal as
/// a plan limit.
pub const STORAGE_CEILING_EXCEEDED: &str = "storage_ceiling_exceeded";

/// The code this refusal had before it was renamed; Workers deployed before
/// the rename still send it. Clients keep accepting it so a daemon and a
/// Worker of either age agree.
pub const LEGACY_STORAGE_CEILING_EXCEEDED: &str = "quota_exceeded";

/// True for either spelling of the storage safety ceiling refusal code.
pub fn is_storage_ceiling_code(code: &str) -> bool {
    code == STORAGE_CEILING_EXCEEDED || code == LEGACY_STORAGE_CEILING_EXCEEDED
}

/// What a client tells its user when the storage safety ceiling refuses.
pub const STORAGE_CEILING_MESSAGE: &str = "the account's storage safety ceiling was reached";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Registers {
    pub account_incarnation: [u8; 16],
    pub account_generation: u64,
    pub delete_episode_seq: u64,
    pub used_bytes: u64,
    pub stream_bytes: u64,
    pub wrapper_bytes: u64,
    pub v3_ready: bool,
    pub claimed_objects: u64,
    pub pending_claim_objects: u64,
    pub abandoned_kept_objects: u64,
    pub deleting_objects: u64,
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
pub struct WrapperRow {
    pub locator: [u8; 32],
    pub wire_b3: [u8; 32],
    pub wire_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    AccountStateAttempt(u64),
    InsertIdentityEntry(IdentityEntryRow),
    InsertStreamEntry(StreamEntryRow),
    SetStreamHead {
        writer: Pseudonym,
        module_tag: [u8; 32],
        head: u64,
    },
    SetIdentityHead(u64),
    InsertIdentityReceipt(IdentityReceiptRow),
    InsertCutReceipt(CutReceiptRow),
    UpsertAgentRecord(AgentRecordRow),
    InsertAgentRecordReceipt(AgentRecordReceiptRow),
    PruneAgentRecordReceipts {
        row_key: [u8; 32],
        through_version: u64,
    },
    SetFloorRelease {
        dev: Pseudonym,
        entry: EntryPseudonym,
        release: FloorRelease,
    },
    RetentionWake(u64),
    InsertJournal(JournalRow),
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityEntryRow {
    pub position: u64,
    pub wire: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEntryRow {
    pub writer: Pseudonym,
    pub module_tag: [u8; 32],
    pub seq: u64,
    pub digest: [u8; 32],
    pub wire: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityReceiptRow {
    pub id: [u8; 16],
    pub digest: [u8; 32],
    pub position: u64,
}

/// One immutable first-write receipt and its signed envelope per cut id.
/// Abort receipts retain their envelope but are not readable as manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutReceiptRow {
    pub cut_id: [u8; 16],
    pub kind: crate::agent_sync::CutKind,
    pub digest: [u8; 32],
    pub wire: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRecordRow {
    pub row_key: [u8; 32],
    pub version: u64,
    pub author: [u8; 16],
    pub wire: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRecordReceiptRow {
    pub id: [u8; 16],
    pub row_key: [u8; 32],
    pub version: u64,
    pub digest: [u8; 32],
}

fn validate_stream_range(from: u64, through: u64) -> R<()> {
    if from == 0 || through > MAX_SQL_INTEGER || through < from || through - from >= PAGE_CAP as u64
    {
        return Err(RowsError::InvalidInput("stream range out of bounds".into()));
    }
    Ok(())
}

/// Shared account storage; v3 backup decisions use `v3::store::Store`.
pub trait AccountRows {
    /// Published heads for the current roster only, ordered by device; at most 64.
    fn published_device_heads(&self) -> R<Vec<PublishedDeviceHead>> {
        Err(RowsError::Unimplemented("published_device_heads"))
    }
    /// Most recent publish, including devices no longer in the roster.
    fn newest_published_generation(&self) -> R<Option<PublishedDeviceHead>> {
        Err(RowsError::Unimplemented("newest_published_generation"))
    }
    fn account_state_attempt_hour(&self) -> R<Option<u64>> {
        Err(RowsError::Unimplemented("account_state_attempt_hour"))
    }
    fn stream_head(&self, _writer: &Pseudonym, _module_tag: &[u8; 32]) -> R<u64> {
        Err(RowsError::Unimplemented("stream_head"))
    }
    /// Stored digests only, in ascending sequence order over an inclusive bounded range.
    fn stream_digests(
        &self,
        _writer: &Pseudonym,
        _module_tag: &[u8; 32],
        _from: u64,
        _through: u64,
    ) -> R<Vec<(u64, [u8; 32])>> {
        Err(RowsError::Unimplemented("stream_digests"))
    }
    /// Present rows only, in ascending order over an inclusive sequence range.
    /// Return at most `limit` rows and at most PAGE_DATA_CAP cumulative wire bytes.
    fn stream_entries(
        &self,
        _writer: &Pseudonym,
        _module_tag: &[u8; 32],
        _from: u64,
        _through: u64,
        _limit: usize,
    ) -> R<Vec<crate::device_stream::StreamPageEntry>> {
        Err(RowsError::Unimplemented("stream_entries"))
    }
    fn stream_heads(
        &self,
        module_tag: &[u8; 32],
        writers: &[Pseudonym],
    ) -> R<Vec<crate::device_stream::StreamHead>> {
        if writers.is_empty() || writers.len() > crate::device_stream::STREAM_HEADS_CAP {
            return Err(RowsError::InvalidInput(
                "stream writers out of range".into(),
            ));
        }
        writers
            .iter()
            .map(|writer| {
                Ok(crate::device_stream::StreamHead {
                    writer: *writer,
                    head: self.stream_head(writer, module_tag)?,
                })
            })
            .collect()
    }
    /// Stored wire bytes across all streams, for the account's quota invariant.
    fn stream_wire_bytes(&self) -> R<u64> {
        Err(RowsError::Unimplemented("stream_wire_bytes"))
    }
    fn identity_head(&self) -> R<u64> {
        Err(RowsError::Unimplemented("identity_head"))
    }
    fn identity_entries(&self, _after: u64, _limit: usize) -> R<Vec<IdentityEntryRow>> {
        Err(RowsError::Unimplemented("identity_entries"))
    }
    fn identity_receipt(&self, _id: &[u8; 16]) -> R<Option<IdentityReceiptRow>> {
        Err(RowsError::Unimplemented("identity_receipt"))
    }
    fn cut_receipt(&self, _cut_id: &[u8; 16]) -> R<Option<CutReceiptRow>> {
        Err(RowsError::Unimplemented("cut_receipt"))
    }
    fn set_request_time(&mut self, now: u64);
    fn agent_record(&self, _key: &[u8; 32]) -> R<Option<AgentRecordRow>> {
        Err(RowsError::Unimplemented("agent_record"))
    }
    fn agent_record_receipt(&self, _id: &[u8; 16]) -> R<Option<AgentRecordReceiptRow>> {
        Err(RowsError::Unimplemented("agent_record_receipt"))
    }
    fn request_time(&self) -> u64;
    fn chain_page(&self, _from: u64, _after: Option<Cursor>) -> R<Page<ChainRow>> {
        Err(RowsError::Unimplemented("chain_page"))
    }
    fn nonce_seen(&self, nonce: &Nonce) -> R<bool>;
    fn pin(&self, _pin_id: &PinId) -> R<Option<PinRow>> {
        Err(RowsError::Unimplemented("pin"))
    }
    fn pin_count(&self) -> R<u64> {
        Err(RowsError::Unimplemented("pin_count"))
    }
    fn journal_tail(&self, dev: &Pseudonym) -> R<Option<JournalTail>>;
    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>>;
    /// Count rate events at or after the absolute server-clock cutoff.
    fn rate_counter(&self, key: &RateKey, window_start: u64) -> R<u32>;
    fn registers(&self) -> R<Registers>;
    fn control_head(&self) -> R<[u8; 32]>;
    fn roster(&self) -> R<RosterState>;
    fn session_reseed_unacked(&self) -> R<bool>;
    /// The devices that must still confirm the latest reseed, sorted.
    fn reseed_pending(&self) -> R<Vec<Pseudonym>>;
    fn wrapper(&self, _locator: &[u8; 32]) -> R<Option<WrapperRow>> {
        Err(RowsError::Unimplemented("wrapper"))
    }
    /// Bounded wrapper admission uses the account's count and charged wire bytes.
    fn wrapper_totals(&self) -> R<(u64, u64)> {
        Err(RowsError::Unimplemented("wrapper_totals"))
    }
    // Atomic effect application
    fn apply(&mut self, effects: &[Effect]) -> R<()>;
}

/// In-memory implementation of AccountRows using BTreeMaps.
#[derive(Debug, Clone, Default)]
pub struct MemRows {
    pub published_heads: BTreeMap<Pseudonym, PublishedDeviceHead>,
    pub newest_published: Option<PublishedDeviceHead>,
    pub account_state_attempt_hour: Option<u64>,
    /// Test/storage-adapter fault hook: reject the next batch before any effects.
    pub fail_next_batch: bool,
    pub identity_head: u64,
    pub identity_entries: BTreeMap<u64, IdentityEntryRow>,
    pub stream_entries: BTreeMap<(Pseudonym, [u8; 32], u64), StreamEntryRow>,
    pub stream_heads: BTreeMap<(Pseudonym, [u8; 32]), u64>,
    pub identity_receipts: BTreeMap<[u8; 16], IdentityReceiptRow>,
    pub cut_receipts: BTreeMap<[u8; 16], CutReceiptRow>,
    pub agent_records: BTreeMap<[u8; 32], AgentRecordRow>,
    pub agent_record_receipts: BTreeMap<[u8; 16], AgentRecordReceiptRow>,
    pub agent_record_receipt_versions: BTreeMap<([u8; 32], u64), [u8; 16]>,
    pub request_now: u64,
    pub control_chain: BTreeMap<u64, Vec<u8>>,
    pub floor_releases: BTreeMap<(Pseudonym, EntryPseudonym), FloorRelease>,
    pub retention_wake: Option<u64>,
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
}

impl MemRows {
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountRows for MemRows {
    fn published_device_heads(&self) -> R<Vec<PublishedDeviceHead>> {
        Ok(self.published_heads.values().cloned().collect())
    }

    fn newest_published_generation(&self) -> R<Option<PublishedDeviceHead>> {
        Ok(self.newest_published.clone())
    }
    fn account_state_attempt_hour(&self) -> R<Option<u64>> {
        Ok(self.account_state_attempt_hour)
    }
    fn stream_head(&self, writer: &Pseudonym, module_tag: &[u8; 32]) -> R<u64> {
        Ok(self
            .stream_heads
            .get(&(*writer, *module_tag))
            .copied()
            .unwrap_or(0))
    }

    fn stream_digests(
        &self,
        writer: &Pseudonym,
        module_tag: &[u8; 32],
        from: u64,
        through: u64,
    ) -> R<Vec<(u64, [u8; 32])>> {
        validate_stream_range(from, through)?;
        Ok(self
            .stream_entries
            .range((*writer, *module_tag, from)..=(*writer, *module_tag, through))
            .map(|(_, row)| (row.seq, row.digest))
            .collect())
    }

    fn stream_entries(
        &self,
        writer: &Pseudonym,
        module_tag: &[u8; 32],
        from: u64,
        through: u64,
        limit: usize,
    ) -> R<Vec<crate::device_stream::StreamPageEntry>> {
        validate_stream_range(from, through)?;
        if !(1..=PAGE_CAP).contains(&limit) {
            return Err(RowsError::InvalidInput("stream limit out of range".into()));
        }
        let mut bytes = 0usize;
        let mut entries = Vec::new();
        for (_, row) in self
            .stream_entries
            .range((*writer, *module_tag, from)..=(*writer, *module_tag, through))
            .take(limit)
        {
            let Some(projected) = bytes.checked_add(row.wire.len()) else {
                break;
            };
            if projected > crate::agent_sync::limits::PAGE_DATA_CAP {
                break;
            }
            bytes = projected;
            entries.push(crate::device_stream::StreamPageEntry {
                seq: row.seq,
                wire: row.wire.clone(),
            });
        }
        Ok(entries)
    }

    fn stream_wire_bytes(&self) -> R<u64> {
        self.stream_entries.values().try_fold(0u64, |sum, row| {
            sum.checked_add(row.wire.len() as u64)
                .ok_or_else(|| RowsError::InvalidInput("stream wire bytes overflow".into()))
        })
    }
    fn identity_head(&self) -> R<u64> {
        Ok(self.identity_head)
    }
    fn identity_entries(&self, after: u64, limit: usize) -> R<Vec<IdentityEntryRow>> {
        Ok(self
            .identity_entries
            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .take(limit.min(128))
            .map(|(_, r)| r.clone())
            .collect())
    }
    fn agent_record(&self, key: &[u8; 32]) -> R<Option<AgentRecordRow>> {
        Ok(self.agent_records.get(key).cloned())
    }
    fn agent_record_receipt(&self, id: &[u8; 16]) -> R<Option<AgentRecordReceiptRow>> {
        Ok(self.agent_record_receipts.get(id).cloned())
    }
    fn identity_receipt(&self, id: &[u8; 16]) -> R<Option<IdentityReceiptRow>> {
        Ok(self.identity_receipts.get(id).cloned())
    }
    fn cut_receipt(&self, cut_id: &[u8; 16]) -> R<Option<CutReceiptRow>> {
        Ok(self.cut_receipts.get(cut_id).cloned())
    }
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

    fn nonce_seen(&self, nonce: &Nonce) -> R<bool> {
        Ok(self.nonces.contains_key(nonce))
    }

    fn journal_tail(&self, dev: &Pseudonym) -> R<Option<JournalTail>> {
        Ok(self.journal_tails.get(dev).cloned())
    }

    fn journal_record(&self, dev: &Pseudonym, seq: u64) -> R<Option<JournalRow>> {
        Ok(self.journal_records.get(&(*dev, seq)).cloned())
    }

    fn rate_counter(&self, key: &RateKey, window_start: u64) -> R<u32> {
        let count = self.rate_records.get(key).map_or(0, |timestamps| {
            timestamps.iter().filter(|&&at| at >= window_start).count()
        });
        u32::try_from(count).map_err(|_| RowsError::InvalidInput("rate count overflow".into()))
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
    fn wrapper_totals(&self) -> R<(u64, u64)> {
        Ok((
            self.wrappers.len() as u64,
            self.wrappers.values().map(|row| row.wire_len).sum(),
        ))
    }

    fn apply(&mut self, effects: &[Effect]) -> R<()> {
        if std::mem::take(&mut self.fail_next_batch) {
            return Err(RowsError::Storage("injected effect-batch fault".into()));
        }
        // Validate on a private transaction so a late refusal rolls back every
        // preceding effect, just as the SQL adapter's transaction does.
        let mut transaction = self.clone();
        transaction.apply_inner(effects)?;
        *self = transaction;
        Ok(())
    }
}

impl MemRows {
    fn apply_inner(&mut self, effects: &[Effect]) -> R<()> {
        for effect in effects {
            match effect {
                Effect::AccountStateAttempt(hour) => {
                    self.account_state_attempt_hour =
                        Some(self.account_state_attempt_hour.unwrap_or(0).max(*hour));
                }
                Effect::InsertIdentityEntry(row) => {
                    self.identity_entries.insert(row.position, row.clone());
                }
                Effect::InsertStreamEntry(row) => {
                    require_sql_integer("stream seq", row.seq)?;
                    let key = (row.writer, row.module_tag, row.seq);
                    if self.stream_entries.contains_key(&key) {
                        return Err(RowsError::Conflict("stream seq already stored".into()));
                    }
                    self.stream_entries.insert(key, row.clone());
                }
                Effect::SetStreamHead {
                    writer,
                    module_tag,
                    head,
                } => {
                    require_sql_integer("stream head", *head)?;
                    self.stream_heads.insert((*writer, *module_tag), *head);
                }
                Effect::SetIdentityHead(head) => {
                    self.identity_head = *head;
                }
                Effect::InsertIdentityReceipt(row) => {
                    self.identity_receipts
                        .entry(row.id)
                        .or_insert_with(|| row.clone());
                }
                Effect::InsertCutReceipt(row) => {
                    self.cut_receipts
                        .entry(row.cut_id)
                        .or_insert_with(|| row.clone());
                }
                Effect::UpsertAgentRecord(row) => {
                    self.agent_records.insert(row.row_key, row.clone());
                }
                Effect::InsertAgentRecordReceipt(row) => {
                    self.agent_record_receipt_versions
                        .insert((row.row_key, row.version), row.id);
                    self.agent_record_receipts.insert(row.id, row.clone());
                }
                Effect::PruneAgentRecordReceipts {
                    row_key,
                    through_version,
                } => {
                    let expired: Vec<_> = self
                        .agent_record_receipt_versions
                        .range((*row_key, 0)..=(*row_key, *through_version))
                        .map(|(key, id)| (*key, *id))
                        .collect();
                    for (key, id) in expired {
                        self.agent_record_receipt_versions.remove(&key);
                        self.agent_record_receipts.remove(&id);
                    }
                }
                Effect::SetFloorRelease {
                    dev,
                    entry,
                    release,
                } => {
                    self.floor_releases.insert((*dev, *entry), release.clone());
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
                Effect::RecordNonce { nonce, seen_at } => {
                    self.nonces.insert(*nonce, *seen_at);
                }
                Effect::RecordRate { key, timestamp } => {
                    let cutoff = timestamp.saturating_sub(crate::cloud::sync::SYNC_FRESHNESS_MS);
                    let mut old: Vec<_> = self
                        .rate_records
                        .iter()
                        .flat_map(|(key, times)| {
                            times
                                .iter()
                                .filter(|time| **time < cutoff)
                                .map(|time| (*time, key.clone()))
                        })
                        .collect();
                    old.sort_by_key(|(at, _)| *at);
                    for (at, key) in old.into_iter().take(PAGE_CAP) {
                        if let Some(times) = self.rate_records.get_mut(&key) {
                            if let Some(position) = times.iter().position(|time| *time == at) {
                                times.remove(position);
                            }
                        }
                    }
                    let nonce_cutoff =
                        timestamp.saturating_sub(crate::cloud::gateway::MAX_ENVELOPE_WINDOW_MS);
                    let mut old: Vec<_> = self
                        .nonces
                        .iter()
                        .filter(|(_, at)| **at < nonce_cutoff)
                        .map(|(nonce, at)| (*at, *nonce))
                        .collect();
                    old.sort_unstable();
                    for (_, nonce) in old.into_iter().take(PAGE_CAP) {
                        self.nonces.remove(&nonce);
                    }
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
                Effect::RetentionWake(deadline) => {
                    self.retention_wake =
                        Some(self.retention_wake.unwrap_or(*deadline).min(*deadline));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod paged_read_tests {
    use super::*;

    #[test]
    fn fold_membership_local_bytes_are_stable() {
        let children = [
            IndexChild {
                child_id: [0x11; 16],
                kind: IndexChildKind::Slab,
            },
            IndexChild {
                child_id: [0x22; 16],
                kind: IndexChildKind::HeaderArchive,
            },
            IndexChild {
                child_id: [0x33; 16],
                kind: IndexChildKind::LeafIndex,
            },
        ];
        let expected = [
            vec![0x11; 16],
            vec![0],
            vec![0x22; 16],
            vec![1],
            vec![0x33; 16],
            vec![2],
        ]
        .concat();
        assert_eq!(encode_index_chunk(&children).unwrap(), expected);
        assert_eq!(
            encode_index_chunk(&vec![children[0].clone(); 31]),
            Err(RowsError::InvalidInput("index_chunk_too_large".into()))
        );
    }

    #[test]
    fn sql_integer_boundary_is_refused_by_name() {
        assert_eq!(
            require_sql_integer("wire_len", MAX_SQL_INTEGER),
            Ok(MAX_SQL_INTEGER)
        );
        assert_eq!(
            require_sql_integer("wire_len", MAX_SQL_INTEGER + 1),
            Err(RowsError::InvalidInput(
                "wire_len_outside_sql_integer_range".into()
            ))
        );
    }

    #[test]
    fn generation_listing_cursor_is_keyed_and_strict() {
        let cursor = generation_key_cursor(&[0xab; 16], 42);
        assert_eq!(cursor, format!("{}000000000000002a", "ab".repeat(16)));
        assert_eq!(decode_generation_cursor(&cursor), Ok(([0xab; 16], 42)));
        assert!(generation_key_cursor(&[0xab; 16], 43) > cursor);
        for bad in ["bad".to_string(), "é".repeat(24), "g".repeat(48)] {
            assert!(decode_generation_cursor(&bad).is_err());
        }
    }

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
}
