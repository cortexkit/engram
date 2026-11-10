//! Cloud Plane v2 Row Storage Model (`CLOUD_PLANE_V2.md` §2).
//!
//! One trait, two implementations:
//! - `MemRows` (engram-core): in-memory BTreeMap state machine for test and schedule suites.
//! - `SqlRows` (engram-worker): prepared statements chunked inside the implementation.
//!
//! Bounds are enforced in types (`IdSet<CAP>`, `Page<T>`), not arbitrary runtime truncation.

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
    SessionClaimSeqConflict { watermark: u64 },
    SessionUnionForeignObject { object_id: ObjectId },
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
            Self::SessionClaimSeqConflict { watermark } => {
                write!(f, "conflict: claim_seq_conflict (watermark {watermark})")
            }
            Self::SessionUnionForeignObject { object_id } => {
                write!(
                    f,
                    "session_union_foreign_object: {}",
                    object_cursor(object_id)
                )
            }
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

/// Session claim wire binding. Constant row state and counters are supplied by
/// the server, not repeated in every entry of a bounded fold claim batch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionClaimWire {
    #[serde(with = "session_claim_hex")]
    pub object_id: ObjectId,
    pub object_type: u8,
    pub wire_len: u64,
    #[serde(with = "session_claim_hex")]
    pub wire_b3: [u8; 32],
    pub session_provenance: SessionClaimProvenanceWire,
    pub claim_expiry: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionClaimProvenanceWire {
    #[serde(with = "session_claim_hex")]
    pub session_ref: SessionRef,
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub account_generation: u64,
    pub key_epoch: u64,
}

mod session_claim_hex {
    pub fn serialize<S: serde::Serializer, const N: usize>(
        bytes: &[u8; N],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let text: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        s.serialize_str(&text)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let text = <String as serde::Deserialize>::deserialize(d)?;
        if text.len() != N * 2
            || !text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(serde::de::Error::custom(
                "session claim requires canonical hex",
            ));
        }
        let mut bytes = [0; N];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[at * 2..at * 2 + 2], 16)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(bytes)
    }
}

impl TryFrom<ObjectRow> for SessionClaimWire {
    type Error = RowsError;
    fn try_from(row: ObjectRow) -> R<Self> {
        let p = row
            .session_provenance
            .ok_or_else(|| RowsError::InvalidInput("session_claim_binding_invalid".into()))?;
        Ok(Self {
            object_id: row.object_id,
            object_type: row.object_type,
            wire_len: row.wire_len,
            wire_b3: row.wire_b3,
            session_provenance: SessionClaimProvenanceWire {
                session_ref: p.session_ref,
                claim_seq: p.claim_seq,
                first_seq: p.first_seq,
                last_seq: p.last_seq,
                account_generation: p.account_generation,
                key_epoch: p.key_epoch,
            },
            claim_expiry: row
                .claim_expiry
                .ok_or_else(|| RowsError::InvalidInput("session_claim_binding_invalid".into()))?,
        })
    }
}

impl From<SessionClaimWire> for ObjectRow {
    fn from(wire: SessionClaimWire) -> Self {
        let p = wire.session_provenance;
        Self {
            object_id: wire.object_id,
            object_type: wire.object_type,
            state: ObjectState::Claimed,
            wire_len: wire.wire_len,
            wire_b3: wire.wire_b3,
            upload_seq: p.claim_seq,
            refcount: 0,
            unreferenced_since: None,
            session_provenance: Some(SessionProvenance {
                session_ref: p.session_ref,
                claim_seq: p.claim_seq,
                first_seq: p.first_seq,
                last_seq: p.last_seq,
                account_generation: p.account_generation,
                key_epoch: p.key_epoch,
            }),
            claim_expiry: Some(wire.claim_expiry),
        }
    }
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

/// A published device head, without manifest ids or other content identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedDeviceHead {
    pub device: Pseudonym,
    pub number: u64,
    pub at_ms: u64,
}

/// Roster membership is capped before doing keyed head and generation reads.
pub fn published_roster_heads<S: AccountRows>(rows: &S) -> R<Vec<PublishedDeviceHead>> {
    let mut devices = rows.roster()?.devices;
    if devices.len() > 64 {
        return Err(RowsError::InvalidInput(
            "account state roster exceeds 64 devices".into(),
        ));
    }
    devices.sort();
    let mut heads = Vec::new();
    for device in devices {
        if let Some(head) = rows.head(&device)? {
            let generation = rows
                .generation(&device, head.rank)?
                .ok_or_else(|| RowsError::Storage("published head generation missing".into()))?;
            if generation.state != GenerationState::Retained {
                return Err(RowsError::Storage("published head is not retained".into()));
            }
            heads.push(PublishedDeviceHead {
                device,
                number: head.rank,
                at_ms: generation.published_at,
            });
        }
    }
    Ok(heads)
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

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionHoldToken {
    #[serde(default)]
    pub candidate_generation: u64,
    pub seq: u64,
    pub blob_b3: [u8; 32],
    pub roots: Vec<ObjectId>,
}

/// A committed head and at most one uncertain forward. Keeping both until a
/// head read resolves the forward prevents a lost reply from releasing data.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionSettleHold {
    pub session_ref: SessionRef,
    pub holder: Pseudonym,
    pub committed: Option<SessionHoldToken>,
    pub provisional: Option<SessionHoldToken>,
}

impl SessionSettleHold {
    pub fn resolve(&mut self, session: &SessionRef, head: Option<(u64, [u8; 32])>) -> R<()> {
        if *session != self.session_ref {
            return Err(RowsError::Conflict("session_hold_head_unresolved".into()));
        }
        let Some((seq, _)) = head else {
            return if self.committed.is_none() && self.provisional.is_none() {
                Ok(())
            } else {
                Err(RowsError::Conflict("session_hold_head_unresolved".into()))
            };
        };
        if self
            .committed
            .iter()
            .chain(&self.provisional)
            .any(|token| seq < token.seq)
        {
            return Err(RowsError::Conflict("session_hold_head_unresolved".into()));
        }
        let matches = |token: &SessionHoldToken| head == Some((token.seq, token.blob_b3));
        if self.provisional.as_ref().is_some_and(matches) {
            self.committed = self.provisional.take();
        } else if self.committed.as_ref().is_some_and(matches) {
            self.provisional = None;
        } else {
            if self
                .committed
                .as_ref()
                .is_some_and(|token| seq == token.seq)
            {
                return Err(RowsError::Conflict("session_hold_head_unresolved".into()));
            }
            // The session head has moved past this holder's tokens, possibly
            // through another holder. Whoever committed that later head holds
            // its own settlement hold or roots for everything it names, so
            // this holder's older sets protect nothing the head still needs.
            // A provisional token whose sequence is now occupied can never
            // commit, because a token CAS only accepts head seq + 1.
            self.provisional = None;
            self.committed = None;
        }
        Ok(())
    }
}

/// What the account knows about why a session claim lost its protection, kept
/// on the object row because the settlement holds that carried the evidence
/// are replaced as the session's head moves on. An object without a fate has
/// no such record.
///
/// The grace window is waived only for [`SessionClaimFate::Abandoned`] (see
/// `claim_delete`). The reason is the session readers: every reader resolves
/// session bytes through the session's CURRENT head (`session.read`, cut reads,
/// takeover), but a reader that fetched a head just before the next one
/// committed still fetches that head's objects afterwards. A settled object a
/// later head drops keeps its session root until the next attestation and
/// then waits out the full grace, so such a reader finds it. A claim no head
/// ever named was never reachable from any head, so no reader can be fetching
/// it, and deleting it as soon as its claim expires loses nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SessionClaimFate {
    /// A token that the session object committed, or may have committed,
    /// named the claim (directly or through a finalized index) while it was
    /// still `Claimed`, and either that token's settlement hold was then
    /// replaced by a later head before settlement made the claim `Live`
    /// ([`replace_session_settle_hold`]), or settlement of that token refused
    /// the claim as expired. Readers of that head may still fetch it, so it
    /// waits out the grace like settled data.
    HeadNamed,
    /// The expiry sweep moved the claim `Claimed -> DeletePending` with no
    /// head-named record: no head ever named it, so it may be deleted as soon
    /// as its claim has expired. Only the sweep writes this fate.
    Abandoned,
}

impl SessionClaimFate {
    /// The stored code: `0` is "no fate", which every new object row starts
    /// with, so a re-inserted row loses any fate it had.
    pub fn code(fate: Option<Self>) -> i64 {
        match fate {
            None => 0,
            Some(Self::HeadNamed) => 1,
            Some(Self::Abandoned) => 2,
        }
    }

    pub fn from_code(code: i64) -> R<Option<Self>> {
        match code {
            0 => Ok(None),
            1 => Ok(Some(Self::HeadNamed)),
            2 => Ok(Some(Self::Abandoned)),
            _ => Err(RowsError::Storage(format!(
                "unknown session claim fate {code}"
            ))),
        }
    }
}

/// The effects that store `after` as a holder's settlement hold in place of
/// `before`, marking [`SessionClaimFate::HeadNamed`] on every claim that loses
/// its last protection from this holder's tokens by the change.
///
/// A token leaves the hold here only because the session head moved to or
/// past it: the token committed and was replaced by a later one, or (for a
/// provisional token dropped when the head is already past its sequence) it
/// may have committed. Either way readers may have seen a head naming its
/// roots, so a root that is still `Claimed` is marked. The marked set is the
/// dropped tokens' roots and their finalized index children (the protection
/// `session_hold_protected` gave them) minus those the remaining tokens still
/// cover. A token whose settlement completed has no roots left (see
/// `clear_settled_session_hold`), so ordinary head movement marks nothing.
///
/// Callers that drop a provisional token because the session object proved
/// it never committed (a durable cancellation, an occupied sequence) store
/// the hold directly instead: no reader could have seen that token.
pub fn replace_session_settle_hold<S: AccountRows>(
    rows: &S,
    before: Option<&SessionSettleHold>,
    after: SessionSettleHold,
) -> R<Vec<Effect>> {
    let kept = |token: &SessionHoldToken| {
        after
            .committed
            .iter()
            .chain(&after.provisional)
            .any(|other| (other.seq, other.blob_b3) == (token.seq, token.blob_b3))
    };
    let before_tokens = || {
        before
            .into_iter()
            .flat_map(|hold| hold.committed.iter().chain(&hold.provisional))
    };
    let dropped: BTreeSet<ObjectId> = before_tokens()
        .filter(|token| !kept(token))
        .flat_map(|token| token.roots.iter().copied())
        .collect();
    let mut effects = Vec::new();
    if !dropped.is_empty() {
        // A kept token counts with the roots it had before as well: settlement
        // clears a token's roots in the same batch that makes them `Live`.
        let still_covered = session_hold_coverage(
            rows,
            after
                .committed
                .iter()
                .chain(&after.provisional)
                .chain(before_tokens().filter(|token| kept(token)))
                .flat_map(|token| token.roots.iter().copied()),
        )?;
        let lost = session_hold_coverage(rows, dropped)?;
        for id in lost.difference(&still_covered) {
            let Some(object) = rows.object(id)? else {
                continue;
            };
            if object.state == ObjectState::Claimed
                && object.session_provenance.is_some()
                && rows.session_claim_fate(id)? != Some(SessionClaimFate::HeadNamed)
            {
                effects.push(Effect::SetSessionClaimFate {
                    id: *id,
                    fate: SessionClaimFate::HeadNamed,
                });
            }
        }
    }
    effects.push(Effect::SetSessionSettleHold(after));
    Ok(effects)
}

/// The objects a set of hold roots protects: each root and, when it is a
/// finalized index, its children at both levels, as `session_hold_protected`
/// follows them. A root whose index listing is not usable protects only
/// itself here, so a broken listing cannot make a hold change fail.
fn session_hold_coverage<S: AccountRows>(
    rows: &S,
    roots: impl IntoIterator<Item = ObjectId>,
) -> R<BTreeSet<ObjectId>> {
    let mut covered = BTreeSet::new();
    for root in roots.into_iter().collect::<BTreeSet<_>>() {
        let mut reached = Vec::new();
        match visit_settlement_ids(rows, &[root], |id| {
            reached.push(*id);
            Ok(())
        }) {
            Ok(()) => covered.extend(reached),
            Err(RowsError::Conflict(code)) if code == "index_membership_unrecorded" => {
                covered.insert(root);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(covered)
}

pub fn prepare_session_settle_hold<S: AccountRows>(
    rows: &S,
    session: SessionRef,
    holder: Pseudonym,
    seq: u64,
    blob_b3: [u8; 32],
    ids: &[ObjectId],
) -> R<Vec<Effect>> {
    if ids.len() > crate::cloud::token::MAX_PROTECTED_UNION {
        return Err(RowsError::Conflict("session_union_over_cap".into()));
    }
    session_union_provenance_admission(rows, &session, ids)?;
    let mut hold = rows
        .session_settle_hold(&session, &holder)?
        .unwrap_or(SessionSettleHold {
            session_ref: session,
            holder,
            committed: None,
            provisional: None,
        });
    if hold
        .committed
        .iter()
        .chain(&hold.provisional)
        .any(|token| token.seq == seq && token.blob_b3 == blob_b3)
    {
        return Ok(vec![]);
    }
    if hold.provisional.is_some() {
        return Err(RowsError::Conflict("session_hold_head_unresolved".into()));
    }
    session_index_admission(rows, ids)?;
    session_hold_claim_admission(rows, ids)?;
    let mut roots = Vec::new();
    for id in ids {
        let object = rows
            .object(id)?
            .ok_or_else(|| RowsError::Conflict("session_claim_missing".into()))?;
        if matches!(
            object.state,
            ObjectState::DeletePending | ObjectState::Deleted
        ) {
            return Err(RowsError::Conflict("session_root_delete_pending".into()));
        }
        roots.push(*id);
    }
    roots.sort_unstable();
    roots.dedup();
    let candidate_generation = require_sql_integer(
        "candidate_generation",
        rows.session_candidate_generation(&session)?
            .checked_add(1)
            .ok_or_else(|| RowsError::Conflict("session_candidate_generation_exhausted".into()))?,
    )?;
    hold.provisional = Some(SessionHoldToken {
        candidate_generation,
        seq,
        blob_b3,
        roots,
    });
    Ok(vec![
        Effect::SetSessionCandidateGeneration(session, candidate_generation),
        Effect::SetSessionSettleHold(hold),
    ])
}

/// A settlement hold exempts every `Claimed` row it covers, directly or through
/// a finalized index, from claim expiry and from the account-generation check
/// (see `settle_decision`), so a held claim survives until settlement makes it
/// `Live`. A new hold must therefore not cover a claim that has already lost
/// its authorization: one whose expiry has passed, or one made before the last
/// account key reset (an older `account_generation`). Holding it would bring
/// it back. Such a claim is refused with the code settlement uses for it,
/// which the writer treats as a reason to rebuild with fresh object ids.
///
/// A claim some hold already covers stays admissible: that hold was placed
/// while the claim was valid, and it keeps the claim valid for a later token
/// update that still names it. Holds only ever cover objects of their own
/// session (`session_union_provenance_admission`), so any hold covering an
/// object of this session is a hold of this session.
fn session_hold_claim_admission<S: AccountRows>(rows: &S, ids: &[ObjectId]) -> R<()> {
    let generation = rows.registers()?.account_generation;
    let now_ms = rows.request_time();
    visit_settlement_ids(rows, ids, |id| {
        let Some(object) = rows.object(id)? else {
            return Ok(());
        };
        if object.state != ObjectState::Claimed {
            return Ok(());
        }
        let superseded = object
            .session_provenance
            .as_ref()
            .is_some_and(|provenance| provenance.account_generation != generation);
        let expired = object.claim_expiry.is_none_or(|expiry| expiry <= now_ms);
        if !(superseded || expired) || rows.session_hold_protected(id)? {
            return Ok(());
        }
        Err(RowsError::Conflict(
            if superseded {
                "claim_generation_superseded"
            } else {
                "claim_expired"
            }
            .into(),
        ))
    })
}

pub fn clear_settled_session_hold<S: AccountRows>(
    rows: &S,
    session: &SessionRef,
    holder: &Pseudonym,
    candidate: (u64, [u8; 32]),
) -> R<Vec<Effect>> {
    let Some(mut hold) = rows.session_settle_hold(session, holder)? else {
        return Err(RowsError::Conflict(
            "session_settle_candidate_mismatch".into(),
        ));
    };
    if !hold
        .committed
        .iter()
        .chain(&hold.provisional)
        .any(|token| settled_candidate_matches(token, candidate))
    {
        return Err(RowsError::Conflict(
            "session_settle_candidate_mismatch".into(),
        ));
    }
    let before = Some(hold.clone());
    for token in hold.committed.iter_mut().chain(&mut hold.provisional) {
        if settled_candidate_matches(token, candidate) {
            token.roots.clear();
        }
    }
    if hold
        .provisional
        .as_ref()
        .is_some_and(|token| settled_candidate_matches(token, candidate))
        && hold
            .committed
            .as_ref()
            .is_none_or(|token| token.seq < candidate.0)
    {
        // A settlement delivery for this sequence comes from the session
        // object's outbox, which it writes only after committing the token.
        // So the provisional token did commit, even if the account never saw
        // the forward's reply. Promote it, so a later roots attestation can
        // be checked against its sequence.
        hold.committed = hold.provisional.take();
    }
    let mut effects = replace_session_settle_hold(rows, before.as_ref(), hold)?;
    // Only a fully settled delivery advances the register. Keep the write in
    // the batch that clears its hold so attestations never observe it early.
    effects.push(Effect::SetSessionMaxSettledSeq {
        session_ref: *session,
        seq: candidate.0,
    });
    Ok(effects)
}

fn settled_candidate_matches(token: &SessionHoldToken, candidate: (u64, [u8; 32])) -> bool {
    (token.seq, token.blob_b3) == candidate
}

/// Checks a session object's settlement request before it may change claims,
/// roots or holds. A purge deletes the session object's storage but cannot
/// recall a request it already sent, and the same account id may since have
/// been re-created. So the request must carry the account incarnation (a random
/// id minted at account creation and never reused), and must name exactly the
/// token update, (seq, token blob digest), that a current hold covers.
pub fn validate_session_settlement<S: AccountRows>(
    rows: &S,
    incarnation: [u8; 16],
    session: &SessionRef,
    holder: &Pseudonym,
    candidate: (u64, [u8; 32]),
) -> R<()> {
    if incarnation == [0; 16] || rows.registers()?.account_incarnation != incarnation {
        return Err(RowsError::Conflict(
            "session_settle_incarnation_mismatch".into(),
        ));
    }
    if !rows
        .session_settle_hold(session, holder)?
        .is_some_and(|hold| {
            hold.committed
                .iter()
                .chain(&hold.provisional)
                .any(|token| settled_candidate_matches(token, candidate))
        })
    {
        return Err(RowsError::Conflict(
            "session_settle_candidate_mismatch".into(),
        ));
    }
    Ok(())
}

pub fn clear_refused_session_hold<S: AccountRows>(
    rows: &S,
    session: &SessionRef,
    holder: &Pseudonym,
    candidate: (u64, [u8; 32]),
    head: Option<(u64, [u8; 32])>,
    cancelled: bool,
) -> R<Vec<Effect>> {
    let Some(mut hold) = rows.session_settle_hold(session, holder)? else {
        return Ok(vec![]);
    };
    if hold
        .provisional
        .as_ref()
        .is_some_and(|token| (token.seq, token.blob_b3) == candidate)
    {
        if head == Some(candidate) {
            let before = hold.clone();
            hold.resolve(session, head)?;
            return replace_session_settle_hold(rows, Some(&before), hold);
        } else if cancelled || head.is_some_and(|head| head.0 >= candidate.0) {
            // An occupied sequence or a durable cancellation cannot accept
            // this candidate. A lower head alone proves nothing: an earlier
            // forward might still be delivered. No reader saw a head naming
            // it, so its roots get no head-named record.
            hold.provisional = None;
        } else {
            return Ok(vec![]);
        }
        return Ok(vec![Effect::SetSessionSettleHold(hold)]);
    }
    Ok(vec![])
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
    /// Section counts `HeadCasBegin` declared; the pages must deliver exactly
    /// these.
    pub counts: crate::client_ops::PublicationCounts,
    /// The declaration commitment `HeadCasBegin` carried.
    pub commitment: [u8; 32],
    /// The commitment chain folded over every page installed so far; commit
    /// requires it to equal `commitment`.
    pub running_hash: [u8; 32],
    /// Order key of the last installed record (`PublicationRecord::order_key`),
    /// so the next page's first record can be ordered after it. Empty before
    /// the first page.
    pub last_key: Vec<u8>,
    /// Declared objects that have gained at least one support edge; commit
    /// requires it to equal the declared object count.
    pub objects_supported: u64,
}

impl StagedRow {
    /// A staged row as `HeadCasBegin` installs it: no page yet, the chain at
    /// its starting value.
    #[allow(clippy::too_many_arguments)]
    pub fn begun(
        pub_id: PubId,
        device: Pseudonym,
        rank: u64,
        manifest_id: ObjectId,
        head_hash: [u8; 32],
        parent_manifest_id: Option<ObjectId>,
        staged_at: u64,
        counts: crate::client_ops::PublicationCounts,
        commitment: [u8; 32],
    ) -> Self {
        Self {
            pub_id,
            device,
            rank,
            manifest_id,
            head_hash,
            parent_manifest_id,
            cursor: 0,
            staged_at,
            counts,
            commitment,
            running_hash: crate::client_ops::publication_chain_start(
                &pub_id, &device, rank, counts,
            ),
            last_key: Vec::new(),
            objects_supported: 0,
        }
    }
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

/// Progress through expired claims, including claims retained by session holds.
/// A completed held pass waits before revisiting its prefix; it cannot spin an alarm.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionClaimExpirySweep {
    pub after: Option<(u64, ObjectId)>,
    pub held_seen: bool,
    pub wake_at: Option<u64>,
}

pub const SESSION_CLAIM_EXAMINE_CAP: usize = 90;
pub const SESSION_HELD_CLAIM_RECHECK_MS: u64 = 15 * 60 * 1000;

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
    AccountStateAttempt(u64),
    UpsertIndexRegistration(IndexRegistration),
    ClearIndexChildren(ObjectId),
    DeleteUnfinishedIndex(ObjectId),
    InsertIndexChild {
        index_id: ObjectId,
        child: IndexChild,
    },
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
    /// Change the declared total without replacing its observed-edge counter.
    SetEntryObjectCount {
        dev: Pseudonym,
        rank: u64,
        entry: EntryPseudonym,
        count: u64,
    },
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
    /// Record the digest of one installed declaration page, so a retry of
    /// that page can be told from a different page at the same position.
    InsertPublicationPage {
        pub_id: PubId,
        page_index: u64,
        digest: [u8; 32],
    },
    /// Delete every recorded page digest of a publication. Also the batch's
    /// publication key for clearing that publication's tasks.
    ClearPublicationReplay(PubId),
    /// Count support edges installed for a staged entry, as a storage-side
    /// delta (never read-modify-write), so commit can compare it with the
    /// entry's declared `object_count`.
    UpdateEntryEdgesSeen {
        dev: Pseudonym,
        rank: u64,
        entry: EntryPseudonym,
        delta: i64,
    },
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
    SetSessionSettleHold(SessionSettleHold),
    SetSessionCandidateGeneration(SessionRef, u64),
    SetSessionClaimExpirySweep(SessionClaimExpirySweep),
    SetSessionAttestedSeq {
        session_ref: SessionRef,
        device: Pseudonym,
        seq: u64,
    },
    /// Raise a session's settled-head register without allowing late deliveries
    /// to lower it. Applied with the settlement's object, root and hold effects.
    SetSessionMaxSettledSeq {
        session_ref: SessionRef,
        seq: u64,
    },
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
    /// Record a session claim's [`SessionClaimFate`]. A missing object is
    /// left alone. `InsertObject` starts the row again with no fate.
    SetSessionClaimFate {
        id: ObjectId,
        fate: SessionClaimFate,
    },
    /// Queue an R2 delete of a delete-intent object (`pending_revokes`, §7.3),
    /// keyed by its full R2 key. Drained by the `intent_revoke` task.
    QueueIntentRevoke(String),
    /// Remove a drained entry from `pending_revokes`.
    ClearIntentRevoke(String),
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

/// Cloud-visible index structure contains ids and kinds, never object contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum IndexLevel {
    Leaf,
    Super,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum IndexChildKind {
    Slab,
    HeaderArchive,
    LeafIndex,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IndexRegistration {
    /// Server clock at the first authenticated declaration, outside the signed wire.
    #[serde(default)]
    pub declared_at: u64,
    /// Verified declaration signer; chunk/finalize authorization uses this owner.
    #[serde(default)]
    pub declared_by: Pseudonym,
    pub index_id: ObjectId,
    pub level: IndexLevel,
    pub child_count: u64,
    pub set_digest: [u8; 32],
    pub finalized: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IndexChild {
    pub child_id: ObjectId,
    pub kind: IndexChildKind,
}
pub const INDEX_ROWS_PER_CHUNK: usize = 30;
pub const INDEX_PAGE_ROWS: usize = PAGE_CAP;
pub const MAX_INDEX_CHILDREN: usize = crate::commit::SESSION_INDEX_FANOUT;
/// An unfinished upload gets a full day for offline retry before cleanup.
/// Finalized membership has no expiry because it is protection evidence.
pub const UNFINISHED_INDEX_TTL_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexChunkOutcome {
    Applied(Vec<Effect>),
    ChildrenMismatch(Vec<Effect>),
}
impl IndexChunkOutcome {
    pub fn effects(&self) -> &[Effect] {
        match self {
            Self::Applied(effects) | Self::ChildrenMismatch(effects) => effects,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexFinalizeOutcome {
    Finalized(Vec<Effect>),
    ChildrenMismatch(Vec<Effect>),
}
impl IndexFinalizeOutcome {
    pub fn effects(&self) -> &[Effect] {
        match self {
            Self::Finalized(effects) | Self::ChildrenMismatch(effects) => effects,
        }
    }
}

pub fn sweep_unfinished_indexes<S: AccountRows>(
    rows: &S,
    now_ms: u64,
    after: Option<Cursor>,
) -> R<(Vec<Effect>, Option<Cursor>)> {
    if now_ms < UNFINISHED_INDEX_TTL_MS {
        return Ok((vec![], None));
    }
    let page = rows.unfinished_indexes(now_ms - UNFINISHED_INDEX_TTL_MS, after)?;
    Ok((
        page.rows
            .into_iter()
            .map(Effect::DeleteUnfinishedIndex)
            .collect(),
        page.next,
    ))
}

/// Compact device-signed declaration shared by account routes and clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIndexDeclaration {
    pub registration: IndexRegistration,
    pub signer_pubkey: [u8; 32],
    pub signature: [u8; 64],
}
impl SignedIndexDeclaration {
    pub fn signing_bytes(&self, account: &[u8; 16], session: &[u8; 16]) -> Vec<u8> {
        let mut bytes = b"engram/v2/index-membership".to_vec();
        bytes.extend_from_slice(account);
        bytes.extend_from_slice(session);
        bytes.extend_from_slice(&self.registration.index_id);
        bytes.extend_from_slice(&self.encode()[..41]);
        bytes
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![match self.registration.level {
            IndexLevel::Leaf => 0,
            IndexLevel::Super => 1,
        }];
        bytes.extend_from_slice(&self.registration.child_count.to_le_bytes());
        bytes.extend_from_slice(&self.registration.set_digest);
        bytes.extend_from_slice(&self.signer_pubkey);
        bytes.extend_from_slice(&self.signature);
        bytes
    }
    pub fn decode(index_id: ObjectId, bytes: &[u8]) -> R<Self> {
        if bytes.len() != 137 {
            return Err(RowsError::InvalidInput(
                "index_declaration_malformed".into(),
            ));
        }
        let level = match bytes[0] {
            0 => IndexLevel::Leaf,
            1 => IndexLevel::Super,
            _ => return Err(RowsError::InvalidInput("index_level_invalid".into())),
        };
        Ok(Self {
            registration: IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id,
                level,
                child_count: u64::from_le_bytes(bytes[1..9].try_into().unwrap()),
                set_digest: bytes[9..41].try_into().unwrap(),
                finalized: false,
            },
            signer_pubkey: bytes[41..73].try_into().unwrap(),
            signature: bytes[73..137].try_into().unwrap(),
        })
    }
}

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
pub fn decode_index_chunk(bytes: &[u8]) -> R<Vec<IndexChild>> {
    if bytes.len() > INDEX_ROWS_PER_CHUNK * 17 {
        return Err(RowsError::InvalidInput("index_chunk_too_large".into()));
    }
    if !bytes.len().is_multiple_of(17) {
        return Err(RowsError::InvalidInput("index_chunk_malformed".into()));
    }
    bytes
        .as_chunks::<17>()
        .0
        .iter()
        .map(|row| {
            Ok(IndexChild {
                child_id: row[..16].try_into().unwrap(),
                kind: match row[16] {
                    0 => IndexChildKind::Slab,
                    1 => IndexChildKind::HeaderArchive,
                    2 => IndexChildKind::LeafIndex,
                    _ => return Err(RowsError::InvalidInput("index_child_kind_invalid".into())),
                },
            })
        })
        .collect()
}
pub fn encode_index_finalize() -> Vec<u8> {
    Vec::new()
}
pub fn decode_index_finalize(bytes: &[u8]) -> R<()> {
    if bytes.is_empty() {
        Ok(())
    } else {
        Err(RowsError::InvalidInput("index_finalize_malformed".into()))
    }
}

/// Declare an immutable index child set. Registration decisions (declaration,
/// chunk insertion and finalization) and their returned effects must share one
/// account transaction, so concurrent requests cannot change the rows between
/// validation and application.
pub fn declare_index<S: AccountRows>(
    rows: &S,
    mut declaration: IndexRegistration,
    declared_by: Pseudonym,
) -> R<Vec<Effect>> {
    if declaration.child_count > MAX_INDEX_CHILDREN as u64 {
        return Err(RowsError::InvalidInput("index_child_count_over_cap".into()));
    }
    declaration.declared_at = require_sql_integer("declared_at", rows.request_time())?;
    declaration.declared_by = declared_by;
    declaration.finalized = false;
    if let Some(mut existing) = rows.index_registration(&declaration.index_id)? {
        if existing.declared_by == [0; 16] && !existing.finalized {
            // Old unfinished declarations have no authenticated owner. Their
            // children are disposable; a fresh signed declaration reclaims them.
            return Ok(vec![
                Effect::ClearIndexChildren(declaration.index_id),
                Effect::UpsertIndexRegistration(declaration),
            ]);
        }
        declaration.declared_at = existing.declared_at;
        existing.finalized = false;
        if existing != declaration {
            return Err(RowsError::Conflict("index_membership_conflict".into()));
        }
        return Ok(vec![]);
    }
    Ok(vec![Effect::UpsertIndexRegistration(declaration)])
}
pub fn register_index_chunk<S: AccountRows>(
    rows: &S,
    index_id: ObjectId,
    children: &[IndexChild],
) -> R<IndexChunkOutcome> {
    if children.len() > INDEX_ROWS_PER_CHUNK {
        return Err(RowsError::InvalidInput("index_chunk_too_large".into()));
    }
    let registration = rows
        .index_registration(&index_id)?
        .ok_or_else(|| RowsError::Conflict("index_membership_unrecorded".into()))?;
    if registration.declared_by == [0; 16] {
        return Err(RowsError::Conflict("index_declarer_unrecorded".into()));
    }
    let mut effects = Vec::new();
    let mut members: BTreeMap<_, _> = read_index_children(rows, &registration)?
        .into_iter()
        .map(|child| (child.child_id, child))
        .collect();
    let mut seen = BTreeMap::new();
    for child in children {
        if !matches!(
            (registration.level, child.kind),
            (
                IndexLevel::Leaf,
                IndexChildKind::Slab | IndexChildKind::HeaderArchive
            ) | (IndexLevel::Super, IndexChildKind::LeafIndex)
        ) {
            return Err(RowsError::InvalidInput("index_child_kind".into()));
        }
        if seen
            .insert(child.child_id, child.kind)
            .is_some_and(|kind| kind != child.kind)
        {
            return Err(RowsError::Conflict("index_membership_conflict".into()));
        }
        match members.get(&child.child_id) {
            Some(existing) if existing != child => {
                return Err(RowsError::Conflict("index_membership_conflict".into()))
            }
            Some(_) => {}
            None if registration.finalized => {
                return Err(RowsError::Conflict("index_membership_conflict".into()))
            }
            None => {
                members.insert(child.child_id, child.clone());
                effects.push(Effect::InsertIndexChild {
                    index_id,
                    child: child.clone(),
                });
            }
        }
    }
    if members.len() as u64 > registration.child_count {
        return Err(RowsError::Conflict("index_child_count_exceeded".into()));
    }
    if members.len() as u64 == registration.child_count {
        let mut hash = blake3::Hasher::new();
        for id in members.keys() {
            hash.update(id);
        }
        if hash.finalize().as_bytes() != &registration.set_digest {
            // A bad earlier chunk can strand an incomplete stored set. Once
            // this completing chunk proves the set is wrong, discard its
            // unfinished children so a full retry under the same declaration
            // can recover without releasing any finalized protection.
            return Ok(IndexChunkOutcome::ChildrenMismatch(vec![
                Effect::ClearIndexChildren(index_id),
            ]));
        }
    }
    Ok(IndexChunkOutcome::Applied(effects))
}
/// Validate a bounded child set. A proven mismatch returns cleanup effects,
/// not a storage error: the caller commits them before reporting the refusal.
pub fn finalize_index<S: AccountRows>(rows: &S, index_id: ObjectId) -> R<IndexFinalizeOutcome> {
    let mut registration = rows
        .index_registration(&index_id)?
        .ok_or_else(|| RowsError::Conflict("index_membership_unrecorded".into()))?;
    if registration.declared_by == [0; 16] {
        return Err(RowsError::Conflict("index_declarer_unrecorded".into()));
    }
    if registration.finalized {
        return Ok(IndexFinalizeOutcome::Finalized(vec![]));
    }
    let children = read_index_children(rows, &registration)?;
    if children.len() as u64 > registration.child_count {
        return Ok(IndexFinalizeOutcome::ChildrenMismatch(vec![
            Effect::ClearIndexChildren(index_id),
        ]));
    }
    if (children.len() as u64) < registration.child_count {
        return Err(RowsError::Conflict("index_membership_unrecorded".into()));
    }
    let mut hash = blake3::Hasher::new();
    for child in &children {
        hash.update(&child.child_id);
    }
    if hash.finalize().as_bytes() != &registration.set_digest {
        return Ok(IndexFinalizeOutcome::ChildrenMismatch(vec![
            Effect::ClearIndexChildren(index_id),
        ]));
    }
    if registration.level == IndexLevel::Super {
        for chunk in children.chunks(PAGE_CAP) {
            let leaves = rows.index_registrations(&IdSet::new(
                chunk.iter().map(|child| child.child_id).collect(),
            )?)?;
            if leaves.len() != chunk.len()
                || leaves.into_iter().any(|leaf| {
                    leaf.is_none_or(|leaf| !leaf.finalized || leaf.level != IndexLevel::Leaf)
                })
            {
                return Err(RowsError::Conflict("index_membership_unrecorded".into()));
            }
        }
    }
    if rows.session_root_protected(&index_id)? || rows.session_hold_protected(&index_id)? {
        // Finalization can extend an existing root without inserting a new
        // root row. Apply the same in-flight deletion fence to that extension.
        for child in &children {
            let object = rows
                .object(&child.child_id)?
                .ok_or_else(|| RowsError::Conflict("session_index_child_missing".into()))?;
            if matches!(
                object.state,
                ObjectState::DeletePending | ObjectState::Deleted
            ) || rows.delete_claim(&child.child_id)?.is_some()
            {
                return Err(RowsError::Conflict("session_index_child_deleted".into()));
            }
            session_index_admission(rows, &[child.child_id])?;
        }
    }
    registration.finalized = true;
    Ok(IndexFinalizeOutcome::Finalized(vec![
        Effect::UpsertIndexRegistration(registration),
    ]))
}

fn read_index_children<S: AccountRows>(
    rows: &S,
    registration: &IndexRegistration,
) -> R<Vec<IndexChild>> {
    if registration.child_count > MAX_INDEX_CHILDREN as u64 {
        return Err(RowsError::InvalidInput("index_child_count_over_cap".into()));
    }
    let mut children = Vec::new();
    let mut after = None;
    loop {
        let page = rows.index_children(&registration.index_id, after)?;
        if page.len() > INDEX_PAGE_ROWS
            || page
                .first()
                .is_some_and(|child| after.is_some_and(|after| child.child_id <= after))
            || page
                .windows(2)
                .any(|pair| pair[0].child_id >= pair[1].child_id)
        {
            return Err(RowsError::Storage("index_page_not_monotonic".into()));
        }
        let full = page.len() == INDEX_PAGE_ROWS;
        after = page.last().map(|child| child.child_id);
        children.extend(page);
        if children.len() > MAX_INDEX_CHILDREN {
            return Err(RowsError::Conflict("index_child_count_exceeded".into()));
        }
        if !full {
            return Ok(children);
        }
    }
}

fn validate_stream_range(from: u64, through: u64) -> R<()> {
    if from == 0 || through > MAX_SQL_INTEGER || through < from || through - from >= PAGE_CAP as u64
    {
        return Err(RowsError::InvalidInput("stream range out of bounds".into()));
    }
    Ok(())
}

/// The AccountRows trait: CP2 §2 normative interface.
pub trait AccountRows {
    /// Indexed aggregate; object payload rows must not be materialized to count them.
    fn object_state_count(&self, _state: ObjectState) -> R<u64> {
        Err(RowsError::Unimplemented("object_state_count"))
    }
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
    fn session_claim_expiry_sweep(&self) -> R<Option<SessionClaimExpirySweep>>;
    fn session_claim_expiry_candidates(
        &self,
        after: Option<(u64, ObjectId)>,
    ) -> R<Page<(u64, ObjectId)>>;
    fn unfinished_indexes(&self, _older_than: u64, _after: Option<Cursor>) -> R<Page<ObjectId>> {
        Err(RowsError::Unimplemented("unfinished_indexes"))
    }
    fn index_registrations(&self, ids: &IdSet<256>) -> R<Vec<Option<IndexRegistration>>> {
        ids.iter().map(|id| self.index_registration(id)).collect()
    }
    fn index_registration(&self, _id: &ObjectId) -> R<Option<IndexRegistration>> {
        Err(RowsError::Unimplemented("index_registration"))
    }
    fn index_child(&self, _id: &ObjectId, _child: &ObjectId) -> R<Option<IndexChild>> {
        Err(RowsError::Unimplemented("index_child"))
    }
    fn index_children(&self, _id: &ObjectId, _after: Option<ObjectId>) -> R<Vec<IndexChild>> {
        Err(RowsError::Unimplemented("index_children"))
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
    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>>;
    fn generations_by_manifest(
        &self,
        manifest: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>>;
    fn object_generations(&self, id: &ObjectId, after: Option<Cursor>)
        -> R<Page<(Pseudonym, u64)>>;
    fn open_holds_on(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<PubId>>;
    /// Keyed retirement evidence in input order; storage adapters can batch lookups.
    fn retired_batch(&self, ids: &IdSet<256>) -> R<Vec<Option<RetiredRow>>> {
        ids.iter().map(|id| self.retired(id)).collect()
    }
    /// Entries selected by identity, not by scanning a generation page.
    fn generation_entries_by_ids(
        &self,
        dev: &Pseudonym,
        rank: u64,
        ids: &IdSet<256>,
    ) -> R<Vec<Option<GenerationEntryRow>>> {
        ids.iter()
            .map(|id| self.generation_entry(dev, rank, id))
            .collect()
    }
    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>>;
    fn head(&self, dev: &Pseudonym) -> R<Option<HeadRow>>;
    fn reservation(&self, pub_id: &PubId) -> R<Option<ReservationRow>>;
    /// Unspent bytes still charged to stored open reservations, including
    /// expired reservations whose sweep has not yet refunded the allotment.
    fn open_reservation_unspent(&self) -> R<u64> {
        Err(RowsError::Unimplemented("open_reservation_unspent"))
    }
    /// Earliest deadline still owed by an open publication reservation.
    fn earliest_open_reservation_expiry(&self) -> R<Option<u64>>;
    /// Earliest claim expiry among session objects still `Claimed`: the
    /// next moment the reservation sweep has a session claim to retire.
    fn earliest_session_claim_expiry(&self) -> R<Option<u64>>;
    fn reservation_claims(&self, pub_id: &PubId, after: Option<Cursor>) -> R<Page<PendingRow>>;
    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>>;
    /// Number of unexpired pins at this request's server-clock time.
    fn pin_count(&self) -> R<u64> {
        Err(RowsError::Unimplemented("pin_count"))
    }
    fn pins_on(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<PinRow>>;
    fn nonce_seen(&self, nonce: &Nonce) -> R<bool>;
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
    fn session_settle_hold(
        &self,
        session: &SessionRef,
        holder: &Pseudonym,
    ) -> R<Option<SessionSettleHold>>;
    fn session_hold_protected(&self, object_id: &ObjectId) -> R<bool>;
    fn session_candidate_generation(&self, session: &SessionRef) -> R<u64>;
    fn session_attested_seq(&self, session: &SessionRef, device: &Pseudonym) -> R<Option<u64>>;
    /// Highest fully settled token sequence, or None before any settlement.
    fn session_max_settled_seq(&self, session: &SessionRef) -> R<Option<u64>>;
    /// Root-owning devices for one session, sorted and strictly after `after`.
    /// Returns at most PAGE_CAP devices; a full page may have a successor.
    fn session_root_devices(
        &self,
        session: &SessionRef,
        after: Option<Pseudonym>,
    ) -> R<Vec<Pseudonym>>;
    /// True if a current delete claim covers this generation's manifest or
    /// any supported object, including inactive support retained for pins.
    fn generation_has_delete_claim(&self, dev: &Pseudonym, rank: u64) -> R<bool>;
    fn support(&self, dev: &Pseudonym, rank: u64, ids: &IdSet<256>) -> R<Vec<SupportRow>>;
    fn entry_support(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
        after: Option<Cursor>,
    ) -> R<Page<ObjectId>>;
    /// The digest recorded for one installed page of a staged publication
    /// (see [`Effect::InsertPublicationPage`]).
    fn publication_page_digest(&self, pub_id: &PubId, page_index: u64) -> R<Option<[u8; 32]>>;
    /// One entry of a generation, by key.
    fn generation_entry(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
    ) -> R<Option<GenerationEntryRow>>;
    /// True when some entry of the generation has a counted edge total
    /// ([`Effect::UpdateEntryEdgesSeen`]) different from its declared
    /// `object_count`. One keyed read over the generation's entries.
    fn entry_edge_count_mismatch(&self, dev: &Pseudonym, rank: u64) -> R<bool>;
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
    fn delete_claim(&self, id: &ObjectId) -> R<Option<DeleteRow>>;
    /// True when the object's bytes were refunded at publication expiry and so
    /// are no longer counted in `used_bytes` (see [`Effect::SetObjectRefunded`]).
    fn object_refunded(&self, _id: &ObjectId) -> R<bool> {
        Err(RowsError::Unimplemented("object_refunded"))
    }
    /// The session claim fate recorded on the object, `None` when it has none
    /// or the object does not exist (see [`SessionClaimFate`]).
    fn session_claim_fate(&self, _id: &ObjectId) -> R<Option<SessionClaimFate>> {
        Err(RowsError::Unimplemented("session_claim_fate"))
    }
    /// True when a row in the PROTECTIVE SET (CLOUD_PLANE_V2.md §2) references
    /// the object: an entry in {Retained, Quarantined, Retiring, Rescuing} of a
    /// generation in {Staged, Retained} that lists it in `entry_support`, or a
    /// generation in {Staged, Retained} whose manifest it is. The delete claim
    /// and the delete executor both refuse such an object (§7.3).
    ///
    /// A generation closure must list every piece its restore needs. Session
    /// indexes also use the encrypted Slab type, so the server cannot enforce
    /// their exclusion by type and does not implicitly follow their children
    /// for generation protection. Normal capture builds complete closures
    /// separately from session folds; omitting pieces violates that contract.
    fn protective_reference(&self, _id: &ObjectId) -> R<bool> {
        Err(RowsError::Unimplemented("protective_reference"))
    }
    fn pending_deletes(&self, after: Option<Cursor>) -> R<Page<DeleteRow>>;

    // Atomic effect application
    fn apply(&mut self, effects: &[Effect]) -> R<()>;

    // State query methods for /state inspection
    fn read_state_counts(&self) -> R<Option<serde_json::Value>> {
        Ok(None)
    }
}

/// In-memory implementation of AccountRows using BTreeMaps.
#[derive(Debug, Clone, Default)]
pub struct MemRows {
    pub account_state_attempt_hour: Option<u64>,
    pub session_claim_expiry_sweep: Option<SessionClaimExpirySweep>,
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
    pub index_registrations: BTreeMap<ObjectId, IndexRegistration>,
    pub index_members: BTreeMap<(ObjectId, ObjectId), IndexChild>,
    pub index_parents: BTreeMap<ObjectId, BTreeSet<ObjectId>>,
    pub session_roots_rows: BTreeMap<(SessionRef, Pseudonym), SessionRootsRow>,
    pub session_settle_holds: BTreeMap<(SessionRef, Pseudonym), SessionSettleHold>,
    pub session_candidate_generations: BTreeMap<SessionRef, u64>,
    pub session_attested_seqs: BTreeMap<(SessionRef, Pseudonym), u64>,
    pub session_max_settled_seqs: BTreeMap<SessionRef, u64>,
    pub support_rows: BTreeMap<(Pseudonym, u64, ObjectId), SupportRow>,
    pub entry_supports: BTreeMap<(Pseudonym, u64, EntryPseudonym), Vec<ObjectId>>,
    /// Digest of each installed page of a staged publication.
    pub publication_pages: BTreeMap<(PubId, u64), [u8; 32]>,
    /// Support edges counted per staged entry; see [`Effect::UpdateEntryEdgesSeen`].
    pub entry_edges_seen: BTreeMap<(Pseudonym, u64, EntryPseudonym), u64>,
    pub staged_settlements: BTreeMap<PubId, StagedRow>,
    pub tasks: BTreeMap<(TaskKind, String), TaskRow>,
    pub deletes: BTreeMap<ObjectId, DeleteRow>,
    /// Objects whose bytes were refunded when their publication expired; see
    /// [`Effect::SetObjectRefunded`].
    pub refunded_objects: BTreeSet<ObjectId>,
    /// See [`Effect::SetSessionClaimFate`].
    pub session_claim_fates: BTreeMap<ObjectId, SessionClaimFate>,
    pub pending_revokes: BTreeSet<String>,
}

impl MemRows {
    fn index_protected(&self, object_id: &ObjectId, rooted: impl Fn(&ObjectId) -> bool) -> R<bool> {
        if rooted(object_id) {
            return Ok(true);
        }
        for parent in self.index_parents.get(object_id).into_iter().flatten() {
            let Some(reg) = self.index_registrations.get(parent).filter(|r| r.finalized) else {
                continue;
            };
            if rooted(parent) {
                return Ok(true);
            }
            if reg.level == IndexLevel::Leaf {
                for super_id in self.index_parents.get(parent).into_iter().flatten() {
                    if self
                        .index_registrations
                        .get(super_id)
                        .is_some_and(|r| r.finalized && r.level == IndexLevel::Super)
                        && rooted(super_id)
                    {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    pub fn new() -> Self {
        Self::default()
    }
}

impl AccountRows for MemRows {
    fn object_state_count(&self, state: ObjectState) -> R<u64> {
        Ok(self
            .objects
            .values()
            .filter(|row| row.state == state)
            .count() as u64)
    }

    fn published_device_heads(&self) -> R<Vec<PublishedDeviceHead>> {
        published_roster_heads(self)
    }

    fn newest_published_generation(&self) -> R<Option<PublishedDeviceHead>> {
        Ok(self
            .generations
            .values()
            .filter(|row| row.state != GenerationState::Staged)
            .max_by_key(|row| (row.published_at, row.device, row.rank))
            .map(|row| PublishedDeviceHead {
                device: row.device,
                number: row.rank,
                at_ms: row.published_at,
            }))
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
    fn session_claim_expiry_sweep(&self) -> R<Option<SessionClaimExpirySweep>> {
        Ok(self.session_claim_expiry_sweep.clone())
    }
    fn session_claim_expiry_candidates(
        &self,
        after: Option<(u64, ObjectId)>,
    ) -> R<Page<(u64, ObjectId)>> {
        let mut candidates = self
            .objects
            .values()
            .filter(|object| {
                object.state == ObjectState::Claimed && object.session_provenance.is_some()
            })
            .filter_map(|object| object.claim_expiry.map(|expiry| (expiry, object.object_id)))
            .filter(|key| after.is_none_or(|after| *key > after))
            .collect::<Vec<_>>();
        candidates.sort_unstable();
        candidates.truncate(SESSION_CLAIM_EXAMINE_CAP);
        let next = (candidates.len() == SESSION_CLAIM_EXAMINE_CAP).then(|| {
            let (expiry, id) = candidates.last().unwrap();
            format!("{expiry}|{}", object_cursor(id))
        });
        Page::new(candidates, next)
    }
    fn unfinished_indexes(&self, older_than: u64, after: Option<Cursor>) -> R<Page<ObjectId>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let ids: Vec<_> = self
            .index_registrations
            .iter()
            .filter(|(id, registration)| {
                registration.declared_at <= older_than
                    && after.is_none_or(|after| **id > after)
                    && self
                        .index_registrations
                        .get(*id)
                        .is_some_and(|registration| !registration.finalized)
            })
            .map(|(id, _)| *id)
            .take(PAGE_CAP)
            .collect();
        let next = (ids.len() == PAGE_CAP).then(|| object_cursor(ids.last().unwrap()));
        Page::new(ids, next)
    }
    fn index_registration(&self, id: &ObjectId) -> R<Option<IndexRegistration>> {
        Ok(self.index_registrations.get(id).cloned())
    }
    fn index_child(&self, id: &ObjectId, child: &ObjectId) -> R<Option<IndexChild>> {
        Ok(self.index_members.get(&(*id, *child)).cloned())
    }
    fn index_children(&self, id: &ObjectId, after: Option<ObjectId>) -> R<Vec<IndexChild>> {
        Ok(self
            .index_members
            .range((*id, after.unwrap_or([0; 16]))..=(*id, [255; 16]))
            .filter(|((_, child), _)| after.is_none_or(|a| *child > a))
            .take(INDEX_PAGE_ROWS)
            .map(|(_, child)| child.clone())
            .collect())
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
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let rows: Vec<_> = self
            .generation_entries
            .iter()
            .filter(|((d, r, entry), _)| {
                d == dev && *r == rank && after.is_none_or(|key| *entry > key)
            })
            .map(|(_, row)| row.clone())
            .take(PAGE_CAP)
            .collect();
        let next = (rows.len() == PAGE_CAP)
            .then(|| object_cursor(&rows.last().expect("full page").entry_pseudonym));
        Page::new(rows, next)
    }

    fn floor_release(&self, dev: &Pseudonym, entry: &EntryPseudonym) -> R<Option<FloorRelease>> {
        Ok(self.floor_releases.get(&(*dev, *entry)).cloned())
    }

    fn generations_by_manifest(
        &self,
        manifest: &ObjectId,
        after: Option<Cursor>,
    ) -> R<Page<(Pseudonym, u64)>> {
        let after = after.as_deref().map(decode_generation_cursor).transpose()?;
        let rows: Vec<(Pseudonym, u64)> = self
            .manifest_generations
            .get(manifest)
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

    fn open_holds_on(&self, id: &ObjectId, after: Option<Cursor>) -> R<Page<PubId>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let rows: Vec<_> = self
            .open_holds
            .get(id)
            .map(|set| {
                set.iter()
                    .copied()
                    .filter(|key| after.is_none_or(|after| *key > after))
                    .take(PAGE_CAP)
                    .collect()
            })
            .unwrap_or_default();
        let next = (rows.len() == PAGE_CAP).then(|| object_cursor(rows.last().unwrap()));
        Page::new(rows, next)
    }

    fn retired(&self, id: &ObjectId) -> R<Option<RetiredRow>> {
        Ok(self.retired_ids.get(id).cloned())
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

    fn open_reservation_unspent(&self) -> R<u64> {
        self.reservations
            .values()
            .filter(|row| row.state == ReservationState::Open)
            .try_fold(0u64, |total, row| total.checked_add(row.unspent_allotment))
            .ok_or_else(|| RowsError::InvalidInput("reservation quota overflow".into()))
    }

    fn pin(&self, pin_id: &PinId) -> R<Option<PinRow>> {
        Ok(self.pins.get(pin_id).cloned())
    }

    fn pins_on(&self, dev: &Pseudonym, rank: u64, after: Option<Cursor>) -> R<Page<PinRow>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let rows: Vec<PinRow> = self
            .pins
            .values()
            .filter(|p| {
                p.device == *dev && p.rank == rank && after.is_none_or(|key| p.pin_id > key)
            })
            .take(PAGE_CAP)
            .cloned()
            .collect();
        let next = (rows.len() == PAGE_CAP)
            .then(|| object_cursor(&rows.last().expect("full page").pin_id));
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
    fn pin_count(&self) -> R<u64> {
        Ok(self
            .pins
            .values()
            .filter(|pin| pin.expires_at > self.request_time())
            .count() as u64)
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
        self.index_protected(object_id, |id| {
            self.session_roots_rows
                .values()
                .any(|row| row.roots.contains(id))
        })
    }

    fn session_settle_hold(
        &self,
        session: &SessionRef,
        holder: &Pseudonym,
    ) -> R<Option<SessionSettleHold>> {
        Ok(self.session_settle_holds.get(&(*session, *holder)).cloned())
    }
    fn session_candidate_generation(&self, session: &SessionRef) -> R<u64> {
        Ok(self
            .session_candidate_generations
            .get(session)
            .copied()
            .unwrap_or(0))
    }
    fn session_attested_seq(&self, session: &SessionRef, device: &Pseudonym) -> R<Option<u64>> {
        Ok(self
            .session_attested_seqs
            .get(&(*session, *device))
            .copied())
    }

    fn session_max_settled_seq(&self, session: &SessionRef) -> R<Option<u64>> {
        Ok(self.session_max_settled_seqs.get(session).copied())
    }

    fn session_root_devices(
        &self,
        session: &SessionRef,
        after: Option<Pseudonym>,
    ) -> R<Vec<Pseudonym>> {
        Ok(self
            .session_roots_rows
            .range((*session, [0; 16])..=(*session, [255; 16]))
            .filter(|((_, device), row)| {
                after.is_none_or(|after| *device > after) && !row.roots.is_empty()
            })
            .map(|((_, device), _)| *device)
            .take(PAGE_CAP)
            .collect())
    }

    fn session_hold_protected(&self, object_id: &ObjectId) -> R<bool> {
        self.index_protected(object_id, |id| {
            self.session_settle_holds.values().any(|row| {
                row.committed
                    .iter()
                    .chain(&row.provisional)
                    .any(|token| token.roots.contains(id))
            })
        })
    }

    fn generation_has_delete_claim(&self, dev: &Pseudonym, rank: u64) -> R<bool> {
        Ok(self
            .generations
            .get(&(*dev, rank))
            .is_some_and(|g| self.deletes.contains_key(&g.manifest_id))
            || self.support_rows.values().any(|s| {
                s.device == *dev && s.rank == rank && self.deletes.contains_key(&s.object_id)
            }))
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
        after: Option<Cursor>,
    ) -> R<Page<ObjectId>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let mut rows = self
            .entry_supports
            .get(&(*dev, rank, *entry))
            .cloned()
            .unwrap_or_default();
        rows.sort_unstable();
        rows.dedup();
        rows.retain(|id| after.is_none_or(|key| *id > key));
        rows.truncate(PAGE_CAP);
        let next = (rows.len() == PAGE_CAP).then(|| object_cursor(rows.last().expect("full page")));
        Page::new(rows, next)
    }

    fn publication_page_digest(&self, pub_id: &PubId, page_index: u64) -> R<Option<[u8; 32]>> {
        Ok(self.publication_pages.get(&(*pub_id, page_index)).copied())
    }

    fn generation_entry(
        &self,
        dev: &Pseudonym,
        rank: u64,
        entry: &EntryPseudonym,
    ) -> R<Option<GenerationEntryRow>> {
        Ok(self.generation_entries.get(&(*dev, rank, *entry)).cloned())
    }

    fn entry_edge_count_mismatch(&self, dev: &Pseudonym, rank: u64) -> R<bool> {
        Ok(self
            .generation_entries
            .iter()
            .filter(|((row_dev, row_rank, _), _)| row_dev == dev && *row_rank == rank)
            .any(|(key, entry)| {
                self.entry_edges_seen.get(key).copied().unwrap_or(0) != entry.object_count
            }))
    }

    fn staged_settlement(&self, pub_id: &PubId) -> R<Option<StagedRow>> {
        Ok(self.staged_settlements.get(pub_id).cloned())
    }

    fn task(&self, kind: TaskKind) -> R<Option<TaskRow>> {
        Ok(self
            .tasks
            .iter()
            .filter(|((stored_kind, _), _)| *stored_kind == kind)
            .min_by_key(|((_, key), task)| (task.deadline, key.clone()))
            .map(|(_, task)| task.clone()))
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
        session_claim_next_wake(self)
    }

    fn expired_session_claims(&self, now: u64) -> R<Page<ObjectId>> {
        session_claim_due_page(self, now)
    }

    fn expired_reservations(&self, now: u64, after: Option<Cursor>) -> R<Page<ReservationRow>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let rows: Vec<_> = self
            .reservations
            .values()
            .filter(|row| {
                row.state == ReservationState::Open
                    && row.expires_at <= now
                    && after.is_none_or(|key| row.pub_id > key)
            })
            .take(PAGE_CAP)
            .cloned()
            .collect();
        let next = (rows.len() == PAGE_CAP).then(|| object_cursor(&rows.last().unwrap().pub_id));
        Page::new(rows, next)
    }

    fn expired_pins(&self, now: u64, after: Option<Cursor>) -> R<Page<PinRow>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let rows: Vec<_> = self
            .pins
            .values()
            .filter(|row| row.expires_at <= now && after.is_none_or(|key| row.pin_id > key))
            .take(PAGE_CAP)
            .cloned()
            .collect();
        let next = (rows.len() == PAGE_CAP).then(|| object_cursor(&rows.last().unwrap().pin_id));
        Page::new(rows, next)
    }

    fn delete_claim(&self, id: &ObjectId) -> R<Option<DeleteRow>> {
        Ok(self.deletes.get(id).cloned())
    }

    fn pending_deletes(&self, after: Option<Cursor>) -> R<Page<DeleteRow>> {
        let after = after.as_deref().map(decode_object_cursor).transpose()?;
        let rows: Vec<_> = self
            .deletes
            .values()
            .filter(|row| after.is_none_or(|key| row.object_id > key))
            .take(PAGE_CAP)
            .cloned()
            .collect();
        let next = (rows.len() == PAGE_CAP).then(|| object_cursor(&rows.last().unwrap().object_id));
        Page::new(rows, next)
    }

    fn object_refunded(&self, id: &ObjectId) -> R<bool> {
        Ok(self.refunded_objects.contains(id))
    }

    fn session_claim_fate(&self, id: &ObjectId) -> R<Option<SessionClaimFate>> {
        Ok(self.session_claim_fates.get(id).copied())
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
                Effect::ClearIndexChildren(id) | Effect::DeleteUnfinishedIndex(id) => {
                    if self
                        .index_registrations
                        .get(id)
                        .is_some_and(|registration| !registration.finalized)
                    {
                        let children: Vec<_> = self
                            .index_members
                            .keys()
                            .filter(|(parent, _)| parent == id)
                            .map(|(_, child)| *child)
                            .collect();
                        self.index_members.retain(|(parent, _), _| parent != id);
                        for child in children {
                            if let Some(parents) = self.index_parents.get_mut(&child) {
                                parents.remove(id);
                            }
                        }
                        if matches!(effect, Effect::DeleteUnfinishedIndex(_)) {
                            self.index_registrations.remove(id);
                        }
                    }
                }
                Effect::UpsertIndexRegistration(row) => {
                    self.index_registrations.insert(row.index_id, row.clone());
                }
                Effect::InsertIndexChild { index_id, child } => {
                    self.index_members
                        .insert((*index_id, child.child_id), child.clone());
                    self.index_parents
                        .entry(child.child_id)
                        .or_default()
                        .insert(*index_id);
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
                Effect::InsertObject(obj) => {
                    self.objects.insert(obj.object_id, obj.clone());
                    self.session_claim_fates.remove(&obj.object_id);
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
                Effect::InsertPending(pending) => {
                    for rows in self.reservation_claims_map.values_mut() {
                        rows.retain(|row| row.object_id != pending.object_id);
                    }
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
                        obj.refcount = obj
                            .refcount
                            .checked_add_signed(*delta)
                            .filter(|count| *count <= MAX_SQL_INTEGER)
                            .ok_or_else(|| {
                                RowsError::Conflict("object_refcount_out_of_range".into())
                            })?;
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
                    let key = (entry.device, entry.rank, entry.entry_pseudonym);
                    self.generation_entries.insert(key, entry.clone());
                    // SqlRows rewrites the whole entry row on insert, which
                    // resets its `edges_seen` column to 0; mirror that.
                    self.entry_edges_seen.insert(key, 0);
                }
                Effect::SetEntryObjectCount {
                    dev,
                    rank,
                    entry,
                    count,
                } => {
                    require_sql_integer("object_count", *count)?;
                    if let Some(row) = self.generation_entries.get_mut(&(*dev, *rank, *entry)) {
                        row.object_count = *count;
                    }
                }
                Effect::UpdateEntryEdgesSeen {
                    dev,
                    rank,
                    entry,
                    delta,
                } => {
                    let key = (*dev, *rank, *entry);
                    if self.generation_entries.contains_key(&key) {
                        let seen = self.entry_edges_seen.entry(key).or_insert(0);
                        *seen = seen.saturating_add_signed(*delta);
                    }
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
                    self.entry_edges_seen.remove(&(*dev, *rank, *entry));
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
                Effect::InsertPublicationPage {
                    pub_id,
                    page_index,
                    digest,
                } => {
                    self.publication_pages
                        .insert((*pub_id, *page_index), *digest);
                }
                Effect::ClearPublicationReplay(pub_id) => {
                    self.publication_pages
                        .retain(|(stored, _), _| stored != pub_id);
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
                    if self
                        .generations
                        .get(&(*dev, *rank))
                        .is_none_or(|generation| generation.manifest_id != *id)
                    {
                        if let Some(rows) = self.object_gen_index.get_mut(id) {
                            rows.remove(&(*dev, *rank));
                            if rows.is_empty() {
                                self.object_gen_index.remove(id);
                            }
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
                        s.active_entries = s
                            .active_entries
                            .checked_add_signed(*delta)
                            .filter(|count| *count <= MAX_SQL_INTEGER)
                            .ok_or_else(|| {
                                RowsError::Conflict("support_active_entries_out_of_range".into())
                            })?;
                    }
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
                Effect::UpsertSessionWatermark(watermark) => {
                    self.session_watermarks
                        .insert(watermark.session_ref, watermark.clone());
                }
                Effect::RemoveSessionRoot {
                    session_ref,
                    device,
                    object_id,
                } => {
                    let mut released = BTreeSet::from([*object_id]);
                    if self
                        .index_registrations
                        .get(object_id)
                        .is_some_and(|r| r.finalized)
                    {
                        let children: Vec<_> = self
                            .index_members
                            .range((*object_id, [0; 16])..=(*object_id, [255; 16]))
                            .map(|(_, c)| c.child_id)
                            .collect();
                        released.extend(children.iter().copied());
                        if self
                            .index_registrations
                            .get(object_id)
                            .is_some_and(|r| r.level == IndexLevel::Super)
                        {
                            for child in children {
                                if self
                                    .index_registrations
                                    .get(&child)
                                    .is_some_and(|r| r.finalized && r.level == IndexLevel::Leaf)
                                {
                                    released.extend(
                                        self.index_members
                                            .range((child, [0; 16])..=(child, [255; 16]))
                                            .map(|(_, c)| c.child_id),
                                    );
                                }
                            }
                        }
                    }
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
                    // A root may protect an entire two-level closure. Grace
                    // starts when the final root protecting each object leaves.
                    for id in released {
                        if !self.session_root_protected(&id)? {
                            if let Some(object) =
                                self.objects.get_mut(&id).filter(|o| o.refcount == 0)
                            {
                                object.unreferenced_since = Some(self.request_now);
                            }
                        }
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
                Effect::SetSessionCandidateGeneration(session, generation) => {
                    require_sql_integer("candidate_generation", *generation)?;
                    let stored = self
                        .session_candidate_generations
                        .entry(*session)
                        .or_default();
                    *stored = (*stored).max(*generation);
                }
                Effect::SetSessionSettleHold(hold) => {
                    if hold
                        .committed
                        .iter()
                        .chain(&hold.provisional)
                        .any(|token| token.roots.len() > crate::cloud::token::MAX_PROTECTED_UNION)
                    {
                        return Err(RowsError::InvalidInput("session_union_over_cap".into()));
                    }
                    self.session_settle_holds
                        .insert((hold.session_ref, hold.holder), hold.clone());
                }
                Effect::SetSessionClaimExpirySweep(sweep) => {
                    self.session_claim_expiry_sweep = Some(sweep.clone())
                }
                Effect::SetSessionAttestedSeq {
                    session_ref,
                    device,
                    seq,
                } => {
                    require_sql_integer("token_seq", *seq)?;
                    let previous = self
                        .session_attested_seqs
                        .entry((*session_ref, *device))
                        .or_insert(*seq);
                    *previous = (*previous).max(*seq);
                }
                Effect::SetSessionMaxSettledSeq { session_ref, seq } => {
                    require_sql_integer("token_seq", *seq)?;
                    let previous = self
                        .session_max_settled_seqs
                        .entry(*session_ref)
                        .or_default();
                    *previous = (*previous).max(*seq);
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
                    let key = publication_task_key(task.kind, task.cursor.as_deref())?;
                    self.tasks.insert((task.kind, key), task.clone());
                }
                Effect::ClearTask(kind) => {
                    let key = if is_publication_task(*kind) {
                        effects
                            .iter()
                            .find_map(|effect| match effect {
                                Effect::RemoveReservationHolds(id)
                                | Effect::ClearPublicationReplay(id)
                                | Effect::ClearStagedSettlement(id)
                                | Effect::UpdateReservation { pub_id: id, .. } => {
                                    Some(object_cursor(id))
                                }
                                _ => None,
                            })
                            .ok_or_else(|| {
                                RowsError::InvalidInput(
                                    "publication task clear has no publication".into(),
                                )
                            })?
                    } else {
                        String::new()
                    };
                    self.tasks.remove(&(*kind, key));
                }
                Effect::SetObjectRefunded { id, refunded } => {
                    if *refunded {
                        self.refunded_objects.insert(*id);
                    } else {
                        self.refunded_objects.remove(id);
                    }
                }
                Effect::SetSessionClaimFate { id, fate } => {
                    if self.objects.contains_key(id) {
                        self.session_claim_fates.insert(*id, *fate);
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

/// Session upload authority lasts at most one day on the account clock.
pub const MAX_SESSION_CLAIM_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Compute the row changes that admit a session object's upload claim.
/// The caller must read and apply these changes in one account transaction:
/// checking quota separately in each session's Durable Object could let two
/// writers spend the same remaining account capacity.
pub fn session_claim<S: AccountRows>(rows: &S, claim: ObjectRow, now_ms: u64) -> R<Vec<Effect>> {
    session_claim_inner(rows, claim, now_ms, true)
}

/// Admit one member inside a claim batch. The batch caller arms its shared
/// expiry obligation once after applying all members in the same transaction.
pub fn session_claim_batch_member<S: AccountRows>(
    rows: &S,
    claim: ObjectRow,
    now_ms: u64,
) -> R<Vec<Effect>> {
    session_claim_inner(rows, claim, now_ms, false)
}

fn session_claim_inner<S: AccountRows>(
    rows: &S,
    mut claim: ObjectRow,
    now_ms: u64,
    arm_sweep: bool,
) -> R<Vec<Effect>> {
    let provenance = claim
        .session_provenance
        .as_ref()
        .ok_or_else(|| RowsError::InvalidInput("session_provenance_missing".into()))?;
    require_sql_integer("now_ms", now_ms)?;
    require_sql_integer("wire_len", claim.wire_len)?;
    require_sql_integer("claim_seq", provenance.claim_seq)?;
    require_sql_integer("first_seq", provenance.first_seq)?;
    require_sql_integer("last_seq", provenance.last_seq)?;
    require_sql_integer("account_generation", provenance.account_generation)?;
    require_sql_integer("key_epoch", provenance.key_epoch)?;
    if claim.claim_expiry.is_none_or(|expiry| expiry <= now_ms) {
        return Err(RowsError::Conflict("claim_expired".into()));
    }
    if claim.claim_expiry.is_some_and(|expiry| {
        expiry
            > now_ms
                .saturating_add(MAX_SESSION_CLAIM_TTL_MS)
                .min(MAX_SQL_INTEGER)
    }) {
        return Err(RowsError::Conflict("claim_expiry_too_far".into()));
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
        claim.unreferenced_since = if claim.state == ObjectState::Live {
            existing.unreferenced_since
        } else {
            None
        };
        let mut effects = Vec::with_capacity(3);
        if arm_sweep && claim.state == ObjectState::Claimed {
            // A re-adopted claim carries a fresh expiry the sweep must meet.
            effects.extend(arm_session_claim_sweep(rows, claim.claim_expiry)?);
        }
        // The new row starts with no fate. A head-named record stays, since
        // readers of that head may still fetch the object; an abandoned one
        // is decided again by the sweep if this claim lapses as well.
        if rows.session_claim_fate(&claim.object_id)? == Some(SessionClaimFate::HeadNamed) {
            effects.insert(
                0,
                Effect::SetSessionClaimFate {
                    id: claim.object_id,
                    fate: SessionClaimFate::HeadNamed,
                },
            );
        }
        effects.insert(0, Effect::InsertObject(claim));
        return Ok(effects);
    }
    if let Some(watermark) = rows.session_watermark(&provenance.session_ref)? {
        if provenance.claim_seq <= watermark.watermark {
            return Err(RowsError::SessionClaimSeqConflict {
                watermark: watermark.watermark,
            });
        }
    }
    registers.quota_bytes = effective_quota(registers.quota_bytes);
    registers.used_bytes = registers
        .used_bytes
        .checked_add(claim.wire_len)
        .filter(|used| *used <= registers.quota_bytes && *used <= MAX_SQL_INTEGER)
        .ok_or_else(|| RowsError::Conflict(STORAGE_CEILING_EXCEEDED.into()))?;
    let watermark = SessionWatermark {
        session_ref: provenance.session_ref,
        watermark: provenance.claim_seq,
    };
    claim.state = ObjectState::Claimed;
    claim.upload_seq = provenance.claim_seq;
    claim.refcount = 0;
    claim.unreferenced_since = None;
    let arm = if arm_sweep {
        arm_session_claim_sweep(rows, claim.claim_expiry)?
    } else {
        vec![]
    };
    let mut effects = vec![
        Effect::InsertObject(claim),
        Effect::UpdateRegisters(registers),
        Effect::UpsertSessionWatermark(watermark),
    ];
    effects.extend(arm);
    Ok(effects)
}

/// Bring the reservation sweep's deadline forward to `expiry` when it is
/// earlier. Session claims that are never settled are retired by the same
/// sweep that retires expired publication reservations, on the same alarm,
/// so a claim arms that task exactly as `Reserve` does.
pub fn arm_session_claim_sweep<S: AccountRows>(rows: &S, expiry: Option<u64>) -> R<Vec<Effect>> {
    let expiry = expiry.ok_or_else(|| RowsError::InvalidInput("claim_expiry_missing".into()))?;
    let mut sweep = rows.session_claim_expiry_sweep()?.unwrap_or_default();
    if sweep.after.is_some_and(|(after, _)| expiry <= after) {
        sweep.after = None;
        sweep.held_seen = false;
    }
    sweep.wake_at = Some(sweep.wake_at.map_or(expiry, |wake| wake.min(expiry)));
    let deadline = rows
        .task(TaskKind::ReservationSweep)?
        .map_or(expiry, |task| task.deadline.min(expiry));
    Ok(vec![
        Effect::SetSessionClaimExpirySweep(sweep),
        Effect::SetTask(TaskRow {
            kind: TaskKind::ReservationSweep,
            cursor: None,
            deadline,
        }),
    ])
}

/// Read the persisted wake without repeating a scan of retained claims.
pub fn session_claim_next_wake<S: AccountRows>(rows: &S) -> R<Option<u64>> {
    if let Some(sweep) = rows.session_claim_expiry_sweep()? {
        return Ok(sweep.wake_at);
    }
    Ok(rows
        .session_claim_expiry_candidates(None)?
        .rows
        .first()
        .map(|(expiry, _)| *expiry))
}

/// Return due, unheld ids from one bounded candidate page. Checking session
/// holds after selecting the page makes held claims consume the examine budget.
pub fn session_claim_due_page<S: AccountRows>(rows: &S, now: u64) -> R<Page<ObjectId>> {
    let after = rows
        .session_claim_expiry_sweep()?
        .and_then(|sweep| sweep.after);
    let page = rows.session_claim_expiry_candidates(after)?;
    let mut ids = Vec::new();
    for (expiry, id) in &page.rows {
        if *expiry > now {
            break;
        }
        if !rows.session_hold_protected(id)? {
            ids.push(*id);
        }
    }
    Page::new(ids, page.next)
}

/// Examine one bounded page of claims in expiry/id order, advancing past held
/// claims as well as expired ones. A full page continues from its durable cursor;
/// a completed pass retaining claims waits before starting another pass.
pub fn sweep_expired_session_claims<S: AccountRows>(
    rows: &S,
    now_ms: u64,
) -> R<Option<Vec<Effect>>> {
    let prior = rows.session_claim_expiry_sweep()?;
    if prior
        .as_ref()
        .is_some_and(|sweep| sweep.wake_at.is_none_or(|wake| wake > now_ms))
    {
        return Ok(None);
    }
    let mut sweep = prior.unwrap_or_default();
    let page = rows.session_claim_expiry_candidates(sweep.after)?;
    if page.rows.is_empty() && sweep.after.is_none() && sweep.wake_at.is_none() {
        return Ok(None);
    }
    let mut effects = Vec::new();
    let mut future = None;
    for (expiry, id) in &page.rows {
        if *expiry > now_ms {
            future = Some(*expiry);
            break;
        }
        if rows.session_hold_protected(id)? {
            sweep.held_seen = true;
        } else {
            effects.extend(session_claim_expiry_effects(*id, now_ms));
            // No head-named record means no head ever named this claim, so
            // `claim_delete` may take it without grace. One a superseded head
            // named keeps its record and waits out the grace.
            if rows.session_claim_fate(id)?.is_none() {
                effects.push(Effect::SetSessionClaimFate {
                    id: *id,
                    fate: SessionClaimFate::Abandoned,
                });
            }
        }
        sweep.after = Some((*expiry, *id));
    }
    if future.is_none() && page.next.is_some() {
        sweep.wake_at = Some(now_ms);
    } else {
        let recheck = sweep
            .held_seen
            .then(|| now_ms.saturating_add(SESSION_HELD_CLAIM_RECHECK_MS));
        sweep.wake_at = future.into_iter().chain(recheck).min();
        sweep.after = None;
        sweep.held_seen = false;
    }
    effects.push(Effect::SetSessionClaimExpirySweep(sweep));
    Ok(Some(effects))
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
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
        // A reseed bumps the account generation and revokes upload claims that
        // no accepted session update names. A claim that an accepted update
        // does name is still covered by that update's settlement hold, which
        // blocks its deletion until settlement checks the uploaded bytes and
        // makes it a permanent session root. Retiring it here would cut that
        // hand-off short, so only unheld old-generation claims are retired.
        ObjectState::Claimed
            if provenance.account_generation != account_generation
                && !rows.session_hold_protected(object_id)? =>
        {
            SettleDecision::Refuse {
                code: "claim_generation_superseded",
                expire: true,
            }
        }
        ObjectState::Claimed
            if object.claim_expiry.is_none_or(|expiry| expiry <= now_ms)
                && !rows.session_hold_protected(object_id)? =>
        {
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

// Visit the token's protected ids and at most two index membership hops.
// Child pages and registration batches have separate bounds; the SQL adapter
// splits a logical registration batch to respect its per-statement bind cap.
fn visit_settlement_ids<S: AccountRows>(
    rows: &S,
    ids: &[ObjectId],
    mut visit: impl FnMut(&ObjectId) -> R<()>,
) -> R<()> {
    if ids.len() > crate::cloud::token::MAX_PROTECTED_UNION {
        return Err(RowsError::InvalidInput("session_union_over_cap".into()));
    }
    let roots: Vec<_> = ids
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut visited = BTreeSet::new();
    let mut once = |id: &ObjectId| {
        if visited.insert(*id) {
            visit(id)?;
        }
        Ok(())
    };
    for root_chunk in roots.chunks(PAGE_CAP) {
        let registrations = rows.index_registrations(&IdSet::new(root_chunk.to_vec())?)?;
        if registrations.len() != root_chunk.len() {
            return Err(RowsError::Storage(
                "index_registration_batch_misaligned".into(),
            ));
        }
        for (id, index) in root_chunk.iter().zip(registrations) {
            once(id)?;
            let Some(index) = index else {
                continue;
            };
            if !index.finalized {
                return Err(RowsError::Conflict("index_membership_unrecorded".into()));
            }
            let children = read_index_children(rows, &index)?;
            let mut leaves = BTreeMap::new();
            if index.level == IndexLevel::Super {
                for child_chunk in children.chunks(PAGE_CAP) {
                    let registrations = rows.index_registrations(&IdSet::new(
                        child_chunk.iter().map(|child| child.child_id).collect(),
                    )?)?;
                    if registrations.len() != child_chunk.len() {
                        return Err(RowsError::Storage(
                            "index_registration_batch_misaligned".into(),
                        ));
                    }
                    for (child, registration) in child_chunk.iter().zip(registrations) {
                        let leaf = registration
                            .filter(|leaf| leaf.finalized && leaf.level == IndexLevel::Leaf)
                            .ok_or_else(|| {
                                RowsError::Conflict("index_membership_unrecorded".into())
                            })?;
                        leaves.insert(child.child_id, leaf);
                    }
                }
            }
            for child in children {
                once(&child.child_id)?;
                if let Some(leaf) = leaves.get(&child.child_id) {
                    for grandchild in read_index_children(rows, leaf)? {
                        once(&grandchild.child_id)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Refuse transitive protection while a child is absent or being deleted.
/// The delete executor can be awaiting R2 after its last protection check,
/// so this fence must run in the transaction that adds the root.
pub fn session_index_admission<S: AccountRows>(rows: &S, ids: &[ObjectId]) -> R<()> {
    for root in ids {
        visit_settlement_ids(rows, &[*root], |id| {
            if rows.delete_claim(id)?.is_some() {
                return Err(RowsError::Conflict("session_root_delete_claimed".into()));
            }
            if id != root {
                let object = rows
                    .object(id)?
                    .ok_or_else(|| RowsError::Conflict("session_index_child_missing".into()))?;
                if matches!(
                    object.state,
                    ObjectState::DeletePending | ObjectState::Deleted
                ) {
                    return Err(RowsError::Conflict("session_index_child_deleted".into()));
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Every object named directly by a token, or reached through a completed
/// index listing, must belong to that session. Otherwise retaining the token
/// would not prevent the object's actual owner from retiring its last backup.
pub fn session_union_provenance_admission<S: AccountRows>(
    rows: &S,
    session: &SessionRef,
    ids: &[ObjectId],
) -> R<()> {
    visit_settlement_ids(rows, ids, |id| {
        let object = rows
            .object(id)?
            .ok_or_else(|| RowsError::Conflict("session_claim_missing".into()))?;
        if object
            .session_provenance
            .as_ref()
            .is_none_or(|p| p.session_ref != *session)
        {
            return Err(RowsError::SessionUnionForeignObject { object_id: *id });
        }
        Ok(())
    })
}

/// R2 HEAD bindings for this session's unexpired, current-generation claims
/// in the union and its finalized index children. Settlement rechecks each
/// binding in the write transaction after these heads have been awaited.
pub fn session_settle_heads_needed<S: AccountRows>(
    rows: &S,
    session_ref: &SessionRef,
    ids: &[ObjectId],
    now_ms: u64,
) -> R<Vec<SessionSettleBinding>> {
    let generation = rows.registers()?.account_generation;
    let mut needed = Vec::new();
    let admitted = settlement_admitted_roots(rows, ids)?.0;
    visit_settlement_ids(rows, &admitted, |object_id| {
        if let SettleDecision::NeedsHead(binding) =
            settle_decision(rows, session_ref, object_id, generation, now_ms)?
        {
            needed.push(binding);
        }
        Ok(())
    })?;
    Ok(needed)
}

fn settlement_admitted_roots<S: AccountRows>(
    rows: &S,
    ids: &[ObjectId],
) -> R<(Vec<ObjectId>, Vec<SessionSettleRefusal>)> {
    if ids.len() > crate::cloud::token::MAX_PROTECTED_UNION {
        return Err(RowsError::InvalidInput("session_union_over_cap".into()));
    }
    let mut admitted = Vec::new();
    let mut refused = Vec::new();
    for id in ids {
        match session_index_admission(rows, &[*id]) {
            Ok(()) => admitted.push(*id),
            Err(RowsError::Conflict(code))
                if matches!(
                    code.as_str(),
                    "session_root_delete_claimed"
                        | "session_index_child_missing"
                        | "session_index_child_deleted"
                ) =>
            {
                refused.push(SessionSettleRefusal {
                    object_id: *id,
                    code: "claim_expired".into(),
                })
            }
            Err(error) => return Err(error),
        }
    }
    Ok((admitted, refused))
}

/// Between attestations, roots may contain the previous attested union plus
/// one newly settled token union. The next device attestation replaces the set.
pub const MAX_SETTLEMENT_ROOTS: usize = 2 * crate::cloud::token::MAX_PROTECTED_UNION;

/// Settle a session's object claims, delivered by its session object from the
/// outbox row its token CAS wrote (`CLOUD_PLANE_V2.md` §5, step 7).
///
/// `ids` is the token's protected union. Each id is decided on its own
/// account row, keyed by the row's `(session_ref, claim_seq)` and exact
/// binding `(object_type, wire_len, wire_b3)`: only a row of THIS session is
/// settled, and only when R2's head for that exact binding matched.
/// Finalized indexes also settle this session's claimed children at both levels,
/// with the same HEAD checks, but only union ids are inserted as roots. The
/// result is idempotent: a replay finds the union rows `Live` and reports them as
/// already settled; any roots released since the earlier delivery are restored.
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
    session_settle_inner(rows, session_ref, holder, ids, heads, now_ms, false)
}

/// Attestation replaces rather than accumulates a holder's roots. Validate and
/// settle its new union without charging the old roots against replacement
/// capacity; the caller applies the validated root replacement atomically.
pub fn session_settle_for_attestation<S: AccountRows>(
    rows: &S,
    session_ref: &SessionRef,
    holder: &Pseudonym,
    ids: &[ObjectId],
    heads: &[SessionSettleHead],
    now_ms: u64,
) -> R<(Vec<Effect>, SessionSettleReport)> {
    session_settle_inner(rows, session_ref, holder, ids, heads, now_ms, true)
}

fn session_settle_inner<S: AccountRows>(
    rows: &S,
    session_ref: &SessionRef,
    holder: &Pseudonym,
    ids: &[ObjectId],
    heads: &[SessionSettleHead],
    now_ms: u64,
    replacing_roots: bool,
) -> R<(Vec<Effect>, SessionSettleReport)> {
    let (admitted_roots, refused_roots) = settlement_admitted_roots(rows, ids)?;
    let generation = rows.registers()?.account_generation;
    let union_ids: BTreeSet<_> = ids.iter().copied().collect();
    let mut effects = Vec::new();
    let mut head_by_binding = BTreeMap::new();
    for head in heads {
        head_by_binding.entry(head.binding.clone()).or_insert(head);
    }
    let mut blocked_roots: BTreeSet<_> = refused_roots
        .iter()
        .map(|refusal| refusal.object_id)
        .collect();
    let mut report = SessionSettleReport {
        refused: refused_roots,
        ..Default::default()
    };
    let mut seen = BTreeSet::new();
    visit_settlement_ids(rows, &admitted_roots, |object_id| {
        if !union_ids.contains(object_id)
            && rows.object(object_id)?.is_none_or(|o| {
                o.state != ObjectState::Claimed
                    || o.session_provenance
                        .is_none_or(|p| p.session_ref != *session_ref)
            })
        {
            return Ok(());
        }
        if !seen.insert(*object_id) {
            return Ok(());
        }
        match settle_decision(rows, session_ref, object_id, generation, now_ms)? {
            SettleDecision::AlreadySettled => report.already_settled.push(*object_id),
            SettleDecision::NotSessionClaim => report.not_session_claims.push(*object_id),
            SettleDecision::Refuse { code, expire } => {
                if expire {
                    effects.extend(session_claim_expiry_effects(*object_id, now_ms));
                    // The token being settled names this claim, so readers of
                    // its head may fetch it: it must wait out the grace.
                    if rows.session_claim_fate(object_id)? != Some(SessionClaimFate::HeadNamed) {
                        effects.push(Effect::SetSessionClaimFate {
                            id: *object_id,
                            fate: SessionClaimFate::HeadNamed,
                        });
                    }
                }
                report.refused.push(SessionSettleRefusal {
                    object_id: *object_id,
                    code: code.into(),
                });
            }
            SettleDecision::NeedsHead(binding) => {
                let head = head_by_binding
                    .get(&binding)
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
        Ok(())
    })?;
    for root in &admitted_roots {
        visit_settlement_ids(rows, &[*root], |id| {
            if id != root
                && report
                    .refused
                    .iter()
                    .any(|refusal| refusal.object_id == *id)
            {
                blocked_roots.insert(*root);
            }
            Ok(())
        })?;
    }
    // Settled union objects become roots of the token holder's set in the same
    // transaction, so protection is continuous from the moment they are
    // `Live`. Settlement only inserts: the device's next SessionRootsAttest
    // replaces the whole set and stays authoritative. The cost is that a
    // delivery arriving after a newer attestation dropped some of these ids
    // protects them again until the following attestation; that errs toward
    // keeping data.
    let existing = if replacing_roots {
        BTreeSet::new()
    } else {
        rows.session_roots(session_ref, holder)?
            .map_or_else(Vec::new, |row| row.roots)
            .into_iter()
            .collect::<BTreeSet<_>>()
    };
    let admitted: BTreeSet<_> = report
        .settled
        .iter()
        .chain(&report.already_settled)
        .copied()
        .filter(|id| union_ids.contains(id) && !blocked_roots.contains(id))
        .collect();
    let added = admitted.iter().filter(|id| !existing.contains(*id)).count();
    if existing.len().saturating_add(added) > MAX_SETTLEMENT_ROOTS {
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
    }
    for object_id in &admitted {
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
    /// the only place its bytes leave `used_bytes`. It runs a full grace past
    /// the expiry: a claim settlement refused was named by the head being
    /// settled and waits out the grace, so only the sweep's abandoned claims
    /// could go sooner.
    fn delete_through_reclamation(rows: &mut MemRows) {
        let now = EXPIRY + crate::cloud::reclamation::RECLAMATION_GRACE_MS + 200_000;
        rows.apply(&claim_delete(rows, TAIL, now).unwrap()).unwrap();
        let token = rows.delete_claim(&TAIL).unwrap().unwrap().token;
        rows.apply(&confirm_delete(rows, &token, now).unwrap())
            .unwrap();
    }

    fn register(rows: &mut MemRows, id: ObjectId, level: IndexLevel, children: Vec<IndexChild>) {
        let mut sorted = children.clone();
        sorted.sort_by_key(|c| c.child_id);
        let mut hash = blake3::Hasher::new();
        for c in &sorted {
            hash.update(&c.child_id);
        }
        let declaration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: id,
            level,
            child_count: children.len() as u64,
            set_digest: *hash.finalize().as_bytes(),
            finalized: false,
        };
        rows.apply(&declare_index(rows, declaration, [1; 16]).unwrap())
            .unwrap();
        for chunk in children.chunks(INDEX_ROWS_PER_CHUNK) {
            rows.apply(register_index_chunk(rows, id, chunk).unwrap().effects())
                .unwrap();
        }
        rows.apply(finalize_index(rows, id).unwrap().effects())
            .unwrap();
    }

    #[test]
    fn settlement_refuses_missing_deleted_and_delete_claimed_index_descendants() {
        for level in [IndexLevel::Leaf, IndexLevel::Super] {
            for state in [
                None,
                Some(ObjectState::DeletePending),
                Some(ObjectState::Deleted),
                Some(ObjectState::Live),
            ] {
                let mut rows = account();
                let index = [0x61; 16];
                let leaf = [0x62; 16];
                let child = [0x63; 16];
                claim(&mut rows, index, 1);
                if let Some(state) = state {
                    claim(&mut rows, child, 2);
                    rows.apply(&[Effect::UpdateObjectState { id: child, state }])
                        .unwrap();
                    if state == ObjectState::Live {
                        rows.apply(&[Effect::InsertDelete(DeleteRow {
                            object_id: child,
                            token: DeleteToken {
                                account_generation: 1,
                                object_id: child,
                                episode_seq: 1,
                                wire_b3: [0x63; 32],
                            },
                            scheduled_at: 1,
                        })])
                        .unwrap();
                    }
                }
                let parent = if level == IndexLevel::Super {
                    claim(&mut rows, leaf, 3);
                    register(
                        &mut rows,
                        leaf,
                        IndexLevel::Leaf,
                        vec![IndexChild {
                            child_id: child,
                            kind: IndexChildKind::Slab,
                        }],
                    );
                    leaf
                } else {
                    child
                };
                register(
                    &mut rows,
                    index,
                    level,
                    vec![IndexChild {
                        child_id: parent,
                        kind: if level == IndexLevel::Super {
                            IndexChildKind::LeafIndex
                        } else {
                            IndexChildKind::Slab
                        },
                    }],
                );
                let observed = heads(&rows, &[index], 2, true);
                let (_, report) =
                    session_settle(&rows, &SESSION, &HOLDER, &[index], &observed, 2).unwrap();
                assert_eq!(
                    report.refused,
                    vec![SessionSettleRefusal {
                        object_id: index,
                        code: "claim_expired".into()
                    }],
                    "unsafe descendant admitted: {level:?} {state:?}"
                );
                assert!(!rows.session_root_protected(&child).unwrap());
            }
        }
    }

    #[test]
    fn settlement_restores_released_already_live_union_roots() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        settle(&mut rows, &[TAIL], 2, true);
        rows.apply(&[Effect::RemoveSessionRoot {
            session_ref: SESSION,
            device: HOLDER,
            object_id: TAIL,
        }])
        .unwrap();
        assert!(!rows.session_root_protected(&TAIL).unwrap());
        let report = settle(&mut rows, &[TAIL], 3, true);
        assert_eq!(report.already_settled, vec![TAIL]);
        assert!(
            rows.session_root_protected(&TAIL).unwrap(),
            "already Live union members must become roots again"
        );
    }

    #[test]
    fn unresolved_forward_keeps_committed_and_provisional_heads_protected() {
        let mut rows = account();
        let old = [0x64; 16];
        let new = [0x65; 16];
        claim(&mut rows, old, 1);
        claim(&mut rows, new, 2);
        let mut hold = SessionSettleHold {
            session_ref: SESSION,
            holder: HOLDER,
            committed: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 1,
                blob_b3: [1; 32],
                roots: vec![old],
            }),
            provisional: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 2,
                blob_b3: [2; 32],
                roots: vec![new],
            }),
        };
        assert!(hold.resolve(&SESSION, Some((0, [3; 32]))).is_err());
        rows.apply(&[Effect::SetSessionSettleHold(hold.clone())])
            .unwrap();
        assert!(
            sweep_expired_session_claims(&rows, EXPIRY + 180_001)
                .unwrap()
                .unwrap_or_default()
                .iter()
                .all(|effect| !matches!(effect, Effect::UpdateObjectState { .. })),
            "unresolved forwards must keep both heads protected"
        );
        for id in [old, new] {
            assert!(rows.session_hold_protected(&id).unwrap());
        }
        hold.resolve(&SESSION, Some((2, [2; 32]))).unwrap();
        rows.apply(&[Effect::SetSessionSettleHold(hold)]).unwrap();
        assert!(!rows.session_hold_protected(&old).unwrap());
        assert!(rows.session_hold_protected(&new).unwrap());
    }

    #[test]
    fn monotone_head_resolution_keeps_lower_and_foreign_heads_but_drops_superseded_sets() {
        let original = SessionSettleHold {
            session_ref: SESSION,
            holder: HOLDER,
            committed: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 1,
                blob_b3: [1; 32],
                roots: vec![[1; 16]],
            }),
            provisional: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 2,
                blob_b3: [2; 32],
                roots: vec![[2; 16]],
            }),
        };
        let mut lower = original.clone();
        assert!(lower.resolve(&SESSION, Some((1, [1; 32]))).is_err());
        assert_eq!(lower, original);
        let mut foreign = original.clone();
        assert!(foreign.resolve(&[0; 16], Some((3, [3; 32]))).is_err());
        assert_eq!(foreign, original);
        let mut later = original;
        later
            .resolve(&SESSION, Some((3, [3; 32])))
            .expect("a later head must resolve superseded hold sets");
        assert!(later.committed.is_none() && later.provisional.is_none());
    }

    fn token(seq: u8, roots: Vec<ObjectId>) -> SessionHoldToken {
        SessionHoldToken {
            candidate_generation: u64::from(seq),
            seq: u64::from(seq),
            blob_b3: [seq; 32],
            roots,
        }
    }

    /// A holder commits a head naming an uploaded, still-claimed object, then
    /// a newer head that drops it before the first head's settlement lands.
    /// Readers of the first head may still fetch the object, so once its
    /// claim lapses it waits out the grace. A claim no head ever named is
    /// still taken as soon as its claim has expired.
    #[test]
    fn a_claim_only_a_superseded_head_named_waits_out_grace() {
        let mut rows = account();
        let named = [0x71; 16];
        let current = [0x72; 16];
        let unnamed = [0x73; 16];
        claim(&mut rows, named, 1);
        claim(&mut rows, current, 2);
        claim(&mut rows, unnamed, 3);
        let before = SessionSettleHold {
            session_ref: SESSION,
            holder: HOLDER,
            committed: Some(token(1, vec![named])),
            provisional: Some(token(2, vec![current])),
        };
        rows.apply(&[Effect::SetSessionSettleHold(before.clone())])
            .unwrap();
        let mut after = before.clone();
        after.resolve(&SESSION, Some((2, [2; 32]))).unwrap();
        rows.apply(&replace_session_settle_hold(&rows, Some(&before), after).unwrap())
            .unwrap();
        assert_eq!(
            rows.session_claim_fate(&named).unwrap(),
            Some(SessionClaimFate::HeadNamed),
            "the superseded head's claim must keep a head-named record"
        );
        assert_eq!(rows.session_claim_fate(&current).unwrap(), None);
        assert_eq!(rows.session_claim_fate(&unnamed).unwrap(), None);

        rows.apply(
            &sweep_expired_session_claims(&rows, EXPIRY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        for id in [named, unnamed] {
            assert_eq!(
                rows.object(&id).unwrap().unwrap().state,
                ObjectState::DeletePending
            );
        }
        assert_eq!(
            rows.object(&current).unwrap().unwrap().state,
            ObjectState::Claimed,
            "the current head's claim stays held"
        );
        assert_eq!(
            rows.session_claim_fate(&unnamed).unwrap(),
            Some(SessionClaimFate::Abandoned)
        );
        assert_eq!(
            rows.session_claim_fate(&named).unwrap(),
            Some(SessionClaimFate::HeadNamed),
            "the sweep must not overwrite a head-named record"
        );

        let now = EXPIRY + 1;
        assert!(claim_delete(&rows, unnamed, now).is_ok());
        assert_eq!(
            claim_delete(&rows, named, now),
            Err(RowsError::Conflict("delete_grace_not_elapsed".into()))
        );
        assert!(claim_delete(
            &rows,
            named,
            EXPIRY + crate::cloud::reclamation::RECLAMATION_GRACE_MS
        )
        .is_ok());

        // The writer's own re-claim of the same object starts a new row, which
        // keeps the head-named record.
        let mut again = rows.object(&named).unwrap().unwrap();
        again.claim_expiry = Some(EXPIRY * 3);
        rows.apply(&session_claim(&rows, again, EXPIRY + 2).unwrap())
            .unwrap();
        assert_eq!(
            rows.object(&named).unwrap().unwrap().state,
            ObjectState::Claimed
        );
        assert_eq!(
            rows.session_claim_fate(&named).unwrap(),
            Some(SessionClaimFate::HeadNamed)
        );
    }

    /// In the ordinary order a head's settlement lands before the next head
    /// replaces it: settlement empties the token's roots, so the replacement
    /// marks nothing and costs no object writes.
    #[test]
    fn replacing_a_settled_head_marks_nothing() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let next = [0x74; 16];
        claim(&mut rows, next, 2);
        rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: SESSION,
            holder: HOLDER,
            committed: Some(token(1, vec![TAIL])),
            provisional: None,
        })])
        .unwrap();
        let observed = heads(&rows, &[TAIL], 2, true);
        let (mut effects, report) =
            session_settle(&rows, &SESSION, &HOLDER, &[TAIL], &observed, 2).unwrap();
        assert_eq!(report.settled, vec![TAIL]);
        effects.extend(clear_settled_session_hold(&rows, &SESSION, &HOLDER, (1, [1; 32])).unwrap());
        rows.apply(&effects).unwrap();
        let before = rows
            .session_settle_hold(&SESSION, &HOLDER)
            .unwrap()
            .unwrap();
        let mut after = before.clone();
        after.provisional = Some(token(2, vec![next]));
        after.resolve(&SESSION, Some((2, [2; 32]))).unwrap();
        let effects = replace_session_settle_hold(&rows, Some(&before), after).unwrap();
        assert!(
            effects
                .iter()
                .all(|effect| matches!(effect, Effect::SetSessionSettleHold(_))),
            "a settled head leaves no claim to mark: {effects:?}"
        );
        assert_eq!(rows.session_claim_fate(&TAIL).unwrap(), None);
    }

    #[test]
    fn older_settlement_cannot_regress_a_newer_committed_hold() {
        let mut rows = account();
        rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: SESSION,
            holder: HOLDER,
            committed: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 3,
                blob_b3: [3; 32],
                roots: vec![[3; 16]],
            }),
            provisional: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 2,
                blob_b3: [2; 32],
                roots: vec![[2; 16]],
            }),
        })])
        .unwrap();
        rows.apply(&clear_settled_session_hold(&rows, &SESSION, &HOLDER, (2, [2; 32])).unwrap())
            .unwrap();
        let hold = rows
            .session_settle_hold(&SESSION, &HOLDER)
            .unwrap()
            .unwrap();
        assert_eq!(hold.committed.unwrap().seq, 3);
    }

    #[test]
    fn finalizing_an_existing_root_refuses_a_delete_claimed_child() {
        let mut rows = account();
        let child = [0x66; 16];
        claim(&mut rows, TAIL, 1);
        claim(&mut rows, child, 2);
        settle(&mut rows, &[TAIL], 2, true);
        rows.apply(
            &declare_index(
                &rows,
                IndexRegistration {
                    index_id: TAIL,
                    level: IndexLevel::Leaf,
                    declared_at: 2,
                    declared_by: HOLDER,
                    child_count: 1,
                    set_digest: *blake3::hash(&child).as_bytes(),
                    finalized: false,
                },
                HOLDER,
            )
            .unwrap(),
        )
        .unwrap();
        rows.apply(
            register_index_chunk(
                &rows,
                TAIL,
                &[IndexChild {
                    child_id: child,
                    kind: IndexChildKind::Slab,
                }],
            )
            .unwrap()
            .effects(),
        )
        .unwrap();
        rows.apply(&[
            Effect::UpdateObjectState {
                id: child,
                state: ObjectState::DeletePending,
            },
            Effect::InsertDelete(DeleteRow {
                object_id: child,
                scheduled_at: 2,
                token: DeleteToken {
                    object_id: child,
                    wire_b3: [0x66; 32],
                    account_generation: 1,
                    episode_seq: 1,
                },
            }),
        ])
        .unwrap();
        assert!(
            finalize_index(&rows, TAIL).is_err(),
            "finalization must not extend a root over an executing delete"
        );
        assert!(!rows.session_root_protected(&child).unwrap());
    }

    #[test]
    fn delete_confirmation_rechecks_pending_session_holds() {
        let mut rows = account();
        claim(&mut rows, TAIL, 1);
        let now = EXPIRY + 180_001;
        rows.apply(&sweep_expired_session_claims(&rows, now).unwrap().unwrap())
            .unwrap();
        rows.apply(&claim_delete(&rows, TAIL, now).unwrap())
            .unwrap();
        let token = rows.delete_claim(&TAIL).unwrap().unwrap().token;
        rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
            session_ref: SESSION,
            holder: HOLDER,
            committed: Some(SessionHoldToken {
                candidate_generation: 1,
                seq: 1,
                blob_b3: [1; 32],
                roots: vec![TAIL],
            }),
            provisional: None,
        })])
        .unwrap();
        assert!(
            matches!(confirm_delete(&rows, &token, now), Err(RowsError::Conflict(code)) if code == "session_settle_held"),
            "confirmation must recheck accepted-head holds"
        );
    }

    #[test]
    fn interrupted_registration_is_not_membership_and_retry_is_identical() {
        let mut rows = account();
        let index = [90; 16];
        let children: Vec<_> = (1..=61)
            .map(|n| IndexChild {
                child_id: [n; 16],
                kind: IndexChildKind::Slab,
            })
            .collect();
        let mut hash = blake3::Hasher::new();
        for c in &children {
            hash.update(&c.child_id);
        }
        let declaration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: index,
            level: IndexLevel::Leaf,
            child_count: 61,
            set_digest: *hash.finalize().as_bytes(),
            finalized: false,
        };
        rows.apply(&declare_index(&rows, declaration.clone(), [1; 16]).unwrap())
            .unwrap();
        rows.apply(
            register_index_chunk(&rows, index, &children[..30])
                .unwrap()
                .effects(),
        )
        .unwrap();
        rows.apply(&[Effect::InsertSessionRoot {
            session_ref: SESSION,
            device: HOLDER,
            object_id: index,
        }])
        .unwrap();
        assert!(!rows.session_root_protected(&children[0].child_id).unwrap());
        assert!(finalize_index(&rows, index).is_err());
        assert!(session_settle_heads_needed(&rows, &SESSION, &[index], 2).is_err());
        let mut conflicting = declaration.clone();
        conflicting.child_count -= 1;
        assert!(declare_index(&rows, conflicting, [1; 16]).is_err());
        assert!(declare_index(&rows, declaration.clone(), [1; 16])
            .unwrap()
            .is_empty());
        for chunk in children.chunks(30) {
            rows.apply(register_index_chunk(&rows, index, chunk).unwrap().effects())
                .unwrap();
        }
        for child in &children {
            rows.apply(&[Effect::InsertObject(ObjectRow {
                object_id: child.child_id,
                object_type: crate::envelope::ObjectType::Slab as u8,
                state: ObjectState::Live,
                wire_len: 1,
                wire_b3: [1; 32],
                upload_seq: 0,
                refcount: 0,
                unreferenced_since: None,
                session_provenance: None,
                claim_expiry: None,
            })])
            .unwrap();
        }
        rows.apply(finalize_index(&rows, index).unwrap().effects())
            .unwrap();
        assert!(rows.session_root_protected(&children[60].child_id).unwrap());
        assert!(declare_index(&rows, declaration, [1; 16])
            .unwrap()
            .is_empty());
        assert!(finalize_index(&rows, index).unwrap().effects().is_empty());
        assert!(register_index_chunk(
            &rows,
            index,
            &[IndexChild {
                child_id: [99; 16],
                kind: IndexChildKind::Slab
            }]
        )
        .is_err());
        let super_id = [91; 16];
        let leaf = [92; 16];
        let declaration = IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: super_id,
            level: IndexLevel::Super,
            child_count: 1,
            set_digest: *blake3::hash(&leaf).as_bytes(),
            finalized: false,
        };
        rows.apply(&declare_index(&rows, declaration, [1; 16]).unwrap())
            .unwrap();
        rows.apply(
            register_index_chunk(
                &rows,
                super_id,
                &[IndexChild {
                    child_id: leaf,
                    kind: IndexChildKind::LeafIndex,
                }],
            )
            .unwrap()
            .effects(),
        )
        .unwrap();
        assert!(finalize_index(&rows, super_id).is_err());
        register(&mut rows, leaf, IndexLevel::Leaf, vec![]);
        rows.apply(finalize_index(&rows, super_id).unwrap().effects())
            .unwrap();
    }

    #[test]
    fn finalized_index_children_settle_without_roots_and_survive_claim_sweep() {
        for nested in [false, true] {
            let mut rows = account();
            let leaf = [70; 16];
            let super_id = [71; 16];
            let archive = [72; 16];
            claim(&mut rows, TAIL, 1);
            claim(&mut rows, archive, 2);
            claim(&mut rows, leaf, 3);
            register(
                &mut rows,
                leaf,
                IndexLevel::Leaf,
                vec![
                    IndexChild {
                        child_id: TAIL,
                        kind: IndexChildKind::Slab,
                    },
                    IndexChild {
                        child_id: archive,
                        kind: IndexChildKind::HeaderArchive,
                    },
                ],
            );
            let root = if nested {
                claim(&mut rows, super_id, 4);
                register(
                    &mut rows,
                    super_id,
                    IndexLevel::Super,
                    vec![IndexChild {
                        child_id: leaf,
                        kind: IndexChildKind::LeafIndex,
                    }],
                );
                super_id
            } else {
                leaf
            };
            let unverified = settle(&mut rows, &[root], 2, false);
            assert!(unverified
                .refused
                .iter()
                .any(|r| r.object_id == TAIL && r.code == "upload_unverified"));
            assert_eq!(
                rows.object(&TAIL).unwrap().unwrap().state,
                ObjectState::Claimed
            );
            let report = settle(&mut rows, &[root], 2, true);
            assert!(report.settled.contains(&TAIL));
            assert!(report.settled.contains(&archive));
            assert_eq!(
                rows.session_roots(&SESSION, &HOLDER)
                    .unwrap()
                    .unwrap()
                    .roots,
                vec![root]
            );
            for child in [TAIL, archive, leaf] {
                let object = rows.object(&child).unwrap().unwrap();
                assert_eq!(object.state, ObjectState::Live);
                assert_eq!(object.unreferenced_since, Some(2));
                assert!(rows.session_root_protected(&child).unwrap());
            }
            assert!(rows
                .expired_session_claims(EXPIRY + 1)
                .unwrap()
                .rows
                .is_empty());
        }
    }

    #[test]
    fn reclamation_checks_leaf_and_super_membership_at_claim_and_confirmation() {
        for nested in [false, true] {
            let mut rows = account();
            let leaf = [80; 16];
            let super_id = [81; 16];
            claim(&mut rows, TAIL, 1);
            settle(&mut rows, &[TAIL], 2, true);
            rows.apply(&[Effect::RemoveSessionRoot {
                session_ref: SESSION,
                device: HOLDER,
                object_id: TAIL,
            }])
            .unwrap();
            register(
                &mut rows,
                leaf,
                IndexLevel::Leaf,
                vec![IndexChild {
                    child_id: TAIL,
                    kind: IndexChildKind::Slab,
                }],
            );
            let root = if nested {
                register(
                    &mut rows,
                    super_id,
                    IndexLevel::Super,
                    vec![IndexChild {
                        child_id: leaf,
                        kind: IndexChildKind::LeafIndex,
                    }],
                );
                super_id
            } else {
                leaf
            };
            let now = crate::cloud::reclamation::RECLAMATION_GRACE_MS + EXPIRY + 200_000;
            rows.apply(&claim_delete(&rows, TAIL, now).unwrap())
                .unwrap();
            let token = rows.delete_claim(&TAIL).unwrap().unwrap().token;
            rows.apply(&[Effect::InsertSessionRoot {
                session_ref: SESSION,
                device: HOLDER,
                object_id: root,
            }])
            .unwrap();
            assert!(confirm_delete(&rows, &token, now).is_err());
            rows.apply(&[
                Effect::RemoveDelete(TAIL),
                Effect::UpdateObjectState {
                    id: TAIL,
                    state: ObjectState::Live,
                },
            ])
            .unwrap();
            assert!(claim_delete(&rows, TAIL, now).is_err());
            if nested {
                assert!(rows.session_root_protected(&leaf).unwrap());
            }
            rows.apply(&[Effect::RemoveSessionRoot {
                session_ref: SESSION,
                device: HOLDER,
                object_id: root,
            }])
            .unwrap();
            rows.apply(&claim_delete(&rows, TAIL, now).unwrap())
                .unwrap();
            let token = rows.delete_claim(&TAIL).unwrap().unwrap().token;
            assert!(confirm_delete(&rows, &token, now).is_ok());
        }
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
        assert_eq!(
            rows.session_claim_fate(&TAIL).unwrap(),
            Some(SessionClaimFate::HeadNamed),
            "a claim the settled head named is never abandoned"
        );
        assert_eq!(
            claim_delete(&rows, TAIL, EXPIRY + 200_000),
            Err(RowsError::Conflict("delete_grace_not_elapsed".into()))
        );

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
        // Settlement must not mutate another owner's row, even if a legacy delivery names it.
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
        let full: Vec<Effect> = (0..MAX_SETTLEMENT_ROOTS as u64)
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
            MAX_SETTLEMENT_ROOTS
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
mod index_codec_tests {
    use super::*;
    #[test]
    fn binary_index_codec_round_trip_and_caps() {
        let declaration = SignedIndexDeclaration {
            registration: IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id: [9; 16],
                level: IndexLevel::Super,
                child_count: 448,
                set_digest: [3; 32],
                finalized: false,
            },
            signer_pubkey: [7; 32],
            signature: [8; 64],
        };
        let wire = declaration.encode();
        assert_eq!(wire.len(), 137);
        assert_eq!(&wire[1..9], &448u64.to_le_bytes());
        assert_eq!(
            SignedIndexDeclaration::decode([9; 16], &wire).unwrap(),
            declaration
        );
        assert!(SignedIndexDeclaration::decode([9; 16], &[0; 257]).is_err());
        let children: Vec<_> = (0..30)
            .map(|n| IndexChild {
                child_id: [n; 16],
                kind: match n % 3 {
                    0 => IndexChildKind::Slab,
                    1 => IndexChildKind::HeaderArchive,
                    _ => IndexChildKind::LeafIndex,
                },
            })
            .collect();
        let wire = encode_index_chunk(&children).unwrap();
        assert_eq!(wire.len(), 510);
        assert_eq!(decode_index_chunk(&wire).unwrap(), children);
        assert!(decode_index_chunk(&[0; 511]).is_err());
        assert!(decode_index_chunk(&[0; 16]).is_err());
        let mut invalid = vec![0; 17];
        invalid[16] = 3;
        assert!(decode_index_chunk(&invalid).is_err());
        decode_index_finalize(&encode_index_finalize()).unwrap();
        assert!(decode_index_finalize(&[0]).is_err());
    }
}

#[cfg(test)]
mod session_claim_wire_tests {
    use super::*;
    #[test]
    fn maximum_session_claim_wire_is_within_512_bytes_and_round_trips() {
        let wire = SessionClaimWire {
            object_id: [255; 16],
            object_type: u8::MAX,
            wire_len: u64::MAX,
            wire_b3: [255; 32],
            session_provenance: SessionClaimProvenanceWire {
                session_ref: [255; 16],
                claim_seq: u64::MAX,
                first_seq: u64::MAX,
                last_seq: u64::MAX,
                account_generation: u64::MAX,
                key_epoch: u64::MAX,
            },
            claim_expiry: u64::MAX,
        };
        let bytes = serde_json::to_vec(&wire).unwrap();
        assert!(bytes.len() <= 512, "claim entry has {} bytes", bytes.len());
        let decoded: SessionClaimWire = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, wire);
        let row = ObjectRow::from(decoded.clone());
        assert_eq!(SessionClaimWire::try_from(row).unwrap(), decoded);
        let mut old = serde_json::to_value(&wire).unwrap();
        old["object_id"] = serde_json::json!(([255; 16]));
        assert!(serde_json::from_value::<SessionClaimWire>(old).is_err());
    }
}

fn is_publication_task(kind: TaskKind) -> bool {
    matches!(
        kind,
        TaskKind::HeadCas | TaskKind::ExpirySweep | TaskKind::PublicationMaterialize
    )
}
fn publication_task_key(kind: TaskKind, cursor: Option<&str>) -> R<String> {
    if !is_publication_task(kind) {
        return Ok(String::new());
    }
    let cursor = cursor
        .ok_or_else(|| RowsError::InvalidInput("publication task has no publication".into()))?;
    let key = match kind {
        TaskKind::HeadCas | TaskKind::ExpirySweep => cursor.split_once('|').map(|(key, _)| key),
        TaskKind::PublicationMaterialize => {
            Some(cursor.split_once(':').map_or(cursor, |(key, _)| key))
        }
        _ => unreachable!(),
    }
    .ok_or_else(|| RowsError::InvalidInput("publication task cursor is invalid".into()))?;
    decode_object_cursor(key)?;
    Ok(key.to_ascii_lowercase())
}
#[test]
fn refusal_requires_an_occupied_head_before_releasing_provisional() {
    let mut rows = MemRows::new();
    let session = [1; 16];
    let holder = [2; 16];
    let candidate = (1, [3; 32]);
    rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
        session_ref: session,
        holder,
        committed: None,
        provisional: Some(SessionHoldToken {
            candidate_generation: 1,
            seq: 1,
            blob_b3: [3; 32],
            roots: vec![[4; 16]],
        }),
    })])
    .unwrap();
    for head in [None, Some((0, [0; 32]))] {
        assert!(
            clear_refused_session_hold(&rows, &session, &holder, candidate, head, false)
                .unwrap()
                .is_empty(),
            "a lower or missing head must retain the provisional"
        );
    }
    let effects =
        clear_refused_session_hold(&rows, &session, &holder, candidate, Some(candidate), false)
            .unwrap();
    rows.apply(&effects).unwrap();
    let hold = rows
        .session_settle_hold(&session, &holder)
        .unwrap()
        .unwrap();
    assert!(hold.provisional.is_none());
    assert_eq!(hold.committed.unwrap().blob_b3, candidate.1);
    rows.apply(&[Effect::SetSessionSettleHold(SessionSettleHold {
        session_ref: session,
        holder,
        committed: None,
        provisional: Some(SessionHoldToken {
            candidate_generation: 1,
            seq: 1,
            blob_b3: [3; 32],
            roots: vec![[4; 16]],
        }),
    })])
    .unwrap();
    let effects = clear_refused_session_hold(
        &rows,
        &session,
        &holder,
        candidate,
        Some((1, [5; 32])),
        false,
    )
    .unwrap();
    rows.apply(&effects).unwrap();
    assert!(rows
        .session_settle_hold(&session, &holder)
        .unwrap()
        .unwrap()
        .provisional
        .is_none());
}
