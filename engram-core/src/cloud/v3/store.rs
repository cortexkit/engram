//! Read snapshots and atomic effects for the v3 decision layer. Implementations
//! must load and apply a decision in one transaction, without an intervening await.

use super::journal_wire::TailView;
use super::{closure::Index, refusal::Refusal, session::Head, Digest, Id};
use crate::client_ops::PublishClaim;
use std::collections::{BTreeMap, BTreeSet};

pub type Result<T> = std::result::Result<T, Refusal>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Domain {
    Publish,
    Session,
    Journal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeqKey {
    BatchSeq(u64),
    ClientKey(Id),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BatchKey {
    pub domain: Domain,
    pub owner: Id,
    pub seq_key: SeqKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    Pending,
    Named,
    Refunded,
    Kept,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchState {
    Open,
    Committed,
    Resolving,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    pub key: BatchKey,
    pub batch_id: Id,
    pub device: Id,
    pub expires_at: u64,
    pub claims: Vec<PublishClaim>,
    pub settlements: Vec<Settlement>,
    pub state: BatchState,
    pub named_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GenerationKey {
    pub device: Id,
    pub rank: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationState {
    Retained,
    Quarantined(u64),
    Retired,
    Removing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    pub key: GenerationKey,
    pub state: GenerationState,
    pub manifest: Id,
    pub full: Vec<Id>,
    pub generation_section: Vec<Id>,
    pub sections: BTreeMap<Id, Vec<Id>>,
    pub floors: BTreeSet<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationFloorOwner {
    pub key: GenerationKey,
    pub state: GenerationState,
    pub manifest: Id,
    pub floors: BTreeSet<Id>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationState {
    Open,
    Committed,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub pub_id: Id,
    pub device: Id,
    pub expires_at: u64,
    pub unspent: u64,
    pub sources: Vec<GenerationKey>,
    pub state: ReservationState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub term: u64,
    pub instance: Id,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Writer {
    pub device: Id,
    pub term: u64,
    pub instance: Id,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Container {
    pub session_ref: Id,
    pub holder_device: Id,
    pub holder_term: u64,
    pub released: bool,
    pub bind_gen: u64,
    pub head: Head,
    pub set: Vec<Id>,
    pub set_version: u32,
    pub closure_digest: Digest,
    pub handoff_to: Option<Id>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatTail {
    pub view: TailView,
    /// Only this binding must acknowledge that it read the named object.
    pub unread_bind_gen: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub pin_id: Id,
    pub generation: GenerationKey,
    pub expires_at: u64,
    /// Materialized at admission, so moving a floor cannot change a live pin.
    pub scope: Vec<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinEvent {
    pub seq: u64,
    pub scope: Vec<Id>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
pub struct Registers {
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub wrapper_bytes: u64,
    pub unspent_allotment: u64,
    pub claimed_bytes: u64,
    pub claimed_objects: u64,
    pub pending_claim_bytes: u64,
    pub pending_claim_objects: u64,
    pub abandoned_kept_bytes: u64,
    pub abandoned_kept_objects: u64,
    pub deleting_bytes: u64,
    pub deleting_objects: u64,
    pub uploaded_bytes: u64,
    pub event_seq: u64,
    pub watermark: u64,
    pub halted: bool,
}

impl Registers {
    pub fn live_bytes(&self) -> Result<u64> {
        self.used_bytes
            .checked_sub(self.wrapper_bytes)
            .and_then(|n| n.checked_sub(self.unspent_allotment))
            .and_then(|n| n.checked_sub(self.pending_claim_bytes))
            .and_then(|n| n.checked_sub(self.abandoned_kept_bytes))
            .and_then(|n| n.checked_sub(self.deleting_bytes))
            .ok_or(Refusal::SetCorrupt)
    }

    pub fn live_objects(&self) -> Result<u64> {
        self.claimed_objects
            .checked_sub(self.pending_claim_objects)
            .and_then(|n| n.checked_sub(self.abandoned_kept_objects))
            .and_then(|n| n.checked_sub(self.deleting_objects))
            .ok_or(Refusal::SetCorrupt)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub id: Id,
    pub wire_len: u64,
    pub uploaded_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub object: Object,
    pub first_seen: u64,
    pub uncharged: bool,
    pub abandoned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteState {
    Claimed,
    IntentWritten,
    Deleted,
}

/// A deletion batch. `Deleted` with `deleted_at: None` records an absence the
/// sweep observed with a HEAD: nothing was deleted, so the batch names no R2
/// incarnation and no later listing of the id can match it. A batch created
/// with `decremented: true` while not yet `Deleted` repeats an R2 delete whose
/// quota was already released by an earlier batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deletion {
    pub batch_id: Id,
    pub members: Vec<Candidate>,
    pub state: DeleteState,
    pub decremented: bool,
    pub deleted_at: Option<u64>,
}

impl Deletion {
    /// The R2 upload time of the object this batch deleted or will delete, as
    /// recorded from an R2 listing. `None` for a recorded absence.
    pub fn incarnation(&self, member: &Candidate) -> Option<u64> {
        (self.state != DeleteState::Deleted || self.deleted_at.is_some())
            .then_some(member.object.uploaded_at)
    }
}

/// Deletion history for one id, taken from the lowest batch id naming it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletionFact {
    pub batch_id: Id,
    pub state: DeleteState,
    /// See `Deletion::incarnation`.
    pub incarnation: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub at: u64,
    pub seq: u64,
    pub ids: Vec<Id>,
}

/// Candidates decided per cleanup range; readers may add one bounded lookahead.
pub const CLEANUP_WINDOW: usize = 32_768;
pub type DeletionFacts = BTreeMap<Id, DeletionFact>;

/// Open or resolving claim batches one publication may hold: exactly enough
/// full batches to upload every object of the largest generation.
pub const OPEN_CLAIM_RESERVATION_CAP: usize =
    crate::client_ops::PUBLICATION_OBJECT_CAP.div_ceil(crate::client_ops::CLAIM_BATCH_OBJECT_CAP);
/// Open or resolving claim batches of all publications, sessions and journals.
pub const OPEN_CLAIM_ACCOUNT_CAP: usize = 64;

pub(super) fn check_open_claim_capacity(key: BatchKey, active: &BTreeSet<BatchKey>) -> Result<()> {
    if active.len() >= OPEN_CLAIM_ACCOUNT_CAP
        || (key.domain == Domain::Publish
            && active
                .iter()
                .filter(|batch| batch.domain == Domain::Publish && batch.owner == key.owner)
                .take(OPEN_CLAIM_RESERVATION_CAP)
                .count()
                == OPEN_CLAIM_RESERVATION_CAP)
    {
        return Err(Refusal::TooManyOpenClaims);
    }
    Ok(())
}

pub trait Store {
    fn registers(&self) -> Result<Registers>;
    fn reservation(&self, id: Id) -> Result<Option<Reservation>>;
    /// Open and Resolving batches consume capacity until their claims settle.
    fn open_batches(&self) -> Result<BTreeSet<BatchKey>>;
    fn batch(&self, key: BatchKey) -> Result<Option<Batch>>;
    /// Shared immutable batch facts let one decision validate many receipts
    /// without repeatedly loading or copying the same claim list.
    fn batch_snapshot(&self, key: BatchKey) -> Result<Option<std::sync::Arc<Batch>>> {
        self.batch(key).map(|batch| batch.map(std::sync::Arc::new))
    }
    fn owner_batches(&self, domain: Domain, owner: Id) -> Result<Vec<Batch>>;
    fn event_batches(&self) -> Result<Vec<Batch>>;
    /// Keyed retention metadata, without reading closure or floor data.
    fn generation_state(&self, key: GenerationKey) -> Result<Option<GenerationState>>;
    fn generation(&self, key: GenerationKey) -> Result<Option<Generation>>;
    /// Commit checks a source's closure and state, not its mutable floors.
    fn generation_for_commit(&self, key: GenerationKey) -> Result<Option<Generation>> {
        self.generation(key).map(|generation| {
            generation.map(|mut generation| {
                generation.floors.clear();
                generation
            })
        })
    }
    /// Active floors (including non-overlapping entries) of the generations on
    /// `device` that own at least one entry in `entries`. Does not load closures.
    fn generation_floor_owners(
        &self,
        device: Id,
        entries: &BTreeSet<Id>,
    ) -> Result<Vec<GenerationFloorOwner>>;
    /// Active owners of the named entries only, grouped by generation.
    fn commit_floor_owners(
        &self,
        device: Id,
        entries: &BTreeSet<Id>,
    ) -> Result<BTreeMap<GenerationKey, BTreeSet<Id>>>;
    fn generations(&self) -> Result<Vec<Generation>>;
    fn head(&self, device: Id) -> Result<Option<Id>>;
    fn lease(&self, device: Id) -> Result<Option<Lease>>;
    fn container(&self, id: Id) -> Result<Option<Container>>;
    /// Append needs binding metadata and the head, not the protected set.
    fn journal_container(&self, id: Id) -> Result<Option<Container>> {
        self.container(id)
    }
    fn set_aside(&self, _session: Id) -> Result<Option<Container>> {
        Ok(None)
    }
    fn has_set_aside(&self, session: Id) -> Result<bool> {
        Ok(self.set_aside(session)?.is_some())
    }
    fn containers(&self) -> Result<Vec<Container>>;
    fn chat_tail(&self, session: Id) -> Result<Option<ChatTail>>;
    /// Sorted unique ids including set-aside copies and tails without a matching container.
    fn tail_objects(&self) -> Result<Vec<Id>>;
    fn index(&self, id: Id) -> Result<Option<Index>>;
    /// Announces ids that this decision is about to pass to `index`, so a
    /// store that pays for every lookup can answer them together. It changes
    /// no answer: `index` still reports every index that exists, finished or
    /// not.
    fn prefetch_indexes(&self, _ids: &[Id]) -> Result<()> {
        Ok(())
    }
    fn pins(&self) -> Result<Vec<Pin>>;
    fn pin_events(&self) -> Result<Vec<PinEvent>>;
    fn uncharged(&self, id: Id) -> Result<bool>;
    fn deletions(&self) -> Result<Vec<Deletion>>;
    fn deletion(&self, id: Id) -> Result<Option<Deletion>> {
        Ok(self.deletions()?.into_iter().find(|d| d.batch_id == id))
    }
    fn deletion_page(&self, after: Option<Id>, deleted: bool) -> Result<Option<Deletion>> {
        Ok(self
            .deletions()?
            .into_iter()
            .filter(|d| {
                (d.state == DeleteState::Deleted) == deleted
                    && after.is_none_or(|id| d.batch_id > id)
            })
            .min_by_key(|d| d.batch_id))
    }
    /// The first batch by id wins, matching the historical collection lookup.
    fn deletion_facts(&self, ids: &[Id]) -> Result<DeletionFacts> {
        let mut out = BTreeMap::new();
        let mut deletions = self.deletions()?;
        deletions.sort_by_key(|d| d.batch_id);
        for d in deletions {
            for c in &d.members {
                if ids.binary_search(&c.object.id).is_ok() {
                    out.entry(c.object.id).or_insert(DeletionFact {
                        batch_id: d.batch_id,
                        state: d.state,
                        incarnation: d.incarnation(c),
                    });
                }
            }
        }
        Ok(out)
    }
    fn active_deletion(&self, id: Id) -> Result<bool> {
        Ok(self.deletions()?.iter().any(|d| {
            d.state != DeleteState::Deleted && d.members.iter().any(|m| m.object.id == id)
        }))
    }
    fn candidates(&self) -> Result<Vec<Candidate>>;
    fn scan_candidates(&self) -> Result<Vec<Candidate>>;
    fn candidate_page(&self, after: Option<Id>, limit: usize) -> Result<Vec<Candidate>> {
        let mut candidates = self.candidates()?;
        candidates.sort_by_key(|c| c.object.id);
        Ok(candidates
            .into_iter()
            .filter(|c| after.is_none_or(|id| c.object.id > id))
            .take(limit)
            .collect())
    }
    fn candidates_for(&self, ids: &[Id]) -> Result<Vec<Candidate>> {
        Ok(self
            .candidates()?
            .into_iter()
            .filter(|c| ids.binary_search(&c.object.id).is_ok())
            .collect())
    }
    fn scanned_for(&self, ids: &[Id]) -> Result<BTreeSet<Id>> {
        Ok(self
            .scan_candidates()?
            .into_iter()
            .map(|c| c.object.id)
            .filter(|id| ids.binary_search(id).is_ok())
            .collect())
    }
    fn mark(&self) -> Result<Option<Mark>>;
    /// Return only requested memberships; an empty request reads epoch metadata.
    fn mark_for(&self, ids: &[Id]) -> Result<Option<Mark>> {
        Ok(self.mark()?.map(|mut mark| {
            mark.ids.retain(|id| ids.binary_search(id).is_ok());
            mark
        }))
    }
    fn visit_live(
        &self,
        now: u64,
        emit: &mut dyn FnMut(super::decide::ContributorKind, Id) -> Result<()>,
    ) -> Result<()>
    where
        Self: Sized,
    {
        for contributor in super::decide::live_contributors(self, now)? {
            for id in contributor.ids {
                emit(contributor.kind, id)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    Registers(Registers),
    Reservation(Reservation),
    /// The row writes and directory replacement are inseparable, including when
    /// a batch leaves Open/Resolving or is removed after a completed scan.
    Batches {
        put: Vec<Batch>,
        remove: Vec<BatchKey>,
        open: BTreeSet<BatchKey>,
    },
    /// Uploads newly named by this commit. Usage is recorded with the batch
    /// settlements, never when the decision runs as a preflight.
    NamedUploads {
        count: u64,
        at: u64,
    },
    Generation(Generation),
    /// Displace these entries without changing the generation's closure or metadata.
    RemoveGenerationFloors {
        key: GenerationKey,
        entries: BTreeSet<Id>,
    },
    Head(Id, Id),
    Container(Container),
    ChatTail(Id, ChatTail),
    /// Delete a container with its protected set and the index sets that only
    /// its head reached. The objects they named stay in R2 and stay charged
    /// until a sweep finds them unreferenced.
    RemoveContainer {
        session_ref: Id,
        set_version: u32,
        indexes: Vec<Id>,
    },
    Index(Id, Index),
    Pin(Pin),
    PinEvent(PinEvent),
    PrunePinEvents(u64),
    Uncharged(Id, u64),
    RemoveUncharged(Id),
    Candidate(Candidate),
    ScanCandidate(Candidate),
    CompleteCandidates,
    RemoveCandidate(Id),
    Deletion(Deletion),
    RemoveDeletion(Id),
    Mark(Mark),
    MarkReset,
    /// Storage adapters can install the existing serialized mark a chunk at a
    /// time inside one transaction, without retaining its complete membership.
    MarkChunk {
        seq: u64,
        chunk: u32,
        bytes: Vec<u8>,
    },
    MarkStored {
        at: u64,
        seq: u64,
        chunks: u32,
        len: u64,
        digest: [u8; 32],
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemStore {
    pub registers: Registers,
    pub reservations: BTreeMap<Id, Reservation>,
    pub batches: BTreeMap<BatchKey, Batch>,
    pub open_batches: BTreeSet<BatchKey>,
    pub generations: BTreeMap<GenerationKey, Generation>,
    pub heads: BTreeMap<Id, Id>,
    pub leases: BTreeMap<Id, Lease>,
    pub containers: BTreeMap<Id, Container>,
    pub set_asides: BTreeMap<Id, Container>,
    pub chat_tails: BTreeMap<Id, ChatTail>,
    pub set_aside_tails: BTreeMap<Id, ChatTail>,
    pub indexes: BTreeMap<Id, Index>,
    pub pins: BTreeMap<Id, Pin>,
    pub pin_events: Vec<PinEvent>,
    pub uncharged: BTreeSet<Id>,
    pub candidates: BTreeMap<Id, Candidate>,
    pub scan_candidates: BTreeMap<Id, Candidate>,
    pub deletions: BTreeMap<Id, Deletion>,
    pub mark: Option<Mark>,
}

impl MemStore {
    pub fn apply(&mut self, effects: &[Effect]) -> Result<()> {
        let mut next = self.clone();
        for effect in effects {
            match effect.clone() {
                Effect::Registers(r) => next.registers = r,
                Effect::Reservation(r) => {
                    next.reservations.insert(r.pub_id, r);
                }
                Effect::Batches { put, remove, open } => {
                    for b in put {
                        next.batches.insert(b.key, b);
                    }
                    for key in remove {
                        next.batches.remove(&key);
                    }
                    next.open_batches = open;
                }
                Effect::NamedUploads { .. } => {}
                Effect::Generation(g) => {
                    next.generations.insert(g.key, g);
                }
                Effect::RemoveGenerationFloors { key, entries } => {
                    let g = next.generations.get_mut(&key).ok_or(Refusal::SetCorrupt)?;
                    for entry in entries {
                        if !g.floors.remove(&entry) {
                            return Err(Refusal::SetCorrupt);
                        }
                    }
                }
                Effect::Head(d, id) => {
                    next.heads.insert(d, id);
                }
                Effect::Container(c) => {
                    next.containers.insert(c.session_ref, c);
                }
                Effect::ChatTail(session, tail) => {
                    next.chat_tails.insert(session, tail);
                }
                Effect::RemoveContainer {
                    session_ref,
                    indexes,
                    ..
                } => {
                    next.containers.remove(&session_ref);
                    next.chat_tails.remove(&session_ref);
                    for id in indexes {
                        next.indexes.remove(&id);
                    }
                }
                Effect::Index(id, i) => {
                    next.indexes.insert(id, i);
                }
                Effect::Pin(p) => {
                    next.pins.insert(p.pin_id, p);
                }
                Effect::PinEvent(e) => next.pin_events.push(e),
                Effect::PrunePinEvents(seq) => next.pin_events.retain(|e| e.seq > seq),
                Effect::Uncharged(id, _) => {
                    next.uncharged.insert(id);
                }
                Effect::RemoveUncharged(id) => {
                    next.uncharged.remove(&id);
                }
                Effect::Candidate(c) => {
                    next.candidates.insert(c.object.id, c);
                }
                Effect::ScanCandidate(c) => {
                    next.scan_candidates.insert(c.object.id, c);
                }
                Effect::CompleteCandidates => {
                    next.candidates.retain(|_, c| c.abandoned);
                    next.candidates.append(&mut next.scan_candidates);
                }
                Effect::RemoveCandidate(id) => {
                    next.candidates.remove(&id);
                }
                Effect::Deletion(d) => {
                    next.deletions.insert(d.batch_id, d);
                }
                Effect::RemoveDeletion(id) => {
                    next.deletions.remove(&id);
                }
                Effect::Mark(m) => {
                    next.mark = Some(m);
                    next.scan_candidates.clear();
                }
                Effect::MarkReset | Effect::MarkChunk { .. } | Effect::MarkStored { .. } => {
                    return Err(Refusal::SetCorrupt)
                }
            }
        }
        let directory = next
            .batches
            .values()
            .filter(|b| matches!(b.state, BatchState::Open | BatchState::Resolving))
            .map(|b| b.key)
            .collect();
        if next.open_batches != directory {
            return Err(Refusal::SetCorrupt);
        }
        *self = next;
        Ok(())
    }
}

impl Store for MemStore {
    fn registers(&self) -> Result<Registers> {
        Ok(self.registers.clone())
    }
    fn reservation(&self, id: Id) -> Result<Option<Reservation>> {
        Ok(self.reservations.get(&id).cloned())
    }
    fn open_batches(&self) -> Result<BTreeSet<BatchKey>> {
        Ok(self.open_batches.clone())
    }
    fn batch(&self, key: BatchKey) -> Result<Option<Batch>> {
        Ok(self.batches.get(&key).cloned())
    }
    fn owner_batches(&self, domain: Domain, owner: Id) -> Result<Vec<Batch>> {
        let start = BatchKey {
            domain,
            owner,
            seq_key: SeqKey::BatchSeq(0),
        };
        Ok(self
            .batches
            .range(start..)
            .take_while(|(k, _)| k.domain == domain && k.owner == owner)
            .map(|(_, b)| b.clone())
            .collect())
    }
    fn event_batches(&self) -> Result<Vec<Batch>> {
        Ok(self.batches.values().cloned().collect())
    }
    fn generation_state(&self, key: GenerationKey) -> Result<Option<GenerationState>> {
        Ok(self.generations.get(&key).map(|g| g.state))
    }
    fn generation(&self, key: GenerationKey) -> Result<Option<Generation>> {
        Ok(self.generations.get(&key).cloned())
    }
    fn generation_floor_owners(
        &self,
        device: Id,
        entries: &BTreeSet<Id>,
    ) -> Result<Vec<GenerationFloorOwner>> {
        if entries.is_empty() {
            return Ok(vec![]);
        }
        Ok(self
            .generations
            .range(
                GenerationKey { device, rank: 0 }..=GenerationKey {
                    device,
                    rank: u64::MAX,
                },
            )
            .map(|(_, g)| g)
            .filter(|g| !g.floors.is_disjoint(entries))
            .map(|g| GenerationFloorOwner {
                key: g.key,
                state: g.state,
                manifest: g.manifest,
                floors: g.floors.clone(),
            })
            .collect())
    }
    fn commit_floor_owners(
        &self,
        device: Id,
        entries: &BTreeSet<Id>,
    ) -> Result<BTreeMap<GenerationKey, BTreeSet<Id>>> {
        if entries.is_empty() {
            return Ok(BTreeMap::new());
        }
        Ok(self
            .generations
            .range(
                GenerationKey { device, rank: 0 }..=GenerationKey {
                    device,
                    rank: u64::MAX,
                },
            )
            .filter_map(|(key, generation)| {
                let owned: BTreeSet<_> = entries
                    .iter()
                    .copied()
                    .filter(|entry| generation.floors.contains(entry))
                    .collect();
                (!owned.is_empty()).then_some((*key, owned))
            })
            .collect())
    }
    fn generations(&self) -> Result<Vec<Generation>> {
        Ok(self.generations.values().cloned().collect())
    }
    fn head(&self, device: Id) -> Result<Option<Id>> {
        Ok(self.heads.get(&device).copied())
    }
    fn lease(&self, device: Id) -> Result<Option<Lease>> {
        Ok(self.leases.get(&device).cloned())
    }
    fn container(&self, id: Id) -> Result<Option<Container>> {
        Ok(self.containers.get(&id).cloned())
    }
    fn set_aside(&self, session: Id) -> Result<Option<Container>> {
        Ok(self.set_asides.get(&session).cloned())
    }
    fn containers(&self) -> Result<Vec<Container>> {
        Ok(self
            .containers
            .values()
            .chain(self.set_asides.values())
            .cloned()
            .collect())
    }
    fn chat_tail(&self, session: Id) -> Result<Option<ChatTail>> {
        Ok(self.chat_tails.get(&session).copied())
    }
    fn tail_objects(&self) -> Result<Vec<Id>> {
        Ok(self
            .chat_tails
            .values()
            .chain(self.set_aside_tails.values())
            .filter_map(|tail| tail.view.object_id())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect())
    }
    fn index(&self, id: Id) -> Result<Option<Index>> {
        Ok(self.indexes.get(&id).cloned())
    }
    fn pins(&self) -> Result<Vec<Pin>> {
        Ok(self.pins.values().cloned().collect())
    }
    fn pin_events(&self) -> Result<Vec<PinEvent>> {
        Ok(self.pin_events.clone())
    }
    fn uncharged(&self, id: Id) -> Result<bool> {
        Ok(self.uncharged.contains(&id))
    }
    fn deletions(&self) -> Result<Vec<Deletion>> {
        Ok(self.deletions.values().cloned().collect())
    }
    fn candidates(&self) -> Result<Vec<Candidate>> {
        Ok(self.candidates.values().cloned().collect())
    }
    fn scan_candidates(&self) -> Result<Vec<Candidate>> {
        Ok(self.scan_candidates.values().cloned().collect())
    }
    fn mark(&self) -> Result<Option<Mark>> {
        Ok(self.mark.clone())
    }
}
