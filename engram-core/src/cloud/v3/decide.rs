//! Pure admissions and reclamation decisions. Returned effects are one atomic
//! transaction; R2 observations and server time are explicit inputs, never IO.

use super::{
    claim::{self, ReceiptKeys},
    closure::{self, Index, IndexKind},
    idset,
    publish_wire::{MAX_CLOSURE, MAX_SOURCES},
    refusal::Refusal,
    session::Head,
    store::*,
    Digest, Id,
};
use crate::client_ops::{PublishClaim, CLAIM_BATCH_OBJECT_CAP};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_RESERVATION_MS: u64 = 48 * 60 * 60 * 1000;
pub const MAX_EDGE_UPLOAD_MS: u64 = 180_000;
pub const QUARANTINE_GRACE_MS: u64 = 2 * 24 * 60 * 60 * 1000;
pub const SIGHTING_GRACE_MS: u64 = MAX_RESERVATION_MS + MAX_EDGE_UPLOAD_MS + 5 * 60 * 1000;
pub const SESSION_CLAIM_TTL_MS: u64 = 15 * 60 * 1000;
pub const REPLACEMENT_IDLE_MS: u64 = 14 * 24 * 60 * 60 * 1000;

/// The first millisecond when quarantine no longer protects the full generation.
pub fn quarantine_deadline(quarantined_at: u64) -> u64 {
    quarantined_at.saturating_add(QUARANTINE_GRACE_MS)
}

pub fn quarantine_ended(quarantined_at: u64, now: u64) -> bool {
    now >= quarantine_deadline(quarantined_at)
}

/// Leave time for the longest claim receipt and edge upload to end between
/// sightings, as a backstop against references the mark did not account for. A
/// reservation can be extended past this. Its objects don't depend on the time:
/// every mark and every deletion claim reads the open claim batches.
pub fn sighting_grace_passed(first_seen: u64, now: u64) -> Result<bool> {
    Ok(add(first_seen, SIGHTING_GRACE_MS)? <= now)
}

#[derive(Clone, Copy)]
pub struct Receipts<'a> {
    pub account: Id,
    pub keys: &'a ReceiptKeys,
}

fn invalid<T>() -> Result<T> {
    Err(Refusal::InvalidInput)
}
fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Refusal::InvalidInput)
}
fn sub(a: u64, b: u64) -> Result<u64> {
    a.checked_sub(b).ok_or(Refusal::SetCorrupt)
}
fn ids_valid(ids: &[Id]) -> Result<()> {
    if idset::sorted(ids) {
        Ok(())
    } else {
        Err(Refusal::SetCorrupt)
    }
}
fn union(streams: impl IntoIterator<Item = Vec<Id>>) -> Result<Vec<Id>> {
    let mut ids = BTreeSet::new();
    for stream in streams {
        ids_valid(&stream)?;
        ids.extend(stream);
    }
    Ok(ids.into_iter().collect())
}
fn charge(r: &mut Registers, bytes: u64) -> Result<()> {
    r.used_bytes = add(r.used_bytes, bytes)?;
    if r.used_bytes > crate::cloud::rows::effective_quota(r.quota_bytes) {
        return Err(Refusal::PublishStorageCeilingExceeded);
    }
    Ok(())
}
fn event(r: &mut Registers) -> Result<u64> {
    r.event_seq = add(r.event_seq, 1)?;
    Ok(r.event_seq)
}
fn batch_effect(s: &impl Store, put: Vec<Batch>, remove: Vec<BatchKey>) -> Result<Effect> {
    let mut open = s.open_batches()?;
    for b in &put {
        if matches!(b.state, BatchState::Open | BatchState::Resolving) {
            open.insert(b.key);
        } else {
            open.remove(&b.key);
        }
    }
    for key in &remove {
        open.remove(key);
    }
    Ok(Effect::Batches { put, remove, open })
}
fn active_deletion(s: &impl Store, id: Id) -> Result<bool> {
    s.active_deletion(id)
}
pub fn device_fence(s: &impl Store, w: Writer, now: u64) -> Result<()> {
    let l = s.lease(w.device)?.ok_or(Refusal::DeviceLeaseNotActive)?;
    if l.term != w.term || l.instance != w.instance || l.expires_at <= now {
        return Err(Refusal::DeviceLeaseNotActive);
    }
    Ok(())
}
fn bound(s: &impl Store, session: Id, w: Writer, now: u64) -> Result<Container> {
    device_fence(s, w, now)?;
    let c = s.container(session)?.ok_or(Refusal::ContainerNotBound)?;
    if c.holder_device != w.device || c.holder_term != w.term || c.released {
        return Err(Refusal::TakenOver);
    }
    if c.handoff_to.is_some() {
        return Err(Refusal::ContainerHandedOff);
    }
    Ok(c)
}
pub fn empty_head() -> Head {
    Head {
        seq: 0,
        token_object_id: None,
        token_digest: None,
        header_hash: None,
    }
}
pub fn container_bind(
    s: &impl Store,
    session: Id,
    w: Writer,
    expected: &Head,
    gen: u64,
    now: u64,
) -> Result<Vec<Effect>> {
    device_fence(s, w, now)?;
    let Some(mut c) = s.container(session)? else {
        // A rolled-back Worker may have removed the unfinished copy. The
        // saved head can still be taken; a bind must not create over it.
        if s.set_aside(session)?.is_some() {
            return Err(Refusal::TakenOver);
        }
        if gen != 0 || *expected != empty_head() {
            return Err(Refusal::HeadConflict);
        }
        return Ok(vec![Effect::Container(Container {
            session_ref: session,
            holder_device: w.device,
            holder_term: w.term,
            released: false,
            bind_gen: 1,
            head: empty_head(),
            set: vec![],
            set_version: 0,
            closure_digest: idset::content_digest(&[]),
            handoff_to: None,
        })]);
    };
    if c.holder_device != w.device {
        return Err(Refusal::TakenOver);
    }
    if c.handoff_to.is_some() {
        return Err(Refusal::ContainerHandedOff);
    }
    if c.head != *expected {
        return Err(Refusal::HeadConflict);
    }
    if c.holder_term == w.term && !c.released && gen.checked_add(1) == Some(c.bind_gen) {
        return Ok(vec![]);
    }
    if c.bind_gen != gen || (!c.released && c.holder_term >= w.term) {
        return Err(Refusal::TakenOver);
    }
    c.released = false;
    c.holder_term = w.term;
    c.bind_gen = add(c.bind_gen, 1)?;
    Ok(vec![Effect::Container(c)])
}

/// Delete a container that its bound writer no longer needs. An absent row is
/// success without an effect, so a request whose reply was lost can be sent
/// again.
///
/// Dropping references needs no event sequence number: only a newly named id
/// must be protected from a mark taken before it. The objects that this head
/// kept alive are handled like those that a CAS leaves behind.
pub fn container_remove(
    s: &impl Store,
    session: Id,
    w: Writer,
    expected: &Head,
    gen: u64,
    now: u64,
) -> Result<Vec<Effect>> {
    device_fence(s, w, now)?;
    if s.container(session)?.is_none() {
        return Ok(vec![]);
    }
    let c = bound(s, session, w, now)?;
    if c.head != *expected {
        return Err(Refusal::HeadConflict);
    }
    if c.bind_gen != gen {
        return Err(Refusal::TakenOver);
    }
    // An unsettled batch belongs to an upload that expects this container.
    if s.open_batches()?
        .iter()
        .any(|key| key.domain == Domain::Session && key.owner == session)
    {
        return Err(Refusal::ClaimBatchConflict);
    }
    let mut indexes = BTreeSet::new();
    if let Some(token) = c.head.token_object_id {
        let mut error = None;
        closure::closure(session, &c.set, token.0, |id| match s.index(*id) {
            Ok(index) => {
                if index.is_some() {
                    indexes.insert(*id);
                }
                index
            }
            Err(e) => {
                error = Some(e);
                None
            }
        })
        .map_err(|_| Refusal::SetCorrupt)?;
        if let Some(e) = error {
            return Err(e);
        }
    }
    Ok(vec![Effect::RemoveContainer {
        session_ref: session,
        set_version: c.set_version,
        indexes: indexes.into_iter().collect(),
    }])
}

#[derive(Clone, Copy)]
pub struct ReplacementFence<'a> {
    pub session: Id,
    pub writer: Writer,
    pub head: &'a Head,
    pub bind_gen: u64,
}

impl ReplacementFence<'_> {
    pub fn check(self, store: &impl Store, now: u64) -> Result<Container> {
        let c = bound(store, self.session, self.writer, now)?;
        if c.head != *self.head {
            return Err(Refusal::HeadConflict);
        }
        if c.bind_gen != self.bind_gen {
            return Err(Refusal::TakenOver);
        }
        Ok(c)
    }

    pub fn check_no_open_batch(self, store: &impl Store) -> Result<()> {
        if store
            .open_batches()?
            .iter()
            .any(|key| key.domain == Domain::Session && key.owner == self.session)
        {
            return Err(Refusal::ClaimBatchConflict);
        }
        Ok(())
    }
}

pub fn container_replace(
    store: &impl Store,
    fence: ReplacementFence<'_>,
    now: u64,
) -> Result<Container> {
    let c = fence.check(store, now)?;
    fence.check_no_open_batch(store)?;
    if store.set_aside(fence.session)?.is_some() {
        return Err(Refusal::ClaimBatchConflict);
    }
    emptied(c)
}

/// Give up an unfinished copy for another empty one. The set-aside copy stays,
/// and so do the indexes that it shares with the one that goes.
pub fn container_replace_again(
    store: &impl Store,
    fence: ReplacementFence<'_>,
    now: u64,
) -> Result<(Container, DropCopy)> {
    let current = fence.check(store, now)?;
    fence.check_no_open_batch(store)?;
    let old = store.set_aside(fence.session)?.ok_or(Refusal::TakenOver)?;
    let drop = drop_copy(store, &current, Some(&old))?;
    Ok((emptied(current)?, drop))
}

fn emptied(c: Container) -> Result<Container> {
    Ok(Container {
        bind_gen: add(c.bind_gen, 1)?,
        head: empty_head(),
        set: vec![],
        set_version: c.set_version.checked_add(1).ok_or(Refusal::InvalidInput)?,
        closure_digest: idset::content_digest(&[]),
        ..c
    })
}

pub struct DropCopy {
    pub set_version: u32,
    pub indexes: Vec<Id>,
}

fn drop_copy(store: &impl Store, c: &Container, keep: Option<&Container>) -> Result<DropCopy> {
    let kept = keep
        .map(|c| checked_closure(store, c))
        .transpose()?
        .unwrap_or_default();
    let mut indexes = Vec::new();
    for id in checked_closure(store, c)? {
        if kept.binary_search(&id).is_err() && store.index(id)?.is_some() {
            indexes.push(id);
        }
    }
    Ok(DropCopy {
        set_version: c.set_version,
        indexes,
    })
}

pub fn container_replaced(
    store: &impl Store,
    fence: ReplacementFence<'_>,
    now: u64,
) -> Result<DropCopy> {
    let current = fence.check(store, now)?;
    if current.head.token_object_id.is_none() {
        return Err(Refusal::HeadConflict);
    }
    let old = store.set_aside(fence.session)?.ok_or(Refusal::TakenOver)?;
    drop_copy(store, &old, Some(&current))
}

pub fn container_discard(
    store: &impl Store,
    fence: ReplacementFence<'_>,
    open_attempt_matches: bool,
    now: u64,
) -> Result<Option<(DropCopy, Option<DropCopy>)>> {
    container_discard_with_tail(store, fence, open_attempt_matches, false, now)
}

pub fn container_discard_with_tail(
    store: &impl Store,
    fence: ReplacementFence<'_>,
    open_attempt_matches: bool,
    active_tail_named: bool,
    now: u64,
) -> Result<Option<(DropCopy, Option<DropCopy>)>> {
    device_fence(store, fence.writer, now)?;
    if store.container(fence.session)?.is_none() {
        if store.set_aside(fence.session)?.is_some() {
            return Err(Refusal::TakenOver);
        }
        return Ok(None);
    }
    let current = fence.check(store, now)?;
    let old = store.set_aside(fence.session)?;
    // An ordinary empty bind can repeat its head and generation after deletion.
    // The named tail identifies an empty head; an unfinished replacement
    // instead needs its attempt id, since its tail is in the set-aside copy.
    if current.head.token_object_id.is_none() {
        if old.is_none() && !active_tail_named {
            return Err(Refusal::HeadConflict);
        }
        if old.is_some() && !open_attempt_matches {
            return Err(Refusal::TakenOver);
        }
    }
    fence.check_no_open_batch(store)?;
    let active = drop_copy(store, &current, old.as_ref())?;
    let saved = old
        .as_ref()
        .map(|c| drop_copy(store, c, None))
        .transpose()?;
    Ok(Some((active, saved)))
}

/// Return an untouched head, but never resurrect the previous writer's binding.
pub fn restore_set_aside(
    store: &impl Store,
    mut old: Container,
    current: Option<&Container>,
    writer: Option<Writer>,
) -> Result<(Container, Option<DropCopy>)> {
    let drop = current
        .map(|c| drop_copy(store, c, Some(&old)))
        .transpose()?;
    let previous_gen = current.map_or(add(old.bind_gen, 1)?, |c| c.bind_gen);
    old.bind_gen = add(old.bind_gen.max(previous_gen), 1)?;
    old.handoff_to = None;
    old.released = writer.is_none();
    if let Some(writer) = writer {
        old.holder_device = writer.device;
        old.holder_term = writer.term;
    }
    Ok((old, drop))
}

pub fn source_admission(s: &impl Store, sources: &[GenerationKey]) -> Result<()> {
    for &key in sources {
        if s.generation_state(key)? != Some(GenerationState::Retained) {
            return Err(Refusal::SourceNotRetained);
        }
    }
    Ok(())
}
pub fn reserve(s: &impl Store, reservation: Reservation, now: u64) -> Result<Vec<Effect>> {
    if reservation.sources.len() > MAX_SOURCES {
        return Err(Refusal::TooManySources);
    }
    let mut seen = BTreeSet::new();
    if reservation.sources.iter().any(|key| !seen.insert(key)) {
        return Err(Refusal::DuplicateSource);
    }
    if reservation.expires_at > add(now, MAX_RESERVATION_MS)? {
        return Err(Refusal::ReservationTooLong);
    }
    if reservation.expires_at <= now || reservation.state != ReservationState::Open {
        return invalid();
    }
    if let Some(old) = s.reservation(reservation.pub_id)? {
        return if old == reservation {
            Ok(vec![])
        } else {
            Err(Refusal::ClaimBatchConflict)
        };
    }
    source_admission(s, &reservation.sources)?;
    let mut r = s.registers()?;
    charge(&mut r, reservation.unspent)?;
    r.unspent_allotment = add(r.unspent_allotment, reservation.unspent)?;
    Ok(vec![Effect::Reservation(reservation), Effect::Registers(r)])
}

/// Let an Open reservation last longer, up to `MAX_RESERVATION_MS` from now, when
/// `reserve` found it stored with another expiry. An upload may need many of
/// these periods, so nothing limits their number: the reservation is charged to
/// the account's storage limit the whole time.
///
/// The claim batches get the same expiry, because a commit accepts no batch that
/// has ended. Upload receipts don't carry an expiry and stay valid.
pub fn extend_reservation(
    s: &impl Store,
    requested: &Reservation,
    now: u64,
) -> Result<Vec<Effect>> {
    let mut p = s
        .reservation(requested.pub_id)?
        .ok_or(Refusal::ClaimBatchConflict)?;
    if requested.expires_at > add(now, MAX_RESERVATION_MS)? {
        return Err(Refusal::ReservationTooLong);
    }
    let mut batches = s.owner_batches(Domain::Publish, p.pub_id)?;
    // The stored row keeps only the bytes that no claim has taken yet.
    let claimed = batches
        .iter()
        .flat_map(|batch| &batch.claims)
        .try_fold(0, |sum, claim| add(sum, claim.wire_len))?;
    if p.state != ReservationState::Open
        || p.expires_at <= now
        || p.device != requested.device
        || p.sources != requested.sources
        || add(p.unspent, claimed)? != requested.unspent
        || batches.iter().any(|batch| batch.state != BatchState::Open)
    {
        return Err(Refusal::ClaimBatchConflict);
    }
    // A repeated request, or an older one that arrives after a newer one, must
    // not shorten the time that the newer one was promised.
    if requested.expires_at <= p.expires_at {
        return Ok(vec![]);
    }
    p.expires_at = requested.expires_at;
    // The registers don't change here. Writing them together with the batches
    // also raises the latest claim expiry, which purge and wipe wait for.
    let mut effects = vec![
        Effect::Registers(s.registers()?),
        Effect::Reservation(p.clone()),
    ];
    if !batches.is_empty() {
        for batch in &mut batches {
            batch.expires_at = p.expires_at;
        }
        effects.push(batch_effect(s, batches, vec![])?);
    }
    Ok(effects)
}

#[derive(Debug, Clone)]
pub struct ClaimRequest {
    pub key: BatchKey,
    /// Fresh randomness supplied by the Worker; retries use the `batch_id`
    /// already stored in the claim-batch row at this request's key.
    pub batch_id: Id,
    pub device: Id,
    pub claims: Vec<PublishClaim>,
    pub writer: Option<Writer>,
}
pub mod tails;

pub fn claim_admission(s: &impl Store, request: ClaimRequest, now: u64) -> Result<Vec<Effect>> {
    let ClaimRequest {
        key,
        batch_id,
        device,
        claims,
        writer,
    } = request;
    if key.domain == Domain::Publish && matches!(key.seq_key, SeqKey::BatchSeq(_)) {
        if let Some(old) = s.batch(key)? {
            return if old.device == device && old.claims == claims {
                Ok(vec![])
            } else {
                Err(Refusal::ClaimBatchConflict)
            };
        }
    }
    let mut reservation = None;
    let expires_at = match (key.domain, key.seq_key) {
        (Domain::Publish, SeqKey::BatchSeq(_)) => {
            let p = s.reservation(key.owner)?.ok_or(Refusal::ClaimExpired)?;
            if p.state != ReservationState::Open || p.expires_at <= now || p.device != device {
                return Err(Refusal::ClaimExpired);
            }
            let expiry = p.expires_at;
            reservation = Some(p);
            expiry
        }
        (Domain::Session, SeqKey::ClientKey(_)) => {
            let w = writer.ok_or(Refusal::DeviceLeaseNotActive)?;
            if w.device != device {
                return Err(Refusal::DeviceLeaseNotActive);
            }
            bound(s, key.owner, w, now)?;
            add(now, SESSION_CLAIM_TTL_MS)?
        }
        (Domain::Journal, SeqKey::ClientKey(_)) => {
            let w = writer.ok_or(Refusal::DeviceLeaseNotActive)?;
            if w.device != device || key.owner != device {
                return Err(Refusal::DeviceLeaseNotActive);
            }
            device_fence(s, w, now)?;
            if !tails::valid_claims(&claims) {
                return invalid();
            }
            add(now, SESSION_CLAIM_TTL_MS)?
        }
        _ => return invalid(),
    };
    if let Some(old) = s.batch(key)? {
        return if old.device == device && old.claims == claims {
            Ok(vec![])
        } else {
            Err(Refusal::ClaimBatchConflict)
        };
    }
    if claims.is_empty()
        || claims.len() > CLAIM_BATCH_OBJECT_CAP
        || !claims.windows(2).all(|w| w[0].object_id < w[1].object_id)
        || claims.iter().any(|claim| {
            crate::envelope::check_upload_wire_length(claim.object_type, claim.wire_len).is_err()
        })
    {
        return invalid();
    }
    let mut active = s.open_batches()?;
    check_open_claim_capacity(key, &active)?;
    let mut bytes = 0;
    let mut overlapping = BTreeSet::new();
    // The directory includes resolving batches because their claims still
    // protect object IDs. Historical batches are not checked for overlap.
    for &k in &active {
        let batch = s.batch_snapshot(k)?.ok_or(Refusal::SetCorrupt)?;
        for claim in &batch.claims {
            if claims
                .binary_search_by_key(&claim.object_id, |c| c.object_id)
                .is_ok()
            {
                overlapping.insert(claim.object_id);
            }
        }
    }
    for c in &claims {
        if key.domain == Domain::Publish
            && !crate::cloud::gateway::is_publication_object_type(c.object_type)
        {
            return invalid();
        }
        if active_deletion(s, c.object_id)? {
            return Err(Refusal::ObjectBeingDeleted);
        }
        if s.uncharged(c.object_id)? || overlapping.contains(&c.object_id) {
            return Err(Refusal::ObjectExists);
        }
        bytes = add(bytes, c.wire_len)?;
    }
    let count = claims.len() as u64;
    let batch = Batch {
        key,
        batch_id,
        device,
        expires_at,
        settlements: vec![Settlement::Pending; claims.len()],
        claims,
        state: BatchState::Open,
        named_seq: 0,
    };
    active.insert(key);
    let mut effects = vec![Effect::Batches {
        put: vec![batch],
        remove: vec![],
        open: active,
    }];
    if let Some(mut p) = reservation {
        p.unspent = p
            .unspent
            .checked_sub(bytes)
            .ok_or(Refusal::PublishStorageCeilingExceeded)?;
        effects.push(Effect::Reservation(p));
        let mut r = s.registers()?;
        r.unspent_allotment = sub(r.unspent_allotment, bytes)?;
        claim_registers(&mut r, bytes, count)?;
        effects.push(Effect::Registers(r));
    } else {
        let mut r = s.registers()?;
        charge(&mut r, bytes)?;
        claim_registers(&mut r, bytes, count)?;
        effects.push(Effect::Registers(r));
    }
    Ok(effects)
}

fn claim_registers(r: &mut Registers, bytes: u64, count: u64) -> Result<()> {
    r.claimed_bytes = add(r.claimed_bytes, bytes)?;
    r.claimed_objects = add(r.claimed_objects, count)?;
    r.pending_claim_bytes = add(r.pending_claim_bytes, bytes)?;
    r.pending_claim_objects = add(r.pending_claim_objects, count)?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct UploadProof {
    pub key: BatchKey,
    pub batch_id: Id,
    pub object_id: Id,
    pub receipt: [u8; 16],
}

#[cfg(test)]
thread_local! {
    static CLAIM_LOOKUP_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static BATCH_STATE_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn uploaded(
    s: &impl Store,
    p: &UploadProof,
    receipts: Receipts<'_>,
    now: u64,
) -> Result<(std::sync::Arc<Batch>, usize)> {
    let b = s
        .batch_snapshot(p.key)?
        .ok_or(Refusal::AdditionWithoutClaim)?;
    if b.expires_at <= now {
        return Err(Refusal::ClaimExpired);
    }
    let pos = b
        .claims
        .binary_search_by_key(&p.object_id, |c| {
            #[cfg(test)]
            CLAIM_LOOKUP_STEPS.with(|steps| steps.set(steps.get() + 1));
            c.object_id
        })
        .map_err(|_| Refusal::AdditionWithoutClaim)?;
    if b.state != BatchState::Open
        || b.settlements.get(pos) != Some(&Settlement::Pending)
        || b.batch_id != p.batch_id
    {
        return Err(Refusal::AdditionWithoutClaim);
    }
    if !claim::verify_upload(
        &receipts.keys.upload,
        receipts.account,
        b.batch_id,
        &b.claims[pos],
        &p.receipt,
    ) {
        return Err(Refusal::ReceiptInvalid);
    }
    Ok((b, pos))
}
fn name(
    batches: &mut BTreeMap<BatchKey, Batch>,
    b: std::sync::Arc<Batch>,
    pos: usize,
    seq: u64,
    r: &mut Registers,
) -> Result<bool> {
    let row = batches.entry(b.key).or_insert_with(|| {
        let mut b = (*b).clone();
        b.named_seq = seq;
        b
    });
    let newly_named = row.settlements[pos] == Settlement::Pending;
    if newly_named {
        r.pending_claim_bytes = sub(r.pending_claim_bytes, row.claims[pos].wire_len)?;
        r.pending_claim_objects = sub(r.pending_claim_objects, 1)?;
        r.uploaded_bytes = add(r.uploaded_bytes, row.claims[pos].wire_len)?;
        row.settlements[pos] = Settlement::Named;
    }
    row.named_seq = seq;
    Ok(newly_named)
}

fn finish_named_batches(batches: &mut BTreeMap<BatchKey, Batch>) {
    for batch in batches.values_mut() {
        if batch.settlements.iter().all(|s| {
            #[cfg(test)]
            BATCH_STATE_STEPS.with(|steps| steps.set(steps.get() + 1));
            *s == Settlement::Named
        }) {
            batch.state = BatchState::Committed;
        }
    }
}

#[derive(Debug, Clone)]
pub struct Commit {
    pub pub_id: Id,
    pub expected_manifest: Option<Id>,
    pub generation: Generation,
    pub uploads: Vec<UploadProof>,
}
/// For each id in the sorted list `full`, whether a Retained source holds it.
///
/// A reservation may name 32 sources of the largest size, too many to hold in
/// the Worker's memory together, so each is dropped before the next is read. All
/// are read even once every id is found: a damaged source must stop the commit.
pub fn held_by_sources(
    s: &impl Store,
    sources: &[GenerationKey],
    full: &[Id],
) -> Result<Vec<bool>> {
    let mut held = vec![false; full.len()];
    for &key in sources {
        let Some(source) = s.generation_for_commit(key)? else {
            continue;
        };
        if source.state != GenerationState::Retained {
            continue;
        }
        ids_valid(&source.full)?;
        let mut ids = source.full.iter().peekable();
        for (id, held) in full.iter().zip(&mut held) {
            while ids.next_if(|other| *other < id).is_some() {}
            *held |= ids.peek() == Some(&id);
        }
    }
    Ok(held)
}

/// Page framing, counts and commitment are validated by the publication codec
/// before this admission. Receipts and source retention are rechecked here in
/// the transaction that installs the generation and names its claims.
pub fn commit(s: &impl Store, c: Commit, receipts: Receipts<'_>, now: u64) -> Result<Vec<Effect>> {
    let mut p = s.reservation(c.pub_id)?.ok_or(Refusal::ClaimExpired)?;
    if p.state != ReservationState::Open || p.expires_at <= now {
        return Err(Refusal::ClaimExpired);
    }
    let mut g = c.generation;
    if g.key.device != p.device
        || g.state != GenerationState::Retained
        || s.generation_for_commit(g.key)?.is_some()
        || s.head(p.device)? != c.expected_manifest
    {
        return Err(Refusal::HeadConflict);
    }
    ids_valid(&g.full)?;
    if g.full.len() as u64 > MAX_CLOSURE || g.full.binary_search(&g.manifest).is_err() {
        return invalid();
    }
    let in_source = held_by_sources(s, &p.sources, &g.full)?;
    let sections =
        union(std::iter::once(g.generation_section.clone()).chain(g.sections.values().cloned()))?;
    if sections != g.full {
        return invalid();
    }
    g.floors = g.sections.keys().copied().collect();
    let mut r = s.registers()?;
    let seq = event(&mut r)?;
    let mut batches = BTreeMap::new();
    let mut uploads = BTreeSet::new();
    let mut named_uploads = 0;
    for proof in &c.uploads {
        if proof.key.domain != Domain::Publish
            || proof.key.owner != p.pub_id
            || !uploads.insert(proof.object_id)
        {
            return invalid();
        }
        let (b, pos) = uploaded(s, proof, receipts, now)?;
        if b.device != p.device {
            return Err(Refusal::AdditionWithoutClaim);
        }
        if proof.object_id == g.manifest
            && b.claims[pos].object_type != crate::envelope::ObjectType::Manifest as u8
        {
            return invalid();
        }
        named_uploads += u64::from(name(&mut batches, b, pos, seq, &mut r)?);
    }
    if !uploads.contains(&g.manifest) || uploads.iter().any(|id| g.full.binary_search(id).is_err())
    {
        return invalid();
    }
    for (id, in_source) in g.full.iter().zip(in_source) {
        if active_deletion(s, *id)? {
            return Err(Refusal::ReuseBeingDeleted);
        }
        if !uploads.contains(id) && !in_source {
            return Err(Refusal::ReuseNotInSource);
        }
    }
    finish_named_batches(&mut batches);
    for mut b in s.owner_batches(Domain::Publish, p.pub_id)? {
        if let Some(named) = batches.remove(&b.key) {
            b = named;
        }
        if b.state == BatchState::Open {
            b.state = BatchState::Resolving;
        }
        batches.insert(b.key, b);
    }
    r.used_bytes = sub(r.used_bytes, p.unspent)?;
    r.unspent_allotment = sub(r.unspent_allotment, p.unspent)?;
    p.unspent = 0;
    p.state = ReservationState::Committed;
    let mut effects = vec![];
    for (key, entries) in s.commit_floor_owners(g.key.device, &g.floors)? {
        effects.push(Effect::RemoveGenerationFloors { key, entries });
    }
    effects.extend([
        Effect::Registers(r),
        Effect::Reservation(p),
        Effect::Head(g.key.device, g.manifest),
        Effect::Generation(g),
        batch_effect(s, batches.into_values().collect(), vec![])?,
        Effect::NamedUploads {
            count: named_uploads,
            at: now,
        },
    ]);
    Ok(effects)
}

pub fn expire_reservation(s: &impl Store, pub_id: Id) -> Result<Vec<Effect>> {
    let mut p = s.reservation(pub_id)?.ok_or(Refusal::ClaimExpired)?;
    if p.state != ReservationState::Open {
        return Ok(vec![]);
    }
    let mut r = s.registers()?;
    r.used_bytes = sub(r.used_bytes, p.unspent)?;
    r.unspent_allotment = sub(r.unspent_allotment, p.unspent)?;
    p.unspent = 0;
    p.state = ReservationState::Expired;
    let batches = s
        .owner_batches(Domain::Publish, pub_id)?
        .into_iter()
        .map(|mut b| {
            if b.state == BatchState::Open {
                b.state = BatchState::Resolving;
            }
            b
        })
        .collect();
    Ok(vec![
        Effect::Registers(r),
        Effect::Reservation(p),
        batch_effect(s, batches, vec![])?,
    ])
}
pub fn expire_session_batch(s: &impl Store, key: BatchKey, now: u64) -> Result<Vec<Effect>> {
    if key.domain != Domain::Session {
        return invalid();
    }
    expire_direct_batch(s, key, now)
}
pub fn expire_journal_batch(s: &impl Store, key: BatchKey, now: u64) -> Result<Vec<Effect>> {
    if key.domain != Domain::Journal {
        return invalid();
    }
    expire_direct_batch(s, key, now)
}
fn expire_direct_batch(s: &impl Store, key: BatchKey, now: u64) -> Result<Vec<Effect>> {
    let mut b = s.batch(key)?.ok_or(Refusal::ClaimExpired)?;
    if now < b.expires_at {
        return invalid();
    }
    if b.state != BatchState::Open {
        return Ok(vec![]);
    }
    b.state = BatchState::Resolving;
    Ok(vec![batch_effect(s, vec![b], vec![])?])
}

#[derive(Debug, Clone)]
pub enum HeadObservation {
    Absent,
    OwnBind { uploaded_at: u64 },
    ForeignBind,
}
/// HEADs are awaited outside the transaction; the state bits are reread here.
pub fn settle(
    s: &impl Store,
    key: BatchKey,
    observations: &[(Id, HeadObservation)],
    now: u64,
) -> Result<Vec<Effect>> {
    let mut b = s.batch(key)?.ok_or(Refusal::ClaimExpired)?;
    match (key.domain, key.seq_key) {
        (Domain::Publish, SeqKey::BatchSeq(_)) | (Domain::Session, SeqKey::ClientKey(_)) => (),
        (Domain::Journal, SeqKey::ClientKey(_))
            if key.owner == b.device && tails::valid_claims(&b.claims) => {}
        _ => return Err(Refusal::SetCorrupt),
    }
    if b.state == BatchState::Resolved || b.state == BatchState::Committed {
        return Ok(vec![]);
    }
    if b.state != BatchState::Resolving || now < add(b.expires_at, MAX_EDGE_UPLOAD_MS)? {
        return Err(Refusal::ClaimExpired);
    }
    let mut effects = vec![];
    let mut r = s.registers()?;
    for (id, observation) in observations {
        let pos = b
            .claims
            .iter()
            .position(|c| c.object_id == *id)
            .ok_or(Refusal::InvalidInput)?;
        if b.settlements[pos] != Settlement::Pending {
            continue;
        }
        let c = &b.claims[pos];
        r.pending_claim_bytes = sub(r.pending_claim_bytes, c.wire_len)?;
        r.pending_claim_objects = sub(r.pending_claim_objects, 1)?;
        match observation {
            HeadObservation::Absent | HeadObservation::ForeignBind => {
                b.settlements[pos] = Settlement::Refunded;
                r.used_bytes = sub(r.used_bytes, c.wire_len)?;
                r.claimed_bytes = sub(r.claimed_bytes, c.wire_len)?;
                r.claimed_objects = sub(r.claimed_objects, 1)?;
                if matches!(observation, HeadObservation::Absent) {
                    effects.push(Effect::Uncharged(*id, now));
                }
            }
            HeadObservation::OwnBind { uploaded_at } => {
                b.settlements[pos] = Settlement::Kept;
                r.abandoned_kept_bytes = add(r.abandoned_kept_bytes, c.wire_len)?;
                r.abandoned_kept_objects = add(r.abandoned_kept_objects, 1)?;
                effects.push(Effect::Candidate(Candidate {
                    object: Object {
                        id: *id,
                        wire_len: c.wire_len,
                        uploaded_at: *uploaded_at,
                    },
                    first_seen: now,
                    uncharged: false,
                    abandoned: true,
                }));
            }
        }
    }
    if b.settlements.iter().all(|s| *s != Settlement::Pending) {
        b.state = BatchState::Resolved;
    }
    effects.push(Effect::Registers(r));
    effects.push(batch_effect(s, vec![b], vec![])?);
    Ok(effects)
}

fn container_closure(s: &impl Store, c: &Container) -> Result<Vec<Id>> {
    let Some(token) = c.head.token_object_id else {
        return if c.head == empty_head() && c.set.is_empty() {
            Ok(vec![])
        } else {
            Err(Refusal::SetCorrupt)
        };
    };
    let mut error = None;
    // The walk asks of every member whether it is itself an index, and nearly
    // all are plain slabs. Announce each list before the walk reaches it.
    s.prefetch_indexes(&c.set)?;
    let lookup = |id: &Id| -> Result<Option<Index>> {
        let index = s.index(*id)?;
        if let Some(index) = &index {
            s.prefetch_indexes(&index.members)?;
        }
        Ok(index)
    };
    let ids = closure::closure(c.session_ref, &c.set, token.0, |id| match lookup(id) {
        Ok(i) => i,
        Err(e) => {
            error = Some(e);
            None
        }
    });
    if let Some(e) = error {
        return Err(e);
    }
    ids.map_err(|_| Refusal::SetCorrupt)
}
fn checked_closure(s: &impl Store, c: &Container) -> Result<Vec<Id>> {
    let ids = container_closure(s, c)?;
    if idset::content_digest(&ids) != c.closure_digest {
        return Err(Refusal::ClosureDigestMismatch);
    }
    Ok(ids)
}
fn session_upload(
    s: &impl Store,
    session: Id,
    w: Writer,
    p: &UploadProof,
    receipts: Receipts<'_>,
    now: u64,
) -> Result<(std::sync::Arc<Batch>, usize)> {
    if p.key.domain != Domain::Session || p.key.owner != session {
        return Err(Refusal::AdditionWithoutClaim);
    }
    let (b, pos) = uploaded(s, p, receipts, now)?;
    if b.device != w.device {
        return Err(Refusal::AdditionWithoutClaim);
    }
    Ok((b, pos))
}

#[derive(Debug, Clone)]
pub struct Cas {
    pub session_ref: Id,
    pub writer: Writer,
    pub expected_seq: u64,
    pub head: Head,
    /// The Worker expands a delta without awaits in the same transaction.
    pub set: Vec<Id>,
    pub set_digest: Digest,
    pub closure_digest: Digest,
    pub uploads: Vec<UploadProof>,
}
pub fn session_cas(
    s: &impl Store,
    cas: Cas,
    receipts: Receipts<'_>,
    now: u64,
) -> Result<Vec<Effect>> {
    let mut c = bound(s, cas.session_ref, cas.writer, now)?;
    if c.head.seq != cas.expected_seq
        || cas.head.seq != add(cas.expected_seq, 1)?
        || cas.head.token_object_id.is_none()
    {
        return Err(Refusal::HeadConflict);
    }
    ids_valid(&cas.set)?;
    if idset::content_digest(&cas.set) != cas.set_digest {
        return Err(Refusal::SetDigestMismatch);
    }
    let old = checked_closure(s, &c)?;
    c.head = cas.head;
    c.set = cas.set;
    let new = container_closure(s, &c)?;
    if idset::content_digest(&new) != cas.closure_digest {
        return Err(Refusal::ClosureDigestMismatch);
    }
    let mut r = s.registers()?;
    let seq = event(&mut r)?;
    let mut batches = BTreeMap::new();
    let mut named_uploads = 0;
    for id in &new {
        if old.binary_search(id).is_ok() {
            continue;
        }
        if active_deletion(s, *id)? {
            return Err(Refusal::ObjectBeingDeleted);
        }
        let proof = cas
            .uploads
            .iter()
            .find(|p| p.object_id == *id)
            .ok_or(Refusal::AdditionWithoutClaim)?;
        let (b, pos) = session_upload(s, c.session_ref, cas.writer, proof, receipts, now)?;
        named_uploads += u64::from(name(&mut batches, b, pos, seq, &mut r)?);
    }
    finish_named_batches(&mut batches);
    c.set_version = c.set_version.checked_add(1).ok_or(Refusal::InvalidInput)?;
    c.closure_digest = cas.closure_digest;
    Ok(vec![
        Effect::Container(c),
        Effect::Registers(r),
        batch_effect(s, batches.into_values().collect(), vec![])?,
        Effect::NamedUploads {
            count: named_uploads,
            at: now,
        },
    ])
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IndexDeclaration {
    pub session_ref: Id,
    pub device: Id,
    pub term: u64,
    pub instance: Id,
    pub index: super::session::Uploaded,
    pub super_index: bool,
    pub count: u32,
    pub digest: super::Digest,
}

/// Only an unfinished, byte-identical declaration by its original writer may
/// replay. A finalized index must use finalize's own replay rule instead.
pub fn index_declare_replay(
    s: &impl Store,
    saved: Option<&IndexDeclaration>,
    requested: &IndexDeclaration,
    w: Writer,
    now: u64,
) -> Result<bool> {
    bound(s, requested.session_ref, w, now)?;
    if requested.device != w.device || requested.term != w.term || requested.instance != w.instance
    {
        return invalid();
    }
    let Some(index) = s.index(requested.index.object_id.0)? else {
        return Ok(false);
    };
    if saved != Some(requested)
        || index.finalized
        || index.session_ref != requested.session_ref
        || (index.kind == IndexKind::Super) != requested.super_index
    {
        return invalid();
    }
    Ok(true)
}

pub fn index_declare(
    s: &impl Store,
    id: Id,
    index: Index,
    w: Writer,
    proof: &UploadProof,
    receipts: Receipts<'_>,
    now: u64,
) -> Result<Vec<Effect>> {
    bound(s, index.session_ref, w, now)?;
    if proof.object_id != id
        || index.finalized
        || !index.members.is_empty()
        || s.index(id)?.is_some()
    {
        return invalid();
    }
    if active_deletion(s, id)? {
        return Err(Refusal::ObjectBeingDeleted);
    }
    session_upload(s, index.session_ref, w, proof, receipts, now)?;
    Ok(vec![Effect::Index(id, index)])
}

pub fn index_finalize(
    s: &impl Store,
    id: Id,
    members: Vec<Id>,
    w: Writer,
    proofs: &[UploadProof],
    receipts: Receipts<'_>,
    now: u64,
) -> Result<Vec<Effect>> {
    let mut index = s.index(id)?.ok_or(Refusal::InvalidInput)?;
    let c = bound(s, index.session_ref, w, now)?;
    if active_deletion(s, id)? {
        return Err(Refusal::ObjectBeingDeleted);
    }
    ids_valid(&members)?;
    if index.finalized {
        return if index.members == members {
            Ok(vec![])
        } else {
            invalid()
        };
    }
    let old = checked_closure(s, &c)?;
    s.prefetch_indexes(&members)?;
    for child in &members {
        if active_deletion(s, *child)? {
            return Err(Refusal::ObjectBeingDeleted);
        }
        match (index.kind, s.index(*child)?) {
            (IndexKind::Super, Some(leaf))
                if leaf.kind == IndexKind::Leaf
                    && leaf.finalized
                    && leaf.session_ref == c.session_ref => {}
            (IndexKind::Leaf, None) => {}
            _ => return invalid(),
        }
        if old.binary_search(child).is_err() {
            let proof = proofs
                .iter()
                .find(|p| p.object_id == *child)
                .ok_or(Refusal::AdditionWithoutClaim)?;
            session_upload(s, index.session_ref, w, proof, receipts, now)?;
        }
    }
    index.members = members;
    index.finalized = true;
    Ok(vec![Effect::Index(id, index)])
}

fn floor_scope(g: &Generation) -> Result<Vec<Id>> {
    let mut sections = vec![g.generation_section.clone()];
    for entry in &g.floors {
        sections.push(g.sections.get(entry).ok_or(Refusal::SetCorrupt)?.clone());
    }
    union(sections)
}
/// Whether a generation's whole closure is still live: it is Retained, or it
/// was quarantined less than `QUARANTINE_GRACE_MS` ago and a restore pin may still be
/// admitted on it. `pin_scope`, `live_contributors` and the Worker's streamed
/// enumeration all decide through this one function, so a closure that can
/// still be pinned is always a contributor and the sweep never deletes it.
pub fn closure_live(state: GenerationState, now: u64) -> bool {
    match state {
        GenerationState::Retained => true,
        GenerationState::Quarantined(at) => !quarantine_ended(at, now),
        GenerationState::Retired | GenerationState::Removing => false,
    }
}
pub fn pin_scope(s: &impl Store, key: GenerationKey, now: u64) -> Result<Vec<Id>> {
    let g = s.generation(key)?.ok_or(Refusal::GenerationNotRestorable)?;
    let scope = match g.state {
        state if closure_live(state, now) => g.full.clone(),
        GenerationState::Retired if !g.floors.is_empty() => floor_scope(&g)?,
        _ => return Err(Refusal::GenerationNotRestorable),
    };
    ids_valid(&scope)?;
    for id in &scope {
        if active_deletion(s, *id)? {
            return Err(Refusal::GenerationNotRestorable);
        }
    }
    Ok(scope)
}
pub fn pin_set(
    s: &impl Store,
    pin_id: Id,
    generation: GenerationKey,
    expires_at: u64,
    now: u64,
) -> Result<Vec<Effect>> {
    if expires_at <= now || expires_at > add(now, 24 * 60 * 60 * 1000)? {
        return invalid();
    }
    let scope = pin_scope(s, generation, now)?;
    let mut r = s.registers()?;
    let seq = event(&mut r)?;
    Ok(vec![
        Effect::Pin(Pin {
            pin_id,
            generation,
            expires_at,
            scope: scope.clone(),
        }),
        Effect::PinEvent(PinEvent { seq, scope }),
        Effect::Registers(r),
    ])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContributorKind {
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
    C7,
    C8,
    E1,
    E2,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contributor {
    pub kind: ContributorKind,
    pub ids: Vec<Id>,
}
/// Whole-set reference enumeration for in-memory decisions and differential
/// tests. Persisted stores override `Store::visit_live` to stream the same
/// contributors without materializing their union. C1 is the full closure of
/// every generation `closure_live` accepts, including a quarantined one that
/// can still be pinned for restore. C7 protects objects after disaster
/// reconstruction, which is not enabled in v3 and is therefore empty.
pub fn live_contributors(s: &impl Store, now: u64) -> Result<Vec<Contributor>> {
    use ContributorKind::*;
    let mut out: BTreeMap<ContributorKind, BTreeSet<Id>> = [C1, C2, C3, C4, C5, C6, C7, C8, E1, E2]
        .into_iter()
        .map(|k| (k, BTreeSet::new()))
        .collect();
    let mut append = |kind, ids: Vec<Id>| -> Result<()> {
        ids_valid(&ids)?;
        out.get_mut(&kind).unwrap().extend(ids);
        Ok(())
    };
    for g in s.generations()? {
        if closure_live(g.state, now) {
            append(C1, g.full)?;
        } else if g.state != GenerationState::Removing && !g.floors.is_empty() {
            append(C2, floor_scope(&g)?)?;
        }
    }
    for p in s.pins()? {
        if p.expires_at > now {
            append(C3, p.scope)?;
        }
    }
    for key in s.open_batches()? {
        let b = s.batch(key)?.ok_or(Refusal::SetCorrupt)?;
        if b.claims.len() != b.settlements.len() {
            return Err(Refusal::SetCorrupt);
        }
        append(
            C4,
            b.claims
                .iter()
                .zip(&b.settlements)
                .filter(|(_, fate)| **fate == Settlement::Pending)
                .map(|(c, _)| c.object_id)
                .collect(),
        )?;
    }
    for c in s.containers()? {
        let closure = checked_closure(s, &c)?;
        let direct = union([
            c.set.clone(),
            c.head
                .token_object_id
                .map(|t| vec![t.0])
                .unwrap_or_default(),
        ])?;
        append(
            C6,
            closure
                .into_iter()
                .filter(|id| direct.binary_search(id).is_err())
                .collect(),
        )?;
        append(C5, direct)?;
    }
    append(C8, s.tail_objects()?)?;
    let watermark = s.registers()?.watermark;
    for b in s.event_batches()? {
        if b.named_seq > watermark {
            append(
                E1,
                b.claims
                    .iter()
                    .zip(&b.settlements)
                    .filter(|(_, fate)| **fate == Settlement::Named)
                    .map(|(c, _)| c.object_id)
                    .collect(),
            )?;
        }
    }
    for e in s.pin_events()? {
        if e.seq > watermark {
            append(E2, e.scope)?;
        }
    }
    Ok(out
        .into_iter()
        .map(|(kind, ids)| Contributor {
            kind,
            ids: ids.into_iter().collect(),
        })
        .collect())
}

/// Materialized reference mark. The Worker writes the identical serialized
/// snapshot with bounded union windows instead of using this allocation path.
pub fn mark(s: &impl Store, now: u64) -> Result<Vec<Effect>> {
    if s.registers()?.halted {
        return Err(Refusal::SetCorrupt);
    }
    let ids = match live_contributors(s, now)
        .and_then(|streams| union(streams.into_iter().map(|c| c.ids)))
    {
        Ok(ids) => ids,
        Err(_) => {
            let mut r = s.registers()?;
            r.halted = true;
            return Ok(vec![Effect::Registers(r)]);
        }
    };
    Ok(vec![Effect::Mark(Mark {
        at: now,
        seq: s.registers()?.event_seq,
        ids,
    })])
}

pub const MARK_WINDOW_IDS: usize = 262_144;

/// Emit a sorted union using fixed storage, even when sources overlap or arrive
/// out of order. Repeated passes select the next window without retaining a
/// cursor for every source. Callers must keep the source snapshot unchanged
/// until the last window has been consumed.
pub fn sorted_windows(
    visit: impl FnMut(&mut dyn FnMut(Id) -> Result<()>) -> Result<()>,
    emit: impl FnMut(&[Id]) -> Result<()>,
) -> Result<usize> {
    let mut window = Vec::with_capacity(2 * MARK_WINDOW_IDS);
    sorted_windows_in(&mut window, visit, emit)
}

/// Reuse the fixed allocation when a consumer needs multiple union passes.
pub fn sorted_windows_in(
    window: &mut Vec<Id>,
    mut visit: impl FnMut(&mut dyn FnMut(Id) -> Result<()>) -> Result<()>,
    mut emit: impl FnMut(&[Id]) -> Result<()>,
) -> Result<usize> {
    if window.capacity() < 2 * MARK_WINDOW_IDS {
        return invalid();
    }
    let mut after = None;
    loop {
        window.clear();
        let mut overflow = false;
        visit(&mut |id| {
            if after.is_none_or(|last| id > last) {
                window.push(id);
                if window.len() == 2 * MARK_WINDOW_IDS {
                    window.sort_unstable();
                    window.dedup();
                    if window.len() > MARK_WINDOW_IDS {
                        overflow = true;
                        window.truncate(MARK_WINDOW_IDS);
                    }
                }
            }
            Ok(())
        })?;
        window.sort_unstable();
        window.dedup();
        if window.len() > MARK_WINDOW_IDS {
            overflow = true;
            window.truncate(MARK_WINDOW_IDS);
        }
        emit(window)?;
        if !overflow {
            return Ok(window.capacity());
        }
        after = window.last().copied();
    }
}

pub fn contributors_for(s: &impl Store, now: u64, ids: &[Id]) -> Result<Vec<Contributor>> {
    let mut out: BTreeMap<ContributorKind, BTreeSet<Id>> = BTreeMap::new();
    s.visit_live(now, &mut |kind, id| {
        if ids.binary_search(&id).is_ok() {
            out.entry(kind).or_default().insert(id);
        }
        Ok(())
    })?;
    Ok(out
        .into_iter()
        .map(|(kind, ids)| Contributor {
            kind,
            ids: ids.into_iter().collect(),
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanMerge {
    pub effects: Vec<Effect>,
    /// Listed objects whose recorded incarnation survived an acknowledged R2
    /// delete and passed the deletion claim check. `effects` moves them into
    /// the fenced retry batch; the Worker deletes them only through that batch.
    pub retried: Vec<Id>,
    /// A retry found a contributor that halts the sweep. `effects` then holds
    /// only the halted registers.
    pub halt: Option<ContributorKind>,
}
/// Merge one sorted listing page. Cursor/chunk persistence belongs in the same
/// Worker transaction as these effects. Absence needs a HEAD, not an omitted
/// key in a possibly truncated page, so it is handled separately below.
///
/// A listed id outside the mark whose `Deleted` history names the same R2
/// incarnation (equal recorded upload time, both read from R2 listings) was
/// not removed by the acknowledged delete. It is retried only after the same
/// `deletion_claim_check` an ordinary claim uses, against contributors read
/// in this transaction, and only through a new `Claimed` batch `retry_batch`
/// whose fence refuses new references until the Worker's delete phase removes
/// the object. Any other upload time is a newer incarnation and is treated as
/// an ordinary listing. Without `retry_batch` the object and its history stay
/// for a later scan.
pub fn scan_merge(
    s: &impl Store,
    listed: &[Object],
    now: u64,
    retry_batch: Option<Id>,
) -> Result<ScanMerge> {
    let ids: Vec<_> = listed.iter().map(|o| o.id).collect();
    let mark = s.mark_for(&ids)?.ok_or(Refusal::SetCorrupt)?;
    ids_valid(&mark.ids)?;
    if !listed.windows(2).all(|w| w[0].id < w[1].id) {
        return invalid();
    }
    let previous: BTreeMap<_, _> = s
        .candidates_for(&ids)?
        .into_iter()
        .map(|c| (c.object.id, c))
        .collect();
    let deletions = s.deletion_facts(&ids)?;
    let mut effects = vec![];
    let mut retry = vec![];
    for object in listed {
        let id = object.id;
        if mark.ids.binary_search(&id).is_ok() {
            continue;
        }
        if let Some(fact) = deletions.get(&id) {
            if fact.state != DeleteState::Deleted {
                continue;
            }
            if fact.incarnation == Some(object.uploaded_at) {
                retry.push((fact.batch_id, id));
                continue;
            }
        }
        if previous.get(&id).is_some_and(|c| c.abandoned) {
            continue;
        }
        if !previous.contains_key(&id)
            && object.uploaded_at >= mark.at.saturating_sub(MAX_EDGE_UPLOAD_MS)
        {
            continue;
        }
        let first_seen = previous.get(&id).map(|c| c.first_seen).unwrap_or(mark.at);
        effects.push(Effect::ScanCandidate(Candidate {
            object: object.clone(),
            first_seen,
            uncharged: s.uncharged(id)?,
            abandoned: false,
        }));
    }
    let Some(batch_id) = retry_batch.filter(|_| !retry.is_empty()) else {
        return Ok(ScanMerge {
            effects,
            retried: vec![],
            halt: None,
        });
    };
    if s.deletion(batch_id)?.is_some() {
        return invalid();
    }
    let retry_ids: Vec<_> = retry.iter().map(|(_, id)| *id).collect();
    let contributors = contributors_for(s, now, &retry_ids)?;
    let mut moved: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    for (from, id) in retry {
        match deletion_claim_check(&contributors, id) {
            ClaimCheck::Halt(kind) => {
                let mut r = s.registers()?;
                r.halted = true;
                return Ok(ScanMerge {
                    effects: vec![Effect::Registers(r)],
                    retried: vec![],
                    halt: Some(kind),
                });
            }
            // Pinned, recently pinned or claimed for upload: keep the object
            // and its history. A later scan decides again.
            ClaimCheck::Drop | ClaimCheck::Anomaly => {}
            ClaimCheck::Eligible => {
                moved.entry(from).or_default().insert(id);
            }
        }
    }
    let mut members = vec![];
    for (from, ids) in moved {
        let mut d = s.deletion(from)?.ok_or(Refusal::SetCorrupt)?;
        let (out, keep): (Vec<_>, Vec<_>) = d
            .members
            .into_iter()
            .partition(|m| ids.contains(&m.object.id));
        if out.len() != ids.len() {
            return Err(Refusal::SetCorrupt);
        }
        members.extend(out);
        if keep.is_empty() {
            effects.push(Effect::RemoveDeletion(from));
        } else {
            d.members = keep;
            effects.push(Effect::Deletion(d));
        }
    }
    if members.is_empty() {
        return Ok(ScanMerge {
            effects,
            retried: vec![],
            halt: None,
        });
    }
    members.sort_by_key(|m| m.object.id);
    let retried = members.iter().map(|m| m.object.id).collect();
    // The earlier batch already released these members' quota, so the retry
    // batch starts decremented and `confirm_delete` changes no register.
    effects.push(Effect::Deletion(Deletion {
        batch_id,
        members,
        state: DeleteState::Claimed,
        decremented: true,
        deleted_at: None,
    }));
    Ok(ScanMerge {
        effects,
        retried,
        halt: None,
    })
}

/// Only a completed scan consumes events. In particular, abandoning a mark
/// leaves both the old candidates and watermark intact.
pub fn complete_scan(s: &impl Store) -> Result<Vec<Effect>> {
    let m = s.mark_for(&[])?.ok_or(Refusal::SetCorrupt)?;
    let mut r = s.registers()?;
    if r.halted {
        return Err(Refusal::SetCorrupt);
    }
    r.watermark = m.seq;
    let remove = s
        .event_batches()?
        .into_iter()
        .filter(|b| {
            matches!(b.state, BatchState::Committed | BatchState::Resolved) && b.named_seq <= m.seq
        })
        .map(|b| b.key)
        .collect();
    Ok(vec![
        Effect::CompleteCandidates,
        Effect::Registers(r),
        Effect::PrunePinEvents(m.seq),
        batch_effect(s, vec![], remove)?,
    ])
}

/// A missing listing entry is not absence evidence. The Worker HEADs these
/// candidates before completing the scan and passes only confirmed absences.
/// This convenience call classifies the first bounded input range, not the
/// whole backlog. SQL drivers must advance by the input range's final id.
pub fn missing_candidates(s: &impl Store) -> Result<Vec<Candidate>> {
    missing_candidates_page(s, None, CLEANUP_WINDOW)
}

/// Classify one candidate range; callers advance by the input range's final id,
/// even when no missing candidate is returned.
pub fn missing_candidates_page(
    s: &impl Store,
    after: Option<Id>,
    limit: usize,
) -> Result<Vec<Candidate>> {
    let candidates = s.candidate_page(after, limit)?;
    missing_from(s, candidates)
}

pub fn missing_from(s: &impl Store, candidates: Vec<Candidate>) -> Result<Vec<Candidate>> {
    if candidates.is_empty() {
        return Ok(vec![]);
    }
    let mut ids: Vec<_> = candidates.iter().map(|c| c.object.id).collect();
    ids.sort_unstable();
    let mark = s.mark_for(&ids)?.ok_or(Refusal::SetCorrupt)?;
    let scanned = s.scanned_for(&ids)?;
    let deleting = s.deletion_facts(&ids)?;
    Ok(candidates
        .into_iter()
        .filter(|c| {
            !c.abandoned
                && !scanned.contains(&c.object.id)
                && !deleting.contains_key(&c.object.id)
                && mark.ids.binary_search(&c.object.id).is_err()
        })
        .collect())
}

/// Record a HEAD-confirmed absence. The HEAD ran before this transaction, so
/// the id may have been claimed and uploaded again since; an open claim batch
/// naming it or any current contributor means the absence no longer describes
/// the object, and nothing is recorded. The record is a `Deleted` batch with
/// no `deleted_at`: it names no incarnation, so neither a scan retry nor
/// deletion verification can ever match an object uploaded after the HEAD.
pub fn confirm_missing(s: &impl Store, id: Id, batch_id: Id, now: u64) -> Result<Vec<Effect>> {
    if s.deletion(batch_id)?.is_some() || s.deletion_facts(&[id])?.contains_key(&id) {
        return Ok(vec![]);
    }
    let c = missing_from(s, s.candidates_for(&[id])?)?
        .into_iter()
        .find(|c| c.object.id == id)
        .ok_or(Refusal::InvalidInput)?;
    for key in s.open_batches()? {
        let b = s.batch(key)?.ok_or(Refusal::SetCorrupt)?;
        if b.claims.iter().any(|claim| claim.object_id == id) {
            return Ok(vec![]);
        }
    }
    if !contributors_for(s, now, &[id])?.is_empty() {
        return Ok(vec![]);
    }
    let mut r = s.registers()?;
    if !c.uncharged {
        r.used_bytes = sub(r.used_bytes, c.object.wire_len)?;
        r.claimed_bytes = sub(r.claimed_bytes, c.object.wire_len)?;
        r.claimed_objects = sub(r.claimed_objects, 1)?;
        if c.abandoned {
            r.abandoned_kept_bytes = sub(r.abandoned_kept_bytes, c.object.wire_len)?;
            r.abandoned_kept_objects = sub(r.abandoned_kept_objects, 1)?;
        }
    }
    Ok(vec![
        Effect::Registers(r),
        Effect::RemoveCandidate(id),
        Effect::RemoveUncharged(id),
        Effect::Deletion(Deletion {
            batch_id,
            members: vec![c],
            state: DeleteState::Deleted,
            decremented: true,
            deleted_at: None,
        }),
    ])
}

/// Observations come from the next listing (or a confirming HEAD). A member is
/// gone when R2 reports it absent or lists an upload time other than the
/// recorded incarnation's; both times come from R2, so no Durable Object clock
/// takes part. A recorded absence names no incarnation and so verifies on any
/// observation.
pub fn verify_deletion(
    s: &impl Store,
    batch_id: Id,
    observations: &[(Id, Option<u64>)],
) -> Result<Vec<Effect>> {
    let Some(d) = s.deletion(batch_id)? else {
        return Ok(vec![]);
    };
    if d.state != DeleteState::Deleted {
        return invalid();
    }
    let verified = d.members.iter().all(|m| {
        let recorded = d.incarnation(m);
        observations
            .iter()
            .any(|(id, at)| *id == m.object.id && (at.is_none() || *at != recorded))
    });
    Ok(if verified {
        vec![Effect::RemoveDeletion(batch_id)]
    } else {
        vec![]
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimCheck {
    Eligible,
    Drop,
    Anomaly,
    Halt(ContributorKind),
}
pub fn deletion_claim_check(contributors: &[Contributor], id: Id) -> ClaimCheck {
    use ContributorKind::*;
    let hits: BTreeSet<_> = contributors
        .iter()
        .filter(|c| c.ids.binary_search(&id).is_ok())
        .map(|c| c.kind)
        .collect();
    for kind in [E1, C1, C2, C5, C6, C7, C8] {
        if hits.contains(&kind) {
            return ClaimCheck::Halt(kind);
        }
    }
    if hits.contains(&C3) || hits.contains(&E2) {
        return ClaimCheck::Drop;
    }
    if hits.contains(&C4) {
        return ClaimCheck::Anomaly;
    }
    ClaimCheck::Eligible
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteClaim {
    pub effects: Vec<Effect>,
    pub anomalies: Vec<Id>,
}
/// Decide the first bounded candidate range. SQL drivers use
/// `claim_deletion_range` and persist its continuation when no batch is ready.
pub fn claim_deletion(s: &impl Store, batch_id: Id, now: u64) -> Result<DeleteClaim> {
    claim_deletion_range(s, batch_id, now, None).map(|(claim, _)| claim)
}

/// Inspect one bounded range, using one lookahead to distinguish an exact final
/// window from more input. A range with more input must be resumed even when
/// every member was pinned or young and no deletion batch was produced.
pub fn claim_deletion_range(
    s: &impl Store,
    batch_id: Id,
    now: u64,
    after: Option<Id>,
) -> Result<(DeleteClaim, Option<Id>)> {
    let mut r = s.registers()?;
    if r.halted {
        return Err(Refusal::SetCorrupt);
    }
    if s.deletion(batch_id)?.is_some() {
        return Ok((
            DeleteClaim {
                effects: vec![],
                anomalies: vec![],
            },
            None,
        ));
    }
    let mut candidates = s.candidate_page(after, CLEANUP_WINDOW + 1)?;
    candidates.sort_by_key(|c| c.object.id);
    let more = candidates.len() > CLEANUP_WINDOW;
    candidates.truncate(CLEANUP_WINDOW);
    let resume = more.then(|| candidates.last().unwrap().object.id);
    let ids: Vec<_> = candidates.iter().map(|c| c.object.id).collect();
    let contributors = match contributors_for(s, now, &ids) {
        Ok(c) => c,
        Err(_) => {
            r.halted = true;
            return Ok((
                DeleteClaim {
                    effects: vec![Effect::Registers(r)],
                    anomalies: vec![],
                },
                None,
            ));
        }
    };
    let existing = s.deletion_facts(&ids)?;
    let mut effects = vec![];
    let mut members = vec![];
    let mut anomalies = vec![];
    // An abandoned candidate carries a kept charge (`abandoned_kept_*`) that
    // settlement added when it found the upload in R2. Dropping the candidate
    // without deleting the object leaves the object charged as an ordinary
    // one, so the kept charge must be released with the candidate record, or
    // it is never released: the object's later deletion takes the ordinary
    // path. Releases are summed and applied only if no later hit halts the
    // page, because a halt discards the candidate removals.
    let mut released_bytes = 0;
    let mut released_objects = 0;
    let mut drop_candidate = |c: &Candidate, effects: &mut Vec<Effect>| -> Result<()> {
        if c.abandoned && !c.uncharged {
            released_bytes = add(released_bytes, c.object.wire_len)?;
            released_objects = add(released_objects, 1)?;
        }
        effects.push(Effect::RemoveCandidate(c.object.id));
        Ok(())
    };
    for c in candidates {
        if members.len() == 1000 {
            break;
        }
        if !c.abandoned && !sighting_grace_passed(c.first_seen, now)? {
            continue;
        }
        if existing.contains_key(&c.object.id) {
            drop_candidate(&c, &mut effects)?;
            continue;
        }
        match deletion_claim_check(&contributors, c.object.id) {
            ClaimCheck::Halt(_) => {
                r.halted = true;
                return Ok((
                    DeleteClaim {
                        effects: vec![Effect::Registers(r)],
                        anomalies,
                    },
                    None,
                ));
            }
            ClaimCheck::Anomaly => {
                anomalies.push(c.object.id);
                drop_candidate(&c, &mut effects)?;
            }
            ClaimCheck::Drop => drop_candidate(&c, &mut effects)?,
            ClaimCheck::Eligible => {
                effects.push(Effect::RemoveCandidate(c.object.id));
                members.push(c);
            }
        }
    }
    if released_objects != 0 {
        r.abandoned_kept_bytes = sub(r.abandoned_kept_bytes, released_bytes)?;
        r.abandoned_kept_objects = sub(r.abandoned_kept_objects, released_objects)?;
        if members.is_empty() {
            effects.push(Effect::Registers(r.clone()));
        }
    }
    if !members.is_empty() {
        // No counters move until every deletion claim check has passed. If a
        // later check finds the candidate still referenced and returns `Halt`,
        // the page stops without installing a partial batch.
        for c in members.iter().filter(|c| !c.uncharged) {
            r.deleting_bytes = add(r.deleting_bytes, c.object.wire_len)?;
            r.deleting_objects = add(r.deleting_objects, 1)?;
            if c.abandoned {
                r.abandoned_kept_bytes = sub(r.abandoned_kept_bytes, c.object.wire_len)?;
                r.abandoned_kept_objects = sub(r.abandoned_kept_objects, 1)?;
            }
        }
        effects.push(Effect::Registers(r));
        effects.push(Effect::Deletion(Deletion {
            batch_id,
            members,
            state: DeleteState::Claimed,
            decremented: false,
            deleted_at: None,
        }));
    }
    Ok((DeleteClaim { effects, anomalies }, resume))
}
pub fn intent_written(s: &impl Store, batch_id: Id) -> Result<Vec<Effect>> {
    let mut d = s.deletion(batch_id)?.ok_or(Refusal::InvalidInput)?;
    if d.state != DeleteState::Claimed {
        return Ok(vec![]);
    }
    d.state = DeleteState::IntentWritten;
    Ok(vec![Effect::Deletion(d)])
}
/// Called after R2 acknowledged the delete. The batch flag, rather than the
/// caller's retry counter, guards the one quota decrement. A retry batch is
/// created already decremented and only changes state here.
pub fn confirm_delete(s: &impl Store, batch_id: Id, now: u64) -> Result<Vec<Effect>> {
    let mut d = s.deletion(batch_id)?.ok_or(Refusal::InvalidInput)?;
    if d.state == DeleteState::Claimed {
        return invalid();
    }
    if d.state == DeleteState::Deleted {
        return Ok(vec![]);
    }
    let mut r = s.registers()?;
    if r.halted {
        return Err(Refusal::SetCorrupt);
    }
    let mut effects = vec![];
    if !d.decremented {
        let bytes = d
            .members
            .iter()
            .filter(|m| !m.uncharged)
            .try_fold(0, |n, m| add(n, m.object.wire_len))?;
        r.used_bytes = sub(r.used_bytes, bytes)?;
        r.claimed_bytes = sub(r.claimed_bytes, bytes)?;
        r.deleting_bytes = sub(r.deleting_bytes, bytes)?;
        let count = d.members.iter().filter(|m| !m.uncharged).count() as u64;
        r.claimed_objects = sub(r.claimed_objects, count)?;
        r.deleting_objects = sub(r.deleting_objects, count)?;
        d.decremented = true;
        effects.push(Effect::Registers(r));
    }
    d.state = DeleteState::Deleted;
    d.deleted_at = Some(now);
    for m in &d.members {
        effects.push(Effect::RemoveUncharged(m.object.id));
    }
    effects.push(Effect::Deletion(d));
    Ok(effects)
}

#[cfg(test)]
mod i3;
#[cfg(test)]
mod tests;
