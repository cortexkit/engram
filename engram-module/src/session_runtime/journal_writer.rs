//! Collect cumulative session suffixes under their lanes and publish them
//! together without holding any conversation's lane over the network.

mod budget;

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppendStop {
    BeforeSend,
    BeforeConfirmation,
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_APPEND_STOP: std::cell::Cell<Option<AppendStop>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn stop_for_test(at: AppendStop) {
    TEST_APPEND_STOP.with(|stop| {
        if stop.get() == Some(at) {
            stop.set(None);
            panic!("interrupted journal append");
        }
    });
}

use super::{
    fold,
    scheduler::{session_recovery_now_ms, writer_ready},
};
use crate::{
    cloud::{CloudError, CloudTarget},
    keystore::Keystore,
    session, EngramState,
};
use engram_core::{
    cloud::v3::{
        journal::{
            self, BaseHead, Endpoint, EntryBase, EntryDraft, JournalHeader, StreamSpan, TrustedBase,
        },
        journal_wire::{AppendEntry, JournalObject, JournalReply, JournalRequest, TailView},
        session::Hex,
    },
    envelope::{self, Encoding, ObjectContext, ObjectType},
    session_index::{parse_record_frame_prefix, RunningSha256},
};
use engram_store::{EngramStore, SessionCloudTail, SessionHistoryGeneration};
use session::device_lease::{self, JournalBinding};
use std::{collections::BTreeMap, sync::Mutex};

type Session = [u8; 16];
const CADENCE_MS: u64 = 5 * 60 * 1000;
const GATE_BACKOFF_MS: u64 = 60 * 60 * 1000;
const CONTAINER_AGE_MS: u64 = 2 * 60 * 60 * 1000;
const MAX_CONTAINER_SHIFT_MS: u64 = 20 * 60 * 1000;
// The format identifier, journal header, entry count and signature surround the
// individually length-prefixed entries. Leave room for all fixed fields.
const JOURNAL_OVERHEAD: usize = 4 + 16 + 16 + 8 + 16 + 4 + 32 + 8 + 1 + 64;

#[derive(Default)]
pub(super) struct Cadence(Mutex<Clock>);

#[derive(Default)]
struct Clock {
    identity: Option<(Session, Session)>,
    closed_at: Option<u64>,
    read_gate: bool,
    last_pass: Option<u64>,
}

impl Cadence {
    fn with_clock<T>(&self, ks: &Keystore, apply: impl FnOnce(&mut Clock) -> T) -> T {
        let mut clock = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let identity = Some((ks.account_id, ks.device_pseudonym));
        if clock.identity != identity {
            *clock = Clock {
                identity,
                ..Clock::default()
            };
        }
        apply(&mut clock)
    }

    pub(super) fn open(&self, ks: &Keystore, state: &EngramState, now: u64) -> bool {
        self.with_clock(ks, |clock| {
            if !clock.read_gate {
                clock.closed_at = state
                    .keystore
                    .as_ref()
                    .and_then(|file| {
                        budget::Budget::load(file.data_dir(), ks.device_pseudonym, now).ok()
                    })
                    .and_then(|budget| budget.gate_closed_at());
                clock.read_gate = true;
            }
            !waiting(clock.closed_at, now, GATE_BACKOFF_MS)
        })
    }

    pub(super) fn due(&self, ks: &Keystore, now: u64) -> bool {
        self.with_clock(ks, |clock| !waiting(clock.last_pass, now, CADENCE_MS))
    }

    pub(super) fn start(&self, ks: &Keystore, now: u64) {
        self.with_clock(ks, |clock| clock.last_pass = Some(now));
    }

    fn close(&self, ks: &Keystore, now: u64) {
        self.with_clock(ks, |clock| {
            clock.closed_at = Some(now);
            clock.read_gate = true;
        });
    }

    #[cfg(test)]
    pub(crate) fn close_for_test(&self, ks: &Keystore) {
        self.close(ks, session_recovery_now_ms());
    }

    #[cfg(test)]
    pub(crate) fn age_for_test(&self, ks: &Keystore, ms: u64) {
        self.with_clock(ks, |clock| {
            for time in [&mut clock.closed_at, &mut clock.last_pass]
                .into_iter()
                .flatten()
            {
                *time = time.saturating_sub(ms);
            }
        });
    }
}

fn waiting(since: Option<u64>, now: u64, interval: u64) -> bool {
    since
        .and_then(|start| now.checked_sub(start))
        .is_some_and(|age| age < interval)
}

pub(super) fn container_due(id: Session, since: u64, now: u64) -> bool {
    let shift =
        u64::from_le_bytes(id[..8].try_into().expect("eight bytes")) % MAX_CONTAINER_SHIFT_MS;
    !waiting(Some(since), now, CONTAINER_AGE_MS + shift)
}

pub(super) enum Dispatch {
    Unchanged,
    Container,
    Journal { due: bool },
    Wait,
}

/// Classify a candidate before the journal takes its lane. A journal only replaces a
/// routine flush; recovery, explicit covers and retention still take the
/// ordinary writer, even with no new records beyond an existing journal.
pub(super) fn dispatch(
    target: &CloudTarget,
    ks: &Keystore,
    store: &EngramStore,
    row: &engram_store::LeaseRow,
    now: u64,
) -> Dispatch {
    let id = row.session_ref;
    if row.state != engram_store::LeaseState::Active {
        return Dispatch::Unchanged;
    }
    let Ok(runtime) = target.session_runtime(ks.account_id) else {
        return Dispatch::Unchanged;
    };
    let lease = match runtime.try_lock() {
        Ok(lease) => lease,
        // Another chat is being taken into use. The next look decides; an ordinary
        // save of every chat would be the expensive answer.
        Err(std::sync::TryLockError::WouldBlock) => return Dispatch::Wait,
        Err(std::sync::TryLockError::Poisoned(_)) => return Dispatch::Unchanged,
    };
    let Some((_, binding)) = lease.journal_binding(id, row.classification_term.unwrap_or(0)) else {
        return Dispatch::Unchanged;
    };
    drop(lease);
    let Ok(journal) = fold::read_fold_journal(store, id) else {
        return Dispatch::Unchanged;
    };
    if journal.writer_stop().is_some()
        || journal.writer_retry.is_some()
        || journal.replan_pending
        || journal.history_unrepairable.is_some()
        || journal.flush_backlog
        || journal.flush_requested
        || journal.checkpoint_batch.is_some()
        || journal.fold_claim.is_some()
        || !journal.publications.is_empty()
        || journal.first_copy_through.is_some()
        || !matches!(store.session_cas_intent_v3(id), Ok(None))
        || !matches!(store.pending_writer_fold_plan(id), Ok(None))
        || !matches!(store.deferred_receiver_replacement(id), Ok(None))
        || !matches!(store.session_replacement_intent(id), Ok(None))
        || !matches!(store.compaction_cursor(id), Ok(None))
        || !matches!(store.session_cut_fence(id), Ok(None))
    {
        return Dispatch::Unchanged;
    }
    if !matches!(fold::session_trim_pending(store, id), Ok(false))
        || !matches!(store.session_discard_upload_pending(id), Ok(false))
    {
        return Dispatch::Container;
    }
    let Ok(last_seq) = store.session_wal_watermark(id) else {
        return Dispatch::Unchanged;
    };
    if last_seq <= journal.confirmed_last_seq {
        return Dispatch::Wait;
    }
    if unfinished_container_tail(store, id, journal.confirmed_last_seq) {
        return Dispatch::Container;
    }
    let counters = store.writer_fold_state(id);
    if binding.header_interval >= engram_core::cloud::token::HEADER_INTERVAL_LIMIT
        || !matches!(counters, Ok(counters) if counters.as_ref().is_none_or(|c| c.barrier_count < session::writer::FOLD_BARRIERS && c.tail_bytes < session::writer::FOLD_TAIL_BYTES))
    {
        return Dispatch::Container;
    }
    let tail_seq = binding.tail.map_or(0, |tail| tail.last_seq);
    let since = match journal.outside_container_since_unix_ms {
        Some(since) => since,
        None if tail_seq > journal.confirmed_last_seq => return Dispatch::Container,
        None => {
            let Ok(_lock) = fold::FOLD_RECOVERY_LANE.try_lock() else {
                return Dispatch::Wait;
            };
            let Ok(mut current) = fold::read_fold_journal(store, id) else {
                return Dispatch::Unchanged;
            };
            match current.outside_container_since_unix_ms {
                Some(since) => since,
                None => {
                    current.start_container_clock(now, last_seq);
                    if fold::write_fold_journal(store, id, &current).is_err() {
                        return Dispatch::Unchanged;
                    }
                    now
                }
            }
        }
    };
    if container_due(id, since, now) {
        return Dispatch::Container;
    }
    if last_seq <= tail_seq {
        return Dispatch::Wait;
    }
    Dispatch::Journal {
        due: writer_ready(store, id, now).is_some(),
    }
}

fn unfinished_container_tail(store: &EngramStore, id: Session, covered: u64) -> bool {
    // Let the ordinary writer settle a claim or an already uploaded slab
    // before putting the same records into a journal. Only tails outside the
    // confirmed head are recovery work; covered receipts can remain cached.
    !matches!(store.pending_tail_claim(id), Ok(claim) if claim.as_ref().is_none_or(|claim| claim.last_seq <= covered))
        || !matches!(store.completed_tail_uploads(id), Ok(tails) if tails.iter().all(|tail| tail.claim.last_seq <= covered))
}

struct Cut {
    append: AppendEntry,
    binding: JournalBinding,
    generation: SessionHistoryGeneration,
    base: EntryBase,
    records: Vec<u8>,
    spans: BTreeMap<String, StreamSpan>,
    prior: BTreeMap<String, RunningSha256>,
}

impl Cut {
    fn encoded_len(&self) -> usize {
        16 + 1
            + 16 * usize::from(self.base.copy_id.is_some())
            + 1
            + 56 * usize::from(matches!(self.base.head, BaseHead::Saved { .. }))
            + 3 * 8
            + 2
            + self.records.len()
            + self
                .spans
                .keys()
                .map(|label| 1 + label.len() + 2 * (8 + 32))
                .sum::<usize>()
    }

    fn draft(&self) -> EntryDraft<'_> {
        EntryDraft {
            base: self.base,
            first_seq: self.base.last_seq + 1,
            last_seq: self.append.last_seq,
            streams: self.spans.clone(),
            records: &self.records,
        }
    }

    fn note(&self, object_id: Session) -> SessionCloudTail {
        SessionCloudTail {
            object_id,
            copy_id: self.base.copy_id,
            base_head: self.append.head.clone(),
            last_seq: self.append.last_seq,
            stream_ends: self
                .spans
                .iter()
                .map(|(stream, span)| (stream.clone(), span.after.offset))
                .collect(),
        }
    }
}

enum Collect {
    Cut(Box<Cut>),
    Skip,
    Container,
}

fn collect(
    state: &EngramState,
    store: &EngramStore,
    runtime: &Mutex<device_lease::DeviceLease>,
    term: u64,
    id: Session,
) -> Collect {
    let lane = state.session_lane_for(id);
    let Ok(_guard) = lane.try_lock() else {
        lane.wake_scheduler_when_released();
        return Collect::Skip;
    };
    if lane.verification_pending() || !matches!(store.session_cloud_writer_refusal(id), Ok(None)) {
        return Collect::Skip;
    }
    let Ok(lease) = runtime.try_lock() else {
        return Collect::Skip;
    };
    let Some((bind_gen, binding)) = lease.journal_binding(id, term) else {
        return Collect::Container;
    };
    drop(lease);
    let Ok(journal) = fold::read_fold_journal(store, id) else {
        return Collect::Container;
    };
    let Ok(last_seq) = store.session_wal_watermark(id) else {
        return Collect::Container;
    };
    let base_seq = journal.confirmed_last_seq;
    let previous = binding.tail.and_then(|tail| tail.object_id());
    let tail_seq = binding.tail.map_or(0, |tail| tail.last_seq);
    if last_seq <= base_seq.max(tail_seq) {
        return Collect::Skip;
    }
    if unfinished_container_tail(store, id, base_seq) {
        return Collect::Container;
    }
    if journal.flush_requested || journal.flush_backlog || journal.writer_retry.is_some() {
        return Collect::Container;
    }
    match cut(store, id, bind_gen, binding, base_seq, last_seq, previous) {
        Some(cut) => Collect::Cut(Box::new(cut)),
        None => Collect::Container,
    }
}

fn cut(
    store: &EngramStore,
    id: Session,
    bind_gen: u64,
    binding: JournalBinding,
    base_seq: u64,
    last_seq: u64,
    previous: Option<Session>,
) -> Option<Cut> {
    let generation = store.session_history_generation(id).ok()?;
    let head = &binding.head;
    let receipt = if head.seq == 0 {
        if base_seq != 0 {
            return None;
        }
        None
    } else {
        let receipt = store.session_history_receipt(id).ok()??;
        if receipt.covered_seq != base_seq
            || receipt.token_seq != head.seq
            || head.token_object_id?.0 != receipt.token_id
            || head.header_hash?.0 != receipt.header_hash
            || head.token_digest?.0 != receipt.token_hash
        {
            return None;
        }
        Some(receipt)
    };
    let copy_id = binding.tail.and_then(|row| row.copy_id);
    let base = EntryBase {
        session_ref: id,
        copy_id: copy_id.map(|copy| copy.0),
        head: receipt
            .as_ref()
            .map_or(BaseHead::Empty, |receipt| BaseHead::Saved {
                seq: receipt.token_seq,
                token_object_id: receipt.token_id,
                header_hash: receipt.header_hash,
            }),
        last_seq: base_seq,
    };
    let (through, records) = store
        .read_session_wal_packed(id, base_seq + 1, last_seq, journal::MAX_ENTRY_BYTES)
        .ok()?;
    if through != last_seq || records.len() > journal::MAX_ENTRY_BYTES {
        return None;
    }
    let mut ranges = BTreeMap::<&str, (u64, u64)>::new();
    let mut rest = records.as_slice();
    while !rest.is_empty() {
        let (record, next) = parse_record_frame_prefix(rest).ok()?;
        let end = record.offset.checked_add(record.payload.len() as u64)?;
        let range = ranges
            .entry(record.stream)
            .or_insert((record.offset, record.offset));
        if range.1 != record.offset {
            return None;
        }
        range.1 = end;
        rest = next;
    }
    let mut spans = BTreeMap::new();
    let mut prior = BTreeMap::new();
    for (stream, (first, last)) in ranges {
        let proof = receipt
            .as_ref()
            .and_then(|receipt| receipt.streams.iter().find(|saved| saved.label == stream));
        if proof.map_or(0, |proof| proof.end) != first {
            return None;
        }
        let before = index_state(store, id, stream, first)?;
        let after = index_state(store, id, stream, last)?;
        let digest = before.finish();
        if proof.is_some_and(|proof| digest != proof.digest) {
            return None;
        }
        spans.insert(
            stream.to_owned(),
            StreamSpan {
                before: Endpoint {
                    offset: first,
                    digest,
                },
                after: Endpoint {
                    offset: last,
                    digest: after.finish(),
                },
            },
        );
        prior.insert(stream.to_owned(), before);
    }
    let cut = Cut {
        append: AppendEntry {
            session_ref: Hex(id),
            copy_id,
            bind_gen,
            head: head.clone(),
            previous: previous.map(Hex),
            base_last_seq: base_seq,
            last_seq,
            tail_read: previous.map(Hex),
        },
        binding,
        generation,
        base,
        records,
        spans,
        prior,
    };
    (cut.encoded_len() <= journal::MAX_ENTRY_BYTES).then_some(cut)
}

fn index_state(store: &EngramStore, id: Session, stream: &str, end: u64) -> Option<RunningSha256> {
    if end == 0 {
        return Some(RunningSha256::new());
    }
    let saved = store.session_stream_midstate(id, stream, end).ok()??;
    RunningSha256::from_parts(saved.sha_chaining, &saved.sha_tail, end)
}

pub(super) fn run(
    state: &EngramState,
    target: &CloudTarget,
    ks: &Keystore,
    store: &EngramStore,
    ids: Vec<Session>,
) -> Vec<Session> {
    let now = session_recovery_now_ms();
    let account = ks.account_id;
    if state.upload_gate().hold(account).is_some()
        || !matches!(store.backup_wipe_unfinished(), Ok(false))
    {
        return Vec::new();
    }
    let Ok(runtime) = target.session_runtime(account) else {
        return ids;
    };
    let authority = runtime.lock().ok().and_then(|lease| lease.writer().ok());
    let Some((term, instance)) = authority else {
        return ids;
    };
    let Some(keystore_file) = state.keystore.as_ref() else {
        return ids;
    };
    let Ok(mut budget) = budget::Budget::load(keystore_file.data_dir(), ks.device_pseudonym, now)
    else {
        return ids;
    };
    if budget.remaining() == 0 {
        return ids;
    }
    let mut fallback = Vec::new();
    let mut cuts = Vec::<Cut>::new();
    let mut total = JOURNAL_OVERHEAD;
    for id in ids {
        match collect(state, store, &runtime, term, id) {
            Collect::Skip => continue,
            Collect::Container => fallback.push(id),
            Collect::Cut(cut) => {
                let bytes = cut.encoded_len();
                total += 4 + bytes;
                let position = cuts.partition_point(|other| other.encoded_len() <= bytes);
                cuts.insert(position, *cut);
                while cuts.len() > journal::MAX_ENTRIES || total > journal::MAX_PLAINTEXT_BYTES {
                    let largest = cuts.pop().expect("overfull journal has an entry");
                    total -= 4 + largest.encoded_len();
                    fallback.push(largest.base.session_ref);
                }
            }
        }
    }
    if cuts.is_empty() {
        return fallback;
    }
    state.session_background.journal_cadence.start(ks, now);
    let target = &target.clone().with_upload_stop(state.upload_stop(account));
    let header = JournalHeader {
        account,
        device: ks.device_pseudonym,
        term,
        instance,
        account_generation: ks.account_generation,
        control_head: ks.control_head,
        time_ms: now,
    };
    let accepted = match publish(
        target,
        ks,
        store,
        header,
        &mut budget,
        &mut cuts,
        &mut fallback,
    ) {
        Ok(accepted) => accepted,
        Err(error) => {
            if gate_closed(&error) {
                let now = session_recovery_now_ms();
                state.session_background.journal_cadence.close(ks, now);
                // Keep the backoff even if this process stops before its
                // ordinary fallback jobs finish.
                let _ = budget.close_gate(now);
            }
            tracing::debug!(
                ?error,
                "journal was not confirmed; saving containers instead"
            );
            fallback.extend(cuts.into_iter().map(|cut| cut.base.session_ref));
            return fallback;
        }
    };
    for cut in cuts {
        let id = cut.base.session_ref;
        if !accepted.sessions.contains(&Hex(id)) {
            fallback.push(id);
            continue;
        }
        if let Ok(mut lease) = runtime.lock() {
            if lease
                .journal_binding(id, term)
                .is_some_and(|(generation, current)| {
                    generation == cut.append.bind_gen && current == cut.binding
                })
            {
                let observed = JournalBinding {
                    tail: Some(TailView {
                        copy_id: cut.append.copy_id,
                        object: Some(accepted.object),
                        last_seq: cut.append.last_seq,
                    }),
                    ..cut.binding
                };
                lease.set_journal_binding(id, term, cut.append.bind_gen, observed);
                lease.acknowledged_tail(
                    id,
                    term,
                    cut.append
                        .tail_read
                        .map(|object| (cut.append.bind_gen, object)),
                );
            }
        }
        let confirmation =
            store.confirm_session_cloud_tail(id, accepted.object.object_id.0, instance);
        if !matches!(confirmation, Ok(true)) {
            // A covering save or deletion may already have removed the note.
            // A fresh decision by the ordinary writer is also safe here.
            fallback.push(id);
        }
    }
    fallback
}

struct Accepted {
    object: JournalObject,
    sessions: Vec<Hex<16>>,
}

fn gate_closed(error: &CloudError) -> bool {
    use engram_core::cloud::v3::refusal::{Refusal, RefusalReply};
    let CloudError::Rejected(status, body) = error else {
        return false;
    };
    RefusalReply::decode(*status, body.as_bytes())
        .is_some_and(|reply| reply.code == Refusal::TailReadersPending)
        || (*status == 404 && body.trim().eq_ignore_ascii_case("not found"))
        || (*status == 400
            && (body.contains("unknown operation")
                || body.contains("unknown_operation")
                || body.contains("unknown variant")
                || body.contains("invalid_input")))
}

fn publish(
    target: &CloudTarget,
    ks: &Keystore,
    store: &EngramStore,
    header: JournalHeader,
    budget: &mut budget::Budget,
    cuts: &mut Vec<Cut>,
    fallback: &mut Vec<Session>,
) -> Result<Accepted, CloudError> {
    let account = ks.account_id;
    let invalid = |message: &str| CloudError::Http(message.into());
    let (key_epoch, bmk) = ks
        .write_key()
        .ok_or_else(|| invalid("journal sealing key unavailable"))?;
    let object_id = session::writer::fresh_object_id();
    let context = ObjectContext {
        account_id: account,
        keyset_id: ks.keyset_id,
        object_id,
        object_type: ObjectType::Slab,
        key_epoch,
        encoding: Encoding::Zstd,
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let bytes = loop {
        if cuts.is_empty() {
            return Err(invalid("journal upload budget exhausted"));
        }
        let drafts: Vec<_> = cuts
            .iter()
            .map(|cut| {
                (
                    cut.draft(),
                    TrustedBase {
                        base: cut.base,
                        streams: &cut.prior,
                    },
                )
            })
            .collect();
        let entries: Vec<_> = drafts.iter().map(|(draft, base)| (draft, base)).collect();
        let plaintext = journal::encode_signed(header, &entries, &key).map_err(|_| {
            invalid("journal entries did not match their indexed stream boundaries")
        })?;
        let mut nonce = [0; 24];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| invalid("journal sealing nonce unavailable"))?;
        let wire = envelope::seal(&bmk, &context, &nonce, &plaintext)
            .map_err(|error| CloudError::Http(format!("journal sealing failed: {error:?}")))?;
        if wire.len() as u64 <= budget.remaining().min(journal::MAX_WIRE_BYTES) {
            break wire;
        }
        let largest = cuts.pop().expect("nonempty journal");
        fallback.push(largest.base.session_ref);
    };
    let object = JournalObject {
        object_id: Hex(object_id),
        wire_len: bytes.len() as u64,
        wire_b3: Hex(*blake3::hash(&bytes).as_bytes()),
        key_epoch,
        encoding: Encoding::Zstd as u8,
    };
    let batch = target.claim_session_journal(
        account,
        JournalRequest::Claim {
            term: header.term,
            instance_id: Hex(header.instance),
            control_head: Hex(header.control_head),
            account_generation: header.account_generation,
            client_key: Hex(object_id),
            claim: object.binding(),
        },
    )?;
    budget
        .reserve(object.wire_len, object_id)
        .map_err(|error| CloudError::Http(error.to_string()))?;
    let receipt = target.put_claimed_object(&batch, object_id, &bytes)?;
    cuts.retain(|cut| {
        if store
            .stage_session_cloud_tail(
                cut.base.session_ref,
                cut.generation,
                header.term,
                &cut.note(object_id),
            )
            .is_ok()
        {
            true
        } else {
            fallback.push(cut.base.session_ref);
            false
        }
    });
    if cuts.is_empty() {
        return Ok(Accepted {
            object,
            sessions: Vec::new(),
        });
    }
    let body = serde_json::to_value(JournalRequest::Append {
        term: header.term,
        instance_id: Hex(header.instance),
        control_head: Hex(header.control_head),
        account_generation: header.account_generation,
        object,
        receipt,
        entries: cuts.iter().map(|cut| cut.append.clone()).collect(),
    })
    .map_err(|e| CloudError::Http(e.to_string()))?;
    #[cfg(test)]
    stop_for_test(AppendStop::BeforeSend);
    // Transport retries replay the exact same object and expected pointers.
    let response = target.v3_session_request(account, &body);
    #[cfg(test)]
    stop_for_test(AppendStop::BeforeConfirmation);
    let reply: JournalReply = serde_json::from_value(response?)
        .map_err(|e| CloudError::Http(format!("invalid journal append reply: {e}")))?;
    let JournalReply::TailAppended { accepted: sessions } = reply;
    Ok(Accepted { object, sessions })
}
