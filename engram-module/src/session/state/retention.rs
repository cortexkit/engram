//! Retention-aware fold metadata and bounded, closed-history compaction plans.
//! The driver publishes these plans and atomically rechecks the lease, cut
//! reservations and checkpoint evidence before persisting a plan or cursor.

use super::*;
use engram_core::commit::{
    SessionCommitV2, SessionCutReservation, SessionIndexEntryV2, SessionIndexV2,
    SessionSlabSummary, SessionStream, SessionStreamRange, SignedSessionCommitV2,
    SESSION_CUT_RESERVATIONS, SESSION_STREAM_SLOTS,
};
use engram_core::session_index::RunningSha256;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_COMPACTION_LEAVES: usize = 4;
pub const MAX_COMPACTION_VERIFY_BYTES: u64 = 192 * 1024 * 1024;

pub(super) fn membership(index: &SessionIndexV2) -> SessionIndex {
    SessionIndex {
        level: index.level,
        entries: index
            .entries
            .iter()
            .map(|e| SessionIndexEntry {
                kind: e.kind,
                obj: e.obj.clone(),
            })
            .collect(),
    }
}

pub(super) fn encode_index(
    index: &SessionIndex,
    summaries: &BTreeMap<[u8; 16], SessionSlabSummary>,
    v2: bool,
    plane: u64,
) -> Result<Vec<u8>, FoldError> {
    if !v2 {
        return Ok(index.encode()?);
    }
    let mut index = SessionIndexV2::from(index.clone());
    for e in &mut index.entries {
        e.summary = summaries.get(&e.obj.object_id).cloned();
    }
    Ok(index.encode(plane)?)
}

pub(super) fn summarize(
    records: &[super::super::records::Record],
    first: u64,
    streams: &[SessionStream],
) -> Result<SessionSlabSummary, String> {
    if records.is_empty() {
        return Err("session_empty_slab".into());
    }
    let mut ranges = BTreeMap::<u8, (u64, u64)>::new();
    for r in records {
        let slot = streams
            .iter()
            .position(|s| s.label == r.stream)
            .ok_or("session_stream_table_incomplete")? as u8;
        let end = r
            .offset
            .checked_add(r.bytes.len() as u64)
            .ok_or("session stream offset overflow")?;
        let range = ranges.entry(slot).or_insert((r.offset, end));
        range.0 = range.0.min(r.offset);
        range.1 = range.1.max(end);
    }
    Ok(SessionSlabSummary {
        first_seq: first,
        last_seq: first
            .checked_add(records.len() as u64 - 1)
            .ok_or("session_sequence_overflow")?,
        ranges: ranges
            .into_iter()
            .map(|(stream_slot, (start, end))| SessionStreamRange {
                stream_slot,
                start,
                end,
            })
            .collect(),
    })
}

fn stream(label: String, end: u64) -> SessionStream {
    SessionStream {
        label,
        floor: 0,
        sha_chaining: RunningSha256::new().chaining_value(),
        sha_tail: vec![],
        end,
    }
}

/// Select a bounded prefix of the readable suffix of every stream, using the
/// original WAL sequences rather than walking the sparse sequence space.
///
/// One pass takes at most as many bytes as an ordinary fold of local records,
/// because its records and sealed objects are in memory together. The rest
/// follows in later passes, and the first one already signs the stream floors.
pub(super) fn first_copy_records(
    store: &engram_store::EngramStore,
    session: [u8; 16],
    previous: Option<&SessionCommitV2>,
    mut through: u64,
    budget: usize,
) -> Result<(u64, Vec<(u64, super::super::records::Record)>), String> {
    let ends = store
        .session_stream_offsets(session)
        .map_err(|e| e.to_string())?;
    let mut offsets = ends
        .keys()
        .map(|label| {
            if let Some(previous) = previous {
                let stream = previous
                    .streams
                    .iter()
                    .find(|stream| &stream.label == label);
                return Ok((label.clone(), stream.map_or((0, 0), |s| (s.floor, s.end))));
            }
            let floor = store
                .session_stream_read_floor(session, label)
                .map_err(|e| e.to_string())?
                .map_or(0, |(floor, _)| floor);
            Ok((label.clone(), (floor, floor)))
        })
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    let mut records = Vec::new();
    let mut last = previous.map_or(0, |commit| commit.history.folded_seq);
    let mut first = last
        .checked_add(1)
        .ok_or("first_copy_floor_sequence_invalid")?;
    let mut slabs = 0;
    let mut slab_bytes = 0;
    let mut closed_bytes = 0;
    // An active lease can take new appends during publication. The sequence
    // snapshot bounds both the payloads and their indexed stream ends.
    'pages: loop {
        let page = store
            .session_wal_page(session, first, 16)
            .map_err(|e| e.to_string())?;
        if page.is_empty() {
            break;
        }
        for (seq, raw) in page {
            if seq > through {
                break 'pages;
            }
            first = seq
                .checked_add(1)
                .ok_or("first_copy_floor_sequence_invalid")?;
            let mut decoded = super::super::records::decode(&raw)?;
            if decoded.len() != 1 {
                return Err("first_copy_floor_invalid_record".into());
            }
            let record = decoded.pop().unwrap();
            let (floor, covered) = offsets
                .get_mut(&record.stream)
                .ok_or("first_copy_floor_stream_missing")?;
            let end = record
                .offset
                .checked_add(record.bytes.len() as u64)
                .ok_or("first_copy_floor_offset_overflow")?;
            if end <= *floor {
                continue;
            }
            if record.offset != *covered {
                return Err("first_copy_floor_history_incomplete".into());
            }
            if raw.len() > budget {
                return Err("first_copy_floor_record_too_large".into());
            }
            if records.is_empty() || seq != last + 1 || slab_bytes + raw.len() > budget {
                closed_bytes += slab_bytes;
                // Stop before a slab that might not fit whole, so that a pass
                // doesn't end with a small slab.
                if slabs == engram_core::cloud::token::MAX_FOLD_RECORD_OBJECTS
                    || closed_bytes + budget > super::super::writer::LOCAL_BACKLOG_FOLD_BYTES
                {
                    // This record goes in the next pass. Check indexed ends
                    // through only the prefix being published now.
                    through = seq - 1;
                    break 'pages;
                }
                slabs += 1;
                slab_bytes = 0;
            }
            *covered = end;
            slab_bytes += raw.len();
            last = seq;
            records.push((seq, record));
        }
    }
    for (label, (floor, seen)) in offsets {
        let covered = store
            .session_stream_covered_offset(session, &label, through)
            .map_err(|e| e.to_string())?
            .unwrap_or(0)
            .max(floor);
        if covered != seen {
            return Err("first_copy_floor_history_incomplete".into());
        }
    }
    Ok((through, records))
}

pub(super) fn fold_state(
    store: &engram_store::EngramStore,
    body: &engram_core::cloud::token::TokenBody,
    previous: Option<&DecodedSessionCommit>,
    records: &[super::super::records::Record],
    first_seq: u64,
    plane: u64,
    seed_floors: bool,
) -> Result<Option<SessionCommitV2>, FoldError> {
    let old = match previous {
        Some(DecodedSessionCommit::V2(c)) => Some(&c.body),
        _ => None,
    };
    if engram_core::session_plane::require_session_retention_plane(plane).is_err() {
        if seed_floors {
            return Err("first_copy_floor_plane_version_unsupported".into());
        }
        if old.is_some() {
            return Err("plane_version_unsupported".into());
        }
        return Ok(None);
    }
    let cuts = store
        .session_cloud_commit_reservations(body.session_ref)
        .map_err(|e| e.to_string())?;
    if cuts.len() > SESSION_CUT_RESERVATIONS {
        return if seed_floors {
            Err("first_copy_floor_cut_reservations_full".into())
        } else if old.is_some() {
            Err("cut_reservations_full".into())
        } else {
            Ok(None)
        };
    }
    let mut streams = if let Some(old) = old {
        old.streams.clone()
    } else {
        let offsets = store
            .session_stream_offsets(body.session_ref)
            .map_err(|e| e.to_string())?;
        if offsets.len() > SESSION_STREAM_SLOTS {
            return if seed_floors {
                Err("first_copy_floor_stream_table_full".into())
            } else {
                Ok(None)
            };
        }
        let mut streams = Vec::new();
        for (label, durable) in offsets {
            // Every durable stream participates, including streams with no index
            // rows at all. An index ending at the fold boundary is not enough.
            if store
                .session_stream_digest(body.session_ref, &label, durable)
                .map_err(|e| e.to_string())?
                .is_none()
            {
                return if seed_floors {
                    Err("first_copy_floor_digest_unknown".into())
                } else {
                    Ok(None)
                };
            }
            if seed_floors {
                let end = store
                    .session_stream_covered_offset(body.session_ref, &label, body.last_seq)
                    .map_err(|e| e.to_string())?
                    .unwrap_or(0);
                let mut stream = stream(label, end);
                if let Some((floor, midstate)) = store
                    .session_stream_read_floor(body.session_ref, &stream.label)
                    .map_err(|e| e.to_string())?
                {
                    stream.floor = floor;
                    stream.end = stream.end.max(floor);
                    stream.sha_chaining = midstate.sha_chaining;
                    stream.sha_tail = midstate.sha_tail;
                }
                streams.push(stream);
                continue;
            }
            let end = store
                .session_stream_covered_offset(body.session_ref, &label, body.last_seq)
                .map_err(|e| e.to_string())?
                .unwrap_or(0);
            streams.push(stream(label, end));
        }
        streams
    };
    if let Some(old) = old {
        for (at, record) in records.iter().enumerate() {
            if first_seq + at as u64 <= old.history.folded_seq {
                continue;
            }
            let slot = match streams.iter().position(|s| s.label == record.stream) {
                Some(slot) => slot,
                None => {
                    if streams.len() == SESSION_STREAM_SLOTS {
                        return Err("stream_table_full".into());
                    }
                    streams.push(stream(record.stream.clone(), 0));
                    streams.len() - 1
                }
            };
            if streams[slot].end != record.offset {
                return Err("session stream offset is discontinuous".into());
            }
            streams[slot].end = record
                .offset
                .checked_add(record.bytes.len() as u64)
                .ok_or("session stream offset overflow")?;
        }
    }
    let state = SessionCommitV2 {
        history: previous
            .map(|c| c.history().clone())
            .unwrap_or_else(empty_state),
        streams,
        reservations: cuts
            .into_iter()
            .map(|cut_id| SessionCutReservation { cut_id })
            .collect(),
    };
    if let Some(old) = old {
        state.validate_successor(old)?;
    }
    Ok(Some(state))
}

pub(super) fn sign_commit(
    history: &SessionCommit,
    retention: Option<&SessionCommitV2>,
    ks: &Keystore,
    plane: u64,
) -> Result<(Vec<u8>, [u8; 32]), FoldError> {
    let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    if let Some(state) = retention {
        let signed = SignedSessionCommitV2::build(state.clone(), &key, plane)?;
        Ok((signed.to_plaintext(plane)?, signed.commit_hash()?))
    } else {
        let signed = SignedSessionCommit::build(history.clone(), &key)?;
        Ok((signed.to_plaintext()?, signed.commit_hash()?))
    }
}

/// A requested checkpoint and its indexed prefix state. The driver obtains
/// these locally; the store rechecks them atomically when persisting the plan.
#[derive(Clone, Debug)]
pub struct FloorProposal {
    pub stream: String,
    pub floor: u64,
    pub checkpoint_end: u64,
    pub sha_chaining: [u8; 32],
    pub sha_tail: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct CompactionRequest {
    pub plane_version: u64,
    pub header_interval: usize,
    pub cursor: Option<u64>,
    pub floors: Vec<FloorProposal>,
    pub release_open: bool,
}

/// A cursor-only result has no commit reference or uploads. The driver advances
/// it with `advance_compaction_cursor`; a compare-and-swap (CAS) publication
/// advances the cursor only on completion.
#[derive(Debug)]
pub struct CompactionStep {
    pub state: SessionCommitV2,
    pub commit_ref: Option<CommitRef>,
    pub uploads: Vec<TailUpload>,
    pub indexes: Vec<(ObjRef, SessionIndex)>,
    pub index_ids: Vec<[u8; 16]>,
    pub dropped_entries: Vec<SessionIndexEntryV2>,
    pub written_summaries: Vec<SessionIndexEntryV2>,
    pub bytes_verified: BTreeSet<[u8; 16]>,
    pub verified_bytes: u64,
    pub next_compaction_seq: Option<u64>,
    pub decided_leaves: usize,
}

fn index_ids(history: &SessionCommit) -> Vec<[u8; 16]> {
    let mut ids = history
        .closed_super_indexes
        .iter()
        .chain(history.open_super_index.iter())
        .chain(history.open_leaf.iter())
        .map(|r| r.object_id)
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    ids
}

#[derive(Clone)]
struct ClosedLeaf {
    super_at: usize,
    leaf_at: usize,
    index: SessionIndexV2,
}

/// Plan at most four leaves under one super. A discard may also reclaim open
/// history, but never tails. Explicit limits let tests exercise the budget
/// without allocating 192 MiB slabs.
#[allow(clippy::too_many_arguments)]
pub fn plan_compaction_step<W: WalSource, U: TailUploader>(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    writer: &mut WriterLoop<W, U>,
    store: &engram_store::EngramStore,
    request: &CompactionRequest,
) -> Result<Option<CompactionStep>, FoldError> {
    plan_step(
        target,
        ks,
        body,
        writer,
        store,
        request,
        MAX_COMPACTION_VERIFY_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_step<W: WalSource, U: TailUploader>(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    writer: &mut WriterLoop<W, U>,
    store: &engram_store::EngramStore,
    request: &CompactionRequest,
    verify_budget: u64,
) -> Result<Option<CompactionStep>, FoldError> {
    engram_core::session_plane::require_session_retention_plane(request.plane_version)?;
    if request.header_interval >= engram_core::cloud::token::HEADER_INTERVAL_LIMIT {
        return Ok(None);
    }
    let reference = body
        .folded_commit
        .as_ref()
        .ok_or("trim_unavailable_legacy")?;
    let DecodedSessionCommit::V2(previous) = read_authenticated_commit(
        target,
        ks,
        reference,
        None,
        ObjectReadCaller::WriterCommitIndex,
    )?
    else {
        return Err("trim_unavailable_legacy".into());
    };
    let cuts = store
        .session_reserving_cuts(body.session_ref)
        .map_err(|e| e.to_string())?;
    if !cuts.is_empty() {
        return Err("trim_cut_reserved".into());
    }
    let mut state = previous.body.clone();
    if state.history.folded_seq > body.last_seq {
        return Err("session_fold_sequence_invalid".into());
    }
    state.reservations.clear();
    let mut raised = false;
    for floor in &request.floors {
        let stream = state
            .streams
            .iter_mut()
            .find(|s| s.label == floor.stream)
            .ok_or("session_stream_table_incomplete")?;
        if floor.floor <= stream.floor {
            continue;
        }
        if floor.checkpoint_end > stream.end {
            continue;
        }
        if floor.floor > floor.checkpoint_end
            || (floor.floor == floor.checkpoint_end && !request.release_open)
            || RunningSha256::from_parts(floor.sha_chaining, &floor.sha_tail, floor.floor).is_none()
        {
            return Err("session_stream_state_invalid".into());
        }
        stream.floor = floor.floor;
        stream.sha_chaining = floor.sha_chaining;
        stream.sha_tail = floor.sha_tail.clone();
        raised = true;
    }
    let cursor = if raised { Some(1) } else { request.cursor };
    if cursor.is_none() && !raised {
        return Ok(None);
    }
    let cursor = cursor.unwrap_or(1);
    if cursor == 0 {
        return Err("invalid_compaction_cursor".into());
    }
    let super_refs = state
        .history
        .closed_super_indexes
        .iter()
        .chain(state.history.open_super_index.iter())
        .cloned()
        .collect::<Vec<_>>();
    let mut supers = Vec::new();
    let mut leaves = Vec::new();
    for (super_at, reference) in super_refs.iter().enumerate() {
        let index = read_index_with_summaries(
            target,
            ks,
            reference,
            Level::Super,
            None,
            ObjectReadCaller::WriterCommitIndex,
        )?;
        for (leaf_at, leaf) in index.entries.iter().enumerate() {
            leaves.push(ClosedLeaf {
                super_at,
                leaf_at,
                index: read_index_with_summaries(
                    target,
                    ks,
                    &leaf.obj,
                    Level::Leaf,
                    None,
                    ObjectReadCaller::WriterCommitIndex,
                )?,
            });
        }
        supers.push(index);
    }
    let open_leaf_at = super_refs.len();
    if let Some(reference) = state
        .history
        .open_leaf
        .as_ref()
        .filter(|_| request.release_open)
    {
        leaves.push(ClosedLeaf {
            super_at: open_leaf_at,
            leaf_at: 0,
            index: read_index_with_summaries(
                target,
                ks,
                reference,
                Level::Leaf,
                None,
                ObjectReadCaller::WriterCommitIndex,
            )?,
        });
    }
    let positions = leaves
        .iter()
        .enumerate()
        .flat_map(|(l, leaf)| (0..leaf.index.entries.len()).map(move |e| (l, e)))
        .collect::<Vec<_>>();
    let mut selected_super = None;
    let mut touched = BTreeSet::new();
    let mut changed = BTreeSet::new();
    let mut candidates = BTreeSet::new();
    let mut bytes_verified = BTreeSet::new();
    let mut written_summaries = Vec::new();
    let mut verified_bytes = 0u64;
    let mut seq = 0u64;
    let mut next = None;
    for (pos, &(l, e)) in positions.iter().enumerate() {
        let entry = &leaves[l].index.entries[e];
        if entry.kind == ChildKind::HeaderArchive {
            continue;
        }
        let first = entry.summary.as_ref().map_or(
            seq.checked_add(1).ok_or("session_sequence_overflow")?,
            |s| s.first_seq,
        );
        if let Some(s) = &entry.summary {
            if s.first_seq <= seq {
                return Err("session_fold_sequence_invalid".into());
            }
            if s.last_seq < cursor {
                seq = s.last_seq;
                continue;
            }
        } else if first < cursor {
            return Err("compaction_cursor_missing_summary".into());
        }
        if first < cursor {
            return Err("compaction_cursor_not_entry_boundary".into());
        }
        let super_at = leaves[l].super_at;
        if selected_super.is_some_and(|selected| selected != super_at)
            || (!touched.contains(&l) && touched.len() == MAX_COMPACTION_LEAVES)
        {
            next = Some(first);
            break;
        }
        if entry.summary.is_none() {
            // Bound the ciphertext actually fetched as well as its decoded size.
            let cost = entry.obj.wire_len.max(entry.obj.raw_len);
            if verified_bytes
                .checked_add(cost)
                .is_none_or(|v| v > verify_budget)
            {
                next = Some(first);
                break;
            }
            let raw = read_reference(
                target,
                ks,
                &entry.obj,
                ObjectType::Slab,
                ObjectReadCaller::Writer,
            )?;
            let records = super::super::records::decode(&raw)?;
            let summary = summarize(&records, first, &state.streams)?;
            verified_bytes += cost;
            bytes_verified.insert(entry.obj.object_id);
            leaves[l].index.entries[e].summary = Some(summary);
            written_summaries.push(leaves[l].index.entries[e].clone());
            changed.insert(l);
        }
        selected_super = Some(super_at);
        touched.insert(l);
        let entry = &leaves[l].index.entries[e];
        let summary = entry.summary.as_ref().unwrap();
        if wholly_below_floors(summary, &state.streams)? {
            candidates.insert(pos);
        }
        seq = summary.last_seq;
    }
    let mut dropped_open = None;
    if request.release_open && next.is_none() {
        if let Some(reference) = &state.history.open_slab {
            let cost = reference.wire_len.max(reference.raw_len);
            if verified_bytes.saturating_add(cost) > verify_budget {
                next = Some(state.history.retention_floor);
            } else {
                let raw = read_reference(
                    target,
                    ks,
                    reference,
                    ObjectType::Slab,
                    ObjectReadCaller::Writer,
                )?;
                let records = super::super::records::decode(&raw)?;
                let summary = summarize(&records, state.history.retention_floor, &state.streams)?;
                if summary.last_seq != state.history.folded_seq || seq >= summary.first_seq {
                    return Err("session_fold_sequence_invalid".into());
                }
                verified_bytes += cost;
                bytes_verified.insert(reference.object_id);
                if wholly_below_floors(&summary, &state.streams)? {
                    dropped_open = Some(SessionIndexEntryV2 {
                        kind: ChildKind::Slab,
                        obj: reference.clone(),
                        summary: Some(summary),
                    });
                    state.history.open_slab = None;
                    state.history.retention_floor = state
                        .history
                        .folded_seq
                        .checked_add(1)
                        .ok_or("session_sequence_overflow")?;
                }
            }
        }
    }
    // A removed run must end at an explicit sequence anchor. If a budget stop
    // leaves a legacy successor, retain the run's last slab (now summarized).
    // Revisit it next time so a partial leaf does not strand eligible history.
    let mut successor_has_summary = if request.release_open {
        // A discard releases the open slab, so no slab follows the last removed
        // run. The commit's signed per-stream end offsets then mark where that
        // removed run stops, so the run counts as anchored. Legacy entries met
        // further down still need a following summarized slab.
        true
    } else if let Some(reference) = &state.history.open_leaf {
        read_index_with_summaries(
            target,
            ks,
            reference,
            Level::Leaf,
            None,
            ObjectReadCaller::WriterCommitIndex,
        )?
        .entries
        .iter()
        .find(|e| e.kind == ChildKind::Slab)
        .map_or(state.history.open_slab.is_some(), |e| e.summary.is_some())
    } else {
        state.history.open_slab.is_some()
    };
    for (pos, &(l, e)) in positions.iter().enumerate().rev() {
        let entry = &leaves[l].index.entries[e];
        if entry.kind == ChildKind::HeaderArchive {
            continue;
        }
        if candidates.contains(&pos) && successor_has_summary {
            continue;
        }
        if candidates.remove(&pos) && next.is_some() && selected_super == Some(leaves[l].super_at) {
            let successor_same_super = positions
                .iter()
                .skip(pos + 1)
                .find(|&&(nl, ne)| leaves[nl].index.entries[ne].kind == ChildKind::Slab)
                .is_some_and(|&(nl, _)| leaves[nl].super_at == leaves[l].super_at);
            if successor_same_super {
                next = Some(entry.summary.as_ref().unwrap().first_seq);
            }
        }
        successor_has_summary = entry.summary.is_some();
    }
    let mut dropped_entries = Vec::new();
    for pos in candidates.iter().rev() {
        let (l, e) = positions[*pos];
        dropped_entries.push(leaves[l].index.entries.remove(e));
        changed.insert(l);
    }
    dropped_entries.reverse();
    let open_slab_changed = dropped_open.is_some();
    dropped_entries.extend(dropped_open);
    if request.release_open && open_slab_changed {
        for (at, leaf) in leaves.iter().enumerate() {
            if leaf.super_at == open_leaf_at && leaf.index.entries.is_empty() {
                changed.insert(at);
            }
        }
    }
    let mut step = CompactionStep {
        index_ids: index_ids(&state.history),
        state,
        commit_ref: None,
        uploads: vec![],
        indexes: vec![],
        dropped_entries,
        written_summaries,
        bytes_verified,
        verified_bytes,
        next_compaction_seq: next,
        decided_leaves: touched.len(),
    };
    if changed.is_empty()
        && !open_slab_changed
        && !raised
        && step.state.reservations == previous.body.reservations
    {
        return Ok(Some(step));
    }
    let (epoch, bmk) = ks.write_key().ok_or("session write key is unavailable")?;
    let mut seal = |raw: &[u8], domain: &[u8]| -> Result<ObjRef, FoldError> {
        let claim = writer.consume_claim_seq();
        let mut material = body.session_ref.to_vec();
        material.extend_from_slice(&claim.to_le_bytes());
        material.extend_from_slice(domain);
        let id = super::super::writer::fresh_object_id();
        let context = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: id,
            object_type: ObjectType::Slab,
            key_epoch: epoch,
            encoding: Encoding::Raw,
        };
        let wire = envelope::seal(
            &bmk,
            &context,
            &super::super::content_nonce(domain, &material, raw),
            raw,
        )
        .map_err(|e| format!("compaction seal: {e:?}"))?;
        let obj = ObjRef {
            object_id: id,
            digest: *blake3::hash(raw).as_bytes(),
            encoding_id: Encoding::Raw as u8,
            key_epoch: epoch,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        };
        step.uploads.push(TailUpload {
            object_id: id,
            session_ref: body.session_ref,
            claim_seq: claim,
            first_seq: 0,
            last_seq: body.last_seq,
            bytes: wire,
        });
        Ok(obj)
    };
    let mut modified_super = BTreeSet::new();
    // Remove from right to left so leaf positions stay meaningful.
    for l in changed.iter().rev() {
        let leaf = &leaves[*l];
        let replacement = if leaf.index.entries.is_empty() {
            None
        } else {
            let reference = seal(
                &leaf.index.encode(request.plane_version)?,
                b"engram/compact-leaf",
            )?;
            step.indexes
                .push((reference.clone(), membership(&leaf.index)));
            Some(reference)
        };
        if leaf.super_at == open_leaf_at {
            step.state.history.open_leaf = replacement;
        } else {
            modified_super.insert(leaf.super_at);
            if let Some(reference) = replacement {
                supers[leaf.super_at].entries[leaf.leaf_at].obj = reference;
            } else {
                supers[leaf.super_at].entries.remove(leaf.leaf_at);
            }
        }
    }
    let mut replacements = BTreeMap::new();
    for super_at in modified_super {
        let index = &supers[super_at];
        let reference = if index.entries.is_empty() {
            None
        } else {
            let reference = seal(
                &index.encode(request.plane_version)?,
                b"engram/compact-super",
            )?;
            step.indexes.push((reference.clone(), membership(index)));
            Some(reference)
        };
        replacements.insert(super_at, reference);
    }
    let closed_count = step.state.history.closed_super_indexes.len();
    step.state.history.closed_super_indexes = super_refs[..closed_count]
        .iter()
        .enumerate()
        .filter_map(|(at, old)| {
            replacements
                .get(&at)
                .cloned()
                .unwrap_or_else(|| Some(old.clone()))
        })
        .collect();
    if let Some(replacement) = replacements.get(&closed_count) {
        step.state.history.open_super_index = replacement.clone();
    }
    step.state.validate_successor(&previous.body)?;
    let (raw, commit_hash) = sign_commit(
        &step.state.history,
        Some(&step.state),
        ks,
        request.plane_version,
    )?;
    let reference = seal(&raw, b"engram/compact-commit")?;
    step.commit_ref = Some(CommitRef {
        object_id: reference.object_id,
        commit_hash,
        key_epoch: epoch,
        encoding_id: Encoding::Raw as u8,
    });
    step.index_ids = index_ids(&step.state.history);
    writer.persist_claim_seq(store).map_err(|e| e.to_string())?;
    Ok(Some(step))
}

fn wholly_below_floors(
    summary: &SessionSlabSummary,
    streams: &[SessionStream],
) -> Result<bool, FoldError> {
    if summary.ranges.is_empty() {
        return Err("session_index_range_invalid".into());
    }
    let mut below = true;
    for range in &summary.ranges {
        let stream = streams
            .get(range.stream_slot as usize)
            .ok_or("session_stream_table_incomplete")?;
        below &= range.end <= stream.floor;
    }
    Ok(below)
}

#[cfg(test)]
mod tests;
