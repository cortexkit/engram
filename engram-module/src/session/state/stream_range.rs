//! Read one stream's byte range from the cloud without replaying the history.
//!
//! Each summarized slab in the signed index states which bytes of each stream
//! it holds. Those summaries, the signed floors and ends, and the open slab
//! together have to cover every stream from floor to end without a hole, so the
//! index alone shows where a range is. Slabs outside it are not fetched. A
//! fetched slab passes the same checks as in a full replay, and its records
//! must match the summary that led to it.
//!
//! Tails carry no summary. All of them are read for every range, because they
//! also decide where the stream ends.

use super::*;
use engram_core::commit::{SessionCommitV2, SessionSlabSummary, SessionStream};
use std::{collections::BTreeMap, ops::Range};

/// Which object holds a run of one stream's bytes.
enum Source {
    Slab(ObjRef, SessionSlabSummary),
    Open(ObjRef),
    /// Somewhere in slabs indexed before summaries existed.
    Unsummarized,
}

/// How far the index has accounted for one stream.
#[derive(Clone, Copy)]
struct Seen {
    end: u64,
    /// A slab without a summary followed, which may hold more of the stream.
    maybe_more: bool,
}

struct Layout {
    seen: Vec<Seen>,
    /// The requested stream's runs, in offset order.
    runs: Vec<(Range<u64>, Source)>,
}

/// Visit, in order, at least every record of `stream` that overlaps `range` in
/// the history below `body`. Returns where the stream ends in the cloud, or
/// zero for a stream it does not hold. `commit` must be the authenticated
/// commit that `body` names.
#[allow(clippy::too_many_arguments)]
pub(crate) fn visit_stream_range(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    commit: Option<&DecodedSessionCommit>,
    stream: &str,
    range: Range<u64>,
    cache: Option<&super::super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
    mut visit: impl FnMut(&super::super::records::Record),
) -> Result<u64, String> {
    let mut visit = |_, record: super::super::records::Record| {
        visit(&record);
        Ok(())
    };
    let overlaps = |run: &Range<u64>| run.start.max(range.start) < run.end.min(range.end);
    let located = match commit {
        Some(DecodedSessionCommit::V2(signed)) => {
            if signed.body.history.folded_seq > body.last_seq {
                return Err("session_fold_sequence_invalid".into());
            }
            let layout = locate(target, ks, &signed.body, stream, cache, caller)?;
            layout
                .runs
                .iter()
                .all(|(run, source)| !overlaps(run) || !matches!(source, Source::Unsummarized))
                .then_some((&signed.body, layout))
        }
        _ => None,
    };
    // A commit without a stream table, or a range in slabs without summaries,
    // can only be found by walking the records from the beginning.
    let Some((commit, layout)) = located else {
        return Ok(visit_records(target, ks, body, cache, caller, visit)?
            .get(stream)
            .copied()
            .unwrap_or(0));
    };
    let read = |reference: &ObjRef| {
        read_reference_cached(target, ks, reference, ObjectType::Slab, cache, caller)
    };
    for (_, source) in layout.runs.iter().filter(|(run, _)| overlaps(run)) {
        match source {
            Source::Slab(reference, summary) => {
                slab(commit, summary, &read(reference)?, &mut visit)?
            }
            Source::Open(reference) => {
                open_slab(commit, &layout.seen, &read(reference)?, &mut visit)?
            }
            Source::Unsummarized => unreachable!("such a range is replayed above"),
        }
    }
    let mut replay = replay::Replay {
        seq: commit.history.folded_seq,
        offsets: commit
            .streams
            .iter()
            .map(|s| (s.label.clone(), s.end))
            .collect(),
        streams: Some(&commit.streams),
        folded_limit: Some(commit.history.folded_seq),
        visit,
    };
    for reference in &body.tails {
        replay.slab(&read(reference)?, None, None, false)?;
    }
    if replay.seq != body.last_seq {
        return Err("cloud record count disagrees with token".into());
    }
    Ok(replay.offsets.get(stream).copied().unwrap_or(0))
}

/// Walk the index and check that its summaries join up for every stream, the
/// way a full replay checks the records themselves.
fn locate(
    target: &CloudTarget,
    ks: &Keystore,
    commit: &SessionCommitV2,
    stream: &str,
    cache: Option<&super::super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Layout, String> {
    let history = &commit.history;
    let wanted = commit.streams.iter().position(|s| s.label == stream);
    let mut seen: Vec<_> = commit
        .streams
        .iter()
        .map(|s| Seen {
            end: s.floor,
            maybe_more: false,
        })
        .collect();
    let mut runs = Vec::new();
    let mut seq = 0;
    visit_fold_index(target, ks, history, cache, caller, |entry| {
        match entry.kind {
            ChildKind::HeaderArchive => return Ok(()),
            ChildKind::LeafIndex => return Err("session_index_child_kind_invalid".to_owned()),
            ChildKind::Slab => {}
        }
        let Some(summary) = entry.summary else {
            seen.iter_mut().for_each(|seen| seen.maybe_more = true);
            return Ok(());
        };
        if summary.first_seq <= seq {
            return Err("session_fold_sequence_invalid".into());
        }
        if summary.last_seq > history.folded_seq {
            return Err("session_fold_record_count_invalid".into());
        }
        seq = summary.last_seq;
        for held in &summary.ranges {
            let slot = held.stream_slot as usize;
            let floor = commit
                .streams
                .get(slot)
                .ok_or("session_stream_table_incomplete")?
                .floor;
            // Records below the floor may outlive it in a shared slab.
            if held.end <= floor {
                continue;
            }
            let start = held.start.max(floor);
            let before = seen[slot];
            if start < before.end || (start > before.end && !before.maybe_more) {
                return Err("session stream offset is discontinuous".into());
            }
            if wanted == Some(slot) {
                if start > before.end {
                    runs.push((before.end..start, Source::Unsummarized));
                }
                runs.push((
                    start..held.end,
                    Source::Slab(entry.obj.clone(), summary.clone()),
                ));
            }
            seen[slot] = Seen {
                end: held.end,
                maybe_more: false,
            };
        }
        Ok(())
    })?;
    if history.open_slab.is_some() && history.retention_floor <= seq {
        return Err("session_fold_sequence_invalid".into());
    }
    for (slot, signed) in commit.streams.iter().enumerate() {
        let before = seen[slot];
        if before.end == signed.end {
            continue;
        }
        if before.end > signed.end || !(before.maybe_more || history.open_slab.is_some()) {
            return Err("session_stream_signed_end_mismatch".into());
        }
        if wanted == Some(slot) {
            let source = match &history.open_slab {
                Some(reference) if !before.maybe_more => Source::Open(reference.clone()),
                _ => Source::Unsummarized,
            };
            runs.push((before.end..signed.end, source));
        }
    }
    Ok(Layout { seen, runs })
}

fn slab(
    commit: &SessionCommitV2,
    summary: &SessionSlabSummary,
    raw: &[u8],
    visit: impl FnMut(u64, super::super::records::Record) -> Result<(), String>,
) -> Result<(), String> {
    let mut offsets = BTreeMap::new();
    for held in &summary.ranges {
        let stream = commit
            .streams
            .get(held.stream_slot as usize)
            .ok_or("session_stream_table_incomplete")?;
        offsets.insert(stream.label.clone(), held.start.max(stream.floor));
    }
    replay::Replay {
        seq: 0,
        offsets,
        streams: Some(&commit.streams),
        folded_limit: Some(commit.history.folded_seq),
        visit,
    }
    .slab(raw, Some(summary.first_seq), Some(summary), true)
}

/// The commit signs the open slab's first sequence, its last sequence and each
/// stream's end, which take the place of a summary.
fn open_slab(
    commit: &SessionCommitV2,
    seen: &[Seen],
    raw: &[u8],
    visit: impl FnMut(u64, super::super::records::Record) -> Result<(), String>,
) -> Result<(), String> {
    let mut offsets = BTreeMap::new();
    let mut uncertain = Vec::<(&SessionStream, u64)>::new();
    for (stream, seen) in commit.streams.iter().zip(seen) {
        if seen.maybe_more && seen.end < stream.end {
            uncertain.push((stream, seen.end));
        } else {
            offsets.insert(stream.label.clone(), seen.end);
        }
    }
    // Part of these streams is in slabs without summaries, so only the open
    // slab itself says where its share begins. That share still has to be
    // contiguous and reach the signed end, which is checked below.
    if !uncertain.is_empty() {
        for record in super::super::records::decode(raw)? {
            let Some(&(stream, from)) = uncertain.iter().find(|(s, _)| s.label == record.stream)
            else {
                continue;
            };
            if record.offset.saturating_add(record.bytes.len() as u64) <= stream.floor
                || offsets.contains_key(&record.stream)
            {
                continue;
            }
            if record.offset < from {
                return Err("session stream offset is discontinuous".into());
            }
            offsets.insert(record.stream, record.offset);
        }
    }
    let mut replay = replay::Replay {
        seq: 0,
        offsets,
        streams: Some(&commit.streams),
        folded_limit: Some(commit.history.folded_seq),
        visit,
    };
    replay.slab(raw, Some(commit.history.retention_floor), None, true)?;
    if replay.seq != commit.history.folded_seq {
        return Err("session_fold_record_count_invalid".into());
    }
    for stream in &commit.streams {
        if replay
            .offsets
            .get(&stream.label)
            .is_some_and(|end| *end != stream.end)
        {
            return Err("session_stream_signed_end_mismatch".into());
        }
    }
    Ok(())
}
