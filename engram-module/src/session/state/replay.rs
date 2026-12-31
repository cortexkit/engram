use super::*;
use engram_core::commit::{SessionIndexEntryV2, SessionSlabSummary, SessionStream};
use std::collections::BTreeMap;

pub(super) struct Replay<'a, F> {
    pub(super) seq: u64,
    pub(super) offsets: BTreeMap<String, u64>,
    pub(super) streams: Option<&'a [SessionStream]>,
    pub(super) folded_limit: Option<u64>,
    pub(super) visit: F,
}

fn mismatch(message: &str) -> FoldReadError {
    FoldReadError::Mismatch(message.into())
}

impl<E: From<FoldReadError>, F: FnMut(u64, super::super::records::Record) -> Result<(), E>>
    Replay<'_, F>
{
    pub(super) fn slab(
        &mut self,
        raw: &[u8],
        first: Option<u64>,
        summary: Option<&SessionSlabSummary>,
        folded: bool,
    ) -> Result<(), E> {
        let records = super::super::records::decode(raw).map_err(FoldReadError::Mismatch)?;
        let overflow = || mismatch("session_sequence_overflow");
        let first = first.unwrap_or(self.seq.checked_add(1).ok_or_else(overflow)?);
        if first <= self.seq || (self.streams.is_none() && first != self.seq + 1) {
            return Err(mismatch("session_fold_sequence_invalid").into());
        }
        let last = first
            .checked_add(records.len() as u64)
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(overflow)?;
        if folded && self.folded_limit.is_some_and(|limit| last > limit) {
            return Err(mismatch("session_fold_record_count_invalid").into());
        }
        if let Some(summary) = summary {
            if last != summary.last_seq {
                return Err(mismatch("session_summary_record_count_invalid").into());
            }
            if let Some(streams) = self.streams {
                let mut expected = summary.clone();
                expected.ranges.sort_by_key(|r| r.stream_slot);
                if retention::summarize(&records, first, streams)
                    .map_err(FoldReadError::Mismatch)?
                    != expected
                {
                    return Err(mismatch("session_summary_ranges_invalid").into());
                }
            }
        }
        for (at, record) in records.into_iter().enumerate() {
            self.seq = first + at as u64;
            let signed = self
                .streams
                .and_then(|streams| streams.iter().find(|s| s.label == record.stream));
            if folded && self.streams.is_some() && signed.is_none() {
                return Err(mismatch("session_stream_table_incomplete").into());
            }
            let floor = signed.map_or(0, |s| s.floor);
            let end = record
                .offset
                .checked_add(record.bytes.len() as u64)
                .ok_or_else(|| mismatch("session stream offset overflow"))?;
            if record.offset < floor && end > floor {
                return Err(mismatch("session_record_straddles_floor").into());
            }
            if end <= floor {
                continue;
            }
            let expected = self.offsets.entry(record.stream.clone()).or_insert(floor);
            if record.offset != *expected {
                return Err(mismatch("session stream offset is discontinuous").into());
            }
            *expected = end;
            (self.visit)(self.seq, record)?;
        }
        Ok(())
    }
}

pub(crate) fn visit_records<E: From<FoldReadError>>(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    cache: Option<&super::super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
    visit: impl FnMut(u64, super::super::records::Record) -> Result<(), E>,
) -> Result<BTreeMap<String, u64>, E> {
    let decoded = body
        .folded_commit
        .as_ref()
        .map(|r| read_commit_classified(target, ks, r, cache, caller))
        .transpose()?;
    let streams = match &decoded {
        Some(DecodedSessionCommit::V2(c)) => Some(c.body.streams.as_slice()),
        _ => None,
    };
    let mut replay = Replay {
        seq: 0,
        offsets: streams
            .into_iter()
            .flatten()
            .map(|s| (s.label.clone(), s.floor))
            .collect(),
        streams,
        folded_limit: decoded.as_ref().map(|c| c.history().folded_seq),
        visit,
    };
    if let Some(decoded) = &decoded {
        let commit = decoded.history();
        if commit.folded_seq > body.last_seq {
            return Err(mismatch("session_fold_sequence_invalid").into());
        }
        let mut entry = |entry: SessionIndexEntryV2| -> Result<(), E> {
            match entry.kind {
                ChildKind::Slab => {
                    let raw = read_reference_classified(
                        target,
                        ks,
                        &entry.obj,
                        ObjectType::Slab,
                        cache,
                        caller,
                    )?;
                    replay.slab(
                        &raw,
                        entry.summary.as_ref().map(|s| s.first_seq),
                        entry.summary.as_ref(),
                        true,
                    )
                }
                ChildKind::HeaderArchive => read_reference_classified(
                    target,
                    ks,
                    &entry.obj,
                    SESSION_ARCHIVE_OBJECT_TYPE,
                    cache,
                    caller,
                )
                .map(|_| ())
                .map_err(Into::into),
                ChildKind::LeafIndex => Err(mismatch("session_index_child_kind_invalid").into()),
            }
        };
        visit_fold_index(target, ks, commit, cache, caller, &mut entry)?;
        if let Some(reference) = &commit.open_slab {
            let raw =
                read_reference_classified(target, ks, reference, ObjectType::Slab, cache, caller)?;
            replay.slab(&raw, streams.map(|_| commit.retention_floor), None, true)?;
        }
        if (streams.is_none() || commit.open_slab.is_some()) && replay.seq != commit.folded_seq {
            return Err(mismatch("session_fold_record_count_invalid").into());
        }
        if let Some(streams) = streams {
            for stream in streams {
                if replay.offsets.get(&stream.label) != Some(&stream.end) {
                    return Err(mismatch("session_stream_signed_end_mismatch").into());
                }
            }
            // The signed head can include sequences whose payload ended at or
            // below a signed floor. Continuity through every signed stream end
            // above proves the fold did not omit any readable bytes.
            replay.seq = commit.folded_seq;
        }
    }
    for reference in &body.tails {
        let raw =
            read_reference_classified(target, ks, reference, ObjectType::Slab, cache, caller)?;
        replay.slab(&raw, None, None, false)?;
    }
    if replay.seq != body.last_seq {
        return Err(mismatch("cloud record count disagrees with token").into());
    }
    Ok(replay.offsets)
}
