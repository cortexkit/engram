use std::collections::{BTreeMap, VecDeque};

use super::{super::records, *};

struct Slab {
    reference: ObjRef,
    bounds: Option<(u64, u64)>,
}

/// Sequence lookup on the same authenticated commit, index and slabs as
/// ordinary replay. Requests advance through a single stream's frozen range;
/// keep only one decoded slab for record boundaries shared by adjacent pages.
pub(crate) struct FoldedRange {
    caller: ObjectReadCaller,
    pending: VecDeque<Slab>,
    last_seq: u64,
    first_decoded: u64,
    decoded: Vec<records::Record>,
    seq_end: u64,
    floor: u64,
}

impl FoldedRange {
    pub(crate) fn open(
        target: &CloudTarget,
        ks: &Keystore,
        token: &engram_core::cloud::token::TokenBody,
        stream: &str,
        cache: Option<&super::super::read_cache::ReadCache>,
        caller: ObjectReadCaller,
    ) -> Result<Self, FoldReadError> {
        let reference = token
            .folded_commit
            .as_ref()
            .ok_or_else(|| FoldReadError::Gone("session has no folded commit".into()))?;
        let decoded = read_commit_classified(target, ks, reference, cache, caller)?;
        let commit = decoded.history();
        if commit.folded_seq > token.last_seq {
            return Err(FoldReadError::Mismatch(
                "fold extends past the signed session head".into(),
            ));
        }
        let floor = match &decoded {
            DecodedSessionCommit::V1(_) => 0,
            DecodedSessionCommit::V2(signed) => {
                signed
                    .body
                    .streams
                    .iter()
                    .find(|entry| entry.label == stream)
                    .ok_or_else(|| {
                        FoldReadError::Gone("stream is absent from the folded commit".into())
                    })?
                    .floor
            }
        };
        let mut pending = VecDeque::new();
        visit_fold_index(target, ks, commit, cache, caller, |entry| {
            match entry.kind {
                ChildKind::Slab => {
                    pending.push_back(Slab {
                        reference: entry.obj,
                        bounds: entry
                            .summary
                            .map(|summary| (summary.first_seq, summary.last_seq)),
                    });
                    Ok(())
                }
                ChildKind::HeaderArchive => Ok(()),
                ChildKind::LeafIndex => Err(FoldReadError::Mismatch(
                    "leaf contains another leaf index".into(),
                )),
            }
        })?;
        if let Some(reference) = &commit.open_slab {
            pending.push_back(Slab {
                reference: reference.clone(),
                bounds: matches!(decoded, DecodedSessionCommit::V2(_))
                    .then_some((commit.retention_floor, commit.folded_seq)),
            });
        }
        Ok(Self {
            caller,
            pending,
            last_seq: 0,
            first_decoded: 1,
            decoded: Vec::new(),
            seq_end: commit.folded_seq,
            floor,
        })
    }

    pub(crate) fn read(
        &mut self,
        target: &CloudTarget,
        ks: &Keystore,
        stream: &str,
        cache: Option<&super::super::read_cache::ReadCache>,
        seqs: &[u64],
    ) -> Result<BTreeMap<u64, Vec<u8>>, FoldReadError> {
        let gone = || FoldReadError::Gone("record is absent from the folded history".into());
        let mut frames = BTreeMap::new();
        for &seq in seqs {
            while seq > self.last_seq {
                let slab = self.pending.pop_front().ok_or_else(gone)?;
                if let Some((first, last)) = slab.bounds {
                    if first <= self.last_seq || first > last || last > self.seq_end {
                        return Err(FoldReadError::Mismatch(
                            "invalid folded slab sequence range".into(),
                        ));
                    }
                    if seq < first {
                        return Err(gone());
                    }
                    if seq > last {
                        self.last_seq = last;
                        continue;
                    }
                }
                let raw = read_reference_classified(
                    target,
                    ks,
                    &slab.reference,
                    ObjectType::Slab,
                    cache,
                    self.caller,
                )?;
                let decoded = records::decode(&raw).map_err(FoldReadError::Mismatch)?;
                let first = slab.bounds.map_or(self.last_seq + 1, |(first, _)| first);
                let last = decoded
                    .len()
                    .checked_sub(1)
                    .and_then(|len| first.checked_add(len as u64))
                    .filter(|&last| {
                        last <= self.seq_end && slab.bounds.is_none_or(|(_, end)| last == end)
                    })
                    .ok_or_else(|| {
                        FoldReadError::Mismatch(
                            "folded slab record count disagrees with its index".into(),
                        )
                    })?;
                (self.first_decoded, self.last_seq, self.decoded) = (first, last, decoded);
            }
            let record = seq
                .checked_sub(self.first_decoded)
                .and_then(|index| self.decoded.get(index as usize))
                .ok_or_else(gone)?;
            if record.stream == stream && record.offset < self.floor {
                return Err(gone());
            }
            frames.insert(
                seq,
                records::encode(record).map_err(FoldReadError::Mismatch)?,
            );
        }
        Ok(frames)
    }
}
