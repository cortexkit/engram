use super::*;
use engram_core::commit::{pack_index, pieced_group_key, Entry, PackedIndex, PiecedIndexError};
use engram_core::publish::DedupSplit;
use engram_core::staging::{Journal, StagedItem};
use std::collections::HashMap;

pub(crate) struct PackedCaptureIndex {
    pub(crate) split: DedupSplit,
    pub(crate) packed: PackedIndex,
    pub(crate) payload_ids: BTreeSet<[u8; 16]>,
}

impl PackedCaptureIndex {
    fn closure_len(&self) -> u64 {
        (self.payload_ids.len() + self.packed.pieces.len() + 1) as u64
    }
}

type CaptureError = (String, String);
/// Items of an earlier backup by entry, and when their data was read.
type CarryCopies = BTreeMap<String, (Vec<StagedItem>, Option<u64>)>;

/// Fit the exact packed closure before sealing pieces, using only captured
/// items. Optional older copies are tried after the fresh inventory fits.
pub(crate) fn fit_index(
    journal: &mut Journal,
    budget: &mut RepoBudget,
    limit: u64,
    mut build: impl FnMut(&Journal) -> Result<PackedCaptureIndex, CaptureError>,
    load_carry: impl FnOnce(&[&str]) -> CarryCopies,
    staging_dir: &Path,
    omitted: &mut BTreeSet<String>,
) -> Result<PackedCaptureIndex, CaptureError> {
    let mut index = build(journal)?;
    if index.closure_len() <= limit {
        return Ok(index);
    }
    if leave_out_largest(
        journal,
        &budget.filled_by_people,
        limit,
        staging_dir,
        |journal| Ok(build(journal)?.closure_len()),
    )? {
        index = build(journal)?;
    }

    let mut evicted = BTreeSet::new();
    let mut carry_candidates = Vec::new();
    while index.closure_len() > limit {
        let Some(omission) = choose_exact_omission(budget, &index.split, &index.packed)
            .map_err(|error| (error.code().into(), error.to_string()))?
        else {
            return Err(("generation_closure_over_cap".into(), format!(
                "the packed generation needs {} objects but the limit is {limit}; no repo removal can make room",
                index.closure_len(),
            )));
        };
        for (id, _) in &omission.entries {
            if !budget.skipped.contains_key(id) && !budget.implicit_lists.contains(id) {
                carry_candidates.push(id.clone());
            }
            if let Some(items) = journal.entries.remove(id) {
                evicted.extend(
                    engram_core::staging::entry_closure(&items)
                        .filter(|reference| reference.staged_locally)
                        .map(|reference| reference.object_id),
                );
            }
            journal.filetree.remove(id);
            journal.skip_reports.remove(id);
            omitted.insert(id.clone());
        }
        budget.record_exact_omission(&omission.entries, omission.saving);
        index = build(journal)?;
    }

    if !carry_candidates.is_empty() {
        let ids = carry_candidates
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let mut copies = load_carry(&ids);
        for id in carry_candidates {
            let Some((items, read_at)) = copies.remove(&id) else {
                continue;
            };
            journal.entries.insert(id.clone(), items);
            journal
                .carried_read_at
                .extend(read_at.map(|read_at| (id.clone(), read_at)));
            match build(journal) {
                Ok(with_copy) if with_copy.closure_len() <= limit => {
                    index = with_copy;
                    if let Some((_, carry)) = budget.skipped.get_mut(&id) {
                        *carry = true;
                    }
                }
                other => {
                    if let Err((code, detail)) = other {
                        tracing::warn!(
                            entry_id = %id,
                            code = %code,
                            detail = %detail,
                            "could not keep the earlier copy of a project's files"
                        );
                    }
                    journal.entries.remove(&id);
                }
            }
        }
    }
    if !evicted.is_empty() {
        prune_evicted_objects(staging_dir, journal, evicted).map_err(|error| {
            (
                "capture_failed".into(),
                format!("pruning evicted repo objects: {error}"),
            )
        })?;
    }
    Ok(index)
}

struct ExactOmission {
    entries: Vec<(String, u64)>,
    saving: u64,
}

/// Sum only objects the removal actually frees. Pieces are packed independently
/// by checkout, so a tentative omission needs to repack only its own checkout.
fn choose_exact_omission(
    budget: &RepoBudget,
    split: &DedupSplit,
    packed: &PackedIndex,
) -> Result<Option<ExactOmission>, PiecedIndexError> {
    let mut groups = BTreeMap::<&str, Vec<&Entry>>::new();
    for entry in &split.entries {
        let (repo, group) = pieced_group_key(&entry.entry_id);
        if repo {
            groups.entry(group).or_default().push(entry);
        }
    }
    // Keep each checkout's group intact for the piece calculation. A partial
    // group would miscount pieces shared with a protected entry.
    groups.retain(|_, entries| entries.iter().all(|entry| budget.may_omit(&entry.entry_id)));
    if groups.is_empty() {
        return Ok(None);
    }

    let mut owners = HashMap::<[u8; 16], usize>::new();
    let mut repo_payload = HashMap::new();
    for (id, refs) in &split.closure {
        let ids: BTreeSet<_> = refs.iter().map(|reference| reference.object_id).collect();
        for &object in &ids {
            *owners.entry(object).or_default() += 1;
        }
        if id.starts_with("repo/") {
            repo_payload.insert(id.as_str(), ids);
        }
    }
    let repo_pieces: HashMap<_, BTreeSet<_>> = packed
        .entries
        .iter()
        .filter(|root| root.entry_id.starts_with("repo/"))
        .map(|root| {
            (
                root.entry_id.as_str(),
                root.spans.iter().map(|span| span.piece).collect(),
            )
        })
        .collect();
    let support = |entry: &Entry| {
        let id = entry.entry_id.as_str();
        (repo_payload[id].len() + repo_pieces[id].len()) as u64
    };

    let mut best_single: Option<(bool, ExactOmission)> = None;
    for group in groups.values() {
        let before = group
            .iter()
            .flat_map(|entry| &repo_pieces[entry.entry_id.as_str()])
            .collect::<BTreeSet<_>>()
            .len();
        for removed in group {
            let id = removed.entry_id.as_str();
            let freed_payload = repo_payload[id]
                .iter()
                .filter(|object| owners[*object] == 1)
                .count();
            let remaining: Vec<Entry> = group
                .iter()
                .filter(|entry| entry.entry_id != id)
                .map(|entry| (**entry).clone())
                .collect();
            let after = pack_index(&remaining)?.pieces.len();
            let saving = (freed_payload + before).saturating_sub(after) as u64;
            if saving > 0 {
                let carried = budget.skipped.get(id).is_some_and(|(_, carry)| *carry);
                let better = best_single.as_ref().is_none_or(|(best_carried, best)| {
                    (carried, saving) > (*best_carried, best.saving)
                });
                if better {
                    best_single = Some((
                        carried,
                        ExactOmission {
                            entries: vec![(id.into(), support(removed))],
                            saving,
                        },
                    ));
                }
            }
        }
    }
    if let Some((_, omission)) = best_single {
        return Ok(Some(omission));
    }

    // No single entry helps. An entire checkout can still free pieces or
    // payload that all its entries share, so rank complete groups by savings.
    let mut best_group: Option<ExactOmission> = None;
    for group in groups.values() {
        let mut removed_owners = HashMap::<[u8; 16], usize>::new();
        let mut pieces = BTreeSet::new();
        for entry in group {
            let id = entry.entry_id.as_str();
            for &object in &repo_payload[id] {
                *removed_owners.entry(object).or_default() += 1;
            }
            pieces.extend(repo_pieces[id].iter().copied());
        }
        let freed_payload = removed_owners
            .iter()
            .filter(|(object, count)| owners[*object] == **count)
            .count();
        let saving = (freed_payload + pieces.len()) as u64;
        if saving > 0 && best_group.as_ref().is_none_or(|best| saving > best.saving) {
            best_group = Some(ExactOmission {
                entries: group
                    .iter()
                    .map(|entry| (entry.entry_id.clone(), support(entry)))
                    .collect(),
                saving,
            });
        }
    }
    Ok(best_group)
}
