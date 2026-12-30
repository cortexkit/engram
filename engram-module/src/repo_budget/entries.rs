use super::*;
use engram_core::catalog::PlannedEntry;
use engram_core::client_ops::PUBLICATION_ENTRY_CAP;
use engram_core::commit::pieced_group_key;
use engram_core::staging::{entry_closure, Journal};
use std::{cmp::Reverse, collections::BinaryHeap};

/// Each omission buys one row in the entry table, regardless of how big its
/// files are. Trim the largest checkout first, not its smaller neighbours.
pub(crate) fn fit_entry_count<'a>(
    journal: &mut Journal,
    budget: &mut RepoBudget,
    listed: impl Iterator<Item = &'a PlannedEntry>,
    staging_dir: &Path,
    omitted: &mut BTreeSet<String>,
) -> Result<(), (String, String)> {
    let excess = journal.entries.len().saturating_sub(PUBLICATION_ENTRY_CAP);
    if excess == 0 {
        return Ok(());
    }
    let order: BTreeMap<_, _> = listed
        .enumerate()
        .map(|(i, e)| (e.entry_id.as_str(), i))
        .collect();
    let mut groups = BTreeMap::<String, Vec<String>>::new();
    for id in journal.entries.keys().filter(|id| budget.may_omit(id)) {
        groups
            .entry(pieced_group_key(id).1.into())
            .or_default()
            .push(id.clone());
    }
    if groups.values().map(Vec::len).sum::<usize>() < excess {
        // Even removing every optional entry cannot fit the mandatory ones.
        // Let publication report that the mandatory entries exceed the limit.
        return Ok(());
    }
    let mut largest = BinaryHeap::new();
    for (group, ids) in &mut groups {
        // Pop carried copies first, then work back from the end of the list.
        ids.sort_by_key(|id| {
            (
                !journal.filetree.contains_key(id),
                order.get(id.as_str()).copied(),
            )
        });
        largest.push((ids.len(), Reverse(group.clone())));
    }
    let mut evicted = BTreeSet::new();
    for _ in 0..excess {
        let (_, Reverse(group)) = largest.pop().expect("enough optional entries");
        let group_entries = groups.get_mut(&group).unwrap();
        let id = group_entries.pop().unwrap();
        if !group_entries.is_empty() {
            largest.push((group_entries.len(), Reverse(group)));
        }
        let items = journal.entries.remove(&id).unwrap();
        let mut objects = BTreeSet::new();
        for reference in entry_closure(&items) {
            objects.insert(reference.object_id);
            if reference.staged_locally {
                evicted.insert(reference.object_id);
            }
        }
        budget
            .skipped
            .insert(id.clone(), (objects.len() as u64, false));
        journal.filetree.remove(&id);
        journal.skip_reports.remove(&id);
        journal.carried_read_at.remove(&id);
        omitted.insert(id);
    }
    prune_evicted_objects(staging_dir, journal, evicted).map_err(|error| {
        (
            "capture_failed".into(),
            format!("pruning evicted repo objects: {error}"),
        )
    })
}
