//! Folders that people fill never cost another entry its backup. Capture counts
//! their data exactly and keeps a reserve for index pieces, so there is nothing
//! to do here unless the exact count is still too high in the end.

use super::*;
use engram_core::staging::{entry_closure, CaptureSkipCause, Journal, LastCopy, StagedItem};

/// Leave out the largest files of the folders in `filled`, one after another,
/// until `count` objects are within `limit`. The folder that was captured last
/// comes first. Returns whether anything was left out.
pub(crate) fn leave_out_largest(
    journal: &mut Journal,
    filled: &BTreeSet<String>,
    limit: u64,
    staging_dir: &Path,
    mut count: impl FnMut(&Journal) -> Result<u64, (String, String)>,
) -> Result<bool, (String, String)> {
    let mut evicted = BTreeSet::new();
    let mut changed = false;
    for entry_id in filled.iter().rev() {
        let Some(items) = journal.entries.get(entry_id).cloned() else {
            continue;
        };
        if count(journal)? <= limit {
            break;
        }
        // Even empty files take space in the packed index.
        let mut largest: Vec<&StagedItem> = items.iter().collect();
        largest.sort_by(|a, b| (b.raw_len, &b.path).cmp(&(a.raw_len, &a.path)));
        if largest.is_empty() {
            continue;
        }
        let without = |dropped: usize| {
            let dropped: BTreeSet<&str> = largest[..dropped]
                .iter()
                .map(|item| item.path.as_str())
                .collect();
            items
                .iter()
                .filter(|item| !dropped.contains(item.path.as_str()))
                .cloned()
                .collect::<Vec<_>>()
        };
        // Counting packs the index of the whole backup, so look for the smallest
        // number of files by halving instead of counting after each one.
        let (mut too_few, mut enough) = (0, largest.len());
        while enough - too_few > 1 {
            let middle = too_few + (enough - too_few) / 2;
            journal.entries.insert(entry_id.clone(), without(middle));
            if count(journal)? <= limit {
                enough = middle;
            } else {
                too_few = middle;
            }
        }
        let kept = without(enough);
        evicted.extend(
            entry_closure(&items)
                .filter(|reference| reference.staged_locally)
                .map(|reference| reference.object_id),
        );
        changed = true;
        if kept.is_empty() || (largest[0].raw_len != 0 && kept.iter().all(|item| item.raw_len == 0))
        {
            // An entry without any content must not replace the last copy.
            journal.entries.remove(entry_id);
            journal.filetree.remove(entry_id);
            journal.leave_out_folder(entry_id, LastCopy::DoesNotFit);
            continue;
        }
        if let Some(status) = journal.filetree.get_mut(entry_id) {
            status.closure_objects = entry_closure(&kept)
                .map(|reference| reference.object_id)
                .collect::<BTreeSet<_>>()
                .len() as u64;
            status.large_files = kept
                .iter()
                .filter(|item| item.chunks.iter().any(|chunk| chunk.slice.is_none()))
                .count();
        }
        journal.entries.insert(entry_id.clone(), kept);
        journal.leave_out_files(
            entry_id,
            largest[..enough].iter().map(|item| item.path.clone()),
        );
    }
    if !evicted.is_empty() {
        prune_evicted_objects(staging_dir, journal, evicted).map_err(|error| {
            (
                "capture_failed".to_string(),
                format!("pruning the objects of left-out files: {error}"),
            )
        })?;
    }
    Ok(changed)
}

/// Bring the skips of the folders in `filled` up to date with `journal`, where
/// more files can have been left out since.
pub(crate) fn refresh_skips(
    journal: &Journal,
    filled: &BTreeSet<String>,
    skips: &mut Vec<GenerationCaptureSkip>,
) {
    use GenerationCaptureSkipCause::{FilesOverBackupLimit, FolderOverBackupLimit};
    skips.retain(|skip| {
        !(filled.contains(&skip.entry_id)
            && matches!(skip.cause, FilesOverBackupLimit | FolderOverBackupLimit))
    });
    for entry_id in filled {
        for (cause, reason) in journal.skip_reports.get(entry_id).into_iter().flatten() {
            let cause = match cause {
                CaptureSkipCause::FilesOverBackupLimit => FilesOverBackupLimit,
                CaptureSkipCause::FolderOverBackupLimit => FolderOverBackupLimit,
                _ => continue,
            };
            skips.push(GenerationCaptureSkip {
                entry_id: entry_id.clone(),
                cause,
                reason: reason.clone(),
                repo_limit: None,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::envelope::ObjectType;
    use engram_core::staging::ChunkRef;

    const FOLDER: &str = "agents/files";
    const PROJECT: &str = "repo/2f77/dir/2e";

    fn file(path: String, objects: std::ops::Range<u8>) -> StagedItem {
        StagedItem {
            path,
            mode: 0o644,
            raw_len: objects.len() as u64 * 1000,
            digest: [0; 32],
            is_db: false,
            chunks: objects
                .map(|id| ChunkRef {
                    object_type: ObjectType::Chunk,
                    object_id: [id; 16],
                    digest: [id; 32],
                    raw_len: 1000,
                    encoding_id: 1,
                    key_epoch: 0,
                    slice: None,
                    wire_len: Some(1000),
                    wire_b3: Some([id; 32]),
                    staged_locally: true,
                })
                .collect(),
            closure_only: Vec::new(),
        }
    }

    fn journal(empty_files: usize) -> Journal {
        let suffix = "x".repeat(210);
        let mut files: Vec<_> = (0..empty_files)
            .map(|index| file(format!("{index:05}-{suffix}"), 0..0))
            .collect();
        files.extend([
            file("a-largest".into(), 1..5),
            file("b-middle".into(), 5..8),
            file("c-small".into(), 8..9),
        ]);
        Journal {
            entries: BTreeMap::from([
                (FOLDER.into(), files),
                (PROJECT.into(), vec![file("plan".into(), 9..10)]),
            ]),
            ..Default::default()
        }
    }

    /// The index as a capture packs it.
    fn index(journal: &Journal) -> Result<PackedCaptureIndex, (String, String)> {
        let split =
            engram_core::publish::journal_to_entries(journal, &Default::default(), 0, 1).unwrap();
        let packed = engram_core::commit::pack_index(&split.entries).unwrap();
        let payload_ids = split
            .closure
            .values()
            .flatten()
            .map(|reference| reference.object_id)
            .collect();
        Ok(PackedCaptureIndex {
            split,
            packed,
            payload_ids,
        })
    }

    fn total(journal: &Journal) -> u64 {
        let index = index(journal).unwrap();
        (index.payload_ids.len() + index.packed.pieces.len() + 1) as u64
    }

    /// Fit `journal` into `limit` and return which of its files with content are
    /// left, and the objects of the staged ones.
    fn fit(
        journal: &mut Journal,
        limit: u64,
        label: &str,
    ) -> (Result<u64, (String, String)>, Vec<String>, RepoBudget) {
        let staging =
            std::env::temp_dir().join(format!("engram-fit-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&staging).unwrap();
        for id in 1..10 {
            std::fs::write(staging.join(crate::hex16(&[id; 16])), b"sealed").unwrap();
        }
        let mut budget = RepoBudget {
            filled_by_people: BTreeSet::from([FOLDER.to_string()]),
            ..Default::default()
        };
        let fitted = fit_index(
            journal,
            &mut budget,
            limit,
            index,
            |_| BTreeMap::new(),
            &staging,
            &mut BTreeSet::new(),
        )
        .map(|index| (index.payload_ids.len() + index.packed.pieces.len() + 1) as u64);
        let on_disk: BTreeSet<_> = std::fs::read_dir(&staging)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let used: BTreeSet<_> = journal
            .entries
            .values()
            .flat_map(|items| entry_closure(items))
            .map(|reference| crate::hex16(&reference.object_id))
            .collect();
        if fitted.is_ok() {
            assert_eq!(on_disk, used, "nothing is uploaded for a left-out file");
        }
        std::fs::remove_dir_all(staging).unwrap();
        let left = journal
            .entries
            .get(FOLDER)
            .into_iter()
            .flatten()
            .filter(|item| item.raw_len > 0)
            .map(|item| item.path.clone())
            .collect();
        (fitted, left, budget)
    }

    /// Long lists of files need more index pieces than the one that is counted
    /// before the index is packed.
    #[test]
    fn index_pieces_cost_the_largest_files_and_no_project() {
        let whole = total(&journal(14_000));
        let pieces = whole - 9 - 1;
        assert!(pieces > 2, "the folder's own list needs several: {pieces}");
        for (limit, left, reason) in [
            (whole, &["a-largest", "b-middle", "c-small"][..], None),
            (
                whole - 1,
                &["b-middle", "c-small"],
                Some("did not fit into the backup: 'a-largest'"),
            ),
            (
                whole - 5,
                &["c-small"],
                Some("did not fit into the backup: 'a-largest', 'b-middle'"),
            ),
        ] {
            let mut journal = journal(14_000);
            let (fitted, kept, budget) = fit(&mut journal, limit, "pieces");
            assert!(fitted.unwrap() <= limit);
            assert_eq!(kept, left, "limit {limit}");
            assert!(journal.entries.contains_key(PROJECT));
            assert!(budget.skipped.is_empty());
            let mut skips = Vec::new();
            refresh_skips(&journal, &budget.filled_by_people, &mut skips);
            refresh_skips(&journal, &budget.filled_by_people, &mut skips);
            assert_eq!(
                skips
                    .iter()
                    .map(|skip| skip.reason.as_str())
                    .collect::<Vec<_>>(),
                reason.into_iter().collect::<Vec<_>>()
            );
        }
    }

    /// Files that were left out during the capture stay in the report.
    #[test]
    fn a_later_omission_joins_the_earlier_ones() {
        let mut journal = journal(0);
        journal.leave_out_files(FOLDER, ["video".to_string()]);
        let limit = total(&journal) - 1;
        fit(&mut journal, limit, "joins").0.unwrap();
        assert_eq!(
            journal.skip_reports[FOLDER],
            [(
                CaptureSkipCause::FilesOverBackupLimit,
                "did not fit into the backup: 'a-largest', 'video'".to_string()
            )]
        );
    }

    /// The folder goes before the project does, and never as an empty one.
    #[test]
    fn projects_are_looked_at_only_after_the_whole_folder() {
        let mut journal = journal(3);
        // The manifest, the project's file and its piece.
        let (fitted, _, budget) = fit(&mut journal, 3, "whole");
        assert_eq!(fitted.unwrap(), 3);
        assert_eq!(journal.entries.keys().collect::<Vec<_>>(), [PROJECT]);
        assert!(budget.skipped.is_empty());
        assert_eq!(
            journal.skip_reports[FOLDER][0].0,
            CaptureSkipCause::FolderOverBackupLimit
        );
    }
}
