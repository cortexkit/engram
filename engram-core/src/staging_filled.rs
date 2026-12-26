//! Folders that people and agents fill with whatever they like
//! (`filled_by_people` in a module's catalog).
//!
//! The module doesn't decide what lies in such a folder, so nothing in it may
//! cost another entry its backup. The folder is captured last, takes the objects
//! that are left, and leaves out single files instead of refusing.

use super::*;
use crate::catalog::PlannedEntry;
use crate::restore::{RestorableItemPaths, RestoreError};
use std::collections::HashSet;

/// Objects that stay free for index pieces. How many pieces a backup needs is
/// known only after everything is captured, and one is already counted for each
/// module. A piece lists thousands of files, so this is enough for hundreds of
/// thousands of them.
pub(super) const INDEX_PIECE_RESERVE: u64 = 64;

/// Sorts these folders behind all other entries and among themselves by entry
/// id. A stable sort leaves the others in their order.
pub(super) fn capture_rank(entry: &PlannedEntry) -> Option<&str> {
    entry.filled_by_people.then_some(entry.entry_id.as_str())
}

/// The share of a folder that people fill: everything that is left, less the
/// reserve for index pieces. Nobody comes after it, so it aims for all of it.
pub(super) fn without_reserve(cap: PageDbClosureCap) -> PageDbClosureCap {
    let limit = cap.limit.saturating_sub(INDEX_PIECE_RESERVE);
    PageDbClosureCap {
        target: limit,
        limit,
    }
}

/// Split the files of a folder into those that can be restored side by side on a
/// computer that ignores case, and the rest. The first path in byte order wins.
pub(super) fn first_of_same_names(
    entry_id: &str,
    mut candidates: Vec<(PathBuf, String)>,
) -> (Vec<(PathBuf, String)>, Vec<PathBuf>) {
    candidates.sort_by(|a, b| a.1.cmp(&b.1));
    let mut names = RestorableItemPaths::new(entry_id);
    let collides: Vec<bool> = candidates
        .iter()
        .map(|(_, path)| matches!(names.add(path), Err(RestoreError::ItemPathCollision { .. })))
        .collect();
    let mut left_out = Vec::new();
    let mut kept = Vec::with_capacity(candidates.len());
    for (candidate, collides) in candidates.into_iter().zip(collides) {
        if collides {
            left_out.push(candidate.0);
        } else {
            kept.push(candidate);
        }
    }
    (kept, left_out)
}

/// The objects that one folder may still add to the backup. An object that is
/// already in the backup is free.
pub(super) struct ObjectRoom<'a> {
    limit: u64,
    taken: HashSet<[u8; 16]>,
    order: Vec<[u8; 16]>,
    charged: Option<&'a HashSet<[u8; 16]>>,
}

impl<'a> ObjectRoom<'a> {
    fn new(limit: u64, charged: Option<&'a HashSet<[u8; 16]>>) -> Self {
        Self {
            limit,
            taken: HashSet::new(),
            order: Vec::new(),
            charged,
        }
    }

    pub(super) fn take(&mut self, object_id: [u8; 16]) -> Result<(), GenerationClosureOverCap> {
        if self
            .charged
            .is_some_and(|charged| charged.contains(&object_id))
            || self.taken.contains(&object_id)
        {
            return Ok(());
        }
        let used = self.taken.len() as u64 + 1;
        if used > self.limit {
            return Err(GenerationClosureOverCap {
                used,
                limit: self.limit,
                top_consumers: Vec::new(),
                detail: "a folder that people fill needs more objects than are left".into(),
            });
        }
        self.taken.insert(object_id);
        self.order.push(object_id);
        Ok(())
    }

    fn checkpoint(&self) -> usize {
        self.order.len()
    }

    fn rollback(&mut self, checkpoint: usize) {
        for id in self.order.drain(checkpoint..) {
            self.taken.remove(&id);
        }
    }
}

/// Whether an earlier copy of the folder `entry_id` fits into what is left of
/// the backup.
pub fn last_copy_fits(
    head_maps: &mut dyn PageDbHeadMaps,
    entry_id: &str,
    items: &[StagedItem],
) -> bool {
    let Some(cap) = head_maps.nonempty_entry_cap(entry_id) else {
        return true;
    };
    let mut room = ObjectRoom::new(without_reserve(cap).limit, head_maps.charged_objects());
    entry_closure(items).all(|reference| room.take(reference.object_id).is_ok())
}

/// What stands in for a folder of which nothing new was backed up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastCopy {
    Kept,
    Missing,
    /// There can be one, but the backup has no room for it either.
    DoesNotFit,
}

impl LastCopy {
    fn sentence(self) -> &'static str {
        match self {
            Self::Kept => "its last copy is kept",
            Self::Missing => "there is no earlier copy to keep",
            Self::DoesNotFit => {
                "a copy from earlier backups doesn't fit either and stays only there"
            }
        }
    }
}

impl Journal {
    /// Report files of a folder that was backed up without them, because there
    /// was no room left. They join those reported before.
    pub fn leave_out_files(&mut self, entry_id: &str, paths: impl IntoIterator<Item = String>) {
        let listed = self
            .files_without_room
            .entry(entry_id.to_owned())
            .or_default();
        listed.extend(paths);
        listed.sort();
        listed.dedup();
        let reason = filetree_walk::bounded_name_report(
            "did not fit into the backup: ",
            listed.iter().cloned(),
        );
        self.replace_skip(entry_id, CaptureSkipCause::FilesOverBackupLimit, reason);
    }

    /// Report a folder of which nothing new was backed up, because there was no
    /// room left. What was noted about its files belongs to a capture that isn't
    /// used.
    pub fn leave_out_folder(&mut self, entry_id: &str, copy: LastCopy) {
        // A late object-limit trim can remove what was left after the disk
        // ran out of room. Keep the separately reported disk omissions.
        let disk_skip = self.skip_reports.get(entry_id).and_then(|reports| {
            reports
                .iter()
                .find(|(cause, _)| *cause == CaptureSkipCause::FilesOverDiskSpace)
                .cloned()
        });
        self.forget_walk(entry_id);
        if let Some((cause, reason)) = disk_skip {
            self.replace_skip(entry_id, cause, reason);
        }
        let copy = copy.sentence();
        self.replace_skip(
            entry_id,
            CaptureSkipCause::FolderOverBackupLimit,
            format!("the backup has no room for it, so nothing new of it was backed up; {copy}"),
        );
    }

    pub(super) fn leave_out_files_for_disk(&mut self, entry_id: &str, mut paths: Vec<String>) {
        paths.sort_unstable();
        paths.dedup();
        let reason = filetree_walk::bounded_name_report(
            "were left out because this computer's disk has no room for them: ",
            paths.into_iter(),
        );
        self.replace_skip(entry_id, CaptureSkipCause::FilesOverDiskSpace, reason);
    }

    fn leave_out_folder_for_disk(&mut self, entry_id: &str, copy: LastCopy) {
        let copy = if copy == LastCopy::DoesNotFit {
            "the earlier copy doesn't fit under the backup's object limit and stays only in earlier backups"
        } else {
            copy.sentence()
        };
        self.replace_skip(
            entry_id,
            CaptureSkipCause::FolderOverDiskSpace,
            format!("this computer's disk has no room for it, so nothing new of it was backed up; {copy}"),
        );
    }

    pub(super) fn forget_walk(&mut self, entry_id: &str) {
        self.skip_reports.remove(entry_id);
        self.unreadable_items.remove(entry_id);
        self.files_without_room.remove(entry_id);
    }

    fn replace_skip(&mut self, entry_id: &str, cause: CaptureSkipCause, reason: String) {
        let reports = self.skip_reports.entry(entry_id.to_owned()).or_default();
        reports.retain(|(reported, _)| *reported != cause);
        reports.push((cause, reason));
    }
}

impl Staging<'_> {
    /// Add the large files of a folder to its `items`, from the smallest to the
    /// largest, as long as there is room beside the packs. After a disk refusal
    /// no larger file may stage fresh chunks, but a file that can be reused
    /// entirely still takes no disk space.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn capture_large_files_that_fit(
        &self,
        mut large: Vec<PackMember>,
        source: &mut FiletreeSource<'_>,
        items: &mut Vec<StagedItem>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        gear: &Gear,
        dedup: Option<&DedupMap>,
        local: &mut std::collections::HashMap<[u8; 32], ChunkRef>,
        cap: Option<PageDbClosureCap>,
        charged: Option<&HashSet<[u8; 16]>>,
    ) -> Result<usize, StageError> {
        use std::io::Read;
        let mut room = cap.map(|cap| ObjectRoom::new(cap.limit, charged));
        if let Some(room) = &mut room {
            // The files can have changed since the packs were planned.
            for reference in entry_closure(items) {
                room.take(reference.object_id)?;
            }
        }
        large.sort_by(|a, b| (a.len, &a.item_path).cmp(&(b.len, &b.item_path)));
        let mut captured = 0;
        let mut large = large.into_iter();
        let no_writes = || 0;
        let mut disk_room = source.disk_room;
        for member in large.by_ref() {
            let read = source.read_for_sealing(&member.file, &member.item_path);
            let mut reader: Box<dyn Read> = match source.readable(&member.file, read)? {
                None | Some(SealRead::Skipped) => continue,
                Some(SealRead::Small(bytes)) if bytes.is_empty() => {
                    items.push(empty_item(member.item_path));
                    continue;
                }
                // It shrank. The packs are closed, so it is stored like a large one.
                Some(SealRead::Small(bytes)) => Box::new(std::io::Cursor::new(bytes)),
                Some(SealRead::Large(prefix, file)) => {
                    Box::new(std::io::Cursor::new(prefix).chain(file))
                }
            };
            let checkpoint = room.as_ref().map_or(0, ObjectRoom::checkpoint);
            let mut minted = Vec::new();
            let staged = self.stage_stream_with_local(
                &mut *reader,
                &mut || {
                    let id = mint_object_id();
                    minted.push(id);
                    id
                },
                gear,
                dedup,
                local,
                Some(&member.file),
                room.as_mut(),
                disk_room,
            );
            let stop = match staged {
                Err(StageError::GenerationClosureOverCap(_)) => {
                    source.without_room.push(member.item_path);
                    true
                }
                Err(StageError::FilledDiskFull { .. }) => {
                    source.without_disk_room.push(member.item_path);
                    disk_room = Some(&no_writes);
                    false
                }
                other => {
                    if let Some(item) = source.readable(&member.file, other)? {
                        items.push(StagedItem {
                            path: member.item_path,
                            ..item
                        });
                        captured += 1;
                        continue;
                    }
                    false
                }
            };
            self.discard_staged(&minted)?;
            if !minted.is_empty() && !stop {
                let minted: HashSet<_> = minted.into_iter().collect();
                local.retain(|_, reference| !minted.contains(&reference.object_id));
            }
            if let Some(room) = &mut room {
                room.rollback(checkpoint);
            }
            if stop {
                break;
            }
        }
        source
            .without_room
            .extend(large.map(|member| member.item_path));
        if items.iter().all(|item| item.raw_len == 0) {
            // An entry without any content must not replace the last copy.
            if !source.without_disk_room.is_empty() {
                return Err(StageError::FilledDiskFull {
                    also_over_object_limit: !source.without_room.is_empty(),
                });
            }
            if !source.without_room.is_empty() {
                let limit = cap.map_or(0, |cap| cap.limit);
                return Err(StageError::GenerationClosureOverCap(
                    GenerationClosureOverCap {
                        used: limit.saturating_add(1),
                        limit,
                        top_consumers: Vec::new(),
                        detail: "none of a folder's files fits into the backup".into(),
                    },
                ));
            }
        }
        Ok(captured)
    }

    /// Delete objects that were sealed for nothing. They would only take up disk
    /// space until the backup is uploaded.
    pub(super) fn discard_staged(&self, object_ids: &[[u8; 16]]) -> Result<(), StageError> {
        for object_id in object_ids {
            match fs::remove_file(self.dir.join(hex(object_id))) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into())
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Nothing new of a folder that people fill can be backed up, because of
    /// `error`: put its last copy in its place if there is room for it.
    pub(super) fn keep_last_copy(
        &self,
        plan: &CapturePlan,
        entry: &PlannedEntry,
        error: StageError,
        journal: &mut Journal,
        head_maps: &mut dyn PageDbHeadMaps,
        faults: &mut dyn SourceFaults,
    ) -> Result<(), StageError> {
        let entry_id = entry.entry_id.as_str();
        journal.forget_walk(entry_id);
        let disk = matches!(error, StageError::FilledDiskFull { .. });
        let objects = matches!(
            error,
            StageError::GenerationClosureOverCap(_)
                | StageError::FilledDiskFull {
                    also_over_object_limit: true
                }
        );
        let for_want_of_room = disk || objects;
        let copy = if for_want_of_room {
            faults.last_copy(entry_id)
        } else {
            faults.set_aside(SourceFault {
                module_id: plan.module_id.clone(),
                entry_id: entry_id.to_owned(),
                error,
            })
        }
        .map_err(StageError::without_path)?;
        let fits = copy
            .as_deref()
            .is_none_or(|items| last_copy_fits(head_maps, entry_id, items));
        if !fits {
            faults.copy_left_out(entry_id);
        }
        if for_want_of_room {
            let stands_in = match (&copy, fits) {
                (None, _) => LastCopy::Missing,
                (Some(_), true) => LastCopy::Kept,
                (Some(_), false) => LastCopy::DoesNotFit,
            };
            if objects {
                journal.leave_out_folder(entry_id, stands_in);
            }
            if disk {
                journal.leave_out_folder_for_disk(entry_id, stands_in);
            }
        }
        let copy = copy.filter(|_| fits);
        head_maps.record_closure(entry_id, copy.as_deref().unwrap_or_default())?;
        if let Some(items) = copy {
            journal.entries.insert(entry_id.to_owned(), items);
        }
        Ok(())
    }
}
