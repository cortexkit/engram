use super::*;
use crate::commit::{Item, ItemKind};

struct PrepareReads<'a, I: Iterator<Item = Option<(ObjRef, ObjectType)>>> {
    slabs: &'a mut SlabCache,
    ahead: ReadAhead<I>,
}

fn is_file_entry(entry: &Entry) -> bool {
    matches!(entry.items.as_slice(), [item] if item.kind == ItemKind::File)
        && crate::repo_backup::file_basename(&entry.entry_id).is_some()
}

fn items_in_order<'a>(entry: &'a Entry, order: &'a [usize]) -> impl Iterator<Item = &'a Item> {
    order.iter().map(|&index| &entry.items[index])
}

impl RestoreRun<'_> {
    /// Phase 1 — PREPARE: materialize + verify every entry into the
    /// temp tree. Only the entry's scratch directory is written. Placeholder
    /// rule: symlink items with absolute/../out-of-root targets
    /// materialize as placeholder FILES containing the target string;
    /// in-root relative links restore as links.
    pub fn prepare(
        &self,
        entries: &[Entry],
        journal: &mut dyn RestoreJournal,
    ) -> Result<Vec<String>, RestoreError> {
        self.prepare_inner(entries, journal, None)
    }

    pub(super) fn prepare_inner(
        &self,
        entries: &[Entry],
        journal: &mut dyn RestoreJournal,
        progress: Option<&RestoreCheckProgress>,
    ) -> Result<Vec<String>, RestoreError> {
        planning::validate_entries_for_restore(entries)?;

        let mut report = Vec::new();
        let mut slabs = SlabCache::default();
        // A selected file still has its own journal and scratch. Only reads
        // can cross those boundaries, using the same source and fixed cache.
        for group in entries.chunk_by(|a, b| is_file_entry(a) && is_file_entry(b)) {
            let order = if group.len() == 1 {
                pack_grouped_order(&group[0].items)
            } else {
                vec![0]
            };
            let items = |entry| items_in_order(entry, &order);
            let mut reads = PrepareReads {
                slabs: &mut slabs,
                ahead: ReadAhead::new(self.source, data_requests(group.iter().flat_map(items))),
            };
            for entry in group {
                self.prepare_entry(
                    entry,
                    items(entry),
                    journal,
                    progress,
                    &mut reads,
                    &mut report,
                )?;
            }
        }
        Ok(report)
    }

    fn prepare_entry<'a>(
        &self,
        entry: &Entry,
        items: impl Iterator<Item = &'a Item>,
        journal: &mut dyn RestoreJournal,
        progress: Option<&RestoreCheckProgress>,
        reads: &mut PrepareReads<'_, impl Iterator<Item = Option<(ObjRef, ObjectType)>>>,
        report: &mut Vec<String>,
    ) -> Result<(), RestoreError> {
        let mut preparation = PreparedEntry::default();
        let tmp = self.temp_root(&entry.entry_id)?;
        refuse_symlinks_beneath(self.scratch_dir(&entry.entry_id), &tmp)?;
        journal.record_preparation_started(&entry.entry_id)?;
        let mut changed = ChangedDirectories::default();
        let file_root = crate::repo_backup::file_basename(&entry.entry_id).is_some();
        changed.create_dir_all(if file_root {
            tmp.parent().expect("temp entry has a parent")
        } else {
            &tmp
        })?;
        if self.scratch_dirs.contains_key(&entry.entry_id) {
            #[cfg(unix)]
            set_private_dir(self.scratch_dir(&entry.entry_id))?;
            // A scratch root can also contain retained originals. Check
            // its Windows permissions without changing theirs.
            #[cfg(windows)]
            crate::private_fs::verify_private(self.scratch_dir(&entry.entry_id))?;
        }
        // This private root prevents access to decrypted content while the
        // files beneath it receive the modes they will have after install.
        let mut directories = PreparedDirectories::new(&tmp);
        if !file_root {
            directories.protect_root()?;
        }
        for item in items {
            // Checked per item, not once up front: an earlier symlink item of
            // this same manifest may have just created a link on this path.
            let dest = if file_root {
                tmp.clone()
            } else {
                directories.item_destination(&item.path)?
            };
            if item.kind == crate::commit::ItemKind::Symlink {
                let target = &item.symlink_target;
                let escapes = target.starts_with('/')
                    || target.split('/').any(|s| s == "..")
                    || target.is_empty();
                if escapes {
                    use std::io::Write as _;
                    let mut writer = crate::private_fs::create_file(&dest)?;
                    writer.write_all(target.as_bytes())?;
                    crate::durability::flush_writer(&writer)?;
                    report.push(format!(
                        "{}: symlink '{}' target escapes root; materialized as placeholder",
                        entry.entry_id, item.path
                    ));
                } else {
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(target, &dest)?;
                    // Non-unix has no symlink primitive here — never
                    // silently drop the item; materialize the target
                    // as a visible placeholder file and push a report
                    // entry so the placeholder is surfaced to the caller.
                    #[cfg(not(unix))]
                    {
                        use std::io::Write as _;
                        let mut writer = crate::private_fs::create_file(&dest)?;
                        writer.write_all(target.as_bytes())?;
                        crate::durability::flush_writer(&writer)?;
                        report.push(format!(
                                "{}: symlink '{}' materialized as placeholder (no symlink support on this platform)",
                                entry.entry_id, item.path
                            ));
                    }
                }
                #[cfg(not(unix))]
                set_item_mode(&dest, item.mode)?;
                preparation.nodes.insert(
                    item.path.clone(),
                    PreparedNode {
                        digest: *blake3::hash(target.as_bytes()).as_bytes(),
                        bytes: target.len() as u64,
                        symlink: cfg!(unix) && !escapes,
                    },
                );
                continue;
            }
            if item.kind == crate::commit::ItemKind::Tombstone {
                continue; // deliberate absence — nothing materializes
            }
            let dropped = item.mode & 0o7000;
            if dropped != 0 {
                report.push(format!(
                    "{}: '{}' dropped privileged mode bits {dropped:05o}",
                    entry.entry_id, item.path
                ));
            }
            #[cfg(feature = "capture-db")]
            if let Some(tip) = page_map_tip(item) {
                reads.ahead.page_db_boundary(reads.slabs);
                let (expected, finding) =
                    restore_page_db_with_mode(self.source, tip, &dest, Some(item.mode), progress)?;
                preparation.nodes.insert(item.path.clone(), expected);
                if let Some(finding) = finding {
                    preparation
                        .database_findings
                        .insert(item.path.clone(), finding);
                }
                continue;
            }
            // Hash and write one piece at a time. Only a bounded fetch
            // window is buffered, regardless of the item's size.
            use std::io::Write as _;
            let mut incomplete = IncompleteFile {
                path: &dest,
                complete: false,
            };
            let mut fh = crate::private_fs::create_file(&dest)?;
            set_private_file(&dest)?;
            let mut hasher = blake3::Hasher::new();
            let mut raw_len = 0u64;
            for data in &item.data {
                let piece = match reads
                    .slabs
                    .piece(self.source, &mut reads.ahead, data, &item.path)
                {
                    Ok(piece) => piece,
                    Err(error) => {
                        // Drop the partial temp file so no fetched prefix can
                        // ever be installed after a corrupt object or range.
                        drop(fh);
                        let _ = crate::restore_fs::remove_file(&dest);
                        return Err(if file_root && matches!(data, DataRef::Slice { .. }) {
                            RestoreError::PackedFileRead {
                                entry_id: entry.entry_id.clone(),
                                path: item.path.clone(),
                                source: Box::new(error),
                            }
                        } else {
                            error
                        });
                    }
                };
                hasher.update(&piece);
                raw_len = raw_len.checked_add(piece.len() as u64).ok_or_else(|| {
                    RestoreError::ValidationFailed("restore length overflow".into())
                })?;
                fh.write_all(&piece)?;
                #[cfg(feature = "test-support")]
                preparation_test_support::after_write();
            }
            let digest = *hasher.finalize().as_bytes();
            if raw_len != item.raw_len || digest != item.digest {
                // Drop the partial temp file — nothing was installed.
                drop(fh);
                let _ = crate::restore_fs::remove_file(&dest);
                return Err(RestoreError::ValidationFailed(format!(
                    "{}: reassembled '{}' does not match its manifest digest",
                    entry.entry_id, item.path
                )));
            }
            set_item_mode(&dest, item.mode)?;
            crate::durability::flush_writer(&fh)?;
            if item.kind == crate::commit::ItemKind::Db {
                if let Some(finding) = check_database(&dest, progress)? {
                    preparation
                        .database_findings
                        .insert(item.path.clone(), finding);
                }
            }
            incomplete.complete = true;
            preparation.nodes.insert(
                item.path.clone(),
                PreparedNode {
                    digest,
                    bytes: raw_len,
                    symlink: false,
                },
            );
        }
        sync_prepared_directories(
            if file_root {
                tmp.parent().expect("temp entry has a parent")
            } else {
                &tmp
            },
            &mut changed,
        )?;
        journal.record_preparation(&entry.entry_id, RestoreState::Prepared, preparation)?;
        Ok(())
    }
}
