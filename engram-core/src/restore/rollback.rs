use super::*;
use std::io::{ErrorKind, Read};

impl RestoreRun<'_> {
    pub(super) fn verify_prepared_entry(
        &self,
        entry_id: &str,
        preparation: &PreparedEntry,
    ) -> Result<(), RestoreError> {
        let tmp = self.temp_root(entry_id)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &tmp)?;
        verify_prepared_tree(entry_id, &tmp, preparation)
    }

    pub(super) fn rollback_failed_journal_write(
        &self,
        entry_id: &str,
        preparation: &PreparedEntry,
        consented_plan: &[PlannedChange],
        original_was_absent: bool,
    ) -> Result<(), RestoreError> {
        let live = &self.targets[entry_id];
        let tmp = self.temp_root(entry_id)?;
        let undo = self.undo_root(entry_id)?;
        let ambiguous = || RestoreError::AmbiguousRollback {
            entry_id: entry_id.into(),
            live_path: live.clone(),
            undo_path: undo.clone(),
        };

        verify_prepared_tree(entry_id, live, preparation)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &tmp)?;
        require_absent(&tmp)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &undo)?;
        let metadata = fs::symlink_metadata(&undo)?;
        if self.original_was_absent(entry_id)? != original_was_absent
            || target_is_link(&undo, &metadata)?
        {
            return Err(ambiguous());
        }
        if original_was_absent {
            if !metadata.is_dir() || fs::read_dir(&undo)?.next().transpose()?.is_some() {
                return Err(ambiguous());
            }
        } else if !preimage_mismatches(entry_id, &undo, consented_plan)?.is_empty() {
            return Err(ambiguous());
        }

        // Retain the replacement rather than deleting it. A failed rename,
        // flush or journal write leaves recovery the trees that still exist.
        crate::restore_fs::rename(live, &tmp)?;
        sync_rename_parents(live, &tmp)?;
        require_absent(live)?;
        if original_was_absent {
            // Remove only the empty marker directory, never unexpected content.
            fs::remove_dir(&undo)?;
            sync_directory(undo.parent().expect("undo root has a parent"))?;
            self.clear_absence_marker(entry_id)?;
        } else {
            crate::restore_fs::rename(&undo, live)?;
            sync_rename_parents(&undo, live)?;
        }
        Ok(())
    }
}

pub(super) fn record_post_swap_state(
    entry_id: &str,
    state: RestoreState,
    journal: &mut dyn RestoreJournal,
    rollback: impl FnOnce() -> Result<(), RestoreError>,
) -> Result<(), RestoreError> {
    let Err(write) = journal.record(entry_id, state) else {
        return Ok(());
    };
    match rollback().and_then(|()| journal.record(entry_id, RestoreState::RolledBack)) {
        Ok(()) => Err(write),
        Err(rollback) => Err(RestoreError::PostSwapJournalFailure {
            write: Box::new(write),
            rollback: Box::new(rollback),
        }),
    }
}

fn require_absent(path: &Path) -> Result<(), RestoreError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(RestoreError::TargetRead {
            path: path.into(),
            source,
        }),
        Ok(_) => Err(RestoreError::TargetRead {
            path: path.into(),
            source: std::io::Error::new(
                ErrorKind::AlreadyExists,
                "rollback destination is occupied",
            ),
        }),
    }
}

pub(super) fn plan_preimage_matches(
    entry_id: &str,
    live: &Path,
    consented_plan: Option<&[PlannedChange]>,
    original_absent: bool,
) -> bool {
    let mut changes = consented_plan
        .unwrap_or_default()
        .iter()
        .filter(|change| change.entry_id == entry_id)
        .peekable();
    let has_entry_plan = changes.peek().is_some();
    let recorded_present = changes.any(|change| change.target_fingerprint.is_some());
    match fs::symlink_metadata(live) {
        Err(error) if error.kind() == ErrorKind::NotFound => {
            !recorded_present && (original_absent || has_entry_plan)
        }
        Ok(metadata) if recorded_present && !original_absent => {
            target_is_link(live, &metadata).is_ok_and(|link| !link)
                && preimage_mismatches(entry_id, live, consented_plan.unwrap_or_default())
                    .is_ok_and(|mismatches| mismatches.is_empty())
        }
        _ => false,
    }
}

/// Check the exact shape materialized by prepare, including directory ancestry.
pub(super) fn verify_prepared_tree(
    entry_id: &str,
    root: &Path,
    preparation: &PreparedEntry,
) -> Result<(), RestoreError> {
    let changed = |path: PathBuf| RestoreError::PreparedContentChanged {
        entry_id: entry_id.into(),
        path,
    };
    let ancestors: BTreeSet<_> = preparation
        .nodes
        .keys()
        .flat_map(|key| key.match_indices('/').map(|(end, _)| &key[..end]))
        .collect();
    let basename = crate::repo_backup::file_basename(entry_id);
    let mut found = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let metadata = fs::symlink_metadata(&path).map_err(|_| changed(path.clone()))?;
        let symlink = target_is_link(&path, &metadata)?;
        let directory = metadata.is_dir() && !symlink;
        if path == root && (directory != basename.is_none() || symlink) {
            return Err(changed(path));
        }
        if directory {
            if path != root && !ancestors.contains(fingerprint_key(root, &path)?.as_str()) {
                return Err(changed(path));
            }
            for child in fs::read_dir(&path)? {
                stack.push(child?.path());
            }
            continue;
        }
        let rel = match &basename {
            Some(name) => name.clone(),
            None => fingerprint_key(root, &path)?,
        };
        let expected = preparation
            .nodes
            .get(&rel)
            .ok_or_else(|| changed(path.clone()))?;
        if symlink != expected.symlink || (!symlink && !metadata.is_file()) {
            return Err(changed(path));
        }
        let (digest, bytes) = prepared_leaf_digest(&path, symlink)?;
        if digest != expected.digest || bytes != expected.bytes || !found.insert(rel) {
            return Err(changed(path));
        }
    }
    if let Some(missing) = preparation.nodes.keys().find(|path| !found.contains(*path)) {
        return Err(changed(if basename.is_some() {
            root.to_path_buf()
        } else {
            root.join(missing)
        }));
    }
    Ok(())
}

fn prepared_leaf_digest(path: &Path, symlink: bool) -> std::io::Result<([u8; 32], u64)> {
    if symlink {
        let bytes = fs::read_link(path)?.into_os_string().into_encoded_bytes();
        return Ok((*blake3::hash(&bytes).as_bytes(), bytes.len() as u64));
    }
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0; 64 * 1024];
    let mut bytes = 0u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
        bytes += count as u64;
    }
    Ok((*hasher.finalize().as_bytes(), bytes))
}
