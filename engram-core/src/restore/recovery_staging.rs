use super::*;

impl RestoreRun<'_> {
    pub(super) fn reconcile_recovery_staging(
        &self,
        entry_id: &str,
        state: RestoreState,
        plan: &[PlannedChange],
        preparation: Option<&PreparedEntry>,
        just_rolled_back: bool,
        abandon_temp: bool,
    ) -> Result<Vec<PathBuf>, RestoreError> {
        use RestoreState::*;
        let mut retained = Vec::new();
        if state == Prepared {
            return Ok(retained);
        }
        let scratch = self.scratch_dir(entry_id);
        if !readable_staging_dir(scratch, &mut retained)? {
            return Ok(retained);
        }
        let discarded = scratch.join("discarded");
        let entry = entry_child_root(&discarded, entry_id)?;
        let mut inspect_discards = false;
        if readable_staging_dir(&discarded, &mut retained)? {
            inspect_discards = readable_staging_dir(&entry, &mut retained)?;
        }
        let mut temp = None;
        let terminal = matches!(state, RolledBack | Committed);
        if terminal && abandon_temp && readable_staging_dir(&scratch.join("tmp"), &mut retained)? {
            let path = self.temp_root(entry_id)?;
            if metadata(&path)?.is_some() {
                temp = Some(path);
            }
        }
        if !inspect_discards && temp.is_none() {
            return Ok(retained);
        }
        let can_retire = state == Committed
            || state == RolledBack
                && (just_rolled_back
                    || self.targets.get(entry_id).is_some_and(|live| {
                        plan_preimage_matches(
                            entry_id,
                            live,
                            Some(plan),
                            preparation.is_some_and(|prep| prep.original_absent),
                        )
                    }) && metadata(&self.undo_root(entry_id)?)?.is_none());
        let verified = |path: &Path| {
            can_retire
                && preparation
                    .is_some_and(|prep| verify_prepared_tree(entry_id, path, prep).is_ok())
        };
        if let Some(temp) = temp {
            if retained.is_empty() && verified(&temp) {
                discard_temp(scratch, entry_id, &temp)?;
                inspect_discards = true;
            } else {
                retained.push(temp);
            }
        }
        if inspect_discards {
            for slot in fs::read_dir(&entry)? {
                let slot = slot?;
                let path = slot.path();
                if !slot
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.parse::<u64>().is_ok_and(|n| n.to_string() == name))
                {
                    retained.push(path);
                    continue;
                }
                if readable_staging_dir(&path, &mut retained)? {
                    reconcile_discard_slot(&path, terminal, &verified, &mut retained)?;
                }
            }
            if terminal {
                remove_empty_staging_dir(&entry)?;
                remove_empty_staging_dir(&discarded)?;
            }
        }
        Ok(retained)
    }
}

fn readable_staging_dir(path: &Path, retained: &mut Vec<PathBuf>) -> Result<bool, RestoreError> {
    let Some(meta) = metadata(path)? else {
        return Ok(false);
    };
    if !meta.is_dir() || target_is_link(path, &meta)? {
        retained.push(path.into());
        return Ok(false);
    }
    Ok(true)
}

fn reconcile_discard_slot(
    slot: &Path,
    terminal: bool,
    verified: &impl Fn(&Path) -> bool,
    retained: &mut Vec<PathBuf>,
) -> Result<(), RestoreError> {
    let temp = slot.join("temp");
    let retiring = slot.join("retiring");
    match (metadata(&temp)?, metadata(&retiring)?) {
        (None, Some(meta))
            if terminal
                && !target_is_link(&retiring, &meta)?
                && (meta.is_dir() || meta.is_file()) =>
        {
            remove_entry_path(&retiring)?;
            sync_directory(slot)?;
        }
        (Some(_), None) if terminal && verified(&temp) => {
            // Publish proof by rename before deleting any bytes. An interruption
            // can leave a partial tree that no longer matches preparation, but
            // only a verified tree is ever moved to this name.
            move_for_rollback(&temp, &retiring, "retire verified staging")?;
            remove_entry_path(&retiring)?;
            sync_directory(slot)?;
        }
        (temp_meta, retiring_meta) => {
            // A normal slot has only one of these names at a time.
            retained.extend(temp_meta.map(|_| temp));
            retained.extend(retiring_meta.map(|_| retiring));
        }
    }
    for child in fs::read_dir(slot)? {
        let child = child?;
        if !matches!(child.file_name().to_str(), Some("temp" | "retiring")) {
            retained.push(child.path());
        }
    }
    if terminal {
        remove_empty_staging_dir(slot)?;
    }
    Ok(())
}

fn remove_empty_staging_dir(path: &Path) -> Result<(), RestoreError> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(sync_directory(
            path.parent().expect("staging directory has a parent"),
        )?),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}
