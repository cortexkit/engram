use crate::*;

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RestoreJournalDetail {
    pub(crate) paths: Option<Vec<String>>,
    pub(crate) target_root: PathBuf,
    pub(crate) keep_backup: bool,
    #[serde(default)]
    pub(crate) consented_plan: Vec<engram_core::restore::PlannedChange>,
    #[serde(default)]
    pub(crate) scratch_dirs: std::collections::BTreeMap<String, PathBuf>,
    /// Original-path restores span multiple workspaces. Persist their resolved
    /// destinations locally so boot recovery does not depend on current config.
    #[serde(default)]
    pub(crate) targets: std::collections::BTreeMap<String, PathBuf>,
    /// By journal entry, the databases to name to the person. Recorded before
    /// the first install, so that a restore which finishes after a crash can
    /// still say it.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub(crate) damaged: std::collections::BTreeMap<String, Vec<super::damaged::DamagedDatabase>>,
    /// Old journals lack this evidence and cannot prove live or temp prepared.
    /// New installs always require it, including for an empty tree.
    #[serde(default, skip_serializing)]
    pub(crate) preparations:
        std::collections::BTreeMap<String, engram_core::restore::PreparedEntry>,
}

impl RestoreJournalDetail {
    pub(crate) fn target(&self, entry_id: &str) -> Result<PathBuf, String> {
        journal_target(&self.target_root, &self.targets, entry_id)
    }
}

fn journal_target(
    target_root: &Path,
    targets: &std::collections::BTreeMap<String, PathBuf>,
    entry_id: &str,
) -> Result<PathBuf, String> {
    if targets.is_empty() {
        return engram_core::restore::restore_entry_key(entry_id)
            .map(|key| target_root.join(key))
            .map_err(|error| format!("{error:?}"));
    }
    targets
        .get(entry_id)
        .filter(|path| path.is_absolute())
        .cloned()
        .ok_or_else(|| format!("journal lacks an absolute target for {entry_id}"))
}

/// Store-backed restore journal: every state lands durably in the
/// module store before the corresponding filesystem step.
pub(crate) struct StoreJournal<'a> {
    pub(crate) job: Option<&'a crate::backup_app::jobs::Job>,
    pub(super) origin: Option<(super::source::RestoreOrigin, &'a super::ScopedPaths)>,
    pub(crate) store: &'a engram_store::EngramStore,
    pub(crate) restore_id: [u8; 16],
    pub(crate) detail: RestoreJournalDetail,
}

pub(crate) struct StartupRecoverySource;

pub(crate) struct RecoveredRestoreRun {
    pub(crate) restore_id: [u8; 16],
    pub(crate) rolled_back: Vec<String>,
    pub(crate) retained_unconsented_data: Vec<engram_core::restore::RetainedUnconsentedData>,
}

/// How long a committed restore's pre-restore copy (`restore-backups/<id>/`)
/// and a finished run's journal rows are kept after the run last changed
/// state, by this computer's clock at both times. A copy stays longer, because a
/// second look has to agree (`EXPIRED_COPY_SECOND_LOOK_SECS`). See the retention
/// comment in `restore_run`.
pub(crate) const PRE_RESTORE_COPY_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;

/// How long after the first look that found a pre-restore copy expired a second
/// one has to agree before the copy is deleted.
pub(crate) const EXPIRED_COPY_SECOND_LOOK_SECS: i64 = 24 * 60 * 60;

/// Seconds since the Unix epoch, the unit of the store's `updated_at` columns.
pub(crate) fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// What one restore-retention pass removed, and what it refused to remove.
#[derive(Debug, Default)]
pub(crate) struct RestoreRetentionSweep {
    pub(crate) removed_work_dirs: Vec<PathBuf>,
    pub(crate) removed_pre_restore_copies: Vec<PathBuf>,
    pub(crate) pruned_runs: Vec<[u8; 16]>,
    pub(crate) refused: Vec<String>,
}

impl RestoreRetentionSweep {
    pub(crate) fn log(&self) {
        for path in &self.removed_work_dirs {
            tracing::debug!(
                path = %path.display(),
                "removed the temporary files of a finished restore"
            );
        }
        for path in &self.removed_pre_restore_copies {
            tracing::info!(
                path = %path.display(),
                "removed originals that a restore had kept, because their time ran out"
            );
        }
        for restore_id in &self.pruned_runs {
            tracing::debug!(
                restore_id = %hex16(restore_id),
                "removed the record of an old restore"
            );
        }
        for refusal in &self.refused {
            tracing::warn!(detail = %refusal, "files of a restore are left in place");
        }
    }
}

/// Every entry of the run reached a terminal state (Committed or RolledBack).
pub(crate) fn restore_run_is_finished(states: &std::collections::BTreeSet<String>) -> bool {
    states
        .iter()
        .all(|state| state == "committed" || state == "rolled_back")
}

/// Every entry of the run is Committed.
pub(crate) fn restore_run_is_committed(states: &std::collections::BTreeSet<String>) -> bool {
    states.iter().all(|state| state == "committed")
}

pub(crate) fn validate_restore_journal_rows(
    restore_id: [u8; 16],
    rows: &[engram_store::RestoreRow],
) -> Result<(), ModuleError> {
    engram_core::restore::validate_restore_entry_ids(
        rows.iter().map(|row| row.entry_id.as_str()),
    )
    .map_err(|error| {
        ModuleError::Message(format!(
            "restore run {} has unsafe or aliasing entry IDs; refusing filesystem mutation: {error:?}",
            hex16(&restore_id)
        ))
    })
}

/// Validate the journaled scratch path against the target and run before using
/// it as a filesystem mutation destination. If the journal has no scratch paths,
/// use the supplied legacy directory under the store's restore/<run-id>/ root.
pub(crate) fn restore_row_work_dir(
    row: &engram_store::RestoreRow,
    legacy: &std::path::Path,
) -> Result<PathBuf, String> {
    let Some(blob) = &row.detail_blob else {
        return Ok(legacy.to_path_buf());
    };
    let detail: RestoreJournalDetail =
        serde_json::from_slice(blob).map_err(|error| error.to_string())?;
    restore_detail_work_dir(&detail, row, legacy)
}

pub(crate) fn restore_detail_work_dir(
    detail: &RestoreJournalDetail,
    row: &engram_store::RestoreRow,
    legacy: &std::path::Path,
) -> Result<PathBuf, String> {
    journal_work_dir(
        &detail.target_root,
        &detail.scratch_dirs,
        &detail.targets,
        row,
        legacy,
    )
}

fn journal_work_dir(
    target_root: &Path,
    scratch_dirs: &std::collections::BTreeMap<String, PathBuf>,
    targets: &std::collections::BTreeMap<String, PathBuf>,
    row: &engram_store::RestoreRow,
    legacy: &Path,
) -> Result<PathBuf, String> {
    if scratch_dirs.is_empty() {
        return Ok(legacy.to_path_buf());
    }
    let recorded = scratch_dirs
        .get(&row.entry_id)
        .ok_or("journal scratch location does not match target sibling")?;
    engram_core::restore::validate_target_scratch_dir(
        &journal_target(target_root, targets, &row.entry_id)?,
        &hex16(&row.restore_id),
        recorded,
    )
    .map_err(|error| format!("{error:?}"))?;
    Ok(recorded.clone())
}

/// Keep shared recovery metadata decoded once, even when a run has thousands
/// of progress rows. Legacy rows still carry and validate their own details.
pub(crate) struct RestoreRunRows {
    pub(crate) rows: Vec<engram_store::RestoreRow>,
    pub(crate) detail: Option<Result<RestoreJournalDetail, String>>,
}

impl std::ops::Deref for RestoreRunRows {
    type Target = [engram_store::RestoreRow];

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

impl RestoreRunRows {
    pub(crate) fn load(
        store: &engram_store::EngramStore,
        restore_id: [u8; 16],
    ) -> Result<Self, engram_store::EngramStoreError> {
        Ok(Self::decode(store.restore_rows_shared(restore_id)?))
    }

    fn decode((rows, detail): (Vec<engram_store::RestoreRow>, Option<Vec<u8>>)) -> Self {
        Self {
            rows,
            detail: detail
                .map(|blob| serde_json::from_slice(&blob).map_err(|error| error.to_string())),
        }
    }

    pub(crate) fn work_dir(
        &self,
        row: &engram_store::RestoreRow,
        legacy: &std::path::Path,
    ) -> Result<PathBuf, String> {
        match &self.detail {
            Some(detail) => {
                restore_detail_work_dir(detail.as_ref().map_err(Clone::clone)?, row, legacy)
            }
            None => restore_row_work_dir(row, legacy),
        }
    }

    pub(crate) fn recovery_detail(&self) -> Result<RestoreJournalDetail, String> {
        if let Some(detail) = &self.detail {
            let mut detail = detail.clone()?;
            for row in &self.rows {
                if let Some(blob) = &row.detail_blob {
                    let preparation = serde_json::from_slice(blob).map_err(|error| {
                        format!("entry {} preparation metadata: {error}", row.entry_id)
                    })?;
                    detail
                        .preparations
                        .insert(row.entry_id.clone(), preparation);
                }
            }
            return Ok(detail);
        }
        let mut details = self.rows.iter().map(|row| {
            let blob = row
                .detail_blob
                .as_deref()
                .ok_or("recovery metadata unavailable")?;
            serde_json::from_slice::<RestoreJournalDetail>(blob).map_err(|error| error.to_string())
        });
        let detail = details.next().ok_or("no journal rows")??;
        for other in details {
            if other? != detail {
                return Err("inconsistent recovery metadata".into());
            }
        }
        Ok(detail)
    }
}

/// Where a restore run keeps its files, and whether the originals it kept may
/// expire. Housekeeping asks this about every finished run every few minutes,
/// so the evidence of each restored file stays in the store. Recovery needs that
/// evidence and must load [`RestoreRunRows`]; the rows are private here because
/// writing one of them back would erase it.
pub(crate) struct RestoreRunLocations(engram_store::RestoreLocationRows);

impl RestoreRunLocations {
    pub(crate) fn load(
        store: &engram_store::EngramStore,
        restore_id: [u8; 16],
    ) -> Result<Self, engram_store::EngramStoreError> {
        Ok(Self(store.restore_location_rows(restore_id)?))
    }

    pub(crate) fn states(&self) -> std::collections::BTreeSet<String> {
        self.0.rows.iter().map(|row| row.state.clone()).collect()
    }

    /// The scratch directory of every entry. Several entries can share one.
    pub(crate) fn work_dirs<'a>(
        &'a self,
        legacy: &'a std::path::Path,
    ) -> impl Iterator<Item = Result<PathBuf, String>> + 'a {
        self.0.rows.iter().map(move |row| {
            let Some(detail) = self.0.detail(&row.entry_id) else {
                return Ok(legacy.to_path_buf());
            };
            let detail = detail.as_ref().map_err(Clone::clone)?;
            journal_work_dir(
                &detail.target_root,
                &detail.scratch_dirs,
                &detail.targets,
                row,
                legacy,
            )
        })
    }

    /// Whether the journal positively records that the user agreed to a
    /// temporary copy of the originals (`keepBackup: true`). Only that answer
    /// lets the copy expire; every legacy row has to say so for itself.
    pub(crate) fn records_backup_retention(&self) -> Result<bool, String> {
        self.0.records_backup_retention()
    }
}

/// One restore run as `backup.status` describes it.
pub(crate) struct RestoreRunStatus {
    pub(crate) summary: engram_store::RestoreRunSummary,
    /// Scratch directories beside the restore targets. The legacy directory
    /// under the data folder is not one of them.
    pub(crate) sibling_dirs: std::collections::BTreeSet<PathBuf>,
    /// See [`RestoreRunLocations::records_backup_retention`].
    pub(crate) backup_retention: Result<bool, String>,
}

pub(crate) fn restore_undo_root_has_entries(undo_root: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::read_dir(undo_root) {
        Ok(mut entries) => entries.next().transpose().map(|entry| entry.is_some()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

impl engram_core::restore::ChunkSource for StartupRecoverySource {
    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        _object_type: engram_core::envelope::ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        Err(engram_core::restore::RestoreError::ObjectCorrupt(
            object.object_id,
        ))
    }
}

impl engram_core::restore::RestoreJournal for StoreJournal<'_> {
    fn record_preparation_started(
        &mut self,
        entry_id: &str,
    ) -> Result<(), engram_core::restore::RestoreError> {
        self.record(entry_id, engram_core::restore::RestoreState::Prepared)
    }

    fn preparation(&self, entry_id: &str) -> Option<engram_core::restore::PreparedEntry> {
        self.detail.preparations.get(entry_id).cloned()
    }

    fn record_preparation(
        &mut self,
        entry_id: &str,
        state: engram_core::restore::RestoreState,
        preparation: engram_core::restore::PreparedEntry,
    ) -> Result<(), engram_core::restore::RestoreError> {
        use engram_core::restore::{RestoreError, RestoreState};
        let state_str = match state {
            RestoreState::Prepared => "prepared",
            RestoreState::Installing => "installing",
            _ => {
                return Err(RestoreError::JournalWrite(std::io::Error::other(
                    "invalid preparation transition",
                )))
            }
        };
        let blob = serde_json::to_vec(&preparation)
            .map_err(|error| RestoreError::JournalWrite(std::io::Error::other(error)))?;
        let write = || {
            self.store
                .record_restore_preparation(self.restore_id, entry_id, state_str, &blob, || {
                    serde_json::to_vec(&self.detail)
                })
                .map_err(|error| RestoreError::JournalWrite(std::io::Error::other(error)))
        };
        match self.job {
            Some(job) => job.journal_transition(state, write)?,
            None => write()?,
        }
        self.detail
            .preparations
            .insert(entry_id.into(), preparation);
        Ok(())
    }

    fn record(
        &mut self,
        entry_id: &str,
        state: engram_core::restore::RestoreState,
    ) -> Result<(), engram_core::restore::RestoreError> {
        use engram_core::restore::RestoreState as S;
        let state_str = match state {
            S::Prepared => "prepared",
            S::Installing => "installing",
            S::Installed => "installed",
            S::ValidatedOffline => "validated_offline",
            S::Committed => "committed",
            S::RolledBack => "rolled_back",
        };
        // A journal write failure must surface loudly — the engine's
        // durability contract is what crash recovery stands on.
        let write = || {
            let detail = || serde_json::to_vec(&self.detail);
            let association = match (state, self.origin) {
                // A selected child's generated swap ID doesn't name its module.
                (S::Committed, Some((origin, labels))) => origin
                    .restored_module(labels.original_entry(entry_id))
                    .map(|module| (module, origin.author)),
                _ => None,
            };
            let result = match association {
                Some((module, author)) => self.store.record_committed_restore_entry(
                    self.restore_id,
                    entry_id,
                    module,
                    author,
                    detail,
                ),
                None => {
                    self.store
                        .record_restore_progress(self.restore_id, entry_id, state_str, detail)
                }
            };
            result.map_err(|error| {
                engram_core::restore::RestoreError::JournalWrite(std::io::Error::other(error))
            })
        };
        match self.job {
            Some(job) => job.journal_transition(state, write)?,
            None => write()?,
        };
        #[cfg(test)]
        if state == S::Committed {
            super::RESTORE_AFTER_ENTRY_COMMIT.with(|hook| {
                if let Some(hook) = hook.borrow_mut().take() {
                    hook();
                }
            });
        }
        Ok(())
    }

    fn states(&self) -> std::collections::BTreeMap<String, engram_core::restore::RestoreState> {
        self.try_states()
            .expect("restore journal read must succeed")
    }

    fn try_states(
        &self,
    ) -> Result<
        std::collections::BTreeMap<String, engram_core::restore::RestoreState>,
        engram_core::restore::RestoreError,
    > {
        use engram_core::restore::RestoreState as S;
        self.store
            .restore_rows_shared(self.restore_id)
            .map(|(rows, _)| {
                rows.into_iter()
                    .map(|r| {
                        let s = match r.state.as_str() {
                            "prepared" => S::Prepared,
                            "installing" => S::Installing,
                            "installed" => S::Installed,
                            "validated_offline" => S::ValidatedOffline,
                            "committed" => S::Committed,
                            "rolled_back" => S::RolledBack,
                            _ => {
                                return Err(engram_core::restore::RestoreError::ValidationFailed(
                                    format!("unknown restore journal state: {}", r.state),
                                ))
                            }
                        };
                        Ok((r.entry_id, s))
                    })
                    .collect()
            })
            .map_err(|error| {
                engram_core::restore::RestoreError::ValidationFailed(format!(
                    "read restore journal: {error}"
                ))
            })?
    }
}
