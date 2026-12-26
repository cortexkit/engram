use crate::*;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PendingRestoreCleanup {
    restore_id: String,
    entry_id: Option<String>,
    phase: CleanupPhase,
    reason: String,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
enum CleanupPhase {
    Entry,
    UnitStaging,
    ExpiredCopy,
}

#[derive(Clone)]
pub(crate) struct RestoreRecoveryAmbiguity {
    restore_id: String,
    entry_id: String,
    live: PathBuf,
    undo: PathBuf,
    temp: PathBuf,
    retained_staging: Vec<PathBuf>,
}

impl RestoreRecoveryAmbiguity {
    fn sentence(&self) -> String {
        let mut message = format!(
            "Restore {} entry {} needs inspection at live path {}, undo path {}, and temp root {}.",
            self.restore_id,
            self.entry_id,
            self.live.display(),
            self.undo.display(),
            self.temp.display(),
        );
        for path in &self.retained_staging {
            message.push_str(&format!(" Retained scratch copy at {}.", path.display()));
        }
        message
    }

    fn refusal(&self) -> (String, String) {
        (
            "restore_recovery_pending".into(),
            json!({
                "message": self.sentence(),
                "entryId": self.entry_id,
                "live": self.live.display().to_string(),
                "undo": self.undo.display().to_string(),
                "tempRoot": self.temp.display().to_string(),
            })
            .to_string(),
        )
    }
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    let contains = |a: &Path, b: &Path| a.starts_with(b) || b.starts_with(a);
    let has_parent_component = |path: &Path| {
        path.components()
            .any(|component| component == std::path::Component::ParentDir)
    };
    (contains(left, right) && !has_parent_component(left) && !has_parent_component(right))
        || canonical_with_missing_tail(left)
            .zip(canonical_with_missing_tail(right))
            .is_some_and(|(left, right)| contains(&left, &right))
}

/// A new target need not exist yet, but its parents can alias an existing live
/// path through a symlink. Compare the resolved prefix plus the uncreated tail.
fn canonical_with_missing_tail(path: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let absolute = std::path::absolute(path).ok()?;
    let mut prefix = absolute.as_path();
    let mut tail = Vec::new();
    loop {
        if let Ok(mut resolved) = prefix.canonicalize() {
            for component in tail.into_iter().rev() {
                match component {
                    Component::ParentDir => {
                        resolved.pop();
                    }
                    _ => resolved.push(component.as_os_str()),
                }
            }
            return Some(resolved);
        }
        tail.push(prefix.components().next_back()?);
        prefix = prefix.parent()?;
    }
}

fn restore_retirement_has_work(work: &Path) -> std::io::Result<bool> {
    // A committed absence marker can outlive the removal of its empty undo.
    for name in ["undo", "undo-retiring", "absence", "tmp"] {
        if restore_undo_root_has_entries(&work.join(name))? {
            return Ok(true);
        }
    }
    match std::fs::symlink_metadata(work.join("discarded")) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// The clock can be wrong for a while, for example until the computer has
/// synchronised it after a start. One look with such a clock must not delete the
/// only way back from a restore. The first look that finds the originals expired
/// is therefore only noted, and a look that finds them not expired forgets it.
/// The note is in the store, so a computer that is on for an hour a day gets
/// there too.
fn expiry_is_confirmed(
    store: &engram_store::EngramStore,
    summary: &engram_store::RestoreRunSummary,
    expired: bool,
    now_unix: i64,
) -> bool {
    // A note from the future was itself written by a wrong clock.
    let first_seen = expired.then(|| {
        summary
            .expiry_seen_at
            .filter(|seen| *seen <= now_unix)
            .unwrap_or(now_unix)
    });
    if first_seen != summary.expiry_seen_at
        && store
            .set_restore_expiry_seen(summary.restore_id, first_seen)
            .is_err()
    {
        return false;
    }
    first_seen.is_some_and(|seen| now_unix.saturating_sub(seen) >= EXPIRED_COPY_SECOND_LOOK_SECS)
}

fn folder_observed_missing(path: &Path) -> bool {
    matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        && path.parent().is_some_and(|parent| parent.is_dir())
}

impl EngramState {
    /// Remove restore scratch trees that cannot contain parked live data.
    /// Rows whose only state is Prepared mean installation never began. A missing journal is
    /// not evidence of that: a reset store can orphan parked live data. Keeping this policy in
    /// the module avoids weakening the engine's deliberate rule that `recover`
    /// never mutates a Prepared entry.
    pub(crate) fn reclaim_preinstall_restore_work_dirs(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let restore_root = kf.data_dir().join("restore");
        let Ok(entries) = std::fs::read_dir(&restore_root) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            #[cfg(any(unix, windows))]
            if super::private_target::abandoned_scratch_name(&entry.file_name()) {
                // Private-target scratch holds only prepared output; it never
                // receives a live file or the caller's destination pathname.
                if std::fs::remove_dir_all(&path).is_ok() {
                    removed.push(path);
                }
                continue;
            }
            let Some(restore_id) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(hex_to_16)
            else {
                continue;
            };
            let Ok(rows) = RestoreRunRows::load(store, restore_id) else {
                // If the journal cannot be read completely, the restore state
                // is unknown and this directory may contain parked live data.
                continue;
            };
            if validate_restore_journal_rows(restore_id, &rows).is_err() {
                // Invalid Prepared-only runs never touched live data. Leaving
                // their scratch intact is safer than deriving a deletion path.
                continue;
            }
            if !rows.is_empty()
                && rows.iter().all(|row| row.state == "prepared")
                && matches!(restore_undo_root_has_entries(&path.join("undo")), Ok(false))
                && matches!(std::fs::symlink_metadata(path.join("undo-retiring")), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
                && matches!(std::fs::symlink_metadata(path.join("discarded")), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
                && std::fs::remove_dir_all(&path).is_ok()
            {
                removed.push(path);
            }
        }
        removed
    }

    /// Reclaim temporary trees whose journal state is Prepared: installation
    /// never began for these entries, so their plaintext scratch can be removed.
    pub(crate) fn reclaim_prepared_restore_entry_temp_dirs(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let Ok(summaries) = store.restore_run_summaries() else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for summary in summaries {
            let Ok(rows) = RestoreRunRows::load(store, summary.restore_id) else {
                continue;
            };
            if validate_restore_journal_rows(summary.restore_id, &rows).is_err() {
                continue;
            }
            let legacy = kf
                .data_dir()
                .join("restore")
                .join(hex16(&summary.restore_id));
            for row in rows.iter().filter(|row| row.state == "prepared") {
                let Ok(work) = rows.work_dir(row, &legacy) else {
                    continue;
                };
                if let Ok(Some(path)) =
                    engram_core::restore::reclaim_prepared_temp_root(&work, &row.entry_id)
                {
                    removed.push(path);
                }
            }
        }
        removed
    }

    /// Reclaim plaintext handoffs under `staging/restore-unit` after
    /// reconciling entry journals at boot. This build no longer creates them
    /// (the unit restore operation was removed), but an older build may have
    /// left plaintext there, and its `restore_unit_runs` rows still decide
    /// which directories are safe to remove.
    pub(crate) fn reclaim_abandoned_restore_unit_staging(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        if self.restore_recovery_refusal().is_some() {
            return Vec::new();
        }
        let data_dir = kf.data_dir();
        let staging = data_dir.join("staging/restore-unit");
        if !std::fs::symlink_metadata(&staging).is_ok_and(|metadata| metadata.file_type().is_dir())
        {
            return Vec::new();
        }
        let Ok(entries) = std::fs::read_dir(staging) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let name = entry.file_name();
            let Some(restore_id) = name.to_str().and_then(hex_to_16) else {
                continue;
            };
            if name != std::ffi::OsStr::new(&hex16(&restore_id)) {
                continue;
            }
            if !store.restore_unit_run(restore_id).is_ok_and(|row| {
                row.is_none_or(|row| {
                    matches!(
                        row.state.as_str(),
                        "completed" | "materializing" | "invoking"
                    )
                })
            }) {
                continue;
            }
            let Ok(rows) = RestoreRunRows::load(store, restore_id) else {
                continue;
            };
            let legacy = data_dir.join("restore").join(hex16(&restore_id));
            if !rows.iter().all(|row| match row.state.as_str() {
                "prepared" | "rolled_back" => true,
                "committed" => rows
                    .work_dir(row, &legacy)
                    .is_ok_and(|work| matches!(restore_retirement_has_work(&work), Ok(false))),
                _ => false,
            }) {
                continue;
            }
            let path = entry.path();
            if self.check_restore_recovery_staging(&path).is_ok() {
                match engram_core::restore::reclaim_restore_unit_staging(
                    &data_dir,
                    &hex16(&restore_id),
                ) {
                    Ok(Some(removed_path)) => removed.push(removed_path),
                    Ok(None) => {}
                    Err(error) => self.record_pending_cleanup(
                        &hex16(&restore_id),
                        None,
                        CleanupPhase::UnitStaging,
                        &format!("{error:?}"),
                    ),
                }
            }
        }
        removed
    }

    pub(crate) fn restore_cleanup_pending_json(&self) -> serde_json::Value {
        let pending = self
            .restore_cleanup_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        json!(*pending)
    }

    pub(super) fn record_restore_cleanup_pending(
        &self,
        restore_id: &str,
        entry_id: &str,
        reason: &str,
    ) {
        self.record_pending_cleanup(restore_id, Some(entry_id), CleanupPhase::Entry, reason);
    }

    fn record_pending_cleanup(
        &self,
        restore_id: &str,
        entry_id: Option<&str>,
        phase: CleanupPhase,
        reason: &str,
    ) {
        tracing::warn!(
            restore_id,
            entry_id,
            detail = reason,
            "cleaning up after a restore is not finished"
        );
        let mut pending = self
            .restore_cleanup_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if pending.iter().filter(|entry| entry.phase == phase).count() < 16 {
            pending.push(PendingRestoreCleanup {
                restore_id: restore_id.into(),
                entry_id: entry_id.map(str::to_owned),
                phase,
                reason: reason.chars().take(512).collect(),
            });
        }
    }

    pub(crate) fn restore_recovery_failures_json(&self) -> serde_json::Value {
        let failures = self
            .restore_recovery_failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        json!(failures
            .iter()
            .map(|(id, reason)| json!({"restoreId": id, "reason": reason}))
            .collect::<Vec<_>>())
    }

    pub(crate) fn restore_recovery_ambiguity_detail(&self) -> String {
        self.restore_recovery_ambiguities
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .iter()
            .map(RestoreRecoveryAmbiguity::sentence)
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub(crate) fn check_global_restore_recovery(&self) -> Result<(), (String, String)> {
        self.restore_recovery_refusal().map_or(Ok(()), Err)
    }

    pub(crate) fn check_restore_recovery_paths(
        &self,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
    ) -> Result<(), (String, String)> {
        let pending = self
            .restore_recovery_ambiguities
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone();
        if !pending.is_empty() {
            for path in paths {
                if let Some(entry) = pending
                    .iter()
                    .find(|entry| paths_overlap(path.as_ref(), &entry.live))
                {
                    return Err(entry.refusal());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn check_restore_recovery_staging(
        &self,
        staging: &Path,
    ) -> Result<(), (String, String)> {
        let pending = self
            .restore_recovery_ambiguities
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone();
        // Staging removal must also protect parked originals and temp trees,
        // including if the journal that owns them uses a different run ID.
        pending
            .iter()
            .find(|entry| {
                [&entry.live, &entry.undo, &entry.temp]
                    .into_iter()
                    .chain(&entry.retained_staging)
                    .any(|path| paths_overlap(staging, path))
            })
            .map_or(Ok(()), |entry| Err(entry.refusal()))
    }

    pub(crate) fn restore_recovery_refusal(&self) -> Option<(String, String)> {
        let count = self
            .unrecovered_restore_runs
            .load(std::sync::atomic::Ordering::Acquire);
        if count == 0 {
            return None;
        }
        let failures = self
            .restore_recovery_failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let ids = failures
            .iter()
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Some(("restore_recovery_pending".into(), format!("{count} restore runs need recovery before backups can run; restore ids: {ids}{}; inspect the journal and restart after repair", if count > failures.len() { " (additional ids omitted)" } else { "" })))
    }

    pub(crate) fn job_recovery_refusal(&self, id: [u8; 16]) -> Option<(String, String)> {
        let id = hex16(&id);
        if let Some(ambiguity) = self
            .restore_recovery_ambiguities
            .lock()
            .unwrap()
            .iter()
            .find(|ambiguity| ambiguity.restore_id == id)
        {
            return Some(ambiguity.refusal());
        }
        self.restore_recovery_failures
            .lock()
            .unwrap()
            .iter()
            .find(|(restore_id, _)| restore_id == &id)
            .map(|(_, reason)| ("restore_recovery_pending".into(), reason.clone()))
    }

    pub(crate) fn recovery_request_refusal(&self) -> Option<(String, String)> {
        self.restore_recovery_refusal().or_else(|| {
            // Do not start an internal-service writer while boot is still
            // deciding whether any restored tree needs operator inspection.
            (self.active_run.load(std::sync::atomic::Ordering::Acquire)
                == RunKind::BootRecovery.metric_code())
            .then(|| {
                (
                    "busy".into(),
                    "boot recovery is running; only health and status reads are available".into(),
                )
            })
        })
    }

    pub(super) fn mark_restore_run_unrecovered(&self, restore_hex: String, reason: &str) {
        let mut failures = self
            .restore_recovery_failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if failures.len() < 16 {
            failures.push((restore_hex, reason.chars().take(512).collect()));
        }
        self.unrecovered_restore_runs
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn recover_pending_restore_runs(
        &self,
    ) -> Result<Vec<RecoveredRestoreRun>, ModuleError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(Vec::new());
        };
        let summaries = store.restore_run_summaries().map_err(|error| {
            ModuleError::Message(format!("list restore recovery runs: {error}"))
        })?;
        // A crash can leave retirement work after RolledBack was written.
        let candidates = summaries.into_iter().filter_map(|summary| {
            summary
                .states
                .iter()
                .any(|state| {
                    matches!(
                        state.as_str(),
                        "installing"
                            | "installed"
                            | "validated_offline"
                            | "committed"
                            | "rolled_back"
                    )
                })
                .then_some(summary.restore_id)
        });
        self.unrecovered_restore_runs
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.restore_recovery_failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        self.restore_cleanup_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.restore_recovery_ambiguities
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
        let mut candidates = candidates.peekable();
        if candidates.peek().is_none() {
            return Ok(Vec::new());
        }
        let data_dir = self
            .keystore
            .as_ref()
            .ok_or_else(|| {
                ModuleError::Message(
                    "restore recovery requires the managed store's adjacent data directory".into(),
                )
            })?
            .data_dir();
        let source = StartupRecoverySource;
        let mut recovered = Vec::new();
        let mut first_error = None;
        let mut unrecovered = 0;
        let mut failures = Vec::new();
        let mut ambiguities = Vec::new();

        for restore_id in candidates {
            // A broken run must not prevent independent journals from being
            // reconciled. Keep its error for startup after visiting every run.
            let result = (|| -> Result<Option<RecoveredRestoreRun>, ModuleError> {
                let rows = RestoreRunRows::load(store, restore_id).map_err(|error| {
                    ModuleError::Message(format!(
                        "read restore run {} for recovery: {error}",
                        hex16(&restore_id)
                    ))
                })?;
                let work_dir = data_dir.join("restore").join(hex16(&restore_id));
                let needs_rollback = rows.iter().any(|row| {
                    matches!(
                        row.state.as_str(),
                        "installing" | "installed" | "validated_offline"
                    )
                });
                let work_dirs = match rows
                    .iter()
                    .map(|row| rows.work_dir(row, &work_dir).map_err(ModuleError::Message))
                    .collect::<Result<Vec<_>, _>>()
                {
                    Ok(work_dirs) => work_dirs,
                    // Old completed records may lack readable recovery metadata. If
                    // no store-local retirement work remains, leave them untouched rather than
                    // preventing startup; unreadable paths never authorize mutation.
                    Err(_)
                        if !needs_rollback
                            && matches!(restore_retirement_has_work(&work_dir), Ok(false)) =>
                    {
                        return Ok(None)
                    }
                    Err(error) => return Err(error),
                };
                if !needs_rollback
                    && work_dirs
                        .iter()
                        .all(|work| matches!(restore_retirement_has_work(work), Ok(false)))
                {
                    return Ok(None);
                }
                if !needs_rollback && work_dirs.iter().all(|work| work == &work_dir) {
                    // Validate IDs only when rollback or cleanup must act on
                    // per-entry paths, including when only an absence marker remains.
                    match restore_retirement_has_work(&work_dir) {
                        Ok(false) => return Ok(None),
                        Ok(true) => {}
                        Err(error) => {
                            validate_restore_journal_rows(restore_id, &rows)?;
                            return Err(ModuleError::Message(format!(
                                 "inspect restore run {} undo root or other scratch for recovery: {error}",
                                hex16(&restore_id)
                            )));
                        }
                    }
                }

                // If a run requiring action contains an entry ID that cannot be
                // converted safely into a filesystem key, recovery might select the
                // wrong live or undo path. Refuse this run and leave its trees intact.
                validate_restore_journal_rows(restore_id, &rows)?;

                let detail = rows.recovery_detail().map_err(|error| {
                    ModuleError::Message(format!(
                        "restore run {} recovery metadata: {error}",
                        hex16(&restore_id)
                    ))
                })?;

                let targets = rows
                    .iter()
                    .map(|row| {
                        detail
                            .target(&row.entry_id)
                            .map(|target| (row.entry_id.clone(), target))
                            .map_err(ModuleError::Message)
                    })
                    .collect::<Result<_, _>>()?;
                let backup_dir = data_dir.join("restore-backups").join(hex16(&restore_id));
                let run = engram_core::restore::RestoreRun {
                    scratch_dirs: detail.scratch_dirs.clone(),
                    targets,
                    work_dir,
                    source: &source,
                    retain_backup_dir: detail.keep_backup.then_some(backup_dir.clone()),
                    unconsented_backup_dir: Some(
                        data_dir
                            .join("restore-unconsented")
                            .join(hex16(&restore_id)),
                    ),
                };
                let mut journal = StoreJournal {
                    origin: None,
                    job: None,
                    store,
                    restore_id,
                    detail,
                };
                let recovery_plan = journal.detail.consented_plan.clone();
                let mut outcome = run
                    .recover_at_startup(&recovery_plan, &mut journal)
                    .map_err(|error| {
                        ModuleError::Message(format!(
                            "recover restore run {}: {error:?}",
                            hex16(&restore_id)
                        ))
                    })?;
                for (entry_id, error) in &outcome.cleanup_pending {
                    self.record_restore_cleanup_pending(&hex16(&restore_id), entry_id, error);
                }
                let needs_inspection: std::collections::BTreeSet<_> = outcome
                    .ambiguous_entries
                    .into_iter()
                    .chain(outcome.retained_staging.keys().cloned())
                    .collect();
                for entry_id in &needs_inspection {
                    let scratch = run.scratch_dirs.get(entry_id).unwrap_or(&run.work_dir);
                    let key = engram_core::restore::restore_entry_key(entry_id)
                        .expect("validated entry ID");
                    let ambiguity = RestoreRecoveryAmbiguity {
                        restore_id: hex16(&restore_id),
                        entry_id: entry_id.clone(),
                        live: run.targets[entry_id].clone(),
                        undo: scratch.join("undo").join(&key),
                        temp: scratch.join("tmp").join(&key),
                        retained_staging: outcome
                            .retained_staging
                            .remove(entry_id)
                            .unwrap_or_default(),
                    };
                    tracing::error!(
                        restore_id = %hex16(&restore_id),
                        entry_id = %entry_id,
                        detail = %ambiguity.sentence(),
                        "an interrupted restore left files that a person has to check"
                    );
                    ambiguities.push(ambiguity);
                }
                Ok(Some(RecoveredRestoreRun {
                    restore_id,
                    rolled_back: outcome.rolled_back,
                    retained_unconsented_data: outcome.retained_unconsented_data,
                }))
            })();
            match result {
                Ok(Some(run)) => recovered.push(run),
                Ok(None) => {}
                Err(error) => {
                    unrecovered += 1;
                    if failures.len() < 16 {
                        failures.push((
                            hex16(&restore_id),
                            error.to_string().chars().take(512).collect(),
                        ));
                    }
                    tracing::error!(
                        restore_id = %hex16(&restore_id),
                        error = %error,
                        "an interrupted restore could not be undone"
                    );
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        *self
            .restore_recovery_failures
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = failures;
        *self
            .restore_recovery_ambiguities
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = ambiguities;
        self.unrecovered_restore_runs
            .store(unrecovered, std::sync::atomic::Ordering::Release);
        first_error.map_or(Ok(recovered), Err)
    }

    /// At boot, resolve Prepared rows whose temp and undo paths are both absent.
    /// This is safe even in a mixed run: only that entry is marked RolledBack,
    /// while committed siblings and their retained data remain untouched.
    pub(crate) fn resolve_abandoned_prepared_restore_runs(&self) -> Vec<[u8; 16]> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let Ok(summaries) = store.restore_run_summaries() else {
            return Vec::new();
        };
        let restore_root = kf.data_dir().join("restore");
        let mut resolved = Vec::new();
        for summary in summaries {
            if !summary.states.contains("prepared") {
                continue;
            }
            let Ok(rows) = RestoreRunRows::load(store, summary.restore_id) else {
                continue;
            };
            if validate_restore_journal_rows(summary.restore_id, &rows).is_err() {
                continue;
            }
            let legacy = restore_root.join(hex16(&summary.restore_id));
            let mut changed = false;
            for row in rows.iter().filter(|row| row.state == "prepared") {
                let Ok(work) = rows.work_dir(row, &legacy) else {
                    continue;
                };
                let safe_parents = [&work, &work.join("tmp"), &work.join("undo")]
                    .into_iter()
                    .all(|path| match std::fs::symlink_metadata(path) {
                        Ok(metadata) => metadata.is_dir() && !metadata.file_type().is_symlink(),
                        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                    });
                if !safe_parents {
                    continue;
                }
                let key = engram_core::restore::restore_entry_key(&row.entry_id)
                    .expect("validated entry ID");
                let absent = [work.join("tmp").join(&key), work.join("undo").join(&key)].into_iter().all(|path| {
                    matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
                });
                if absent
                    && store
                        .put_restore_state(&engram_store::RestoreRow {
                            state: "rolled_back".into(),
                            ..row.clone()
                        })
                        .is_ok()
                {
                    changed = true;
                }
            }
            if changed {
                resolved.push(summary.restore_id);
            }
        }
        resolved
    }

    /// Remove finished restore-run artifacts according to these retention rules:
    ///
    /// - each journaled target-local scratch directory (or legacy `restore/<id>/`)
    ///   of a run whose every entry is
    ///   Committed or RolledBack, but only while it holds nothing but empty
    ///   `tmp`, `undo`, `undo-retiring` or `discarded` directories (anything else is refused and logged);
    /// - the pre-restore copy in each scratch directory's `restore-backups/`
    ///   (or legacy `restore-backups/<id>/`) of a run whose every entry
    ///   is Committed and whose journal positively records keepBackup consent,
    ///   once PRE_RESTORE_COPY_RETENTION_SECS have passed since commit, and a
    ///   second look at least a day after the first agrees. A copy
    ///   without readable consent, or whose run rolled back or is unresolved,
    ///   is never removed. Safety copies under restore-unconsented are not swept;
    /// - the journal rows of a finished run older than the same period, once
    ///   none of its scratch, work, or expiring backup directories exists.
    ///   Rows are kept while either remains to associate it with the run's state.
    ///   Never-swept safety copies retain their run ID in their directory name.
    ///
    /// Every deletion is one path component beneath its root and refuses links.
    pub(crate) fn sweep_restore_retention(&self, now_unix: i64) -> RestoreRetentionSweep {
        let mut sweep = RestoreRetentionSweep::default();
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return sweep;
        };
        let Ok(summaries) = store.restore_run_summaries() else {
            // A partial view of the journal cannot authorize deletion.
            return sweep;
        };
        let mut pending_expirations = Vec::new();
        let restore_root = kf.data_dir().join("restore");
        let backup_root = kf.data_dir().join("restore-backups");
        let retained_runs: std::collections::BTreeSet<_> = self
            .restore_recovery_ambiguities
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .iter()
            .map(|entry| entry.restore_id.clone())
            .collect();
        for summary in summaries {
            let name = hex16(&summary.restore_id);
            if !restore_run_is_finished(&summary.states) || retained_runs.contains(&name) {
                continue;
            }
            let Ok(run) = RestoreRunLocations::load(store, summary.restore_id) else {
                continue;
            };
            // A run that changed since the summaries were read is judged anew
            // on the next pass.
            if run.states() != summary.states {
                continue;
            }
            let legacy = restore_root.join(&name);
            let Ok(work_dirs) = run
                .work_dirs(&legacy)
                .collect::<Result<std::collections::BTreeSet<_>, _>>()
            else {
                continue;
            };
            let expired = now_unix
                >= summary
                    .last_updated_at
                    .saturating_add(PRE_RESTORE_COPY_RETENTION_SECS);
            let copies_expired = restore_run_is_committed(&summary.states)
                && run.records_backup_retention() == Ok(true)
                && expiry_is_confirmed(store, &summary, expired, now_unix);
            for work in work_dirs.iter().filter(|work| *work != &legacy) {
                if copies_expired {
                    match engram_core::restore::remove_pre_restore_copy(work, "restore-backups") {
                        Ok(Some(path)) => sweep.removed_pre_restore_copies.push(path),
                        Ok(None) => {}
                        Err(error) => {
                            let reason = format!(
                                "target-local pre-restore copy at {}: {error:?}",
                                work.display()
                            );
                            sweep.refused.push(reason.clone());
                            pending_expirations.push((name.clone(), reason));
                        }
                    }
                }
                if let (Some(parent), Some(component)) = (
                    work.parent(),
                    work.file_name().and_then(|name| name.to_str()),
                ) {
                    match engram_core::restore::remove_finished_work_dir(parent, component) {
                        Ok(Some(path)) => sweep.removed_work_dirs.push(path),
                        Ok(None) => {}
                        Err(error) => sweep
                            .refused
                            .push(format!("target-local scratch: {error:?}")),
                    }
                }
            }
            match engram_core::restore::remove_finished_work_dir(&restore_root, &name) {
                Ok(Some(path)) => sweep.removed_work_dirs.push(path),
                Ok(None) => {}
                Err(error) => sweep
                    .refused
                    .push(format!("restore work directory of run {name}: {error:?}")),
            }
            if !expired {
                continue;
            }
            if copies_expired {
                match engram_core::restore::remove_pre_restore_copy(&backup_root, &name) {
                    Ok(Some(path)) => sweep.removed_pre_restore_copies.push(path),
                    Ok(None) => {}
                    Err(error) => {
                        let reason = format!("pre-restore copy of run {name}: {error:?}");
                        sweep.refused.push(reason.clone());
                        pending_expirations.push((name.clone(), reason));
                    }
                }
            }
            // The local roots are optional. If the data directory is present,
            // a missing root also proves that its per-run folder is gone.
            let local_gone = [&restore_root, &backup_root].into_iter().all(|root| {
                folder_observed_missing(&root.join(&name)) || folder_observed_missing(root)
            });
            // A missing target parent may be on an unplugged drive. Keep the
            // journal so it still points to the originals when the drive returns.
            let nothing_on_disk = local_gone
                && work_dirs
                    .iter()
                    .filter(|work| *work != &legacy)
                    .all(|work| folder_observed_missing(work));
            if nothing_on_disk && store.delete_restore_run(summary.restore_id).is_ok() {
                sweep.pruned_runs.push(summary.restore_id);
            }
        }
        let mut pending = self
            .restore_cleanup_pending
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        pending.retain(|entry| entry.phase != CleanupPhase::ExpiredCopy);
        pending.extend(
            pending_expirations
                .into_iter()
                .take(16)
                .map(|(restore_id, reason)| PendingRestoreCleanup {
                    restore_id,
                    entry_id: None,
                    phase: CleanupPhase::ExpiredCopy,
                    reason: reason.chars().take(512).collect(),
                }),
        );
        sweep
    }

    /// Read every restore run once for `backup.status`. Both inventories of kept
    /// copies use the result, so they can't disagree about a run. It must never
    /// authorize a deletion: the retention pass reads the journal again.
    pub(crate) fn restore_run_statuses(&self) -> Result<Vec<RestoreRunStatus>, String> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Ok(Vec::new());
        };
        let restore_root = kf.data_dir().join("restore");
        let summaries = store
            .restore_run_summaries()
            .map_err(|error| error.to_string())?;
        Ok(summaries
            .into_iter()
            .map(|summary| {
                let legacy = restore_root.join(hex16(&summary.restore_id));
                let (sibling_dirs, backup_retention) =
                    match RestoreRunLocations::load(store, summary.restore_id) {
                        Ok(run) => (
                            run.work_dirs(&legacy)
                                .flatten()
                                .filter(|work| *work != legacy)
                                .collect(),
                            run.records_backup_retention(),
                        ),
                        Err(error) => (Default::default(), Err(error.to_string())),
                    };
                RestoreRunStatus {
                    summary,
                    sibling_dirs,
                    backup_retention,
                }
            })
            .collect())
    }

    /// Safety copies have no expiry; expose their size and creation time so an
    /// operator can inspect and remove them without guessing at hidden storage.
    pub(crate) fn unconsented_restore_copies_status(
        &self,
        runs: &Result<Vec<RestoreRunStatus>, String>,
    ) -> serde_json::Value {
        fn bytes_beneath(path: &std::path::Path) -> std::io::Result<u64> {
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.is_dir() {
                return Ok(metadata.len());
            }
            let mut bytes = 0u64;
            for entry in std::fs::read_dir(path)? {
                bytes = bytes
                    .checked_add(bytes_beneath(&entry?.path())?)
                    .ok_or_else(|| std::io::Error::other("restore copy size overflow"))?;
            }
            Ok(bytes)
        }
        let Some(kf) = &self.keystore else {
            return json!([]);
        };
        let root = kf.data_dir().join("restore-unconsented");
        let entries = match std::fs::read_dir(&root) {
            Ok(entries) => Some(entries),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return json!({"error": error.to_string()}),
        };
        let mut copies = Vec::new();
        let mut paths = Vec::new();
        for entry in entries.into_iter().flatten() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => return json!({"error": error.to_string()}),
            };
            paths.push((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            ));
        }
        for run in runs.iter().flatten() {
            for work in &run.sibling_dirs {
                let copy = work.join("restore-unconsented");
                if copy.is_dir() {
                    paths.push((hex16(&run.summary.restore_id), copy));
                }
            }
        }
        paths.sort();
        paths.dedup();
        for (name, path) in paths {
            let size = bytes_beneath(&path);
            let created = std::fs::symlink_metadata(&path)
                .and_then(|metadata| metadata.created())
                .and_then(|time| {
                    time.duration_since(std::time::UNIX_EPOCH)
                        .map(|duration| duration.as_secs())
                        .map_err(std::io::Error::other)
                });
            copies.push(json!({
                "restoreId": name, "path": path,
                "sizeBytes": size.as_ref().ok(), "sizeError": size.as_ref().err().map(ToString::to_string),
                "createdUnix": created.as_ref().ok(), "createdError": created.as_ref().err().map(ToString::to_string),
                "expiresUnix": null,
            }));
        }
        copies.sort_by(|left, right| left["restoreId"].as_str().cmp(&right["restoreId"].as_str()));
        json!(copies)
    }

    /// `backup.status.preRestoreCopies`: every directory under
    /// `restore-backups/`, the state of its run, and in `expiresUnix` when its
    /// seven days end. The copy is removed at least a day after that, once a
    /// second look agrees. `expiresUnix` is null when the copy is never removed
    /// automatically: its restore run has not reached the Committed state, or the run's
    /// recovery record cannot be read or does not record `keepBackup: true`
    /// (the user's consent to a temporary copy).
    pub(crate) fn pre_restore_copies_status(
        &self,
        runs: &Result<Vec<RestoreRunStatus>, String>,
    ) -> serde_json::Value {
        let Some(kf) = self.keystore.as_ref() else {
            return json!([]);
        };
        let backup_root = kf.data_dir().join("restore-backups");
        let entries = match std::fs::read_dir(&backup_root) {
            Ok(entries) => Some(entries),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return json!({ "error": error.to_string() }),
        };
        let runs = match runs {
            Ok(runs) => runs,
            Err(error) => return json!({ "error": error }),
        };
        let mut copies: Vec<(String, PathBuf)> = entries
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .map(|name| (name.to_string(), entry.path()))
            })
            .collect();
        for run in runs {
            for work in &run.sibling_dirs {
                let copy = work.join("restore-backups");
                if copy.is_dir() {
                    copies.push((hex16(&run.summary.restore_id), copy));
                }
            }
        }
        copies.sort();
        copies.dedup();
        copies
            .into_iter()
            .map(|(name, copy)| {
                let run = hex_to_16(&name).and_then(|restore_id| {
                    runs.iter().find(|run| run.summary.restore_id == restore_id)
                });
                let summary = run.map(|run| &run.summary);
                let (run_state, expires) = match run {
                    None => ("unjournaled", None),
                    Some(run) if restore_run_is_committed(&run.summary.states) => {
                        let expiry = (run.backup_retention == Ok(true)).then(|| {
                            run.summary
                                .last_updated_at
                                .saturating_add(PRE_RESTORE_COPY_RETENTION_SECS)
                        });
                        ("committed", expiry)
                    }
                    Some(run)
                        if run
                            .summary
                            .states
                            .iter()
                            .all(|state| state == "rolled_back") =>
                    {
                        ("rolled_back", None)
                    }
                    Some(_) => ("unresolved", None),
                };
                json!({
                    "restoreId": name,
                    "path": copy,
                    "runState": run_state,
                    "committedUnix": summary
                        .filter(|summary| restore_run_is_committed(&summary.states))
                        .map(|summary| summary.last_updated_at),
                    "expiresUnix": expires,
                    "retentionError": run.and_then(|run| run.backup_retention.as_ref().err()),
                })
            })
            .collect()
    }
}
