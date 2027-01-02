pub(crate) mod catalog;
pub(crate) mod storage;

use crate::*;
use tokio::task::JoinHandle;

pub(crate) struct ModuleConfig {
    pub(crate) connection_file_path: PathBuf,
    pub(crate) module_id: String,
}

impl ModuleConfig {
    pub(crate) fn from_env() -> Result<Self, ModuleError> {
        let connection_file_path = parse_subc_arg(std::env::args_os().skip(1))?;
        let module_id = std::env::var(SUBC_MODULE_ID_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MODULE_ID.to_string());
        Ok(Self {
            connection_file_path,
            module_id,
        })
    }
}

pub(crate) fn log_ready(started_at: std::time::Instant) {
    tracing::info!(
        elapsed_ms = started_at.elapsed().as_millis() as u64,
        "the module is ready for requests"
    );
}

pub(crate) async fn start_boot_recovery(
    state: &Arc<EngramState>,
) -> JoinHandle<Result<(), ModuleError>> {
    // Claim the run guard before the daemon can route a competing request.
    let (claimed_tx, claimed_rx) = tokio::sync::oneshot::channel();
    let state = Arc::clone(state);
    let task = tokio::task::spawn_blocking(move || {
        let guard =
            RunGuard::acquire(&state, RunKind::BootRecovery).map_err(|(code, detail)| {
                ModuleError::Message(format!("boot recovery guard [{code}]: {detail}"))
            })?;
        let _ = claimed_tx.send(());
        let result = boot_recovery(&state);
        drop(guard);
        if result.is_ok() {
            state.refresh_health_cache();
        }
        result
    });
    // If the task failed before claiming, the frame loop receives its error.
    let _ = claimed_rx.await;
    task
}

pub(crate) fn start_store_tasks(
    state: &Arc<EngramState>,
    data_dir: Option<PathBuf>,
) -> Vec<JoinHandle<()>> {
    vec![
        background_step(
            "first backup account check",
            Arc::clone(state),
            enrollment::account_change::check_at_startup,
        ),
        background_task(
            "backup account admission",
            Arc::clone(state),
            enrollment::account_admission::run,
        ),
        backup_enable::start_recovery(state),
        tokio::spawn(Arc::clone(state).retry_vault()),
        tokio::spawn(enrollment::replace::resume(Arc::clone(state))),
        background_task(
            "archive import cleanup",
            Arc::clone(state),
            archive::import::expiry_loop,
        ),
        background_task("object read metrics", (), |()| {
            cloud::object_read_metrics::log_hourly()
        }),
        background_task("hub jobs", (Arc::clone(state), data_dir), |(state, dir)| {
            hub_cut_jobs::run(state, dir)
        }),
        background_task(
            "fragment deletion watch",
            Arc::clone(state),
            crate::fragment_deletions::run,
        ),
    ]
}

pub(crate) fn start_schedulers(state: &Arc<EngramState>) -> [JoinHandle<()>; 9] {
    // These timers only start with a usable store and after boot recovery.
    [
        background_task("backup schedule", Arc::clone(state), scheduler_loop),
        background_task("local database check", Arc::clone(state), store_check::run),
        tokio::spawn(publication::uploaded_staging::free_disk_at_startup(
            Arc::clone(state),
        )),
        background_task(
            "conversation writer",
            Arc::clone(state),
            session_scheduler_loop,
        ),
        background_task(
            "recovery key check",
            Arc::clone(state),
            enrollment::recovery_renewal::run,
        ),
        background_task("backup join", Arc::clone(state), backup_join::run),
        background_task(
            "account removal check",
            Arc::clone(state),
            enrollment::account_removal::run,
        ),
        background_task(
            "backup key refresh",
            Arc::clone(state),
            backup_enable::refresh_keys,
        ),
        background_task(
            "confirmed restore",
            Arc::clone(state),
            restore_runtime::confirmed::maintain,
        ),
    ]
}

pub(crate) fn boot_outcome(
    state: &EngramState,
    joined: Result<Result<(), ModuleError>, tokio::task::JoinError>,
) -> Result<bool, ModuleError> {
    let result =
        joined.map_err(|join| ModuleError::Message(format!("boot recovery panicked: {join}")))?;
    if result.is_err()
        && state
            .store
            .as_ref()
            .is_some_and(engram_store::EngramStore::damage_seen)
    {
        // A later SQLite read can find damage after the store was published to
        // requests. Keep it open and show the latched fault in health, but do
        // not start work that could race an unfinished restore recovery.
        return Ok(false);
    }
    boot_recovery_allows_work(state, result)
}

/// Boot recovery: reconcile pending restore journals with the filesystem,
/// reclaim scratch and unindexed staging, sweep plaintext and stale
/// generations. It decrypts every staged journal and can roll restores back,
/// which takes minutes on a large account, so `module_loop` runs it on the
/// blocking pool under the `BootRecovery` run guard while the frame loop
/// answers health probes. Any run requested meanwhile is refused as busy, and
/// the schedulers start only after this returns `Ok`.
pub(crate) fn boot_recovery(state: &EngramState) -> Result<(), ModuleError> {
    // The caller holds the run guard and no scheduler has started, so no
    // capture, publish or restore can run while pending journal entries are
    // reconciled with the filesystem.
    if let Some(kf) = state.keystore.as_ref() {
        let data_dir = kf.data_dir();
        let warnings: Vec<_> = [
            remove_retired_claim_cache(&data_dir),
            remove_retired_cache(&data_dir, "records"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if !warnings.is_empty() {
            for warning in &warnings {
                tracing::warn!(
                    detail = %warning,
                    "a folder that is no longer used could not be removed"
                );
            }
            let _ = state.retired_cache_warnings.set(warnings);
        }
    }
    for path in state.reclaim_preinstall_restore_work_dirs() {
        tracing::info!(
            path = %path.display(),
            "removed the temporary files of an interrupted restore"
        );
    }
    // Reclaim on both sides of recovery. The first pass reaches runs recovery
    // skips, such as Committed plus Prepared with no undo tree. The second pass
    // re-reads states after rollback transforms Installing into RolledBack and
    // retries any Prepared temp tree left by a transient filesystem failure.
    for path in state.reclaim_prepared_restore_entry_temp_dirs() {
        tracing::info!(
            path = %path.display(),
            "removed the temporary files of an interrupted restore"
        );
    }
    let recovered = state.recover_pending_restore_runs();
    crate::backup_app::jobs::recover_jobs(state)?;
    for recovered in recovered? {
        tracing::warn!(
            restore_id = %hex16(&recovered.restore_id),
            n_entries = recovered.rolled_back.len(),
            detail = %recovered.rolled_back.join(", "),
            "undid an interrupted restore"
        );
        for retained in recovered.retained_unconsented_data {
            tracing::warn!(
                entry_id = %retained.entry_id,
                path = %retained.path.display(),
                n_paths = retained.unconsented_paths.len(),
                detail = %retained.unconsented_paths.join(", "),
                "kept files that an interrupted restore found and nobody had agreed to replace"
            );
        }
    }
    if let Some((_, reason)) = state.restore_recovery_refusal() {
        return Err(ModuleError::Message(reason));
    }
    for path in state.reclaim_abandoned_restore_unit_staging() {
        tracing::info!(
            path = %path.display(),
            "removed the temporary files of an interrupted restore"
        );
    }
    for path in state.reclaim_prepared_restore_entry_temp_dirs() {
        tracing::info!(
            path = %path.display(),
            "removed the temporary files of an interrupted restore"
        );
    }
    // After the pre-install reclaim above removed their work directories,
    // Prepared-only runs have nothing on disk and can be resolved; then the
    // retention pass removes finished work directories, expired pre-restore
    // copies, and old finished journal runs.
    for restore_id in state.resolve_abandoned_prepared_restore_runs() {
        tracing::info!(
            restore_id = %hex16(&restore_id),
            "closed an interrupted restore that had changed nothing"
        );
    }
    state.sweep_restore_retention(unix_now_secs()).log();

    // Before the reclaim below, which deletes the staging folder of every backup
    // that the database doesn't know. The one of the newest uploaded backup holds
    // the copies that stand in for data that can't be read.
    state.adopt_newest_backup();

    // Every capture holds the run guard this recovery holds, so a
    // generation-shaped directory without a ledger row cannot be an
    // in-flight capture.
    for path in state.reclaim_unindexed_staging() {
        tracing::info!(path = %path.display(), "removed the files of an unfinished backup");
    }

    // Boot-time plaintext hygiene sweep: stranded WholeDb snapshots and
    // definite-incomplete staging dirs from a crashed capture are removed
    // before any new work — not lazily at the next capture, which might
    // never run. See ARCHITECTURE.md Capture (Staging).
    // The boot sweep needs the BMK, which comes from the vault through a self
    // claim, and the frame loop that reads the claim's reply starts beside
    // this recovery. A sweep that cannot get keys is skipped and logged.
    crate::outgoing::wait_until_serving(std::time::Duration::from_secs(10));
    if let Err((code, detail)) = state.reconcile_ceremony_vault() {
        // An unavailable vault must not prevent local startup. The next
        // ceremony will reconcile before consuming or adding any secrets.
        tracing::warn!(
            code = %code,
            detail = %detail,
            "cleaning up unfinished enrollment steps is put off"
        );
    }
    if let (Some(kf), Some(ks)) = (state.keystore.as_ref(), state.enrollment()) {
        if let Some((key_epoch, bmk0)) = ks.write_key() {
            let removed = engram_core::staging::Staging::sweep_staging_root(
                &kf.data_dir().join("staging"),
                &bmk0,
                ks.account_id,
                ks.keyset_id,
                key_epoch,
            );
            for path in &removed {
                tracing::info!(path = %path.display(), "removed a leftover backup file");
            }
        }
    }

    // Keep complete unpublished plans for publication admission: an obsolete
    // base is a recapture-needed signal, including after a restart.
    Ok(())
}

pub(crate) fn remove_retired_claim_cache(data_dir: &Path) -> Option<String> {
    remove_retired_cache(data_dir, "claims")
}

/// Remove a cache folder that older builds used. Returns a warning
/// if the old folder is still there: nothing reads it any more, so it must not
/// keep the daemon from starting.
fn remove_retired_cache(data_dir: &Path, name: &str) -> Option<String> {
    let path = data_dir.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Some(format!(
                "The retired cache path {} is not a directory. Move it aside, then restart Engram to clear this warning.",
                path.display()
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => return Some(retired_cache_kept(&path, &error)),
    }
    match std::fs::remove_dir_all(&path) {
        Ok(()) => tracing::info!(path = %path.display(), "removed a folder that is no longer used"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Some(retired_cache_kept(&path, &error)),
    }
    None
}

fn retired_cache_kept(path: &Path, error: &std::io::Error) -> String {
    format!(
        "The retired cache folder {} could not be removed ({error}). Move it aside, then restart Engram to clear this warning.",
        path.display()
    )
}

/// Startup repair of engram's private data. Each narrowed path is reported.
/// On Unix a directory that can't be narrowed (another owner, a read-only
/// mount) loses one layer of defence while the files inside stay 0600, so it
/// only warns. On Windows an entry repair cannot make owner-only makes keystore
/// load refuse, naming the path and remedy, so status reports it as
/// `keystoreError` instead of serving secrets from that directory.
pub(crate) fn repair_private_data(
    store: Option<&engram_store::EngramStore>,
    keystore: &mut keystore::KeystoreFile,
) {
    let data_dir = keystore.data_dir();
    // Only the Windows repair acts on these folders. Elsewhere, reading the
    // records of all past restores would only delay the start.
    let scratch_roots = store
        .filter(|_| cfg!(windows))
        .map(|store| journal_scratch_roots(store, &data_dir))
        .unwrap_or_default();
    match private_data::repair_inventory(&data_dir, &scratch_roots) {
        Ok(repair) => {
            if !repair.changed.is_empty() {
                let paths: Vec<_> = repair
                    .changed
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect();
                tracing::info!(
                    n_files = paths.len(),
                    detail = %paths.join(", "),
                    "made private files readable only by their owner"
                );
            }
            for item in &repair.unrepairable {
                tracing::error!(
                    detail = %item,
                    "a private file could not be made readable only by its owner"
                );
            }
            keystore.refuse_unrepaired_private_data(repair.unrepairable);
        }
        Err(error) => {
            tracing::error!(
                error = %error,
                "could not make the data folder readable only by its owner"
            )
        }
    }
}

/// The target-local scratch roots the restore journal records. They sit beside
/// restore targets rather than in the data directory, so startup repair can
/// only find them through the journal. Rows whose location fails validation
/// are skipped: repair must not act on a path the journal cannot vouch for.
pub(crate) fn journal_scratch_roots(
    store: &engram_store::EngramStore,
    data_dir: &Path,
) -> Vec<PathBuf> {
    let Ok(summaries) = store.restore_run_summaries() else {
        return Vec::new();
    };
    let mut roots = std::collections::BTreeSet::new();
    for summary in summaries {
        let Ok(run) = RestoreRunLocations::load(store, summary.restore_id) else {
            continue;
        };
        let legacy = data_dir.join("restore").join(hex16(&summary.restore_id));
        roots.extend(
            run.work_dirs(&legacy)
                .flatten()
                .filter(|root| *root != legacy),
        );
    }
    roots.into_iter().collect()
}

/// Unresolved restores keep diagnostics available, but never start background
/// work beside an unvalidated tree. Other boot failures remain fatal.
pub(crate) fn boot_recovery_allows_work(
    state: &EngramState,
    result: Result<(), ModuleError>,
) -> Result<bool, ModuleError> {
    if let Some((_, reason)) = state.restore_recovery_refusal() {
        tracing::error!(
            detail = %reason,
            "backups and restores wait until an interrupted restore is repaired"
        );
        return Ok(false);
    }
    result.map(|()| true)
}

pub(crate) fn parse_subc_arg(
    args: impl IntoIterator<Item = OsString>,
) -> Result<PathBuf, ModuleError> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--subc" {
            let value = args
                .next()
                .ok_or_else(|| ModuleError::Message("--subc requires a value".into()))?;
            return Ok(PathBuf::from(value));
        }
        if let Some(raw) = arg.to_str().and_then(|a| a.strip_prefix("--subc=")) {
            if raw.is_empty() {
                return Err(ModuleError::Message("--subc= requires a value".into()));
            }
            return Ok(PathBuf::from(raw));
        }
        // Ignore unknown args for forward-compat with supervised launch
        // conventions.
    }
    Err(ModuleError::Message(
        "--subc <connection-file> is required".into(),
    ))
}

#[cfg(test)]
mod tests;
