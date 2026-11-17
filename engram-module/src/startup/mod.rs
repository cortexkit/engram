pub(crate) mod catalog;

pub(crate) use catalog::*;

use crate::*;

pub(crate) struct ModuleConfig {
    pub(crate) connection_file_path: PathBuf,
    pub(crate) module_id: String,
    pub(crate) launch_nonce: Option<StartupLaunchNonce>,
}

/// The launch nonce this process presents in its HELLO, and where it was read
/// from, so the manifest can declare the source.
#[derive(Clone)]
pub(crate) struct StartupLaunchNonce {
    pub(crate) value: String,
    pub(crate) source: subc_protocol::manifest::LaunchNonceSource,
}

impl StartupLaunchNonce {
    /// Read the nonce through the process-wide `subc_os` accessor. It reads
    /// the descriptor named by `SUBC_LAUNCH_NONCE_FD` once and caches the
    /// answer, so every later caller (the owner calls in `restore_unit`)
    /// gets this same value. It falls back to the `SUBC_LAUNCH_NONCE`
    /// environment copy only when no descriptor is named; a named descriptor
    /// that is not the daemon's pipe is refused here, and startup fails with
    /// the accessor's reason rather than quietly using the environment copy.
    ///
    /// This must run before the process spawns anything: until the first
    /// read the descriptor is inheritable, and a child would get the pipe.
    pub(crate) fn read() -> Result<Option<Self>, ModuleError> {
        let nonce = subc_os::launch_nonce::launch_nonce().map_err(|error| {
            ModuleError::Message(format!("reading the subc launch nonce: {error}"))
        })?;
        Ok(nonce.map(|nonce| Self {
            value: nonce.value().to_string(),
            source: subc_protocol::manifest::LaunchNonceSource::from_wire_name(
                nonce.source().as_str(),
            ),
        }))
    }
}

impl ModuleConfig {
    pub(crate) fn from_env() -> Result<Self, ModuleError> {
        let launch_nonce = StartupLaunchNonce::read()?;
        let connection_file_path = parse_subc_arg(std::env::args_os().skip(1))?;
        let module_id = std::env::var(SUBC_MODULE_ID_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MODULE_ID.to_string());
        Ok(Self {
            connection_file_path,
            module_id,
            launch_nonce,
        })
    }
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
        remove_retired_claim_cache(&kf.data_dir())?;
    }
    for path in state.reclaim_preinstall_restore_work_dirs() {
        eprintln!(
            "engram: boot reclaim removed pre-install restore work {}",
            path.display()
        );
    }
    // Reclaim on both sides of recovery. The first pass reaches runs recovery
    // skips, such as Committed plus Prepared with no undo tree. The second pass
    // re-reads states after rollback transforms Installing into RolledBack and
    // retries any Prepared temp tree left by a transient filesystem failure.
    for path in state.reclaim_prepared_restore_entry_temp_dirs() {
        eprintln!(
            "engram: boot reclaim removed prepared restore entry temp {}",
            path.display()
        );
    }
    for recovered in state.recover_pending_restore_runs()? {
        eprintln!(
            "engram: recovered restore run {} (rolled back: {})",
            hex16(&recovered.restore_id),
            recovered.rolled_back.join(", ")
        );
        for retained in recovered.retained_unconsented_data {
            eprintln!(
                "engram: retained unconsented restore data for {} at {} (paths: {})",
                retained.entry_id,
                retained.path.display(),
                retained.unconsented_paths.join(", ")
            );
        }
    }
    if let Some((_, reason)) = state.restore_recovery_refusal() {
        return Err(ModuleError::Message(reason));
    }
    for path in state.reclaim_prepared_restore_entry_temp_dirs() {
        eprintln!(
            "engram: boot reclaim removed prepared restore entry temp {}",
            path.display()
        );
    }
    // After the pre-install reclaim above removed their work directories,
    // Prepared-only runs have nothing on disk and can be resolved; then the
    // retention pass removes finished work directories, expired pre-restore
    // copies, and old finished journal runs.
    for restore_id in state.resolve_abandoned_prepared_restore_runs() {
        eprintln!(
            "engram: boot resolved abandoned prepared restore run {} as rolled back",
            hex16(&restore_id)
        );
    }
    state
        .sweep_restore_retention(unix_now_secs())
        .log("boot restore retention");

    // Every capture holds the run guard this recovery holds, so a
    // generation-shaped directory without a ledger row cannot be an
    // in-flight capture.
    for path in state.reclaim_unindexed_staging() {
        eprintln!(
            "engram: boot reclaim removed unindexed staging {}",
            path.display()
        );
    }

    // Boot-time plaintext hygiene sweep (§7): stranded WholeDb
    // snapshots and definite-incomplete staging dirs from a crashed
    // capture are removed BEFORE any new work — not lazily at the next
    // capture, which might never run.
    //
    // Config-home viability, said once at boot: every cloud read site
    // treats an unresolvable config home the same as "operator wrote no
    // config" and runs local-only. Those are different facts. The first
    // means the supervised environment did not supply HOME (launchd and
    // systemd user services do; a system service may not), and a daemon
    // that silently ran local-only for that reason would read as healthy
    // in every status field while backing up nothing off-machine.
    if config::default_path().is_none() {
        eprintln!(
            "engram: config home unresolvable (no XDG_CONFIG_HOME or HOME in the \
             supervised environment); cloud config cannot be read, running local-only"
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
                eprintln!("engram: boot sweep removed {}", path.display());
            }
        }
    }

    // Keep complete unpublished plans for publication admission: an obsolete
    // base is a recapture-needed signal, including after a restart.
    Ok(())
}

pub(crate) fn remove_retired_claim_cache(data_dir: &Path) -> Result<(), ModuleError> {
    // Checkout state now lives in opaque versioned records cached under
    // `records/`, so remove the old private `claims/` files to avoid stale state.
    let path = data_dir.join("claims");
    match std::fs::remove_dir_all(&path) {
        Ok(()) => eprintln!(
            "engram: boot removed retired claim cache {}",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ModuleError::Message(format!(
                "remove retired claim cache {}: {error}",
                path.display()
            )))
        }
    }
    Ok(())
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
    let scratch_roots = store
        .map(|store| journal_scratch_roots(store, &data_dir))
        .unwrap_or_default();
    match private_data::repair_inventory(&data_dir, &scratch_roots) {
        Ok(repair) => {
            if !repair.changed.is_empty() {
                eprintln!(
                    "engram: boot restricted private data to its owner: {}",
                    repair
                        .changed
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            for item in &repair.unrepairable {
                eprintln!("engram: boot could not make private data owner-only: {item}");
            }
            keystore.refuse_unrepaired_private_data(repair.unrepairable);
        }
        Err(error) => eprintln!("engram: boot could not restrict data directories: {error}"),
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
        let Ok(rows) = RestoreRunRows::load(store, summary.restore_id) else {
            continue;
        };
        let legacy = data_dir.join("restore").join(hex16(&summary.restore_id));
        for row in rows.iter() {
            if let Ok(root) = rows.work_dir(row, &legacy) {
                if root != legacy {
                    roots.insert(root);
                }
            }
        }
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
        eprintln!("engram: restore_recovery_pending: {reason}");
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
