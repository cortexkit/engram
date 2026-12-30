use super::run::RunContext;
use crate::{
    restore_runtime::confirmed::{admit_backup, BackupAdmission},
    *,
};

/// The last capture-failure gate verdict computed by the scheduler.
///
/// The environment witness requires fleet discovery, so health and guard
/// arbitration consume this in-memory result rather than approximating the gate
/// from the durable streak. The timestamp makes an old verdict distinguishable
/// from a current one without repeating discovery on either consumer path.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) enum CaptureFailureGateEvaluation {
    #[default]
    NotEvaluated,
    Evaluated {
        halted: bool,
        evaluated_at: std::time::Instant,
    },
}

impl CaptureFailureGateEvaluation {
    pub(crate) fn evaluated(halted: bool) -> Self {
        Self::Evaluated {
            halted,
            evaluated_at: std::time::Instant::now(),
        }
    }

    pub(crate) fn halted(self) -> Option<bool> {
        match self {
            Self::NotEvaluated => None,
            Self::Evaluated { halted, .. } => Some(halted),
        }
    }

    pub(crate) fn age(self) -> Option<std::time::Duration> {
        match self {
            Self::NotEvaluated => None,
            Self::Evaluated { evaluated_at, .. } => Some(evaluated_at.elapsed()),
        }
    }

    pub(crate) fn state_name(self) -> &'static str {
        match self {
            Self::NotEvaluated => "not_evaluated",
            Self::Evaluated { halted: true, .. } => "halted",
            Self::Evaluated { halted: false, .. } => "open",
        }
    }
}

/// The scheduler stops starting new captures once three staged generations
/// are waiting for publication. Status reports that existing gate separately
/// from a saturated publish loop; it must not alter that scheduler decision.
pub(crate) const BACKPRESSURE_CAPTURE_LIMIT: u64 = 3;

/// Three terminal failures are enough evidence that a scheduler retry loop is
/// not making progress. Use one ceiling for cheap and expensive outcomes because
/// the next attempt can become expensive after a cheap preflight succeeds; a
/// higher "cheap" allowance would trust the previous attempt's cost to bound the
/// next one. Three still spans fifteen minutes at the five-minute sampler, while
/// an environment change or a successful staged publication admits recovery at
/// once. Whatever else repairs a backup, such as room on the disk, is invisible
/// to that environment, so a halted backup is also tried once a day
/// (`daily_retry_due`).
pub(crate) const CAPTURE_FAILURE_CEILING: u64 = 3;

/// The inputs of the capture environment witness, kept in order so the gate
/// can compare them with a latched token in more than one way. Hashing the
/// pieces in order gives exactly the bytes a single streaming hasher gave, so
/// tokens latched by earlier builds still compare equal.
#[derive(Default)]
pub(crate) struct CaptureEnvironment {
    has_half_placed_modules: bool,
    pieces: Vec<EnvironmentPiece>,
}

enum EnvironmentPiece {
    Bytes(Vec<u8>),
    /// Whether a PageDb source's `-wal` companion exists, hashed as one byte.
    Wal(bool),
}

/// The most absent WAL companions the gate will try counting as present.
/// Each one doubles the hashes a comparison needs; past this many the gate
/// falls back to an exact match and so re-arms rather than stays shut.
const TOLERATED_ABSENT_WALS: u32 = 8;

impl CaptureEnvironment {
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        match self.pieces.last_mut() {
            Some(EnvironmentPiece::Bytes(last)) => last.extend_from_slice(bytes),
            _ => self.pieces.push(EnvironmentPiece::Bytes(bytes.to_vec())),
        }
    }

    pub(crate) fn wal(&mut self, present: bool) {
        self.pieces.push(EnvironmentPiece::Wal(present));
    }

    /// The token latched with a failed attempt.
    pub(crate) fn token(&self) -> [u8; 32] {
        self.token_counting_present(0)
    }

    /// The token with the absent WALs selected by `mask` counted as present.
    /// Bit `i` of `mask` selects the `i`-th absent WAL in witness order.
    fn token_counting_present(&self, mask: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        let mut absent = 0u32;
        for piece in &self.pieces {
            match piece {
                EnvironmentPiece::Bytes(bytes) => {
                    hasher.update(bytes);
                }
                EnvironmentPiece::Wal(true) => {
                    hasher.update(&[1]);
                }
                EnvironmentPiece::Wal(false) => {
                    hasher.update(&[u8::from((mask >> absent) & 1 == 1)]);
                    absent += 1;
                }
            }
        }
        *hasher.finalize().as_bytes()
    }

    /// Whether `latched` describes this environment, allowing WALs that were
    /// present at the failure to have gone since. SQLite removes the WAL when
    /// the last connection closes, so its disappearance is routine and repairs
    /// nothing. A WAL appearing that was absent at the failure still re-arms.
    pub(crate) fn matches_latched(&self, latched: [u8; 32]) -> bool {
        let absent = self
            .pieces
            .iter()
            .filter(|piece| matches!(piece, EnvironmentPiece::Wal(false)))
            .count() as u32;
        if absent > TOLERATED_ABSENT_WALS {
            return self.token() == latched;
        }
        (0..1u64 << absent).any(|mask| self.token_counting_present(mask) == latched)
    }
}

pub(crate) fn hash_capture_path_identity(hasher: &mut CaptureEnvironment, path: &std::path::Path) {
    hasher.update(path.to_string_lossy().as_bytes());
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let kind = if metadata.file_type().is_file() {
                b"file".as_slice()
            } else if metadata.file_type().is_dir() {
                b"dir".as_slice()
            } else if metadata.file_type().is_symlink() {
                b"symlink".as_slice()
            } else {
                b"other".as_slice()
            };
            hasher.update(kind);
            hasher.update(&[u8::from(metadata.permissions().readonly())]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                hasher.update(&metadata.dev().to_le_bytes());
                hasher.update(&metadata.ino().to_le_bytes());
                hasher.update(&metadata.mode().to_le_bytes());
            }
            #[cfg(windows)]
            match engram_core::windows_file::identity(path) {
                Ok((volume, index)) => {
                    hasher.update(b"windows-file-id");
                    hasher.update(&volume.to_le_bytes());
                    hasher.update(&index.to_le_bytes());
                }
                Err(_) => {
                    hasher.update(b"windows-file-id-unavailable");
                }
            }
        }
        Err(error) => {
            hasher.update(format!("missing:{:?}", error.kind()).as_bytes());
        }
    }
}

pub(crate) fn hash_capture_plan_environment(
    hasher: &mut CaptureEnvironment,
    plan: &engram_core::catalog::CapturePlan,
    data_root: &std::path::Path,
) {
    hasher.update(format!("{plan:?}").as_bytes());
    for entry in &plan.include {
        let root = match entry.root {
            engram_core::catalog::EntryRoot::Data => Some(data_root.to_path_buf()),
            engram_core::catalog::EntryRoot::ConfigHome => config::config_home(),
            engram_core::catalog::EntryRoot::Workspace(_) => None,
        };
        match root {
            Some(root) => {
                let path = root.join(&entry.rel_path);
                hash_capture_path_identity(hasher, &path);
                if entry.mechanism == engram_core::catalog::CaptureMechanism::PageDb {
                    // A restarted writer can recreate the WAL without replacing the
                    // main database. Only presence matters; WAL growth is not a repair.
                    hasher.wal(engram_core::capture_db::wal_companion_present(&path));
                }
            }
            None => {
                hasher.update(b"config-home-unavailable");
            }
        }
    }
}

/// Cheap event witness for a tripped scheduler circuit. It deliberately excludes
/// length and mtime: a permanently broken growing database must not re-arm the
/// loop merely because its contents keep changing. Descriptor bytes, executable
/// identity, source existence/type/permissions, and atomic replacement identity
/// do change when the conditions that can repair capture change.
///
/// "Cheap" is relative to a capture, not to nothing: without an explicit
/// descriptor and source this walks the whole fleet's module directories and
/// stats every planned entry. That belongs only on lanes that are about to read
/// the fleet anyway -- one derivation per capture attempt. It must never land on
/// the health probe lane, which answers a five-second supervisor deadline out of
/// memory and performs no I/O at all.
#[cfg(test)]
pub(crate) fn capture_environment_token(
    state: &EngramState,
    params: &serde_json::Value,
) -> [u8; 32] {
    capture_environment(state, params).token()
}

#[cfg(test)]
pub(crate) fn capture_environment(
    state: &EngramState,
    params: &serde_json::Value,
) -> CaptureEnvironment {
    measure_capture_environment(state, params, &BackupAdmission::default())
}

pub(crate) fn measure_capture_environment(
    state: &EngramState,
    params: &serde_json::Value,
    admission: &BackupAdmission,
) -> CaptureEnvironment {
    #[cfg(test)]
    state
        .capture_environment_derivations
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut hasher = CaptureEnvironment::default();
    if !admission.half_placed.is_empty() {
        hasher.has_half_placed_modules = true;
        hasher.update(b"half-placed modules\0");
    }
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    match std::env::current_exe() {
        Ok(executable) => hash_capture_path_identity(&mut hasher, &executable),
        Err(error) => {
            hasher.update(format!("executable-unavailable:{error:?}").as_bytes());
        }
    }

    // A repo discovery failure only skips repo entries and never halts capture,
    // so it is not part of this witness. The config is: an invalid config
    // refuses the whole capture, and editing it should re-arm the scheduler.
    match state.settings.get() {
        Ok(cfg) => {
            hasher.update(format!("{cfg:?}").as_bytes());
        }
        Err(error) => {
            hasher.update(format!("{error:?}").as_bytes());
        }
    }

    match (
        params["descriptorPath"].as_str(),
        params["sourceRoot"].as_str(),
    ) {
        (Some(descriptor_path), Some(source_root)) if !hasher.has_half_placed_modules => {
            let descriptor_path = std::path::Path::new(descriptor_path);
            hasher.update(descriptor_path.to_string_lossy().as_bytes());
            match std::fs::read(descriptor_path) {
                Ok(descriptor) => {
                    hasher.update(&descriptor);
                    if let Ok(text) = std::str::from_utf8(&descriptor) {
                        if let Ok(plan) = engram_core::catalog::plan(text) {
                            hash_capture_plan_environment(
                                &mut hasher,
                                &plan,
                                std::path::Path::new(source_root),
                            );
                        }
                    }
                }
                Err(error) => {
                    hasher.update(format!("descriptor-unavailable:{:?}", error.kind()).as_bytes());
                }
            }
        }
        (None, None) => {
            let data_home = state.keystore.as_ref().and_then(|keystore| {
                keystore
                    .data_dir()
                    .parent()
                    .map(std::path::Path::to_path_buf)
            });
            match data_home {
                Some(data_home) => {
                    let discovery = super::discover_for_backup(&data_home, admission);
                    if let Some(error) = discovery.error {
                        hasher.update(error.as_bytes());
                    }
                    for module in discovery.modules {
                        match module {
                            fleet::ModuleCatalog::Enrolled {
                                module_id,
                                data_dir,
                                plan,
                            } => {
                                hasher.update(module_id.as_bytes());
                                hash_capture_plan_environment(&mut hasher, &plan, &data_dir);
                            }
                            fleet::ModuleCatalog::NotEnrolled { module_id, stores } => {
                                hasher.update(module_id.as_bytes());
                                hasher.update(&(stores as u64).to_le_bytes());
                            }
                            fleet::ModuleCatalog::Invalid {
                                module_id, error, ..
                            } => {
                                hasher.update(module_id.as_bytes());
                                hasher.update(error.as_bytes());
                            }
                            fleet::ModuleCatalog::SkippedCopy {
                                directory,
                                claimed_module_id,
                                reason,
                            } => {
                                hasher.update(directory.as_bytes());
                                hasher.update(claimed_module_id.as_bytes());
                                hasher.update(reason.as_bytes());
                            }
                        }
                    }
                }
                None => {
                    hasher.update(b"fleet-data-home-unavailable");
                }
            }
        }
        _ => {
            hasher.update(b"invalid-explicit-capture-parameters");
        }
    }
    // Backups that failed for want of a new backup key work once it is here.
    if let Some(epoch) = state
        .enrollment()
        .and_then(|ks| ks.bmks.iter().map(|(epoch, _)| *epoch).max())
    {
        hasher.update(&epoch.to_le_bytes());
    }
    hasher
}

/// A value the capture failure gate can compare with the latched environment.
/// A bare token must match exactly; a full environment tolerates WALs that
/// were present at the failure and have gone since.
pub(crate) trait LatchedEnvironmentMatch {
    fn matches_latched(&self, latched: [u8; 32]) -> bool;

    fn comparable(&self) -> bool {
        true
    }
}

impl LatchedEnvironmentMatch for [u8; 32] {
    fn matches_latched(&self, latched: [u8; 32]) -> bool {
        *self == latched
    }
}

impl LatchedEnvironmentMatch for &CaptureEnvironment {
    fn matches_latched(&self, latched: [u8; 32]) -> bool {
        CaptureEnvironment::matches_latched(self, latched)
    }

    fn comparable(&self) -> bool {
        !self.has_half_placed_modules
    }
}

/// Whether the capture failure gate holds under `environment`, or `None`
/// when the durable attempt row cannot be read. Unknown is not open: a gate
/// read as open on a store error would release full-cost captures exactly
/// when nothing can show that the failure streak is over.
pub(crate) fn capture_failure_gate_holds(
    state: &EngramState,
    environment: impl LatchedEnvironmentMatch,
) -> Option<bool> {
    match state.store.as_ref().map(|store| store.capture_attempt()) {
        None => Some(false),
        Some(Ok(attempt)) => Some(attempt.is_some_and(|attempt| {
            failure_streak_can_close_capture_gate(
                attempt.outcome_code.as_deref(),
                attempt.consecutive_failures,
            ) && !daily_retry_due(state, attempt.attempted_at)
                // A partial walk cannot tell an omitted catalog from a repair.
                && (!environment.comparable()
                    || attempt
                        .attempt_environment
                        .is_some_and(|previous| environment.matches_latched(previous)))
        })),
        Some(Err(error)) => {
            tracing::warn!(
                error = %error,
                "could not check whether backups are halted after repeated failures"
            );
            None
        }
    }
}

/// Whether the last attempt is so old that the normal schedule would make a
/// backup again if that attempt had worked. A failing backup then gets one try
/// a day at the usual hour, and the failure that follows closes the gate again.
fn daily_retry_due(state: &EngramState, attempted_at: u64) -> bool {
    let hour = state.settings.get().ok().and_then(|cfg| cfg.backup_hour);
    let now_ms = backup_app::now_ms();
    backup_app::schedule::next_capture_at(now_ms, attempted_at.saturating_mul(1000), hour) <= now_ms
}

/// The streak half of the capture failure gate: the gate can only hold once
/// this many consecutive failures are recorded. The health probe uses it on its
/// own to settle the gate without the environment (see `health_report`), so
/// both callers must go through this one function.
///
/// The streak counts only while the latest recorded outcome is itself a real
/// failure (class `halted`). Any other latest outcome means the most recent
/// attempt did not fail, so there is nothing for the gate to hold back. An
/// idle tick can carry a real-failure streak (the store neither adds to it nor
/// clears it), and the gate opening for that tick is safe: the next real
/// failure latches a `halted` outcome again with the streak one higher, and
/// the gate closes again.
///
/// Deriving the answer from the latched outcome is also what opens the gate
/// on a store written by an older binary, which counted `nothing_to_capture`
/// as a strike and so could leave `nothing_to_capture` with a ceiling-sized
/// streak. Old and new rows are read by the same rule, so no migration
/// rewrites them.
pub(crate) fn failure_streak_can_close_capture_gate(
    outcome_code: Option<&str>,
    consecutive_failures: u64,
) -> bool {
    outcome_code.is_some_and(|code| capture_outcome_class(code) == "halted")
        && consecutive_failures >= CAPTURE_FAILURE_CEILING
}

pub(crate) fn evaluate_capture_failure_gate(
    state: &EngramState,
    environment: &CaptureEnvironment,
) -> CaptureFailureGateEvaluation {
    match capture_failure_gate_holds(state, environment) {
        Some(halted) => state.record_capture_failure_gate_evaluation(halted),
        None => {
            // Health then reports the gate as not evaluated (degraded)
            // instead of keeping an older verdict that may say open.
            if let Ok(mut cached) = state.capture_failure_gate.write() {
                *cached = CaptureFailureGateEvaluation::NotEvaluated;
            }
            CaptureFailureGateEvaluation::NotEvaluated
        }
    }
}

pub(crate) struct PreparedSchedulerCapture {
    pub(crate) params: serde_json::Value,
    pub(crate) network_upload: bool,
    pub(crate) gate: CaptureFailureGateEvaluation,
    /// The environment this tick's gate verdict was computed against, carried
    /// to the attempt so the latch records the same bytes the gate was decided
    /// on. Deriving it again at the capture would walk the fleet a second time
    /// and could measure a different environment than the one that was judged.
    pub(crate) environment: [u8; 32],
    admission: BackupAdmission,
}

pub(crate) fn prepare_scheduler_capture<F>(
    state: &EngramState,
    inputs: &engram_core::scheduler::SchedulerInputs,
    capture_params: F,
) -> Option<PreparedSchedulerCapture>
where
    F: FnOnce(bool) -> serde_json::Value,
{
    let hour = state.settings.get().ok().and_then(|cfg| cfg.backup_hour);
    if !backup_app::schedule::due(inputs, hour) {
        return None;
    }
    let network_upload = matches!(
        engram_core::scheduler::upload_gate(inputs),
        engram_core::scheduler::UploadGate::Upload
    );
    // Fleet discovery belongs on the scheduler lane. The resulting verdict is
    // cached before arbitration, so neither guard priority nor health needs to
    // repeat the filesystem walk or approximate the environment-sensitive gate.
    let params = capture_params(network_upload);
    if crate::restore_runtime::confirmed::reuse::awaiting_first_full_account(state).is_some_and(
        |account| {
            !network_upload
                || super::restored_base::stage_only(&params)
                || state.store.as_ref().is_some_and(|store| {
                    backup_app::pause::admit_scheduled(store, account, backup_app::now_ms())
                        .is_err()
                })
        },
    ) {
        return None;
    }
    let admission = match admit_backup(state) {
        Ok(admission) => admission,
        Err((code, _)) => {
            if matches!(
                code.as_str(),
                "restore_service_unavailable" | "restore_unavailable"
            ) {
                crate::restore_runtime::confirmed::log_activity_outage(state);
            }
            return None;
        }
    };
    let measured = measure_capture_environment(state, &params, &admission);
    let gate = evaluate_capture_failure_gate(state, &measured);
    Some(PreparedSchedulerCapture {
        params,
        network_upload,
        gate,
        environment: measured.token(),
        admission,
    })
}

/// Log when scheduled backups start or stop being paused, not every time the
/// scheduler looks.
fn log_pause(paused: bool) {
    static PAUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if PAUSED.swap(paused, std::sync::atomic::Ordering::Relaxed) == paused {
        return;
    }
    if paused {
        tracing::info!("scheduled backups are paused");
    } else {
        tracing::info!("scheduled backups are no longer paused");
    }
}

fn log_scheduled_verify(row: &engram_store::ScheduledVerifyRow) {
    use engram_store::ScheduledVerifyOutcome as Outcome;
    let generation_ref = row.generation;
    let n_objects = row.objects_checked;
    let detail = row.skip_reason.as_deref().or(row.scope.as_deref());
    match row.outcome {
        Outcome::Ok => tracing::info!(
            generation_ref,
            n_objects,
            detail,
            "the daily check of a cloud backup found no problem"
        ),
        Outcome::Failed => tracing::error!(
            generation_ref,
            n_objects,
            n_failures = row.failure_count,
            detail,
            "the daily check found missing or damaged data in a cloud backup"
        ),
        Outcome::Skipped => {
            tracing::info!(
                generation_ref,
                detail,
                "the daily check of a cloud backup was skipped"
            )
        }
        Outcome::Inconclusive | Outcome::Unknown => tracing::warn!(
            generation_ref,
            n_objects,
            detail,
            "the daily check of a cloud backup could not be finished"
        ),
    }
}

async fn record_scheduler_skip(state: &Arc<EngramState>, code: &'static str, reason: &'static str) {
    let state = Arc::clone(state);
    if let Err(error) = tokio::task::spawn_blocking(move || {
        // A sample waiting for the run slot is not a declined capture.
        let Ok(_guard) = RunGuard::acquire(&state, RunKind::Backup) else {
            return;
        };
        let Some((store, ks)) = state.store.as_ref().zip(state.enrollment()) else {
            return;
        };
        if backup_app::pause::admit_scheduled(store, ks.account_id, backup_app::now_ms()).is_ok() {
            backup_app::history::record_skip(store, ks.account_id, code, reason);
        }
    })
    .await
    {
        tracing::warn!(
            error = %error,
            "saving a skipped backup to the history stopped unexpectedly"
        );
    }
}

/// Why a due capture is skipped while the staged backlog is full.
pub(crate) fn backlog_skip_reason(
    inputs: &engram_core::scheduler::SchedulerInputs,
) -> &'static str {
    match engram_core::scheduler::upload_gate(inputs) {
        engram_core::scheduler::UploadGate::StageOnly => backup_app::METERED_SENTENCE,
        engram_core::scheduler::UploadGate::Upload => "Capture halted while backups await upload.",
    }
}

pub(crate) async fn capture_scheduler_tick_with_evaluation(
    state: Arc<EngramState>,
    capture: Option<PreparedSchedulerCapture>,
) {
    let Some(PreparedSchedulerCapture {
        params,
        network_upload,
        gate,
        environment,
        admission,
    }) = capture
    else {
        return;
    };
    if gate.halted().is_none() {
        tracing::warn!("no backup is made until the local database can be read");
        record_scheduler_skip(
            &state,
            "store_failed",
            "The capture safety gate could not be evaluated.",
        )
        .await;
        return;
    }
    if gate.halted() == Some(true) {
        tracing::error!(
            n_failures = CAPTURE_FAILURE_CEILING,
            "backups are halted after repeated failures; one is tried each day, or as soon as an \
            update, a setting or a module's data changes"
        );
        record_scheduler_skip(
            &state,
            "capture_halted",
            "Capture halted after consecutive capture failures.",
        )
        .await;
        let refresh_state = Arc::clone(&state);
        if let Err(join) =
            tokio::task::spawn_blocking(move || refresh_state.refresh_health_cache()).await
        {
            tracing::warn!(error = %join, "refreshing the health summary stopped unexpectedly");
        }
        return;
    }
    // The scheduler decided this on its own cadence with nobody asking,
    // and it is the only caller the capture ceiling governs.
    let mut run = RunContext::new(engram_store::CaptureCaller::Scheduler);
    run.scheduled_upload = Some(network_upload);
    let run_state = Arc::clone(&state);
    let outcome = backup_thread::spawn(move || {
        run_state
            .backup_run_selected(&params, &mut run, Some((admission, environment)), None)
            .map_err(|error| error.legacy)
    })
    .await;
    match outcome {
        Ok(Ok(_)) => {}
        // A manual run is in flight; the next tick retries.
        Ok(Err((code, _)))
            if code == "busy"
                || code == backup_app::pause::PAUSED
                || code == "capture_halted"
                || code == "restore_in_progress" => {}
        Ok(Err((code, _)))
            if matches!(
                code.as_str(),
                "restore_service_unavailable" | "restore_unavailable"
            ) =>
        {
            crate::restore_runtime::confirmed::log_activity_outage(&state);
        }
        // Asked every few minutes until there is room, so no cloud request.
        Ok(Err((code, _))) if code == engram_store::NOT_ENOUGH_DISK_SPACE_CODE => {}
        // The refusal came with the account's state.
        Ok(Err((code, _))) if code == engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE => {}
        // `backup_run` has logged the failure itself.
        Ok(Err(_)) => {
            // CloudTarget owns a blocking reqwest runtime. Construct and
            // drop it on the blocking pool; dropping it on this async task
            // panics and would kill the scheduler after a capture failure.
            let quota_state = Arc::clone(&state);
            if let Err(join) =
                tokio::task::spawn_blocking(move || log_cloud_quota(&quota_state)).await
            {
                tracing::warn!(error = %join, "reading the cloud storage use stopped unexpectedly");
            }
        }
        Err(join) => tracing::error!(error = %join, "the scheduled backup stopped unexpectedly"),
    }
}

/// This runs on the capture thread only after the restore activity gate.
/// If minting fails, the generation stays publishable and the drain retries.
pub(super) fn scheduled_upload(
    state: &EngramState,
    params: &serde_json::Value,
    network_upload: bool,
) -> (bool, bool) {
    if !network_upload {
        return (false, false);
    }
    let Some((target, ks)) = state.cloud_target(params).zip(state.enrollment()) else {
        return (false, false);
    };
    match ensure_worker_token_resyncing(&target, &ks, state.keystore.as_ref()) {
        Ok(_) => (true, false),
        Err(error) => {
            tracing::warn!(
                error = ?error,
                "could not get a cloud access token; this backup stays on \
                this computer for now"
            );
            (false, error.is_outage())
        }
    }
}

#[cfg(test)]
pub(crate) async fn capture_scheduler_tick<F>(
    state: Arc<EngramState>,
    inputs: &engram_core::scheduler::SchedulerInputs,
    capture_params: F,
) where
    F: FnOnce(bool) -> serde_json::Value,
{
    let due = backup_app::schedule::due(
        inputs,
        state.settings.get().ok().and_then(|cfg| cfg.backup_hour),
    );
    if !due {
        return;
    }
    let params = capture_params(matches!(
        engram_core::scheduler::upload_gate(inputs),
        engram_core::scheduler::UploadGate::Upload
    ));
    let preparing = Arc::clone(&state);
    let inputs = *inputs;
    // A test collects the log lines of its own thread only.
    let log = tracing::dispatcher::get_default(Clone::clone);
    let capture = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&log, || {
            prepare_scheduler_capture(&preparing, &inputs, |_| params)
        })
    })
    .await
    .unwrap();
    capture_scheduler_tick_with_evaluation(state, capture).await;
}

/// The number of staged generations awaiting publish, or `None` when the
/// store cannot say (logged). With no store there is no backlog.
pub(crate) fn staged_backlog_count(state: &EngramState) -> Option<u64> {
    match state.store.as_ref().map(|store| store.unpublished_count()) {
        None => Some(0),
        Some(Ok(count)) => Some(count),
        Some(Err(error)) => {
            tracing::warn!(error = %error, "could not count the backups that wait to upload");
            None
        }
    }
}

/// The epoch new backups are sealed under. `None` while this computer doesn't
/// hold that key: a new backup would then be no better than a waiting one.
fn current_key_epoch(ks: &keystore::Keystore) -> Option<u32> {
    ks.verified_key_epoch
        .filter(|_| ks.require_current_bmks().is_ok())
}

/// Whether so many backups wait to upload that no new one is made.
///
/// Waiting backups that are all sealed under a key the account has retired since
/// (somebody removed a computer) hold nothing back: the cloud takes none of
/// them, so only a new backup gets past them, and its upload clears them away.
/// They stay here until then.
pub(crate) fn backlog_holds_captures(
    state: &EngramState,
    store: &engram_store::EngramStore,
    ks: Option<&keystore::Keystore>,
    waiting: u64,
) -> Result<bool, engram_store::EngramStoreError> {
    if waiting < BACKPRESSURE_CAPTURE_LIMIT {
        return Ok(false);
    }
    let Some(epoch) = ks.and_then(current_key_epoch) else {
        return Ok(true);
    };
    let rows = store.list_unpublished_generations()?;
    let unreadable = state
        .unreadable_waiting_backups
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let skipped = rows
        .iter()
        .filter(|row| unreadable.contains(&row.device_seq))
        .count() as u64;
    // Let a fresh full backup replace unreadable staging, without allowing a
    // failing disk or a permanently unreadable path to grow the queue unchecked.
    if skipped > 0 && skipped <= 2 && waiting.saturating_sub(skipped) < BACKPRESSURE_CAPTURE_LIMIT {
        return Ok(false);
    }
    Ok(rows.iter().any(|row| row.key_epoch >= epoch))
}

/// The number of waiting backups and whether they hold back new ones, or `None`
/// when the store cannot say (logged).
fn staged_backlog(state: &EngramState) -> Option<(u64, bool)> {
    let waiting = staged_backlog_count(state)?;
    let Some(store) = &state.store else {
        return Some((waiting, false));
    };
    match backlog_holds_captures(state, store, state.enrollment().as_ref(), waiting) {
        Ok(held) => Some((waiting, held)),
        Err(error) => {
            tracing::warn!(error = %error, "could not list the backups that wait to upload");
            None
        }
    }
}

/// How old a sample may be before somebody who has to decide looks again. An
/// upload must stop within a minute after the network has become metered. On
/// Linux each look starts programs, so it isn't done more often than that needs.
pub(crate) const NETWORK_LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(50);

/// The most recent signal sample, shared by everything that decides about
/// uploads and reported by `backup.status`.
///
/// Probes can block for their whole timeout, so a status read must never run
/// one: it reports the latest sample, and null until the first one exists.
#[derive(Default)]
pub(crate) struct SignalsSnapshot {
    pub(crate) last: std::sync::Mutex<Option<SignalsSample>>,
    /// Held during a look, so that everybody who needs one shares it.
    looking: std::sync::Mutex<()>,
    /// Stands in for the network of the computer that runs the tests. Without
    /// it, a test never looks at the real one.
    #[cfg(test)]
    pub(crate) test_network: std::sync::Mutex<Option<TestNetwork>>,
}

#[cfg(test)]
pub(crate) type TestNetwork = Box<dyn FnMut() -> signals::Network + Send>;

#[derive(Debug, Clone, Copy)]
pub(crate) struct SignalsSample {
    /// By `session_wait_now_ms`, which goes on while the computer sleeps: it
    /// can wake up on another network.
    looked_at_ms: u64,
    pub(crate) sampled_at_unix: u64,
    pub(crate) power: signals::Sourced<signals::Power>,
    pub(crate) network_cost: signals::Sourced<signals::Network>,
}

impl SignalsSample {
    pub(crate) fn is_metered(&self) -> bool {
        self.network_cost.value == signals::Network::Metered
    }

    fn is_recent(&self) -> bool {
        session_wait_now_ms().saturating_sub(self.looked_at_ms)
            < NETWORK_LOOK_EVERY.as_millis() as u64
    }
}

impl SignalsSnapshot {
    /// The latest sample, or a new one if that is too old to decide by.
    pub(crate) fn current(&self) -> SignalsSample {
        let recent = || {
            self.last
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .filter(SignalsSample::is_recent)
        };
        if let Some(sample) = recent() {
            return sample;
        }
        let _looking = self.looking.lock().unwrap_or_else(|p| p.into_inner());
        // Somebody else may have looked while this waited.
        if let Some(sample) = recent() {
            return sample;
        }
        let (power, network_cost) = self.look();
        self.record(unix_now_secs().max(0) as u64, power, network_cost)
    }

    #[cfg(not(test))]
    fn look(
        &self,
    ) -> (
        signals::Sourced<signals::Power>,
        signals::Sourced<signals::Network>,
    ) {
        (
            signals::sample_power_status(),
            signals::sample_network_cost(),
        )
    }

    #[cfg(test)]
    fn look(
        &self,
    ) -> (
        signals::Sourced<signals::Power>,
        signals::Sourced<signals::Network>,
    ) {
        let last = *self.last.lock().unwrap_or_else(|p| p.into_inner());
        let unknown = signals::Sourced {
            value: signals::Power::Unknown,
            source: None,
        };
        let mut network = self.test_network.lock().unwrap_or_else(|p| p.into_inner());
        let network_cost = match (network.as_mut(), last) {
            (Some(network), _) => signals::Sourced {
                value: network(),
                source: signals::NETWORK_COST_SOURCE,
            },
            (None, Some(last)) => last.network_cost,
            (None, None) => signals::Sourced {
                value: signals::Network::Unknown,
                source: None,
            },
        };
        (last.map_or(unknown, |last| last.power), network_cost)
    }

    /// Make the latest sample too old to decide by.
    #[cfg(test)]
    pub(crate) fn age(&self) {
        if let Some(last) = self.last.lock().unwrap().as_mut() {
            last.looked_at_ms = 0;
        }
    }

    /// Keep this sample as the most recent one. A poisoned lock only
    /// means an earlier reader panicked; the sample itself is a plain value,
    /// so it is still worth reporting.
    pub(crate) fn record(
        &self,
        sampled_at_unix: u64,
        power: signals::Sourced<signals::Power>,
        network_cost: signals::Sourced<signals::Network>,
    ) -> SignalsSample {
        let sample = SignalsSample {
            looked_at_ms: session_wait_now_ms(),
            sampled_at_unix,
            power,
            network_cost,
        };
        *self.last.lock().unwrap_or_else(|p| p.into_inner()) = Some(sample);
        sample
    }

    /// Whether the latest sample was a metered network. Before the first
    /// sample, or without an answer from the OS, uploads are not held.
    pub(crate) fn metered(&self) -> bool {
        self.last
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some_and(|sample| sample.is_metered())
    }

    /// `backup.status.signals`: null before the first sample, otherwise the
    /// sample with each value beside the provider that produced it.
    pub(crate) fn status_json(&self) -> serde_json::Value {
        let last = self.last.lock().unwrap_or_else(|p| p.into_inner());
        let Some(sample) = *last else {
            return serde_json::Value::Null;
        };
        json!({
            "sampledAt": sample.sampled_at_unix,
            "power": {
                "value": sample.power.value.as_str(),
                "source": sample.power.source.unwrap_or("none"),
            },
            "networkCost": {
                "value": sample.network_cost.value.as_str(),
                "source": sample.network_cost.source.unwrap_or("none"),
            },
        })
    }
}

/// How often the scheduler looks whether waiting backups may upload again,
/// while missing credit or the network holds them. It asks the cloud nothing,
/// and it looks at the network no more often than `NETWORK_LOOK_EVERY`.
pub(crate) const HELD_LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// How soon the scheduler comes back at the earliest for waiting backups that
/// the cloud refused for lack of credit, if its last try didn't get so far as to
/// be refused again.
const CREDIT_LOOK_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Returns when backups that waited for credit or for another network may be
/// uploaded, or may be tried again.
pub(crate) async fn held_backups_may_upload(state: &Arc<EngramState>) {
    let since = tokio::time::Instant::now();
    let mut were_held = false;
    loop {
        tokio::time::sleep(HELD_LOOK_EVERY).await;
        let look_state = Arc::clone(state);
        let try_credit = since.elapsed() >= CREDIT_LOOK_EVERY;
        let (held, may_upload) = tokio::task::spawn_blocking(move || {
            // Nothing waits, so neither the cloud nor the network is asked.
            if staged_backlog_count(&look_state).is_none_or(|count| count == 0) {
                return (false, false);
            }
            let Some(ks) = look_state.reporting_enrollment(false).ok().flatten() else {
                return (false, false);
            };
            let account = ks.state.account_id;
            let gate = look_state.upload_gate();
            let credit = &look_state.backup_usage_cache.credit;
            let held = were_held
                || matches!(
                    gate.known_hold(account),
                    Some(UploadHold::OutOfCredit | UploadHold::MeteredNetwork)
                )
                || (try_credit && credit.refused_last(account));
            (held, held && gate.hold(account).is_none())
        })
        .await
        .unwrap_or_default();
        if may_upload {
            return;
        }
        were_held = held;
    }
}

/// Waits for the scheduler's next look. The end of a pause brings it forward:
/// an upload that waited for it goes on then, not up to five minutes later. So
/// do another network, and the time to try again after a refusal for lack of
/// credit.
async fn until_next_look(state: &Arc<EngramState>, every: std::time::Duration) {
    let next = tokio::time::Instant::now() + every;
    let pause = || {
        let state = Arc::clone(state);
        async move {
            tokio::task::spawn_blocking(move || {
                let (store, ks) = state.store.as_ref().zip(state.enrollment())?;
                store
                    .backup_pause(ks.account_id, backup_app::now_ms())
                    .ok()
                    .flatten()
            })
            .await
            .ok()
            .flatten()
        }
    };
    loop {
        let ends = pause().await.and_then(|pause| pause.until_at_ms);
        let ended = async {
            match ends {
                Some(at) => {
                    let left = at.saturating_sub(backup_app::now_ms());
                    tokio::time::sleep(std::time::Duration::from_millis(left)).await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = tokio::time::sleep_until(next) => return,
            () = ended => break,
            () = held_backups_may_upload(state) => break,
            () = state.backup_activity.pause_changed.notified() => {
                if pause().await.is_none() {
                    break;
                }
            }
        }
    }
    // The upload that the pause stopped may still be ending.
    while state.upload_must_step_aside().is_some() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

pub(crate) async fn scheduler_loop(state: Arc<EngramState>) {
    scheduler_loop_with_params(state, json!({})).await;
}

pub(crate) async fn scheduler_loop_with_params(
    state: Arc<EngramState>,
    scheduler_params: serde_json::Value,
) {
    const SAMPLE_EVERY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
    // Let macOS deliver its initial path before the first scheduling decision.
    #[cfg(target_os = "macos")]
    signals::start_network_cost_monitor();
    let mut last_ceremony_cleanup = tokio::time::Instant::now();
    loop {
        until_next_look(&state, SAMPLE_EVERY).await;
        state
            .reconcile_ceremony_vault_on_tick(
                &mut last_ceremony_cleanup,
                tokio::time::Instant::now(),
            )
            .await;
        let tick_state = Arc::clone(&state);
        let tick_params = scheduler_params.clone();
        let Ok(Some((inputs, due, staged_backlog, can_publish))) =
            tokio::task::spawn_blocking(move || {
                let state = tick_state;
                let scheduler_params = tick_params;
                // Refresh before deciding whether to tick, so a keystore
                // that has become unreadable reaches the health line instead
                // of freezing the last snapshot that still said enrolled.
                state.refresh_health_cache();
                // This sweep is independent of taking backups. In particular,
                // pausing or leaving the account must not change the restore
                // journal retention policy.
                state.sweep_restore_retention(unix_now_secs()).log();
                // `enrollment()` logs an unreadable keystore; the refresh
                // above has already put it on the health line.
                let (store, ks) = state.store.as_ref().zip(state.enrollment())?;
                if ks.cloud_purged {
                    // The account's backups were deleted. There is no cloud to
                    // upload to, to drain to or to check, except for whether
                    // that is still so.
                    state.look_for_a_gone_account();
                    return None;
                }
                // A pause holds backups back, but not the key change that a
                // removal still owes.
                state.finish_owed_key_change();
                // A pause must not cost what is uploaded already, either.
                state.extend_waiting_reservations(&scheduler_params);
                let now_ms = backup_app::now_ms();
                match backup_app::pause::scheduled_is_paused(&state, store, ks.account_id, now_ms) {
                    Ok(true) => {
                        log_pause(true);
                        return None;
                    }
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "no backup is made, because it could not be read whether backups are \
                            paused"
                        );
                        return None;
                    }
                    Ok(false) => log_pause(false),
                }
                // An unreadable capture time reads as "never captured", which
                // makes a capture due. That errs toward attempting a backup,
                // and the capture's own store writes then fail loudly.
                let last_full_unix =
                    match state
                        .store
                        .as_ref()
                        .map(|store| match current_key_epoch(&ks) {
                            // A backup that waits under a retired key is made again
                            // now, not a day after it was made for nothing.
                            Some(epoch) => store.latest_usable_full_capture_unix(epoch),
                            None => store.latest_full_capture_unix(),
                        }) {
                        Some(Ok(unix)) => unix,
                        Some(Err(error)) => {
                            tracing::warn!(
                                error = %error,
                                "could not read when the last full backup was made; a backup is \
                                treated as due"
                            );
                            0
                        }
                        None => 0,
                    };
                // A config that does not parse leaves metered uploads off,
                // the conservative default; the parse error is logged so the
                // operator's opt-in is not silently ignored.
                let metered_optin = state
                    .settings
                    .get()
                    .is_ok_and(|cfg| cfg.metered_upload_optin);
                // One sample for the scheduler inputs, the running uploads and
                // the status, so that they agree.
                let sample = state.signals.current();
                let flags = signals::to_scheduler_flags(
                    sample.power.value,
                    sample.network_cost.value,
                    metered_optin,
                );
                let inputs = engram_core::scheduler::SchedulerInputs {
                    now_ms,
                    on_ac: flags.on_ac,
                    network_metered: flags.network_metered,
                    metered_upload_optin: flags.metered_upload_optin,
                    last_full_capture_ms: last_full_unix.saturating_mul(1000),
                    last_any_capture_ms: last_full_unix.saturating_mul(1000),
                    event_trigger_pending: false,
                };
                let hour = state.settings.get().ok().and_then(|cfg| cfg.backup_hour);
                let due = backup_app::schedule::due(&inputs, hour);

                // Complete obsolete plans stay queued until the drain can
                // replace them, even when a recent head makes capture not due.
                let staged_backlog = staged_backlog_count(&state);
                // `cloud_configured` answers from the params and config alone;
                // building a target here only to drop it cost a client per tick.
                let can_publish = state.upload_gate().hold(ks.account_id).is_none()
                    && state.cloud_configured(&scheduler_params);
                Some((inputs, due, staged_backlog, can_publish))
            })
            .await
            .inspect_err(|error| {
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::error!(error = %error, "a look at the backup schedule stopped unexpectedly");
                }
            })
        else {
            continue;
        };
        // An unreadable backlog skips the drain this tick (nothing is known to
        // be waiting) but closes the capture gate below: the backpressure cap
        // exists to stop staging piling up, and an unknown count cannot show
        // that it is under the cap.
        let drained = if staged_backlog.is_some_and(|count| count > 0) && can_publish {
            drain_staged_backlog(Arc::clone(&state), scheduler_params.clone()).await
        } else {
            false
        };
        let backlog_state = Arc::clone(&state);
        let staged_backlog =
            tokio::task::spawn_blocking(move || self::staged_backlog(&backlog_state))
                .await
                .unwrap_or_else(|join| {
                    tracing::warn!(
                        error = %join,
                        "counting the backups that wait to upload stopped unexpectedly"
                    );
                    None
                });
        if staged_backlog.is_none() {
            tracing::warn!(
                "no backup is made until the backups that wait to upload can be counted"
            );
            if due && !drained {
                record_scheduler_skip(
                    &state,
                    "store_failed",
                    "The staged backup backlog could not be read.",
                )
                .await;
            }
        } else if let Some((n_waiting, true)) = staged_backlog {
            tracing::warn!(
                n_waiting,
                "no new backup is made until the waiting backups have uploaded"
            );
            if due && !drained {
                record_scheduler_skip(&state, "capture_halted", backlog_skip_reason(&inputs)).await;
            }
        } else if due && !drained {
            let preparing = Arc::clone(&state);
            let capture_inputs = inputs;
            let mut params = scheduler_params.clone();
            let capture = tokio::task::spawn_blocking(move || {
                prepare_scheduler_capture(&preparing, &capture_inputs, |upload| {
                    if !upload {
                        params["stageOnly"] = json!(true);
                    }
                    params
                })
            })
            .await;
            if let Ok(capture) = capture {
                capture_scheduler_tick_with_evaluation(Arc::clone(&state), capture).await;
            }
        }
        // Last in the tick, so publish and capture always go first: the check
        // holds the run guard while it reads, and a capture due on this tick
        // has already run.
        let network_allowed = matches!(
            engram_core::scheduler::upload_gate(&inputs),
            engram_core::scheduler::UploadGate::Upload
        );
        let verify_state = Arc::clone(&state);
        let verify_params = scheduler_params.clone();
        // Cloud reads use a blocking HTTP client, which must be created and
        // dropped off the async runtime.
        let verified = backup_thread::spawn(move || {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            if let Some(row) =
                verify_state.scheduled_verify_tick(&verify_params, now_unix, network_allowed)
            {
                log_scheduled_verify(&row);
            }
        })
        .await;
        if let Err(join) = verified {
            tracing::warn!(error = %join, "the daily check of a cloud backup stopped unexpectedly");
        }
    }
}

impl EngramState {
    pub(crate) fn capture_failure_gate_evaluation(&self) -> CaptureFailureGateEvaluation {
        self.capture_failure_gate
            .read()
            .map(|evaluation| *evaluation)
            .unwrap_or_default()
    }

    pub(crate) fn record_capture_failure_gate_evaluation(
        &self,
        halted: bool,
    ) -> CaptureFailureGateEvaluation {
        let evaluation = CaptureFailureGateEvaluation::evaluated(halted);
        if let Ok(mut cached) = self.capture_failure_gate.write() {
            *cached = evaluation;
        }
        evaluation
    }
}
