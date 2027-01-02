use crate::*;

/// Which kind of run holds the run guard. Every flow that reads or rewrites
/// staging, the restore journal, the keystore's epochs or the cloud account
/// takes the guard under one of these, and a refused caller is told which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunKind {
    Backup,
    Publish,
    Restore,
    GarbageCollection,
    /// Boot-time restore-journal recovery and staging sweeps. It holds the
    /// guard while the frame loop already answers health probes, so any run
    /// requested meanwhile is refused as busy instead of racing the recovery.
    BootRecovery,
    /// A cloud restorability check, scheduled or requested.
    Verify,
    /// Account lifecycle operations that rotate keys or delete cloud data
    /// (revoke, purge). A publish or capture running beside them would keep
    /// sealing under a retiring epoch or uploading into a purge sweep.
    Lifecycle,
}

impl RunKind {
    pub(crate) fn metric_code(self) -> u8 {
        match self {
            Self::Backup => 1,
            Self::Publish => 2,
            Self::Restore => 3,
            Self::GarbageCollection => 4,
            // 5 belonged to a rescue run that never shipped; it stays unused
            // so a code read from an older build is never renamed.
            Self::BootRecovery => 6,
            Self::Verify => 7,
            Self::Lifecycle => 8,
        }
    }

    /// Names a code read back from the health gauge. Reported on `backup.status`
    /// so an operator seeing a `busy` refusal learns WHICH run holds the guard
    /// rather than only that something does. An unknown code is reported as such
    /// instead of guessed: a wrong name is worse than an honest gap, because it
    /// sends a reader after the wrong subsystem.
    pub(crate) fn name_for_metric_code(code: u8) -> &'static str {
        match code {
            1 => "backup",
            2 => "publish",
            3 => "restore",
            4 => "garbage-collection",
            6 => "boot-recovery",
            7 => "verify",
            8 => "lifecycle",
            _ => "unknown",
        }
    }
}

/// One module-level guard covers every flow that can change the local or
/// remote restore surface, so scheduler work never interleaves with a
/// manual restore. It serializes engram runs by SLOT VALUE, never by a held
/// lock. The mutex is
/// locked only for microseconds inside acquire/set_kind/drop — holding the
/// MutexGuard across a minutes-long run (the original shape) turned every
/// other `.lock()` caller into a thread parked for the run's duration: the
/// 30s session tick blocked a tokio WORKER THREAD that way, and with upload
/// traffic churning task placement this stranded the frame loop — health
/// probes went unanswered and the supervisor tore the module down mid-run
/// (three production kills with the same ~100s signature: first tick ≤30s
/// in + three ~35s probe deadlines).
pub(crate) struct RunGuard {
    run_slot: Arc<std::sync::Mutex<RunSlot>>,
    active_run: Arc<std::sync::atomic::AtomicU8>,
}

/// How long something that a person asked for waits for this daemon's own account
/// work, which is a few requests to the cloud and the vault.
pub(crate) const ACCOUNT_WORK_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);

/// How long a person's request waits for an upload to step aside. The uploads
/// in flight may finish for half of that before they are cut off; the rest is
/// for what the stopped run still has to save.
const STEP_ASIDE_LIMIT: std::time::Duration =
    std::time::Duration::from_secs(if cfg!(test) { 10 } else { 60 });

#[derive(Default)]
pub(crate) struct RunSlot {
    pub(crate) run: Option<ActiveRun>,
    /// Requests that wait for an upload to step aside. Until they have had their
    /// turn, nothing else may take the slot: the scheduler would otherwise start
    /// its next backup in the moment between the two.
    waiting: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct ActiveRun {
    kind: RunKind,
    read_target: Option<([u8; 16], [u8; 16], u64)>,
    upload: Upload,
    /// A person waits for this run's answer, so its upload doesn't make way for
    /// another request. A pause still stops it.
    keeps_slot: bool,
    /// The schedule started this run, so its upload stops when the network
    /// becomes metered.
    scheduled: bool,
    /// Why the upload of this run stops, if it isn't for a request. Pausing is
    /// an event: a run that starts later doesn't have this set, so a backup that
    /// somebody starts during a pause uploads as usual.
    stopped_by: Option<UploadHold>,
}

/// Whether a run can give up the slot. Only an upload can: it continues later
/// where it stopped, while reading the modules would have to start over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Upload {
    /// Nothing is being uploaded.
    No,
    Sending,
    /// Somebody waits, backups were paused or the network became metered, at
    /// this time. The upload stops soon; the run ends a moment later.
    SteppingAside(std::time::Instant, UploadStopReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadStopReason {
    Paused,
    AccountChanged,
    Metered,
    WaitingRequest,
    Unknown,
}

/// A request's place in line for the slot.
struct InLine<'a> {
    run_slot: &'a std::sync::Mutex<RunSlot>,
    since: std::time::Instant,
    counted: bool,
}

impl InLine<'_> {
    /// Ask a running upload to step aside. `false` if there is nothing to wait
    /// for, because the run in the slot is neither one that will nor short
    /// account work.
    fn ask(&mut self) -> bool {
        let Ok(mut slot) = self.run_slot.lock() else {
            return false;
        };
        match slot.run.as_mut() {
            // It ended since the last look.
            None => {}
            Some(run) => match run.upload {
                Upload::Sending if run.keeps_slot => return false,
                Upload::Sending => {
                    run.upload = Upload::SteppingAside(
                        std::time::Instant::now(),
                        UploadStopReason::WaitingRequest,
                    );
                }
                Upload::SteppingAside(..) => {}
                Upload::No
                    if run.kind == RunKind::Lifecycle
                        && self.since.elapsed() < ACCOUNT_WORK_LIMIT => {}
                Upload::No => return false,
            },
        }
        if !self.counted {
            slot.waiting += 1;
            self.counted = true;
        }
        true
    }
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        if self.counted {
            if let Ok(mut slot) = self.run_slot.lock() {
                slot.waiting -= 1;
            }
        }
    }
}

/// Marks the part of a run that uploads. After it, the run can no longer be
/// asked to step aside, but a request that already asked keeps waiting for it.
pub(crate) struct Uploading<'a>(&'a std::sync::Mutex<RunSlot>);

impl Drop for Uploading<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.0.lock() {
            if let Some(run) = slot.run.as_mut() {
                if run.upload == Upload::Sending {
                    run.upload = Upload::No;
                }
            }
        }
    }
}

impl RunGuard {
    fn check(slot: Option<ActiveRun>) -> Result<(), (String, String)> {
        if let Some(holder) = slot {
            return Err((
                "busy".into(),
                format!(
                    "another engram run is already active: {}",
                    RunKind::name_for_metric_code(holder.kind.metric_code())
                ),
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn check_available(state: &EngramState) -> Result<(), (String, String)> {
        Self::check(state.run_slot.lock().unwrap().run)
    }

    /// Whether `acquire_over_upload` has a chance: the slot is free, or an
    /// upload holds it that will step aside.
    pub(crate) fn check_available_over_upload(state: &EngramState) -> Result<(), (String, String)> {
        let run = state
            .run_slot
            .lock()
            .map_err(|_| ("busy".into(), "run guard is poisoned".into()))?
            .run;
        Self::check(run.filter(|run| match run.upload {
            Upload::No => true,
            Upload::Sending => run.keeps_slot,
            Upload::SteppingAside(..) => false,
        }))
    }

    /// For a look at the slot before a person is asked: let this daemon's own
    /// account work end first, unless it takes long.
    pub(crate) fn wait_for_account_work(state: &EngramState) {
        let since = std::time::Instant::now();
        while since.elapsed() < ACCOUNT_WORK_LIMIT
            && state
                .run_slot
                .lock()
                .is_ok_and(|slot| slot.run.is_some_and(|run| run.kind == RunKind::Lifecycle))
        {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    pub(crate) fn acquire(state: &EngramState, kind: RunKind) -> Result<Self, (String, String)> {
        Self::acquire_checked(state, kind, false, Self::check)
    }

    /// Take the slot for a backup that somebody asked for. After a change of the
    /// account's computers, this daemon reads the account by itself and holds the
    /// slot for a moment. A person who starts a backup just then shouldn't be told
    /// that the computer is busy. Any other run refuses at once, and so does this
    /// one when the account work takes longer than `limit`.
    pub(crate) fn acquire_after_account_work(
        state: &EngramState,
        kind: RunKind,
        limit: std::time::Duration,
    ) -> Result<Self, (String, String)> {
        let deadline = std::time::Instant::now() + limit;
        loop {
            let mut account_work = false;
            let claimed = Self::acquire_checked(state, kind, false, |slot| {
                account_work = slot.is_some_and(|run| run.kind == RunKind::Lifecycle);
                Self::check(slot)
            });
            if claimed.is_ok() || !account_work || std::time::Instant::now() >= deadline {
                return claimed;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// Take the slot for something a person asked for. A running upload is asked
    /// to step aside, and this waits up to about a minute for it. It waits for
    /// short account work, too. Any other run refuses with `busy` at once.
    pub(crate) fn acquire_over_upload(
        state: &EngramState,
        kind: RunKind,
    ) -> Result<Self, (String, String)> {
        Self::over_upload(state, || {
            Self::acquire_checked(state, kind, true, Self::check)
        })
    }

    fn over_upload<E>(
        state: &EngramState,
        mut claim: impl FnMut() -> Result<Self, E>,
    ) -> Result<Self, E> {
        let deadline = std::time::Instant::now() + STEP_ASIDE_LIMIT;
        let mut line = InLine {
            run_slot: &state.run_slot,
            since: std::time::Instant::now(),
            counted: false,
        };
        loop {
            let refusal = match claim() {
                Ok(guard) => return Ok(guard),
                Err(refusal) => refusal,
            };
            if std::time::Instant::now() >= deadline || !line.ask() {
                return Err(refusal);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// Hold the slot for this daemon's own account work, and give it back shortly.
    #[cfg(test)]
    pub(crate) fn short_account_work(state: &EngramState) {
        let work = Self::acquire(state, RunKind::Lifecycle).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(work);
        });
    }

    /// Keep the slot for this run also while it uploads. Only a pause can stop
    /// the upload then.
    pub(crate) fn keep_slot(&self) {
        self.change(|run| run.keeps_slot = true);
    }

    /// The schedule started this run.
    pub(crate) fn nobody_asked(&self) {
        self.change(|run| run.scheduled = true);
    }

    fn change(&self, change: impl FnOnce(&mut ActiveRun)) {
        if let Ok(mut slot) = self.run_slot.lock() {
            if let Some(run) = slot.run.as_mut() {
                change(run);
            }
        }
    }

    pub(crate) fn acquire_for_deletion(
        state: &EngramState,
        account: [u8; 16],
        device: [u8; 16],
        ranks: &[(u64, [u8; 16])],
    ) -> Result<Self, crate::backup_app::request_keys::Refusal> {
        let mut in_use = None;
        Self::over_upload(state, || {
            Self::acquire_checked(state, RunKind::GarbageCollection, true, |slot| {
                if let Some((a, d, rank)) = slot.and_then(|run| run.read_target) {
                    if (a, d) == (account, device) && ranks.iter().any(|entry| entry.0 == rank) {
                        in_use = Some(rank);
                    }
                }
                Self::check(slot)
            })
        })
        .map_err(|error| match in_use {
            Some(generation) => crate::backup_app::request_keys::Refusal::with_detail(
                "restore_point_in_use",
                json!({"ranks":[{"generation": generation, "reason":"in_use"}]}),
            ),
            None => error.into(),
        })
    }

    fn acquire_checked(
        state: &EngramState,
        kind: RunKind,
        waited: bool,
        check: impl FnOnce(Option<ActiveRun>) -> Result<(), (String, String)>,
    ) -> Result<Self, (String, String)> {
        let guard = Self::claim(&state.run_slot, &state.active_run, kind, waited, check)?;
        #[cfg(test)]
        if let Ok(mut acquisitions) = state.run_acquisitions.lock() {
            acquisitions.push((kind, engram_core::low_priority::system_says_lowered()));
        }
        Ok(guard)
    }

    pub(crate) fn for_sync_cleanup(
        run_slot: &Arc<std::sync::Mutex<RunSlot>>,
        active_run: &Arc<std::sync::atomic::AtomicU8>,
    ) -> Result<Self, (String, String)> {
        Self::claim(
            run_slot,
            active_run,
            RunKind::GarbageCollection,
            false,
            Self::check,
        )
    }

    fn claim(
        run_slot: &Arc<std::sync::Mutex<RunSlot>>,
        active_run: &Arc<std::sync::atomic::AtomicU8>,
        kind: RunKind,
        waited: bool,
        check: impl FnOnce(Option<ActiveRun>) -> Result<(), (String, String)>,
    ) -> Result<Self, (String, String)> {
        let mut slot = run_slot
            .lock()
            .map_err(|_| ("busy".into(), "run guard is poisoned".into()))?;
        check(slot.run)?;
        if slot.waiting > 0 && !waited {
            return Err((
                "busy".into(),
                "another request is waiting for a stopped upload to end".into(),
            ));
        }
        slot.run = Some(ActiveRun {
            kind,
            read_target: None,
            upload: Upload::No,
            keeps_slot: false,
            scheduled: false,
            stopped_by: None,
        });
        active_run.store(kind.metric_code(), std::sync::atomic::Ordering::Release);
        Ok(Self {
            run_slot: Arc::clone(run_slot),
            active_run: Arc::clone(active_run),
        })
        // The slot value keeps the claim after the mutex is released.
    }
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        let mut ended = None;
        if let Ok(mut slot) = self.run_slot.lock() {
            ended = slot.run.take();
            self.active_run
                .store(0, std::sync::atomic::Ordering::Release);
        }
        // These runs can need gigabytes for page maps, journals and object
        // buffers, and the daemon then idles for hours. Every one of them ends
        // here, whether it succeeded or not, after its own data is dropped.
        if ended.is_some_and(|run| {
            matches!(
                run.kind,
                RunKind::Backup
                    | RunKind::Publish
                    | RunKind::Restore
                    | RunKind::Verify
                    | RunKind::BootRecovery
            )
        }) {
            #[cfg(test)]
            MEMORY_RELEASES.with(|count| count.set(count.get() + 1));
            engram_core::allocator::release_free_memory();
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static MEMORY_RELEASES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
pub(crate) struct SessionProgressHealth {
    pub(crate) renewal_errors: std::collections::BTreeSet<[u8; 16]>,
    /// Start of each session's consecutive compare-and-set retries.
    pub(crate) recovery_retries: std::collections::BTreeMap<[u8; 16], tokio::time::Instant>,
    pub(crate) replacement_readback_retries: std::collections::BTreeMap<
        [u8; 16],
        crate::session_runtime::container_replacement::pacing::ReadbackRetry,
    >,
    /// With the fault of this computer's proxy or clock, if that kept the upload from the cloud.
    pub(crate) upload_errors:
        std::collections::BTreeMap<[u8; 16], Option<crate::https::LocalFault>>,
    pub(crate) previous_lease_waits: std::collections::BTreeSet<[u8; 16]>,
    /// Sessions whose cloud copy a Worker that knows how has to replace first.
    pub(crate) waiting_for_worker: std::collections::BTreeSet<[u8; 16]>,
    /// Sessions whose cloud copy stays until there is credit and room for a more
    /// complete one.
    pub(crate) waiting_for_room: std::collections::BTreeMap<
        [u8; 16],
        crate::session_runtime::container_replacement::room::RoomWait,
    >,
    pub(crate) held_elsewhere: std::collections::BTreeSet<[u8; 16]>,
    pub(crate) verifying: std::collections::BTreeMap<[u8; 16], usize>,
    pub(crate) uploading: std::collections::BTreeMap<[u8; 16], usize>,
    pub(crate) skip_logged_at: std::collections::BTreeMap<[u8; 16], std::time::Instant>,
    pub(crate) recovery_logged_at: std::collections::BTreeMap<[u8; 16], std::time::Instant>,
    pub(crate) upload_failure_logged_at: std::collections::BTreeMap<[u8; 16], std::time::Instant>,
}

#[derive(Clone, Copy)]
pub(crate) enum SessionPhase {
    Verifying,
    Uploading,
}

impl SessionPhase {
    fn counts(
        self,
        progress: &mut SessionProgressHealth,
    ) -> &mut std::collections::BTreeMap<[u8; 16], usize> {
        match self {
            Self::Verifying => &mut progress.verifying,
            Self::Uploading => &mut progress.uploading,
        }
    }
}

pub(crate) struct SessionPhaseGuard<'a> {
    progress: &'a std::sync::Mutex<SessionProgressHealth>,
    session: [u8; 16],
    phase: SessionPhase,
}

impl Drop for SessionPhaseGuard<'_> {
    fn drop(&mut self) {
        let mut progress = self
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counts = self.phase.counts(&mut progress);
        if let Some(count) = counts.get_mut(&self.session) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.session);
            }
        }
    }
}

impl EngramState {
    pub(crate) fn track_session_phase(
        &self,
        session: [u8; 16],
        phase: SessionPhase,
    ) -> SessionPhaseGuard<'_> {
        let mut progress = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(phase, SessionPhase::Verifying) {
            progress.previous_lease_waits.remove(&session);
            progress.held_elsewhere.remove(&session);
        }
        *phase.counts(&mut progress).entry(session).or_default() += 1;
        SessionPhaseGuard {
            progress: &self.session_progress_health,
            session,
            phase,
        }
    }
}

pub(crate) struct EngramState {
    pub(crate) operator: operator_confirm::Connection,
    pub(crate) store_failure: Option<crate::startup::storage::StoreFailure>,
    pub(crate) store_path: Option<String>,
    pub(crate) store_check_damage: std::sync::atomic::AtomicBool,
    pub(crate) store_open_started_at: Option<tokio::time::Instant>,
    pub(crate) confirmed_restore: crate::restore_runtime::confirmed::Runtime,
    pub(crate) restore_preview: crate::restore_runtime::preview::Runtime,
    pub(crate) settings: Arc<settings::Current>,
    /// The scheduler's most recent power and network-cost sample, reported by
    /// `backup.status`. Shared so a status read never probes: the sample is
    /// taken once per scheduler tick, and a probe can block for its timeout.
    pub(crate) signals: Arc<SignalsSnapshot>,
    pub(crate) store: Option<engram_store::EngramStore>,
    pub(crate) keystore: Option<keystore::KeystoreFile>,
    pub(crate) connection_file_path: PathBuf,
    #[cfg(test)]
    pub(crate) repo_roots_override: std::sync::Mutex<Option<repos::RootReply>>,
    pub(crate) run_slot: Arc<std::sync::Mutex<RunSlot>>,
    pub(crate) active_run: Arc<std::sync::atomic::AtomicU8>,
    pub(crate) backup_jobs: backup_app::jobs::Jobs,
    pub(crate) backup_request_keys: backup_app::request_keys::RequestKeys,
    pub(crate) backup_setup: crate::backup_enable::SetupCoordinator,
    pub(crate) backup_join_incoming: crate::backup_join::IncomingCoordinator,
    pub(crate) membership: crate::enrollment::membership::Membership,
    pub(crate) fragment_deletions: crate::fragment_deletions::Runtime,
    pub(crate) key_change: crate::enrollment::key_change::KeyChange,
    pub(crate) account_removal: crate::enrollment::account_removal::AccountRemoval,
    pub(crate) key_refresh: crate::backup_enable::KeyRefresh,
    pub(crate) replacement: crate::enrollment::replace::Replacement,
    /// Pending runs left unresolved by the latest boot recovery pass.
    pub(crate) unrecovered_restore_runs: std::sync::atomic::AtomicUsize,
    /// Bounded diagnostic samples; the count above includes every unresolved run.
    pub(crate) restore_recovery_failures: std::sync::Mutex<Vec<(String, String)>>,
    pub(crate) restore_cleanup_pending:
        std::sync::Mutex<Vec<crate::restore_runtime::recovery::PendingRestoreCleanup>>,
    pub(crate) restore_recovery_ambiguities:
        std::sync::Mutex<Vec<crate::restore_runtime::recovery::RestoreRecoveryAmbiguity>>,
    #[cfg(test)]
    /// Each run that took the guard, and whether its thread had the lower priority.
    pub(crate) run_acquisitions: std::sync::Mutex<Vec<(RunKind, bool)>>,
    /// How many times `capture_environment_token` has run against this state.
    /// Deriving the token walks the fleet, so the count is the only thing that
    /// separates one derivation per capture attempt from two: both derivations
    /// return the same bytes, so no assertion on the VALUE can tell them apart.
    #[cfg(test)]
    pub(crate) capture_environment_derivations: std::sync::atomic::AtomicUsize,
    /// Stands in for the cloud in `backup.verify`, so a cloud-source check can
    /// run against (and be corrupted in) a copy of the objects without a Worker.
    #[cfg(test)]
    pub(crate) verify_cloud_override: std::sync::Mutex<Option<Arc<dyn CloudObjectReader>>>,
    pub(crate) health_cache: std::sync::RwLock<HealthSnapshot>,
    /// Waiting generations this process could not read during a scheduled upload.
    pub(crate) unreadable_waiting_backups: std::sync::Mutex<std::collections::BTreeSet<u64>>,
    pub(crate) backup_usage_cache: crate::backup_app::UsageCache,
    pub(crate) backup_activity: crate::backup_app::progress::BackupActivity,
    pub(crate) backup_browse_cache: crate::backup_app::BrowseCache,
    /// Monotonic process-start time. Tokio's clock keeps this instant
    /// controllable by paused-time tests without consulting wall time.
    pub(crate) process_started_at: tokio::time::Instant,
    /// Authoritative scheduler evaluation of the capture-failure gate. This is
    /// separate from HealthSnapshot so a just-computed verdict is visible before
    /// any later store-backed health refresh, while the probe still performs no I/O.
    pub(crate) capture_failure_gate: std::sync::RwLock<CaptureFailureGateEvaluation>,
    /// Consecutive stale-dedup-plan self-heal recaptures taken without an
    /// intervening successful publish, bounded by
    /// MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS. Past the bound backup.run stops
    /// recapturing and surfaces a loud degraded state instead of livelocking.
    /// Resets to zero on any successful publish. In-memory only: a restart
    /// re-derives the map from the published head, clearing the stale condition
    /// in every case except a published head that itself references dead cloud
    /// objects — and that deeper fault re-trips the bound within a few ticks of
    /// any restart, so it still surfaces rather than looping silently.
    pub(crate) consecutive_stale_dedup_self_heals: std::sync::atomic::AtomicU32,
    /// Whether the upload that failed last did so only because the cloud gave no
    /// verdict. Its code and text go to people and don't say it: the same code can
    /// stand for a refusal. Only the holder of the run guard writes and reads it.
    pub(crate) upload_outage: std::sync::atomic::AtomicBool,
    /// In-flight management ops (corr → method + start instant). Health
    /// reports the oldest entry's age so a wedged op-serving path (e.g.
    /// the 30-minute reqwest connect hang) is visible in `ck health`
    /// instead of being discovered by a waiting client. Microsecond
    /// lock discipline: insert/remove/scan only, never held across work.
    pub(crate) in_flight_ops:
        std::sync::Mutex<std::collections::HashMap<u64, (String, std::time::Instant)>>,
    /// Per-session upload lane (`session_lane_for`). It serializes the
    /// session's cloud-facing work: writer passes (the scheduler, door
    /// `session.cover`, cut coverage), lease drivers that acquire, recover,
    /// verify or release (operator `session.*` mutations, the door admit's
    /// slow acquire path, cut handoff and takeover), and takeover
    /// verification's import of cloud records. Holders keep it across network
    /// I/O, often for longer than a minute while a writer uploads.
    ///
    /// A door `session.admit` on an `Active` or `Uncertain` lease does not
    /// take it, and `session.offsets` never does. Admission is local work:
    /// the cut fence, the stream offset and the writable lease state are all
    /// checked inside the store transaction that appends
    /// (`append_session_door_record`). A writer pass that is mid-upload
    /// therefore never delays an admit. The writer cannot miss or repeat
    /// records appended under it, because it uploads and folds only through
    /// the WAL watermark it read at its barrier; later records get higher
    /// sequence numbers and go in the next pass.
    /// Entries are never removed. A lifecycle clear uses the registry to
    /// also fence first acquisitions that don't have a lease row yet.
    pub(crate) session_lane: Arc<crate::session_runtime::lane::SessionLanes>,
    /// Per-session handoff fence (`session_handoff_fence_for`). It keeps door
    /// admits and new trim requests out of a lease release's final window: from
    /// the handoff's last read of the local WAL end, which it compares with
    /// the cloud token's coverage, until its lease release has persisted
    /// `Handoff`. On a first handoff attempt the lease is still `Active`
    /// during that window, so the store's transaction check alone would
    /// accept an admit that the released head never covers. (A retried
    /// handoff already starts in `Handoff` or `Ambiguous`, which the store
    /// refuses.) Idle release uses the same fence after checking its settled
    /// writer state. A door admit holds it only for local checks and append.
    /// See `session_handoff_in_store` for how long a handoff can hold it.
    pub(crate) session_handoff_fence:
        std::sync::Mutex<std::collections::HashMap<[u8; 16], Arc<std::sync::Mutex<()>>>>,
    pub(crate) session_progress_health: std::sync::Mutex<SessionProgressHealth>,
    /// Session verification jobs the writer scheduler started and the renewal
    /// lane's carried-over cloud target.
    pub(crate) session_background: crate::session_runtime::background::SessionBackground,
    pub(crate) session_door_stale_head: std::sync::Mutex<Option<[u8; 32]>>,
    pub(crate) hub_cuts: hub_cut_jobs::Runtime,
    pub(crate) archive_tickets: crate::archive::tickets::Tickets,
    pub(crate) session_routes:
        std::sync::Mutex<std::collections::HashMap<u16, session_door::Binding>>,
    pub(crate) management_routes:
        std::sync::Mutex<std::collections::HashMap<u16, session_offsets_watch::Binding>>,
    pub(crate) request_budget: crate::request_budget::RequestBudget,
    pub(crate) offsets_watches: session_offsets_watch::Watches,
    pub(crate) session_door_metrics: session_door::metrics::Metrics,
    /// The last computed readable repo listing, keyed by newest generation
    /// identity. Status reuses the cached rows while the generation is
    /// unchanged instead of reopening the manifest root and index pieces on
    /// every call.
    pub(crate) repo_listing_cache: std::sync::Mutex<Option<RepoListingCache>>,
    /// The values `backup.status` shows from the latest and the published
    /// generation's staging journals.
    pub(crate) journal_summaries: JournalSummaries,
    /// Counts repo listing recomputations from the manifest and pieces.
    /// Test-only: two status calls on one generation must not increment the
    /// counter a second time, while a new generation must.
    #[cfg(test)]
    pub(crate) repo_piece_decode_count: std::sync::atomic::AtomicUsize,
    /// Why the daemon refused this module's readiness declaration, as
    /// `code: message`, or `None` when it has not. While set, the daemon
    /// refuses every route.open to engram as warming, so health reports
    /// degraded and names it.
    pub(crate) readiness_refusal: std::sync::RwLock<Option<String>>,
    /// A startup failure to create the module's catalog must not stop service,
    /// but it means new store data is not discoverable by fleet capture.
    pub(crate) catalog_write_error: Option<String>,
    pub(crate) retired_cache_warnings: std::sync::OnceLock<Vec<String>>,
}

#[cfg(test)]
impl Default for EngramState {
    fn default() -> Self {
        Self {
            operator: Default::default(),
            confirmed_restore: Default::default(),
            restore_preview: Default::default(),
            settings: Arc::new(settings::Current::for_test(config::EngramConfig::default())),
            signals: Default::default(),
            store: None,
            keystore: None,
            connection_file_path: PathBuf::new(),
            repo_roots_override: Default::default(),
            run_slot: Default::default(),
            active_run: Default::default(),
            backup_jobs: Default::default(),
            backup_request_keys: Default::default(),
            unrecovered_restore_runs: Default::default(),
            restore_recovery_failures: Default::default(),
            restore_cleanup_pending: Default::default(),
            restore_recovery_ambiguities: Default::default(),
            run_acquisitions: std::sync::Mutex::new(Vec::new()),
            capture_environment_derivations: std::sync::atomic::AtomicUsize::new(0),
            verify_cloud_override: Default::default(),
            health_cache: std::sync::RwLock::new(HealthSnapshot::default()),
            backup_usage_cache: Default::default(),
            backup_activity: Default::default(),
            backup_browse_cache: Default::default(),
            process_started_at: tokio::time::Instant::now(),
            backup_setup: Default::default(),
            backup_join_incoming: Default::default(),
            membership: Default::default(),
            key_change: Default::default(),
            account_removal: Default::default(),
            key_refresh: Default::default(),
            replacement: Default::default(),
            capture_failure_gate: std::sync::RwLock::new(
                CaptureFailureGateEvaluation::NotEvaluated,
            ),
            consecutive_stale_dedup_self_heals: std::sync::atomic::AtomicU32::new(0),
            unreadable_waiting_backups: Default::default(),
            upload_outage: Default::default(),
            in_flight_ops: std::sync::Mutex::new(std::collections::HashMap::new()),
            session_lane: Default::default(),
            session_handoff_fence: Default::default(),
            session_progress_health: Default::default(),
            session_background: Default::default(),
            fragment_deletions: Default::default(),
            session_door_stale_head: Default::default(),
            hub_cuts: Default::default(),
            archive_tickets: Default::default(),
            session_routes: Default::default(),
            management_routes: Default::default(),
            request_budget: Default::default(),
            offsets_watches: Default::default(),
            session_door_metrics: Default::default(),
            repo_listing_cache: Default::default(),
            journal_summaries: Default::default(),
            repo_piece_decode_count: std::sync::atomic::AtomicUsize::new(0),
            readiness_refusal: Default::default(),
            store_failure: None,
            store_path: None,
            store_check_damage: Default::default(),
            store_open_started_at: None,
            catalog_write_error: None,
            retired_cache_warnings: Default::default(),
        }
    }
}

pub(crate) fn store_error(error: engram_store::EngramStoreError) -> (String, String) {
    if matches!(&error, engram_store::EngramStoreError::Conflict(c) if c.reason == engram_store::SESSION_HISTORY_CHANGED)
    {
        return (
            engram_store::SESSION_HISTORY_CHANGED.into(),
            "the live session history changed".into(),
        );
    }
    ("store_error".into(), format!("{error:?}"))
}

/// Retry a multi-call session pass without ever retaining a database snapshot
/// across cloud I/O. History changes are not writer or verification failures.
pub(crate) fn with_session_history<T>(
    store: &engram_store::EngramStore,
    session: [u8; 16],
    pass: impl Fn(&engram_store::EngramStore) -> Result<T, (String, String)>,
) -> Result<T, (String, String)> {
    for _ in 0..2 {
        let scoped = store.session_history_scope(session).map_err(store_error)?;
        let result = pass(&scoped);
        // Some callers carry a string-only transport error. Recheck the
        // scope so a store refusal through that transport still restarts.
        match scoped
            .session_history_generation(session)
            .map_err(store_error)
        {
            Err((code, _)) if code == engram_store::SESSION_HISTORY_CHANGED => continue,
            Err(error) => return Err(error),
            Ok(_) => return result,
        }
    }
    Err((
        engram_store::SESSION_HISTORY_CHANGED.into(),
        "the live session history changed".into(),
    ))
}

/// A keystore file that exists but cannot be loaded. The detail says that the
/// device is not being treated as unenrolled, because that is the reading a
/// caller would otherwise reach for.
pub(crate) fn keystore_unreadable(error: keystore::KeystoreError) -> (String, String) {
    (
        "keystore_unreadable".into(),
        format!(
            "the keystore exists but cannot be read ({error:?}); this device is not \
             treated as unenrolled"
        ),
    )
}

/// The reply for a failed enrollment load. A failure of the state file is
/// `keystore_unreadable`; a failure of the vault's keys keeps its own code
/// (`keys_unavailable`, `keystore_vault_conflict` or `keys_missing`), because
/// each needs a different response and none of them means the file is bad.
pub(crate) fn enrollment_load_failure(error: keystore::KeystoreError) -> (String, String) {
    keystore::vault_failure(&error).unwrap_or_else(|| keystore_unreadable(error))
}

/// Whether a later load can succeed without anyone deciding what the keys
/// are. A vault that starts late, a locked one, and a file that can't be read
/// right now all pass; keys that are gone or disagree with this enrollment
/// don't.
pub(crate) fn keys_can_load_later(error: &keystore::KeystoreError) -> bool {
    use keystore::KeystoreError::{KeysMissing, KeysUnreadable, Malformed, VaultConflict};
    !matches!(
        error,
        KeysMissing | KeysUnreadable(_) | Malformed | VaultConflict(_)
    )
}

impl EngramState {
    /// From here on, the run in the slot uploads. If backups were paused while
    /// it still read the data, its upload waits for the end of the pause.
    pub(crate) fn begin_upload(&self) -> Uploading<'_> {
        let pause_is_over = self.upload_is_paused() && !self.pause_is_on();
        if let Ok(mut slot) = self.run_slot.lock() {
            if let Some(run) = slot.run.as_mut() {
                if run.upload == Upload::No {
                    // Read under the lock: somebody can pause since the look above.
                    let paused = run.stopped_by == Some(UploadHold::Paused) && !pause_is_over;
                    let left = run.stopped_by == Some(UploadHold::AccountChanged);
                    run.stopped_by = if left {
                        Some(UploadHold::AccountChanged)
                    } else {
                        paused.then_some(UploadHold::Paused)
                    };
                    run.upload = if left {
                        Upload::SteppingAside(
                            std::time::Instant::now(),
                            UploadStopReason::AccountChanged,
                        )
                    } else if paused {
                        Upload::SteppingAside(std::time::Instant::now(), UploadStopReason::Paused)
                    } else {
                        Upload::Sending
                    };
                }
            }
        }
        Uploading(&self.run_slot)
    }

    /// Backups were just paused: the upload of the run in the slot steps aside,
    /// now or as soon as it would begin.
    pub(crate) fn pause_running_upload(&self) {
        self.stop_running_upload(UploadHold::Paused, UploadStopReason::Paused);
    }

    pub(crate) fn stop_upload_for_account_change(&self) {
        self.stop_running_upload(UploadHold::AccountChanged, UploadStopReason::AccountChanged);
    }

    fn stop_running_upload(&self, hold: UploadHold, reason: UploadStopReason) {
        if let Ok(mut slot) = self.run_slot.lock() {
            if let Some(run) = slot.run.as_mut() {
                if run.stopped_by != Some(UploadHold::AccountChanged) {
                    run.stopped_by = Some(hold);
                }
                if run.upload == Upload::Sending {
                    run.upload = Upload::SteppingAside(std::time::Instant::now(), reason);
                }
            }
        }
    }

    /// Whether backups were paused while the run in the slot was working.
    pub(crate) fn upload_is_paused(&self) -> bool {
        self.upload_stopped_by() == Some(UploadHold::Paused)
    }

    /// Why the upload of the run in the slot stopped, if it isn't for a request.
    pub(crate) fn upload_stopped_by(&self) -> Option<UploadHold> {
        self.run_slot.lock().ok()?.run?.stopped_by
    }

    /// Once the gate asked the upload to stop, a later pause must not change
    /// which event actually caused it to stop.
    pub(crate) fn upload_stop_reason(&self) -> UploadStopReason {
        match self.run_slot.lock().ok().and_then(|slot| slot.run) {
            Some(ActiveRun {
                upload: Upload::SteppingAside(_, reason),
                ..
            }) => reason,
            _ => UploadStopReason::Unknown,
        }
    }

    fn pause_is_on(&self) -> bool {
        self.store
            .as_ref()
            .zip(self.enrollment())
            .is_some_and(|(store, ks)| {
                let now = backup_app::now_ms();
                matches!(store.backup_pause(ks.account_id, now), Ok(Some(_)))
            })
    }

    /// Since when the running upload has been asked to stop, by a person's
    /// request that waits for it, by a pause or, if the schedule started it, by
    /// a network that became metered. An upload asks this again and again, and
    /// that is what finds the metered network.
    pub(crate) fn upload_must_step_aside(&self) -> Option<std::time::Instant> {
        let run = self.run_slot.lock().ok()?.run?;
        match run.upload {
            Upload::SteppingAside(since, _) => return Some(since),
            Upload::Sending if run.scheduled => {}
            Upload::No | Upload::Sending => return None,
        }
        // Not under the lock: the look at the network can take two seconds.
        if !self.upload_gate().metered_now() {
            return None;
        }
        let mut slot = self.run_slot.lock().ok()?;
        let run = slot.run.as_mut()?;
        if run.upload == Upload::Sending && run.scheduled {
            run.stopped_by = Some(UploadHold::MeteredNetwork);
            run.upload = Upload::SteppingAside(
                crate::upload_gate::metered_since(),
                UploadStopReason::Metered,
            );
        }
        match run.upload {
            Upload::SteppingAside(since, _) => Some(since),
            Upload::No | Upload::Sending => None,
        }
    }

    /// Called by a restore, export or verify while it holds the run slot, once
    /// it knows the generation it is about to read.
    pub(crate) fn note_generation_read(&self, account: [u8; 16], device: [u8; 16], rank: u64) {
        if let Some(run) = self.run_slot.lock().unwrap().run.as_mut() {
            if matches!(run.kind, RunKind::Restore | RunKind::Verify) {
                run.read_target = Some((account, device, rank));
            }
        }
    }

    pub(crate) fn reporting_enrollment(
        &self,
        include_keys: bool,
    ) -> Result<Option<keystore::ReportedEnrollment>, String> {
        let mut enrollment = self.keystore.as_ref().map_or(Ok(None), |kf| {
            kf.reporting_enrollment(include_keys)
                .map_err(|error| enrollment_load_failure(error).1)
        })?;
        if let Some(enrollment) = &mut enrollment {
            enrollment.state.cloud_purged = self.account_is_gone(&enrollment.state);
            if let Some(ks) = &mut enrollment.keys {
                ks.cloud_purged = enrollment.state.cloud_purged;
            }
        }
        Ok(enrollment)
    }

    pub(crate) async fn retry_vault(self: Arc<Self>) {
        let Some(kf) = self.keystore.as_ref() else {
            return;
        };
        loop {
            kf.wait_for_key_retry().await;
            let state = Arc::clone(&self);
            let kf = kf.clone();
            if let Err(error) = tokio::task::spawn_blocking(move || {
                if kf.retry_keys() {
                    state.refresh_health_cache();
                }
            })
            .await
            {
                tracing::error!(
                    error = %error,
                    "asking the vault for the backup keys stopped unexpectedly"
                );
                return;
            }
        }
    }

    /// The enrollment on disk with its keys. If its account is gone, it reads as
    /// purged, whoever deleted the account: nothing here can use its cloud side
    /// any more. Only the file says whether this computer did it.
    ///
    /// `Ok(None)` means this device
    /// holds no enrollment; `Err` means a keystore file exists and cannot be
    /// read (loosened permissions, malformed body, I/O failure), or its keys
    /// cannot be had from the vault (see `enrollment_load_failure`). These must
    /// never be merged with "not enrolled": that reading stops backups while
    /// every surface says the device was simply never set up, and lets an
    /// enrollment ceremony write over keys that still exist.
    pub(crate) fn enrollment_checked(
        &self,
    ) -> Result<Option<keystore::Keystore>, (String, String)> {
        let Some(kf) = self.keystore.as_ref() else {
            return Ok(None);
        };
        // Read per call rather than cached: ceremonies, syncs and rotations
        // rewrite this file, and a cached copy would serve a superseded
        // control head or key epoch.
        let mut enrollment = kf.load().map_err(enrollment_load_failure)?;
        if let Some(ks) = &mut enrollment {
            ks.cloud_purged |= ks.cloud_account
                && self.membership.account_is_gone(ks.device_pseudonym)
                || self
                    .membership
                    .account_changed((ks.account_id, ks.keyset_id, ks.device_pseudonym))
                    .is_some();
        }
        Ok(enrollment)
    }

    /// `enrollment_checked` for callers whose only response to "no usable
    /// enrollment" is to skip their work (the session lanes and their tests).
    /// An unreadable keystore is logged here, and health and `backup.status`
    /// report it by name from their own read, so skipping cannot hide it.
    pub(crate) fn enrollment(&self) -> Option<keystore::Keystore> {
        match self.enrollment_checked() {
            Ok(enrollment) => enrollment,
            Err((code, detail)) => {
                // Many paths ask for the setup, some of them every few seconds.
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        code = %code,
                        detail = %detail,
                        "the backup setup or its keys could not be read"
                    );
                }
                None
            }
        }
    }
}

#[cfg(test)]
#[path = "state/tests.rs"]
mod tests;
