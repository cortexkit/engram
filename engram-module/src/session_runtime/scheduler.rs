use super::background::{self, RecoveryAttempt, RECOVERY_WIDTH};
use super::lane::{DoorVerification, SessionLane};
use crate::*;

pub(crate) const SESSION_WRITER_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const IDLE_LAPSE_INTERVAL_MS: u64 = 60_000;

#[cfg(test)]
type AfterRecoveryDriverLoad = Box<dyn FnOnce(&EngramState)>;

#[cfg(test)]
thread_local! {
    pub(super) static AFTER_RECOVERY_DRIVER_LOAD: std::cell::RefCell<Option<AfterRecoveryDriverLoad>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
thread_local! {
    /// How far ahead the computer's clock is wrong for the code on this thread.
    static WALL_CLOCK_AHEAD_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn session_wall_now() -> std::time::Duration {
    let now = std::time::SystemTime::now();
    #[cfg(test)]
    let now = now + std::time::Duration::from_millis(WALL_CLOCK_AHEAD_MS.get());
    now.duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

pub(crate) fn session_wall_now_ms() -> u64 {
    session_wall_now().as_millis() as u64
}

pub(super) fn session_recovery_now_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = cloud::SESSION_TEST_NOW_MS.get() {
        return now;
    }
    session_wall_now_ms()
}

/// The time of `session_wait_now_ms`, with what both clocks said at the last
/// look.
struct WaitClock {
    now: std::time::Duration,
    wall: std::time::Duration,
    monotonic: std::time::Instant,
}

impl WaitClock {
    /// Go on by the time that has passed since the last look, by the clock that
    /// says more.
    fn read(
        &mut self,
        wall: std::time::Duration,
        monotonic: std::time::Instant,
    ) -> std::time::Duration {
        let passed = monotonic
            .saturating_duration_since(self.monotonic)
            .max(wall.saturating_sub(self.wall));
        *self = Self {
            now: self.now.saturating_add(passed),
            wall,
            monotonic,
        };
        self.now
    }
}

// A test sets the clock for its own thread, and must not end the waits of
// others.
#[cfg(test)]
thread_local! {
    static WAIT_CLOCK: std::sync::Mutex<Option<WaitClock>> = const { std::sync::Mutex::new(None) };
}
#[cfg(not(test))]
static WAIT_CLOCK: std::sync::Mutex<Option<WaitClock>> = std::sync::Mutex::new(None);

/// The clock for the waits that only this process knows: when to ask again for
/// a session, look again for room, and the like. A wait ends as soon as one of
/// the computer's two clocks says so. The one that shows the time can be put
/// back, and a wait of a second that began while it was a day ahead would then
/// last a day. On macOS and Linux the other one stands still while the computer
/// sleeps, and a wait of minutes would only go on after waking. The times of
/// this clock are good for nothing but comparing them with each other. A time
/// that is saved has to come from `session_recovery_now_ms`.
pub(crate) fn session_wait_now_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = cloud::SESSION_TEST_NOW_MS.get() {
        return now;
    }
    let read = |clock: &std::sync::Mutex<Option<WaitClock>>| {
        let mut clock = clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (wall, monotonic) = (session_wall_now(), std::time::Instant::now());
        clock
            .get_or_insert(WaitClock {
                now: wall,
                wall,
                monotonic,
            })
            .read(wall, monotonic)
    };
    #[cfg(test)]
    let now = WAIT_CLOCK.with(read);
    #[cfg(not(test))]
    let now = read(&WAIT_CLOCK);
    now.as_millis() as u64
}

#[derive(Default)]
pub(crate) struct SessionWriterScheduler {
    pub(crate) target: Option<cloud::CloudTarget>,
    pub(crate) deferrals: std::collections::HashMap<[u8; 16], Option<session::WriterDeferral>>,
    /// When to try a session again, by `session_wait_now_ms`.
    pub(crate) retry_after: std::collections::HashMap<[u8; 16], u64>,
    hub_retry_delay_ms: std::collections::HashMap<[u8; 16], u64>,
    /// Hub sessions whose bind this tick skipped because another holder had
    /// the session's upload lane. Only these may keep an already-due hub
    /// retry asking for a prompt wake; rebuilt on every tick.
    hub_bind_blocked: std::collections::HashSet<[u8; 16]>,
    /// Conversations with records from here that another device holds: when to
    /// ask for them again by `session_wait_now_ms`, and the delay that led to
    /// that time.
    foreign_binds: std::collections::HashMap<[u8; 16], (u64, u64)>,
    binding_repair_after: Option<[u8; 16]>,
    /// By `session_wait_now_ms`.
    binding_repair_rescan_at: Option<u64>,
    binding_repair_settled: std::collections::HashSet<([u8; 16], [u8; 16])>,
    /// When to look again at another computer's wipe that couldn't be dealt
    /// with yet, by `session_wait_now_ms`.
    wipe_recheck_at: Option<u64>,
    released_containers: super::container_removal::ReleasedContainers,
    old_containers: super::old_container::Comparisons,
    old_container_deletions: super::old_container::DeletionPasses,
    replacement_poll_at: std::collections::HashMap<[u8; 16], (u64, ReplacementWake)>,
    discard_scan_done: bool,
    discard_scan_after: Option<([u8; 16], String)>,
    idle_lapse_after: Option<(u64, [u8; 16])>,
    idle_lapse_next_ms: u64,
    idle_lapse_selected: Option<(u64, [u8; 16])>,
    #[cfg(test)]
    pub(crate) before_verification: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    pub(crate) before_uploads: Option<Box<dyn FnOnce() + Send>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplacementWake {
    Start([u8; 16]),
    Discard,
    Confirm,
    Retry,
    ReadBack,
    Poll,
}

#[derive(Default)]
struct ReplacementChecks {
    reconcile: Vec<([u8; 16], ReplacementWake)>,
    progress: Vec<([u8; 16], ReplacementWake)>,
}

impl ReplacementChecks {
    fn is_empty(&self) -> bool {
        self.reconcile.is_empty() && self.progress.is_empty()
    }
}

struct BindingRepairBatch {
    pending: Vec<engram_store::hub_cuts::HandedOffBindingCandidate>,
    after: Option<[u8; 16]>,
    rescan_at: Option<u64>,
}

impl BindingRepairBatch {
    fn advance(&self, scheduler: &mut SessionWriterScheduler) {
        scheduler.binding_repair_after = self.after;
        scheduler.binding_repair_rescan_at = self.rescan_at;
    }
}

/// The enrollment and target a renewal mint refusal is recorded against. A
/// refusal recorded for one identity is not retried until this changes.
fn renewal_identity(base_url: &str, ks: &keystore::Keystore) -> [u8; 32] {
    let mut identity = blake3::Hasher::new();
    identity.update(base_url.as_bytes());
    identity.update(&ks.account_id);
    identity.update(&ks.device_pseudonym);
    identity.update(&ks.control_head);
    identity.update(&ks.account_generation.to_le_bytes());
    *identity.finalize().as_bytes()
}

/// Whether the Worker would refuse the same renewal mint again, so renewal
/// should wait until the enrollment or the target changes. A reply that is no
/// verdict, such as a timeout or a busy server, only describes that moment. If
/// another computer changed the account, reading its history again repairs the
/// refusal. Any other 4xx, `device_not_enrolled`
/// among them, is about the credentials themselves. Transport losses are not
/// refusals at all.
fn renewal_mint_refusal_is_final(error: &cloud::CloudError) -> bool {
    matches!(error, cloud::CloudError::Rejected(400..=499, _)) && !error.is_outage()
}

fn needs_lease_recovery(store: &engram_store::EngramStore, row: &engram_store::LeaseRow) -> bool {
    use engram_store::{LeaseLossCause, LeaseState};
    matches!(
        row.state,
        LeaseState::Active
            | LeaseState::Uncertain
            | LeaseState::TakeoverVerify
            | LeaseState::AcquireAmbiguous
    ) || (row.state == LeaseState::Inactive
        && idle_released(store, row).unwrap_or(false)
        && store
            .session_discard_upload_pending(row.session_ref)
            .unwrap_or(false))
        || (row.state == LeaseState::LocalOnly
            && match store.lease_loss_cause(row.session_ref) {
                Ok(Some(LeaseLossCause::Expired)) => {
                    has_records_to_upload(store, row.session_ref)
                        || store
                            .session_discard_upload_pending(row.session_ref)
                            .unwrap_or(false)
                }
                _ => false,
            })
}

pub(super) fn refresh_renewal_deadlines<'a>(
    store: &engram_store::EngramStore,
    rows: impl IntoIterator<Item = &'a engram_store::LeaseRow>,
    deadline: u64,
) -> Result<(), engram_store::EngramStoreError> {
    use engram_store::LeaseState;
    for row in rows {
        if !matches!(
            row.state,
            LeaseState::Active | LeaseState::Uncertain | LeaseState::TakeoverVerify
        ) || row.renewal_deadline_unix_ms == Some(deadline)
        {
            continue;
        }
        let mut renewed = row.clone();
        renewed.renewal_deadline_unix_ms = Some(deadline);
        store.compare_lease_state(row, &renewed)?;
    }
    Ok(())
}

fn door_verification_applies(
    job: DoorVerification,
    store: &engram_store::EngramStore,
    row: &engram_store::LeaseRow,
) -> bool {
    match job {
        DoorVerification::IdleWake | DoorVerification::Restart | DoorVerification::Takeover => {
            needs_lease_recovery(store, row)
        }
        DoorVerification::ForeignHolder => {
            store.lease_loss_cause(row.session_ref).ok().flatten()
                == Some(engram_store::LeaseLossCause::ForeignHolder)
        }
    }
}

/// The local authority an attempt was scheduled for. The verifier reads cloud
/// authority and history afresh; a changed local binding goes back to recovery.
#[derive(PartialEq, Eq)]
pub(crate) struct VerificationPlan {
    state: engram_store::LeaseState,
    term: Option<u64>,
    acquire_id: Option<[u8; 16]>,
    cut_fence: Option<([u8; 16], bool)>,
    door_job: Option<DoorVerification>,
}

impl VerificationPlan {
    fn read(
        store: &engram_store::EngramStore,
        row: &engram_store::LeaseRow,
        door_job: Option<DoorVerification>,
    ) -> Option<Self> {
        if door_job != Some(DoorVerification::ForeignHolder)
            && (row.state != engram_store::LeaseState::TakeoverVerify || row.acquire_id.is_some())
        {
            return None;
        }
        Some(Self {
            state: row.state,
            term: row.classification_term,
            acquire_id: row.acquire_id,
            cut_fence: store.session_cut_fence(row.session_ref).ok()?,
            door_job,
        })
    }
}

impl SessionWriterScheduler {
    fn select_idle_lapse(
        &mut self,
        store: &engram_store::EngramStore,
        can_upload: impl FnOnce() -> bool,
    ) {
        self.idle_lapse_selected = None;
        let now = session_wait_now_ms();
        if now < self.idle_lapse_next_ms {
            return;
        }
        self.idle_lapse_next_ms = now.saturating_add(IDLE_LAPSE_INTERVAL_MS);
        let quiet_before =
            session_wall_now_ms().saturating_sub(session::writer::FOLD_IDLE.as_millis() as u64);
        let Ok(next) = store.next_idle_lapsed_session(quiet_before, self.idle_lapse_after) else {
            return;
        };
        if let Some(candidate) = next {
            if can_upload() {
                self.idle_lapse_after = next;
                self.idle_lapse_selected = Some(candidate);
            }
        } else {
            self.idle_lapse_after = None;
        }
    }

    /// A deletion that isn't on its way to the cloud yet clears its records
    /// here at once, but the cloud may still need them. So first queue every
    /// one that was left out, and only then go on clearing.
    pub(crate) fn continue_discards(&mut self, store: &engram_store::EngramStore) {
        self.requeue_startup_discards(store);
        if self.discard_scan_done {
            prune_session_discards(store);
        }
    }

    fn requeue_startup_discards(&mut self, store: &engram_store::EngramStore) {
        if self.discard_scan_done {
            return;
        }
        match store.requeue_unqueued_session_discards(
            self.discard_scan_after
                .as_ref()
                .map(|(id, stream)| (*id, stream.as_str())),
        ) {
            Ok(after) => {
                self.discard_scan_done = after.is_none();
                self.discard_scan_after = after;
            }
            Err(error) => {
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(%error, "could not recover unqueued cloud discards");
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn without_idle_lapse_recovery() -> Self {
        Self {
            idle_lapse_next_ms: u64::MAX,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(crate) fn age_binding_repair_rescan(&mut self, elapsed: std::time::Duration) {
        self.binding_repair_rescan_at = self
            .binding_repair_rescan_at
            .map(|due| due.saturating_sub(elapsed.as_millis() as u64));
    }

    #[cfg(test)]
    pub(crate) fn set_hub_retry_delay(&mut self, session: [u8; 16], delay_ms: u64) {
        self.hub_retry_delay_ms.insert(session, delay_ms);
    }

    fn pending_binding_repairs(
        &mut self,
        store: &engram_store::EngramStore,
    ) -> Option<BindingRepairBatch> {
        // A handoff latch can outlive its cloud binding. Scan a bounded batch
        // and advance past settled latches without obtaining a Worker token.
        const BATCH: u32 = 4;
        const RESCAN_MS: u64 = 5 * 60 * 1_000;
        let now = session_wait_now_ms();
        if self.binding_repair_rescan_at.is_some_and(|due| now < due) {
            return None;
        }
        let mut pending = store
            .handed_off_binding_candidates(self.binding_repair_after, BATCH)
            .ok()?;
        let (after, rescan_at) = if pending.len() < BATCH as usize {
            (None, Some(now.saturating_add(RESCAN_MS)))
        } else {
            (pending.last().map(|candidate| candidate.session_ref), None)
        };
        pending.retain(|candidate| {
            !self
                .binding_repair_settled
                .contains(&(candidate.session_ref, candidate.cut_id))
        });
        let batch = BindingRepairBatch {
            pending,
            after,
            rescan_at,
        };
        if batch.pending.is_empty() {
            batch.advance(self);
            None
        } else {
            // Leave this batch due until the caller can authenticate.
            Some(batch)
        }
    }

    /// Another device holds this conversation. Its history is checked once now,
    /// and the end of that check wakes the scheduler. Without a deadline of its
    /// own the next request would follow at once, for as long as the other
    /// device holds the conversation.
    fn pause_foreign_bind(&mut self, session: [u8; 16]) {
        let delay = self
            .foreign_binds
            .get(&session)
            .map_or(30_000, |(_, delay)| (delay * 2).min(300_000));
        self.foreign_binds.insert(
            session,
            (session_wait_now_ms().saturating_add(delay), delay),
        );
    }

    /// A session with records from here could not be bound. One that waits for
    /// the computer it moved from asks again soon, and less often from then on.
    fn pause_bind(&mut self, session: [u8; 16], waiting_for_source: bool) {
        let delay = if waiting_for_source {
            let delay = self.hub_retry_delay_ms.entry(session).or_default();
            *delay = (*delay * 2).clamp(1_000, 60_000);
            *delay
        } else {
            self.hub_retry_delay_ms.remove(&session);
            30_000
        };
        self.retry_after
            .insert(session, session_wait_now_ms().saturating_add(delay));
    }

    fn record_deferral(&mut self, row: &engram_store::LeaseRow) -> Option<session::WriterDeferral> {
        let reason = session::WriterDeferral::for_row(row);
        if self.deferrals.insert(row.session_ref, reason) != Some(reason) {
            log_writer_deferral(row.session_ref, reason);
        }
        reason
    }

    pub(crate) fn next_retry_at(&self) -> Option<tokio::time::Instant> {
        let now = session_wait_now_ms();
        // An already-due hub retry asks for a prompt wake only while a busy
        // lane held its bind back. A tick that stopped before binding (no
        // network for a token, an unfinished wipe, a failed control sync)
        // waits for the regular tick instead of retrying every second.
        self.hub_bind_blocked
            .iter()
            .filter(|session| self.hub_retry_delay_ms.contains_key(*session))
            .filter_map(|session| self.retry_after.get(session))
            .chain(
                self.retry_after
                    .values()
                    .chain(self.foreign_binds.values().map(|(deadline, _)| deadline))
                    .filter(|deadline| **deadline > now),
            )
            .copied()
            .chain(self.old_containers.next_due(now))
            .chain(self.old_container_deletions.next_due(now))
            .min()
            .map(|deadline| {
                tokio::time::Instant::now()
                    + std::time::Duration::from_millis(
                        // A busy upload lane can postpone an already-due retry.
                        deadline.saturating_sub(now).max(1_000),
                    )
            })
    }
}

pub(crate) async fn session_scheduler_loop(state: Arc<EngramState>) {
    let renewal_state = Arc::clone(&state);
    let mut refused_identity = None;
    let renewal =
        session::renewal::run(move || renewal_state.session_scheduler_tick(&mut refused_identity));
    // Renewal owns its timer and blocking job. The writer cadence is only a
    // backstop for uploads/recovery and cannot hold the lease timer asleep.
    tokio::join!(renewal, session_writer_scheduler_loop(state));
}

pub(crate) async fn session_writer_scheduler_loop(state: Arc<EngramState>) {
    let mut ticker = tokio::time::interval(SESSION_WRITER_INTERVAL);
    // A tick can run long. Catching up on the ticks it missed would only
    // repeat the same scan back to back.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let scheduler = Arc::new(std::sync::Mutex::new(SessionWriterScheduler::default()));
    let mut enrollment = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::subscribe_enrollment_changes);
    let mut retry_at = None;
    loop {
        tokio::select! {
            _ = ticker.tick() => {},
            _ = SESSION_WRITER_WAKE.notified() => {},
            _ = async {
                if let Some(enrollment) = &mut enrollment { let _ = enrollment.changed().await; }
                else { std::future::pending::<()>().await; }
            } => {},
            _ = async {
                if let Some(deadline) = retry_at {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {},
        }
        {
            let writer_state = Arc::clone(&state);
            let scheduler = Arc::clone(&scheduler);
            retry_at = tokio::task::spawn_blocking(move || {
                let mut scheduler = scheduler.lock().unwrap_or_else(|error| {
                    log_recovered_lock("session_scheduler");
                    scheduler.clear_poison();
                    error.into_inner()
                });
                if let Some(store) = writer_state.store.as_ref() {
                    scheduler.continue_discards(store);
                }
                let target = writer_state.cloud_target(&json!({}))?;
                let target = match &scheduler.target {
                    Some(cached)
                        if cached.base_url == target.base_url && cached.jwt == target.jwt =>
                    {
                        cached.clone()
                    }
                    _ => {
                        scheduler.target = Some(target.clone());
                        target
                    }
                };
                // Verification jobs outlive this tick, so the next one is not
                // held by a long history walk.
                writer_state.session_writer_scheduler_tick_detached(&target, &mut scheduler);
                scheduler.next_retry_at()
            })
            .await
            .ok()
            .flatten();
        }
    }
}

/// Log what holds back a session's uploads, once each time that changes. A
/// session whose lease is not active is normal: nothing writes to it.
fn log_writer_deferral(session: [u8; 16], reason: Option<session::WriterDeferral>) {
    let session = hex16(&session);
    match reason {
        None => tracing::debug!(session = %session, "nothing holds back a session's uploads"),
        Some(session::WriterDeferral::LeaseNotActive(state)) => tracing::debug!(
            session = %session,
            state = state.as_str(),
            "a session has no active lease, so it uploads nothing"
        ),
        Some(session::WriterDeferral::PublicationBlocked(state)) => tracing::warn!(
            session = %session,
            state = state.as_str(),
            "a session cannot upload"
        ),
    }
}

fn log_local_session_bind_failure(code: &str, detail: &str) {
    // Every pass of the scheduler tries these sessions again.
    static LIMIT: LogLimit = LogLimit::new();
    if LIMIT.allow() {
        tracing::warn!(
            code,
            detail,
            "sessions kept only on this computer could not be uploaded yet"
        );
    }
}

fn prune_session_discards(store: &engram_store::EngramStore) {
    let pending = match store.pending_session_discard_prunes() {
        Ok(pending) => pending,
        Err(error) => {
            // Checked on every pass of the session scheduler.
            static LIMIT: LogLimit = LogLimit::new();
            if LIMIT.allow() {
                tracing::warn!(
                    error = %error,
                    "could not read which discarded sessions to clean up"
                );
            }
            return;
        }
    };
    for (session, stream) in pending {
        match store.prune_session_discard_batch(session, &stream) {
            Ok(true) => SESSION_WRITER_WAKE.notify_one(),
            Ok(false) => {}
            Err(error) => {
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        session = %hex16(&session),
                        error = %error,
                        "could not clean up a discarded session"
                    );
                }
            }
        }
    }
}

impl EngramState {
    pub(crate) fn lock_session_door_stale_head(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<[u8; 32]>> {
        self.session_door_stale_head
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn resync_session_door_control_head(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
    ) -> Option<Result<[u8; 32], (String, String)>> {
        let head = (*self.lock_session_door_stale_head())?;
        // The scheduler can still have a cached token for the old head even
        // after the door's fresh mint was refused. Bypass that cache and sync
        // now. Keep the request visible while syncing so other doors retry
        // without minting again. An enrollment change may make it obsolete.
        let result = self
            .keystore
            .as_ref()
            .filter(|_| ks.control_head == head)
            .map(|kf| sync_chain_settling(target, ks, kf));
        let mut pending = self.lock_session_door_stale_head();
        if *pending == Some(head) {
            *pending = None;
        }
        result
    }

    /// Sync the persisted control head to the cloud's current head after the Worker
    /// refused a renewal mint at the old one, and return the synced
    /// enrollment. Only a `device_not_enrolled` refusal of the sync keeps its
    /// own identity; any other failure reads as a transport problem, so the
    /// renewal lane retries instead of recording a refusal.
    fn resync_renewal_keystore(
        &self,
        target: &cloud::CloudTarget,
    ) -> Result<keystore::Keystore, cloud::CloudError> {
        let unavailable = cloud::CloudError::Http;
        let kf = self
            .keystore
            .as_ref()
            .ok_or_else(|| unavailable("no keystore file to record a renewal sync in".into()))?;
        // The keystore on disk, not the tick's copy: another thread may have
        // synced since the tick loaded it.
        let current = kf
            .load()
            .ok()
            .flatten()
            .ok_or_else(|| unavailable("keystore unreadable before the renewal sync".into()))?;
        if let Err(failure) = sync_chain_settling_with_cause(target, &current, kf) {
            if let Some(error) = failure
                .cloud
                .filter(|error| error.is_device_not_enrolled_refusal())
            {
                return Err(*error);
            }
            let (code, detail) = failure.reason;
            return Err(unavailable(format!(
                "the sync after a stale-head renewal mint refusal failed [{code}]: {detail}"
            )));
        }
        kf.load()
            .ok()
            .flatten()
            .ok_or_else(|| unavailable("keystore unreadable after the renewal sync".into()))
    }

    pub(crate) fn session_has_nonzero_floor(
        store: &engram_store::EngramStore,
        session: [u8; 16],
    ) -> Result<bool, engram_store::EngramStoreError> {
        for stream in store.session_stream_offsets(session)?.keys() {
            if store
                .session_stream_read_floor(session, stream)?
                .is_some_and(|(floor, _)| floor > 0)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn session_scheduler_tick(
        &self,
        refused_identity: &mut Option<[u8; 32]>,
    ) -> session::renewal::Outcome {
        self.session_renewal_tick_with_target(refused_identity, || self.cloud_target(&json!({})))
    }

    #[cfg(test)]
    pub(crate) fn session_scheduler_tick_with_target(
        &self,
        target: impl FnOnce() -> Option<cloud::CloudTarget>,
    ) {
        self.session_renewal_tick_with_target(&mut None, target);
    }

    pub(crate) fn session_renewal_tick_with_target(
        &self,
        refused_identity: &mut Option<[u8; 32]>,
        target: impl FnOnce() -> Option<cloud::CloudTarget>,
    ) -> session::renewal::Outcome {
        use session::renewal::Outcome;
        let Some(store) = self.store.as_ref() else {
            return Outcome::Idle;
        };
        // A writer can wait on cloud reads before sending any lease-extending
        // mutation. Observe its activity without waiting for the per-session upload lock.
        let uploading = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .uploading
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        let now = session_wall_now_ms();
        if uploading.is_empty() {
            match store.session_renewal_maybe_busy(now, session::device_lease::BUSY_WINDOW_MS) {
                Ok(false) => return Outcome::Idle,
                Err(_) => return Outcome::RetrySetup,
                Ok(true) => {}
            }
        }
        let rows = match store.session_renewable_leases() {
            Ok(rows) => rows,
            Err(_) => return Outcome::RetrySetup,
        };
        if !rows.iter().any(|row| {
            matches!(
                row.state,
                engram_store::LeaseState::Active
                    | engram_store::LeaseState::Uncertain
                    | engram_store::LeaseState::TakeoverVerify
            ) && (uploading.contains(&row.session_ref)
                || session::device_lease::busy(
                    store
                        .session_wal_watermark(row.session_ref)
                        .unwrap_or(u64::MAX)
                        .saturating_sub(row.ack_through_seq),
                    store.session_written_at_v3(row.session_ref).ok().flatten(),
                    now,
                )
                || session_trim_pending(store, row.session_ref).unwrap_or(true)
                || store
                    .session_discard_upload_pending(row.session_ref)
                    .unwrap_or(true))
        }) {
            return Outcome::Idle;
        }
        // Do not acquire RunGuard here: a long backup must not postpone
        // renewal past the device grant's deadline.
        let Some(target) = target() else {
            return Outcome::RetrySetup;
        };
        self.drive_session_scheduler_tick(store, rows, &target, refused_identity)
    }

    pub(crate) fn drive_session_scheduler_tick(
        &self,
        store: &engram_store::EngramStore,
        mut rows: Vec<engram_store::LeaseRow>,
        target: &cloud::CloudTarget,
        refused_identity: &mut Option<[u8; 32]>,
    ) -> session::renewal::Outcome {
        use engram_store::LeaseState;
        use session::renewal::Outcome;
        let Some(ks) = self.enrollment() else {
            return Outcome::RetrySetup;
        };
        if ks.cloud_purged {
            return Outcome::Idle;
        }
        // An inherited row can still say Active after its previous process
        // has stopped. Only restart recovery may reconcile that row. In
        // particular, a failed renewal must not demote it while recovery is
        // reading cloud authority before persisting its bind intent.
        let runtime = session::device_lease::runtime(target, ks.account_id, ks.device_pseudonym);
        let Some(term) = runtime.lock().expect("device lease").last_granted_term() else {
            return Outcome::Idle;
        };
        rows.retain(|row| {
            row.classification_term == Some(term)
                && matches!(store.session_has_old_container(row.session_ref), Ok(false))
        });
        if rows.is_empty() {
            return Outcome::Idle;
        }
        // A definite mint refusal cannot be repaired by sending the same
        // credentials again. Reconsider only after enrollment or target changes.
        if *refused_identity == Some(renewal_identity(&target.base_url, &ks)) {
            return Outcome::Refused;
        }
        // Mint a device token using this machine's enrolled signing key, then
        // extend only its existing leases. Replaying all control records and
        // checking every protected object could exceed the lease's lifetime.
        let worker_tokens = self.session_background.worker_tokens(&target.base_url);
        let built = target.session_renewal_target(&ks, Arc::clone(&worker_tokens));
        // Another computer may have appended to the account history since this
        // one last synced, and the Worker mints only at its current head. Sync
        // once, as the writer and the door do, and mint again at the synced head.
        let (ks, built) = match built {
            Err(error) if error.is_stale_head_mint_refusal() => {
                let sync_target = target
                    .clone()
                    .with_renewal_worker_tokens(Arc::clone(&worker_tokens));
                match self.resync_renewal_keystore(&sync_target) {
                    Ok(synced) => {
                        let built = target.session_renewal_target(&synced, worker_tokens);
                        (synced, built)
                    }
                    Err(error) => (ks, Err(error)),
                }
            }
            built => (ks, built),
        };
        let renewal_target = match built {
            Ok(renewal) => renewal,
            Err(cloud::CloudError::SteppedAside)
                if self
                    .membership
                    .left_backup_as(ks.account_id, ks.device_pseudonym) =>
            {
                return Outcome::Idle;
            }
            Err(error) => {
                // Without a connection, this is tried again every few seconds.
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = ?error,
                        "the leases of the sessions cannot be extended, because the cloud \
                        cannot be used"
                    );
                }
                for row in &rows {
                    if matches!(
                        row.state,
                        engram_store::LeaseState::Active
                            | engram_store::LeaseState::Uncertain
                            | engram_store::LeaseState::TakeoverVerify
                    ) {
                        self.log_session_renewal_skip(
                            row.session_ref,
                            &format!("renewal target unavailable: {error:?}"),
                        );
                    }
                }
                if renewal_mint_refusal_is_final(&error) {
                    *refused_identity = Some(renewal_identity(&target.base_url, &ks));
                    return Outcome::Refused;
                }
                return Outcome::RetrySetup;
            }
        };
        *refused_identity = None;
        let target = &renewal_target;
        {
            let runtime = match target.session_runtime(ks.account_id) {
                Ok(runtime) => runtime,
                Err(_) => return Outcome::RetrySetup,
            };
            let renewal = {
                let mut lease = runtime.lock().expect("device lease");
                // Minting may have raced a new grant. Snapshot coverage before
                // renew() can clear expired bindings, and never apply the
                // result to rows from a different term.
                let Some(granted_term) = lease.last_granted_term() else {
                    return Outcome::Idle;
                };
                rows.retain(|row| {
                    row.classification_term == Some(granted_term)
                        && matches!(store.session_has_old_container(row.session_ref), Ok(false))
                });
                if rows.is_empty() {
                    return Outcome::Idle;
                }
                lease.renew(target, ks.account_id).map(|remaining| {
                    // Persist the shortened expiry against the grant's clock
                    // sample rather than applying a second margin here.
                    let deadline = lease
                        .renewal_deadline_unix_ms()
                        .expect("renewed lease deadline");
                    // The device lease is shared, but only current-term bindings
                    // are covered. A persisted row can outlive its local binding.
                    let covered = rows
                        .iter()
                        .filter(|row| {
                            row.classification_term
                                .is_some_and(|term| lease.has_live_binding(row.session_ref, term))
                        })
                        .collect::<Vec<_>>();
                    (remaining, deadline, covered)
                })
            };
            let (remaining, deadline, covered) = match renewal {
                Ok(renewal) => renewal,
                Err(cloud::CloudError::SteppedAside)
                    if self
                        .membership
                        .left_backup_as(ks.account_id, ks.device_pseudonym) =>
                {
                    return Outcome::Idle;
                }
                Err(_) => {
                    // A failed renewal alone does not prove expiry or takeover.
                    // Read the native container authority before changing the
                    // local lease mirror, so pending WAL can recover on a later
                    // writer tick without waiting for another participant admit.
                    use session::lease_driver::LeaseTransport;
                    for row in &rows {
                        if !matches!(row.state, LeaseState::Active | LeaseState::Uncertain) {
                            continue;
                        }
                        if !matches!(store.session_has_old_container(row.session_ref), Ok(false)) {
                            continue;
                        }
                        let mut transport = session::lease_driver::CloudLeaseTransport {
                            target: target.clone(),
                            account_id: ks.account_id,
                            session_ref: row.session_ref,
                            holder: ks.device_pseudonym,
                        };
                        if let Ok(read) = transport.signed_read(row.session_ref) {
                            if (!read.unexpired || read.holder != ks.device_pseudonym)
                                && matches!(
                                    store.record_cut_lease_loss(
                                        row,
                                        read.term,
                                        read.token_hash,
                                        read.unexpired && read.holder != ks.device_pseudonym,
                                    ),
                                    Ok(true)
                                )
                            {
                                self.session_background
                                    .verification
                                    .cancel_waiting(row.session_ref);
                            }
                        }
                    }
                    return Outcome::RetrySetup;
                }
            };
            let renewed: Vec<[u8; 16]> = covered.iter().map(|row| row.session_ref).collect();
            if refresh_renewal_deadlines(store, covered, deadline).is_err() {
                return Outcome::RetrySetup;
            }
            // A renewal that reaches the cloud ends any earlier renewal failure
            // for the sessions it covers. Without this, one dropped connection
            // kept health degraded until each session went idle.
            self.clear_session_renewal_errors(&renewed);
            let after = runtime.lock().expect("device lease").next_renewal();
            Outcome::Scheduled { remaining, after }
        }
    }

    pub(crate) fn session_lane_for(&self, session_ref: [u8; 16]) -> Arc<SessionLane> {
        super::lane::for_session(&self.session_lane, session_ref)
    }

    /// Whether a parked session should be checked again. A check can fail for a
    /// reason that is gone later: an older program didn't accept the records of
    /// a removed computer. So the writer loop repeats it once after every start
    /// and once whenever the account's history has grown.
    pub(crate) fn parked_check_due(
        &self,
        ks: &keystore::Keystore,
        row: &engram_store::LeaseRow,
    ) -> bool {
        row.state == engram_store::LeaseState::Parked
            && self.session_lane_for(row.session_ref).parked_under() != Some(ks.control_head)
    }

    pub(crate) fn session_verification_pending(&self, session_ref: [u8; 16]) -> bool {
        let lane = self
            .session_lane
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session_ref)
            .cloned();
        lane.is_some_and(|lane| lane.verification_pending())
    }

    /// Serialize the local lifecycle transaction with cloud work on sessions.
    /// Take lanes in the same order as a multi-container cut seal.
    pub(crate) fn with_session_clear<T>(
        &self,
        store: &engram_store::EngramStore,
        clear: impl FnOnce() -> Result<T, engram_store::EngramStoreError>,
    ) -> Result<T, (String, String)> {
        for row in store.lease_states().map_err(store_error)? {
            self.session_lane_for(row.session_ref);
        }
        let registry = || {
            self.session_lane.lock().unwrap_or_else(|error| {
                self.session_lane.clear_poison();
                error.into_inner()
            })
        };
        for _ in 0..16 {
            // A first acquire already holds its lane before its lease row
            // exists, so a snapshot of only persisted rows would miss it.
            let mut lanes: Vec<_> = registry()
                .iter()
                .map(|(session, lane)| (*session, Arc::clone(lane)))
                .collect();
            lanes.sort_unstable_by_key(|(session, _)| *session);
            let guards: Vec<_> = lanes
                .iter()
                .map(|(_, lane)| {
                    lane.lock().unwrap_or_else(|error| {
                        lane.clear_poison();
                        error.into_inner()
                    })
                })
                .collect();
            // Registry entries never disappear. Check for newly registered
            // lanes and exclude registration until the transaction commits.
            let registered = registry();
            if registered.len() == lanes.len() {
                let result = clear().map_err(store_error)?;
                self.session_background.cloud_history().clear();
                self.session_background.verification.clear_waiting();
                self.session_background.uploads.clear_waiting();
                self.session_background.journals.clear_waiting();
                for guard in &guards {
                    guard.clear_queued_verification();
                }
                return Ok(result);
            }
        }
        Err((
            "unavailable".into(),
            "session lanes changed while preparing the local clear; retry the operation".into(),
        ))
    }

    /// The session's handoff fence; see the `session_handoff_fence` field for
    /// the window it protects. Lock order: a caller that also holds the
    /// session's upload lane takes that lane first.
    pub(crate) fn session_handoff_fence_for(
        &self,
        session_ref: [u8; 16],
    ) -> Arc<std::sync::Mutex<()>> {
        let mut fences = self.session_handoff_fence.lock().unwrap_or_else(|error| {
            log_recovered_lock("session_handoff_registry");
            self.session_handoff_fence.clear_poison();
            error.into_inner()
        });
        Arc::clone(fences.entry(session_ref).or_default())
    }

    /// Called with the upload lane and handoff fence held. An unchanged WAL
    /// for the fold idle window proves quiet even across restarts; a fold timer
    /// alone cannot, because busy streams also fold on size and barriers.
    pub(crate) fn idle_session_release_candidate(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<(engram_store::LeaseRow, u64)>, String> {
        let store = self.store.as_ref().ok_or("session store unavailable")?;
        let scoped = store
            .session_history_scope(session_ref)
            .map_err(|error| error.to_string())?;
        self.idle_session_release_candidate_at(session_ref, &scoped)
    }

    fn idle_session_release_candidate_at(
        &self,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<Option<(engram_store::LeaseRow, u64)>, String> {
        use engram_store::LeaseState;
        let row = store
            .get_lease_state(session_ref)
            .map_err(|e| e.to_string())?
            .ok_or("session lease missing")?;
        let term = row.classification_term.unwrap_or(0);
        let end = store
            .session_wal_watermark(session_ref)
            .map_err(|e| e.to_string())?;
        // A busy scheduler may reach this session long after its tick began.
        // Stamp quiet time only after the fence excludes later admissions.
        let now = session_wall_now_ms();
        let _journal = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
        let mut journal = read_fold_journal(store, session_ref)?;
        if journal.idle_release_term == Some(term)
            && matches!(
                row.state,
                LeaseState::Inactive | LeaseState::Handoff | LeaseState::Ambiguous
            )
        {
            return Ok(Some((row, end)));
        }
        if row.state != LeaseState::Active {
            return Ok(None);
        }
        if store
            .deferred_receiver_replacement(session_ref)
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Ok(None);
        }
        // The scheduled pass owns the pending work, including any final fold.
        // Idle release must not retry it ahead of the writer backoff.
        if journal.writer_retry.is_some() {
            return Ok(None);
        }
        if journal.idle_observation.as_ref().is_none_or(|observation| {
            observation.term != term
                || observation.last_seq != end
                || now < observation.since_unix_ms
        }) {
            journal.idle_observation = Some(IdleSessionObservation {
                term,
                last_seq: end,
                since_unix_ms: now,
            });
            journal.idle_release_term = None;
            journal.idle_release_retry = None;
            write_fold_journal(store, session_ref, &journal)?;
            return Ok(None);
        }
        let quiet_ms = session::writer::FOLD_IDLE.as_millis() as u64;
        if now.saturating_sub(journal.idle_observation.as_ref().unwrap().since_unix_ms) < quiet_ms
            || row.pub_ok != engram_store::LeasePubOk::Ok
            || row.acquire_id.is_some()
            || journal.history_unrepairable.is_some()
            || !journal.publications.is_empty()
            || !journal.expiries.is_empty()
            || journal.confirmed_last_seq != end
            || store
                .durable_watermark(session_ref)
                .map_err(|e| e.to_string())?
                != Some(end)
            || store
                .writer_uploaded_through(session_ref)
                .map_err(|e| e.to_string())?
                != Some(end)
            || store
                .pending_writer_fold_plan(session_ref)
                .map_err(|e| e.to_string())?
                .is_some()
            || store
                .pending_tail_claim(session_ref)
                .map_err(|e| e.to_string())?
                .is_some()
            || !store
                .completed_tail_uploads(session_ref)
                .map_err(|e| e.to_string())?
                .is_empty()
            || store
                .compaction_cursor(session_ref)
                .map_err(|e| e.to_string())?
                .is_some()
            || store
                .session_cut_fence(session_ref)
                .map_err(|e| e.to_string())?
                .is_some()
            || !store
                .session_reserving_cuts(session_ref)
                .map_err(|e| e.to_string())?
                .is_empty()
        {
            return Ok(None);
        }
        for stream in store
            .session_stream_offsets(session_ref)
            .map_err(|e| e.to_string())?
            .keys()
        {
            let trim = store
                .session_trim_status(session_ref, stream)
                .map_err(|e| e.to_string())?;
            if trim.requested_floor != trim.committed_floor {
                return Ok(None);
            }
        }
        Ok(Some((row, end)))
    }

    pub(crate) fn restart_session_idle_observation(
        &self,
        session_ref: [u8; 16],
    ) -> Result<(), String> {
        let store = self.store.as_ref().ok_or("session store unavailable")?;
        let fence = self.session_handoff_fence_for(session_ref);
        let _fence = fence.lock().map_err(|e| e.to_string())?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(|e| e.to_string())?
            .ok_or("session lease missing")?;
        let end = store
            .session_wal_watermark(session_ref)
            .map_err(|e| e.to_string())?;
        let _journal = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
        let mut journal = read_fold_journal(store, session_ref)?;
        journal.idle_observation = Some(IdleSessionObservation {
            term: row.classification_term.unwrap_or(0),
            last_seq: end,
            since_unix_ms: session_wall_now_ms(),
        });
        write_fold_journal(store, session_ref, &journal)
    }

    /// The chat already sat quiet before its lease lapsed. Carry that time
    /// into this term only while the same WAL end and local activity are visible.
    fn carry_idle_lapse_observation(
        &self,
        store: &engram_store::EngramStore,
        row: &engram_store::LeaseRow,
        since: u64,
    ) -> Result<(), String> {
        let session = row.session_ref;
        let fence = self.session_handoff_fence_for(session);
        let _fence = fence.lock().map_err(|error| error.to_string())?;
        if store
            .get_lease_state(session)
            .map_err(|error| error.to_string())?
            .as_ref()
            != Some(row)
            || store
                .session_last_write_ms(session)
                .map_err(|error| error.to_string())?
                != since
        {
            return Ok(());
        }
        let end = store
            .session_wal_watermark(session)
            .map_err(|error| error.to_string())?;
        let _journal = FOLD_RECOVERY_LANE
            .lock()
            .map_err(|error| error.to_string())?;
        let mut journal = read_fold_journal(store, session)?;
        journal.idle_observation = Some(IdleSessionObservation {
            term: row.classification_term.unwrap_or(0),
            last_seq: end,
            since_unix_ms: since,
        });
        write_fold_journal(store, session, &journal)
    }

    /// Called with the upload lane held. Cloud preflight and the demanded
    /// final fold do not hold the global lease lane or the admission fence.
    #[cfg(test)]
    pub(crate) fn release_idle_session(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
    ) -> Result<IdleSessionRelease, String> {
        let store = self.store.as_ref().ok_or("session store unavailable")?;
        self.release_idle_session_in_store(target, ks, session_ref, store)
    }

    fn release_idle_session_in_store(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<IdleSessionRelease, String> {
        crate::state::with_session_history(store, session_ref, |store| {
            self.release_idle_session_at(target, ks, session_ref, store)
                .map_err(|error| ("idle_release_failed".into(), error))
        })
        .or_else(|(code, detail)| {
            if code == engram_store::SESSION_HISTORY_CHANGED {
                Ok(IdleSessionRelease::Deferred)
            } else {
                Err(detail)
            }
        })
    }

    fn release_idle_session_at(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<IdleSessionRelease, String> {
        use engram_store::LeaseState;
        let fence = self.session_handoff_fence_for(session_ref);
        let candidate = {
            let _fence = fence.lock().map_err(|e| e.to_string())?;
            self.idle_session_release_candidate_at(session_ref, store)?
        };
        let Some((row, end)) = candidate else {
            return Ok(IdleSessionRelease::NotReady);
        };
        let term = row.classification_term.unwrap_or(0);
        let mut remove = false;
        if row.state == LeaseState::Active {
            let preflight = (|| -> Result<(bool, bool, bool), String> {
                let status = target
                    .session_status(ks.account_id, session_ref)
                    .map_err(|e| format!("{e:?}"))?;
                let covered = read_session_coverage(store, target, ks, session_ref)? == end;
                let held = status["term"].as_u64() == Some(term)
                    && status["holder"].as_str().and_then(hex_to_16) == Some(ks.device_pseudonym)
                    && status["unexpired"] == true;
                // `term` is this device's own term, so comparing it with the
                // row's holder term is meaningful once the holder is this
                // device. The row can still be bound at a term from an
                // earlier daemon process, which this process cannot release;
                // persisting Handoff for it would only fail the release.
                let releasable = target
                    .session_runtime(ks.account_id)
                    .map_err(|e| format!("{e:?}"))?
                    .lock()
                    .map_err(|e| e.to_string())?
                    .can_release(session_ref, term);
                let ready = held && covered && releasable;
                let folded = status["lastCasWasFold"] == true;
                // Ask an unknown Worker only for a container that can go, and
                // before anything local depends on the answer.
                let removable = ready
                    && folded
                    && store
                        .container_removable(session_ref, LeaseState::Active, term)
                        .map_err(|e| e.to_string())?
                    && session::device_lease::removal::supported(target, ks.account_id)
                        .map_err(|e| format!("{e:?}"))?;
                Ok((ready, folded, removable))
            })();
            match preflight {
                Ok((true, true, removable)) => remove = removable,
                Ok((true, false, _)) => {
                    // The last fold is an upload like any other. Without it the
                    // lease isn't given back early, but it ends by itself.
                    if self.upload_gate().hold(ks.account_id).is_some() {
                        self.session_background
                            .release_needs_upload()
                            .insert(session_ref);
                        return Ok(IdleSessionRelease::Deferred);
                    }
                    // A byte-free head may never trigger an ordinary fold.
                    // Demand the same final fold as handoff, then let a later
                    // scheduler tick confirm its publication and settlement.
                    if let Err((code, detail)) =
                        self.drive_session_writer_in_store(target, ks, session_ref, true, store)
                    {
                        if session_uploads_wait(&code) {
                            return Ok(IdleSessionRelease::Deferred);
                        }
                        self.restart_session_idle_observation(session_ref)?;
                        return Err(format!("idle final fold: {code}: {detail}"));
                    }
                    return Ok(IdleSessionRelease::Deferred);
                }
                Ok((false, _, _)) => {
                    self.restart_session_idle_observation(session_ref)?;
                    return Ok(IdleSessionRelease::Deferred);
                }
                Err(reason) => {
                    self.restart_session_idle_observation(session_ref)?;
                    return Err(reason);
                }
            }
        }
        let _fence = fence.lock().map_err(|e| e.to_string())?;
        let _lease = session_door::VERIFY_LEASE_LANE
            .lock()
            .map_err(|e| e.to_string())?;
        // Admission and renewal could change local state during preflight.
        // Recheck every local guard and the term before persisting Handoff.
        let Some((current, current_end)) =
            self.idle_session_release_candidate_at(session_ref, store)?
        else {
            return Ok(IdleSessionRelease::NotReady);
        };
        if current.classification_term != row.classification_term || current_end != end {
            return Ok(IdleSessionRelease::NotReady);
        }
        if remove
            && current.state == LeaseState::Active
            && store
                .begin_container_removal(session_ref, LeaseState::Active, term)
                .map_err(|e| e.to_string())?
        {
            // A door call for this session needs only the local state from here.
            drop(_fence);
            self.session_background
                .verification
                .cancel_waiting(session_ref);
            self.clear_released_session_health(session_ref);
            self.send_container_removal(target, ks, store, session_ref)
                .map_err(|e| e.to_string())?;
            return Ok(IdleSessionRelease::Released);
        }
        if current.state != LeaseState::Inactive {
            if current.state == LeaseState::Active {
                // Persist purpose before entering Handoff. Only this term may
                // resume the release after a lost response or daemon restart.
                let _journal = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
                let mut journal = read_fold_journal(store, session_ref)?;
                journal.idle_release_term = Some(term);
                write_fold_journal(store, session_ref, &journal)?;
            }
            let transport = session::lease_driver::CloudLeaseTransport {
                target: target.clone(),
                account_id: ks.account_id,
                session_ref,
                holder: ks.device_pseudonym,
            };
            let released = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                .map_err(|e| format!("idle release driver: {e:?}"))
                .and_then(|mut driver| {
                    driver
                        .release_idle()
                        .map_err(|e| format!("idle release: {e:?}"))
                });
            if let Err(reason) = released {
                // The row usually stays Handoff or Ambiguous with the same
                // idle term, so the next tick would retry at once. Persist a
                // backoff that the tick waits out.
                update_idle_release_retry(store, session_ref, |previous| {
                    Some(WriterRetry::after_failure(
                        previous,
                        false,
                        session_recovery_now_ms(),
                    ))
                })
                .map_err(|error| {
                    format!("{reason}; could not persist idle release retry: {error}")
                })?;
                return Err(reason);
            }
            self.session_background
                .verification
                .cancel_waiting(session_ref);
        }
        update_idle_release_retry(store, session_ref, |_| None)?;
        self.clear_released_session_health(session_ref);
        Ok(IdleSessionRelease::Released)
    }

    pub(super) fn clear_released_session_health(&self, session_ref: [u8; 16]) {
        if let Ok(mut progress) = self.session_progress_health.lock() {
            progress.renewal_errors.remove(&session_ref);
            progress.recovery_retries.remove(&session_ref);
            progress.upload_errors.remove(&session_ref);
        }
    }

    /// Bind containers held under local authority. Returns whether it handed
    /// any session's verification to the recovery step.
    fn bind_locally_held_sessions(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        scheduler: &mut SessionWriterScheduler,
    ) -> Result<bool, (String, String)> {
        let now = session_wait_now_ms();
        let mut handed_to_verification = false;
        let held = store.locally_held_containers().map_err(store_error)?;
        scheduler
            .hub_retry_delay_ms
            .retain(|session, _| held.binary_search(session).is_ok());
        scheduler
            .foreign_binds
            .retain(|session, _| held.binary_search(session).is_ok());
        for session in held {
            let lane = self.session_lane_for(session);
            let Ok(lane) = lane.try_lock() else {
                scheduler.hub_bind_blocked.insert(session);
                continue;
            };
            if store
                .session_has_old_container(session)
                .map_err(store_error)?
            {
                scheduler.hub_retry_delay_ms.remove(&session);
                scheduler.foreign_binds.remove(&session);
                continue;
            }
            if lane.queued_verification().is_some() {
                continue;
            }
            // A clear may have run since the tick took its enrollment and
            // local-authority snapshots. Recheck before making a cloud call.
            let Some(current) = self.enrollment_checked()?.filter(|ks| !ks.cloud_purged) else {
                return Ok(handed_to_verification);
            };
            if current.account_id != ks.account_id
                || current.device_pseudonym != ks.device_pseudonym
                || current.control_head != ks.control_head
                || store.backup_wipe_unfinished().map_err(store_error)?
            {
                return Ok(handed_to_verification);
            }
            if store
                .session_cut_fence(session)
                .map_err(store_error)?
                .is_some()
            {
                scheduler.hub_retry_delay_ms.remove(&session);
                continue;
            }
            // Until the start is reconciled, an ordinary bind could take up
            // the old copy instead of the empty replacement.
            if store
                .container_replacement_pending(session)
                .map_err(store_error)?
            {
                continue;
            }
            let active = || {
                store
                    .get_lease_state(session)
                    .map(|row| row.is_some_and(|row| row.state == engram_store::LeaseState::Active))
            };
            if !active().map_err(store_error)? {
                let foreign = scheduler.foreign_binds.get(&session);
                if foreign.is_some_and(|(deadline, _)| now < *deadline)
                    || scheduler
                        .retry_after
                        .get(&session)
                        .is_some_and(|retry| now < *retry)
                {
                    continue;
                }
                // The door asks the participant to retry even when its slow
                // path successfully acquired the lease. Any verification the
                // acquisition needs goes onto this lane for the recovery step
                // below to run as a job: a history walk here would hold every
                // other session's work for as long as it took.
                let result = {
                    let _verification = lane.begin_verification();
                    session_door::bind_held_lease(self, session, target.clone(), &lane)
                };
                if !active().map_err(store_error)? {
                    if lane.queued_verification().is_some()
                        || store
                            .get_lease_state(session)
                            .map_err(store_error)?
                            .is_some_and(|row| {
                                row.state == engram_store::LeaseState::TakeoverVerify
                            })
                    {
                        // Recovery starts the verification in this tick and
                        // keeps its own retry deadline if it fails; a bind
                        // deadline here would hold that job back.
                        scheduler.retry_after.remove(&session);
                        scheduler.hub_retry_delay_ms.remove(&session);
                        if lane.queued_verification() == Some(DoorVerification::ForeignHolder) {
                            scheduler.pause_foreign_bind(session);
                        }
                        handed_to_verification = true;
                        continue;
                    }
                    let waiting_for_source = result
                        .as_ref()
                        .is_err_and(|error| error["error"] == "lease_acquiring")
                        && store
                            .accepted_hub_import_cut(session)
                            .map_err(store_error)?
                            .is_some()
                        && store.lease_loss_cause(session).map_err(store_error)?
                            == Some(engram_store::LeaseLossCause::ForeignHolder);
                    scheduler.pause_bind(session, waiting_for_source);
                    if let Err(error) = result {
                        self.log_session_recovery_failure(session, &error.to_string());
                    }
                    continue;
                }
            }
            if Self::session_has_nonzero_floor(store, session).map_err(store_error)?
                || store.session_wal_watermark(session).map_err(store_error)?
                    > store
                        .writer_uploaded_through(session)
                        .map_err(store_error)?
                        .unwrap_or(0)
            {
                request_session_flush(self, session)
                    .map_err(|detail| ("writer_fold_failed".into(), detail))?;
            }
            store
                .clear_session_local_authority(session)
                .map_err(store_error)?;
            scheduler.retry_after.remove(&session);
            scheduler.hub_retry_delay_ms.remove(&session);
            scheduler.foreign_binds.remove(&session);
        }
        Ok(handed_to_verification)
    }

    fn recover_scheduled_session(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
        retry_after: Option<u64>,
        idle_since: Option<u64>,
    ) -> RecoveryAttempt {
        use engram_store::LeaseState;
        use session::lease_driver::{
            CloudLeaseTransport, DriverError, LeaseDriver, TransportError,
        };
        if self.session_background.verification.is_scheduled(session) {
            return RecoveryAttempt::Deferred(retry_after);
        }
        let lane = self.session_lane_for(session);
        let lane = match lane.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                return RecoveryAttempt::Deferred(retry_after)
            }
            Err(std::sync::TryLockError::Poisoned(error)) => {
                log_recovered_lock("session_upload");
                lane.clear_poison();
                error.into_inner()
            }
        };
        if !matches!(store.backup_wipe_unfinished(), Ok(false)) {
            return RecoveryAttempt::Deferred(retry_after);
        }
        match store.session_cloud_writer_refusal(session) {
            Ok(None) => {}
            Ok(Some(_)) => {
                lane.clear_queued_verification();
                self.clear_session_recovery_retry(session);
                return RecoveryAttempt::Deferred(retry_after);
            }
            Err(_) => return RecoveryAttempt::Deferred(retry_after),
        }
        // A failed attempt's deadline holds on every path, before any cloud
        // work. The job that failed wakes this loop as it finishes, so a path
        // that ignored the deadline would retry a lasting failure at once.
        if retry_after.is_some_and(|deadline| session_wait_now_ms() < deadline) {
            return RecoveryAttempt::Deferred(retry_after);
        }
        let row = match store.get_lease_state(session) {
            Ok(Some(row)) => row,
            Ok(None) => {
                lane.clear_queued_verification();
                return RecoveryAttempt::Ready;
            }
            Err(error) => {
                self.log_session_recovery_failure(session, &format!("lease state read: {error}"));
                return RecoveryAttempt::Deferred(retry_after);
            }
        };
        let queued = lane
            .queued_verification()
            .filter(|&job| door_verification_applies(job, store, &row));
        if queued.is_none() {
            lane.clear_queued_verification();
        }
        if matches!(queued, Some(DoorVerification::ForeignHolder)) {
            return VerificationPlan::read(store, &row, queued).map_or(
                RecoveryAttempt::Deferred(retry_after),
                RecoveryAttempt::Verify,
            );
        }
        let ordinary = needs_lease_recovery(store, &row) || self.parked_check_due(ks, &row);
        let idle_since = idle_since.filter(|_| {
            !ordinary
                && row.state == LeaseState::LocalOnly
                && matches!(
                    store.lease_loss_cause(session),
                    Ok(Some(engram_store::LeaseLossCause::Expired))
                )
                && read_fold_journal(store, session)
                    .is_ok_and(|journal| journal.writer_stop().is_none())
        });
        if !ordinary && idle_since.is_none() {
            return RecoveryAttempt::Ready;
        }
        let transport = CloudLeaseTransport {
            target: target.clone(),
            account_id: ks.account_id,
            session_ref: session,
            holder: ks.device_pseudonym,
        };
        let acquisition = (|| -> Result<bool, DriverError> {
            let bound = transport
                .has_live_binding(row.classification_term.unwrap_or(0))
                .map_err(DriverError::Transport)?;
            if bound && matches!(row.state, LeaseState::Active | LeaseState::Uncertain) {
                return Ok(false);
            }
            let _lease = session_door::VERIFY_LEASE_LANE
                .lock()
                .map_err(|error| engram_store::EngramStoreError::InvalidData(error.to_string()))?;
            let mut driver = LeaseDriver::load(store, session, transport)?;
            #[cfg(test)]
            if let Some(hook) = AFTER_RECOVERY_DRIVER_LOAD.with(|hook| hook.borrow_mut().take()) {
                hook(self);
            }
            if row.state == LeaseState::TakeoverVerify
                && row.acquire_id.is_none()
                && bound
                && driver.takeover_lease_is_live()?
            {
                return Ok(true);
            }
            if row.state == LeaseState::Inactive {
                driver.acquire(false)?;
            } else if idle_since.is_some() {
                return driver.recover_idle_binding();
            } else {
                driver.recover_binding()?;
            }
            Ok(true)
        })();
        match acquisition {
            Ok(false) => {
                lane.clear_queued_verification();
                RecoveryAttempt::Ready
            }
            Ok(true) => store
                .get_lease_state(session)
                .ok()
                .flatten()
                .and_then(|row| {
                    let plan = VerificationPlan::read(store, &row, queued)?;
                    if let Some(since) = idle_since {
                        if let Err(reason) = self.carry_idle_lapse_observation(store, &row, since) {
                            self.log_session_recovery_failure(session, &reason);
                        }
                    }
                    Some(plan)
                })
                .map_or(
                    RecoveryAttempt::Deferred(retry_after),
                    RecoveryAttempt::Verify,
                ),
            Err(DriverError::Transport(TransportError::PreviousInstance)) => {
                // The acquisition is left ambiguous until the previous
                // instance's device lease lapses. A participant's admit may
                // resume it through the door before this scheduler does; the
                // mark tells the door it is resuming this restart.
                lane.mark_restart_resume();
                self.log_previous_lease_wait(session);
                RecoveryAttempt::Deferred(Some(session_wait_now_ms().saturating_add(5_000)))
            }
            Err(error @ DriverError::LeaseRowChanged) => {
                // Discard the driver's stale expectation. The next pass
                // checks the fresh row's eligibility and reloads the driver;
                // waiting briefly lets concurrent row updates settle.
                self.log_session_recovery_retry(session, &error.to_string());
                RecoveryAttempt::Deferred(Some(session_wait_now_ms().saturating_add(1_000)))
            }
            Err(
                error @ (DriverError::ForeignHolder
                | DriverError::Transport(TransportError::HandedOff)),
            ) => {
                self.log_session_recovery_failure(
                    session,
                    &format!("lease_reacquire_failed: {error}"),
                );
                lane.clear_queued_verification();
                self.note_session_held_elsewhere(session);
                RecoveryAttempt::Deferred(Some(session_wait_now_ms().saturating_add(30_000)))
            }
            Err(error) => {
                self.log_session_recovery_failure(
                    session,
                    &format!("lease_reacquire_failed: {error}"),
                );
                RecoveryAttempt::Deferred(Some(session_wait_now_ms().saturating_add(30_000)))
            }
        }
    }

    fn schedule_cloud_history(
        &self,
        target: &cloud::CloudTarget,
        spawner: &dyn background::JobSpawner,
        #[cfg(test)] scheduler: &SessionWriterScheduler,
    ) {
        let requests = std::mem::take(&mut *self.session_background.cloud_history());
        #[cfg(test)]
        let (clock, instance, history_log) = (
            cloud::SESSION_TEST_NOW_MS.get(),
            session::device_lease::TEST_INSTANCE_ID.get(),
            super::lease::HISTORY_VERIFICATION_LOG.with(|log| log.borrow().clone()),
        );
        for request in requests {
            let target = target.clone();
            #[cfg(test)]
            let (before_verification, history_log) =
                (scheduler.before_verification.clone(), history_log.clone());
            spawner.schedule(
                request.session,
                Box::new(move |state| {
                    #[cfg(test)]
                    {
                        cloud::SESSION_TEST_NOW_MS.set(clock);
                        session::device_lease::TEST_INSTANCE_ID.set(instance);
                        super::lease::HISTORY_VERIFICATION_LOG.with(|log| log.replace(history_log));
                        if let Some(before_verification) = before_verification {
                            before_verification();
                        }
                    }
                    state.run_cloud_history(&target, request)
                }),
            );
        }
    }

    /// Fetching a conversation with no local history occupies one regular
    /// verification slot from lease acquisition through history verification.
    fn run_cloud_history(
        &self,
        target: &cloud::CloudTarget,
        request: background::CloudHistoryRequest,
    ) -> RecoveryAttempt {
        let session = request.session;
        let lane = self.session_lane_for(session);
        let plan = {
            let Ok(lane) = lane.lock() else {
                return RecoveryAttempt::Deferred(None);
            };
            let Some(ks) = self.enrollment().filter(|ks| {
                !ks.cloud_purged
                    && (ks.account_id, ks.device_pseudonym) == (request.account, request.device)
            }) else {
                return RecoveryAttempt::Ready;
            };
            let Some(store) = self.store.as_ref() else {
                return RecoveryAttempt::Ready;
            };
            if !matches!(store.backup_wipe_unfinished(), Ok(false))
                || !matches!(store.session_cloud_writer_refusal(session), Ok(None))
                || !matches!(
                    session_door::place::needs_cloud_history(store, session),
                    Ok(true)
                )
            {
                return RecoveryAttempt::Ready;
            }
            let _verification = lane.begin_verification();
            let result = {
                let Ok(_lease) = session_door::VERIFY_LEASE_LANE.lock() else {
                    return RecoveryAttempt::Deferred(None);
                };
                session_door::bind_cloud_history(
                    self,
                    session,
                    target.clone(),
                    request.module.as_deref(),
                    &lane,
                )
            };
            if let Err(error) = result {
                if error["error"] != "lease_acquiring" {
                    self.log_session_recovery_retry(session, &error.to_string());
                }
            }
            let Some(plan) = lane.queued_verification().and_then(|job| {
                let row = store.get_lease_state(session).ok().flatten()?;
                VerificationPlan::read(store, &row, Some(job))
            }) else {
                // An ambiguous bind has a persisted lease row and the ordinary
                // recovery pass can reconcile it, including after a restart.
                return RecoveryAttempt::Deferred(Some(
                    session_wait_now_ms().saturating_add(5_000),
                ));
            };
            (plan, (ks.account_id, ks.device_pseudonym, ks.control_head))
        };
        self.run_verification_job(target, plan.1, session, plan.0)
    }

    /// Verify a session whose lease this process holds (or, for a foreign
    /// holder, whose cloud history it must check), on a verification job's
    /// thread. The job takes the session's upload lane itself and rechecks the
    /// session under it: the tick released the lane before the job started.
    fn run_verification_job(
        &self,
        target: &cloud::CloudTarget,
        identity: ([u8; 16], [u8; 16], [u8; 32]),
        session: [u8; 16],
        plan: VerificationPlan,
    ) -> RecoveryAttempt {
        // The tick checked all of this before it started the job; a change since
        // is usually brief (a door call holding the lane, a newly queued door
        // job). Retry shortly, not at once: this job's completion wakes the
        // scheduler, which would otherwise start the same job again straight
        // away for as long as the change lasts.
        let retry_soon =
            || RecoveryAttempt::Deferred(Some(session_wait_now_ms().saturating_add(5_000)));
        let Some(ks) = self.enrollment().filter(|ks| {
            !ks.cloud_purged && (ks.account_id, ks.device_pseudonym, ks.control_head) == identity
        }) else {
            return retry_soon();
        };
        let Some(store) = self.store.as_ref() else {
            return retry_soon();
        };
        let lane = self.session_lane_for(session);
        let lane = match lane.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return retry_soon(),
            Err(std::sync::TryLockError::Poisoned(error)) => {
                log_recovered_lock("session_upload");
                lane.clear_poison();
                error.into_inner()
            }
        };
        if matches!(store.session_has_old_container(session), Ok(true)) {
            lane.clear_queued_verification();
            return RecoveryAttempt::Ready;
        }
        if !matches!(store.backup_wipe_unfinished(), Ok(false))
            || !matches!(store.session_cloud_writer_refusal(session), Ok(None))
        {
            return retry_soon();
        }
        let row = match store.get_lease_state(session) {
            Ok(Some(row)) => row,
            Ok(None) => {
                lane.clear_queued_verification();
                return RecoveryAttempt::Ready;
            }
            Err(error) => {
                self.log_session_recovery_failure(session, &format!("lease state read: {error}"));
                return retry_soon();
            }
        };
        let queued = lane
            .queued_verification()
            .filter(|&job| door_verification_applies(job, store, &row));
        if VerificationPlan::read(store, &row, queued).as_ref() != Some(&plan) {
            return retry_soon();
        }
        if queued.is_none() {
            lane.clear_queued_verification();
        }
        match self.still_waits_for_room(target, &ks, store, session) {
            Ok(false) => {}
            Ok(true) => {
                return RecoveryAttempt::Deferred(
                    self.room_wait(session).map(|wait| wait.next_look_ms()),
                )
            }
            Err(error) => {
                self.log_session_recovery_failure(session, &format!("room: {error}"));
                return retry_soon();
            }
        }
        let _verification = lane.begin_verification();
        let result = match queued {
            Some(DoorVerification::ForeignHolder) => {
                self.verify_foreign_session(target, &ks, session)
            }
            // A fresh door acquisition may reuse this device's intact
            // receipt. Forced takes and verification of a parked lease use a
            // separate full-walk path.
            Some(DoorVerification::Takeover) => self.complete_takeover_verify(target, &ks, session),
            _ => self.complete_recovery_verify(target, &ks, session, store),
        };
        if let Err((code, detail)) = result {
            if code == engram_store::SESSION_HISTORY_CHANGED {
                SESSION_WRITER_WAKE.notify_one();
                return RecoveryAttempt::Deferred(None);
            }
            let reason = format!("verification: {code}: {detail}");
            let room_wait = self.room_wait(session);
            if code == "lease_acquiring" && room_wait.is_some() {
                // Neither a failure nor a retry that is due soon.
                tracing::debug!(session = %hex16(&session), detail = %reason, "a session waits");
            } else if code == "lease_acquiring" {
                // Nothing failed: the session has to be bound or checked again.
                self.log_session_recovery_retry(session, &reason);
            } else {
                self.log_session_recovery_failure(session, &reason);
            }
            if queued.is_some_and(|job| {
                store.get_lease_state(session).is_ok_and(|row| {
                    !row.is_some_and(|row| door_verification_applies(job, store, &row))
                })
            }) {
                lane.clear_queued_verification();
            }
            let soon = session_wait_now_ms().saturating_add(30_000);
            RecoveryAttempt::Deferred(Some(
                room_wait.map_or(soon, |wait| soon.max(wait.next_look_ms())),
            ))
        } else {
            lane.clear_queued_verification();
            lane.clear_restart_resume();
            RecoveryAttempt::Ready
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn recover_scheduled_sessions(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        scheduler: &mut SessionWriterScheduler,
        sessions: Vec<[u8; 16]>,
        spawner: &dyn background::JobSpawner,
    ) -> std::collections::HashSet<[u8; 16]> {
        // Lease binds run here in batches; history verification runs as
        // separate jobs, at most RECOVERY_WIDTH at a time, so a long walk
        // never holds the rest of the tick.
        let mut deferred = std::collections::HashSet::new();
        #[cfg(test)]
        let (clock, instance, history_log) = (
            cloud::SESSION_TEST_NOW_MS.get(),
            session::device_lease::TEST_INSTANCE_ID.get(),
            super::lease::HISTORY_VERIFICATION_LOG.with(|log| log.borrow().clone()),
        );
        for batch in sessions.chunks(RECOVERY_WIDTH) {
            let run = |session| {
                let retry_after = scheduler.retry_after.get(&session).copied();
                let idle_since = scheduler
                    .idle_lapse_selected
                    .and_then(|(since, selected)| (selected == session).then_some(since));
                (
                    session,
                    self.recover_scheduled_session(
                        target,
                        ks,
                        store,
                        session,
                        retry_after,
                        idle_since,
                    ),
                )
            };
            let attempts = if let [session] = batch {
                vec![run(*session)]
            } else {
                std::thread::scope(|scope| {
                    let jobs: Vec<_> = batch
                        .iter()
                        .map(|&session| {
                            let run = &run;
                            #[cfg(test)]
                            let history_log = history_log.clone();
                            scope.spawn(move || {
                                crate::thread_protection::protect_current_thread(
                                    "session recovery",
                                );
                                #[cfg(test)]
                                {
                                    cloud::SESSION_TEST_NOW_MS.set(clock);
                                    session::device_lease::TEST_INSTANCE_ID.set(instance);
                                    super::lease::HISTORY_VERIFICATION_LOG
                                        .with(|log| log.replace(history_log));
                                }
                                run(session)
                            })
                        })
                        .collect();
                    jobs.into_iter()
                        .map(|job| job.join().expect("session recovery thread"))
                        .collect()
                })
            };
            for (session, attempt) in attempts {
                match attempt {
                    RecoveryAttempt::Ready => {
                        scheduler.retry_after.remove(&session);
                        self.clear_session_recovery_retry(session);
                    }
                    RecoveryAttempt::Deferred(deadline) => {
                        deferred.insert(session);
                        if let Some(deadline) = deadline {
                            scheduler.retry_after.insert(session, deadline);
                        }
                    }
                    RecoveryAttempt::Verify(plan) => {
                        // The session cannot upload until its verifier reports.
                        // Job completion dispatches queued work independently
                        // of this tick's remaining binds and uploads.
                        deferred.insert(session);
                        let target = target.clone();
                        let identity = (ks.account_id, ks.device_pseudonym, ks.control_head);
                        #[cfg(test)]
                        let history_log = history_log.clone();
                        #[cfg(test)]
                        let before_verification = scheduler.before_verification.clone();
                        spawner.schedule(
                            session,
                            Box::new(move |state: &EngramState| {
                                #[cfg(test)]
                                {
                                    cloud::SESSION_TEST_NOW_MS.set(clock);
                                    session::device_lease::TEST_INSTANCE_ID.set(instance);
                                    super::lease::HISTORY_VERIFICATION_LOG
                                        .with(|log| log.replace(history_log));
                                    if let Some(before_verification) = before_verification {
                                        before_verification();
                                    }
                                }
                                state.run_verification_job(&target, identity, session, plan)
                            }),
                        );
                    }
                }
            }
        }
        deferred
    }

    /// Record the results of verification jobs that have finished. A session
    /// whose job succeeded may upload in this tick; one whose job failed keeps
    /// its retry deadline.
    fn apply_finished_verifications(
        &self,
        scheduler: &mut SessionWriterScheduler,
        deferred: &mut std::collections::HashSet<[u8; 16]>,
    ) {
        for (session, attempt) in self.session_background.verification.take_finished() {
            match attempt {
                RecoveryAttempt::Ready => {
                    scheduler.retry_after.remove(&session);
                    deferred.remove(&session);
                    self.clear_session_recovery_retry(session);
                }
                RecoveryAttempt::Deferred(deadline) => {
                    deferred.insert(session);
                    if let Some(deadline) = deadline {
                        scheduler.retry_after.insert(session, deadline);
                    }
                }
                RecoveryAttempt::Verify(_) => {
                    deferred.insert(session);
                }
            }
        }
    }

    /// Release cloud bindings this computer still holds for sessions it handed
    /// off. A handoff that finished its local bookkeeping without releasing
    /// (the per-session lease had already lapsed locally, or an older daemon
    /// marked the step terminal) leaves the container bound to this device's
    /// shared lease, which sibling sessions keep renewing, so the receiver
    /// would otherwise wait for a lapse that never comes.
    fn release_handed_off_bindings(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        scheduler: &mut SessionWriterScheduler,
        batch: BindingRepairBatch,
    ) {
        use engram_store::LeaseState;
        use session::device_lease;

        batch.advance(scheduler);
        for candidate in batch.pending {
            let id = candidate.session_ref;
            let cut_id = candidate.cut_id;
            let lane = self.session_lane_for(id);
            let Ok(_lane) = lane.try_lock() else {
                continue;
            };
            if !matches!(store.session_has_old_container(id), Ok(false)) {
                continue;
            }
            if !matches!(store.backup_wipe_unfinished(), Ok(false)) {
                return;
            }
            // The same source latch must still fence local writes. A return
            // can lift it, and a later receiver abort can set a different one.
            if !matches!(store.session_cut_fence(id), Ok(Some((current, true))) if current == cut_id)
            {
                continue;
            }
            let Ok(row) = store.get_lease_state(id) else {
                continue;
            };
            // A writable row may still owe the cloud its final fold (the
            // last head update covering every byte written locally). The
            // normal handoff job publishes that and then releases the binding
            // itself, so leave writable rows to it.
            if row
                .as_ref()
                .is_some_and(|r| !matches!(r.state, LeaseState::LocalOnly | LeaseState::Inactive))
            {
                continue;
            }
            let binding = match device_lease::moved::read_with_moved(target, ks.account_id, id) {
                Ok(binding) => binding,
                Err(error) => {
                    self.log_session_recovery_failure(
                        id,
                        &format!("handed-off binding check: {error:?}"),
                    );
                    continue;
                }
            };
            let Some(binding) =
                binding.filter(|b| device_lease::moved::owes_release(b, ks.device_pseudonym))
            else {
                // Absent, bound to another computer, or already known to have
                // moved: nothing of this computer's is left to give away.
                scheduler.binding_repair_settled.insert((id, cut_id));
                continue;
            };
            // A return could have been accepted during the read.
            if !matches!(store.session_cut_fence(id), Ok(Some((current, true))) if current == cut_id)
            {
                continue;
            }
            let reason = format!("handed off in cut {}", crate::hex16(&cut_id));
            match device_lease::moved::give_away(
                target,
                ks.account_id,
                ks.device_pseudonym,
                id,
                &binding,
                &reason,
                device_lease::moved::ObservedRelease::RebindOlderTerm,
            ) {
                Ok(()) => {
                    scheduler.binding_repair_settled.insert((id, cut_id));
                }
                Err(error) => self.log_session_recovery_failure(
                    id,
                    &format!("handed-off binding release ({reason}): {error:?}"),
                ),
            }
        }
    }

    /// One writer tick that runs the verification jobs it starts on its own
    /// thread before its uploads, so a test sees the tick's whole effect when
    /// it returns. The jobs still run after the tick's binds, its drain of
    /// previous-lease waits and its handed-off releases, as they do beside
    /// them in the daemon, which uses `session_writer_scheduler_tick_detached`.
    #[cfg(test)]
    pub(crate) fn session_writer_scheduler_tick(
        &self,
        target: &cloud::CloudTarget,
        scheduler: &mut SessionWriterScheduler,
    ) {
        if let Some(store) = self.store.as_ref() {
            scheduler.requeue_startup_discards(store);
        }
        let spawner = background::InlineSpawner {
            state: self,
            pending: Default::default(),
        };
        self.writer_tick_with(target, scheduler, &spawner);
    }

    /// The daemon's writer tick dispatches both verification and upload work
    /// without waiting for their cloud requests.
    pub(crate) fn session_writer_scheduler_tick_detached(
        self: &Arc<Self>,
        target: &cloud::CloudTarget,
        scheduler: &mut SessionWriterScheduler,
    ) {
        let spawner = background::DetachedSpawner {
            state: Arc::clone(self),
        };
        self.writer_tick_with(target, scheduler, &spawner);
    }

    fn writer_tick_with(
        &self,
        target: &cloud::CloudTarget,
        scheduler: &mut SessionWriterScheduler,
        spawner: &dyn background::JobSpawner,
    ) {
        let mut finished = std::collections::HashSet::new();
        scheduler.hub_bind_blocked.clear();
        self.apply_finished_verifications(scheduler, &mut finished);
        let Some(mut ks) = self.enrollment().filter(|ks| !ks.cloud_purged) else {
            scheduler.hub_retry_delay_ms.clear();
            return;
        };
        if let Some(result) = self.resync_session_door_control_head(target, &ks) {
            if let Err((code, detail)) = result {
                // Every pass of the session scheduler tries this again.
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        code = %code,
                        detail = %detail,
                        "session uploads wait, because the account's signed history could not \
                        be read"
                    );
                }
                return;
            }
            let Some(current) = self.enrollment().filter(|ks| !ks.cloud_purged) else {
                return;
            };
            ks = current;
        }
        let Some(store) = self.store.as_ref() else {
            return;
        };
        if !matches!(store.backup_wipe_unfinished(), Ok(false)) {
            return;
        }
        // Ahead of the check for work below: after a wipe by another computer
        // the records say that nothing is left to upload.
        if ks.cloud_wipe().pending.is_some() {
            if !self.adopt_pending_wipe(target, scheduler, store, ks) {
                if let Ok(rows) = store.session_writer_candidates() {
                    self.refresh_writer_health(store, &rows);
                }
                return;
            }
            let Some(current) = self.enrollment().filter(|ks| !ks.cloud_purged) else {
                return;
            };
            ks = current;
        }
        let Ok(rows) = store.session_writer_candidates() else {
            return;
        };
        // A live lease can still need recovery or its final idle release.
        // A plain inactive row does not need a new Worker token.
        let gate = self.upload_gate();
        let account = ks.account_id;
        let hold = std::cell::OnceCell::new();
        // Checking the gate can probe the network. Share the result across
        // upload work and the paced idle recovery.
        let hold = || *hold.get_or_init(|| gate.hold(account));
        scheduler.select_idle_lapse(store, || hold().is_none());
        let only_waits = |row: &engram_store::LeaseRow| {
            if matches!(
                row.state,
                engram_store::LeaseState::LocalOnly | engram_store::LeaseState::Inactive
            ) && store
                .session_discard_upload_pending(row.session_ref)
                .unwrap_or(false)
                && hold().is_some()
            {
                return true;
            }
            row.state == engram_store::LeaseState::Active
                && (has_records_to_upload(store, row.session_ref)
                    || session_trim_pending(store, row.session_ref).unwrap_or(false)
                    || store
                        .session_discard_upload_pending(row.session_ref)
                        .unwrap_or(false)
                    || self
                        .session_background
                        .release_needs_upload()
                        .contains(&row.session_ref))
                && target.session_runtime(account).is_ok_and(|runtime| {
                    runtime.lock().is_ok_and(|lease| {
                        lease
                            .has_live_binding(row.session_ref, row.classification_term.unwrap_or(0))
                    })
                })
                && hold().is_some()
        };
        let session_work = scheduler.idle_lapse_selected.is_some()
            || rows.iter().any(|row| {
                self.session_lane_for(row.session_ref)
                    .has_queued_verification()
                    || (needs_lease_recovery(store, row) && !only_waits(row))
                    || self.parked_check_due(&ks, row)
                    || (matches!(
                        row.state,
                        engram_store::LeaseState::Handoff | engram_store::LeaseState::Ambiguous
                    ) && read_fold_journal(store, row.session_ref).is_ok_and(|journal| {
                        journal.idle_release_term.is_some()
                            && journal.idle_release_term == row.classification_term
                    }))
            });
        let bind_work = || {
            store.locally_held_containers().is_ok_and(|held| {
                held.into_iter()
                    .any(|session| matches!(store.session_has_old_container(session), Ok(false)))
            })
        };
        let release_work = scheduler.pending_binding_repairs(store);
        let compare_work = scheduler.old_containers.ready(store, &ks);
        let delete_work = scheduler.old_container_deletions.ready(store, &ks);
        let replacement_checks = self.ready_replacement_checks(store, scheduler);
        let removals = super::container_removal::due(store);
        let released = scheduler
            .released_containers
            .next(target, store, removals.len());
        if !session_work
            && self.session_background.cloud_history().is_empty()
            && !bind_work()
            && release_work.is_none()
            && compare_work.is_empty()
            && delete_work.is_empty()
            && removals.is_empty()
            && released.is_empty()
            && replacement_checks.is_empty()
        {
            self.retain_session_recovery_retries(&[]);
            // Idle sessions still contribute local deferrals and health.
            for row in &rows {
                if !matches!(
                    store.session_cloud_writer_refusal(row.session_ref),
                    Ok(None)
                ) {
                    continue;
                }
                if idle_released(store, row).unwrap_or(false) {
                    self.clear_released_session_health(row.session_ref);
                } else {
                    let _ = scheduler.record_deferral(row);
                }
            }
            self.refresh_writer_health(store, &rows);
            return;
        }
        if ensure_worker_token_resyncing(target, &ks, self.keystore.as_ref()).is_err() {
            return;
        }
        let Some(ks) = self.enrollment().filter(|ks| !ks.cloud_purged) else {
            return;
        };
        if let Some(kf) = self.keystore.as_ref() {
            install_stale_head_resync(target, kf);
        }
        if !matches!(store.backup_wipe_unfinished(), Ok(false)) {
            return;
        }
        if !matches!(
            crate::backup_wipe::adopt_credit_wipe_for_sessions(self, target, store, &ks),
            Ok(false)
        ) {
            return;
        }
        scheduler
            .old_containers
            .schedule(target, &ks, compare_work, spawner);
        scheduler
            .old_container_deletions
            .schedule(target, &ks, delete_work, spawner);
        self.schedule_cloud_history(
            target,
            spawner,
            #[cfg(test)]
            scheduler,
        );
        // A saved replacement mutation must be resolved before ordinary
        // lease recovery tries to verify the container under a new term.
        self.schedule_replacement_checks(target, &ks, replacement_checks.reconcile, spawner);
        let handed_to_verification =
            match self.bind_locally_held_sessions(target, &ks, store, scheduler) {
                Ok(handed) => handed,
                Err((code, reason)) => {
                    log_local_session_bind_failure(&code, &reason);
                    false
                }
            };
        let Ok(mut rows) = store.session_writer_candidates() else {
            return;
        };
        // Share the candidate rows across recovery, dispatch and health.
        // Before publishing, each job checks its current lease and whether
        // the fold journal has since recorded an unrecoverable history error.
        let history_errors = self.session_history_errors_in_rows(&rows);
        let mut sessions: Vec<_> = rows
            .iter()
            .filter(|row| {
                self.session_lane_for(row.session_ref)
                    .has_queued_verification()
                    || (!history_errors.contains_key(&row.session_ref)
                        && ((needs_lease_recovery(store, row) && !only_waits(row))
                            || self.parked_check_due(&ks, row))
                        && (!matches!(
                            row.state,
                            engram_store::LeaseState::Active | engram_store::LeaseState::Uncertain
                        ) || !target.session_runtime(ks.account_id).ok().is_some_and(
                            |runtime| {
                                runtime.lock().is_ok_and(|lease| {
                                    lease.has_live_binding(
                                        row.session_ref,
                                        row.classification_term.unwrap_or(0),
                                    )
                                })
                            },
                        )))
            })
            .map(|row| row.session_ref)
            .collect();
        if let Some((_, session)) = scheduler.idle_lapse_selected {
            if !sessions.contains(&session) {
                sessions.push(session);
            }
        }
        self.retain_session_recovery_retries(&sessions);
        let attempted_recovery = !sessions.is_empty();
        let mut deferred =
            self.recover_scheduled_sessions(target, &ks, store, scheduler, sessions, spawner);
        if target
            .session_runtime(ks.account_id)
            .is_ok_and(|runtime| runtime.lock().is_ok_and(|lease| lease.writer().is_ok()))
        {
            // Holding the device lease proves the previous instance no longer
            // owns it, so no session waits for it any more: health must stop
            // saying so even for a session this tick cannot retry yet. Give
            // those sessions a turn before uploads can delay their
            // now-unnecessary wait timer.
            let waiting: Vec<_> = std::mem::take(
                &mut self
                    .session_progress_health
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .previous_lease_waits,
            )
            .into_iter()
            .filter(|session| deferred.contains(session))
            .collect();
            for session in &waiting {
                scheduler.retry_after.remove(session);
                deferred.remove(session);
            }
            deferred.extend(
                self.recover_scheduled_sessions(target, &ks, store, scheduler, waiting, spawner),
            );
        }
        if let Some(batch) = release_work {
            self.release_handed_off_bindings(target, &ks, store, scheduler, batch);
        }
        // An open upload's ordinary lease recovery takes precedence over
        // polling and read-back, which share the same background lane.
        self.schedule_replacement_checks(target, &ks, replacement_checks.progress, spawner);
        self.retry_container_removals(target, &ks, store, removals);
        let removed = self.remove_released_containers(
            target,
            &ks,
            store,
            &mut scheduler.released_containers,
            released,
        );
        // Their leases are gone, so neither the uploads nor health may look for
        // them any more.
        rows.retain(|row| !removed.contains(&row.session_ref));
        #[cfg(test)]
        if let Some(before_uploads) = scheduler.before_uploads.take() {
            before_uploads();
        }
        // Uploads come last. The daemon's jobs are still running here and
        // their sessions stay deferred; a tick that waits for its jobs lets
        // the sessions they verified upload now.
        spawner.settle();
        self.apply_finished_verifications(scheduler, &mut deferred);
        if handed_to_verification {
            // A held session whose verification has already finished can
            // complete its bind now rather than on the next tick.
            if let Err((code, reason)) =
                self.bind_locally_held_sessions(target, &ks, store, scheduler)
            {
                log_local_session_bind_failure(&code, &reason);
            }
        }
        let Ok(upload_store) = store.enrollment_scope() else {
            return;
        };
        let ks = Arc::new(ks);
        let now = session_recovery_now_ms();
        // After a refusal for lack of credit, one conversation finds out whether
        // there is credit again. The others would only ask the cloud for nothing.
        let one_at_most = self.backup_usage_cache.credit.refused_last(ks.account_id);
        let cadence = &self.session_background.journal_cadence;
        let journal_mode = !one_at_most && cadence.open(&ks, self, now);
        let mut journal_due = false;
        let mut journal_candidates = Vec::new();
        for candidate in &rows {
            let mut row = candidate.clone();
            if history_errors.contains_key(&row.session_ref)
                || deferred.contains(&row.session_ref)
                || self
                    .session_background
                    .uploads
                    .is_scheduled(row.session_ref)
            {
                continue;
            }
            let lane = self.session_lane_for(row.session_ref);
            let _lane = match lane.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => {
                    // A door call (an admit, a handoff) has the lane. Its
                    // release does not wake this loop by itself, so ask for a
                    // wake when the skipped session has a pass due; otherwise
                    // that pass would wait for the next periodic tick.
                    if writer_ready(store, row.session_ref, now).is_some() {
                        lane.wake_scheduler_when_released();
                    }
                    continue;
                }
                Err(std::sync::TryLockError::Poisoned(error)) => {
                    log_recovered_lock("session_upload");
                    lane.clear_poison();
                    error.into_inner()
                }
            };
            if !matches!(store.backup_wipe_unfinished(), Ok(false)) {
                continue;
            }
            if !matches!(
                store.session_cloud_writer_refusal(row.session_ref),
                Ok(None)
            ) {
                continue;
            }
            let idle = {
                let fence = self.session_handoff_fence_for(row.session_ref);
                let Ok(_fence) = fence.lock() else { continue };
                self.idle_session_release_candidate(row.session_ref)
            };
            let idle = match idle {
                Ok(candidate) => candidate.is_some(),
                Err(reason) => {
                    self.log_session_recovery_failure(row.session_ref, &reason);
                    continue;
                }
            };
            if !idle {
                self.session_background
                    .release_needs_upload()
                    .remove(&row.session_ref);
            }
            if idle && row.state == engram_store::LeaseState::Inactive {
                // A completed idle release needs only local health cleanup.
                self.clear_released_session_health(row.session_ref);
                continue;
            }
            if idle && idle_release_backing_off(store, row.session_ref, now) {
                // A finished upload job wakes this loop, so without this wait a
                // release that keeps failing would be rescheduled immediately.
                continue;
            }
            // An inline recovery or an early completion can have changed
            // the lease since the tick selected its candidates.
            row = match store.get_lease_state(row.session_ref) {
                Ok(Some(row)) => row,
                Ok(None) => continue,
                Err(error) => {
                    self.log_session_recovery_failure(
                        row.session_ref,
                        &format!("lease state read: {error}"),
                    );
                    continue;
                }
            };
            let reason = scheduler.record_deferral(&row);
            if !idle && writer_deferral_blocks(store, row.session_ref, reason) {
                continue;
            }
            let mut force_due = false;
            if journal_mode && !idle {
                use super::journal_writer::Dispatch;
                match super::journal_writer::dispatch(target, &ks, store, &row, now) {
                    Dispatch::Unchanged => {}
                    Dispatch::Container => force_due = true,
                    Dispatch::Journal { due } => {
                        journal_due |= due;
                        journal_candidates.push(row.session_ref);
                        continue;
                    }
                    Dispatch::Wait => continue,
                }
            }
            if !idle && writer_ready_for(store, row.session_ref, now, force_due).is_none() {
                continue;
            }
            // Giving back an idle lease is no upload, unless one has to come first.
            let uploads = !idle
                || self
                    .session_background
                    .release_needs_upload()
                    .contains(&row.session_ref);
            if uploads && hold().is_some() {
                continue;
            }
            drop(_lane);
            let (target, ks, store) = (target.clone(), Arc::clone(&ks), upload_store.clone());
            spawner.schedule_upload(
                row.session_ref,
                Box::new(move |state| {
                    state.run_scheduled_session_upload(
                        &target,
                        &ks,
                        &store,
                        row.session_ref,
                        force_due,
                    );
                }),
            );
            if one_at_most {
                break;
            }
        }
        if journal_due
            && cadence.due(&ks, now)
            && hold().is_none()
            && !self.session_background.journals.is_scheduled(account)
        {
            let (target, ks, store) = (target.clone(), Arc::clone(&ks), upload_store.clone());
            spawner.schedule_journal(
                account,
                Box::new(move |state, spawner| {
                    let fallback =
                        super::journal_writer::run(state, &target, &ks, &store, journal_candidates);
                    let one_at_most = state.backup_usage_cache.credit.refused_last(ks.account_id);
                    for session in
                        fallback
                            .into_iter()
                            .take(if one_at_most { 1 } else { usize::MAX })
                    {
                        let (target, ks, store) = (target.clone(), Arc::clone(&ks), store.clone());
                        spawner.schedule_upload(
                            session,
                            Box::new(move |state| {
                                state.run_scheduled_session_upload(
                                    &target, &ks, &store, session, true,
                                );
                            }),
                        );
                    }
                }),
            );
        }
        // Recovery can have replaced an overdue lease with a freshly verified
        // one. Don't put the pre-recovery deadline back into the health cache.
        let recovered_rows = attempted_recovery
            .then(|| store.session_writer_candidates().ok())
            .flatten();
        self.refresh_writer_health(store, recovered_rows.as_deref().unwrap_or(&rows));
    }

    /// Returns whether uploads can go on.
    fn adopt_pending_wipe(
        &self,
        target: &cloud::CloudTarget,
        scheduler: &mut SessionWriterScheduler,
        store: &engram_store::EngramStore,
        ks: keystore::Keystore,
    ) -> bool {
        if scheduler
            .wipe_recheck_at
            .is_some_and(|at| session_wait_now_ms() < at)
        {
            return false;
        }
        let adopted = ensure_worker_token_resyncing(target, &ks, self.keystore.as_ref())
            .map_err(cloud_route_error)
            .and_then(|_| crate::backup_wipe::adopt_pending_wipe(self, target, store, &ks));
        let wait = match adopted {
            Ok(None) => None,
            Ok(Some(wait)) => Some(wait),
            Err((code, detail)) => {
                tracing::warn!(
                    code = %code,
                    detail = %detail,
                    "another computer wiped the cloud copies, but the records here could not be \
                    cleaned up yet; trying again"
                );
                Some(crate::backup_wipe::WIPE_RECHECK)
            }
        };
        // The attempt asks the cloud about each conversation and can take longer
        // than the pause, which would be over before it began if it counted from
        // the start of the attempt.
        scheduler.wipe_recheck_at =
            wait.map(|wait| session_wait_now_ms().saturating_add(wait.as_millis() as u64));
        wait.is_none()
    }

    fn ready_replacement_checks(
        &self,
        store: &engram_store::EngramStore,
        scheduler: &mut SessionWriterScheduler,
    ) -> ReplacementChecks {
        use super::container_replacement::pacing::{restart_due, POLL_MS};
        let now = session_wait_now_ms();
        let replacements = store.session_replacements().unwrap_or_default();
        let is_open = |session: &[u8; 16]| {
            replacements
                .binary_search_by_key(session, |work| work.session)
                .is_ok()
        };
        scheduler
            .replacement_poll_at
            .retain(|session, _| is_open(session));
        let mut health = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let retries = &mut health.replacement_readback_retries;
        retries.retain(|session, _| is_open(session));
        let mut checks = ReplacementChecks::default();
        for work in replacements {
            let session = work.session;
            let intent = work.intent;
            let wake = if !intent.started {
                ReplacementWake::Start(intent.attempt)
            } else if intent.discard.is_some() || work.discard_requested {
                ReplacementWake::Discard
            } else if intent.finish.is_some() {
                ReplacementWake::Confirm
            } else if intent.failure.is_some() {
                if restart_due(session_recovery_now_ms(), intent.retry_at_ms) {
                    ReplacementWake::Retry
                } else {
                    ReplacementWake::Poll
                }
            } else if work
                .uploaded
                .is_some_and(|uploaded| uploaded >= intent.local_seq)
            {
                ReplacementWake::ReadBack
            } else {
                ReplacementWake::Poll
            };
            let waiting_to_read = wake == ReplacementWake::ReadBack
                && retries
                    .get(&session)
                    .is_some_and(|retry| retry.waits(intent.attempt, now));
            let not_soon =
                scheduler
                    .replacement_poll_at
                    .get(&session)
                    .is_some_and(|(last, previous)| match wake {
                        ReplacementWake::Poll => now < last.saturating_add(POLL_MS),
                        _ => *previous == wake && now < last.saturating_add(30_000),
                    });
            if not_soon
                || waiting_to_read
                || scheduler
                    .retry_after
                    .get(&session)
                    .is_some_and(|at| now < *at)
                || self.session_background.verification.is_scheduled(session)
            {
                continue;
            }
            scheduler.replacement_poll_at.insert(session, (now, wake));
            if !intent.started || intent.discard.is_some() || intent.finish.is_some() {
                checks.reconcile.push((session, wake));
            } else {
                checks.progress.push((session, wake));
            }
        }
        checks
    }

    fn schedule_replacement_checks(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        sessions: Vec<([u8; 16], ReplacementWake)>,
        spawner: &dyn background::JobSpawner,
    ) {
        let identity = (ks.account_id, ks.device_pseudonym, ks.control_head);
        #[cfg(test)]
        let (clock, instance) = (
            cloud::SESSION_TEST_NOW_MS.get(),
            session::device_lease::TEST_INSTANCE_ID.get(),
        );
        for (session, wake) in sessions {
            if self.session_background.verification.is_scheduled(session) {
                continue;
            }
            let target = target.clone();
            spawner.schedule(
                session,
                Box::new(move |state| {
                    #[cfg(test)]
                    {
                        cloud::SESSION_TEST_NOW_MS.set(clock);
                        session::device_lease::TEST_INSTANCE_ID.set(instance);
                    }
                    let retry = || {
                        RecoveryAttempt::Deferred(Some(session_wait_now_ms().saturating_add(5_000)))
                    };
                    let Some(ks) = state.enrollment().filter(|ks| {
                        !ks.cloud_purged
                            && (ks.account_id, ks.device_pseudonym, ks.control_head) == identity
                    }) else {
                        return retry();
                    };
                    let Some(store) = state.store.as_ref() else {
                        return retry();
                    };
                    let Ok(store) = store.enrollment_scope() else {
                        return retry();
                    };
                    let lane = state.session_lane_for(session);
                    let Ok(_lane) = lane.try_lock() else {
                        return retry();
                    };
                    if !matches!(store.backup_wipe_unfinished(), Ok(false)) {
                        return retry();
                    }
                    match crate::state::with_session_history(&store, session, |store| {
                        state.advance_replacement(
                            &target,
                            &ks,
                            store,
                            session,
                            wake == ReplacementWake::ReadBack,
                        )
                    }) {
                        Ok(()) => RecoveryAttempt::Ready,
                        Err((code, detail)) => {
                            if code != "lease_acquiring" {
                                state.log_session_recovery_failure(session, &detail);
                            }
                            retry()
                        }
                    }
                }),
            );
        }
    }

    fn refresh_writer_health(
        &self,
        store: &engram_store::EngramStore,
        rows: &[engram_store::LeaseRow],
    ) {
        let session_backup = self.session_backup_status_in_rows(store, rows);
        if let Ok(mut cache) = self.health_cache.write() {
            cache.session_backup = session_backup;
        }
    }

    fn run_scheduled_session_upload(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
        force_due: bool,
    ) {
        let lane = self.session_lane_for(session_ref);
        let guard = match lane.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return,
            Err(std::sync::TryLockError::Poisoned(error)) => {
                log_recovered_lock("session_upload");
                lane.clear_poison();
                error.into_inner()
            }
        };
        // A `session.cover` pass, a handoff or a backup wipe may have taken the
        // lane first while this pass waited for a slot. Decide against current state under the lane.
        if !matches!(store.backup_wipe_unfinished(), Ok(false))
            || !matches!(store.session_cloud_writer_refusal(session_ref), Ok(None))
        {
            return;
        }
        let target = &target
            .clone()
            .with_upload_stop(self.upload_stop(ks.account_id));
        match self.release_idle_session_in_store(target, ks, session_ref, store) {
            Ok(IdleSessionRelease::Released | IdleSessionRelease::Deferred) => return,
            Ok(IdleSessionRelease::NotReady) => {}
            Err(reason) => {
                self.log_session_recovery_failure(session_ref, &reason);
                return;
            }
        }
        let Ok(Some(row)) = store.get_lease_state(session_ref) else {
            return;
        };
        if writer_deferral_blocks(store, session_ref, session::WriterDeferral::for_row(&row)) {
            return;
        }
        let Some(force_fold) =
            writer_ready_for(store, session_ref, session_recovery_now_ms(), force_due)
        else {
            return;
        };
        // This job can have waited for others while a pause began.
        if self.upload_gate().hold(ks.account_id).is_some() {
            return;
        }
        if let Err((code, detail)) =
            self.drive_scheduled_session_writer(target, ks, session_ref, force_fold, store, &guard)
        {
            if !session_uploads_wait(&code) {
                self.log_session_recovery_failure(
                    session_ref,
                    &format!("writer: {code}: {detail}"),
                );
            }
        } else if let Err(reason) =
            self.release_idle_session_in_store(target, ks, session_ref, store)
        {
            self.log_session_recovery_failure(session_ref, &reason);
        }
    }
}

/// Whether a failed idle release is still waiting out its backoff. An
/// unreadable journal does not hold the release back: the release reads the
/// journal itself and reports that failure.
fn idle_release_backing_off(store: &engram_store::EngramStore, id: [u8; 16], now: u64) -> bool {
    read_fold_journal(store, id)
        .ok()
        .and_then(|journal| journal.idle_release_retry)
        .is_some_and(|retry| writer_wait_running(retry.not_before_unix_ms, now))
}

/// A writer returning to a conversation should not wait out an idle release's
/// backoff. Only a release marked for the current term may be retried this way.
pub(crate) fn wake_uncertain_idle_release(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
) -> Result<bool, String> {
    let _journal = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
    let Some(row) = store
        .get_lease_state(session_ref)
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    if !matches!(
        row.state,
        engram_store::LeaseState::Handoff | engram_store::LeaseState::Ambiguous
    ) {
        return Ok(false);
    }
    let mut journal = read_fold_journal(store, session_ref)?;
    if journal.idle_release_term.is_none() || journal.idle_release_term != row.classification_term {
        return Ok(false);
    }
    if journal.idle_release_retry.take().is_some() {
        write_fold_journal(store, session_ref, &journal)?;
    }
    SESSION_WRITER_WAKE.notify_one();
    Ok(true)
}

/// Replace the idle release backoff, writing the journal only if it changes.
fn update_idle_release_retry(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    next: impl FnOnce(Option<WriterRetry>) -> Option<WriterRetry>,
) -> Result<(), String> {
    let _journal = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
    let mut journal = read_fold_journal(store, session_ref)?;
    let previous = journal.idle_release_retry;
    journal.idle_release_retry = next(previous);
    if previous.is_none() && journal.idle_release_retry.is_none() {
        return Ok(());
    }
    write_fold_journal(store, session_ref, &journal)
}

// A quota-blocked receiver still checks for room for the replacement it
// deferred at activation; this does not enable ordinary quota-blocked uploads.
fn writer_deferral_blocks(
    store: &engram_store::EngramStore,
    id: [u8; 16],
    reason: Option<session::WriterDeferral>,
) -> bool {
    match reason {
        None => false,
        Some(session::WriterDeferral::PublicationBlocked(
            engram_store::LeasePubOk::QuotaBlocked,
        )) => !store
            .deferred_receiver_replacement(id)
            .is_ok_and(|mark| mark.is_some()),
        Some(_) => true,
    }
}

pub(super) fn writer_ready(
    store: &engram_store::EngramStore,
    id: [u8; 16],
    now: u64,
) -> Option<bool> {
    writer_ready_for(store, id, now, false)
}

fn writer_ready_for(
    store: &engram_store::EngramStore,
    id: [u8; 16],
    now: u64,
    force_due: bool,
) -> Option<bool> {
    let journal = read_fold_journal(store, id).ok()?;
    if journal.writer_stop().is_some()
        || journal
            .writer_retry
            .is_some_and(|retry| writer_wait_running(retry.not_before_unix_ms, now))
        || (journal.replan_pending
            && store
                .writer_schedule(id)
                .ok()
                .flatten()
                .is_some_and(|(at, _)| writer_wait_running(at, now)))
    {
        return None;
    }
    if journal.history_unrepairable.is_some() {
        return Some(!session_trim_pending(store, id).unwrap_or(false));
    }
    let pending = store.session_wal_watermark(id).unwrap_or(0) > journal.confirmed_last_seq;
    let recovering = journal.checkpoint_batch.is_some()
        || store.pending_writer_fold_plan(id).ok().flatten().is_some()
        || store.session_cas_intent_v3(id).ok().flatten().is_some()
        || store
            .deferred_receiver_replacement(id)
            .ok()
            .flatten()
            .is_some();
    // A takeover can set a compaction cursor to finish cleanup below a signed
    // floor. It needs a writer pass even with no new records or local discard.
    if !force_due
        && journal.writer_retry.is_none()
        && !recovering
        && !journal.replan_pending
        && !store.session_discard_upload_pending(id).unwrap_or(false)
        && !session_flush_due(&journal, pending, now)
        && store.compaction_cursor(id).ok().flatten().is_none()
    {
        return None;
    }
    let force_fold = journal.flush_requested
        || journal.replan_pending
        || journal.writer_retry.is_some_and(|retry| retry.force_fold);
    Some(force_fold && !session_trim_pending(store, id).unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clock is right again before the first of these waits ends. None of
    /// them may last the day that it was ahead by.
    #[test]
    fn a_wait_that_began_while_the_clock_was_a_day_ahead_ends_on_time() {
        let state = EngramState::default();
        let mut scheduler = SessionWriterScheduler::default();
        let [moved, held_elsewhere, failed] = [[1; 16], [2; 16], [3; 16]];
        // The process runs already when somebody changes the clock.
        session_wait_now_ms();

        WALL_CLOCK_AHEAD_MS.set(24 * 60 * 60 * 1_000);
        scheduler.pause_bind(moved, true);
        scheduler.pause_foreign_bind(held_elsewhere);
        // A check that ends without a result is tried again later.
        let check = state.session_background.verification.reserve(failed, 1);
        drop(check.unwrap());
        state.apply_finished_verifications(&mut scheduler, &mut Default::default());
        WALL_CLOCK_AHEAD_MS.set(0);

        let left = |deadline: u64| deadline.saturating_sub(session_wait_now_ms());
        assert!(left(scheduler.retry_after[&moved]) <= 1_000);
        for deadline in [
            scheduler.foreign_binds[&held_elsewhere].0,
            scheduler.retry_after[&failed],
        ] {
            assert!((15_000..=30_000).contains(&left(deadline)));
        }
        let wake = scheduler.next_retry_at().unwrap();
        assert!(wake <= tokio::time::Instant::now() + std::time::Duration::from_secs(1));
    }

    /// The clock that shows the time goes on while the computer sleeps, and the
    /// other one doesn't.
    #[test]
    fn a_wait_also_ends_while_the_computer_sleeps() {
        let mut scheduler = SessionWriterScheduler::default();
        let held_elsewhere = [1; 16];
        scheduler.pause_foreign_bind(held_elsewhere);
        let deadline = scheduler.foreign_binds[&held_elsewhere].0;
        assert!(deadline > session_wait_now_ms());
        WALL_CLOCK_AHEAD_MS.set(60 * 60 * 1_000);
        let after_waking = session_wait_now_ms();
        WALL_CLOCK_AHEAD_MS.set(0);
        assert!(after_waking >= deadline);
    }

    #[test]
    fn the_clock_of_the_waits_follows_the_clock_that_says_more() {
        let secs = std::time::Duration::from_secs;
        let started = std::time::Instant::now();
        let mut clock = WaitClock {
            now: secs(1_000),
            wall: secs(1_000),
            monotonic: started,
        };
        for (wall, awake, now, what) in [
            (1_010, 10, 1_010, "both go on"),
            (4_610, 20, 4_610, "an hour of sleep"),
            (610, 30, 4_620, "the clock is put back"),
            (640, 60, 4_650, "and goes on from there"),
        ] {
            assert_eq!(
                clock.read(secs(wall), started + secs(awake)),
                secs(now),
                "{what}"
            );
        }
    }

    #[test]
    fn the_pause_after_a_failed_look_at_a_wipe_counts_from_the_end_of_the_look() {
        let _kdf = crate::test_support::kdf();
        let (path, state) = crate::test_support::ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        const SLOW: std::time::Duration = std::time::Duration::from_millis(1_500);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            crate::test_support::mock_read_request(&mut stream);
            std::thread::sleep(SLOW);
            // No token in it, so the look fails.
            crate::test_support::mock_respond(&mut stream, "application/json", b"{}");
        });
        let target = cloud::CloudTarget::new(url, String::new(), None);
        let store = state.store.as_ref().unwrap();
        let ks = state.enrollment().unwrap();
        let mut scheduler = SessionWriterScheduler::default();
        let began = session_wait_now_ms();
        assert!(!state.adopt_pending_wipe(&target, &mut scheduler, store, ks));
        server.join().unwrap();
        let again = scheduler.wipe_recheck_at.expect("the look failed");
        let pause = SLOW + crate::backup_wipe::WIPE_RECHECK;
        assert!(again >= began + pause.as_millis() as u64);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// The first one holds back every conversation for up to an hour. The other one
    /// holds back the cleanup after a move.
    #[test]
    fn the_waits_for_a_wipe_and_for_moved_conversations_also_end_during_sleep() {
        let _kdf = crate::test_support::kdf();
        let (path, state) = crate::test_support::ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        // No token in any of the answers, so every look fails.
        let (url, requests) = crate::test_support::health_double(vec![(200, "{}".into()); 8]);
        let target = cloud::CloudTarget::new(url, String::new(), None);
        let store = state.store.as_ref().unwrap();
        let mut scheduler = SessionWriterScheduler::default();
        let mut look = || {
            let ks = state.enrollment().unwrap();
            assert!(!state.adopt_pending_wipe(&target, &mut scheduler, store, ks));
            assert!(scheduler.pending_binding_repairs(store).is_none());
            (
                requests.load(std::sync::atomic::Ordering::SeqCst),
                scheduler.binding_repair_rescan_at.expect("nothing moved"),
            )
        };
        let (asked, rescan_at) = look();
        assert!(asked > 0);
        assert_eq!(look(), (asked, rescan_at), "both waits have begun");
        WALL_CLOCK_AHEAD_MS.set(60 * 60 * 1_000);
        let after_waking = look();
        WALL_CLOCK_AHEAD_MS.set(0);
        assert!(after_waking.0 > asked);
        assert!(after_waking.1 > rescan_at);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}
