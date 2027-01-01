use std::sync::{
    Arc, Condvar, LockResult, Mutex, MutexGuard, PoisonError, TryLockError, TryLockResult,
};
use std::{cell::Cell, collections::HashMap};

pub(crate) type SessionLanes = Mutex<HashMap<[u8; 16], Arc<SessionLane>>>;

pub(crate) fn for_session(lanes: &SessionLanes, session: [u8; 16]) -> Arc<SessionLane> {
    let mut registry = lanes.lock().unwrap_or_else(|error| {
        crate::log_recovered_lock("session_upload_registry");
        lanes.clear_poison();
        error.into_inner()
    });
    Arc::clone(registry.entry(session).or_default())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DoorVerification {
    IdleWake,
    /// This process resuming its own lease after a restart: the door either
    /// demoted an Active or Uncertain row this process held no binding for,
    /// or resumed an acquisition this process's restart recovery left
    /// ambiguous. Verified with the history receipt, like scheduler recovery.
    Restart,
    Takeover,
    ForeignHolder,
}

#[derive(Default)]
struct Verification {
    queued: Option<DoorVerification>,
    running: bool,
    /// Set when this process starts resuming its own lease after a restart
    /// and cleared when verification succeeds. It never outlives the process:
    /// it only lets the door choose the receipt-verified job. The receipt
    /// itself decides whether history can be reused, and every event that
    /// invalidates it (handoff, forced or foreign loss, import, trim, prune,
    /// clear, wipe) deletes it, so a stale mark falls back to a full walk.
    restart_resume: bool,
    /// Set by the writer scheduler when it skipped this session because
    /// another holder had the lane while the session had work due. The
    /// holder's release then wakes the scheduler instead of leaving the work
    /// for the next periodic tick.
    wake_on_release: bool,
    /// The account state under which this process last parked the session,
    /// because its history failed the check. See `EngramState::parked_check_due`.
    parked_under: Option<[u8; 32]>,
}

#[derive(Default)]
pub(crate) struct SessionLane {
    upload: Mutex<()>,
    verification: Mutex<Verification>,
    changed: Condvar,
}

pub(crate) struct UploadGuard<'a> {
    lane: &'a SessionLane,
    upload: Option<MutexGuard<'a, ()>>,
    wake_scheduler: Cell<bool>,
}

impl Drop for UploadGuard<'_> {
    fn drop(&mut self) {
        // Publish the unlock under the same mutex a door waiter uses, so it
        // cannot miss either the unlock or a verification starting next.
        let mut verification = self.lane.verification();
        let wake = std::mem::take(&mut verification.wake_on_release) || self.wake_scheduler.get();
        drop(self.upload.take());
        self.lane.changed.notify_all();
        drop(verification);
        // Recovery uses try_lock: waking it before unlocking could defer the
        // session until the next periodic scheduler tick.
        if wake {
            crate::SESSION_WRITER_WAKE.notify_one();
        }
    }
}

pub(crate) struct VerificationGuard<'a>(&'a SessionLane);

impl Drop for VerificationGuard<'_> {
    fn drop(&mut self) {
        self.0.verification().running = false;
    }
}

impl SessionLane {
    fn verification(&self) -> MutexGuard<'_, Verification> {
        self.verification
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn guard<'a>(&'a self, upload: MutexGuard<'a, ()>) -> UploadGuard<'a> {
        UploadGuard {
            lane: self,
            upload: Some(upload),
            wake_scheduler: Cell::new(false),
        }
    }

    pub(crate) fn lock(&self) -> LockResult<UploadGuard<'_>> {
        self.upload
            .lock()
            .map(|guard| self.guard(guard))
            .map_err(|error| PoisonError::new(self.guard(error.into_inner())))
    }

    pub(crate) fn try_lock(&self) -> TryLockResult<UploadGuard<'_>> {
        match self.upload.try_lock() {
            Ok(guard) => Ok(self.guard(guard)),
            Err(TryLockError::Poisoned(error)) => Err(TryLockError::Poisoned(PoisonError::new(
                self.guard(error.into_inner()),
            ))),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
        }
    }

    pub(crate) fn clear_poison(&self) {
        self.upload.clear_poison();
    }

    /// For a scheduler that found the lane held while the session had work
    /// due: wake the scheduler when the holder releases the lane, or at once
    /// if it already has. The check and the request share the mutex the
    /// release takes before unlocking, so a release cannot slip between them.
    pub(crate) fn wake_scheduler_when_released(&self) {
        let mut verification = self.verification();
        if !matches!(self.upload.try_lock(), Err(TryLockError::WouldBlock)) {
            drop(verification);
            crate::SESSION_WRITER_WAKE.notify_one();
        } else {
            verification.wake_on_release = true;
        }
    }

    pub(crate) fn verification_pending(&self) -> bool {
        let verification = self.verification();
        verification.queued.is_some() || verification.running
    }

    pub(crate) fn has_queued_verification(&self) -> bool {
        self.verification().queued.is_some()
    }

    pub(crate) fn restart_resume(&self) -> bool {
        self.verification().restart_resume
    }

    pub(crate) fn set_restart_resume(&self, resuming: bool) {
        self.verification().restart_resume = resuming;
    }

    pub(crate) fn cancel_cloud_work(&self) {
        let mut verification = self.verification();
        verification.queued = None;
        verification.restart_resume = false;
        verification.parked_under = None;
        self.changed.notify_all();
    }

    pub(crate) fn parked_under(&self) -> Option<[u8; 32]> {
        self.verification().parked_under
    }

    pub(crate) fn note_parked(&self, control_head: [u8; 32]) {
        self.verification().parked_under = Some(control_head);
    }

    /// Wait for ordinary lane holders, but not for a verification queued by
    /// the holder or started by the scheduler while the door is waiting.
    pub(crate) fn lock_for_door(&self) -> LockResult<Option<UploadGuard<'_>>> {
        let mut verification = self.verification();
        loop {
            if verification.queued.is_some() || verification.running {
                return Ok(None);
            }
            match self.try_lock() {
                Ok(guard) => return Ok(Some(guard)),
                Err(TryLockError::Poisoned(error)) => {
                    return Err(PoisonError::new(Some(error.into_inner())));
                }
                Err(TryLockError::WouldBlock) => {
                    verification = self
                        .changed
                        .wait(verification)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        }
    }
}

impl UploadGuard<'_> {
    pub(crate) fn queue_verification(&self, job: DoorVerification) {
        self.lane.verification().queued.get_or_insert(job);
        self.lane.changed.notify_all();
        self.wake_scheduler_on_release();
    }

    pub(crate) fn wake_scheduler_on_release(&self) {
        self.wake_scheduler.set(true);
    }

    pub(crate) fn queued_verification(&self) -> Option<DoorVerification> {
        self.lane.verification().queued
    }

    pub(crate) fn clear_queued_verification(&self) {
        self.lane.verification().queued = None;
    }

    pub(crate) fn mark_restart_resume(&self) {
        self.lane.set_restart_resume(true);
    }

    pub(crate) fn clear_restart_resume(&self) {
        self.lane.set_restart_resume(false);
    }

    pub(crate) fn begin_verification(&self) -> VerificationGuard<'_> {
        self.lane.verification().running = true;
        self.lane.changed.notify_all();
        VerificationGuard(self.lane)
    }
}
