use std::cell::Cell;
use std::sync::{Condvar, LockResult, Mutex, MutexGuard, PoisonError, TryLockError, TryLockResult};

#[derive(Clone, Copy)]
pub(crate) enum DoorVerification {
    IdleWake,
    Takeover,
    ForeignHolder,
}

#[derive(Default)]
struct Verification {
    queued: Option<DoorVerification>,
    running: bool,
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
        let verification = self.lane.verification();
        drop(self.upload.take());
        self.lane.changed.notify_all();
        drop(verification);
        // Recovery uses try_lock: waking it before unlocking could defer the
        // session until the next periodic scheduler tick.
        if self.wake_scheduler.get() {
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

    pub(crate) fn verification_pending(&self) -> bool {
        let verification = self.verification();
        verification.queued.is_some() || verification.running
    }

    pub(crate) fn has_queued_verification(&self) -> bool {
        self.verification().queued.is_some()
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

    pub(crate) fn begin_verification(&self) -> VerificationGuard<'_> {
        self.lane.verification().running = true;
        self.lane.changed.notify_all();
        VerificationGuard(self.lane)
    }
}
