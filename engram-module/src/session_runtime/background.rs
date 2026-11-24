//! Session work the writer scheduler starts but does not wait for.
//!
//! History verification can read a session's whole folded history from the
//! cloud, one slab at a time. Each read is bounded, the walk as a whole is not:
//! on a slow link it can run for many minutes. Run inside the writer tick, one
//! such walk held every other session's recovery, the drain of sessions that
//! waited for the previous instance's device lease, idle release and uploads.
//! The tick therefore hands each verification to its own job, at most
//! `RECOVERY_WIDTH` at a time, and goes on with the rest of its work.
//!
//! A job owns the session's upload lane for its whole run, exactly as the tick
//! did, so no upload, handoff or other lane holder can act on the session while
//! it is verified, and verification itself rechecks lease authority before it
//! activates the session.

use crate::*;
use std::collections::HashSet;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

/// The outcome of one session's recovery attempt, as the scheduler records it.
pub(crate) enum RecoveryAttempt {
    Ready,
    /// Try again later; `Some` is the earliest time, in session clock
    /// milliseconds, at which to retry.
    Deferred(Option<u64>),
    /// The lease is bound to this process and its history must be verified
    /// before admission opens. The scheduler starts a verification job.
    Verify,
}

#[derive(Default)]
pub(crate) struct SessionBackground {
    pub(crate) verification: Arc<VerificationJobs>,
    /// The cloud target the last successful renewal tick used. Renewal builds
    /// its target afresh on every tick; carrying this one over lets the next
    /// tick reuse its worker token instead of minting a new one each time.
    pub(crate) renewal_target: Mutex<Option<cloud::CloudTarget>>,
}

/// Verification jobs that are running, and the results of finished ones the
/// scheduler has not yet applied.
#[derive(Default)]
pub(crate) struct VerificationJobs {
    state: Mutex<JobsState>,
    changed: Condvar,
}

#[derive(Default)]
struct JobsState {
    running: HashSet<[u8; 16]>,
    finished: Vec<([u8; 16], RecoveryAttempt)>,
    stopping: bool,
}

impl VerificationJobs {
    fn state(&self) -> std::sync::MutexGuard<'_, JobsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserve one of `width` job slots for `session`. When every slot is
    /// taken, either wait for one (`wait`) or give up. Never reserves a second
    /// job for a session that already has one, or any job once stopping.
    pub(crate) fn reserve(
        self: &Arc<Self>,
        session: [u8; 16],
        width: usize,
        wait: bool,
    ) -> Option<Reservation> {
        let mut state = self.state();
        loop {
            if state.stopping || state.running.contains(&session) {
                return None;
            }
            if state.running.len() < width {
                state.running.insert(session);
                return Some(Reservation {
                    jobs: Arc::clone(self),
                    session,
                    attempt: None,
                });
            }
            if !wait {
                return None;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn finish(&self, session: [u8; 16], attempt: RecoveryAttempt) {
        {
            let mut state = self.state();
            state.running.remove(&session);
            state.finished.push((session, attempt));
        }
        self.changed.notify_all();
        // The finished session may now upload, and a slot is free for the
        // next verification; neither should wait for the periodic tick.
        crate::SESSION_WRITER_WAKE.notify_one();
    }

    /// Results of jobs that finished since the last call.
    pub(crate) fn take_finished(&self) -> Vec<([u8; 16], RecoveryAttempt)> {
        std::mem::take(&mut self.state().finished)
    }

    pub(crate) fn stopping(&self) -> bool {
        self.state().stopping
    }

    /// Refuse new jobs, ask running ones to stop at their next record, and wait
    /// up to `budget` for them to end. Returns how many are still running.
    /// A job blocked in one cloud request ends when that request does, which
    /// the request timeout bounds; once stopping it will not activate its
    /// session.
    pub(crate) fn stop(&self, budget: std::time::Duration) -> usize {
        let mut state = self.state();
        state.stopping = true;
        let (state, _) = self
            .changed
            .wait_timeout_while(state, budget, |state| !state.running.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        state.running.len()
    }
}

/// One reserved job slot. Completing it records the job's result; dropping it
/// without a result (the job panicked) records a retry in thirty seconds so the
/// session is never left marked as running.
pub(crate) struct Reservation {
    jobs: Arc<VerificationJobs>,
    session: [u8; 16],
    attempt: Option<RecoveryAttempt>,
}

impl Reservation {
    pub(crate) fn complete(mut self, attempt: RecoveryAttempt) {
        self.attempt = Some(attempt);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let attempt = self.attempt.take().unwrap_or_else(|| {
            RecoveryAttempt::Deferred(Some(
                crate::session_runtime::scheduler::session_wall_now_ms().saturating_add(30_000),
            ))
        });
        self.jobs.finish(self.session, attempt);
    }
}

thread_local! {
    /// The job registry of the verification running on this thread, so deep
    /// verification code can see a shutdown without threading it through.
    static RUNNING_JOB: std::cell::RefCell<Option<Arc<VerificationJobs>>> =
        const { std::cell::RefCell::new(None) };
}

/// Whether the verification running on this thread has been asked to stop.
/// Always false outside a verification job.
pub(crate) fn verification_stopping() -> bool {
    RUNNING_JOB.with(|job| job.borrow().as_ref().is_some_and(|jobs| jobs.stopping()))
}

struct RunningJobScope;

impl RunningJobScope {
    fn enter(jobs: &Arc<VerificationJobs>) -> Self {
        RUNNING_JOB.with(|job| *job.borrow_mut() = Some(Arc::clone(jobs)));
        Self
    }
}

impl Drop for RunningJobScope {
    fn drop(&mut self) {
        RUNNING_JOB.with(|job| job.borrow_mut().take());
    }
}

/// The verification a job runs once it has its thread.
pub(crate) type VerificationJob = Box<dyn FnOnce(&EngramState) -> RecoveryAttempt + Send>;

/// Where the writer tick starts verification jobs.
pub(crate) trait JobSpawner {
    /// Whether to wait for a free job slot rather than defer the session.
    fn waits_for_slot(&self) -> bool;
    fn spawn(&self, reservation: Reservation, job: VerificationJob);
    /// Wait for the jobs this spawner started. The daemon's spawner does not
    /// wait: its jobs outlive the tick.
    fn settle(&self);
}

fn run_job(
    state: &EngramState,
    jobs: &Arc<VerificationJobs>,
    job: VerificationJob,
) -> RecoveryAttempt {
    let _scope = RunningJobScope::enter(jobs);
    job(state)
}

/// Runs jobs on threads of their own that outlive the tick. Used by the
/// daemon's writer loop.
pub(crate) struct DetachedSpawner {
    pub(crate) state: Arc<EngramState>,
}

impl JobSpawner for DetachedSpawner {
    fn waits_for_slot(&self) -> bool {
        false
    }

    fn spawn(&self, reservation: Reservation, job: VerificationJob) {
        let state = Arc::clone(&self.state);
        let jobs = Arc::clone(&state.session_background.verification);
        let spawned = std::thread::Builder::new()
            .name("engram-session-verify".into())
            .spawn(move || {
                let attempt = run_job(&state, &jobs, job);
                // Release the state, and with it the store, before the
                // result is visible: shutdown waits on the result.
                drop(state);
                reservation.complete(attempt);
            });
        if let Err(error) = spawned {
            // The reservation went with the closure and records a retry.
            eprintln!("engram: could not start session verification: {error}");
        }
    }

    fn settle(&self) {}
}

/// Runs jobs on threads scoped to one tick and joins them before the tick's
/// uploads. The tick still reaches its drain and handed-off releases while a
/// walk runs, but returns only after every job it started. Tests drive ticks
/// this way; the daemon uses `DetachedSpawner`.
#[cfg(test)]
pub(crate) struct ScopedSpawner<'scope, 'env> {
    pub(crate) scope: &'scope std::thread::Scope<'scope, 'env>,
    pub(crate) state: &'env EngramState,
    pub(crate) handles: Mutex<Vec<std::thread::ScopedJoinHandle<'scope, ()>>>,
}

#[cfg(test)]
impl JobSpawner for ScopedSpawner<'_, '_> {
    fn waits_for_slot(&self) -> bool {
        true
    }

    fn spawn(&self, reservation: Reservation, job: VerificationJob) {
        let state = self.state;
        let jobs = Arc::clone(&state.session_background.verification);
        let handle = self.scope.spawn(move || {
            let attempt = run_job(state, &jobs, job);
            reservation.complete(attempt);
        });
        self.handles
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(handle);
    }

    fn settle(&self) {
        let handles =
            std::mem::take(&mut *self.handles.lock().unwrap_or_else(PoisonError::into_inner));
        for handle in handles {
            if let Err(panic) = handle.join() {
                std::panic::resume_unwind(panic);
            }
        }
    }
}
