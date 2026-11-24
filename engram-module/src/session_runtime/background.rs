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

    /// Reserve one of `width` job slots for `session`. Never reserves a second
    /// job for a session that already has one, or any job once stopping.
    pub(crate) fn reserve(
        self: &Arc<Self>,
        session: [u8; 16],
        width: usize,
    ) -> Option<Reservation> {
        let mut state = self.state();
        if state.stopping || state.running.contains(&session) || state.running.len() >= width {
            return None;
        }
        state.running.insert(session);
        Some(Reservation {
            jobs: Arc::clone(self),
            session,
            attempt: None,
        })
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
    /// Free a job slot by finishing jobs this spawner holds back, if it can.
    /// The daemon's spawner cannot: a session waits for a later tick instead.
    fn make_room(&self) -> bool;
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
    fn make_room(&self) -> bool {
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

/// Holds jobs back until the tick settles them, after its binds, its drain of
/// previous-lease waits and its handed-off releases and before its uploads,
/// then runs them side by side and waits, so a test sees the tick's whole
/// effect when it returns. The tick's own thread runs the first job, so the
/// thread-local test hooks reach a lone verification. Tests drive ticks this
/// way; the daemon uses `DetachedSpawner`.
#[cfg(test)]
pub(crate) struct InlineSpawner<'a> {
    pub(crate) state: &'a EngramState,
    pub(crate) pending: Mutex<Vec<(Reservation, VerificationJob)>>,
}

#[cfg(test)]
impl JobSpawner for InlineSpawner<'_> {
    fn make_room(&self) -> bool {
        self.settle();
        true
    }

    fn spawn(&self, reservation: Reservation, job: VerificationJob) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((reservation, job));
    }

    fn settle(&self) {
        let state = self.state;
        let jobs = Arc::clone(&state.session_background.verification);
        let mut pending =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner))
                .into_iter();
        let Some((first, first_job)) = pending.next() else {
            return;
        };
        std::thread::scope(|scope| {
            for (reservation, job) in pending {
                let jobs = &jobs;
                scope.spawn(move || reservation.complete(run_job(state, jobs, job)));
            }
            first.complete(run_job(state, &jobs, first_job));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_refuses_new_jobs_and_waits_for_running_ones() {
        let jobs = Arc::new(VerificationJobs::default());
        let running = jobs.reserve([1; 16], 4).unwrap();
        assert!(
            jobs.reserve([1; 16], 4).is_none(),
            "one job per session at a time"
        );
        let stopper = {
            let jobs = Arc::clone(&jobs);
            std::thread::spawn(move || jobs.stop(std::time::Duration::from_secs(60)))
        };
        while !jobs.stopping() {
            std::thread::yield_now();
        }
        assert!(
            jobs.reserve([2; 16], 4).is_none(),
            "no new job once stopping"
        );
        {
            let _job = RunningJobScope::enter(&jobs);
            assert!(verification_stopping(), "a running job sees the stop");
        }
        assert!(!verification_stopping(), "only inside a job");
        running.complete(RecoveryAttempt::Ready);
        assert_eq!(stopper.join().unwrap(), 0, "stop returns once jobs end");
        let finished = jobs.take_finished();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].0, [1; 16]);
        assert!(matches!(finished[0].1, RecoveryAttempt::Ready));
    }

    #[test]
    fn a_job_that_panics_frees_its_slot_and_retries_later() {
        let jobs = Arc::new(VerificationJobs::default());
        let reservation = jobs.reserve([1; 16], 1).unwrap();
        assert!(jobs.reserve([2; 16], 1).is_none(), "the only slot is taken");
        let job = std::thread::spawn(move || {
            let _reservation = reservation;
            panic!("verification job failed");
        });
        assert!(job.join().is_err());
        let second = jobs.reserve([2; 16], 1);
        assert!(second.is_some(), "the slot was freed");
        let finished = jobs.take_finished();
        assert_eq!(finished.len(), 1);
        assert_eq!(finished[0].0, [1; 16]);
        assert!(matches!(finished[0].1, RecoveryAttempt::Deferred(Some(_))));
    }
}
