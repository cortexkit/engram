//! Session verification and upload passes the writer scheduler starts without waiting.
//!
//! History verification can read a session's whole folded history from the
//! cloud, one slab at a time. Each read is bounded, the walk as a whole is not:
//! on a slow link it can run for many minutes. Run inside the writer tick, one
//! such walk held every other session's recovery, the drain of sessions that
//! waited for the previous instance's device lease, idle release and uploads.
//! The tick hands each verification or upload to its own job, at most
//! `JOB_WIDTH` at a time in each queue, and goes on with the rest of its work.
//!
//! A job owns the session's upload lane for its whole run, exactly as the tick
//! did, so no upload, handoff or other lane holder can act on the session while
//! it is verified, and verification itself rechecks lease authority before it
//! activates the session.

use crate::*;
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};

pub(super) const RECOVERY_WIDTH: usize = JOB_WIDTH;
const JOB_WIDTH: usize = 4;

/// The outcome of one session's recovery attempt, as the scheduler records it.
pub(crate) enum RecoveryAttempt {
    Ready,
    /// Try again later; `Some` is the earliest time to retry, by
    /// `session_wait_now_ms`.
    Deferred(Option<u64>),
    /// The lease is bound to this process and its history must be verified
    /// before admission opens. The scheduler starts a verification job.
    Verify(super::scheduler::VerificationPlan),
}

pub(crate) struct SessionBackground {
    pub(crate) cut_owners: crate::session_door::cut_owner::Checks,
    pub(crate) verification: Arc<SessionJobs>,
    pub(crate) uploads: Arc<SessionJobs>,
    pub(crate) journals: Arc<SessionJobs>,
    pub(super) journal_cadence: super::journal_writer::Cadence,
    pub(crate) first_copy_room: super::container_replacement::room::FirstCopyRoom,
    worker_tokens: Mutex<Option<(String, Arc<cloud::WorkerTokenCache>)>>,
    cloud_history: Mutex<VecDeque<CloudHistoryRequest>>,
    /// Idle conversations whose lease can only be given back after one more
    /// upload, which waits. Known here so that they aren't looked up in the
    /// cloud again and again meanwhile.
    release_needs_upload: Mutex<HashSet<[u8; 16]>>,
}

impl Default for SessionBackground {
    fn default() -> Self {
        Self {
            cut_owners: Default::default(),
            verification: Arc::new(SessionJobs::new(JobKind::Verify)),
            uploads: Arc::new(SessionJobs::new(JobKind::Upload)),
            journals: Arc::new(SessionJobs::new(JobKind::Journal)),
            journal_cadence: Default::default(),
            first_copy_room: Default::default(),
            worker_tokens: Mutex::new(None),
            cloud_history: Mutex::default(),
            release_needs_upload: Mutex::default(),
        }
    }
}

impl SessionBackground {
    pub(crate) fn request_cloud_history(&self, request: CloudHistoryRequest) {
        let mut pending = self.cloud_history();
        if !self.verification.is_scheduled(request.session)
            && !pending.iter().any(|work| work.session == request.session)
        {
            pending.push_back(request);
            crate::SESSION_WRITER_WAKE.notify_one();
        }
    }

    pub(crate) fn cloud_history_pending(&self, session: [u8; 16]) -> bool {
        self.cloud_history()
            .iter()
            .any(|work| work.session == session)
            || self.verification.is_scheduled(session)
    }

    pub(super) fn cloud_history(&self) -> std::sync::MutexGuard<'_, VecDeque<CloudHistoryRequest>> {
        self.cloud_history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn release_needs_upload(&self) -> std::sync::MutexGuard<'_, HashSet<[u8; 16]>> {
        self.release_needs_upload
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Renewals and participant doors build targets with different request
    /// policies. Share their worker token for the same endpoint; the token
    /// cache also checks the device, control head and generation on lookup.
    pub(crate) fn worker_tokens(&self, base_url: &str) -> Arc<cloud::WorkerTokenCache> {
        let mut slot = self
            .worker_tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match slot.as_ref() {
            Some((url, tokens)) if url == base_url => Arc::clone(tokens),
            _ => {
                let tokens = cloud::WorkerTokenCache::shared();
                *slot = Some((base_url.to_owned(), Arc::clone(&tokens)));
                tokens
            }
        }
    }
}

/// A door found a free conversation with no history in the local store. Keep
/// only the identity and caller; the job must check the cloud again under the
/// session's lane before it can bind.
pub(crate) struct CloudHistoryRequest {
    pub(crate) session: [u8; 16],
    pub(crate) account: [u8; 16],
    pub(crate) device: [u8; 16],
    pub(crate) module: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobKind {
    Verify,
    Upload,
    Journal,
}

/// A bounded FIFO queue and the verification results the scheduler has yet to apply.
pub(crate) struct SessionJobs {
    state: Mutex<JobsState>,
    changed: Condvar,
    kind: JobKind,
}

#[derive(Default)]
struct JobsState {
    running: HashSet<[u8; 16]>,
    waiting: VecDeque<([u8; 16], PendingJob)>,
    finished: Vec<([u8; 16], RecoveryAttempt)>,
    stopping: bool,
}

struct PendingJob {
    // The state owns the queue. Waiting jobs must not keep the state alive.
    state: Weak<EngramState>,
    run: VerificationJob,
}

impl SessionJobs {
    fn new(kind: JobKind) -> Self {
        Self {
            state: Mutex::new(JobsState::default()),
            changed: Condvar::new(),
            kind,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, JobsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reserve one of `width` job slots for `session`. Never reserves a second
    /// job for a session that already has one, or any job once stopping.
    #[cfg(test)]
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

    fn enqueue(self: &Arc<Self>, session: [u8; 16], job: PendingJob) {
        self.enqueue_with_width(session, job, JOB_WIDTH);
    }

    fn enqueue_with_width(self: &Arc<Self>, session: [u8; 16], job: PendingJob, width: usize) {
        let mut state = self.state();
        if state.stopping || state.is_scheduled(session) {
            return;
        }
        if state.running.len() >= width {
            state.waiting.push_back((session, job));
        } else {
            state.running.insert(session);
            drop(state);
            self.start(session, job);
        }
    }

    pub(super) fn is_scheduled(&self, session: [u8; 16]) -> bool {
        self.state().is_scheduled(session)
    }

    pub(crate) fn cancel_waiting(&self, session: [u8; 16]) {
        self.state().waiting.retain(|(id, _)| *id != session);
    }

    pub(super) fn clear_waiting(&self) {
        self.state().waiting.clear();
    }

    fn finish(self: &Arc<Self>, session: [u8; 16], attempt: RecoveryAttempt) {
        if let Some((session, job)) = self.finish_and_reserve_next(session, attempt) {
            self.start(session, job);
        }
    }

    fn finish_and_reserve_next(
        &self,
        session: [u8; 16],
        attempt: RecoveryAttempt,
    ) -> Option<([u8; 16], PendingJob)> {
        let next = {
            let mut state = self.state();
            state.running.remove(&session);
            if self.kind == JobKind::Verify {
                state.finished.push((session, attempt));
            }
            // Refill the slot before releasing the lock: the writer can be
            // blocked in cloud I/O and cannot be responsible for dispatch.
            let next = state.waiting.pop_front();
            if let Some((session, _)) = &next {
                state.running.insert(*session);
            }
            next
        };
        self.changed.notify_all();
        // After freeing the slot the scheduler can apply a verification result
        // or give a backlogged writer another turn.
        crate::SESSION_WRITER_WAKE.notify_one();
        next
    }

    fn start(self: &Arc<Self>, mut session: [u8; 16], mut job: PendingJob) {
        loop {
            let jobs = Arc::clone(self);
            let (thread, description) = match self.kind {
                JobKind::Verify => ("engram-session-verify", "session verification"),
                JobKind::Upload => ("engram-session-upload", "session upload"),
                JobKind::Journal => ("engram-session-journal", "conversation journal"),
            };
            let spawned = std::thread::Builder::new()
                .name(thread.into())
                .spawn(move || {
                    let reservation = Reservation {
                        jobs: Arc::clone(&jobs),
                        session,
                        attempt: None,
                    };
                    // Protect before the job touches any state. Building the
                    // reservation first means a failed protection panics like
                    // any failed job: the slot is freed and the session retried
                    // later, never left marked as running.
                    crate::thread_protection::protect_current_thread(description);
                    let attempt = match job.state.upgrade() {
                        Some(state) if !jobs.stopping() => run_job(&state, &jobs, job.run),
                        _ => RecoveryAttempt::Deferred(None),
                    };
                    // Release the state, and with it the store, before the
                    // result is visible: shutdown waits on the result.
                    reservation.complete(attempt);
                });
            let Err(error) = spawned else {
                return;
            };
            tracing::error!(
                detail = %description,
                error = %error,
                "could not start background work for a session"
            );
            let Some(next) = self.finish_and_reserve_next(session, retry_failed_job()) else {
                return;
            };
            (session, job) = next;
        }
    }

    /// Results of jobs that finished since the last call.
    pub(crate) fn take_finished(&self) -> Vec<([u8; 16], RecoveryAttempt)> {
        std::mem::take(&mut self.state().finished)
    }

    pub(crate) fn stopping(&self) -> bool {
        self.state().stopping
    }

    #[cfg(test)]
    pub(crate) fn running_count(&self) -> usize {
        self.state().running.len()
    }

    #[cfg(test)]
    pub(crate) fn wait_until_idle(&self) {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.state(), std::time::Duration::from_secs(30), |state| {
                !state.running.is_empty()
            })
            .unwrap_or_else(PoisonError::into_inner);
        assert!(state.running.is_empty(), "verification jobs did not drain");
    }

    /// Cancel waiting jobs and wait up to `budget` for active jobs. Verification
    /// stops at its next record; uploads finish their current journaled pass.
    /// Returns how many jobs are still running when the budget expires.
    pub(crate) fn stop(&self, budget: std::time::Duration) -> usize {
        let mut state = self.state();
        state.stopping = true;
        state.waiting.clear();
        let (state, _) = self
            .changed
            .wait_timeout_while(state, budget, |state| !state.running.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        state.running.len()
    }
}

impl JobsState {
    fn is_scheduled(&self, session: [u8; 16]) -> bool {
        self.running.contains(&session) || self.waiting.iter().any(|(id, _)| *id == session)
    }
}

/// One reserved job slot. Completing it records the job's result; dropping it
/// without a result (the job panicked) records a retry in thirty seconds so the
/// session is never left marked as running.
pub(crate) struct Reservation {
    jobs: Arc<SessionJobs>,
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
        let attempt = self.attempt.take().unwrap_or_else(retry_failed_job);
        self.jobs.finish(self.session, attempt);
    }
}

fn retry_failed_job() -> RecoveryAttempt {
    RecoveryAttempt::Deferred(Some(
        super::scheduler::session_wait_now_ms().saturating_add(30_000),
    ))
}

thread_local! {
    /// The job registry of the verification running on this thread, so deep
    /// verification code can see a shutdown without threading it through.
    static RUNNING_JOB: std::cell::RefCell<Option<Arc<SessionJobs>>> =
        const { std::cell::RefCell::new(None) };
}

/// Whether the verification running on this thread has been asked to stop.
/// Always false outside a verification job.
pub(crate) fn verification_stopping() -> bool {
    RUNNING_JOB.with(|job| {
        job.borrow()
            .as_ref()
            .is_some_and(|jobs| jobs.kind == JobKind::Verify && jobs.stopping())
    })
}

struct RunningJobScope;

impl RunningJobScope {
    fn enter(jobs: &Arc<SessionJobs>) -> Self {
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
pub(crate) type UploadJob = Box<dyn FnOnce(&EngramState) + Send>;
type JournalJob = Box<dyn FnOnce(&EngramState, &dyn JobSpawner) + Send>;

/// Where the writer tick starts verification jobs.
pub(crate) trait JobSpawner {
    fn schedule(&self, session: [u8; 16], job: VerificationJob);
    fn schedule_upload(&self, session: [u8; 16], job: UploadJob);
    fn schedule_journal(&self, account: [u8; 16], job: JournalJob);
    /// Wait for the jobs this spawner started. The daemon's spawner does not
    /// wait: its jobs outlive the tick.
    fn settle(&self);
}

fn run_job(state: &EngramState, jobs: &Arc<SessionJobs>, job: VerificationJob) -> RecoveryAttempt {
    let _scope = RunningJobScope::enter(jobs);
    job(state)
}

/// Runs jobs on threads of their own that outlive the tick. Used by the
/// daemon's writer loop.
pub(crate) struct DetachedSpawner {
    pub(crate) state: Arc<EngramState>,
}

impl JobSpawner for DetachedSpawner {
    fn schedule(&self, session: [u8; 16], job: VerificationJob) {
        self.state.session_background.verification.enqueue(
            session,
            PendingJob {
                state: Arc::downgrade(&self.state),
                run: job,
            },
        );
    }

    fn schedule_upload(&self, session: [u8; 16], job: UploadJob) {
        self.state.session_background.uploads.enqueue(
            session,
            PendingJob {
                state: Arc::downgrade(&self.state),
                run: Box::new(move |state| {
                    job(state);
                    RecoveryAttempt::Ready
                }),
            },
        );
    }

    fn schedule_journal(&self, account: [u8; 16], job: JournalJob) {
        let state = Arc::downgrade(&self.state);
        self.state.session_background.journals.enqueue_with_width(
            account,
            PendingJob {
                state: state.clone(),
                run: Box::new(move |current| {
                    if let Some(state) = state.upgrade() {
                        job(current, &DetachedSpawner { state });
                    }
                    RecoveryAttempt::Ready
                }),
            },
            1,
        );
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
    fn schedule(&self, session: [u8; 16], job: VerificationJob) {
        let jobs = &self.state.session_background.verification;
        let reservation = jobs.reserve(session, RECOVERY_WIDTH).or_else(|| {
            self.settle();
            jobs.reserve(session, RECOVERY_WIDTH)
        });
        if let Some(reservation) = reservation {
            self.pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((reservation, job));
        }
    }

    fn schedule_upload(&self, _session: [u8; 16], job: UploadJob) {
        job(self.state);
    }

    fn schedule_journal(&self, _account: [u8; 16], job: JournalJob) {
        job(self.state, self);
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
        let jobs = Arc::new(SessionJobs::new(JobKind::Verify));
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
        let jobs = Arc::new(SessionJobs::new(JobKind::Verify));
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

    /// A backup before them changes nothing for a conversation's own checks and
    /// uploads.
    #[test]
    fn session_jobs_are_never_lowered() {
        let state = Arc::new(EngramState::default());
        let spawner = DetachedSpawner {
            state: Arc::clone(&state),
        };
        crate::backup_thread::run(|| {
            assert!(engram_core::low_priority::system_says_lowered());
        });
        let (sender, lowered) = std::sync::mpsc::channel();
        let upload = sender.clone();
        spawner.schedule(
            [1; 16],
            Box::new(move |_| {
                let _ = sender.send(engram_core::low_priority::system_says_lowered());
                RecoveryAttempt::Ready
            }),
        );
        spawner.schedule_upload(
            [2; 16],
            Box::new(move |_| {
                let _ = upload.send(engram_core::low_priority::system_says_lowered());
            }),
        );
        assert_eq!(lowered.iter().take(2).collect::<Vec<_>>(), [false, false]);
    }

    #[test]
    fn shutdown_waits_for_an_active_upload_without_starting_queued_uploads() {
        use std::{sync::mpsc, time::Duration};

        let state = Arc::new(EngramState::default());
        let jobs = &state.session_background.uploads;
        let (started, active) = mpsc::channel();
        let (release, finish) = mpsc::channel();
        jobs.enqueue_with_width(
            [1; 16],
            PendingJob {
                state: Arc::downgrade(&state),
                run: Box::new(move |_| {
                    started.send(()).unwrap();
                    finish.recv().unwrap();
                    RecoveryAttempt::Ready
                }),
            },
            1,
        );
        active.recv_timeout(Duration::from_secs(5)).unwrap();
        let (unexpected, queued_started) = mpsc::channel();
        for id in [[2; 16], [3; 16]] {
            let unexpected = unexpected.clone();
            jobs.enqueue_with_width(
                id,
                PendingJob {
                    state: Arc::downgrade(&state),
                    run: Box::new(move |_| {
                        unexpected.send(id).unwrap();
                        RecoveryAttempt::Ready
                    }),
                },
                1,
            );
        }
        assert_eq!(jobs.state().waiting.len(), 2);
        let stopper = {
            let jobs = Arc::clone(jobs);
            std::thread::spawn(move || jobs.stop(Duration::from_secs(10)))
        };
        while !jobs.stopping() {
            std::thread::yield_now();
        }
        assert_eq!(jobs.running_count(), 1);
        assert!(jobs.state().waiting.is_empty());
        assert!(!stopper.is_finished());
        release.send(()).unwrap();
        assert_eq!(stopper.join().unwrap(), 0);
        assert!(queued_started.try_recv().is_err());
    }
}
