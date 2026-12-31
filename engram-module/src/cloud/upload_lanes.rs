//! Uploads one claim batch's objects over several lanes at once.
//!
//! An upload spends nearly all its time waiting for the edge's reply, so one
//! lane leaves a fast uplink idle: a 22,268-object publication took three hours
//! at 489 ms per object while the uplink could carry ten times as much.
//!
//! The thread that calls [`UploadLanes::send`] coordinates. It alone decides
//! what is sent, retried or given up, and hands every confirmed receipt to its
//! caller, so the store is never touched by a lane. A lane makes one attempt at
//! one object at a time and holds only that object's body.

use super::cut_off::{cut_off_due, CutOffClient};
use super::reservation_extension::reservation_now_ms;
use super::*;
use engram_core::backup_source::{HEADER_NAME, SEALED_LEN};
use engram_core::staging::BACKUP_SOURCE_FILE;
use std::collections::HashMap;
use std::io::{self, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

/// Objects uploaded at once. Each lane is its own connection, because the
/// client speaks HTTP/1.1, and the connection pool keeps this many idle ones.
pub(super) const UPLOAD_LANES: usize = 8;
const _: () = assert!(UPLOAD_LANES <= crate::restore_runtime::source::CLOUD_OBJECT_READS);

/// Uploads in a row that must succeed without a transport retry before a publish
/// that has lost lanes gets one back.
pub(super) const LANE_RECOVERY_UPLOADS: u32 = 100;

/// Time an upload may take when nothing else shares the uplink.
const ONE_LANE_TIMEOUT: Duration = Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS);

/// Time kept free between an upload's timeout and its claim's expiry.
const CLAIM_EXPIRY_SLACK_MS: u64 = EDGE_UPLOAD_ADMISSION_MARGIN_MS - CLOUD_REQUEST_TIMEOUT_MS;

/// How many lanes a publish starts with and how long one lane may take.
#[derive(Clone, Copy)]
pub(super) struct UploadPolicy {
    pub(super) lanes: usize,
    pub(super) one_lane_timeout: Duration,
}

#[cfg(test)]
thread_local! {
    /// Lets a test publish with other lane counts and shorter timeouts.
    pub(super) static TEST_UPLOAD_POLICY: std::cell::Cell<Option<UploadPolicy>> =
        const { std::cell::Cell::new(None) };
    /// Collects whether each lane of this thread's publishes has the lower priority.
    pub(super) static TEST_LANES_LOWERED: std::cell::RefCell<Option<std::sync::Arc<Mutex<Vec<bool>>>>> =
        const { std::cell::RefCell::new(None) };
}

impl UploadPolicy {
    pub(super) fn current() -> Self {
        #[cfg(test)]
        if let Some(policy) = TEST_UPLOAD_POLICY.get() {
            return policy;
        }
        Self {
            lanes: UPLOAD_LANES,
            one_lane_timeout: ONE_LANE_TIMEOUT,
        }
    }
}

/// One claimed object that has no upload receipt yet.
pub(super) struct PendingUpload<'a> {
    pub(super) claim: &'a client_ops::PublishClaim,
    /// The encoded claim header that authorizes this object's PUT.
    pub(super) claim_header: String,
    pub(super) claim_expires_at: u64,
}

/// An object the edge confirmed.
pub(super) struct ConfirmedUpload<'a> {
    pub(super) claim: &'a client_ops::PublishClaim,
    pub(super) receipt: [u8; 16],
    /// Attempts made before the one that succeeded.
    pub(super) retries: u32,
}

/// How a batch ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sent {
    Everything,
    /// The caller asked for a pause. Nothing is in flight, and the objects
    /// without a receipt are still to be sent.
    Paused,
}

/// The caller's answer to whether to go on uploading.
#[derive(Clone, Copy, Default)]
pub(super) struct Pause {
    /// Start nothing new, and let what is in flight finish.
    pub(super) now: bool,
    /// The upload was asked to stop at this time. That pauses too, and after a
    /// while it cuts off what is still in flight.
    pub(super) stop_since: Option<Instant>,
}

/// How often the coordinator asks for a pause while it waits for a lane.
const ASK_EVERY: Duration = Duration::from_millis(250);

/// The upload lanes of one publish.
pub(super) struct UploadLanes<'a> {
    lane: Lane<'a>,
    /// Kept across the publish's claim batches.
    limit: LaneLimit,
}

/// How many uploads may run at once.
///
/// A slow uplink has to end up with few lanes, but a stray lost connection on a
/// fast one must not slow the rest of the publish. So a loss halves the limit,
/// and a long enough run of clean uploads raises it by one.
pub(super) struct LaneLimit {
    current: usize,
    most: usize,
    clean_uploads: u32,
}

impl LaneLimit {
    pub(super) fn new(most: usize) -> Self {
        let most = most.max(1);
        Self {
            current: most,
            most,
            clean_uploads: 0,
        }
    }

    pub(super) fn current(&self) -> usize {
        self.current
    }

    fn cap(&mut self, ceiling: usize) {
        self.most = self.most.min(ceiling);
        self.current = self.current.min(self.most);
    }

    /// An upload that started under `limit` timed out or lost its connection.
    ///
    /// Uploads that fail together started under the same limit, so they halve
    /// it once between them.
    pub(super) fn lost(&mut self, limit: usize) {
        self.current = self.current.min(limit / 2).max(1);
        self.clean_uploads = 0;
    }

    /// An upload was stored, `clean` if none of its attempts was a transport
    /// loss.
    pub(super) fn stored(&mut self, clean: bool) {
        self.clean_uploads = if clean { self.clean_uploads + 1 } else { 0 };
    }

    /// Whether enough clean uploads have passed for one more lane.
    pub(super) fn may_rise(&self) -> bool {
        self.current < self.most && self.clean_uploads >= LANE_RECOVERY_UPLOADS
    }

    pub(super) fn rise(&mut self) {
        self.current += 1;
        self.clean_uploads = 0;
    }
}

/// What every lane needs to upload an object. Shared, and never changed.
struct Lane<'a> {
    target: &'a CloudTarget,
    wire: &'a CutOffClient,
    staging_dir: &'a std::path::Path,
    /// The manifest's authenticated bytes. They are uploaded as they were
    /// checked, not read from staging again.
    manifest: ([u8; 16], Bytes),
    /// Once the manifest is scheduled, even an absent value is kept for every
    /// retry in this publish. The next publish takes its own snapshot.
    manifest_source: OnceLock<Option<String>>,
    one_lane_timeout: Duration,
    token: TokenRefresh,
}

/// One object handed to a lane.
#[derive(Clone, Copy)]
struct Attempt {
    /// Position in the batch.
    index: usize,
    /// The lane limit when the attempt started.
    limit: usize,
    /// The most uploads, this one included, that can run while it does. Its
    /// timeout allows for this many.
    sharing: usize,
}

/// Why one attempt failed.
enum LaneError {
    /// The PUT timed out or its connection was lost. On a slow uplink this
    /// means too many lanes.
    LinkLost(String),
    /// The upload was asked to stop and this PUT took too long to finish. It
    /// says nothing about the uplink, and the object is sent another time.
    CutOff,
    /// Anything else, including the edge reporting that a connection behind it
    /// was lost, which says nothing about this computer's uplink.
    Other(AttemptError),
}

impl<E: Into<AttemptError>> From<E> for LaneError {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

/// Failed attempts of one object.
#[derive(Default)]
struct Tries {
    budget: RetryBudget,
    /// Attempts lost while other uploads shared the uplink. They don't count
    /// against the budget: the object is still owed every attempt it would have
    /// had with one lane. Each one halves the lane limit, so there are few.
    lost_while_sharing: u32,
    /// Whether any attempt was a transport loss, on this uplink or behind the edge.
    transport_loss: bool,
}

/// An object waiting out its backoff.
struct Waiting {
    index: usize,
    ready_at: Instant,
    charged: u32,
}

impl<'a> UploadLanes<'a> {
    pub(super) fn new(
        target: &'a CloudTarget,
        wire: &'a CutOffClient,
        staging_dir: &'a std::path::Path,
        manifest: ([u8; 16], Bytes),
        policy: UploadPolicy,
    ) -> Self {
        Self {
            lane: Lane {
                target,
                wire,
                staging_dir,
                manifest,
                manifest_source: OnceLock::new(),
                one_lane_timeout: policy.one_lane_timeout,
                token: TokenRefresh::default(),
            },
            limit: LaneLimit::new(policy.lanes.min(wire.lane_ceiling())),
        }
    }

    #[cfg(test)]
    pub(super) fn most_at_once(&self) -> usize {
        self.limit.current()
    }

    /// Upload every object in `batch`, calling `confirmed` on this thread as
    /// soon as each one is stored.
    ///
    /// The first failure, including one from `confirmed`, stops new attempts.
    /// Uploads already in flight finish and are still passed to `confirmed`
    /// before the error is returned. When several objects fail, a refusal is
    /// returned in preference to a lost connection, so a caller never retries a
    /// publish that the edge has refused.
    ///
    /// `pause` is asked on this thread several times a second. Once it says yes,
    /// no new attempt starts, and the call returns when nothing is in flight.
    pub(super) fn send(
        &mut self,
        batch: &[PendingUpload<'_>],
        confirmed: impl FnMut(ConfirmedUpload<'_>) -> Result<(), CloudError>,
        pause: impl FnMut() -> Pause,
    ) -> Result<Sent, CloudError> {
        if batch.is_empty() {
            return Ok(Sent::Everything);
        }
        let lane = &self.lane;
        let limit = &mut self.limit;
        let (jobs, queue) = mpsc::channel::<Attempt>();
        let queue = Mutex::new(queue);
        let (results, finished) = mpsc::channel();
        let priority = crate::backup_thread::SamePriority::as_this_thread();
        std::thread::scope(|scope| {
            for _ in 0..limit.most.min(batch.len()) {
                let results = results.clone();
                let queue = &queue;
                #[cfg(test)]
                let clock = TEST_RESERVATION_CLOCK.with_borrow(Clone::clone);
                #[cfg(test)]
                let lowered = TEST_LANES_LOWERED.with_borrow(Clone::clone);
                scope.spawn(move || {
                    #[cfg(test)]
                    TEST_RESERVATION_CLOCK.set(clock);
                    crate::thread_protection::protect_current_thread("backup upload");
                    priority.apply();
                    #[cfg(test)]
                    if let Some(lowered) = lowered {
                        lowered
                            .lock()
                            .unwrap()
                            .push(engram_core::low_priority::system_says_lowered());
                    }
                    loop {
                        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
                        let Ok(attempt) = job else { return };
                        // A panic has to reach the coordinator, which would
                        // otherwise wait for this result forever.
                        let outcome = catch_unwind(AssertUnwindSafe(|| {
                            lane.put(&batch[attempt.index], attempt.sharing)
                        }));
                        if results.send((attempt, outcome)).is_err() {
                            return;
                        }
                    }
                });
            }
            drop(results);
            // The coordinator owns `jobs`: returning drops it, which ends the lanes.
            Coordinator {
                batch,
                lane,
                limit,
                confirmed,
                pause,
                paused: false,
                unsent: 0..batch.len(),
                in_flight: Vec::new(),
                tries: HashMap::new(),
                waiting: Vec::new(),
                failure: None,
            }
            .run(jobs, finished)
        })
    }
}

type LaneOutcome =
    std::thread::Result<Result<engram_core::cloud::v3::publish_wire::Stored, LaneError>>;

struct Coordinator<'a, F, P> {
    batch: &'a [PendingUpload<'a>],
    lane: &'a Lane<'a>,
    limit: &'a mut LaneLimit,
    confirmed: F,
    pause: P,
    paused: bool,
    /// Objects not yet handed to a lane.
    unsent: std::ops::Range<usize>,
    in_flight: Vec<Attempt>,
    tries: HashMap<usize, Tries>,
    /// Objects to retry, the one closest to its attempt bound first.
    waiting: Vec<Waiting>,
    /// The error to return once nothing is in flight, and its object.
    failure: Option<(usize, CloudError)>,
}

impl<F, P> Coordinator<'_, F, P>
where
    F: FnMut(ConfirmedUpload<'_>) -> Result<(), CloudError>,
    P: FnMut() -> Pause,
{
    fn run(
        mut self,
        jobs: mpsc::Sender<Attempt>,
        finished: mpsc::Receiver<(Attempt, LaneOutcome)>,
    ) -> Result<Sent, CloudError> {
        let stopped = || CloudError::Http("the upload lanes stopped".into());
        loop {
            self.limit.cap(self.lane.wire.lane_ceiling());
            let pause = (self.pause)();
            self.paused |= pause.now || pause.stop_since.is_some();
            if cut_off_due(pause.stop_since) {
                self.lane.wire.cut_off();
            }
            while self.failure.is_none() && !self.paused {
                let Some(index) = self.next_object() else {
                    break;
                };
                let attempt = self.start(index);
                jobs.send(attempt).map_err(|_| stopped())?;
            }
            if self.in_flight.is_empty()
                && (self.failure.is_some() || self.paused || self.waiting.is_empty())
            {
                return match self.failure {
                    Some((_, error)) => Err(error),
                    None if self.unfinished() > 0 => Ok(Sent::Paused),
                    None => Ok(Sent::Everything),
                };
            }
            let wait = self.next_retry_at().map_or(ASK_EVERY, |at| {
                at.saturating_duration_since(Instant::now()).min(ASK_EVERY)
            });
            let (attempt, outcome) = match finished.recv_timeout(wait) {
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                result => result.map_err(|_| stopped())?,
            };
            self.in_flight
                .retain(|running| running.index != attempt.index);
            self.settle(attempt, outcome);
            self.raise_limit();
        }
    }

    /// Objects of this batch that have not been stored.
    fn unfinished(&self) -> usize {
        self.in_flight.len() + self.waiting.len() + self.unsent.len()
    }

    fn start(&mut self, index: usize) -> Attempt {
        if self.batch[index].claim.object_id == self.lane.manifest.0 {
            self.lane
                .manifest_source
                .get_or_init(|| staged_backup_source(self.lane.staging_dir));
        }
        let limit = self.limit.current();
        // Beside other uploads, leave room for the lane that may be added
        // while this one runs. A single lane needs none: when its limit rises,
        // nothing is in flight.
        let could_run = if limit == 1 {
            1
        } else {
            (limit + 1).min(self.limit.most)
        };
        let attempt = Attempt {
            index,
            limit,
            // This object has left `waiting` or `unsent` and is not yet in flight.
            sharing: could_run.min(self.unfinished() + 1),
        };
        self.in_flight.push(attempt);
        attempt
    }

    /// Add a lane when enough clean uploads have passed, unless an upload in
    /// flight has a timeout that doesn't allow for it. That one finishes first.
    fn raise_limit(&mut self) {
        if self.failure.is_some() || !self.limit.may_rise() {
            return;
        }
        let could_run = (self.limit.current() + 1).min(self.unfinished());
        if self
            .in_flight
            .iter()
            .all(|running| running.sharing >= could_run)
        {
            self.limit.rise();
            tracing::info!(
                n_lanes = self.limit.current(),
                "uploads are steady again; using more parallel uploads"
            );
        }
    }

    /// The object to send now, if a lane is free for one.
    ///
    /// An object waiting to be retried keeps its lane, as it does when uploads
    /// run one at a time. Starting other objects in the meantime would put a
    /// dead link through every object's attempts before giving up.
    fn next_object(&mut self) -> Option<usize> {
        let free = self.free_lanes();
        let now = Instant::now();
        let ready = self
            .waiting
            .iter()
            .take(free)
            .position(|waiting| waiting.ready_at <= now);
        match ready {
            Some(position) => Some(self.waiting.remove(position).index),
            None if self.waiting.len() < free => self.unsent.next(),
            None => None,
        }
    }

    fn free_lanes(&self) -> usize {
        self.limit.current().saturating_sub(self.in_flight.len())
    }

    /// When the coordinator must wake to start a retry, if a lane is free.
    fn next_retry_at(&self) -> Option<Instant> {
        if self.failure.is_some() || self.paused {
            return None;
        }
        self.waiting
            .iter()
            .take(self.free_lanes())
            .map(|waiting| waiting.ready_at)
            .min()
    }

    fn settle(&mut self, attempt: Attempt, outcome: LaneOutcome) {
        let upload = &self.batch[attempt.index];
        let error = match outcome {
            Ok(Ok(stored)) => {
                let tries = self.tries.get(&attempt.index);
                self.limit
                    .stored(tries.is_none_or(|tries| !tries.transport_loss));
                let retries =
                    tries.map_or(0, |tries| tries.budget.attempts + tries.lost_while_sharing);
                let recorded = (self.confirmed)(ConfirmedUpload {
                    claim: upload.claim,
                    receipt: stored.receipt.0,
                    retries,
                });
                if let Err(error) = recorded {
                    self.fail(attempt.index, error);
                }
                return;
            }
            Ok(Err(error)) => error,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        if let LaneError::LinkLost(detail) = &error {
            let before = self.limit.current();
            self.limit.lost(attempt.limit);
            if self.limit.current() < before {
                tracing::warn!(
                    n_lanes = self.limit.current(),
                    n_lanes_before = before,
                    detail = %detail,
                    "an upload lost its connection or timed out; using fewer parallel uploads"
                );
            }
        }
        let what = format!("object upload {}", hex(&upload.claim.object_id));
        let mut admit_retry = |at| {
            if claim_receipt_allows_upload(upload.claim_expires_at, at) {
                Ok(())
            } else {
                Err(expired_upload_receipt(upload.claim_expires_at, at))
            }
        };
        let tries = self.tries.entry(attempt.index).or_default();
        if matches!(error, LaneError::CutOff) {
            // Not stored as far as is known, so the batch isn't finished.
            self.waiting.push(Waiting {
                index: attempt.index,
                ready_at: Instant::now(),
                charged: tries.budget.attempts,
            });
            return;
        }
        tries.transport_loss |= matches!(
            &error,
            LaneError::LinkLost(_) | LaneError::Other(AttemptError::Transport(_))
        );
        let backoff = match error {
            LaneError::LinkLost(_) if attempt.sharing > 1 => {
                tries.lost_while_sharing += 1;
                let backoff = transport_backoff(1);
                admit_retry(reservation_now_ms().saturating_add(backoff.as_millis() as u64))
                    .map(|()| backoff)
            }
            LaneError::LinkLost(detail) => tries
                .budget
                .charge(
                    &what,
                    AttemptError::Transport(detail),
                    true,
                    &mut admit_retry,
                )
                .map_err(|error| error.into_upload_error(&what)),
            LaneError::CutOff => unreachable!("returned above"),
            LaneError::Other(error) => tries
                .budget
                .charge(&what, error, true, &mut admit_retry)
                .map_err(|error| error.into_upload_error(&what)),
        };
        match backoff {
            Ok(backoff) => {
                self.waiting.push(Waiting {
                    index: attempt.index,
                    ready_at: Instant::now() + backoff,
                    charged: tries.budget.attempts,
                });
                self.waiting
                    .sort_by_key(|waiting| (std::cmp::Reverse(waiting.charged), waiting.index));
            }
            Err(error) => self.fail(attempt.index, error),
        }
    }

    /// Keep the error that decides the publish: a refusal before a lost
    /// connection, then the earliest object, which one lane would have met first.
    fn fail(&mut self, index: usize, error: CloudError) {
        let rank = |index: usize, error: &CloudError| {
            (matches!(error, CloudError::UploadTransport { .. }), index)
        };
        if self
            .failure
            .as_ref()
            .is_none_or(|(kept, current)| rank(index, &error) < rank(*kept, current))
        {
            self.failure = Some((index, error));
        }
    }
}

impl Lane<'_> {
    /// Read one staged object, check it against its claim, and PUT it once.
    fn put(
        &self,
        upload: &PendingUpload<'_>,
        sharing: usize,
    ) -> Result<engram_core::cloud::v3::publish_wire::Stored, LaneError> {
        let claim = upload.claim;
        let wire = self.staged(claim)?;
        let bearer = self.token.bearer(self.target)?;
        let now = reservation_now_ms();
        if !claim_receipt_allows_upload(upload.claim_expires_at, now) {
            return Err(expired_upload_receipt(upload.claim_expires_at, now).into());
        }
        let request = self
            .wire
            .client()
            .put(format!(
                "{}/o/{}",
                self.target.base_url,
                hex(&claim.object_id)
            ))
            .timeout(upload_timeout(
                self.one_lane_timeout,
                sharing,
                upload.claim_expires_at.saturating_sub(now),
            ))
            .bearer_auth(&bearer)
            .header(
                engram_core::cloud::v3::claim::CLAIM_HEADER,
                &upload.claim_header,
            );
        let source = self.manifest_source.get().and_then(Option::as_ref);
        let request = match source.filter(|_| claim.object_id == self.manifest.0) {
            Some(source) => request.header(HEADER_NAME, source),
            None => request,
        };
        let reply = self
            .wire
            .send(request.body(wire))
            .ok_or(LaneError::CutOff)?
            .map_err(|error| match error {
                AttemptError::Transport(detail) => LaneError::LinkLost(detail),
                error => LaneError::Other(error),
            })?;
        let reply = refuse_edge_loss(reply)?;
        if reply.status != 200 {
            let text = reply.error_text();
            self.target
                .discard_stale_bearer(reply.status, &text, &bearer);
            return Err(AttemptError::UploadReply(
                CloudError::PublishRefusal(classify_publish_refusal(reply.status, text))
                    .with_publish_candidates(vec![claim.object_id]),
            )
            .into());
        }
        let stored: engram_core::cloud::v3::publish_wire::Stored =
            serde_json::from_slice(&reply.body)
                .map_err(|e| CloudError::Http(format!("invalid upload reply: {e}")))?;
        if !stored.stored {
            return Err(CloudError::Http("edge did not store object".into()).into());
        }
        Ok(stored)
    }

    fn staged(&self, claim: &client_ops::PublishClaim) -> Result<Bytes, CloudError> {
        let (manifest_id, manifest_wire) = &self.manifest;
        let wire = if claim.object_id == *manifest_id {
            manifest_wire.clone()
        } else {
            std::fs::read(self.staging_dir.join(hex(&claim.object_id)))
                .map(Bytes::from)
                .map_err(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        CloudError::StagingPieceMissing
                    } else {
                        CloudError::StagingMissing(e.to_string())
                    }
                })?
        };
        if wire.len() as u64 != claim.wire_len || blake3::hash(&wire).as_bytes() != &claim.wire_b3 {
            return Err(CloudError::Http("staged object differs from claim".into()));
        }
        Ok(wire)
    }
}

fn staged_backup_source(dir: &Path) -> Option<String> {
    match read_backup_source(&dir.join(BACKUP_SOURCE_FILE)) {
        Ok(source) => source,
        Err(_) => {
            tracing::warn!(
                "could not read staged backup source; uploading the manifest without it"
            );
            None
        }
    }
}

fn read_backup_source(path: &Path) -> io::Result<Option<String>> {
    use engram_core::native_paths::is_link;
    use std::fs::{self, File};

    let check_file = |metadata: &fs::Metadata| {
        if metadata.is_file() && !is_link(metadata) {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::InvalidInput))
        }
    };
    match fs::symlink_metadata(path) {
        Ok(metadata) => check_file(&metadata)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }

    let mut options = File::options();
    options.read(true);
    // The entry can change between the metadata check and the open. Do not
    // follow a replacement link or wait on a replacement pipe.
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    check_file(&file.metadata()?)?;

    let mut sealed = Vec::with_capacity(SEALED_LEN + 1);
    file.take((SEALED_LEN + 1) as u64)
        .read_to_end(&mut sealed)?;
    if sealed.len() != SEALED_LEN {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(Some(hex(&sealed)))
}

/// How long an upload may take while up to `sharing` of them share the uplink.
///
/// Each gets at least its share of the bandwidth, so an object one lane can
/// send within its timeout needs at most `sharing` times as long. The timeout
/// still ends before the claim does. `claim_left_ms` is at least the edge's
/// admission margin, so that limit never cuts into one lane's timeout.
pub(super) fn upload_timeout(one_lane: Duration, sharing: usize, claim_left_ms: u64) -> Duration {
    let shared = one_lane.saturating_mul(u32::try_from(sharing).unwrap_or(u32::MAX));
    let before_expiry = Duration::from_millis(claim_left_ms.saturating_sub(CLAIM_EXPIRY_SLACK_MS));
    shared.min(before_expiry).max(one_lane)
}

/// Lets the lanes share one worker token refresh, whether it works or fails.
///
/// Without this, every lane that finds the token expired would try its own
/// mint: a refused one would be repeated by each lane, and an unreachable host
/// would be waited for by each lane in turn.
#[derive(Default)]
struct TokenRefresh {
    /// Calls finished so far, which tells a lane whether one ended while it waited.
    finished: AtomicU64,
    /// Why the last call got no token.
    last_failure: Mutex<Option<String>>,
}

impl TokenRefresh {
    fn bearer(&self, target: &CloudTarget) -> Result<String, AttemptError> {
        let arrived_at = self.finished.load(Ordering::SeqCst);
        let mut last_failure = self
            .last_failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.finished.load(Ordering::SeqCst) != arrived_at {
            if let Some(detail) = last_failure.as_ref() {
                // Retryable here. If the mint was refused, the lane that asked
                // for it reports the refusal, which stops the batch.
                return Err(AttemptError::Transport(detail.clone()));
            }
        }
        let bearer = target.bearer();
        *last_failure = bearer
            .as_ref()
            .err()
            .map(|error| format!("another lane's worker token mint failed: {error:?}"));
        self.finished.fetch_add(1, Ordering::SeqCst);
        bearer
    }
}
