use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use tokio::time::Instant;

const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(5 * 60);
/// After this delay, about a minute in total, a full hub fails the upload.
const MAX_FULL_DELAY: Duration = Duration::from_secs(32);
/// After this long without an answer from the hub, an upload fails. The agent
/// is paused until then, and a hub that is gone must not pause it for ever.
pub(super) const MAX_HUB_SILENCE: Duration = Duration::from_secs(24 * 60 * 60);
/// The most that one attempt and the delay before it add to the silence. They
/// take longer only if the computer slept meanwhile, which some systems' clocks
/// count. The hub had no chance to answer then.
const MAX_SILENCE_STEP: Duration = Duration::from_secs(7 * 60);

struct Retry {
    /// The last delay after an interruption, zero before the first.
    delay: Duration,
    /// The last delay because the hub was full, zero before the first.
    full_delay: Duration,
    due: Instant,
    /// The end of the last attempt that the hub left unanswered.
    unanswered_at: Option<Instant>,
}

impl Retry {
    fn new() -> Self {
        Self {
            delay: Duration::ZERO,
            full_delay: Duration::ZERO,
            due: Instant::now(),
            unanswered_at: None,
        }
    }
}

/// How long each interrupted upload or archive waits before its next attempt.
/// Every cut has its own delay, so one that stays blocked never holds back
/// another.
#[derive(Default)]
pub(super) struct UploadRetries {
    waiting: BTreeMap<[u8; 16], Retry>,
    resets: BTreeSet<[u8; 16]>,
}

impl UploadRetries {
    /// Forget the delay of a cut someone asked for again. The next pass
    /// applies this, so a request that arrives during an attempt also cancels
    /// the delay that attempt is about to set.
    pub(super) fn retry_now(&mut self, id: [u8; 16]) {
        self.resets.insert(id);
    }

    pub(super) fn begin_pass(&mut self, pending: &BTreeSet<[u8; 16]>) {
        self.waiting.retain(|id, _| pending.contains(id));
        for id in std::mem::take(&mut self.resets) {
            if let Some(retry) = self.waiting.get_mut(&id) {
                // Keep `full_delay`: someone who asks again and again must
                // still learn that the hub stays full.
                retry.delay = Duration::ZERO;
                retry.due = Instant::now();
            }
        }
    }

    pub(super) fn due(&self, id: [u8; 16]) -> bool {
        self.waiting
            .get(&id)
            .is_none_or(|retry| Instant::now() >= retry.due)
    }

    pub(super) fn defer(&mut self, id: [u8; 16]) {
        let retry = self.waiting.entry(id).or_insert_with(Retry::new);
        retry.delay = (retry.delay * 2).clamp(FIRST_DELAY, MAX_DELAY);
        retry.due = Instant::now() + retry.delay;
    }

    /// Wait for the hub to remove files this cut has released. The delays grow
    /// apart from those after interruptions, and end. Returns false when the
    /// upload has waited long enough.
    pub(super) fn defer_full(&mut self, id: [u8; 16]) -> bool {
        let retry = self.waiting.entry(id).or_insert_with(Retry::new);
        if retry.full_delay >= MAX_FULL_DELAY {
            return false;
        }
        retry.full_delay = (retry.full_delay * 2).max(FIRST_DELAY);
        retry.due = Instant::now() + retry.full_delay;
        true
    }

    /// How long the hub has been silent now that it left the attempt that began
    /// at `started` unanswered. `before` is how long that was after the attempt
    /// before it, or before a restart. The time in which the program did not
    /// run is not counted.
    pub(super) fn hub_silence(
        &mut self,
        id: [u8; 16],
        started: Instant,
        before: Duration,
    ) -> Duration {
        let now = Instant::now();
        let retry = self.waiting.entry(id).or_insert_with(Retry::new);
        let since = retry.unanswered_at.replace(now).unwrap_or(started);
        before + (now - since).min(MAX_SILENCE_STEP)
    }

    pub(super) fn until_next(&self) -> Option<Duration> {
        self.waiting
            .values()
            .map(|retry| retry.due.saturating_duration_since(Instant::now()))
            .min()
    }
}
