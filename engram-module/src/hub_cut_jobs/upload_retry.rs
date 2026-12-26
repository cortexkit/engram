use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use tokio::time::Instant;

const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(5 * 60);
/// After this delay, about a minute in total, a full hub fails the upload.
const MAX_FULL_DELAY: Duration = Duration::from_secs(32);

struct Retry {
    /// The last delay after an interruption, zero before the first.
    delay: Duration,
    /// The last delay because the hub was full, zero before the first.
    full_delay: Duration,
    due: Instant,
}

impl Retry {
    fn new() -> Self {
        Self {
            delay: Duration::ZERO,
            full_delay: Duration::ZERO,
            due: Instant::now(),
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

    pub(super) fn until_next(&self) -> Option<Duration> {
        self.waiting
            .values()
            .map(|retry| retry.due.saturating_duration_since(Instant::now()))
            .min()
    }
}
