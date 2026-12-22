use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use tokio::time::Instant;

const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(5 * 60);

struct Retry {
    delay: Duration,
    due: Instant,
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
        let resets = std::mem::take(&mut self.resets);
        self.waiting
            .retain(|id, _| pending.contains(id) && !resets.contains(id));
    }

    pub(super) fn due(&self, id: [u8; 16]) -> bool {
        self.waiting
            .get(&id)
            .is_none_or(|retry| Instant::now() >= retry.due)
    }

    pub(super) fn defer(&mut self, id: [u8; 16]) {
        let delay = self
            .waiting
            .get(&id)
            .map_or(FIRST_DELAY, |retry| (retry.delay * 2).min(MAX_DELAY));
        self.waiting.insert(
            id,
            Retry {
                delay,
                due: Instant::now() + delay,
            },
        );
    }

    pub(super) fn until_next(&self) -> Option<Duration> {
        self.waiting
            .values()
            .map(|retry| retry.due.saturating_duration_since(Instant::now()))
            .min()
    }
}
