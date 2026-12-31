use std::collections::BTreeMap;

const MINUTE_MS: u64 = 60_000;
pub(in crate::session_runtime) const POLL_MS: u64 = 15 * MINUTE_MS;
pub(super) const HOUR_MS: u64 = 60 * MINUTE_MS;
const MAX_RESTART_MS: u64 = 24 * HOUR_MS;

/// A persisted deadline beyond any pause we set belongs to an old clock.
pub(in crate::session_runtime) fn restart_due(now: u64, retry_at: u64) -> bool {
    let remaining = retry_at.saturating_sub(now);
    remaining == 0 || remaining > MAX_RESTART_MS
}

#[derive(Clone, Copy)]
pub(crate) struct ReadbackRetry {
    pub(crate) since: u64,
    attempt: [u8; 16],
    at: u64,
    pause: u64,
}

pub(super) fn note_no_answer(
    retries: &mut BTreeMap<[u8; 16], ReadbackRetry>,
    session: [u8; 16],
    attempt: [u8; 16],
    now: u64,
) {
    let previous = retries
        .get(&session)
        .filter(|entry| entry.attempt == attempt);
    let pause = previous.map_or(MINUTE_MS, |entry| (2 * entry.pause).min(30 * MINUTE_MS));
    let since = previous.map_or(now, |entry| entry.since);
    retries.insert(
        session,
        ReadbackRetry {
            since,
            attempt,
            at: now.saturating_add(pause),
            pause,
        },
    );
}

impl ReadbackRetry {
    pub(in crate::session_runtime) fn waits(&self, attempt: [u8; 16], now: u64) -> bool {
        self.attempt == attempt && now < self.at
    }
}
