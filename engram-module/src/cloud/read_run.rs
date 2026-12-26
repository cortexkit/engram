//! What all object reads of one run share, for example of an export or of the
//! daily check: how long the cloud may stay silent, and whether the run was
//! cancelled.
//!
//! One read is tried again for about 16 seconds, which gets it over a connection
//! that broke off. During an outage every one of thousands of objects would take
//! that time, and the run would block restores and backups for hours, only to
//! fail in the end.

use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// How long all reads of a run together may go without any answer from the cloud
/// before the run stops asking. Several reads have used up all their attempts by
/// then.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(crate) struct ReadRun {
    limit: Option<Duration>,
    stop: Option<CancellationToken>,
    silence: Mutex<Silence>,
}

/// Reads that wait at the same time count once.
#[derive(Default)]
struct Silence {
    lasted: Duration,
    counted_until: Option<Instant>,
    too_long: bool,
}

impl ReadRun {
    /// A run that goes on without the objects it can't read, and says so.
    pub(crate) fn bounded() -> Self {
        Self::bounded_by(SILENCE_LIMIT)
    }

    pub(super) fn bounded_by(limit: Duration) -> Self {
        Self {
            limit: Some(limit),
            ..Self::default()
        }
    }

    /// Stop trying again once `stop` is cancelled. The read that is under way still
    /// ends by itself.
    pub(crate) fn until(mut self, stop: CancellationToken) -> Self {
        self.stop = Some(stop);
        self
    }

    /// Whether nothing more is asked in this run.
    pub(super) fn is_over(&self) -> bool {
        self.stop
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
            || self.silence().too_long
    }

    /// The cloud answered, so whatever comes next is a new outage.
    pub(super) fn answered(&self, at: Instant) {
        let mut silence = self.silence();
        silence.lasted = Duration::ZERO;
        silence.counted_until = Some(at);
    }

    /// A read got no answer between `from` and `until`.
    pub(super) fn unanswered(&self, from: Instant, until: Instant) {
        let mut silence = self.silence();
        let from = silence
            .counted_until
            .map_or(from, |counted| counted.max(from));
        silence.lasted += until.saturating_duration_since(from);
        silence.counted_until = Some(from.max(until));
        if self
            .limit
            .is_some_and(|limit| silence.lasted >= limit && !silence.too_long)
        {
            silence.too_long = true;
            tracing::warn!(
                elapsed_ms = silence.lasted.as_millis() as u64,
                "the cloud stopped answering; the rest of this run goes on without it"
            );
        }
    }

    fn silence(&self) -> std::sync::MutexGuard<'_, Silence> {
        self.silence
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(test)]
#[test]
fn only_a_silence_without_any_answer_ends_a_run() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);

    // Eight reads that wait side by side for 50 seconds are 50 seconds of silence.
    let run = ReadRun::bounded_by(Duration::from_secs(60));
    for _ in 0..8 {
        run.unanswered(at(0), at(50));
    }
    assert!(!run.is_over());
    // One of them gets an answer, so the count starts again.
    run.answered(at(50));
    run.unanswered(at(20), at(109));
    assert!(!run.is_over(), "59 seconds since the answer");
    // Work on this computer between two reads is no silence.
    run.unanswered(at(1000), at(1000));
    assert!(!run.is_over());
    run.unanswered(at(1000), at(1001));
    assert!(run.is_over());
    // A late answer to a read that was under way doesn't start the run again.
    run.answered(at(1002));
    assert!(run.is_over());

    let stop = CancellationToken::new();
    let run = ReadRun::default().until(stop.clone());
    run.unanswered(at(0), at(10_000));
    assert!(!run.is_over(), "a run without a limit");
    stop.cancel();
    assert!(run.is_over());
}
