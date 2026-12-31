//! Process-local counts of `/o` GET attempts, successful wire bytes, and
//! session disk read-cache hits. Staging and local write-ahead log reads are
//! not object GETs.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

#[derive(Clone, Copy)]
pub(crate) enum ObjectReadCaller {
    Writer,
    WriterHead,
    WriterCompactionHead,
    WriterPublishRecheck,
    WriterAncestry,
    WriterCommitIndex,
    WriterTailRoots,
    SessionRead,
    LeaseVerify,
    FrozenFoldRetry,
    Capture,
    Browse,
    ScheduledVerify,
    ManualVerify,
    Restore,
    Export,
    CutMove,
    SessionAdmin,
    ReplacementReadback,
    #[allow(dead_code)] // Reserved for paths outside the named operations.
    Other,
}

impl ObjectReadCaller {
    const ALL: [Self; 20] = [
        Self::Writer,
        Self::WriterHead,
        Self::WriterCompactionHead,
        Self::WriterPublishRecheck,
        Self::WriterAncestry,
        Self::WriterCommitIndex,
        Self::WriterTailRoots,
        Self::SessionRead,
        Self::LeaseVerify,
        Self::FrozenFoldRetry,
        Self::Capture,
        Self::Browse,
        Self::ScheduledVerify,
        Self::ManualVerify,
        Self::Restore,
        Self::Export,
        Self::CutMove,
        Self::SessionAdmin,
        Self::ReplacementReadback,
        Self::Other,
    ];

    pub(crate) fn bypass_session_caches(self) -> bool {
        matches!(self, Self::ReplacementReadback)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::WriterHead => "writer_head",
            Self::WriterCompactionHead => "writer_compaction_head",
            Self::WriterPublishRecheck => "writer_publish_recheck",
            Self::WriterAncestry => "writer_ancestry",
            Self::WriterCommitIndex => "writer_commit_index",
            Self::WriterTailRoots => "writer_tail_roots",
            Self::SessionRead => "session_read",
            Self::LeaseVerify => "lease_verify",
            Self::FrozenFoldRetry => "frozen_fold_retry",
            Self::Capture => "capture",
            Self::Browse => "browse",
            Self::ScheduledVerify => "scheduled_verify",
            Self::ManualVerify => "manual_verify",
            Self::Restore => "restore",
            Self::Export => "export",
            Self::CutMove => "cut_move",
            Self::SessionAdmin => "session_admin",
            Self::ReplacementReadback => "replacement_readback",
            Self::Other => "other",
        }
    }
}

struct AtomicCounts {
    get_attempts: AtomicU64,
    cache_hits: AtomicU64,
    bytes: AtomicU64,
}

impl AtomicCounts {
    const fn new() -> Self {
        Self {
            get_attempts: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Counts {
    get_attempts: u64,
    cache_hits: u64,
    bytes: u64,
}

type Snapshot = [Counts; ObjectReadCaller::ALL.len()];

pub(crate) struct ObjectReadMetrics([AtomicCounts; ObjectReadCaller::ALL.len()]);

pub(super) static OBJECT_READS: ObjectReadMetrics = ObjectReadMetrics::new();

impl ObjectReadMetrics {
    const fn new() -> Self {
        Self([const { AtomicCounts::new() }; ObjectReadCaller::ALL.len()])
    }

    pub(super) fn get_attempt(&self, caller: ObjectReadCaller) {
        self.0[caller as usize].get_attempts.fetch_add(1, Relaxed);
    }

    pub(crate) fn cache_hit(&self, caller: ObjectReadCaller) {
        self.0[caller as usize].cache_hits.fetch_add(1, Relaxed);
    }

    pub(super) fn downloaded(&self, caller: ObjectReadCaller, bytes: usize) {
        self.0[caller as usize]
            .bytes
            .fetch_add(bytes as u64, Relaxed);
    }

    fn snapshot(&self) -> Snapshot {
        std::array::from_fn(|i| Counts {
            get_attempts: self.0[i].get_attempts.load(Relaxed),
            cache_hits: self.0[i].cache_hits.load(Relaxed),
            bytes: self.0[i].bytes.load(Relaxed),
        })
    }

    pub(crate) fn json(&self) -> serde_json::Value {
        let totals = self.snapshot();
        serde_json::Value::Object(
            ObjectReadCaller::ALL
                .into_iter()
                .map(|caller| {
                    (
                        caller.name().into(),
                        serde_json::json!(totals[caller as usize]),
                    )
                })
                .collect(),
        )
    }
}

pub(crate) fn cumulative_json() -> serde_json::Value {
    OBJECT_READS.json()
}

#[cfg(test)]
impl super::CloudTarget {
    pub(crate) fn isolate_object_read_metrics(&mut self) {
        self.object_read_metrics = Some(std::sync::Arc::new(ObjectReadMetrics::new()));
    }
}

#[cfg(test)]
mod tests;

pub(crate) async fn log_hourly() {
    let hour = Duration::from_secs(60 * 60);
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + hour, hour);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut previous = Snapshot::default();
    loop {
        timer.tick().await;
        let current = OBJECT_READS.snapshot();
        let total = |count: fn(&Counts) -> u64| {
            let sum = |snapshot: &Snapshot| snapshot.iter().map(count).sum::<u64>();
            sum(&current).wrapping_sub(sum(&previous))
        };
        tracing::info!(
            n_requests = total(|counts| counts.get_attempts),
            n_cache_hits = total(|counts| counts.cache_hits),
            downloaded_bytes = total(|counts| counts.bytes),
            detail = %hourly_summary(&previous, &current),
            "backup data read from the cloud in the last hour"
        );
        previous = current;
    }
}

fn hourly_summary(previous: &Snapshot, current: &Snapshot) -> String {
    let mut summary = String::new();
    for caller in ObjectReadCaller::ALL {
        let i = caller as usize;
        let fields = [
            (
                "get_attempts",
                current[i]
                    .get_attempts
                    .wrapping_sub(previous[i].get_attempts),
            ),
            (
                "cache_hits",
                current[i].cache_hits.wrapping_sub(previous[i].cache_hits),
            ),
            ("bytes", current[i].bytes.wrapping_sub(previous[i].bytes)),
        ];
        let mut nonzero = fields.into_iter().filter(|(_, delta)| *delta != 0);
        if let Some((field, delta)) = nonzero.next() {
            if !summary.is_empty() {
                summary.push(' ');
            }
            let _ = write!(summary, "{}={field}:{delta}", caller.name());
            for (field, delta) in nonzero {
                let _ = write!(summary, ",{field}:{delta}");
            }
        }
    }
    if summary.is_empty() {
        summary.push_str("no reads");
    }
    summary
}
