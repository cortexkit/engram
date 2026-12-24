//! In-memory call counts for the participant door, independent of session state.

use super::{OFFSETS_WATCH, RETENTION_REFUSALS, STREAM_REFUSALS};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const CALLER_CAP: usize = 32;
const MINUTES: usize = 10;
const METHODS: [&str; 10] = [
    super::ADMIT,
    super::OFFSETS,
    super::COVER,
    super::READ,
    super::DIGEST,
    super::CHECKPOINT,
    super::TRIM,
    super::DISCARD,
    super::STATUS,
    OFFSETS_WATCH,
];

#[derive(Clone, Copy)]
pub(super) struct Method(usize);

impl Method {
    const WATCH: Self = Self(METHODS.len() - 1);

    pub(super) fn parse(name: &str) -> Option<Self> {
        METHODS.iter().position(|&method| method == name).map(Self)
    }
}

// These also reach the wire, but are not operation-specific refusals in the
// door tables. Keep unclassified codes out of the metric labels.
const EXTRA_REFUSALS: &[&str] = &["restore_recovery_pending", "other"];
const COUNTERS: usize = 1 + STREAM_REFUSALS.len() + RETENTION_REFUSALS.len() + EXTRA_REFUSALS.len();
const CALL: usize = 0;

fn refusal_codes() -> impl Iterator<Item = &'static str> {
    STREAM_REFUSALS
        .iter()
        .chain(RETENTION_REFUSALS)
        .map(|row| row.code)
        .chain(EXTRA_REFUSALS.iter().copied())
}

#[derive(Clone, Copy)]
struct Counts([u64; COUNTERS]);

impl Counts {
    const ZERO: Self = Self([0; COUNTERS]);

    fn increment(&mut self, index: usize) {
        self.0[index] = self.0[index].saturating_add(1);
    }

    fn add(&mut self, rhs: Self) {
        for (count, add) in self.0.iter_mut().zip(rhs.0) {
            *count = count.saturating_add(add);
        }
    }

    fn json(self) -> Value {
        let refusals: BTreeMap<_, _> = refusal_codes()
            .zip(self.0[1..].iter().copied())
            .filter(|&(_, count)| count != 0)
            .collect();
        json!({"count": self.0[CALL], "refusals": refusals})
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    minute: u64,
    counts: Counts,
}

#[derive(Clone, Copy)]
struct Series {
    total: Counts,
    buckets: [Bucket; MINUTES],
}

impl Series {
    const EMPTY: Self = Self {
        total: Counts::ZERO,
        buckets: [Bucket {
            minute: 0,
            counts: Counts::ZERO,
        }; MINUTES],
    };

    fn record(&mut self, minute: u64, index: usize) {
        self.total.increment(index);
        let bucket = &mut self.buckets[(minute % MINUTES as u64) as usize];
        if bucket.minute > minute {
            // A caller delayed after sampling the clock must not erase a
            // newer bucket that has already reused this slot.
            return;
        }
        if bucket.minute != minute {
            *bucket = Bucket {
                minute,
                counts: Counts::ZERO,
            };
        }
        bucket.counts.increment(index);
    }

    fn json(self, minute: u64) -> Value {
        let mut recent = Counts::ZERO;
        for bucket in self.buckets {
            if minute
                .checked_sub(bucket.minute)
                .is_some_and(|age| age < MINUTES as u64)
            {
                recent.add(bucket.counts);
            }
        }
        json!({"last10Minutes": recent.json(), "total": self.total.json()})
    }
}

struct Caller {
    label: Box<str>,
    series: [OnceLock<Mutex<Series>>; METHODS.len()],
}

impl Caller {
    fn new(label: &str) -> Self {
        Self {
            label: label.into(),
            series: Default::default(),
        }
    }

    fn record(&self, method: Method, minute: u64, index: usize) {
        self.series[method.0]
            .get_or_init(|| Mutex::new(Series::EMPTY))
            .lock()
            .unwrap()
            .record(minute, index);
    }
}

/// A call records its arrival once; a refusal, including a watch's terminal
/// refusal, records separately in the minute in which it occurs.
#[derive(Clone, Copy)]
pub(crate) struct Call {
    caller: usize,
    method: Method,
}

pub(crate) struct Metrics {
    started: Instant,
    callers: [OnceLock<Box<Caller>>; CALLER_CAP + 1],
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            callers: std::array::from_fn(|_| OnceLock::new()),
        }
    }
}

impl Metrics {
    fn minute(&self) -> u64 {
        self.started.elapsed().as_secs() / 60
    }

    pub(super) fn begin(&self, method: Method, label: Option<&str>) -> Call {
        self.begin_at(method, label, self.minute())
    }

    pub(crate) fn begin_watch(&self, label: Option<&str>) -> Call {
        self.begin(Method::WATCH, label)
    }

    fn begin_at(&self, method: Method, label: Option<&str>, minute: u64) -> Call {
        // Fill slots in order so a caller never appears in two slots, even
        // when requests arrive concurrently. Entries never move or expire:
        // a pending reply can refer to its caller by index.
        let caller = label
            .and_then(|label| {
                self.callers[..CALLER_CAP].iter().position(|slot| {
                    slot.get_or_init(|| Box::new(Caller::new(label)))
                        .label
                        .as_ref()
                        == label
                })
            })
            .unwrap_or(CALLER_CAP);
        self.callers[caller]
            .get_or_init(|| Box::new(Caller::new("other")))
            .record(method, minute, CALL);
        Call { caller, method }
    }

    pub(crate) fn refused(&self, call: Call, code: &str) {
        self.refused_at(call, code, self.minute());
    }

    fn refused_at(&self, call: Call, code: &str, minute: u64) {
        // Duplicates across the two refusal tables share the first index.
        let index = refusal_codes()
            .position(|known| known == code)
            .map_or(COUNTERS - 1, |i| i + 1);
        if let Some(caller) = self.callers[call.caller].get() {
            caller.record(call.method, minute, index);
        }
    }

    pub(crate) fn snapshot(&self) -> BTreeMap<&str, BTreeMap<&'static str, Value>> {
        self.snapshot_at(self.minute())
    }

    fn snapshot_at(&self, minute: u64) -> BTreeMap<&str, BTreeMap<&'static str, Value>> {
        self.callers
            .iter()
            .filter_map(OnceLock::get)
            .map(|caller| {
                let methods = METHODS
                    .iter()
                    .copied()
                    .zip(&caller.series)
                    .filter_map(|(method, series)| {
                        // Copy the fixed-size counter data; aggregate and build JSON
                        // without holding the lock used by door calls.
                        let series = *series.get()?.lock().unwrap();
                        Some((method, series.json(minute)))
                    })
                    .collect();
                (caller.label.as_ref(), methods)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(metrics: &Metrics, minute: u64) -> Value {
        json!(metrics.snapshot_at(minute))
    }

    #[test]
    fn rolling_window_expires_and_reuses_minute_slots_without_losing_totals() {
        let metrics = Metrics::default();
        let method = Method::parse("session.admit").unwrap();
        let label = Some("reserved:thalamus-harness");
        let first = metrics.begin_at(method, label, 0);
        metrics.refused_at(first, "lease_acquiring", 0);
        metrics.begin_at(method, label, 1);
        let newest = metrics.begin_at(method, label, 9);
        metrics.refused_at(newest, "offset_mismatch", 9);
        let series = |minute| {
            snapshot(&metrics, minute)["reserved:thalamus-harness"]["session.admit"].clone()
        };
        assert_eq!(
            series(9)["last10Minutes"],
            json!({"count": 3, "refusals": {"lease_acquiring": 1, "offset_mismatch": 1}})
        );
        assert_eq!(
            series(10)["last10Minutes"],
            json!({"count": 2, "refusals": {"offset_mismatch": 1}})
        );
        metrics.begin_at(method, label, 10);
        assert_eq!(series(10)["last10Minutes"]["count"], 3);
        assert_eq!(series(11)["last10Minutes"]["count"], 2);
        let after_idle = series(20);
        assert_eq!(
            after_idle["last10Minutes"],
            json!({"count": 0, "refusals": {}})
        );
        assert_eq!(
            after_idle["total"],
            json!({"count": 4, "refusals": {"lease_acquiring": 1, "offset_mismatch": 1}})
        );
    }

    #[test]
    fn a_late_refusal_does_not_count_as_a_second_call() {
        let metrics = Metrics::default();
        let watch = metrics.begin_at(Method::WATCH, Some("reserved:thalamus-harness"), 1);
        metrics.refused_at(watch, "container_handed_off", 12);
        let series = &snapshot(&metrics, 12)["reserved:thalamus-harness"]["session.offsets_watch"];
        assert_eq!(
            series["last10Minutes"],
            json!({"count": 0, "refusals": {"container_handed_off": 1}})
        );
        assert_eq!(
            series["total"],
            json!({"count": 1, "refusals": {"container_handed_off": 1}})
        );
    }

    #[test]
    fn dispatch_labels_are_bounded_and_overflow_keeps_totals() {
        let metrics = Metrics::default();
        let method = Method::parse("session.offsets").unwrap();
        for i in 0..40 {
            metrics.begin_at(method, Some(&format!("reserved:module-{i}")), 0);
        }
        metrics.begin_at(method, Some("reserved:module-0"), 0);
        let denied = metrics.begin_at(method, None, 0);
        metrics.refused_at(denied, "not-a-classified-refusal-code", 0);
        let calls = snapshot(&metrics, 0);
        assert_eq!(calls.as_object().unwrap().len(), 33);
        assert_eq!(
            calls["reserved:module-0"]["session.offsets"]["total"]["count"],
            2
        );
        assert_eq!(
            calls["reserved:module-31"]["session.offsets"]["total"]["count"],
            1
        );
        assert!(calls.get("reserved:module-32").is_none());
        assert_eq!(
            calls["other"]["session.offsets"]["total"],
            json!({"count": 9, "refusals": {"other": 1}})
        );
        assert!(Method::parse("cut.read").is_none());
    }
}
