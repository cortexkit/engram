//! Report-only detection for a publish loop whose deduplication has saturated.
//!
//! The alarm deliberately uses the upload/staged ratio and the direction of
//! capture intervals. Duty-cycle values are useful diagnostic context, but
//! they are not part of the predicate: a loop can recover while above nominal
//! cadence and can look deceptively healthy when its interval keeps growing.

/// The saturation threshold is fit to the one saturated observation measured
/// at 0.92, with the 0.78 near-miss observed during recovery rather than a
/// pathology. Seven percentage points separate the worst healthy sample ever
/// measured from the alarm. The durable byte columns make this estimate
/// replaceable as more observations accumulate instead of making it look
/// derived from the current implementation.
pub const SATURATION_ALARM: f64 = 0.85;

const RATIO_SCALE: u128 = 100;

/// Whether the publish-loop saturation alarm has enough trustworthy history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaturationState {
    Healthy,
    Gated,
    Saturated,
    Unknown,
}

impl SaturationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Gated => "gated",
            Self::Saturated => "saturated",
            Self::Unknown => "unknown",
        }
    }
}

/// Direction of the latest completed capture interval compared with the one
/// before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntervalTrend {
    Stretching,
    Shortening,
    Flat,
    Unknown,
}

impl IntervalTrend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stretching => "stretching",
            Self::Shortening => "shortening",
            Self::Flat => "flat",
            Self::Unknown => "unknown",
        }
    }
}

/// Durable facts for one published generation.
///
/// The ratio is counted in OBJECTS, not bytes, for two reasons. Publishing is
/// bound by per-object cost — one claim/PUT/finalize cycle each, at a rate
/// independent of object size — so a generation's real cost is its object
/// count. And the two counts come from independent authors: `manifest_objects`
/// is the chunk inventory of the signed commit body, while `uploaded_objects`
/// is what the upload loop actually sent. A denominator the publish path does
/// not author cannot silently agree with a defect in that path.
///
/// A byte-denominated ratio was tried first and is why this comment exists: it
/// summed only the chunks sealed to disk, so a generation that reused 639 of
/// its 2393 chunks reported a ratio of exactly 1.000 — maximum saturation on a
/// generation that deduplicated a quarter of its content.
///
/// Byte figures remain as reported context. Every field is optional because a
/// row written before durable accounting existed must read unknown rather than
/// become a false zero.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct GenerationMeasurement {
    pub captured_at: u64,
    /// Objects this generation actually uploaded (the ratio's numerator).
    pub uploaded_objects: Option<u64>,
    /// Chunk objects named by the manifest body (the ratio's denominator).
    pub manifest_objects: Option<u64>,
    /// Reported context only; not part of the predicate.
    pub uploaded_bytes: Option<u64>,
    pub staged_bytes: Option<u64>,
    /// Optional context values. Neither duty measure participates in the
    /// alarm predicate because both can remain above nominal during recovery.
    pub duty_nominal: Option<f64>,
    pub duty_actual: Option<f64>,
}

/// The values safe to render on `backup.status`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SaturationReport {
    pub state: SaturationState,
    pub saturation_ratio: Option<f64>,
    pub uploaded_objects: Option<u64>,
    pub manifest_objects: Option<u64>,
    pub uploaded_bytes: Option<u64>,
    pub staged_bytes: Option<u64>,
    pub interval_seconds: Option<u64>,
    pub interval_trend: IntervalTrend,
    pub sample_count: usize,
}

impl Default for SaturationReport {
    fn default() -> Self {
        Self {
            state: SaturationState::Unknown,
            saturation_ratio: None,
            uploaded_objects: None,
            manifest_objects: None,
            uploaded_bytes: None,
            staged_bytes: None,
            interval_seconds: None,
            interval_trend: IntervalTrend::Unknown,
            sample_count: 0,
        }
    }
}

/// Whether the newest sample's object counts can carry a verdict.
///
/// A generation cannot upload more objects than its manifest names, so
/// `uploaded > manifest` is a disagreement between the upload loop and the
/// commit body rather than a very saturated generation, and it reads unknown.
fn latest_accounting_is_trustworthy(sample: &GenerationMeasurement) -> bool {
    let Some(manifest_objects) = sample.manifest_objects else {
        return false;
    };
    let Some(uploaded_objects) = sample.uploaded_objects else {
        return false;
    };
    manifest_objects != 0 && uploaded_objects <= manifest_objects
}

/// Sum the declared wire lengths for a generation. The caller supplies the
/// publication's complete upload set, including objects a retry sidecar may
/// already have transferred; this is intentionally not a count of successful
/// PUT callbacks.
pub fn sum_declared_upload_lengths(lengths: &[(u64, bool)]) -> u64 {
    lengths
        .iter()
        .map(|(length, _already_transferred)| *length)
        .sum()
}

/// Sum every object in the staged inventory. A dedup hit is still part of the
/// denominator; only its upload is omitted from the numerator.
pub fn sum_wire_lengths(lengths: &[u64]) -> u64 {
    lengths.iter().copied().sum()
}

fn ratio(uploaded: u64, manifest: u64) -> f64 {
    uploaded as f64 / manifest as f64
}

fn alarm_ratio(uploaded: u64, manifest: u64) -> bool {
    let threshold = (SATURATION_ALARM * RATIO_SCALE as f64) as u128;
    (uploaded as u128) * RATIO_SCALE >= (manifest as u128) * threshold
}

/// Classify the newest completed generation.
///
/// The input must be ordered by capture time. Only the newest sample's byte
/// accounting is used for the ratio and therefore requires a real manifest
/// cross-check. Older samples contribute timestamps only; requiring their
/// swept byte records would make normal history permanently `unknown` and
/// would tempt callers to substitute the ledger's own value. At least three
/// timestamps are needed: the latest interval is the leading signal, and it
/// must be compared with the interval before it. A gate is applied only after
/// the newest accounting and interval data are valid.
pub fn classify(samples: &[GenerationMeasurement], capture_gated: bool) -> SaturationReport {
    let Some(latest) = samples.last() else {
        return SaturationReport::default();
    };
    let latest_values = match (
        latest.uploaded_objects,
        latest.manifest_objects,
        latest_accounting_is_trustworthy(latest),
    ) {
        (Some(uploaded), Some(manifest), true) => (uploaded, manifest),
        _ => return SaturationReport::default(),
    };

    let mut intervals = Vec::with_capacity(samples.len().saturating_sub(1));
    for pair in samples.windows(2) {
        // Older generations are history points only. Their swept accounting
        // cannot affect the latest ratio, so do not require a cross-check for
        // them; only their capture timestamps are needed for the trend.
        let interval = pair[1].captured_at.saturating_sub(pair[0].captured_at);
        if interval == 0 {
            return SaturationReport {
                state: SaturationState::Unknown,
                saturation_ratio: Some(ratio(latest_values.0, latest_values.1)),
                uploaded_objects: Some(latest_values.0),
                manifest_objects: Some(latest_values.1),
                uploaded_bytes: latest.uploaded_bytes,
                staged_bytes: latest.staged_bytes,
                sample_count: samples.len(),
                ..Default::default()
            };
        }
        intervals.push(interval);
    }

    if intervals.len() < 2 {
        return SaturationReport {
            state: SaturationState::Unknown,
            saturation_ratio: Some(ratio(latest_values.0, latest_values.1)),
            uploaded_objects: Some(latest_values.0),
            manifest_objects: Some(latest_values.1),
            uploaded_bytes: latest.uploaded_bytes,
            staged_bytes: latest.staged_bytes,
            sample_count: samples.len(),
            ..Default::default()
        };
    }
    let latest_interval = intervals[intervals.len() - 1];
    let previous_interval = intervals[intervals.len() - 2];
    let interval_trend = if latest_interval > previous_interval {
        IntervalTrend::Stretching
    } else if latest_interval < previous_interval {
        IntervalTrend::Shortening
    } else {
        IntervalTrend::Flat
    };
    let state = if capture_gated {
        SaturationState::Gated
    } else if alarm_ratio(latest_values.0, latest_values.1)
        && interval_trend == IntervalTrend::Stretching
    {
        SaturationState::Saturated
    } else {
        SaturationState::Healthy
    };
    SaturationReport {
        state,
        saturation_ratio: Some(ratio(latest_values.0, latest_values.1)),
        uploaded_objects: Some(latest_values.0),
        manifest_objects: Some(latest_values.1),
        uploaded_bytes: latest.uploaded_bytes,
        staged_bytes: latest.staged_bytes,
        interval_seconds: Some(latest_interval),
        interval_trend,
        sample_count: samples.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(at: u64, saturation_percent: u64) -> GenerationMeasurement {
        GenerationMeasurement {
            captured_at: at,
            uploaded_objects: Some(saturation_percent),
            manifest_objects: Some(100),
            ..Default::default()
        }
    }

    #[test]
    fn cry_wolf_recovery_does_not_saturate() {
        // Nominal duty values from the measured recovery were 1.35, 1.20,
        // and 1.11. They are intentionally ignored by this predicate.
        let samples = [
            sample(0, 92),
            sample(1830 * 60, 78),
            sample((1830 + 94) * 60, 68),
        ];
        let mut samples = samples;
        samples[0].duty_nominal = Some(1.35);
        samples[1].duty_nominal = Some(1.20);
        samples[2].duty_nominal = Some(1.11);
        for end in 1..=samples.len() {
            assert_ne!(
                classify(&samples[..end], false).state,
                SaturationState::Saturated,
                "recovery point {end} must not trigger the alarm"
            );
        }
        let report = classify(&samples, false);
        assert_eq!(report.state, SaturationState::Healthy);
        assert_eq!(report.interval_trend, IntervalTrend::Shortening);
    }

    #[test]
    fn saturated_stretching_generation_fires() {
        let samples = [
            sample(0, 28),
            sample(96 * 60, 41),
            sample((96 + 100) * 60, 92),
        ];
        let report = classify(&samples, false);
        assert_eq!(report.state, SaturationState::Saturated);
    }

    #[test]
    fn long_interval_capped_cycle_is_not_healthy() {
        // A duty-vs-actual interval of 0.05 is deliberately not an input to
        // the predicate; the long, stretching interval remains an alarm.
        let samples = [
            sample(0, 30),
            sample(60 * 60, 55),
            sample((60 + 30 * 60) * 60, 92),
        ];
        assert_eq!(classify(&samples, false).state, SaturationState::Saturated);
    }

    #[test]
    fn backpressure_gate_is_gated_not_saturated() {
        let samples = [sample(0, 28), sample(60 * 60, 41), sample(3 * 60 * 60, 92)];
        assert_eq!(classify(&samples, true).state, SaturationState::Gated);
    }

    #[test]
    fn insufficient_data_is_unknown() {
        let report = classify(&[sample(0, 92)], false);
        assert_eq!(report.state, SaturationState::Unknown);
        assert_ne!(report.state, SaturationState::Healthy);
        assert!(report.saturation_ratio.is_some());
    }

    /// The upload loop and the commit body are independent authors, so a
    /// generation claiming to have uploaded more objects than its manifest
    /// names is a disagreement between them rather than a saturated loop.
    #[test]
    fn accounting_mismatch_is_unknown() {
        let mut samples = [sample(0, 28), sample(60 * 60, 41), sample(3 * 60 * 60, 92)];
        samples[2].uploaded_objects = Some(101);
        assert_eq!(classify(&samples, false).state, SaturationState::Unknown);
    }

    /// The regression that produced this metric's second design: a generation
    /// that REUSED part of its content must not read as fully saturated.
    /// Counting only the objects a generation sealed locally made the ratio
    /// exactly 1.000 for gen 85, which uploaded 1754 of the 2393 chunks its
    /// manifest names — 26.7% deduplicated, reported as none.
    #[test]
    fn a_generation_that_reused_chunks_is_not_saturated() {
        let reused = |at: u64| GenerationMeasurement {
            captured_at: at,
            uploaded_objects: Some(1754),
            manifest_objects: Some(2393),
            ..Default::default()
        };
        // Intervals stretch, which is the other half of the alarm's
        // conjunction: only the ratio can keep this from firing.
        let samples = [reused(0), reused(90 * 60), reused((90 + 231) * 60)];
        let report = classify(&samples, false);
        assert_eq!(report.interval_trend, IntervalTrend::Stretching);
        assert_eq!(report.state, SaturationState::Healthy);
        assert!(report.saturation_ratio.is_some_and(|r| r < 0.75));
    }

    #[test]
    fn uploaded_accounting_does_not_count_only_transferred_objects() {
        // A retry may have transferred only the first object, but the durable
        // generation metric is the declared upload set's full cost.
        assert_eq!(
            sum_declared_upload_lengths(&[(100, true), (200, false)]),
            300
        );
    }

    #[test]
    fn staged_accounting_counts_all_staged_objects() {
        assert_eq!(sum_wire_lengths(&[100, 200, 300]), 600);
    }
}
