//! Report-only occupancy accounting for generation closure
//! (`staging::GENERATION_CLOSURE_LIMIT`).
//!
//! For any entry that grows, steady-state objects are rate x threshold, so spare capacity
//! is headroom in a growth RATE, not a buffer against variance: a static
//! quantity divided by an unmodelled rate is a deadline, not a buffer. This
//! module therefore reports occupancy as a horizon — days until the limit is
//! exhausted at the measured growth rate — and never as a bare count alone.
//!
//! Two honesty rules shape everything below:
//!
//! - Every sample field is optional. A generation captured before this
//!   accounting existed has UNKNOWN occupancy, which must never render as a
//!   measured zero, and a horizon that cannot be computed must never render
//!   as unlimited headroom.
//! - The samples are counts taken from the sealed generation closure at capture
//!   time, not the planning-time projection. A projection presented as a
//!   measurement is the defect this surface exists to prevent; the projection
//!   already has its own surface (the capture-gating closure projection).

use std::collections::BTreeMap;

/// How many of the most recent measured generations feed the growth rate.
///
/// One pair of generations gives a rate but no signal about acceleration;
/// the whole ledger would smooth a recent acceleration into invisibility.
/// Eight generations is a working week at the usual cadence: long enough to
/// average out one noisy capture, short enough that a rate that doubled last
/// week still moves the horizon.
pub const RATE_WINDOW_SAMPLES: usize = 8;

const SECONDS_PER_DAY: f64 = 86_400.0;

/// Whether the budget horizon is a countdown, a measured non-event, or
/// genuinely not computable yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HorizonState {
    /// Fewer than two measured samples in the window (or a zero-length
    /// interval between them). This is NOT infinite headroom: the growth
    /// rate is unmeasured, so no countdown can be quoted. Renderers must not
    /// substitute "unbounded" here.
    Unknown,
    /// A rate was measured and it is not growing. Spare capacity is not on a
    /// countdown; `days_to_budget` is intentionally absent rather than
    /// infinite.
    NotGrowing,
    /// A positive growth rate was measured; `days_to_budget` is the
    /// countdown.
    CountingDown,
}

impl HorizonState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::NotGrowing => "notGrowing",
            Self::CountingDown => "countingDown",
        }
    }
}

/// Growth between two measured points, in references per day. A zero-length
/// interval yields no rate: dividing by it would invent one.
fn rate_per_day(first_at: u64, first_refs: u64, last_at: u64, last_refs: u64) -> Option<f64> {
    let elapsed = last_at.checked_sub(first_at)?;
    if elapsed == 0 {
        return None;
    }
    Some((last_refs as f64 - first_refs as f64) / (elapsed as f64 / SECONDS_PER_DAY))
}

/// Turn a measured rate into a horizon verdict against the spare budget.
fn horizon_for(spare: u64, rate: Option<f64>) -> (Option<f64>, HorizonState) {
    match rate {
        None => (None, HorizonState::Unknown),
        Some(rate) if rate > 0.0 => (Some(spare as f64 / rate), HorizonState::CountingDown),
        Some(_) => (None, HorizonState::NotGrowing),
    }
}

/// Durable facts for one generation's closure, ordered by capture time.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationClosureSample {
    pub captured_at: u64,
    pub closure_objects: Option<u64>,
    pub entry_objects: Option<BTreeMap<String, u64>>,
}

/// One named consumer of the closure limit in the latest measured generation.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ClosureEntryConsumption {
    pub entry_id: String,
    pub objects: u64,
    pub growth_per_day: Option<f64>,
    pub days_to_budget: Option<f64>,
    pub horizon: HorizonState,
}

/// The values safe to render on `backup.status.generationClosure`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct GenerationClosureReport {
    pub limit: u64,
    pub used: Option<u64>,
    pub spare: Option<u64>,
    pub growth_per_day: Option<f64>,
    pub days_to_budget: Option<f64>,
    pub horizon: HorizonState,
    pub sample_count: usize,
    pub top_consumers: Vec<ClosureEntryConsumption>,
}

impl GenerationClosureReport {
    pub fn unmeasured(limit: u64) -> Self {
        Self {
            limit,
            used: None,
            spare: None,
            growth_per_day: None,
            days_to_budget: None,
            horizon: HorizonState::Unknown,
            sample_count: 0,
            top_consumers: Vec::new(),
        }
    }
}

/// Classify the generation closure occupancy of the newest measured generation.
///
/// Follows the same honesty rules: unmeasured occupancy renders `Unknown` (never 0),
/// uncomputable horizon renders `Unknown` (never unlimited headroom).
pub fn classify_generation_closure(
    samples: &[GenerationClosureSample],
    limit: u64,
) -> GenerationClosureReport {
    let measured: Vec<&GenerationClosureSample> = samples
        .iter()
        .filter(|sample| sample.closure_objects.is_some())
        .collect();
    let Some(latest) = measured.last() else {
        return GenerationClosureReport::unmeasured(limit);
    };
    let used = latest
        .closure_objects
        .expect("filtered to measured samples");
    let spare = limit.saturating_sub(used);

    let window = &measured[measured.len().saturating_sub(RATE_WINDOW_SAMPLES)..];
    let fleet_rate = if window.len() < 2 {
        None
    } else {
        let first = window[0];
        rate_per_day(
            first.captured_at,
            first.closure_objects.expect("filtered to measured samples"),
            latest.captured_at,
            used,
        )
    };
    let (days_to_budget, horizon) = horizon_for(spare, fleet_rate);

    let top_consumers = if let Some(entries) = &latest.entry_objects {
        let proj = generation_closure_within(entries, limit).unwrap_or_else(|err| {
            GenerationClosureProjection {
                used: err.used,
                limit: err.limit,
                top_consumers: err.top_consumers,
            }
        });
        proj.top_consumers
            .into_iter()
            .map(|consumer| {
                let history: Vec<(u64, u64)> = window
                    .iter()
                    .filter_map(|sample| {
                        sample
                            .entry_objects
                            .as_ref()
                            .and_then(|e| e.get(&consumer.entry_id))
                            .map(|count| (sample.captured_at, *count))
                    })
                    .collect();
                let entry_rate = if history.len() < 2 {
                    None
                } else {
                    let (first_at, first_objs) = history[0];
                    let (last_at, last_objs) = history[history.len() - 1];
                    rate_per_day(first_at, first_objs, last_at, last_objs)
                };
                let (entry_days, entry_horizon) = horizon_for(spare, entry_rate);
                ClosureEntryConsumption {
                    entry_id: consumer.entry_id,
                    objects: consumer.objects,
                    growth_per_day: entry_rate,
                    days_to_budget: entry_days,
                    horizon: entry_horizon,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    GenerationClosureReport {
        limit,
        used: Some(used),
        spare: Some(spare),
        growth_per_day: fleet_rate,
        days_to_budget,
        horizon,
        sample_count: measured.len(),
        top_consumers,
    }
}
/// Fleet-wide object budget when creating a backup, including the manifest.
/// Backup status uses the same limit to estimate headroom for the next capture.
/// Use the publication cap so capture cannot stage more than it can upload.
pub const GENERATION_CLOSURE_LIMIT: u64 = crate::client_ops::PUBLICATION_OBJECT_CAP as u64;

/// How many top consumers `backup.status.generationClosure` and the refusal render.
pub const GENERATION_CLOSURE_TOP_CONSUMERS: usize = 5;

/// One named consumer in a generation closure projection.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClosureConsumer {
    pub entry_id: String,
    pub objects: u64,
}

/// Fleet-wide projection of generation closure occupancy against
/// [`GENERATION_CLOSURE_LIMIT`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationClosureProjection {
    pub used: u64,
    pub limit: u64,
    pub top_consumers: Vec<ClosureConsumer>,
}

/// Typed refusal emitted when a generation's projected closure exceeds
/// [`GENERATION_CLOSURE_LIMIT`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("generation_closure_over_cap: projected {used} objects exceed limit {limit} ({detail})")]
pub struct GenerationClosureOverCap {
    pub used: u64,
    pub limit: u64,
    pub top_consumers: Vec<ClosureConsumer>,
    pub detail: String,
}

/// Project the total closure count across all entries against
/// [`GENERATION_CLOSURE_LIMIT`].
///
/// This is the single projection function gating capture and driving
/// `backup.status.generationClosure`.
pub fn generation_closure_over_cap(
    entries: &BTreeMap<String, u64>,
) -> Result<GenerationClosureProjection, GenerationClosureOverCap> {
    generation_closure_within(entries, GENERATION_CLOSURE_LIMIT)
}

/// [`generation_closure_over_cap`] against an explicit limit. Production always
/// passes [`GENERATION_CLOSURE_LIMIT`]; tests use a small limit so a fixture of
/// a few megabytes can reproduce the pressure a fleet of gigabytes produces.
pub fn generation_closure_within(
    entries: &BTreeMap<String, u64>,
    limit: u64,
) -> Result<GenerationClosureProjection, GenerationClosureOverCap> {
    let checked = entries
        .values()
        .try_fold(0u64, |sum, &value| sum.checked_add(value));
    check_generation_closure(entries, checked, limit)
}

/// Admit the distinct closure while keeping per-entry support counts for attribution.
pub fn generation_distinct_closure_within(
    entries: &BTreeMap<String, u64>,
    used: u64,
    limit: u64,
) -> Result<GenerationClosureProjection, GenerationClosureOverCap> {
    check_generation_closure(entries, Some(used), limit)
}

fn check_generation_closure(
    entries: &BTreeMap<String, u64>,
    checked: Option<u64>,
    limit: u64,
) -> Result<GenerationClosureProjection, GenerationClosureOverCap> {
    let used = checked.unwrap_or(u64::MAX);
    let mut ranked: Vec<ClosureConsumer> = entries
        .iter()
        .map(|(entry_id, &objects)| ClosureConsumer {
            entry_id: entry_id.clone(),
            objects,
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.objects
            .cmp(&a.objects)
            .then_with(|| a.entry_id.cmp(&b.entry_id))
    });
    ranked.truncate(GENERATION_CLOSURE_TOP_CONSUMERS);

    let projection = GenerationClosureProjection {
        used,
        limit,
        top_consumers: ranked,
    };

    if checked.is_none() || used > limit {
        let mut details = Vec::new();
        for consumer in &projection.top_consumers {
            details.push(format!(
                "{}: {} objects",
                consumer.entry_id, consumer.objects
            ));
        }
        let detail = details.join(", ");
        Err(GenerationClosureOverCap {
            used,
            limit,
            top_consumers: projection.top_consumers,
            detail,
        })
    } else {
        Ok(projection)
    }
}

/// The closure one PageDb capture is asked to fit (cap escalation).
///
/// The capture extends its repack selection past the usual rule until its
/// projected closure is at most `target`. `limit` is the most it may take
/// while every later budgeted entry of the same generation can still reach
/// its provable floor; a capture whose fully consolidated closure still
/// exceeds `limit` is refused before any page is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageDbClosureCap {
    pub target: u64,
    pub limit: u64,
}

/// What the budget knows about one budgeted entry (a filetree's packs or a
/// PageDb entry) before capturing it.
///
/// The two figures have different jobs. `floor` is proven: the entry cannot
/// add fewer objects, so it is the only figure allowed to make a capture
/// infeasible or to shrink an earlier entry's hard limit. `estimate` is a
/// guess of what the entry will add once consolidated; it only steers how the
/// spare budget is shared out as escalation targets. An estimate can be high
/// (a database full of duplicate or zeroed pages consolidates far below one
/// slot per page), so treating it as a reserve would refuse entries, and evict
/// repo folders, that actually fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageDbClosureNeed {
    /// The fewest closure objects the entry can add: two for a PageDb entry
    /// with pages (a map root and one slab), none for a filetree (its files
    /// may all be gone by the time it is walked).
    pub floor: u64,
    /// The closure the entry is expected to take fully consolidated.
    pub estimate: u64,
    /// Weight of the entry's share of the spare budget: the slab or pack count
    /// behind `estimate`.
    pub weight: u64,
}

/// Apportions the generation closure limit across the budgeted entries,
/// captured one after another: filetree entries (their packs,
/// `FILETREE_PACKING.md`) and then PageDb entries.
///
/// Every unbudgeted entry (whole databases, skipped mechanisms, carried
/// copies) is known exactly and is charged up front. Each budgeted entry
/// brings a [`PageDbClosureNeed`]: a proven `floor` and an `estimate`. At each
/// entry's turn its cap is:
///
/// - `limit` = the limit, minus everything already captured, minus the
///   floor of every other budgeted entry not yet captured. Only floors are
///   subtracted, so a refusal against `limit` proves the entry cannot fit
///   beside what was captured exactly; a guess about a later entry never
///   refuses an earlier one.
/// - `target` = its estimate plus a share of the estimated spare (the limit,
///   minus everything captured, minus the estimate of every entry still to
///   capture, this one included), proportional to its weight, and never more
///   than `limit`.
///
/// Sharing the spare by weight, rather than letting each entry keep all of
/// it, spreads the repack cost across the databases in proportion to their
/// size instead of forcing whichever database happens to be captured last
/// into a full rewrite. An entry that needs less than its target leaves the
/// rest to the entries after it, because each cap is recomputed from what is
/// actually left. An entry may also take more than its target, up to its
/// limit; the entries after it then get smaller targets, and the generation
/// gate over the exact captured closure has the last word.
#[derive(Debug, Clone)]
pub struct PageDbClosureBudget {
    limit: u64,
    used: u64,
    pending: BTreeMap<String, PageDbClosureNeed>,
}

impl PageDbClosureBudget {
    /// Charge `fixed` (the exact closure of every unbudgeted entry, by entry)
    /// and reserve every budgeted entry's floor. Returns a
    /// [`GenerationClosureOverCap`] only when even that cannot fit: then no
    /// selection of any budgeted entry could make the generation publishable.
    /// Estimates never refuse, because they are not bounds.
    pub fn new(
        limit: u64,
        fixed: &BTreeMap<String, u64>,
        pending: BTreeMap<String, PageDbClosureNeed>,
    ) -> Result<Self, GenerationClosureOverCap> {
        let mut floor = fixed.clone();
        for (entry_id, need) in &pending {
            let count = floor.entry(entry_id.clone()).or_insert(0);
            *count = count
                .checked_add(need.floor)
                .ok_or_else(|| GenerationClosureOverCap {
                    used: u64::MAX,
                    limit,
                    top_consumers: Vec::new(),
                    detail: format!("closure count overflow for {entry_id}"),
                })?;
        }
        generation_closure_within(&floor, limit).map_err(|mut refusal| {
            refusal.detail = format!(
                "even with every filetree and page-db entry at its smallest provable closure: {}",
                refusal.detail
            );
            refusal
        })?;
        Ok(Self {
            limit,
            used: fixed.values().copied().sum(),
            pending,
        })
    }

    /// The cap for `entry_id`, the next budgeted entry to capture. An entry
    /// the budget was not told about has no floor or estimate of its own; it
    /// may use whatever the pending floors leave, and its target is that too.
    pub fn cap_for(&self, entry_id: &str) -> PageDbClosureCap {
        let left = self.limit.saturating_sub(self.used);
        let other_floors = self
            .pending
            .iter()
            .filter(|(id, _)| id.as_str() != entry_id)
            .fold(0u64, |sum, (_, need)| sum.saturating_add(need.floor));
        let limit = left.saturating_sub(other_floors);
        let Some(need) = self.pending.get(entry_id) else {
            return PageDbClosureCap {
                target: limit,
                limit,
            };
        };
        let estimated = self
            .pending
            .values()
            .fold(0u64, |sum, need| sum.saturating_add(need.estimate));
        let spare = left.saturating_sub(estimated);
        let total_weight: u128 = self
            .pending
            .values()
            .map(|need| u128::from(need.weight))
            .sum();
        let share = (u128::from(spare) * u128::from(need.weight))
            .checked_div(total_weight)
            .map(|share| share as u64)
            .unwrap_or(spare);
        PageDbClosureCap {
            target: need.estimate.saturating_add(share).min(limit),
            limit,
        }
    }

    /// Charge the closure `entry_id` actually took and release its reserve.
    pub fn record(&mut self, entry_id: &str, objects: u64) {
        self.pending.remove(entry_id);
        self.used = self.used.saturating_add(objects);
    }

    /// Objects charged so far: the fixed entries plus every recorded capture.
    pub fn used(&self) -> u64 {
        self.used
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    #[test]
    fn consumer_projection_uses_the_supplied_limit() {
        let sample = GenerationClosureSample {
            captured_at: 1,
            closure_objects: Some(20),
            entry_objects: Some(BTreeMap::from([("a".into(), 20)])),
        };
        let report = classify_generation_closure(&[sample], 10);
        assert_eq!(report.limit, 10);
        assert_eq!(report.spare, Some(0));
        assert_eq!(report.top_consumers[0].objects, 20);
    }

    #[test]
    fn budget_overflow_is_refused() {
        let entries = BTreeMap::from([("a".into(), u64::MAX), ("b".into(), 1)]);
        assert!(generation_closure_within(&entries, u64::MAX).is_err());
        assert!(PageDbClosureBudget::new(
            u64::MAX,
            &BTreeMap::from([("a".into(), u64::MAX)]),
            BTreeMap::from([(
                "a".into(),
                PageDbClosureNeed {
                    floor: 1,
                    estimate: 1,
                    weight: 1
                }
            )])
        )
        .is_err());
    }

    #[test]
    fn closure_weight_sum_does_not_overflow() {
        let budget = PageDbClosureBudget::new(
            100,
            &BTreeMap::new(),
            BTreeMap::from([
                (
                    "a".into(),
                    PageDbClosureNeed {
                        floor: 1,
                        estimate: 1,
                        weight: u64::MAX,
                    },
                ),
                (
                    "b".into(),
                    PageDbClosureNeed {
                        floor: 1,
                        estimate: 1,
                        weight: u64::MAX,
                    },
                ),
            ]),
        )
        .unwrap();
        assert_eq!(budget.cap_for("a").target, 50);
    }

    fn measured(at: u64, references: u64) -> GenerationClosureSample {
        GenerationClosureSample {
            captured_at: at,
            closure_objects: Some(references),
            entry_objects: None,
        }
    }

    fn measured_entries(at: u64, entries: &[(&str, u64)]) -> GenerationClosureSample {
        let entry_objects: BTreeMap<String, u64> = entries
            .iter()
            .map(|(id, count)| ((*id).to_string(), *count))
            .collect();
        let references = entry_objects.values().sum();
        GenerationClosureSample {
            captured_at: at,
            closure_objects: Some(references),
            entry_objects: Some(entry_objects),
        }
    }

    #[test]
    fn occupancy_reports_the_measured_value() {
        let report = classify_generation_closure(&[measured(0, 37_000)], 60_000);
        assert_eq!(report.used, Some(37_000));
        assert_eq!(report.spare, Some(23_000));
        assert_eq!(report.sample_count, 1);
    }

    #[test]
    fn never_measured_is_not_zero() {
        let legacy = GenerationClosureSample {
            captured_at: 0,
            closure_objects: None,
            entry_objects: None,
        };
        let report = classify_generation_closure(&[legacy], 60_000);
        assert_eq!(report.used, None);
        assert_eq!(report.spare, None);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.sample_count, 0);

        // Measured-and-zero is a real, distinct measurement.
        let report = classify_generation_closure(&[measured(0, 0)], 60_000);
        assert_eq!(report.used, Some(0));
        assert_eq!(report.spare, Some(60_000));
    }

    #[test]
    fn insufficient_history_is_unknown_not_unbounded() {
        let report = classify_generation_closure(&[measured(0, 3_000)], 60_000);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.days_to_budget, None);
        assert_eq!(report.growth_per_day, None);
        // The one string that must never describe an unmeasured rate.
        assert_ne!(report.horizon.as_str(), "notGrowing");

        // Two measured samples at the same instant still yield no rate.
        let report =
            classify_generation_closure(&[measured(DAY, 3_000), measured(DAY, 4_000)], 60_000);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.days_to_budget, None);
    }

    #[test]
    fn unmeasured_generations_are_skipped_not_zeroed() {
        let legacy = |at: u64| GenerationClosureSample {
            captured_at: at,
            ..Default::default()
        };
        let samples = [
            legacy(0),
            measured(DAY, 10_000),
            legacy(2 * DAY),
            measured(3 * DAY, 12_000),
        ];
        let report = classify_generation_closure(&samples, 60_000);
        assert_eq!(report.sample_count, 2);
        // Rate spans the two measured points only: +2000 over two days.
        assert_eq!(report.growth_per_day, Some(1_000.0));
        assert_eq!(report.horizon, HorizonState::CountingDown);
        assert_eq!(report.days_to_budget, Some(48.0));
    }

    #[test]
    fn shrinking_usage_is_measured_not_a_countdown() {
        let samples = [measured(0, 40_000), measured(DAY, 30_000)];
        let report = classify_generation_closure(&samples, 60_000);
        assert_eq!(report.horizon, HorizonState::NotGrowing);
        assert_eq!(report.days_to_budget, None);
        assert_eq!(report.growth_per_day, Some(-10_000.0));
        // NotGrowing is a measured verdict, distinguishable from unmeasured.
        assert_ne!(report.horizon, HorizonState::Unknown);
    }

    /// The property this surface exists for: as a growing entry's rate rises,
    /// the horizon must shorten. A static-snapshot test cannot see this.
    #[test]
    fn horizon_shortens_as_growth_accelerates() {
        // One entry doubling daily: 1000, 2000, 4000, 8000, 16000.
        let mut samples = Vec::new();
        let mut references = 1_000u64;
        let mut horizons = Vec::new();
        for day in 0..5 {
            samples.push(measured(day * DAY, references));
            let report = classify_generation_closure(&samples, 60_000);
            horizons.push((report.horizon, report.days_to_budget));
            references *= 2;
        }
        assert_eq!(horizons[0].0, HorizonState::Unknown);
        for (day, (state, days)) in horizons.iter().enumerate().skip(1) {
            assert_eq!(*state, HorizonState::CountingDown, "day {day}");
            let days = days.expect("counting down quotes a horizon");
            if day >= 2 {
                let previous = horizons[day - 1].1.expect("previous day counted down");
                assert!(
                    days < previous,
                    "day {day}: horizon {days} must be shorter than {previous} as the rate rises"
                );
            }
        }
    }

    #[test]
    fn top_consumers_are_named_with_their_own_horizons() {
        let samples = [
            measured_entries(0, &[("big", 1_000), ("flat", 500)]),
            measured_entries(DAY, &[("big", 3_000), ("flat", 500)]),
        ];
        let report = classify_generation_closure(&samples, 60_000);
        assert_eq!(report.used, Some(3_500));
        let big = &report.top_consumers[0];
        assert_eq!(big.entry_id, "big");
        assert_eq!(big.objects, 3_000);
        assert_eq!(big.growth_per_day, Some(2_000.0));
        assert_eq!(big.horizon, HorizonState::CountingDown);
        // The entry horizon charges the whole fleet spare to this entry alone.
        assert_eq!(big.days_to_budget, Some(56_500.0 / 2_000.0));
        let flat = &report.top_consumers[1];
        assert_eq!(flat.entry_id, "flat");
        assert_eq!(flat.horizon, HorizonState::NotGrowing);
    }

    #[test]
    fn top_consumers_skip_entries_measured_only_once() {
        let samples = [
            measured_entries(0, &[("old", 2_000)]),
            measured_entries(DAY, &[("old", 2_000), ("new", 4_000)]),
        ];
        let report = classify_generation_closure(&samples, 60_000);
        let new = report
            .top_consumers
            .iter()
            .find(|entry| entry.entry_id == "new")
            .expect("new entry is a top consumer");
        assert_eq!(new.horizon, HorizonState::Unknown);
        assert_eq!(new.days_to_budget, None);
    }

    #[test]
    fn window_limits_the_rate_to_recent_history() {
        // One hundred flat generations, then growth. The windowed rate must
        // see the recent growth, not drown it in ancient flat history.
        let mut samples: Vec<GenerationClosureSample> =
            (0..100).map(|day| measured(day * DAY, 10_000)).collect();
        samples.push(measured(100 * DAY, 20_000));
        let report = classify_generation_closure(&samples, 60_000);
        assert_eq!(report.sample_count, 101);
        // Window covers days 93..=100: flat until day 99, then +10k in a day.
        // Window covers days 93..=100: flat until day 99, then +10k in a day.
        assert_eq!(report.growth_per_day, Some(10_000.0 / 7.0));
    }

    fn closure_sample(at: u64, objects: u64) -> GenerationClosureSample {
        GenerationClosureSample {
            captured_at: at,
            closure_objects: Some(objects),
            entry_objects: None,
        }
    }

    #[test]
    fn generation_closure_unknown_horizon_when_unmeasured() {
        let empty = GenerationClosureSample {
            captured_at: 0,
            closure_objects: None,
            entry_objects: None,
        };
        let report = classify_generation_closure(&[empty], 100);
        assert_eq!(report.used, None);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.days_to_budget, None);
        assert_eq!(report.horizon.as_str(), "unknown");
    }

    #[test]
    fn generation_closure_not_growing_horizon() {
        let samples = [closure_sample(0, 40), closure_sample(DAY, 35)];
        let report = classify_generation_closure(&samples, 100);
        assert_eq!(report.used, Some(35));
        assert_eq!(report.horizon, HorizonState::NotGrowing);
        assert_eq!(report.days_to_budget, None);
        assert_eq!(report.horizon.as_str(), "notGrowing");
    }

    #[test]
    fn generation_closure_counting_down_horizon() {
        let samples = [closure_sample(0, 40), closure_sample(DAY, 50)];
        let report = classify_generation_closure(&samples, 100);
        assert_eq!(report.used, Some(50));
        assert_eq!(report.horizon, HorizonState::CountingDown);
        assert_eq!(report.horizon.as_str(), "countingDown");
        assert_eq!(report.days_to_budget, Some(5.0));
    }

    #[test]
    fn generation_closure_top_consumers_calls_projection() {
        let mut entries = BTreeMap::new();
        entries.insert("broca".to_string(), 32);
        entries.insert("claustrum".to_string(), 10);
        let sample = GenerationClosureSample {
            captured_at: 0,
            closure_objects: Some(42),
            entry_objects: Some(entries),
        };
        let report = classify_generation_closure(&[sample], 100);
        assert_eq!(report.used, Some(42));
        assert_eq!(report.top_consumers.len(), 2);
        assert_eq!(report.top_consumers[0].entry_id, "broca");
        assert_eq!(report.top_consumers[0].objects, 32);
    }

    fn need(floor: u64, estimate: u64, weight: u64) -> PageDbClosureNeed {
        PageDbClosureNeed {
            floor,
            estimate,
            weight,
        }
    }

    #[test]
    fn page_db_budget_refuses_only_when_the_floors_cannot_fit() {
        let fixed = BTreeMap::from([("files".to_string(), 600)]);
        let pending = BTreeMap::from([
            ("a".to_string(), need(2, 300, 250)),
            ("b".to_string(), need(2, 100, 90)),
        ]);
        // The estimates (400 more) do not fit beside the fixed 600, but they
        // are guesses: only the floors may make the generation infeasible.
        assert!(PageDbClosureBudget::new(700, &fixed, pending.clone()).is_ok());
        assert!(PageDbClosureBudget::new(604, &fixed, pending.clone()).is_ok());
        let refusal = PageDbClosureBudget::new(603, &fixed, pending).unwrap_err();
        assert_eq!((refusal.used, refusal.limit), (604, 603));
        assert!(
            refusal.detail.contains("smallest provable closure"),
            "{}",
            refusal.detail
        );
    }

    #[test]
    fn page_db_budget_shares_the_spare_by_weight_and_rolls_the_unused_share_forward() {
        let fixed = BTreeMap::from([("files".to_string(), 500)]);
        let pending = BTreeMap::from([
            ("a".to_string(), need(2, 200, 300)),
            ("b".to_string(), need(2, 100, 100)),
        ]);
        let mut budget = PageDbClosureBudget::new(1_000, &fixed, pending.clone()).unwrap();
        // Estimated spare = 1000 - 500 - (200 + 100) = 200; a holds 3/4 of the
        // weight. Its limit keeps back only b's floor.
        assert_eq!(
            budget.cap_for("a"),
            PageDbClosureCap {
                target: 350,
                limit: 498
            }
        );
        // a took less than its target; b may use everything that is left.
        budget.record("a", 250);
        assert_eq!(
            budget.cap_for("b"),
            PageDbClosureCap {
                target: 250,
                limit: 250
            }
        );
        budget.record("b", 250);
        assert_eq!(budget.used(), 1_000);

        // The extra 1,000 objects give a 750 more and b 250 more while
        // both are pending; neither needs to fit under its previous target.
        let larger = PageDbClosureBudget::new(2_000, &fixed, pending).unwrap();
        assert_eq!(larger.cap_for("a").target, 1_100);
        assert_eq!(larger.cap_for("b").target, 400);
    }

    /// An earlier entry's hard limit must not shrink by a later entry's
    /// estimate: an overstated estimate would otherwise refuse the earlier
    /// entry (a repo folder, in practice) although everything fits.
    #[test]
    fn page_db_budget_limit_reserves_later_floors_not_later_estimates() {
        let pending = BTreeMap::from([
            ("filetree".to_string(), need(0, 40, 40)),
            ("page-db".to_string(), need(2, 900, 900)),
        ]);
        let budget = PageDbClosureBudget::new(1_000, &BTreeMap::new(), pending).unwrap();
        // The page-db entry will take 900 if the estimate is right, 2 if the
        // database is mostly zeroed pages. Only the 2 is certain.
        assert_eq!(budget.cap_for("filetree").limit, 998);
        assert_eq!(budget.cap_for("page-db").limit, 1_000);
    }

    #[test]
    fn page_db_budget_target_never_exceeds_the_limit() {
        let fixed = BTreeMap::from([("files".to_string(), 900)]);
        let pending = BTreeMap::from([
            ("a".to_string(), need(2, 300, 1)),
            ("b".to_string(), need(2, 50, 1)),
        ]);
        let budget = PageDbClosureBudget::new(1_000, &fixed, pending).unwrap();
        assert_eq!(
            budget.cap_for("a"),
            PageDbClosureCap {
                target: 98,
                limit: 98
            }
        );
        // An entry the budget was not told about gets what the floors leave.
        assert_eq!(
            budget.cap_for("unknown"),
            PageDbClosureCap {
                target: 96,
                limit: 96
            }
        );
    }
}
