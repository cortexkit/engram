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

/// How many per-entry consumers the report names. Aggregate occupancy answers
/// "how close is the cap"; only a named list answers "who is consuming it",
/// which is the question that previously took a manual manifest decode.
pub const TOP_CONSUMER_COUNT: usize = 5;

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

/// Durable facts for one generation, ordered by capture time.
///
/// `references` is the count of `DataRef`s sealed into that generation's
/// manifest body; `entry_references` breaks the same count down by entry.
/// Both are `None` for any generation captured before this accounting was
/// recorded: unknown, never zero.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceSample {
    pub captured_at: u64,
    pub references: Option<u64>,
    pub entry_references: Option<BTreeMap<String, u64>>,
}

/// One named consumer of the budget in the latest measured generation.
#[derive(Debug, Clone, PartialEq)]
pub struct EntryConsumption {
    pub entry_id: String,
    pub references: u64,
    pub growth_per_day: Option<f64>,
    /// Days until THIS entry alone would exhaust the fleet's remaining budget
    /// at its own measured rate. Charging the whole spare capacity to one
    /// entry is deliberately conservative: it is the soonest moment that
    /// entry could single-handedly force the planning-time refusal.
    pub days_to_budget: Option<f64>,
    pub horizon: HorizonState,
}

/// The values safe to render on `backup.status`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReferenceBudgetReport {
    pub budget: u64,
    /// References in the newest measured generation's sealed manifest.
    pub used: Option<u64>,
    pub spare: Option<u64>,
    /// Fleet-wide growth in references per day over the window.
    pub growth_per_day: Option<f64>,
    /// Days until the measured growth rate exhausts `spare`.
    pub days_to_budget: Option<f64>,
    pub horizon: HorizonState,
    /// How many measured generations the window held. Zero means nothing has
    /// ever been measured and every field above is absent.
    pub sample_count: usize,
    pub top_consumers: Vec<EntryConsumption>,
}

impl ReferenceBudgetReport {
    fn unmeasured(budget: u64) -> Self {
        Self {
            budget,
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

/// Classify the reference-budget occupancy of the newest measured generation.
///
/// `samples` must be ordered by capture time. Unmeasured generations
/// (`references: None`) are skipped, not zeroed: a ledger mixing legacy and
/// measured rows derives its rate only from rows that carry the measurement.
pub fn classify(samples: &[ReferenceSample], budget: u64) -> ReferenceBudgetReport {
    let measured: Vec<&ReferenceSample> = samples
        .iter()
        .filter(|sample| sample.references.is_some())
        .collect();
    let Some(latest) = measured.last() else {
        return ReferenceBudgetReport::unmeasured(budget);
    };
    let used = latest.references.expect("filtered to measured samples");
    let spare = budget.saturating_sub(used);

    let window = &measured[measured.len().saturating_sub(RATE_WINDOW_SAMPLES)..];
    let fleet_rate = if window.len() < 2 {
        None
    } else {
        let first = window[0];
        rate_per_day(
            first.captured_at,
            first.references.expect("filtered to measured samples"),
            latest.captured_at,
            used,
        )
    };
    let (days_to_budget, horizon) = horizon_for(spare, fleet_rate);

    let mut top_consumers: Vec<EntryConsumption> = latest
        .entry_references
        .as_ref()
        .map(|entries| {
            let mut ranked: Vec<(&String, &u64)> = entries.iter().collect();
            ranked.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            ranked
                .into_iter()
                .take(TOP_CONSUMER_COUNT)
                .map(|(entry_id, references)| {
                    // An entry absent from a window sample was not measured
                    // there (it may not have been captured at all), so only
                    // samples naming the entry feed its rate.
                    let history: Vec<(u64, u64)> = window
                        .iter()
                        .filter_map(|sample| {
                            sample
                                .entry_references
                                .as_ref()
                                .and_then(|entries| entries.get(entry_id.as_str()))
                                .map(|count| (sample.captured_at, *count))
                        })
                        .collect();
                    let entry_rate = if history.len() < 2 {
                        None
                    } else {
                        let (first_at, first_refs) = history[0];
                        let (last_at, last_refs) = history[history.len() - 1];
                        rate_per_day(first_at, first_refs, last_at, last_refs)
                    };
                    let (entry_days, entry_horizon) = horizon_for(spare, entry_rate);
                    EntryConsumption {
                        entry_id: entry_id.clone(),
                        references: *references,
                        growth_per_day: entry_rate,
                        days_to_budget: entry_days,
                        horizon: entry_horizon,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    // Defensive: the take() above already bounds the list, but the render
    // contract is "top consumers", so never let an implementation drift
    // surface the whole fleet here.
    top_consumers.truncate(TOP_CONSUMER_COUNT);

    ReferenceBudgetReport {
        budget,
        used: Some(used),
        spare: Some(spare),
        growth_per_day: fleet_rate,
        days_to_budget,
        horizon,
        sample_count: measured.len(),
        top_consumers,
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

/// The values safe to render on `backup.status.generationClosure` (C4, A10).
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
        let proj = generation_closure_over_cap(entries).unwrap_or_else(|err| {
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
/// The v2 fleet-wide admission limit on total closure objects per generation
/// (CP2P §3): the limit a generation can actually publish
/// (`client_ops::PUBLICATION_EFFECTIVE_OBJECT_LIMIT`). The capture gate and
/// `backup.status.generationClosure` both read it, so a generation the gate
/// admits is one the Worker accepts.
pub const GENERATION_CLOSURE_LIMIT: u64 =
    crate::client_ops::PUBLICATION_EFFECTIVE_OBJECT_LIMIT as u64;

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
/// [`GENERATION_CLOSURE_LIMIT`] (CP2P §3).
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
/// `backup.status.generationClosure` (CP2P §3, C4, A10).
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
    let used: u64 = entries.values().copied().sum();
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

    if used > limit {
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

/// The closure one PageDb capture is asked to fit (`CLOUD_PLANE_V2_PAGEMAP.md`
/// §4, cap escalation).
///
/// The capture extends its repack selection past the usual rule until its
/// projected closure is at most `target`. `limit` is the most it may take
/// without making a later PageDb entry of the same generation infeasible; a
/// capture whose fully consolidated closure still exceeds `limit` is refused
/// before any page is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageDbClosureCap {
    pub target: u64,
    pub limit: u64,
}

/// What the budget knows about one PageDb entry before capturing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageDbClosureNeed {
    /// Closure of the entry fully consolidated: `C` slabs plus the objects of
    /// a Base page map over all its pages. No selection can go lower.
    pub minimum: u64,
    /// Weight of the entry's share of the spare budget: its minimum slab count
    /// `C`, the page count divided by pages per slab, rounded up.
    pub weight: u64,
}

/// Apportions the generation closure limit across the budgeted entries,
/// captured one after another: filetree entries (their packs,
/// `FILETREE_PACKING.md`) and then PageDb entries.
///
/// Every unbudgeted entry (whole databases, skipped mechanisms) is captured
/// first, so its closure is known exactly and is charged up front. A filetree
/// entry's reserve (`minimum`) is its pack bound `C`; its large-file chunks are
/// not reserved but come out of the spare, charged exactly when the entry
/// records what it took. A PageDb entry's reserve is its fully consolidated
/// closure. At each entry's turn the spare is the limit, minus everything
/// already captured, minus the minimum of every budgeted entry not yet
/// captured (this one included). The entry's cap is:
///
/// - `target` = its minimum plus a share of the spare proportional to its
///   minimum slab count `C` among the entries still to capture;
/// - `limit` = its minimum plus the whole spare.
///
/// Reserving only the minimum for later entries is what makes the rule
/// refuse exactly when full consolidation of every PageDb entry cannot fit:
/// no entry can take budget that a later one needs even fully consolidated.
/// Sharing the spare by `C`, rather than letting each entry keep all of it,
/// spreads the repack cost across the databases in proportion to their size
/// instead of forcing whichever database happens to be captured last into a
/// full rewrite. An entry that needs less than its target leaves the rest to
/// the entries after it, because each target is recomputed from what is
/// actually left.
#[derive(Debug, Clone)]
pub struct PageDbClosureBudget {
    limit: u64,
    used: u64,
    pending: BTreeMap<String, PageDbClosureNeed>,
}

impl PageDbClosureBudget {
    /// Charge `fixed` (the exact closure of every unbudgeted entry, by entry)
    /// and reserve every budgeted entry's minimum. Returns a
    /// [`GenerationClosureOverCap`] when even that cannot fit: then no
    /// selection of any budgeted entry could make the generation publishable.
    pub fn new(
        limit: u64,
        fixed: &BTreeMap<String, u64>,
        pending: BTreeMap<String, PageDbClosureNeed>,
    ) -> Result<Self, GenerationClosureOverCap> {
        let mut floor = fixed.clone();
        for (entry_id, need) in &pending {
            *floor.entry(entry_id.clone()).or_insert(0) += need.minimum;
        }
        generation_closure_within(&floor, limit).map_err(|mut refusal| {
            refusal.detail = format!(
                "even with every filetree and page-db entry fully consolidated: {}",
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

    /// The cap for `entry_id`, the next PageDb entry to capture. An entry the
    /// budget was not told about has no reserved minimum; it may use whatever
    /// is left after the other pending minimums, and its target is that too.
    pub fn cap_for(&self, entry_id: &str) -> PageDbClosureCap {
        let reserved: u64 = self.pending.values().map(|need| need.minimum).sum();
        let spare = self
            .limit
            .saturating_sub(self.used)
            .saturating_sub(reserved);
        let Some(need) = self.pending.get(entry_id) else {
            return PageDbClosureCap {
                target: spare,
                limit: spare,
            };
        };
        let total_weight: u64 = self.pending.values().map(|need| need.weight).sum();
        let share = if total_weight == 0 {
            spare
        } else {
            (u128::from(spare) * u128::from(need.weight) / u128::from(total_weight)) as u64
        };
        PageDbClosureCap {
            target: need.minimum + share,
            limit: need.minimum + spare,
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

    fn measured(at: u64, references: u64) -> ReferenceSample {
        ReferenceSample {
            captured_at: at,
            references: Some(references),
            entry_references: None,
        }
    }

    fn measured_entries(at: u64, entries: &[(&str, u64)]) -> ReferenceSample {
        let entry_references: BTreeMap<String, u64> = entries
            .iter()
            .map(|(id, count)| ((*id).to_string(), *count))
            .collect();
        let references = entry_references.values().sum();
        ReferenceSample {
            captured_at: at,
            references: Some(references),
            entry_references: Some(entry_references),
        }
    }

    #[test]
    fn occupancy_reports_the_measured_value() {
        let report = classify(&[measured(0, 37_000)], 60_000);
        assert_eq!(report.used, Some(37_000));
        assert_eq!(report.spare, Some(23_000));
        assert_eq!(report.sample_count, 1);
    }

    #[test]
    fn never_measured_is_not_zero() {
        let legacy = ReferenceSample {
            captured_at: 0,
            references: None,
            entry_references: None,
        };
        let report = classify(&[legacy], 60_000);
        assert_eq!(report.used, None);
        assert_eq!(report.spare, None);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.sample_count, 0);

        // Measured-and-zero is a real, distinct measurement.
        let report = classify(&[measured(0, 0)], 60_000);
        assert_eq!(report.used, Some(0));
        assert_eq!(report.spare, Some(60_000));
    }

    #[test]
    fn insufficient_history_is_unknown_not_unbounded() {
        let report = classify(&[measured(0, 3_000)], 60_000);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.days_to_budget, None);
        assert_eq!(report.growth_per_day, None);
        // The one string that must never describe an unmeasured rate.
        assert_ne!(report.horizon.as_str(), "notGrowing");

        // Two measured samples at the same instant still yield no rate.
        let report = classify(&[measured(DAY, 3_000), measured(DAY, 4_000)], 60_000);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.days_to_budget, None);
    }

    #[test]
    fn unmeasured_generations_are_skipped_not_zeroed() {
        let legacy = |at: u64| ReferenceSample {
            captured_at: at,
            ..Default::default()
        };
        let samples = [
            legacy(0),
            measured(DAY, 10_000),
            legacy(2 * DAY),
            measured(3 * DAY, 12_000),
        ];
        let report = classify(&samples, 60_000);
        assert_eq!(report.sample_count, 2);
        // Rate spans the two measured points only: +2000 over two days.
        assert_eq!(report.growth_per_day, Some(1_000.0));
        assert_eq!(report.horizon, HorizonState::CountingDown);
        assert_eq!(report.days_to_budget, Some(48.0));
    }

    #[test]
    fn shrinking_usage_is_measured_not_a_countdown() {
        let samples = [measured(0, 40_000), measured(DAY, 30_000)];
        let report = classify(&samples, 60_000);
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
            let report = classify(&samples, 60_000);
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
        let report = classify(&samples, 60_000);
        assert_eq!(report.used, Some(3_500));
        let big = &report.top_consumers[0];
        assert_eq!(big.entry_id, "big");
        assert_eq!(big.references, 3_000);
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
        let report = classify(&samples, 60_000);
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
        let mut samples: Vec<ReferenceSample> =
            (0..100).map(|day| measured(day * DAY, 10_000)).collect();
        samples.push(measured(100 * DAY, 20_000));
        let report = classify(&samples, 60_000);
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
        let report = classify_generation_closure(&[empty], 65_536);
        assert_eq!(report.used, None);
        assert_eq!(report.horizon, HorizonState::Unknown);
        assert_eq!(report.days_to_budget, None);
        assert_eq!(report.horizon.as_str(), "unknown");
    }

    #[test]
    fn generation_closure_not_growing_horizon() {
        let samples = [closure_sample(0, 40_000), closure_sample(DAY, 35_000)];
        let report = classify_generation_closure(&samples, 65_536);
        assert_eq!(report.used, Some(35_000));
        assert_eq!(report.horizon, HorizonState::NotGrowing);
        assert_eq!(report.days_to_budget, None);
        assert_eq!(report.horizon.as_str(), "notGrowing");
    }

    #[test]
    fn generation_closure_counting_down_horizon() {
        let samples = [closure_sample(0, 40_000), closure_sample(DAY, 50_000)];
        let report = classify_generation_closure(&samples, 65_536);
        assert_eq!(report.used, Some(50_000));
        assert_eq!(report.horizon, HorizonState::CountingDown);
        assert_eq!(report.horizon.as_str(), "countingDown");
        assert!(report.days_to_budget.is_some());
    }

    #[test]
    fn generation_closure_top_consumers_calls_projection() {
        let mut entries = BTreeMap::new();
        entries.insert("broca".to_string(), 32_000);
        entries.insert("claustrum".to_string(), 10_000);
        let sample = GenerationClosureSample {
            captured_at: 0,
            closure_objects: Some(42_000),
            entry_objects: Some(entries),
        };
        let report = classify_generation_closure(&[sample], 65_536);
        assert_eq!(report.used, Some(42_000));
        assert_eq!(report.top_consumers.len(), 2);
        assert_eq!(report.top_consumers[0].entry_id, "broca");
        assert_eq!(report.top_consumers[0].objects, 32_000);
    }

    fn need(minimum: u64, weight: u64) -> PageDbClosureNeed {
        PageDbClosureNeed { minimum, weight }
    }

    #[test]
    fn page_db_budget_refuses_only_when_every_minimum_cannot_fit() {
        let fixed = BTreeMap::from([("files".to_string(), 600)]);
        let pending = BTreeMap::from([
            ("a".to_string(), need(300, 250)),
            ("b".to_string(), need(100, 90)),
        ]);
        assert!(PageDbClosureBudget::new(1_000, &fixed, pending.clone()).is_ok());
        let refusal = PageDbClosureBudget::new(999, &fixed, pending).unwrap_err();
        assert_eq!((refusal.used, refusal.limit), (1_000, 999));
        assert!(
            refusal.detail.contains("fully consolidated"),
            "{}",
            refusal.detail
        );
    }

    #[test]
    fn page_db_budget_shares_the_spare_by_weight_and_rolls_the_unused_share_forward() {
        let fixed = BTreeMap::from([("files".to_string(), 500)]);
        let pending = BTreeMap::from([
            ("a".to_string(), need(200, 300)),
            ("b".to_string(), need(100, 100)),
        ]);
        let mut budget = PageDbClosureBudget::new(1_000, &fixed, pending).unwrap();
        // Spare = 1000 - 500 - (200 + 100) = 200; a holds 3/4 of the weight.
        assert_eq!(
            budget.cap_for("a"),
            PageDbClosureCap {
                target: 350,
                limit: 400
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
    }
}
