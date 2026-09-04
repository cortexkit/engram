//! Backup scheduling (design §14): pure decision logic, simulated in
//! tests (REQ-14-1). The module layer supplies real inputs (clock,
//! power state, network class, event triggers) and executes the
//! decisions; nothing in here does IO.
//!
//! Policy (§14, Q1 as ratified):
//! - AC + unmetered: event triggers + hourly cadence, full catalog.
//! - Battery: WAL-tail/log increments only; store snapshots deferred.
//! - HARD BOUND: no store snapshot older than 24h regardless of power —
//!   a bounded catch-up run executes even on battery when hit.
//! - Metered network: uploads opt-in; staging continues locally.
//! - Staleness beyond bounds is a LOUD status (§15), never silent.

/// Inputs the module layer samples before each scheduling decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerInputs {
    pub now_ms: u64,
    pub on_ac: bool,
    pub network_metered: bool,
    /// User opt-in for uploads on metered networks (config).
    pub metered_upload_optin: bool,
    /// Last COMPLETED full-catalog capture (0 = never).
    pub last_full_capture_ms: u64,
    /// Last COMPLETED increment capture of any kind (0 = never).
    pub last_any_capture_ms: u64,
    /// A debounced filesystem/event trigger is pending (§8.6).
    pub event_trigger_pending: bool,
}

/// What to run now, in priority order. Exactly one per decision call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Full catalog capture (stores + trees + streams).
    RunFull,
    /// Cheap increments only (log-stream tails; no store snapshots).
    RunIncrements,
    /// Nothing due.
    Idle,
}

/// Whether the capture's staged output may upload right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadGate {
    Upload,
    /// Stage locally; uploads deferred (metered without opt-in).
    StageOnly,
}

pub const HOURLY_MS: u64 = 60 * 60 * 1000;
pub const HARD_BOUND_MS: u64 = 24 * HOURLY_MS;
/// Battery increment cadence (cheap, small): every 15 minutes.
pub const INCREMENT_MS: u64 = 15 * 60 * 1000;

/// The §14 decision function. Deterministic in its inputs.
pub fn decide(i: &SchedulerInputs) -> Decision {
    let full_age = i.now_ms.saturating_sub(i.last_full_capture_ms);
    let any_age = i.now_ms.saturating_sub(i.last_any_capture_ms);

    // Hard bound first: overrides power state (bounded catch-up).
    if i.last_full_capture_ms == 0 || full_age >= HARD_BOUND_MS {
        return Decision::RunFull;
    }
    if i.on_ac {
        // AC: event triggers + hourly cadence, full catalog.
        if i.event_trigger_pending || full_age >= HOURLY_MS {
            return Decision::RunFull;
        }
    } else {
        // Battery: increments only (event triggers also degrade to
        // increments — a store snapshot burst on battery is exactly
        // what §14 defers).
        if i.event_trigger_pending || any_age >= INCREMENT_MS {
            return Decision::RunIncrements;
        }
    }
    Decision::Idle
}

/// The upload gate (§14 metered rule) — independent of what ran.
pub fn upload_gate(i: &SchedulerInputs) -> UploadGate {
    if i.network_metered && !i.metered_upload_optin {
        UploadGate::StageOnly
    } else {
        UploadGate::Upload
    }
}

/// Staleness classification for §15 status (LOUD beyond bounds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Staleness {
    Fresh,
    /// Past cadence but within the hard bound.
    Behind,
    /// Past the 24h hard bound — loud status, never silent.
    StaleLoud,
}

pub fn staleness(i: &SchedulerInputs) -> Staleness {
    let full_age = i.now_ms.saturating_sub(i.last_full_capture_ms);
    if i.last_full_capture_ms == 0 || full_age >= HARD_BOUND_MS {
        Staleness::StaleLoud
    } else if full_age >= 2 * HOURLY_MS {
        Staleness::Behind
    } else {
        Staleness::Fresh
    }
}

/// Publish-staleness thresholds, chosen independently of the capture ones
/// because the two failures differ in kind. A capture can be legitimately
/// deferred by policy (battery, metered network); a publish has no policy
/// reason to wait — it rides the five-minute drain ticker immediately behind
/// each capture, so a publish that falls behind means publishes are FAILING,
/// not deferred. One missed hourly cycle can still be a long upload in
/// progress, so `Behind` waits for two consecutive cycles to produce staged
/// work with none shipped.
pub const PUBLISH_BEHIND_MS: u64 = 2 * HOURLY_MS;
/// The loud bound mirrors the 24h capture hard bound on purpose: the design
/// guarantees no LOCAL snapshot is ever older than a day, and the cloud copy
/// deserves the same bound — a day with nothing reaching the cloud is a
/// broken backup regardless of cause. (Metered-without-opt-in deferral still
/// reports truthfully: "no off-machine copy" is a fact a reader needs even
/// when it was chosen.)
pub const PUBLISH_STALE_MS: u64 = HARD_BOUND_MS;

/// Publish-side staleness for §15 status, kept distinct from capture
/// `Staleness` because a generation that captures and never publishes is not
/// a backup: capture age and publish age diverge exactly when publication is
/// broken while captures look healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishStaleness {
    /// No generation has ever reached the cloud. Absence, not age: this must
    /// never render as a huge duration (a very old timestamp) or as fresh.
    NeverPublished,
    Fresh,
    /// Two publish cadences missed — publishes are failing, not deferred.
    Behind,
    /// Past the day-scale loud bound: nothing has left the machine in over
    /// 24h, so there is no off-machine copy of a full day's work.
    StaleLoud,
}

/// Classify publish recency. `last_publish_ms` is `None` when no generation
/// has ever published — an honest absence, never a very large age.
pub fn publish_staleness(now_ms: u64, last_publish_ms: Option<u64>) -> PublishStaleness {
    match last_publish_ms {
        None => PublishStaleness::NeverPublished,
        Some(publish_ms) => {
            let age = now_ms.saturating_sub(publish_ms);
            if age >= PUBLISH_STALE_MS {
                PublishStaleness::StaleLoud
            } else if age >= PUBLISH_BEHIND_MS {
                PublishStaleness::Behind
            } else {
                PublishStaleness::Fresh
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(now_ms: u64) -> SchedulerInputs {
        SchedulerInputs {
            now_ms,
            on_ac: true,
            network_metered: false,
            metered_upload_optin: false,
            last_full_capture_ms: now_ms.saturating_sub(1),
            last_any_capture_ms: now_ms.saturating_sub(1),
            event_trigger_pending: false,
        }
    }

    /// REQ-14-1: a 72h simulated timeline — AC by day, battery by
    /// night, one long all-battery stretch — asserting the 24h hard
    /// bound is NEVER exceeded by more than one decision interval and
    /// battery time runs increments, not fulls.
    #[test]
    fn simulation_72h_hard_bound_holds() {
        let tick = 5 * 60 * 1000; // 5-minute sampling
        let mut last_full: u64 = 1; // an initial full at t=1
        let mut last_any: u64 = 1;
        let mut fulls_on_battery = 0u32;
        let mut max_full_gap: u64 = 0;

        for step in 1..(72 * 12) {
            let now = 1 + step * tick;
            // Battery 20:00–08:00; one full-battery day from h36 to h60.
            let hour = (now / HOURLY_MS) % 24;
            let day_battery = (36 * HOURLY_MS..60 * HOURLY_MS).contains(&now);
            let on_ac = !day_battery && (8..20).contains(&hour);

            let i = SchedulerInputs {
                now_ms: now,
                on_ac,
                network_metered: false,
                metered_upload_optin: false,
                last_full_capture_ms: last_full,
                last_any_capture_ms: last_any,
                event_trigger_pending: false,
            };
            match decide(&i) {
                Decision::RunFull => {
                    max_full_gap = max_full_gap.max(now - last_full);
                    if !on_ac {
                        fulls_on_battery += 1;
                    }
                    last_full = now;
                    last_any = now;
                }
                Decision::RunIncrements => {
                    assert!(!on_ac, "increments are the battery path");
                    last_any = now;
                }
                Decision::Idle => {}
            }
        }
        assert!(
            max_full_gap <= HARD_BOUND_MS + tick,
            "hard bound violated: {}h",
            max_full_gap / HOURLY_MS
        );
        // The only battery fulls are hard-bound catch-ups (the 24h+
        // stretch forces exactly one).
        assert_eq!(fulls_on_battery, 1, "exactly the bounded catch-up");
        // Battery increments kept data loss small the whole time.
    }

    #[test]
    fn ac_cadence_and_event_triggers() {
        let mut i = base(10 * HOURLY_MS);
        i.last_full_capture_ms = i.now_ms - HOURLY_MS + 1;
        assert_eq!(decide(&i), Decision::Idle);
        i.event_trigger_pending = true;
        assert_eq!(
            decide(&i),
            Decision::RunFull,
            "event trigger runs full on AC"
        );
        i.event_trigger_pending = false;
        i.last_full_capture_ms = i.now_ms - HOURLY_MS;
        assert_eq!(decide(&i), Decision::RunFull, "hourly cadence");
    }

    #[test]
    fn battery_defers_stores_but_not_past_hard_bound() {
        let mut i = base(30 * HOURLY_MS);
        i.on_ac = false;
        i.last_full_capture_ms = i.now_ms - 2 * HOURLY_MS;
        i.last_any_capture_ms = i.now_ms - INCREMENT_MS;
        assert_eq!(decide(&i), Decision::RunIncrements, "battery = increments");
        i.last_any_capture_ms = i.now_ms - 1;
        assert_eq!(decide(&i), Decision::Idle);
        i.event_trigger_pending = true;
        assert_eq!(
            decide(&i),
            Decision::RunIncrements,
            "events degrade to increments on battery"
        );
        i.event_trigger_pending = false;
        i.last_full_capture_ms = i.now_ms - HARD_BOUND_MS;
        assert_eq!(
            decide(&i),
            Decision::RunFull,
            "hard bound overrides battery"
        );
    }

    #[test]
    fn metered_gates_uploads_not_staging() {
        let mut i = base(10 * HOURLY_MS);
        i.network_metered = true;
        assert_eq!(upload_gate(&i), UploadGate::StageOnly);
        i.metered_upload_optin = true;
        assert_eq!(upload_gate(&i), UploadGate::Upload);
        // The decision function is unaffected by network class.
        i.last_full_capture_ms = i.now_ms - HOURLY_MS;
        assert_eq!(decide(&i), Decision::RunFull);
    }

    #[test]
    fn staleness_labels() {
        let mut i = base(100 * HOURLY_MS);
        assert_eq!(staleness(&i), Staleness::Fresh);
        i.last_full_capture_ms = i.now_ms - 3 * HOURLY_MS;
        assert_eq!(staleness(&i), Staleness::Behind);
        i.last_full_capture_ms = i.now_ms - HARD_BOUND_MS;
        assert_eq!(staleness(&i), Staleness::StaleLoud);
        i.last_full_capture_ms = 0;
        assert_eq!(
            staleness(&i),
            Staleness::StaleLoud,
            "never-captured is loud"
        );
    }

    #[test]
    fn publish_staleness_labels() {
        let now = 100 * HOURLY_MS;
        assert_eq!(
            publish_staleness(now, None),
            PublishStaleness::NeverPublished,
            "never-published is absence, not a huge age and not fresh"
        );
        assert_eq!(
            publish_staleness(now, Some(now - HOURLY_MS)),
            PublishStaleness::Fresh
        );
        assert_eq!(
            publish_staleness(now, Some(now - PUBLISH_BEHIND_MS)),
            PublishStaleness::Behind,
            "two missed publish cadences is the failing-publish signal"
        );
        assert_eq!(
            publish_staleness(now, Some(now - PUBLISH_STALE_MS)),
            PublishStaleness::StaleLoud,
            "a full day with nothing off-machine is loud"
        );
        // A future timestamp (clock skew) saturates to fresh, never to a
        // negative age wrapping into a huge one.
        assert_eq!(
            publish_staleness(now, Some(now + HOURLY_MS)),
            PublishStaleness::Fresh
        );
    }
}
