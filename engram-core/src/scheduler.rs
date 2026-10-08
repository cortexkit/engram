//! Backup scheduling (design §14): pure decision logic, simulated in
//! tests (REQ-14-1). The module layer supplies real inputs (clock,
//! power state, network class, event triggers) and executes the
//! decisions; nothing in here does IO.
//!
//! Policy (§14, Q1 as ratified):
//! - AC + unmetered: event triggers + daily cadence, full catalog.
//! - Battery has the same daily cadence and event triggers: no WAL/log-tail
//!   capture mechanism exists yet. Page and pack reuse already bound daily work;
//!   revisit the power policy when a real increment mechanism is implemented.
//! - HARD BOUND: no store snapshot older than 72h regardless of power —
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
/// Full catalogs run daily to bound retained generation storage.
pub const FULL_CAPTURE_CADENCE_MS: u64 = 24 * HOURLY_MS;
/// Two missed daily opportunities warrant a warning.
pub const CAPTURE_BEHIND_MS: u64 = 2 * FULL_CAPTURE_CADENCE_MS;
/// Allow battery deferral beyond the daily cadence, but force catch-up after
/// three days. This leaves a full day between the warning and loud failure.
pub const HARD_BOUND_MS: u64 = 3 * FULL_CAPTURE_CADENCE_MS;

/// The §14 decision function. Deterministic in its inputs.
pub fn decide(i: &SchedulerInputs) -> Decision {
    // Future timestamps mean clock skew, not a fresh capture. Force a catch-up
    // rather than suppressing work indefinitely until the clock catches up.
    let full_age = i
        .now_ms
        .checked_sub(i.last_full_capture_ms)
        .unwrap_or(u64::MAX);

    // Hard bound first: overrides power state (bounded catch-up).
    if i.last_full_capture_ms == 0 || full_age >= HARD_BOUND_MS {
        return Decision::RunFull;
    }
    if i.event_trigger_pending || full_age >= FULL_CAPTURE_CADENCE_MS {
        return Decision::RunFull;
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
    /// Past the 48h warning threshold but within the hard bound.
    Behind,
    /// Past the 72h hard bound — loud status, never silent.
    StaleLoud,
}

pub fn staleness(i: &SchedulerInputs) -> Staleness {
    let full_age = i
        .now_ms
        .checked_sub(i.last_full_capture_ms)
        .unwrap_or(u64::MAX);
    if i.last_full_capture_ms == 0 || full_age >= HARD_BOUND_MS {
        Staleness::StaleLoud
    } else if full_age >= CAPTURE_BEHIND_MS {
        Staleness::Behind
    } else {
        Staleness::Fresh
    }
}

/// Measure absolute cloud-copy age, not delay since the latest capture:
/// repeated captures must not reset the warning during a publication outage.
/// The five-minute drain follows daily captures, so two daily cycles allow a
/// normal capture/upload to finish without warning throughout the idle day.
/// Policy deferrals (including metered uploads) still report copy age honestly.
pub const PUBLISH_BEHIND_MS: u64 = 2 * FULL_CAPTURE_CADENCE_MS;
/// Three days without an off-machine copy is loud, matching the capture
/// catch-up bound while still detecting multi-day publication outages.
pub const PUBLISH_STALE_MS: u64 = 3 * FULL_CAPTURE_CADENCE_MS;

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
    /// Two daily cycles without a publish, whether failed or policy-deferred.
    Behind,
    /// Past the day-scale loud bound: nothing has left the machine in over
    /// 72h, so three days of work may have no off-machine copy.
    StaleLoud,
}

/// Classify publish recency. `last_publish_ms` is `None` when no generation
/// has ever published — an honest absence, never a very large age.
pub fn publish_staleness(now_ms: u64, last_publish_ms: Option<u64>) -> PublishStaleness {
    match last_publish_ms {
        None => PublishStaleness::NeverPublished,
        Some(publish_ms) => {
            let age = now_ms.checked_sub(publish_ms).unwrap_or(u64::MAX);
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

    /// REQ-14-1: a 144h simulated timeline — AC by day, battery by
    /// night, one long all-battery stretch — asserting the 72h hard
    /// bound is NEVER exceeded by more than one decision interval and
    /// daily captures continue throughout battery time.
    #[test]
    fn simulation_144h_hard_bound_holds() {
        let tick = 5 * 60 * 1000; // 5-minute sampling
        let mut last_full: u64 = 1; // an initial full at t=1
        let mut last_any: u64 = 1;
        let mut fulls_on_battery = 0u32;
        let mut max_full_gap: u64 = 0;

        for step in 1..(144 * 12) {
            let now = 1 + step * tick;
            // Battery 20:00–08:00; a long battery stretch from h36 to h120.
            let hour = (now / HOURLY_MS) % 24;
            let day_battery = (36 * HOURLY_MS..120 * HOURLY_MS).contains(&now);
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
                Decision::Idle => {}
            }
        }
        assert!(
            max_full_gap <= HARD_BOUND_MS + tick,
            "hard bound violated: {}h",
            max_full_gap / HOURLY_MS
        );
        assert!(
            fulls_on_battery >= 3,
            "daily captures during the long battery stretch"
        );
    }

    #[test]
    fn ac_cadence_and_event_triggers() {
        let mut i = base(100 * HOURLY_MS);
        i.last_full_capture_ms = i.now_ms - 23 * HOURLY_MS;
        assert_eq!(decide(&i), Decision::Idle, "not due at 23 hours");
        i.last_full_capture_ms = i.now_ms - 24 * HOURLY_MS + 1;
        assert_eq!(decide(&i), Decision::Idle);
        i.event_trigger_pending = true;
        assert_eq!(
            decide(&i),
            Decision::RunFull,
            "event trigger runs full on AC"
        );
        i.event_trigger_pending = false;
        i.last_full_capture_ms = i.now_ms - 24 * HOURLY_MS;
        assert_eq!(decide(&i), Decision::RunFull, "daily cadence");
    }

    #[test]
    fn battery_uses_daily_cadence_and_event_triggers() {
        let mut i = base(100 * HOURLY_MS);
        i.on_ac = false;
        i.last_full_capture_ms = i.now_ms - 2 * HOURLY_MS;
        assert_eq!(decide(&i), Decision::Idle, "not yet due");
        i.last_any_capture_ms = i.now_ms - 1;
        assert_eq!(decide(&i), Decision::Idle);
        i.event_trigger_pending = true;
        assert_eq!(decide(&i), Decision::RunFull, "events capture on battery");
        i.event_trigger_pending = false;
        assert_eq!(HARD_BOUND_MS, 72 * HOURLY_MS);
        i.last_full_capture_ms = i.now_ms - 72 * HOURLY_MS + 1;
        assert_eq!(decide(&i), Decision::RunFull, "daily cadence still applies");
        i.last_full_capture_ms = i.now_ms - HARD_BOUND_MS;
        assert_eq!(
            decide(&i),
            Decision::RunFull,
            "hard bound overrides battery"
        );
    }

    #[test]
    fn metered_gates_uploads_not_staging() {
        let mut i = base(100 * HOURLY_MS);
        i.network_metered = true;
        assert_eq!(upload_gate(&i), UploadGate::StageOnly);
        i.metered_upload_optin = true;
        assert_eq!(upload_gate(&i), UploadGate::Upload);
        // The decision function is unaffected by network class.
        i.last_full_capture_ms = i.now_ms - 24 * HOURLY_MS;
        assert_eq!(decide(&i), Decision::RunFull);
    }

    #[test]
    fn staleness_labels() {
        let mut i = base(100 * HOURLY_MS);
        assert_eq!(staleness(&i), Staleness::Fresh);
        i.last_full_capture_ms = i.now_ms - 23 * HOURLY_MS;
        assert_eq!(staleness(&i), Staleness::Fresh);
        i.last_full_capture_ms = i.now_ms - 48 * HOURLY_MS + 1;
        assert_eq!(staleness(&i), Staleness::Fresh);
        i.last_full_capture_ms = i.now_ms - 48 * HOURLY_MS;
        assert_eq!(staleness(&i), Staleness::Behind);
        i.last_full_capture_ms = i.now_ms - 72 * HOURLY_MS + 1;
        assert_eq!(staleness(&i), Staleness::Behind);
        i.last_full_capture_ms = i.now_ms - 72 * HOURLY_MS;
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
        let now = 200 * HOURLY_MS;
        assert_eq!(
            publish_staleness(now, None),
            PublishStaleness::NeverPublished,
            "never-published is absence, not a huge age and not fresh"
        );
        assert_eq!(
            publish_staleness(now, Some(now - 23 * HOURLY_MS)),
            PublishStaleness::Fresh
        );
        assert_eq!(
            publish_staleness(now, Some(now - 48 * HOURLY_MS)),
            PublishStaleness::Behind,
            "two missed publish cadences is the failing-publish signal"
        );
        assert_eq!(
            publish_staleness(now, Some(now - 72 * HOURLY_MS)),
            PublishStaleness::StaleLoud,
            "three days with nothing off-machine is loud"
        );
        assert_eq!(
            publish_staleness(now, Some(now - 48 * HOURLY_MS + 1)),
            PublishStaleness::Fresh
        );
        assert_eq!(
            publish_staleness(now, Some(now - 72 * HOURLY_MS + 1)),
            PublishStaleness::Behind
        );
        assert_eq!(
            publish_staleness(now, Some(now - 5 * 24 * HOURLY_MS)),
            PublishStaleness::StaleLoud,
            "five-day publication outage remains loud"
        );
        // Clock skew is unknown freshness, not proof of a recent cloud copy.
        assert_eq!(
            publish_staleness(now, Some(now + HOURLY_MS)),
            PublishStaleness::StaleLoud
        );
    }
}

#[cfg(test)]
mod regression_daily {
    use super::*;
    #[test]
    fn battery_daily_capture_and_hard_bound() {
        let mut i = SchedulerInputs {
            now_ms: 100 * HOURLY_MS,
            on_ac: false,
            network_metered: false,
            metered_upload_optin: false,
            last_full_capture_ms: 76 * HOURLY_MS,
            last_any_capture_ms: 100 * HOURLY_MS,
            event_trigger_pending: false,
        };
        assert_eq!(decide(&i), Decision::RunFull);
        i.last_full_capture_ms = i.now_ms - HARD_BOUND_MS;
        assert_eq!(decide(&i), Decision::RunFull);
    }
    #[test]
    fn future_capture_timestamp_forces_catch_up() {
        let i = SchedulerInputs {
            now_ms: 1,
            on_ac: false,
            network_metered: false,
            metered_upload_optin: false,
            last_full_capture_ms: u64::MAX,
            last_any_capture_ms: u64::MAX,
            event_trigger_pending: false,
        };
        assert_eq!(decide(&i), Decision::RunFull);
        assert_eq!(staleness(&i), Staleness::StaleLoud);
    }
}
