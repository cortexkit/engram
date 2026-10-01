//! OS signal sources for the §14 scheduler: power state and network
//! class. SUBC's rule: OS truth first, config only LOOSENS (the
//! meteredUploadOptin knob); when the OS gives no answer we report
//! Unknown honestly and treat it conservatively per signal (power
//! Unknown → battery-safe behavior would starve backups, so Unknown
//! maps to AC; network Unknown → unmetered, because macOS constrained
//! paths are the exception and stage-only starvation is the worse
//! failure for a backup product — both mappings are visible in
//! backup.status, never silent).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    Ac,
    Battery,
    Unknown,
}

/// Sample power state. macOS: pmset -g batt ("AC Power" / "Battery
/// Power" in the first line). Linux: /sys/class/power_supply/AC*/online.
pub fn sample_power() -> Power {
    #[cfg(target_os = "macos")]
    {
        // An empty environment: pmset needs none, and a child must not
        // inherit the credentials the daemon handed this process (see
        // tests/it/launch_nonce_source_scan.rs).
        let out = std::process::Command::new("/usr/bin/pmset")
            .env_clear()
            .args(["-g", "batt"])
            .output();
        if let Ok(out) = out {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("AC Power") {
                return Power::Ac;
            }
            if text.contains("Battery Power") {
                return Power::Battery;
            }
        }
        Power::Unknown
    }
    #[cfg(target_os = "linux")]
    {
        for name in ["AC", "AC0", "ACAD", "ADP1"] {
            let p = format!("/sys/class/power_supply/{name}/online");
            if let Ok(v) = std::fs::read_to_string(&p) {
                return if v.trim() == "1" {
                    Power::Ac
                } else {
                    Power::Battery
                };
            }
        }
        Power::Unknown
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Power::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    // Constructed by the NWPathMonitor/netlink binding when it lands
    // (sample_network is the single seam); tests exercise them today.
    #[allow(dead_code)]
    Unmetered,
    #[allow(dead_code)]
    Metered,
    Unknown,
}

/// Sample network class. v1 honesty: there is no portable metered
/// signal a daemon can cheaply read (macOS NWPathMonitor needs a
/// framework binding; Linux has no standard), so v1 reports Unknown
/// and the scheduler maps Unknown → unmetered. The binding upgrade is
/// a contained follow-up: this function is the only place it lands.
pub fn sample_network() -> Network {
    Network::Unknown
}

/// Map samples into scheduler inputs (the Unknown policies above).
pub fn to_scheduler_flags(
    power: Power,
    network: Network,
    metered_optin: bool,
) -> (bool, bool, bool) {
    let on_ac = !matches!(power, Power::Battery);
    let metered = matches!(network, Network::Metered);
    (on_ac, metered, metered_optin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_policies() {
        // Unknown power → AC (never starve backups).
        assert!(to_scheduler_flags(Power::Unknown, Network::Unknown, false).0);
        // Battery is respected.
        assert!(!to_scheduler_flags(Power::Battery, Network::Unknown, false).0);
        // Unknown network → unmetered.
        assert!(!to_scheduler_flags(Power::Ac, Network::Unknown, false).1);
        assert_eq!(
            to_scheduler_flags(Power::Ac, Network::Metered, true),
            (true, true, true)
        );
    }

    #[test]
    fn sampling_never_panics() {
        // Whatever the host, sampling returns a value.
        let _ = sample_power();
        let _ = sample_network();
    }

    /// pmset runs with an empty environment and must still print a power
    /// source this parser recognizes; every Mac, with or without a battery,
    /// reports one of the two.
    #[cfg(target_os = "macos")]
    #[test]
    fn pmset_still_reports_a_power_source_with_an_empty_environment() {
        assert_ne!(sample_power(), Power::Unknown);
    }
}
