//! OS signal sources for the §14 scheduler: power state and network
//! class. SUBC's rule: OS truth first, config only LOOSENS (the
//! meteredUploadOptin knob); when the OS gives no answer we report
//! Unknown honestly and treat it conservatively per signal (power
//! Unknown → battery-safe behavior would starve backups, so Unknown
//! maps to AC; network Unknown → unmetered, because macOS constrained
//! paths are the exception and stage-only starvation is the worse
//! failure for a backup product — both mappings are visible in
//! backup.status, never silent).

use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

/// How long a signal probe may run. The scheduler samples on every tick, so a
/// probe that hangs (a wedged `pmset`, a D-Bus broker that never answers)
/// must cost one Unknown sample, never the tick itself.
#[cfg(unix)]
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    Ac,
    Battery,
    Unknown,
}

/// Run `command` and return its stdout, or `None` if it fails to start, exits
/// unsuccessfully, or outlives `timeout` (it is then killed and reaped).
#[cfg(unix)]
fn probe_output(command: &mut std::process::Command, timeout: Duration) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut stdout = Vec::new();
    child.stdout.take()?.read_to_end(&mut stdout).ok()?;
    Some(stdout)
}

/// Sample power state. macOS: `pmset -g batt` ("AC Power" / "Battery
/// Power" in the first line). Linux: the kernel's power-supply class.
pub fn sample_power() -> Power {
    #[cfg(target_os = "macos")]
    {
        // An empty environment: pmset needs none, and a child must not
        // inherit the credentials the daemon handed this process (see
        // tests/it/launch_nonce_source_scan.rs).
        let stdout = probe_output(
            std::process::Command::new("/usr/bin/pmset")
                .env_clear()
                .args(["-g", "batt"]),
            PROBE_TIMEOUT,
        );
        match stdout {
            Some(stdout) => parse_pmset(&String::from_utf8_lossy(&stdout)),
            None => Power::Unknown,
        }
    }
    #[cfg(target_os = "linux")]
    {
        power_from_supply_class(Path::new("/sys/class/power_supply"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Power::Unknown
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_pmset(text: &str) -> Power {
    if text.contains("AC Power") {
        Power::Ac
    } else if text.contains("Battery Power") {
        Power::Battery
    } else {
        Power::Unknown
    }
}

/// Read power state from a Linux `/sys/class/power_supply` tree.
///
/// Supplies are recognised by their `type`, not their name: adapters are
/// named by the firmware (`AC`, `AC0`, `ACAD`, `ADP0`, `ADP1`, `ACPI0003:00`,
/// ...), so any fixed name list misses machines. An external supply is `Mains`
/// or one of the `USB` types (a USB-C charger reports `USB` with `online`).
/// Any external supply online means AC. With none online, a present battery
/// means Battery. A host that reports neither, such as a desktop without the
/// class or a VM, is Unknown.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn power_from_supply_class(root: &Path) -> Power {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Power::Unknown;
    };
    let read = |path: &Path, name: &str| {
        std::fs::read_to_string(path.join(name))
            .ok()
            .map(|value| value.trim().to_string())
    };
    let mut battery = false;
    let mut external_offline = false;
    for entry in entries.flatten() {
        let supply = entry.path();
        match read(&supply, "type").as_deref() {
            Some("Mains") | Some("USB") | Some("USB_C") | Some("USB_PD") => {
                match read(&supply, "online").as_deref() {
                    Some("1") => return Power::Ac,
                    Some(_) => external_offline = true,
                    None => {}
                }
            }
            // A battery that reports itself absent (an empty bay) says
            // nothing about where power comes from.
            Some("Battery") if read(&supply, "present").as_deref() != Some("0") => {
                battery = true;
            }
            _ => {}
        }
    }
    if battery || external_offline {
        Power::Battery
    } else {
        Power::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Unmetered,
    Metered,
    Unknown,
}

/// Sample network class.
///
/// Linux: NetworkManager's global `Metered` property, read over the system bus
/// with `busctl`. It is NetworkManager's own verdict for the primary
/// connection, including its guesses (a phone hotspot is "guess-yes"), and it
/// is the signal desktop Linux exposes for exactly this decision.
///
/// macOS has no command that reports it: the signal lives on
/// `NWPathMonitor` (`isExpensive`/`isConstrained`), which needs a
/// Network.framework binding, so macOS reports Unknown until one exists. Any
/// host without NetworkManager reports Unknown too.
pub fn sample_network() -> Network {
    #[cfg(target_os = "linux")]
    {
        // An empty environment, as for every child: see sample_power. busctl
        // finds the system bus at its fixed path without one.
        let stdout = probe_output(
            std::process::Command::new("/usr/bin/busctl")
                .env_clear()
                .args([
                    "--system",
                    "get-property",
                    "org.freedesktop.NetworkManager",
                    "/org/freedesktop/NetworkManager",
                    "org.freedesktop.NetworkManager",
                    "Metered",
                ]),
            PROBE_TIMEOUT,
        );
        match stdout {
            Some(stdout) => parse_nm_metered(&String::from_utf8_lossy(&stdout)),
            None => Network::Unknown,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Network::Unknown
    }
}

/// Parse `busctl get-property` output for NetworkManager's `Metered`
/// (`NMMetered`: 0 unknown, 1 yes, 2 no, 3 guess-yes, 4 guess-no), printed as
/// `u <value>`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_nm_metered(text: &str) -> Network {
    let mut fields = text.split_whitespace();
    if fields.next() != Some("u") {
        return Network::Unknown;
    }
    match fields.next().and_then(|value| value.parse::<u32>().ok()) {
        Some(1 | 3) => Network::Metered,
        Some(2 | 4) => Network::Unmetered,
        _ => Network::Unknown,
    }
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
        assert!(!to_scheduler_flags(Power::Ac, Network::Unmetered, false).1);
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

    #[test]
    fn network_manager_metered_values_map_to_scheduler_classes() {
        assert_eq!(parse_nm_metered("u 1\n"), Network::Metered);
        assert_eq!(parse_nm_metered("u 3\n"), Network::Metered);
        assert_eq!(parse_nm_metered("u 2\n"), Network::Unmetered);
        assert_eq!(parse_nm_metered("u 4\n"), Network::Unmetered);
        assert_eq!(parse_nm_metered("u 0\n"), Network::Unknown);
        assert_eq!(parse_nm_metered("s \"yes\"\n"), Network::Unknown);
        assert_eq!(parse_nm_metered(""), Network::Unknown);
    }

    #[test]
    fn pmset_text_maps_to_power_source() {
        assert_eq!(
            parse_pmset("Now drawing from 'AC Power'\n -InternalBattery-0"),
            Power::Ac
        );
        assert_eq!(
            parse_pmset("Now drawing from 'Battery Power'\n"),
            Power::Battery
        );
        assert_eq!(parse_pmset(""), Power::Unknown);
    }

    fn supply_tree(supplies: &[(&str, &[(&str, &str)])]) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "engram-power-supply-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        for (name, files) in supplies {
            // Linux names a USB-C supply with a ':'; Windows cannot hold that
            // character in a file name. Classification ignores names anyway.
            let name = if cfg!(windows) {
                name.replace(':', "_")
            } else {
                name.to_string()
            };
            let dir = root.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            for (file, value) in *files {
                std::fs::write(dir.join(file), format!("{value}\n")).unwrap();
            }
        }
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// Adapters are found by type whatever the firmware named them; an
    /// `ADP0` adapter was read as absent by the old fixed name list.
    #[test]
    fn linux_supplies_are_classified_by_type_not_name() {
        type Supplies<'a> = &'a [(&'a str, &'a [(&'a str, &'a str)])];
        let cases: [(Supplies, Power); 6] = [
            (
                &[
                    ("ADP0", &[("type", "Mains"), ("online", "1")]),
                    ("BAT0", &[("type", "Battery"), ("present", "1")]),
                ],
                Power::Ac,
            ),
            (
                &[
                    ("ADP0", &[("type", "Mains"), ("online", "0")]),
                    ("BAT0", &[("type", "Battery"), ("present", "1")]),
                ],
                Power::Battery,
            ),
            (
                &[
                    (
                        "ucsi-source-psy-USBC000:001",
                        &[("type", "USB"), ("online", "1")],
                    ),
                    ("BAT1", &[("type", "Battery")]),
                ],
                Power::Ac,
            ),
            (
                &[("BAT0", &[("type", "Battery"), ("present", "1")])],
                Power::Battery,
            ),
            (
                &[("BAT0", &[("type", "Battery"), ("present", "0")])],
                Power::Unknown,
            ),
            (&[], Power::Unknown),
        ];
        for (supplies, expected) in cases {
            let root = supply_tree(supplies);
            assert_eq!(power_from_supply_class(&root), expected, "{supplies:?}");
            std::fs::remove_dir_all(root).unwrap();
        }
        assert_eq!(
            power_from_supply_class(Path::new("/nonexistent/power_supply")),
            Power::Unknown
        );
    }

    /// A probe that outlives its bound is killed and reads as no answer,
    /// rather than holding the scheduler tick.
    #[cfg(unix)]
    #[test]
    fn a_hung_probe_is_killed_at_its_timeout() {
        assert_eq!(
            probe_output(
                std::process::Command::new("/bin/sleep")
                    .env_clear()
                    .arg("30"),
                Duration::from_millis(200)
            ),
            None
        );

        assert_eq!(
            probe_output(
                std::process::Command::new("/bin/echo")
                    .env_clear()
                    .arg("u 2"),
                PROBE_TIMEOUT
            )
            .as_deref(),
            Some(&b"u 2\n"[..])
        );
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
