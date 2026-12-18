//! OS signal sources for the scheduler: power state and network cost.
//! The OS supplies the classification; `meteredUploadOptin` only loosens
//! the upload policy. To avoid holding backups indefinitely when no OS
//! answer is available, the scheduler treats unknown power as AC and
//! unknown network cost as unmetered. `backup.status` still reports Unknown.
//!
//! Each sample carries the provider that produced it, so `backup.status`
//! can show which OS source answered and which OS has none. The probe
//! code is split from the sample code so tests can inject a probe's
//! outcome and assert the reported value and source without depending on
//! the machine the tests run on.
//!
//! The crate forbids unsafe code. Native Windows and macOS bindings live
//! in engram-core; this module classifies their answers.

use std::path::Path;
#[cfg(unix)]
use std::time::Duration;

#[cfg(target_os = "macos")]
pub(crate) use engram_core::macos_network::start_path_monitor as start_network_cost_monitor;

/// How long a signal probe may run. The scheduler samples on every tick, so a
/// probe that hangs (a wedged `pmset`, a D-Bus broker that never answers)
/// must cost one Unknown sample, never the tick itself.
#[cfg(unix)]
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// The power provider this OS has, or `None` where it has none. The name is
/// reported in `backup.status` whatever the outcome of a probe.
pub const POWER_SOURCE: Option<&str> = if cfg!(target_os = "macos") {
    Some("pmset")
} else if cfg!(target_os = "linux") {
    Some("power_supply_class")
} else if cfg!(windows) {
    Some("GetSystemPowerStatus")
} else {
    None
};

/// The network-cost provider this OS has, or `None` where it has none.
/// macOS uses Network.framework, Linux reads NetworkManager and Windows
/// queries its Internet connection profile.
pub const NETWORK_COST_SOURCE: Option<&str> = if cfg!(target_os = "macos") {
    Some("Network.framework")
} else if cfg!(target_os = "linux") {
    Some("networkmanager")
} else if cfg!(windows) {
    Some("NetworkInformation")
} else {
    None
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Power {
    Ac,
    Battery,
    Unknown,
}

impl Power {
    /// The wire value reported in `backup.status`.
    pub fn as_str(self) -> &'static str {
        match self {
            Power::Ac => "ac",
            Power::Battery => "battery",
            Power::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Unmetered,
    Metered,
    Unknown,
}

impl Network {
    /// The wire value reported in `backup.status`.
    pub fn as_str(self) -> &'static str {
        match self {
            Network::Unmetered => "unmetered",
            Network::Metered => "metered",
            Network::Unknown => "unknown",
        }
    }
}

/// One signal value and the provider that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sourced<T> {
    pub value: T,
    /// The OS provider that was attempted; `None` where the OS has none, and
    /// then `value` is always Unknown.
    pub source: Option<&'static str>,
}

/// Scheduler inputs derived from one power and one network class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerFlags {
    pub on_ac: bool,
    pub network_metered: bool,
    pub metered_upload_optin: bool,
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
/// Windows: GetSystemPowerStatus.
pub fn sample_power() -> Power {
    #[cfg(target_os = "macos")]
    {
        power_from_pmset(
            probe_pmset()
                .map(|stdout| String::from_utf8_lossy(&stdout).into_owned())
                .as_deref(),
        )
    }
    #[cfg(target_os = "linux")]
    {
        power_from_supply_class(Path::new("/sys/class/power_supply"))
    }
    #[cfg(windows)]
    {
        power_from_acl_inestatus(get_system_acl_inestatus())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        Power::Unknown
    }
}

/// macOS only: run `pmset -g batt` and return its stdout.
///
/// The child gets an empty environment: pmset needs none, and a child must not
/// inherit the credentials the daemon handed this process (see
/// tests/it/launch_nonce_source_scan.rs).
#[cfg(target_os = "macos")]
fn probe_pmset() -> Option<Vec<u8>> {
    probe_output(
        std::process::Command::new("/usr/bin/pmset")
            .env_clear()
            .args(["-g", "batt"]),
        PROBE_TIMEOUT,
    )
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

/// Linux only: run `busctl` for NetworkManager's global `Metered` property and
/// return its stdout. The child gets an empty environment, as for every child
/// (see `probe_pmset`); busctl finds the system bus at its fixed path without
/// one.
#[cfg(target_os = "linux")]
fn probe_nm_metered() -> Option<Vec<u8>> {
    probe_output(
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
    )
}

/// Turn one `busctl` outcome into a network class. A probe that could not run,
/// failed, or printed something unrecognised is Unknown, never Unmetered.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn network_cost_from_busctl(stdout: Option<&[u8]>) -> Network {
    match stdout {
        Some(stdout) => parse_nm_metered(&String::from_utf8_lossy(stdout)),
        None => Network::Unknown,
    }
}

/// WinRT's cost type is 0 for Unknown, 1 for Unrestricted, 2 for Fixed and
/// 3 for Variable. Roaming is chargeable even if the cost type is unrestricted.
#[cfg(any(windows, test))]
fn network_cost_from_windows(sample: Option<(i32, bool)>) -> Network {
    match sample {
        Some((_, true) | (2 | 3, false)) => Network::Metered,
        Some((1, false)) => Network::Unmetered,
        _ => Network::Unknown,
    }
}

/// An expensive path (such as a phone hotspot) or a constrained path
/// (Low Data Mode) is metered.
#[cfg(any(target_os = "macos", test))]
fn network_cost_from_macos(expensive: bool, constrained: bool) -> Network {
    if expensive || constrained {
        Network::Metered
    } else {
        Network::Unmetered
    }
}

/// Classify one macOS `pmset -g batt` outcome, with no probe of its own so a
/// test can inject the outcome. `None` is a probe that failed or timed out.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn power_from_pmset(stdout: Option<&str>) -> Power {
    match stdout {
        Some(text) => parse_pmset(text),
        None => Power::Unknown,
    }
}

/// The `ACLineStatus` value `GetSystemPowerStatus` reports for "on AC power";
/// the header's `AC_LINE_ONLINE`.
const AC_LINE_ONLINE: u8 = 1;
/// The `ACLineStatus` value for "on battery"; the header's `AC_LINE_BATTERY`.
const AC_LINE_BATTERY: u8 = 0;

/// Classify one Windows `ACLineStatus` outcome. `None` is a failed
/// GetSystemPowerStatus call. 1 is AC and 0 is battery; everything else,
/// including the API's own 255 for "unknown", is Unknown.
///
/// This is a plain function on every host so the table test can inject each
/// outcome; on Windows `get_system_acl_inestatus` reads the value and calls it.
#[cfg_attr(not(windows), allow(dead_code))]
fn power_from_acl_inestatus(acl_line_status: Option<u8>) -> Power {
    match acl_line_status {
        Some(AC_LINE_ONLINE) => Power::Ac,
        Some(AC_LINE_BATTERY) => Power::Battery,
        _ => Power::Unknown,
    }
}

/// Sample network class and say which provider answered.
///
/// macOS: Network.framework publishes changes to the current path. Read the
/// latest cost without waiting; before the first path arrives, report Unknown.
///
/// Linux: NetworkManager's global `Metered` property, read over the system bus
/// with `busctl`. It is NetworkManager's own verdict for the primary
/// connection, including its guesses (a phone hotspot is "guess-yes"), and it
/// is the signal desktop Linux exposes for exactly this decision.
///
/// Windows: WinRT reports the cost and roaming status of the Internet
/// connection profile. A missing profile reads Unknown, just like a Linux
/// probe that cannot reach NetworkManager.
pub fn sample_network_cost() -> Sourced<Network> {
    let Some(source) = NETWORK_COST_SOURCE else {
        return Sourced {
            value: Network::Unknown,
            source: None,
        };
    };
    #[cfg(target_os = "macos")]
    let value = engram_core::macos_network::path_cost()
        .map_or(Network::Unknown, |(expensive, constrained)| {
            network_cost_from_macos(expensive, constrained)
        });
    #[cfg(target_os = "linux")]
    let value = network_cost_from_busctl(probe_nm_metered().as_deref());
    #[cfg(windows)]
    let value = network_cost_from_windows(engram_core::windows_network::internet_cost());
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let value = Network::Unknown;
    Sourced {
        value,
        source: Some(source),
    }
}

/// Sample power state and say which provider answered.
pub fn sample_power_status() -> Sourced<Power> {
    match POWER_SOURCE {
        None => Sourced {
            value: Power::Unknown,
            source: None,
        },
        Some(source) => Sourced {
            value: sample_power(),
            source: Some(source),
        },
    }
}

/// Map samples into scheduler inputs (the Unknown policies above).
pub fn to_scheduler_flags(power: Power, network: Network, metered_optin: bool) -> SchedulerFlags {
    SchedulerFlags {
        on_ac: !matches!(power, Power::Battery),
        network_metered: matches!(network, Network::Metered),
        metered_upload_optin: metered_optin,
    }
}

/// Read Windows `ACLineStatus` for the power table through the wrapper in
/// `engram_core::windows_power`, because this crate forbids unsafe code.
/// `None` means the call failed, which the classifier treats as Unknown.
#[cfg(windows)]
fn get_system_acl_inestatus() -> Option<u8> {
    engram_core::windows_power::acl_line_status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_policies() {
        // Unknown power → AC (never starve backups).
        assert!(to_scheduler_flags(Power::Unknown, Network::Unknown, false).on_ac);
        // Battery is respected.
        assert!(!to_scheduler_flags(Power::Battery, Network::Unknown, false).on_ac);
        // Unknown network → unmetered.
        assert!(!to_scheduler_flags(Power::Ac, Network::Unknown, false).network_metered);
        assert!(!to_scheduler_flags(Power::Ac, Network::Unmetered, false).network_metered);
        assert_eq!(
            to_scheduler_flags(Power::Ac, Network::Metered, true),
            SchedulerFlags {
                on_ac: true,
                network_metered: true,
                metered_upload_optin: true,
            }
        );
    }

    /// An unknown network class must never turn a stage-only run into an
    /// upload: the scheduler input stays unmetered whatever the opt-in says.
    #[test]
    fn unknown_network_stays_unmetered() {
        for optin in [false, true] {
            for power in [Power::Ac, Power::Battery, Power::Unknown] {
                assert!(
                    !to_scheduler_flags(power, Network::Unknown, optin).network_metered,
                    "{power:?} with an unknown network class must stay unmetered"
                );
            }
        }
    }

    #[test]
    fn sampling_never_panics() {
        // Whatever the host, sampling returns a value.
        let _ = sample_power();
        let _ = sample_network_cost();
        let _ = sample_power_status();
    }

    #[cfg(windows)]
    #[test]
    fn windows_network_sampling_names_the_winrt_cost_provider() {
        assert_eq!(sample_network_cost().source, Some("NetworkInformation"));
        let roaming = network_cost_from_windows(Some((1, true)));
        let flags = to_scheduler_flags(Power::Ac, roaming, false);
        assert!(flags.network_metered && !flags.metered_upload_optin);
    }

    #[test]
    fn windows_connection_cost_values_map_to_network_verdicts() {
        for (sample, expected) in [
            (None, Network::Unknown),
            (Some((0, false)), Network::Unknown),
            (Some((1, false)), Network::Unmetered),
            (Some((2, false)), Network::Metered),
            (Some((3, false)), Network::Metered),
            (Some((12, false)), Network::Unknown),
            (Some((0, true)), Network::Metered),
            (Some((1, true)), Network::Metered),
        ] {
            assert_eq!(network_cost_from_windows(sample), expected, "{sample:?}");
        }
    }

    #[test]
    fn macos_path_cost_flags_map_to_network_verdicts() {
        for (expensive, constrained, expected) in [
            (true, false, Network::Metered),
            (false, true, Network::Metered),
            (true, true, Network::Metered),
            (false, false, Network::Unmetered),
        ] {
            assert_eq!(
                network_cost_from_macos(expensive, constrained),
                expected,
                "expensive={expensive}, constrained={constrained}"
            );
        }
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
    /// Drive `sample_network_cost`'s classifier as the Linux provider does:
    /// one `busctl` outcome in, one reported value out.
    fn network_cost_from_busctl_outcome(stdout: &str) -> Network {
        parse_nm_metered(stdout)
    }

    /// The (value, source) pair for one network-cost outcome, with the source
    /// named as `backup.status` names it: the provider or `none`.
    fn network_cost_pair(
        probe: Option<&str>,
        source: Option<&'static str>,
    ) -> (Network, &'static str) {
        let value = match probe {
            Some(stdout) => network_cost_from_busctl_outcome(stdout),
            None => Network::Unknown,
        };
        (value, source.unwrap_or("none"))
    }

    /// A power sample's reported value and source, as `backup.status` prints
    /// them.
    fn power_reported(sample: Sourced<Power>) -> (Power, &'static str) {
        (sample.value, sample.source.unwrap_or("none"))
    }

    // The provider table from SCHEMAS.stage2.md, one row per OS. Each case
    // injects one probe outcome and asserts the value and source pair that row
    // names, so nothing here depends on the runner's hardware.

    /// macOS: `pmset`, which reports a power source or, when it fails, times
    /// out or prints something unparsable, Unknown from `pmset`.
    #[test]
    fn macos_pmset_outcomes_map_to_power_and_source() {
        let cases: [(Option<&str>, Power); 5] = [
            (
                Some("Now drawing from 'AC Power'\n -InternalBattery-0"),
                Power::Ac,
            ),
            (Some("Now drawing from 'Battery Power'\n"), Power::Battery),
            // Ran, but printed nothing this parser understands.
            (Some("no batteries"), Power::Unknown),
            (Some(""), Power::Unknown),
            // Failed to start or timed out: no output at all.
            (None, Power::Unknown),
        ];
        for (stdout, expected) in cases {
            let sample = Sourced {
                value: power_from_pmset(stdout),
                source: Some("pmset"),
            };
            assert_eq!(
                power_reported(sample),
                (expected, "pmset"),
                "pmset {stdout:?}"
            );
        }
    }

    /// Linux: the kernel's `power_supply` class. An unreadable or empty tree is
    /// Unknown; an online external supply is AC and a present battery is
    /// Battery. The source is `power_supply_class` whatever the outcome.
    #[test]
    fn linux_power_supply_outcomes_map_to_power_and_source() {
        // One fixture directory per supply: its name, then its files.
        type Supplies<'a> = &'a [(&'a str, &'a [(&'a str, &'a str)])];
        let cases: [(Supplies, Power); 4] = [
            (&[], Power::Unknown),
            (
                &[("ADP0", &[("type", "Mains"), ("online", "1")])],
                Power::Ac,
            ),
            (
                &[("BAT0", &[("type", "Battery"), ("present", "1")])],
                Power::Battery,
            ),
            (
                &[
                    ("ADP0", &[("type", "Mains"), ("online", "0")]),
                    ("BAT0", &[("type", "Battery"), ("present", "1")]),
                ],
                Power::Battery,
            ),
        ];
        for (supplies, expected) in cases {
            let root = supply_tree(supplies);
            let sample = Sourced {
                value: power_from_supply_class(&root),
                source: Some("power_supply_class"),
            };
            assert_eq!(
                power_reported(sample),
                (expected, "power_supply_class"),
                "{supplies:?}"
            );
            std::fs::remove_dir_all(root).unwrap();
        }
        // An unreadable tree: the path does not exist.
        assert_eq!(
            power_reported(Sourced {
                value: power_from_supply_class(Path::new("/nonexistent/power_supply")),
                source: Some("power_supply_class"),
            }),
            (Power::Unknown, "power_supply_class")
        );
    }

    /// Windows: `GetSystemPowerStatus`. ACLineStatus 1 is AC, 0 is battery,
    /// and 255 or an API failure is unknown. Other values are not an answer
    /// either. The source is reported whatever the outcome.
    #[test]
    fn windows_acl_inestatus_outcomes_map_to_power_and_source() {
        let cases: [(Option<u8>, Power); 5] = [
            (Some(1), Power::Ac),
            (Some(0), Power::Battery),
            (Some(255), Power::Unknown),
            // Not a value the API defines, so nothing can be concluded.
            (Some(2), Power::Unknown),
            // GetSystemPowerStatus returned 0.
            (None, Power::Unknown),
        ];
        for (acl_line_status, expected) in cases {
            let sample = Sourced {
                value: power_from_acl_inestatus(acl_line_status),
                source: Some("GetSystemPowerStatus"),
            };
            assert_eq!(
                power_reported(sample),
                (expected, "GetSystemPowerStatus"),
                "ACLineStatus {acl_line_status:?}"
            );
        }
    }

    /// Linux: NetworkManager's `Metered` over `busctl`. A failed or malformed
    /// probe is Unknown, never Unmetered.
    #[test]
    fn linux_network_cost_outcomes_map_to_value_and_source() {
        let cases: [(Option<&str>, Network); 7] = [
            (Some("u 1\n"), Network::Metered),
            (Some("u 3\n"), Network::Metered),
            (Some("u 2\n"), Network::Unmetered),
            (Some("u 4\n"), Network::Unmetered),
            (Some("u 0\n"), Network::Unknown),
            (Some("s \"yes\"\n"), Network::Unknown),
            (None, Network::Unknown),
        ];
        for (stdout, expected) in cases {
            assert_eq!(
                network_cost_pair(stdout, Some("networkmanager")),
                (expected, "networkmanager"),
                "busctl {stdout:?}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_path_monitor_reports_network_cost() {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let sample = sample_network_cost();
            assert_eq!(sample.source, Some("Network.framework"));
            if sample.value != Network::Unknown {
                println!("macOS network cost: {sample:?}");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no path from Network.framework within 5 seconds"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
