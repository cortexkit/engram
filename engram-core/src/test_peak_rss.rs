//! Test helper: measure how much this process's peak resident memory grows
//! while a closure runs. Used to show that a reader or hasher does not copy or
//! load a large input. Linux exposes a resettable peak (`/proc/self/clear_refs`
//! and `VmHWM`); elsewhere the measurement is unavailable and callers check
//! only behaviour.

use std::fs;

fn reset() -> bool {
    cfg!(target_os = "linux") && fs::write("/proc/self/clear_refs", "5").is_ok()
}

fn peak_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .expect("Linux reports VmHWM");
    line.trim().trim_end_matches("kB").trim().parse().unwrap()
}

/// Run `f` and return its result with the growth of the peak resident set in
/// KiB while it ran, or `None` where that cannot be measured. Other threads of
/// the test process count too, so assert against a margin well below the
/// allocation being ruled out.
pub(crate) fn peak_growth_kib<T>(f: impl FnOnce() -> T) -> (T, Option<u64>) {
    let measured = reset();
    let before = measured.then(peak_kib);
    let result = f();
    let growth = before.map(|before| peak_kib().saturating_sub(before));
    (result, growth)
}
