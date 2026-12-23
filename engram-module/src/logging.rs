//! The daemon's log: one file a day in `logs` inside this module's data
//! folder, written by the library every CortexKit module uses.
//!
//! A line's text never holds a value, because `ck doctor --issue` publishes
//! only texts it finds in `doctor-manifest.json`. Values go into fields. The
//! doctor also publishes a field whose name says it is harmless, such as
//! `code`, `elapsed_ms` or `n_pages`, so anything that can hold private data
//! goes into a field named `error` or `detail`, which it never publishes.
//! Paths, sessions and other ids appear in a report as a random alias.

use cortexkit_log::{Config, Crates};

/// Open the log before the daemon does anything worth logging. Without a
/// usable folder the daemon still starts: the library says so on stderr and
/// writes the lines there instead.
#[allow(
    clippy::print_stderr,
    reason = "without a log, stderr is the only place left to say so"
)]
pub(crate) fn start() {
    // The daemon passes how long to keep logs in the environment, together
    // with the module id. The folder never depends on that id.
    let config = Config::from_env()
        .ok()
        .filter(|config| config.module_id == crate::DEFAULT_MODULE_ID)
        .unwrap_or_else(|| Config::for_module(crate::DEFAULT_MODULE_ID));
    // The library creates missing parents with ordinary permissions, but this
    // module's data folder must only be readable by its owner. If this fails,
    // so does opening the log, and that is reported.
    if let Some(data_dir) = config.logs_dir.parent() {
        let _ = engram_core::private_fs::create_dir_all(data_dir);
    }
    if let Err(error) = cortexkit_log::init_with_crates(config, crates()) {
        eprintln!("ck-engram: the log could not be started: {error}");
    }
}

/// The crates whose lines are this module's own; all others are dependencies.
pub(crate) fn crates() -> Crates {
    Crates::new().own(["ck_engram", "engram_core", "engram_store"])
}

/// The name of a step as a code, which a public report keeps. Only for names
/// that are fixed in the source: they can't hold private data.
pub(crate) fn step_code(name: &'static str) -> String {
    name.replace(' ', "_")
}

/// Note that a lock was held by a task that panicked. The data behind it is
/// still used, and the caller clears the lock's mark, so each panic logs once.
pub(crate) fn log_recovered_lock(kind: &'static str) {
    tracing::warn!(
        kind,
        "a task stopped unexpectedly while it held a lock; going on with its data"
    );
}
