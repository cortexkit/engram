//! The subc supervisor for tests that embed a daemon in their own process,
//! shared by the integration harness (`tests/support/mod.rs`) and the
//! `ck-engram` unit tests (`src/test_support.rs`).
//!
//! On macOS the supervisor refuses every launch unless it has a privacy
//! trampoline (the helper that makes the system attribute a module's privacy
//! prompts to the module). Production's `ck-subc` is its own trampoline, but it
//! is not in the test process, so tests supply the test-only
//! `ckdev-privacy-trampoline` binary. Like every other binary a test spawns,
//! it goes through `cortexkit_test_support::ckdev_binary`, which copies the
//! built binary to a temp folder on the internal disk; the supervisor launches
//! that copy. Each caller passes its own way of finding the built binary,
//! because Cargo tells integration tests where it is and does not tell unit
//! tests.

/// A supervisor that, on macOS, launches through the test privacy trampoline
/// at the path `built_trampoline` returns. Other systems need no trampoline and
/// never call it.
pub(crate) fn supervisor_with_test_trampoline(
    registry: std::sync::Arc<subc_daemon::Registry>,
    policy: subc_daemon::RestartPolicy,
    built_trampoline: impl FnOnce() -> std::path::PathBuf,
) -> subc_daemon::Supervisor {
    let supervisor = subc_daemon::Supervisor::new(registry, policy);
    #[cfg(target_os = "macos")]
    let supervisor = supervisor
        .with_privacy_trampoline(cortexkit_test_support::ckdev_binary(built_trampoline()));
    #[cfg(not(target_os = "macos"))]
    let _ = built_trampoline;
    supervisor
}
