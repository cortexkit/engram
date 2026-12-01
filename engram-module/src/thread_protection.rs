//! Shields the module's own threads from other programs running as the same
//! user.
//!
//! engram's threads hold the backup and signing keys in memory. On Windows any
//! program running as the same user can, by default, open one of those threads
//! and suspend it or read and rewrite its registers. `subc_os` replaces the
//! thread's access list so only SYSTEM keeps those rights. On macOS and Linux
//! the call does nothing.
//!
//! Only a thread itself can apply the protection, and it is exposed until it
//! does, so every thread the module starts calls this first: the main thread,
//! each Tokio runtime's threads (through `on_thread_start`) and each
//! standard-library thread. Threads that libraries start on their own are not
//! covered.

/// Protect the calling thread, describing a failure with the thread's `role`
/// (for example "main" or "vault runtime"). Use this where the caller can stop
/// cleanly with an error; everywhere else use [`protect_current_thread`].
pub(crate) fn try_protect_current_thread(role: &str) -> Result<(), String> {
    subc_os::protect_current_thread().map_err(|error| {
        format!("engram could not protect its {role} thread from same-user access: {error}")
    })
}

/// Protect the calling thread, panicking if that fails. A thread that holds
/// keys must never run unprotected, and a failure means the environment is
/// broken, so there is nothing safe to fall back to.
pub(crate) fn protect_current_thread(role: &str) {
    if let Err(message) = try_protect_current_thread(role) {
        panic!("{message}");
    }
}

#[cfg(all(test, windows))]
mod tests {
    /// On Windows the protection really applies, so a fresh thread must be
    /// able to protect itself. The other platforms only exercise a no-op.
    #[test]
    fn a_new_thread_protects_itself_on_windows() {
        let outcome = std::thread::spawn(|| {
            let outcome = super::try_protect_current_thread("test worker");
            // The panicking form must also pass once the thread is protected.
            super::protect_current_thread("test worker");
            outcome
        })
        .join()
        .expect("the protected test thread must not panic");
        assert_eq!(outcome, Ok(()));
    }

    /// Tokio runs the start hook on its workers and blocking-pool threads, so
    /// work handed to either must run after a successful protection.
    #[test]
    fn runtime_threads_protect_themselves_on_windows() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .on_thread_start(|| super::protect_current_thread("test runtime"))
            .build()
            .expect("build the test runtime");
        let answer = runtime.block_on(async {
            tokio::task::spawn_blocking(|| super::try_protect_current_thread("test blocking"))
                .await
                .expect("the blocking task must run")
        });
        assert_eq!(answer, Ok(()));
    }
}
