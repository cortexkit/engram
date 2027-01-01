//! The threads a backup runs on.
//!
//! A backup reads, compresses and uploads for many minutes while somebody works
//! on the computer, so its threads have a lower priority than everything else
//! this module does. [`engram_core::low_priority`] says how each system does it.
//!
//! The work gets a thread of its own that ends with it. A pooled thread would
//! carry the lower priority into its next task, which can be saving a
//! conversation, and on Linux nothing could raise it again.
//!
//! Lowered here: a backup and its upload (scheduled, or asked for with "Back up
//! now"), the daily check of the cloud copy, and deleting the local copies of
//! uploaded data. Never lowered: saving conversations, moving Fonsos, health
//! and status, and whatever a person waits for, such as a restore, an export or
//! a check they started.

use engram_core::low_priority;

/// Run backup work on a lowered thread of its own and wait for it. Work that is
/// on one already stays there. A panic continues on the calling thread.
pub(crate) fn run<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    if low_priority::works_for_backup() {
        return work();
    }
    // The connection to the vault outlives the backup and serves others too. On
    // Linux a thread inherits the priority of the one that starts it.
    crate::keystore::vault::start_runtime();
    let mut work = Some(work);
    let mut done = None;
    std::thread::scope(|scope| {
        let started = std::thread::Builder::new()
            .name("engram-backup".into())
            .spawn_scoped(scope, || {
                crate::thread_protection::protect_current_thread("backup");
                lower();
                done = work.take().map(|work| work());
            });
        match started {
            Ok(thread) => {
                if let Err(panic) = thread.join() {
                    std::panic::resume_unwind(panic);
                }
            }
            Err(error) => normal_priority(&error),
        }
    });
    match (done, work) {
        (Some(done), _) => done,
        (None, Some(work)) => work(),
        (None, None) => unreachable!("the work ran or was never taken"),
    }
}

/// [`run`] for async callers.
pub(crate) fn spawn<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::task::spawn_blocking(move || run(work))
}

/// The priority a thread passes on to those it starts for the same work. Only
/// Linux does that by itself.
#[derive(Clone, Copy)]
pub(crate) struct SamePriority {
    lowered: bool,
}

impl SamePriority {
    pub(crate) fn as_this_thread() -> Self {
        Self {
            lowered: low_priority::works_for_backup(),
        }
    }

    /// Call this on the new thread.
    pub(crate) fn apply(self) {
        if self.lowered {
            lower();
        }
    }
}

pub(crate) fn lower() {
    if let Err(error) = low_priority::lower_current_thread() {
        normal_priority(&error);
    }
}

/// Say once that a backup runs at normal priority. It goes on all the same.
fn normal_priority(error: &std::io::Error) {
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| {
        tracing::warn!(
            error = %error,
            "could not give the backup a lower priority; it can slow down other programs"
        );
    });
}

#[cfg(test)]
mod tests;
