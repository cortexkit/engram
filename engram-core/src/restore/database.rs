use super::{DatabaseFinding, RestoreError, RestoreJournal, RestoreRun};
use crate::commit::Entry;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Counts SQLite progress callbacks during a restore's integrity checks.
/// Create a fresh counter per restore. Clones share the count so another
/// thread can watch for changes while preparation runs.
#[derive(Clone, Default)]
pub struct RestoreCheckProgress(Arc<AtomicU64>);

impl RestoreCheckProgress {
    /// Callback count, not a fraction of the restore completed. Short checks
    /// can finish before SQLite calls the progress handler at all.
    pub fn ticks(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    #[cfg(feature = "capture-db")]
    pub(crate) fn advance(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl RestoreRun<'_> {
    /// Like [`Self::prepare`], with progress from SQLite integrity checks only.
    pub fn prepare_with_progress(
        &self,
        entries: &[Entry],
        journal: &mut dyn RestoreJournal,
        progress: &RestoreCheckProgress,
    ) -> Result<Vec<String>, RestoreError> {
        self.prepare_inner(entries, journal, Some(progress))
    }
}

/// Ask SQLite about a database whose bytes were just proven to be the backed-up
/// ones. Its answer can no longer mean that the backup or the restore is at
/// fault, so it is a finding to report, not an error.
pub(super) fn check_database(
    path: &Path,
    progress: Option<&RestoreCheckProgress>,
) -> Result<Option<DatabaseFinding>, RestoreError> {
    #[cfg(feature = "capture-db")]
    {
        Ok(crate::capture_db::restored_database_finding(path, progress))
    }
    #[cfg(not(feature = "capture-db"))]
    {
        let _ = progress;
        Err(RestoreError::ValidationFailed(format!(
            "{}: database restore requires the capture-db feature for integrity_check",
            path.display()
        )))
    }
}

/// The same for a caller that takes only sound databases.
pub(super) fn require_sound_database(path: &Path) -> Result<(), RestoreError> {
    refuse_finding(path, check_database(path, None)?)
}

pub(super) fn refuse_finding(
    path: &Path,
    finding: Option<DatabaseFinding>,
) -> Result<(), RestoreError> {
    finding.map_or(Ok(()), |finding| {
        Err(RestoreError::ValidationFailed(format!(
            "{}: restored database failed integrity_check: {}",
            path.display(),
            finding.detail
        )))
    })
}
