use super::{InstallOutcome, PlannedChange, RestoreError, RestoreJournal, RestoreRun};
use std::path::Path;

pub(super) enum InstallHandoff<F> {
    RevalidateAfter(F),
    DisarmCleanup(F),
}

impl RestoreRun<'_> {
    /// Install, validate and commit one entry. The caller must stop the module
    /// before install; `offline_validate` runs against the installed tree and
    /// must not query the stopped module's ownership lease.
    pub fn install_entry(
        &self,
        entry_id: &str,
        consented_plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
        offline_validate: &dyn Fn(&Path) -> Result<(), String>,
    ) -> Result<InstallOutcome, RestoreError> {
        self.install_entry_inner(
            entry_id,
            consented_plan,
            journal,
            None::<InstallHandoff<fn()>>,
            offline_validate,
        )
    }

    /// Like [`Self::install_entry`], with a handoff after initial verification
    /// so callers can keep automatic cleanup of the private prepared tree
    /// enabled until it first verifies. The tree is checked again after the
    /// handoff, before recording Installing or parking live.
    pub fn install_entry_with_handoff(
        &self,
        entry_id: &str,
        consented_plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
        before_installing: impl FnOnce(),
        offline_validate: &dyn Fn(&Path) -> Result<(), String>,
    ) -> Result<InstallOutcome, RestoreError> {
        self.install_entry_inner(
            entry_id,
            consented_plan,
            journal,
            Some(InstallHandoff::RevalidateAfter(before_installing)),
            offline_validate,
        )
    }

    /// Transfer cleanup ownership after verification. `disarm_cleanup` must
    /// only change the caller's cleanup guard, never a path on disk.
    pub fn install_entry_with_cleanup_handoff(
        &self,
        entry_id: &str,
        consented_plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
        disarm_cleanup: impl FnOnce(),
        offline_validate: &dyn Fn(&Path) -> Result<(), String>,
    ) -> Result<InstallOutcome, RestoreError> {
        self.install_entry_inner(
            entry_id,
            consented_plan,
            journal,
            Some(InstallHandoff::DisarmCleanup(disarm_cleanup)),
            offline_validate,
        )
    }
}
