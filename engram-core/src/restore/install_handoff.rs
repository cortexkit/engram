use super::rollback::plan_preimage_matches;
use super::{
    new_destructive_consequences, InstallOutcome, PlannedChange, PreparedEntry, RestoreError,
    RestoreJournal, RestoreRun,
};
use std::path::Path;

pub(super) enum InstallHandoff<F> {
    RevalidateAfter(F),
    DisarmCleanup(F),
}

impl RestoreRun<'_> {
    /// Refuse if what is at the target of `entry_id` isn't what the caller agreed
    /// to replace any more. Every install starts with this. A caller that installs
    /// several entries that belong together asks for all of them first, while none is
    /// touched. Returns the entry's preparation.
    pub fn refuse_drift(
        &self,
        entry_id: &str,
        consented_plan: &[PlannedChange],
        journal: &dyn RestoreJournal,
    ) -> Result<PreparedEntry, RestoreError> {
        let preparation = journal.preparation(entry_id).ok_or_else(|| {
            RestoreError::PreparedExpectationMissing {
                entry_id: entry_id.to_string(),
            }
        })?;
        let current_plan = self.plan_prepared_entry(entry_id, &preparation)?;
        let consequences = new_destructive_consequences(entry_id, consented_plan, &current_plan);
        if consequences.is_empty() {
            return Ok(preparation);
        }
        Err(RestoreError::PlanChanged {
            entry_id: entry_id.to_string(),
            consequences,
        })
    }

    /// Whether the target of `entry_id` still is what the caller agreed to replace.
    /// It needs no journal, so the validation of another entry can ask for it.
    pub fn is_unchanged(&self, entry_id: &str, consented_plan: &[PlannedChange]) -> bool {
        self.targets
            .get(entry_id)
            .is_some_and(|live| plan_preimage_matches(entry_id, live, Some(consented_plan), false))
    }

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
