//! What happens when this computer no longer has access to its backup account.
//!
//! The person deleted it, here or anywhere else, and the cloud backups went with
//! it. The setup here is worth nothing then, but nobody took it away, so the
//! computer would hold on to it for good. It counts as one without a setup
//! instead, and turning on backup or joining another computer's replaces what is
//! left of the old one.
//!
//! This computer knows it from its own purge, the cloud's answer to its sign-in,
//! or Connected Devices saying that it left the account. It confirms the answer
//! at the same source before setting anything aside. The backup keys stay, because
//! archive files can depend on them (see `keystore::earlier_keys`).

use super::account_change::{self, Verdict};
use super::*;
use crate::keystore::erasure::ErasureMarker;
use crate::keystore::{Keystore, PersistedState};
use engram_store::EngramStore;

type Refusal = (String, String);

/// The account is there after all, so the setup here counts again.
pub(crate) const ACCOUNT_EXISTS: &str = "account_exists";
pub(crate) const ACCOUNT_MEMBERSHIP_UNAVAILABLE: &str = "account_membership_unavailable";
pub(crate) const SETUP_ACCOUNT_CHANGED: &str = "setup_account_changed";

impl EngramState {
    /// Whether the account of this setup is gone, as far as is known here. If it
    /// never reached the cloud, a cloud that doesn't know it says nothing.
    pub(crate) fn account_is_gone(&self, state: &PersistedState) -> bool {
        state.cloud_purged
            || state.cloud_account && self.membership.account_is_gone(state.device_pseudonym)
            || self
                .membership
                .account_changed(account_change::identity(state))
                .is_some()
    }

    /// The setup of an account that is gone. It is still on this computer, but
    /// it no longer counts.
    pub(crate) fn setup_of_a_gone_account(&self) -> Option<PersistedState> {
        let report = self.keystore.as_ref()?.reporting_enrollment(false).ok()??;
        Some(report.state).filter(|state| self.account_is_gone(state))
    }

    pub(crate) fn disconnected_backup_problem(
        &self,
        device: Option<[u8; 16]>,
    ) -> Option<(&'static str, &'static str)> {
        let state = self
            .keystore
            .as_ref()?
            .reporting_enrollment(false)
            .ok()??
            .state;
        if device.is_some_and(|id| id != state.device_pseudonym) {
            return None;
        }
        if !state.cloud_purged {
            if let Some(problem) = self
                .membership
                .account_problem(account_change::identity(&state))
            {
                return Some(problem.words());
            }
        }
        (state.cloud_purged
            || state.cloud_account && self.membership.account_is_gone(state.device_pseudonym))
        .then_some((
            backup_app::ACCOUNT_GONE_CODE,
            backup_app::ACCOUNT_GONE_SENTENCE,
        ))
    }

    /// The setup whose lease a write to a conversation needs. Without its
    /// account, a computer writes like one without a setup: nobody else can have
    /// the conversation open. It needs no keys for that, either.
    pub(crate) fn enrollment_for_writing(&self) -> Result<Option<Keystore>, Refusal> {
        if self.backup_account_problem().is_some() {
            return Ok(None);
        }
        match self.enrollment_checked() {
            Ok(enrollment) => Ok(enrollment.filter(|ks| !ks.cloud_purged)),
            Err(_) if self.setup_of_a_gone_account().is_some() => Ok(None),
            Err(refusal) => Err(refusal),
        }
    }

    /// Ask the cloud now whether the account is gone. No answer is an error, and
    /// never evidence.
    pub(crate) fn confirm_account_is_gone(&self) -> Result<bool, Refusal> {
        let kf = self.keystore.as_ref().ok_or_else(no_storage)?;
        let recorded = kf.reporting_enrollment(false).map_err(ceremony_failure)?;
        let Some(recorded) = recorded.map(|report| report.state) else {
            return Ok(false);
        };
        if recorded.cloud_purged {
            // This computer deleted it. A new account with the same name has
            // nothing to do with this setup.
            return Ok(true);
        }
        match self.ask_about_place()? {
            Some(Err(error)) if error.is_account_gone_refusal() => {
                Ok(self.account_is_gone(&recorded))
            }
            None | Some(Ok(())) => Ok(false),
            Some(Err(error)) if error.is_device_not_enrolled_refusal() => Ok(false),
            Some(Err(error)) => Err(cloud_route_error(error)),
        }
    }

    /// Called before a join asks the other computer. A setup whose account is
    /// there stays as it is: then the join is a way back, which replaces it later.
    pub(crate) fn make_room_for_a_join(
        &self,
        new_account: Option<[u8; 16]>,
    ) -> Result<(), Refusal> {
        if self.setup_of_a_gone_account().is_some() || self.erasure_is_unfinished() {
            self.set_old_setup_aside_for(new_account)
        } else {
            Ok(())
        }
    }

    fn erasure_is_unfinished(&self) -> bool {
        self.keystore
            .as_ref()
            .is_some_and(|kf| kf.erasure_pending().unwrap_or(true))
    }

    /// Put the setup of an account that is gone out of the way, so that this
    /// computer is one without a setup. The conversations and the backup keys
    /// stay. Repeating the call goes on where an earlier one stopped, and does
    /// nothing if there is no setup.
    #[cfg(test)]
    pub(crate) fn set_old_setup_aside(&self) -> Result<(), Refusal> {
        self.set_old_setup_aside_for(None)
    }

    pub(crate) fn set_old_setup_aside_for(
        &self,
        new_account: Option<[u8; 16]>,
    ) -> Result<(), Refusal> {
        let result = self.set_old_setup_aside_inner(new_account);
        if result.is_err() {
            self.replacement.wake();
        }
        result
    }

    fn set_old_setup_aside_inner(&self, new_account: Option<[u8; 16]>) -> Result<(), Refusal> {
        if self.finish_setting_aside()? {
            return Ok(());
        }
        let guard = ceremony_lock();
        let (store, kf) = self.store_and_keystore()?;
        kf.require_no_erasure().map_err(ceremony_failure)?;
        kf.require_no_replacement().map_err(ceremony_failure)?;
        let Some(old) = kf.reporting_enrollment(false).map_err(ceremony_failure)? else {
            return Ok(());
        };
        let changed = self
            .membership
            .account_changed(account_change::identity(&old.state));
        // Let an upload that already started step aside before asking. Its
        // wait must not leave the confirmation stale before we use it.
        let run = if changed.is_some() && !old.state.cloud_purged {
            Some(RunGuard::acquire_over_upload(self, RunKind::Backup)?)
        } else {
            None
        };
        let confirmed = if changed == Some(account_change::MovedTo::Unknown)
            && !old.state.cloud_purged
        {
            if new_account.is_none_or(|id| id == old.state.account_id) {
                return Err((
                    SETUP_ACCOUNT_CHANGED.into(),
                    "Set up backup in a different account.".into(),
                ));
            }
            match self.ask_backup_admission(account_change::identity(&old.state), false) {
                Ok(()) => false,
                Err(error) if error.is_account_departure()
                    && self.backup_account_changed() == Some(account_change::MovedTo::Unknown) => true,
                Err(_) => return Err((
                    ACCOUNT_MEMBERSHIP_UNAVAILABLE.into(),
                    "The backup service could not confirm that this computer left the backup account.".into(),
                )),
            }
        } else if changed.is_some() && !old.state.cloud_purged {
            match self.confirm_account_change(&old.state) {
                Verdict::Left(place) if new_account.is_none_or(|id| place.is_account(id)) => true,
                Verdict::Left(_) => return Err((
                    SETUP_ACCOUNT_CHANGED.into(),
                    "This computer isn't in the account where backup setup started.".into(),
                )),
                Verdict::Belongs => false,
                Verdict::Unknown => return Err((
                    ACCOUNT_MEMBERSHIP_UNAVAILABLE.into(),
                    "Connected Devices could not confirm that this computer left the backup account.".into(),
                )),
            }
        } else {
            self.confirm_account_is_gone()?
        };
        if !confirmed {
            return Err((
                ACCOUNT_EXISTS.into(),
                "The backup account of this computer still exists.".into(),
            ));
        }
        let _run = match run {
            Some(run) => run,
            None => RunGuard::acquire_over_upload(self, RunKind::Backup)?,
        };
        guard.keep_earlier_keys(kf).map_err(ceremony_failure)?;
        let setup_scope = crate::backup_enable::setup_scope(kf);
        crate::restore_runtime::confirmed::reuse::forget(self, None)?;
        crate::publication::newest_backup::forget(kf)?;
        self.with_session_clear(store, || store.clear_for_new_setup(setup_scope))?;
        super::replace::remove_local_copies(kf)?;
        guard
            .begin_erasure(
                kf,
                &ErasureMarker {
                    account_id: old.state.account_id,
                    keyset_id: old.state.keyset_id,
                    earlier_keys_too: false,
                    for_new_setup: true,
                },
            )
            .map_err(ceremony_failure)?;
        guard.finish_erasure(kf).map_err(ceremony_failure)?;
        self.after_setting_aside();
        Ok(())
    }

    /// Finish setting an old setup aside, if a crash or a locked vault
    /// interrupted it. `Ok(false)` if there is nothing to finish.
    pub(crate) fn finish_setting_aside(&self) -> Result<bool, Refusal> {
        let guard = ceremony_lock();
        let Some(kf) = &self.keystore else {
            return Ok(false);
        };
        let marker = guard.erasure_marker(kf).map_err(ceremony_failure)?;
        if !marker.is_some_and(|marker| marker.for_new_setup) {
            return Ok(false);
        }
        guard.finish_erasure(kf).map_err(ceremony_failure)?;
        self.after_setting_aside();
        Ok(true)
    }

    fn after_setting_aside(&self) {
        tracing::info!("the setup of a backup account that is gone was set aside");
        self.update_last_publish_failure(None);
        self.refresh_health_cache();
    }
}

/// Whether an enrollment or a recovery is in the middle of something here. What
/// is left of one in the account `gone` isn't: it goes with the old setup. Nor is
/// a request for a new entry in the account `going_on`, which the caller goes on
/// with.
pub(crate) fn ceremony_pending(
    store: &EngramStore,
    gone: Option<[u8; 16]>,
    going_on: Option<[u8; 16]>,
) -> Result<bool, engram_store::EngramStoreError> {
    let request = store
        .pending_enrollment()?
        .map(|row| row.account_id)
        .filter(|account| Some(*account) != going_on);
    let recovery = store.pending_recovery_confirm()?.map(|row| row.account_id);
    Ok([request, recovery]
        .into_iter()
        .flatten()
        .any(|account| Some(account) != gone))
}

fn no_storage() -> Refusal {
    ("no_storage".into(), "no managed storage".into())
}
