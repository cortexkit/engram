//! This computer's account membership as reported by Connected Devices. The
//! cloud's backup roster and the vault's sign-in answer different questions.

use super::account_removal::Identity;
use crate::backup_join::ports::{account_computers, ComputerList};
use crate::keystore::PersistedState;
use crate::EngramState;
use std::{sync::Arc, time::Duration};

#[cfg(test)]
pub(crate) mod tests;

pub(crate) const CODE: &str = "account_changed";
pub(crate) const IN_ANOTHER_ACCOUNT: &str = "This computer isn't in the account of its backups any more, so it stopped backing up. The backups made before stay in that account. You can turn on backup in the account it's in now.";
pub(crate) const IN_NO_ACCOUNT: &str = "This computer isn't in the account of its backups any more, so it stopped backing up. The backups made before stay in that account. To back it up again, add it to an account first.";
const SERVICE_ONLY: &str = "This computer isn't in the account of its backups any more, so it stopped backing up. The backups made before stay in that account.";
pub(crate) const NOT_CONFIRMED: &str = "account_not_confirmed";
const NOT_CONFIRMED_SENTENCE: &str = "This computer is back in its account, but the account doesn't let it back up yet. If it waits for approval, approve it on another computer or phone of the account.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MovedTo {
    NoAccount,
    Another([u8; 16]),
    Unknown,
}

impl MovedTo {
    pub(crate) fn is_account(self, account: [u8; 16]) -> bool {
        self == Self::Another(account)
    }

    pub(crate) fn sentence(self) -> &'static str {
        match self {
            Self::NoAccount => IN_NO_ACCOUNT,
            Self::Another(_) => IN_ANOTHER_ACCOUNT,
            Self::Unknown => SERVICE_ONLY,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Problem {
    Changed(MovedTo),
    NotConfirmed,
}

impl Problem {
    pub(crate) fn words(self) -> (&'static str, &'static str) {
        match self {
            Self::Changed(place) => (CODE, place.sentence()),
            Self::NotConfirmed => (NOT_CONFIRMED, NOT_CONFIRMED_SENTENCE),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Verdict {
    Belongs,
    Left(MovedTo),
    Unknown,
}

pub(super) fn verdict(backup: [u8; 16], list: Option<&ComputerList>) -> Verdict {
    let Some(list) = list else {
        return Verdict::Unknown;
    };
    match list.own_account() {
        (Some(account), _) if account == backup => Verdict::Belongs,
        (Some(account), _) => Verdict::Left(MovedTo::Another(account)),
        (None, Some(left)) if left == backup => Verdict::Left(MovedTo::NoAccount),
        _ => Verdict::Unknown,
    }
}

pub(super) fn identity(state: &PersistedState) -> Identity {
    (state.account_id, state.keyset_id, state.device_pseudonym)
}

pub(crate) async fn check_at_startup(state: Arc<EngramState>) {
    let computer = Arc::clone(&state);
    if let Ok(Some(expected)) =
        tokio::task::spawn_blocking(move || computer.account_to_check()).await
    {
        read_and_note(&state, expected).await;
    }
    state.membership.finish_startup_check();
    // Chats waited for this. The schedule has its first look minutes later and must
    // not be brought forward: a start would then begin a due backup at once, and
    // refuse what a person asks for meanwhile.
    state.backup_activity.notify();
    crate::session_runtime::SESSION_WRITER_WAKE.notify_one();
}

pub(super) async fn read_and_note(
    state: &Arc<EngramState>,
    expected: Identity,
) -> Option<ComputerList> {
    let _reader = state.membership.account_read_guard().await;
    let list = account_computers(state).await;
    let computer = Arc::clone(state);
    tokio::task::spawn_blocking(move || {
        computer.note_account(expected, list.as_ref());
        list
    })
    .await
    .ok()
    .flatten()
}

impl EngramState {
    pub(crate) fn wait_for_initial_account_check(&self) {
        if self.membership.waiting_at_startup() && self.account_to_check().is_some() {
            let _ = crate::owner_call::block_on_bounded(
                Duration::from_secs(60),
                self.membership.wait_at_startup(),
            );
        }
    }

    /// Read even when the keys are lost or this computer was removed from the
    /// backup. Neither condition says what account Connected Devices is in.
    pub(super) fn account_to_check(&self) -> Option<Identity> {
        let report = self.keystore.as_ref()?.reporting_enrollment(false).ok()??;
        let state = report.state;
        (!state.cloud_purged && (state.cloud_account || state.cloud_quota_bytes.is_some()))
            .then(|| identity(&state))
    }

    pub(super) fn note_account(&self, expected: Identity, list: Option<&ComputerList>) -> Verdict {
        if self.account_to_check() != Some(expected) {
            return Verdict::Unknown;
        }
        let verdict = verdict(expected.0, list);
        if self.membership.observe_account(expected, verdict) {
            self.backup_account_updated(self.membership.account_problem(expected));
        }
        verdict
    }

    pub(super) fn confirm_account_change(&self, state: &PersistedState) -> Verdict {
        crate::owner_call::block_on_bounded(Duration::from_secs(10), async {
            let _reader = self.membership.account_read_guard().await;
            let list = account_computers(self).await;
            self.note_account(identity(state), list.as_ref())
        })
        .unwrap_or(Verdict::Unknown)
    }

    pub(crate) fn backup_account_changed(&self) -> Option<MovedTo> {
        self.membership.account_changed(self.account_to_check()?)
    }

    pub(crate) fn backup_account_problem(&self) -> Option<Problem> {
        self.membership.account_problem(self.account_to_check()?)
    }

    pub(crate) fn accepts_setup_account(&self, account: [u8; 16]) -> bool {
        match self.backup_account_changed() {
            Some(MovedTo::Unknown) => self.account_to_check().is_some_and(|id| id.0 != account),
            Some(place) => place.is_account(account),
            None => true,
        }
    }

    pub(super) fn backup_account_updated(&self, problem: Option<Problem>) {
        if problem.is_some() {
            self.stop_upload_for_account_change();
            if matches!(problem, Some(Problem::Changed(_))) {
                self.backup_setup.check_new_account();
            }
        }
        self.refresh_health_cache();
        self.wake_after_account_check();
    }

    fn wake_after_account_check(&self) {
        self.backup_activity.notify();
        self.backup_activity.pause_changed.notify_one();
        crate::session_runtime::SESSION_WRITER_WAKE.notify_one();
    }
}
