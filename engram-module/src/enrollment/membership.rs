//! Whether the account still exists and lists this computer, as far as the
//! cloud says.
//!
//! The cloud answers every sign-in of this computer, so each of them is also
//! news about its place in the account. The answer is only shown to the person
//! and starts a way back. It never deletes or replaces anything here, because
//! the cloud alone is no proof that a computer was removed.

use super::account_change::{MovedTo, Problem, Verdict};
use super::account_removal::Identity;
use super::ensure_worker_token_resyncing;
use crate::cloud::CloudError;
use crate::keystore::{Keystore, KeystoreError, KeystoreFile};
use crate::state::enrollment_load_failure;
use crate::{backup_app, EngramState};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::{sync::watch, time::Instant};

type Id = [u8; 16];

/// How often an open app may make this computer ask the cloud.
const LOOK_INTERVAL: Duration = Duration::from_secs(300);
const ADMISSION_RETRY_INTERVAL: Duration = Duration::from_secs(300);

/// Why the cloud refuses an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Out {
    /// The account no longer lists it.
    Removed,
    /// The account doesn't exist any more.
    AccountGone,
}

impl Out {
    pub(crate) fn of(refusal: &CloudError) -> Option<Self> {
        if refusal.is_device_not_enrolled_refusal() {
            Some(Self::Removed)
        } else if refusal.is_account_gone_refusal() {
            Some(Self::AccountGone)
        } else {
            None
        }
    }
}

/// Kept in memory only: the check after a start finds it out again.
#[derive(Clone, Default)]
pub(crate) struct Membership(Arc<Inner>);

#[derive(Default)]
struct Inner {
    observed: watch::Sender<Observed>,
    looked_at: Mutex<Option<Instant>>,
    startup_deadline: std::sync::OnceLock<Instant>,
    accounts_reader: tokio::sync::Mutex<()>,
    admission_mint: Mutex<()>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Observed {
    /// The identity that the cloud last refused, and why.
    out: Option<(Id, Out)>,
    /// The last identity whose sign-in succeeded, if it has not since been refused.
    active: Option<Id>,
    /// Keep the last definite Connected Devices answer even while it is silent.
    connected: Option<(Identity, Verdict)>,
    service_refused: Option<(Identity, Instant)>,
    probe_needs_head: Option<Identity>,
    token_round: u64,
    token_read: Option<(Identity, u64)>,
    startup_checked: bool,
}

impl Observed {
    fn problem(self, identity: Identity) -> Option<Problem> {
        let refused = self.service_refused.is_some_and(|(id, _)| id == identity);
        match self.connected.filter(|(id, _)| *id == identity) {
            Some((_, Verdict::Left(place))) => Some(Problem::Changed(place)),
            Some((_, Verdict::Belongs)) if refused => Some(Problem::NotConfirmed),
            _ if refused => Some(Problem::Changed(MovedTo::Unknown)),
            _ => None,
        }
    }

    fn affected(self) -> impl Iterator<Item = Identity> {
        self.connected
            .map(|(id, _)| id)
            .into_iter()
            .chain(self.service_refused.map(|(id, _)| id))
    }
}

impl Membership {
    pub(super) async fn account_read_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.accounts_reader.lock().await
    }
    pub(super) fn observe_account(&self, identity: Identity, verdict: Verdict) -> bool {
        let mut changed_problem = false;
        self.0.observed.send_if_modified(|noted| {
            if verdict == Verdict::Unknown || noted.connected == Some((identity, verdict)) {
                return false;
            }
            let before = noted.problem(identity);
            // The first affirmative answer after a start is not an account change.
            if noted.connected.is_some_and(|(id, _)| id == identity)
                || matches!(verdict, Verdict::Left(_))
            {
                noted.token_round = noted.token_round.wrapping_add(1);
            }
            noted.connected = Some((identity, verdict));
            changed_problem = before != noted.problem(identity);
            true
        });
        changed_problem
    }

    pub(crate) fn account_changed(&self, identity: Identity) -> Option<MovedTo> {
        match self.account_problem(identity)? {
            Problem::Changed(place) => Some(place),
            Problem::NotConfirmed => None,
        }
    }

    pub(crate) fn account_problem(&self, identity: Identity) -> Option<Problem> {
        self.0.observed.borrow().problem(identity)
    }

    pub(crate) fn account_holds_uploads(&self, account: Id) -> bool {
        let noted = *self.0.observed.borrow();
        noted
            .affected()
            .any(|id| id.0 == account && noted.problem(id).is_some())
    }

    pub(crate) fn left_backup_as(&self, account: Id, device: Id) -> bool {
        let noted = *self.0.observed.borrow();
        noted
            .affected()
            .any(|id| (id.0, id.2) == (account, device) && noted.problem(id).is_some())
    }

    pub(crate) fn lock_admission_mint(
        &self,
        defer: bool,
    ) -> Result<std::sync::MutexGuard<'_, ()>, CloudError> {
        if defer {
            return self
                .0
                .admission_mint
                .try_lock()
                .map_err(|_| CloudError::Http("worker token mint in progress".into()));
        }
        Ok(self.0.admission_mint.lock().expect("admission mint mutex"))
    }

    pub(crate) fn token_round(&self, identity: Identity) -> Option<u64> {
        let noted = self.0.observed.borrow();
        (noted.token_read != Some((identity, noted.token_round))).then_some(noted.token_round)
    }

    pub(crate) fn finished_token_read(&self, identity: Identity, round: u64) {
        self.0.observed.send_if_modified(|noted| {
            noted.token_read = Some((identity, round));
            false
        });
    }

    pub(crate) fn note_admission(&self, identity: Identity, admitted: bool) {
        self.0.observed.send_if_modified(|noted| {
            if admitted {
                if noted.service_refused.is_none_or(|(id, _)| id != identity) {
                    return false;
                }
                noted.service_refused = None;
                noted.probe_needs_head = None;
            } else {
                noted.service_refused = Some((identity, Instant::now() + ADMISSION_RETRY_INTERVAL));
                noted.token_round = noted.token_round.wrapping_add(1);
            }
            true
        });
    }

    pub(super) fn admission_retry(&self) -> Option<(Identity, Instant)> {
        self.0.observed.borrow().service_refused
    }

    pub(crate) fn admission_probe_needs_head(&self, identity: Identity) -> bool {
        self.0.observed.borrow().probe_needs_head == Some(identity)
    }

    pub(crate) fn note_stale_admission_probe(&self, identity: Identity) {
        self.0.observed.send_if_modified(|noted| {
            noted.probe_needs_head = Some(identity);
            false
        });
    }

    pub(crate) fn begin_admission_probe(&self, identity: Identity, scheduled: bool) -> bool {
        self.0.observed.send_if_modified(|noted| {
            if !noted
                .service_refused
                .is_some_and(|(id, at)| id == identity && (!scheduled || at <= Instant::now()))
            {
                return false;
            }
            noted.service_refused = Some((identity, Instant::now() + ADMISSION_RETRY_INTERVAL));
            true
        })
    }

    pub(crate) fn begin_startup_check(&self, started: Instant) {
        let _ = self
            .0
            .startup_deadline
            .set(started + Duration::from_secs(60));
    }

    pub(super) fn finish_startup_check(&self) {
        self.0.observed.send_if_modified(|noted| {
            let changed = !noted.startup_checked;
            noted.startup_checked = true;
            changed
        });
    }

    pub(crate) fn waiting_at_startup(&self) -> bool {
        self.0
            .startup_deadline
            .get()
            .is_some_and(|deadline| Instant::now() < *deadline)
            && !self.0.observed.borrow().startup_checked
    }

    pub(crate) async fn wait_at_startup(&self) {
        let Some(deadline) = self.0.startup_deadline.get() else {
            return;
        };
        let mut observed = self.subscribe();
        let _ = tokio::time::timeout_at(*deadline, observed.wait_for(|o| o.startup_checked)).await;
    }

    /// Take note of how the cloud answered when `device` identified itself. An
    /// answer about its place is as good as a look, so a page that opens soon
    /// after doesn't ask again.
    pub(crate) fn observe(&self, device: Id, refusal: Option<&CloudError>) {
        let out = refusal.map(Out::of);
        if out == Some(None) {
            // The cloud didn't say anything about it.
            return;
        }
        *self.looked_at() = Some(Instant::now());
        self.0.observed.send_if_modified(|noted| {
            let before = *noted;
            if let Some(out) = out.flatten() {
                noted.out = Some((device, out));
                if noted.active == Some(device) {
                    noted.active = None;
                }
            } else {
                noted.active = Some(device);
                if noted.out.is_some_and(|(id, _)| id == device) {
                    noted.out = None;
                }
            }
            // A successful sign-in on another identity does not take away the
            // refusal that the watchers are showing.
            noted.out != before.out || (noted.out.is_none() && noted.active != before.active)
        });
    }

    fn account_exists(&self, device: Id) {
        if self.0.observed.send_if_modified(|noted| {
            if noted.out != Some((device, Out::AccountGone)) {
                return false;
            }
            noted.out = None;
            true
        }) {
            *self.looked_at() = Some(Instant::now());
        }
    }

    /// Why the cloud last refused `device`, if it did and hasn't let it sign in
    /// since.
    pub(crate) fn out(&self, device: Id) -> Option<Out> {
        let noted = self.0.observed.borrow().out;
        noted.filter(|(id, _)| *id == device).map(|(_, out)| out)
    }

    pub(crate) fn is_removed(&self, device: Id) -> bool {
        self.out(device) == Some(Out::Removed)
    }

    pub(crate) fn account_is_gone(&self, device: Id) -> bool {
        self.out(device) == Some(Out::AccountGone)
    }

    /// Only a successful sign-in counts. Checking that the account exists
    /// without proving possession of the device key cannot confirm membership.
    pub(crate) fn is_active(&self, device: Id) -> bool {
        self.0.observed.borrow().active == Some(device)
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Observed> {
        self.0.observed.subscribe()
    }

    fn looked_at(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.0
            .looked_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn begin_look(&self) -> bool {
        let mut looked_at = self.looked_at();
        if looked_at.is_some_and(|at| at.elapsed() < LOOK_INTERVAL) {
            return false;
        }
        *looked_at = Some(Instant::now());
        true
    }
}

/// A person looks at the backup page: find out in the background whether this
/// computer is still in the backup and has its current keys. Otherwise it would
/// say "up to date" until its next backup, which can be a day away.
pub(crate) fn look(state: &Arc<EngramState>) {
    if state.recovery_request_refusal().is_none() && state.membership.begin_look() {
        let state = Arc::clone(state);
        tokio::task::spawn_blocking(move || state.check_membership());
    }
}

impl EngramState {
    /// Sign in to the cloud once. The answer about this computer's place is
    /// noted by the sign-in itself, and if the account's signed history has
    /// grown, the sign-in reads and verifies it.
    pub(crate) fn check_membership(&self) {
        let state = || {
            self.enrollment_checked()
                .ok()
                .flatten()
                .map(|ks| (ks.cloud_purged, ks.require_current_bmks().is_err()))
                .or_else(|| Some((self.setup_of_a_gone_account().is_some(), true)))
        };
        let before = state();
        let _ = self.ask_about_place();
        if before != state() {
            self.refresh_health_cache();
            self.backup_activity.notify();
        }
    }

    /// A gone account keeps the schedule from asking the cloud for anything, so
    /// somebody has to look whether that is still true, also without an open
    /// page.
    pub(crate) fn look_for_a_gone_account(&self) {
        if self.membership.begin_look() {
            self.check_membership();
        }
    }

    /// Sign in to the cloud as this computer's setup, also if its account is
    /// known to be gone. `None` if it has no cloud account to ask about.
    pub(super) fn ask_about_place(
        &self,
    ) -> Result<Option<Result<(), CloudError>>, (String, String)> {
        if self.backup_account_problem().is_some() {
            return Ok(None);
        }
        let Some(kf) = &self.keystore else {
            return Ok(None);
        };
        let loaded = match kf.load() {
            Err(KeystoreError::KeysMissing) if kf.keys_lost() => {
                return self.ask_without_keys(kf);
            }
            loaded => loaded.map_err(enrollment_load_failure)?,
        };
        let Some(ks) = loaded else {
            return Ok(None);
        };
        if ks.cloud_purged || !ks.is_cloud_enrollment() {
            return Ok(None);
        }
        let Some(target) = self.cloud_target_for_read(&Value::Null)? else {
            return Ok(None);
        };
        let asked = ensure_worker_token_resyncing(&target.with_account_gone(false), &ks, Some(kf));
        Ok(Some(asked.map(|_| ())))
    }

    /// The vault says that it lost the keys, so this computer can't sign in. It
    /// can still learn that its account is gone. Then there is nothing left to
    /// get back into, and starting again can't lose anything, either. No other
    /// answer is noted as one about this computer.
    fn ask_without_keys(
        &self,
        kf: &KeystoreFile,
    ) -> Result<Option<Result<(), CloudError>>, (String, String)> {
        let Some(recorded) = kf
            .reporting_enrollment(false)
            .map_err(enrollment_load_failure)?
        else {
            return Ok(None);
        };
        let state = recorded.state;
        let device = state.device_pseudonym;
        let own = state.roster_devices.iter().find(|(_, id)| *id == device);
        let Some((key, _)) = own.filter(|_| state.cloud_account && !state.cloud_purged) else {
            return Ok(None);
        };
        let Some(target) = self.cloud_target_for_read(&Value::Null)? else {
            return Ok(None);
        };
        let asked = target.ask_without_keys(state.account_id, *key);
        match &asked {
            Err(refusal) if refusal.is_account_gone_refusal() => {
                self.membership.observe(device, Some(refusal));
            }
            Err(refusal) if !refusal.is_device_not_enrolled_refusal() => {}
            // The account is there after all.
            _ => self.membership.account_exists(device),
        }
        Ok(Some(asked))
    }

    /// Whether the account no longer lists this computer, by the cloud's word for
    /// it now. A sign-in that still counts would answer for the past.
    pub(super) fn is_unlisted(
        &self,
        params: &Value,
        ks: &Keystore,
    ) -> Result<bool, (String, String)> {
        let target = self.cloud_target_for_read(params)?.ok_or_else(|| {
            let detail = "This computer has no cloud address.";
            ("cloud_unreachable".to_owned(), detail.to_owned())
        })?;
        match target.with_account_gone(false).sync_state(ks) {
            Ok(_) => Ok(false),
            Err(refusal) if refusal.is_device_not_enrolled_refusal() => Ok(true),
            Err(error) => Err(super::cloud_route_error(error)),
        }
    }

    /// Find out whether the account was deleted while something read a backup. The
    /// sign-in for that read is still good for a while, so the read itself only
    /// finds nothing where the data was. Without an answer nothing is known.
    fn ask_after_damage(&self) {
        let Ok(Some(ks)) = self.enrollment_checked() else {
            return;
        };
        if ks.is_cloud_enrollment() && !ks.cloud_purged {
            let _ = self.is_unlisted(&Value::Null, &ks);
        }
    }

    /// `explain_read_refusal` for the result of an operation as a whole.
    pub(crate) fn explain_read<T>(
        &self,
        result: Result<T, (String, String)>,
    ) -> Result<T, (String, String)> {
        result.map_err(|refusal| match self.reporting_enrollment(false) {
            Ok(Some(found)) => self.explain_read_refusal(found.state.device_pseudonym, refusal),
            _ => refusal,
        })
    }

    /// The refusal for a read that failed because the account's backups were
    /// deleted, are just being deleted, or because the cloud no longer lists
    /// this computer. Every other one stays as it is.
    pub(crate) fn explain_read_refusal(
        &self,
        device: Id,
        refusal: (String, String),
    ) -> (String, String) {
        let from_cloud = matches!(
            refusal.0.as_str(),
            "cloud_read_error" | "cloud_unreachable" | "cloud_credential_failed"
        );
        // Deleted backups also look like missing or damaged ones.
        let looks_damaged = matches!(
            refusal.0.as_str(),
            "objects_unavailable" | "object_corrupt" | "restore_failed" | "restore_pin_failed"
        );
        if looks_damaged {
            self.ask_after_damage();
        }
        let unavailable = from_cloud || looks_damaged;
        let ks = unavailable.then(|| self.enrollment()).flatten();
        if let Some(problem) = (unavailable || refusal.0 == "gateway_refused")
            .then(|| self.disconnected_backup_problem(Some(device)))
            .flatten()
        {
            if problem.0 == backup_app::ACCOUNT_GONE_CODE {
                backup_app::backups_deleted()
            } else {
                (problem.0.into(), problem.1.into())
            }
        } else if from_cloud && self.membership.is_removed(device) {
            backup_app::not_in_backup()
        } else if let Some(sentence) =
            ks.and_then(|ks| crate::backup_wipe::why_unreadable(self, &ks))
        {
            (crate::backup_wipe::DELETING_CODE.into(), sentence)
        } else {
            refusal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn removed() -> CloudError {
        CloudError::Rejected(403, r#"{"code":"device_not_enrolled"}"#.into())
    }

    /// What the cloud answers for an account that isn't there any more.
    #[test]
    fn a_gone_account_is_the_clouds_explicit_word_and_replaces_a_removal() {
        let gone = [
            CloudError::Rejected(403, r#"{"code":"account_deleted"}"#.into()),
            CloudError::Rejected(404, "account not found".into()),
        ];
        let something_else = [
            CloudError::Rejected(403, r#"{"code":"account_not_active"}"#.into()),
            CloudError::Rejected(403, "account_deleted".into()),
            CloudError::Rejected(404, "not found".into()),
            CloudError::Rejected(404, r#"{"code":"account not found"}"#.into()),
            CloudError::Rejected(409, r#"{"code":"account_deleted"}"#.into()),
            CloudError::Rejected(500, "account not found".into()),
            CloudError::Http("offline".into()),
        ];
        for word in &gone {
            let membership = Membership::default();
            membership.observe([1; 16], Some(&removed()));
            membership.observe([1; 16], Some(word));
            assert!(membership.account_is_gone([1; 16]), "{word:?}");
            assert!(!membership.is_removed([1; 16]));
            assert!(!membership.account_is_gone([2; 16]));
            membership.observe([1; 16], Some(&something_else[6]));
            assert!(membership.account_is_gone([1; 16]), "still known");
            membership.observe([1; 16], None);
            assert!(!membership.account_is_gone([1; 16]));
        }
        for word in &something_else {
            let membership = Membership::default();
            membership.observe([1; 16], Some(word));
            assert!(!membership.account_is_gone([1; 16]), "{word:?}");
            assert!(membership.begin_look(), "nothing is known: {word:?}");
        }
    }

    #[test]
    fn only_the_clouds_explicit_word_about_this_computer_counts() {
        let membership = Membership::default();
        let mut changes = membership.subscribe();
        for other in [
            CloudError::Rejected(403, r#"{"code":"forbidden"}"#.into()),
            CloudError::Rejected(401, "unauthorized".into()),
            CloudError::Http("offline".into()),
        ] {
            membership.observe([1; 16], Some(&other));
            assert!(!membership.is_removed([1; 16]), "{other:?}");
            assert!(!membership.is_active([1; 16]), "{other:?}");
        }
        assert!(!changes.has_changed().unwrap());

        membership.observe([1; 16], Some(&removed()));
        assert!(membership.is_removed([1; 16]));
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        // The same identity on a computer that was set up again is another one.
        assert!(!membership.is_removed([2; 16]));
        membership.observe([2; 16], None);
        assert!(membership.is_active([2; 16]));
        membership.observe([1; 16], Some(&CloudError::Http("offline".into())));
        assert!(membership.is_removed([1; 16]));
        assert!(!membership.is_active([1; 16]));
        assert!(!changes.has_changed().unwrap());

        membership.observe([1; 16], None);
        assert!(!membership.is_removed([1; 16]));
        assert!(membership.is_active([1; 16]));
        assert!(changes.has_changed().unwrap());
        membership.observe([1; 16], Some(&removed()));
        assert!(!membership.is_active([1; 16]));
    }

    #[test]
    fn a_keyless_account_check_cannot_confirm_active_membership() {
        let device = [1; 16];
        let membership = Membership::default();
        let gone = CloudError::Rejected(403, r#"{"code":"account_deleted"}"#.into());
        membership.observe(device, Some(&gone));
        assert!(membership.account_is_gone(device));
        membership.account_exists(device);
        assert!(!membership.account_is_gone(device));
        assert!(!membership.is_active(device));
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_page_asks_the_cloud_at_most_every_five_minutes() {
        let membership = Membership::default();
        assert!(membership.begin_look());
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(!membership.begin_look());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(membership.begin_look());
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_to_a_sign_in_is_as_good_as_a_look() {
        let removed = removed();
        for answer in [None, Some(&removed)] {
            let membership = Membership::default();
            membership.observe([1; 16], answer);
            assert!(!membership.begin_look());
            tokio::time::advance(LOOK_INTERVAL).await;
            assert!(membership.begin_look());
        }
        // Without an answer, nothing is known.
        let membership = Membership::default();
        membership.observe([1; 16], Some(&CloudError::Http("offline".into())));
        assert!(membership.begin_look());
    }
}
