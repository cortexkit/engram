use std::{num::NonZeroU64, sync::Mutex, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{sync::broadcast, time::Instant};
use tokio_util::sync::CancellationToken;

use super::account::{FirstComputer, Offer};
use crate::backup_app::now_ms;

/// How long the account service goes on saying that an account has a backup
/// after the cloud last reported one. A purge ends the reports.
const LAST_REPORT_COUNTS_MS: u64 = 3 * 60 * 60 * 1_000;

/// The purge of the account's backup that this computer completed. It is kept
/// in memory only: it matters for a few hours, and without it the person sees
/// the account service's own answer.
struct OwnPurge {
    account: [u8; 16],
    reported_until_ms: u64,
    cleanup_until_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
    Off,
    NeedsCredit,
    NeedsAccount,
    NeedsRecoveryKey,
    WaitingForPerson,
    SettingUp,
    On,
    NeedsApproval,
    /// The account no longer lists this computer.
    Removed,
    /// The vault lost this computer's backup keys.
    KeysLost,
    /// Another computer uses this one's entry in the account.
    Copied,
    Failed,
}

impl State {
    /// This computer was in the backup and can get back in.
    pub(super) fn is_way_back(self) -> bool {
        matches!(self, Self::Removed | Self::KeysLost | Self::Copied)
    }

    /// Another computer can let this one in.
    pub(super) fn needs_other_computer(self) -> bool {
        matches!(self, Self::NeedsApproval | Self::Removed | Self::KeysLost)
    }
}

/// Backups that still wait on this computer for their upload. Getting back into
/// the backup replaces them with a new one.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WaitingBackups {
    pub(super) count: usize,
    /// When the newest of them was made.
    pub(super) newest_at_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Setup {
    pub(super) state: State,
    /// Off, but it isn't known yet whether the account has a backup already.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) checking: bool,
    /// The keys are lost, and the account lists no other computer. Only the
    /// recovery key helps.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) alone: bool,
    /// The open question can only be answered on this computer, not on another
    /// one or on a phone.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(super) only_here: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) request_key: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) quota_bytes: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) confirm_by_ms: Option<NonZeroU64>,
    /// When this computer goes on by itself, because the other one doesn't take
    /// a request before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) retry_at_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cleanup_until_ms: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) first_computer: Option<Box<FirstComputer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) offer: Option<Box<Offer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) computers: Option<Box<[super::join::Computer]>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) waiting_for: Option<Box<super::join::WaitingFor>>,
    /// Only beside a way back into the backup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) waiting_backups: Option<Box<WaitingBackups>>,
}

impl Setup {
    pub(crate) fn overview_cause(&self) -> Option<cortexkit_causes::Cause> {
        use engram_module::causes::{self, Observations};

        // Setup also has legacy proxy and clock reasons derived from diagnostic
        // text. Only these setup classifications establish a registered cause.
        let code = match self.reason {
            Some(code @ ("update_required" | "cloud_unavailable")) => code,
            _ => return None,
        };
        causes::entry(Some(code), None, Observations::default(), None)
    }

    pub(super) fn new(state: State) -> Self {
        Self {
            state,
            checking: false,
            alone: false,
            only_here: false,
            reason: None,
            request_key: None,
            quota_bytes: None,
            confirm_by_ms: None,
            retry_at_ms: None,
            cleanup_until_ms: None,
            first_computer: None,
            offer: None,
            computers: None,
            waiting_for: None,
            waiting_backups: None,
        }
    }

    pub(super) fn failure(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Self::new(State::Failed)
        }
    }

    /// The account's previous backup was deleted, but the cloud still removes
    /// it. Backup can be turned on again after `until_ms`.
    pub(super) fn old_backup_cleanup(until_ms: Option<u64>) -> Self {
        Self {
            cleanup_until_ms: until_ms.and_then(NonZeroU64::new),
            ..Self::failure("old_backup_cleanup")
        }
    }

    pub(super) fn stopped(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Self::new(State::Off)
        }
    }

    pub(crate) fn without_check(mut self) -> Self {
        self.checking = false;
        self
    }

    pub(super) fn request(mut self, key: &str, quota: u64) -> Self {
        if self.state != State::On {
            self.request_key = Some(key.into());
            self.quota_bytes = NonZeroU64::new(quota);
        }
        self
    }
}

struct Current {
    setup: Setup,
    active: Option<CancellationToken>,
    uploading: bool,
    read_at: Option<Instant>,
    reading: bool,
    read_id: u64,
    read_account: Option<[u8; 16]>,
    invitation: Option<(Invitation, Instant)>,
    recovering: bool,
    blocked: bool,
    attempt_result: bool,
    joining: bool,
    join_read_at: Option<Instant>,
    join_reading: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Invitation {
    Invited,
    NotInvited,
    Inapplicable,
}

impl Current {
    fn read_interval(&self) -> Duration {
        Duration::from_secs(if self.setup.state == State::Off {
            300
        } else {
            15
        })
    }

    fn forget_invitation(&mut self) {
        self.reading = false;
        self.read_account = None;
        self.invitation = None;
    }
}

pub(crate) struct SetupCoordinator {
    current: Mutex<Current>,
    changes: broadcast::Sender<Setup>,
    pub(super) admission: tokio::sync::Mutex<()>,
    pub(super) tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    pub(super) join_wake: tokio::sync::Notify,
    own_purge: Mutex<Option<OwnPurge>>,
}

impl Default for SetupCoordinator {
    fn default() -> Self {
        Self {
            current: Mutex::new(Current {
                setup: Setup::new(State::Off),
                active: None,
                uploading: false,
                read_at: None,
                reading: false,
                read_id: 0,
                read_account: None,
                invitation: None,
                recovering: false,
                blocked: false,
                attempt_result: false,
                joining: false,
                join_read_at: None,
                join_reading: false,
            }),
            changes: broadcast::channel(32).0,
            admission: Default::default(),
            tasks: Default::default(),
            join_wake: Default::default(),
            own_purge: Default::default(),
        }
    }
}

impl SetupCoordinator {
    /// Record that this computer deleted the account's backup.
    pub(crate) fn purged(&self, account: [u8; 16], cleanup_until_ms: Option<u64>) {
        *self.own_purge.lock().unwrap() = Some(OwnPurge {
            account,
            reported_until_ms: now_ms().saturating_add(LAST_REPORT_COUNTS_MS),
            cleanup_until_ms,
        });
    }

    /// What it means that the account service says the account has a backup, if
    /// it can only mean the one this computer has just deleted.
    pub(super) fn purged_backup(&self, account: [u8; 16]) -> Option<Setup> {
        let purge = self.own_purge.lock().unwrap();
        let purge = purge.as_ref()?;
        (purge.account == account && now_ms() < purge.reported_until_ms).then(|| {
            // Until both have passed, one of the two services still refuses.
            Setup::old_backup_cleanup(Some(
                purge
                    .reported_until_ms
                    .max(purge.cleanup_until_ms.unwrap_or(0)),
            ))
        })
    }

    pub(super) fn track(&self, task: tokio::task::AbortHandle) {
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|task| !task.is_finished());
        tasks.push(task);
    }

    pub(crate) fn busy(&self) -> bool {
        let current = self.current.lock().unwrap();
        current.recovering || current.active.is_some() || current.blocked
    }

    pub(crate) fn joining(&self) -> bool {
        self.current.lock().unwrap().joining
    }

    pub(super) fn begin_join(
        &self,
        key: &str,
        recovering: bool,
    ) -> Result<CancellationToken, Setup> {
        let mut current = self.current.lock().unwrap();
        if current.active.is_some() || current.blocked || (current.recovering && !recovering) {
            return Err(current.setup.clone());
        }
        current.recovering = false;
        current.joining = true;
        current.attempt_result = false;
        current.forget_invitation();
        let token = CancellationToken::new();
        current.active = Some(token.clone());
        let mut setup = Setup::new(State::SettingUp);
        setup.request_key = Some(key.into());
        setup
            .first_computer
            .clone_from(&current.setup.first_computer);
        self.broadcast(&mut current, setup);
        Ok(token)
    }

    /// A question to the person at this computer is open. The daemon ends it
    /// after a while, but doesn't say when, so there is no deadline to show.
    pub(super) fn begin_question(&self, key: &str) -> Result<CancellationToken, Setup> {
        let token = self.begin_join(key, false)?;
        self.transition(Setup {
            only_here: true,
            ..Setup::new(State::WaitingForPerson)
        });
        Ok(token)
    }

    /// Withdraw that question. `None` if none is open. The call that asked ends
    /// the attempt.
    pub(super) fn cancel_question(&self, key: Option<&str>) -> Option<Setup> {
        let current = self.current.lock().unwrap();
        if !current.setup.only_here {
            return None;
        }
        if key.is_some() && key != current.setup.request_key.as_deref() {
            return Some(current.setup.clone());
        }
        if let Some(token) = &current.active {
            token.cancel();
        }
        Some(Setup {
            reason: Some("cancelled"),
            request_key: current.setup.request_key.clone(),
            ..Setup::new(State::Copied)
        })
    }

    pub(super) fn join_installing(&self) -> bool {
        let current = self.current.lock().unwrap();
        current.joining && current.uploading
    }

    pub(super) fn start_computers_read(&self) -> bool {
        let mut current = self.current.lock().unwrap();
        if !current.setup.state.needs_other_computer()
            || current.join_reading
            || current
                .join_read_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(30))
        {
            return false;
        }
        current.join_reading = true;
        current.join_read_at = Some(Instant::now());
        true
    }

    pub(super) fn finish_computers_read(&self, computers: Option<Vec<super::join::Computer>>) {
        let mut current = self.current.lock().unwrap();
        current.join_reading = false;
        let computers = computers.filter(|_| current.setup.state.needs_other_computer());
        if let Some(computers) = computers {
            let mut setup = current.setup.clone();
            setup.computers = Some(computers.into_boxed_slice());
            self.broadcast(&mut current, setup);
        }
    }

    pub(super) fn blocked(&self) -> bool {
        self.current.lock().unwrap().blocked
    }

    pub(super) fn block(&self) {
        let mut current = self.current.lock().unwrap();
        current.forget_invitation();
        current.active = None;
        current.uploading = false;
        current.recovering = false;
        current.joining = false;
        current.blocked = true;
        self.broadcast(&mut current, Setup::failure("internal"));
    }
    pub(crate) fn snapshot(&self) -> Setup {
        self.current.lock().unwrap().setup.clone()
    }

    pub(crate) fn off_snapshot(&self) -> Setup {
        let setup = self.snapshot();
        // A later unenroll must not leave the setup page saying backup is on, or
        // offering a way back into it.
        if setup.state == State::On || setup.state.is_way_back() {
            Setup::new(State::Off)
        } else {
            setup
        }
    }

    /// Show whether an enrolled computer needs a way back into the backup, and
    /// which backups wait here. The computers that can help and the end of the last
    /// attempt stay.
    pub(super) fn show_way_back(&self, way_back: Option<Setup>, confirmed_active: bool) {
        let mut current = self.current.lock().unwrap();
        if current.active.is_some() || current.recovering || current.blocked {
            return;
        }
        match way_back {
            Some(setup)
                if setup.state != current.setup.state || setup.alone != current.setup.alone =>
            {
                current.attempt_result = false;
                self.broadcast(&mut current, setup);
            }
            Some(Setup {
                waiting_backups, ..
            }) => {
                let setup = Setup {
                    waiting_backups,
                    ..current.setup.clone()
                };
                self.broadcast(&mut current, setup);
            }
            // A resumed attempt can return to Removed before the first sign-in.
            // Not having heard from the cloud does not undo that attempt's result.
            None if current.setup.state.is_way_back()
                && (current.setup.state != State::Removed
                    || !current.attempt_result
                    || confirmed_active) =>
            {
                current.attempt_result = false;
                self.broadcast(&mut current, Setup::new(State::On));
            }
            _ => {}
        }
    }

    /// The setup that this page knew counts no longer, because its account is
    /// gone. Now it's the page of a computer without one.
    pub(super) fn leave_enrollment(&self) {
        let mut current = self.current.lock().unwrap();
        if current.active.is_none()
            && !current.recovering
            && !current.blocked
            && (current.setup.state == State::On || current.setup.state.is_way_back())
        {
            let setup = Setup {
                checking: true,
                ..Setup::new(State::Off)
            };
            current.read_at = None;
            current.forget_invitation();
            self.broadcast(&mut current, setup);
        }
    }

    /// An answer for the account this computer just left cannot tell the page
    /// which setup is available now.
    pub(crate) fn check_new_account(&self) {
        let mut current = self.current.lock().unwrap();
        if current.active.is_some() || current.recovering || current.blocked {
            return;
        }
        current.read_at = None;
        current.forget_invitation();
        current.join_read_at = None;
        current.attempt_result = false;
        self.broadcast(
            &mut current,
            Setup {
                checking: true,
                ..Setup::new(State::Off)
            },
        );
    }

    pub(crate) fn offers_way_back(&self) -> bool {
        self.current.lock().unwrap().setup.state.is_way_back()
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Setup> {
        self.changes.subscribe()
    }

    fn broadcast(&self, current: &mut Current, setup: Setup) {
        if current.setup != setup {
            current.setup = setup.clone();
            let _ = self.changes.send(setup);
        }
    }

    pub(super) fn transition(&self, mut setup: Setup) {
        let mut current = self.current.lock().unwrap();
        if current
            .active
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return;
        }
        if let (Some(key), Some(quota)) = (&current.setup.request_key, current.setup.quota_bytes) {
            setup = setup.request(key, quota.get());
        } else if current.joining && setup.state != State::On {
            setup.request_key.clone_from(&current.setup.request_key);
            setup
                .first_computer
                .clone_from(&current.setup.first_computer);
        }
        if setup.state != State::On && setup.offer.is_none() {
            setup.offer.clone_from(&current.setup.offer);
        }
        self.broadcast(&mut current, setup);
    }

    pub(super) fn begin(&self, key: &str, quota: u64) -> Result<CancellationToken, Setup> {
        let mut current = self.current.lock().unwrap();
        if current.recovering || current.active.is_some() {
            return Err(current.setup.clone());
        }
        let token = CancellationToken::new();
        current.attempt_result = false;
        current.forget_invitation();
        current.active = Some(token.clone());
        let mut setup = Setup::new(State::SettingUp).request(key, quota);
        setup.offer.clone_from(&current.setup.offer);
        self.broadcast(&mut current, setup);
        Ok(token)
    }

    pub(super) fn recover(&self, found: Option<(&str, u64)>) {
        let mut current = self.current.lock().unwrap();
        current.forget_invitation();
        current.recovering = true;
        if let Some((key, quota)) = found {
            current.uploading = true;
            self.broadcast(
                &mut current,
                Setup::new(State::SettingUp).request(key, quota),
            );
        } else {
            self.check_first(&mut current);
        }
    }

    /// Until the first answer about the account, "off" alone would invite the
    /// person to turn on a backup that the account may have already.
    fn check_first(&self, current: &mut Current) {
        if current.read_at.is_none() && current.setup == Setup::new(State::Off) {
            let checking = Setup {
                checking: true,
                ..Setup::new(State::Off)
            };
            self.broadcast(current, checking);
        }
    }

    pub(super) fn cancel(&self, key: Option<&str>) -> Result<Setup, Setup> {
        let mut current = self.current.lock().unwrap();
        if key.is_some() && key != current.setup.request_key.as_deref() {
            return Ok(current.setup.clone());
        }
        if current.uploading {
            return Err(current.setup.clone());
        }
        if let Some(token) = current.active.as_ref() {
            token.cancel();
            let mut setup = Setup::stopped("cancelled");
            setup.request_key.clone_from(&current.setup.request_key);
            setup.quota_bytes = current.setup.quota_bytes;
            setup.offer.clone_from(&current.setup.offer);
            self.broadcast(&mut current, setup.clone());
            return Ok(setup);
        }
        Ok(current.setup.clone())
    }

    pub(super) fn mark_uploading(&self) -> bool {
        let mut current = self.current.lock().unwrap();
        if current
            .active
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return false;
        }
        current.uploading = true;
        true
    }

    pub(super) fn finished(&self, mut setup: Setup) {
        let mut current = self.current.lock().unwrap();
        current.attempt_result = setup.request_key.is_some() && setup.reason.is_some();
        if setup.state != State::On && setup.offer.is_none() {
            setup.offer.clone_from(&current.setup.offer);
        }
        if let Some(token) = current.active.take().filter(|_| current.joining) {
            token.cancel();
        }
        current.uploading = false;
        current.recovering = false;
        current.joining = false;
        // The end of an attempt doesn't say which computers can help with the
        // next one.
        current.join_read_at = None;
        self.broadcast(&mut current, setup);
    }

    pub(super) fn start_read(&self) -> Option<u64> {
        let mut current = self.current.lock().unwrap();
        if current.active.is_some()
            || current.recovering
            || current.blocked
            || current.reading
            || current
                .read_at
                .is_some_and(|at| at.elapsed() < current.read_interval())
        {
            return None;
        }
        self.check_first(&mut current);
        current.read_at = Some(Instant::now());
        current.forget_invitation();
        current.reading = true;
        current.read_id += 1;
        Some(current.read_id)
    }

    pub(super) fn scope_read(&self, read_id: u64, account: [u8; 16]) {
        let mut current = self.current.lock().unwrap();
        if current.reading && current.read_id == read_id {
            current.read_account = Some(account);
        }
    }

    pub(super) fn forget_invitation(&self) {
        self.current.lock().unwrap().forget_invitation();
    }

    pub(super) fn invitation(&self) -> Option<&'static str> {
        let current = self.current.lock().unwrap();
        let fresh = current
            .invitation
            .filter(|&(_, until)| Instant::now() < until)
            .map(|(invitation, _)| invitation);
        match fresh {
            Some(Invitation::Invited) => Some("invited"),
            Some(Invitation::NotInvited) => Some("not_invited"),
            Some(Invitation::Inapplicable) => None,
            None => Some("unknown"),
        }
    }

    pub(super) fn finish_read(
        &self,
        read_id: u64,
        setup: Setup,
        invitation: Option<([u8; 16], Invitation)>,
    ) {
        let mut current = self.current.lock().unwrap();
        if !current.reading || current.read_id != read_id {
            return;
        }
        current.reading = false;
        if current.active.is_some() || current.recovering || current.blocked {
            return;
        }
        self.apply_read(&mut current, setup);
        // A later setup transition must not extend an old GET's lifetime.
        current.invitation = invitation.and_then(|(account, invitation)| {
            if Some(account) != current.read_account {
                return None;
            }
            current
                .read_at
                .map(|at| (invitation, at + current.read_interval()))
        });
    }

    #[cfg(test)]
    pub(super) fn finish_read_sample(&self, setup: Setup) {
        let mut current = self.current.lock().unwrap();
        current.forget_invitation();
        self.apply_read(&mut current, setup);
    }

    fn apply_read(&self, current: &mut Current, mut setup: Setup) {
        if current.attempt_result
            && (matches!(setup.state, State::Off | State::Failed)
                || current.setup.state == State::NeedsApproval)
        {
            // A fresh offer is useful, but a quiet recheck is not a new
            // attempt and must not hide why the last one ended.
            let offer = setup.offer;
            setup = current.setup.clone();
            setup.offer = offer;
        } else {
            current.attempt_result = false;
            setup.request_key.clone_from(&current.setup.request_key);
            setup.quota_bytes = current.setup.quota_bytes;
        }
        if setup.state == State::NeedsApproval && current.setup.computers.is_some() {
            setup.computers.clone_from(&current.setup.computers);
        }
        self.broadcast(current, setup);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_read_keeps_an_attempt_failure_but_can_replace_its_own_or_find_a_prerequisite() {
        let state = SetupCoordinator::default();
        state.finish_read_sample(Setup::failure("update_required"));
        state.finish_read_sample(Setup::new(State::Off));
        assert!(state.snapshot().state == State::Off);
        for terminal in [
            Setup::failure("cloud_unavailable"),
            Setup::stopped("declined"),
        ] {
            assert!(state.begin("first", 1_000_000_000).is_ok());
            state.finished(terminal.clone().request("first", 1_000_000_000));
            state.finish_read_sample(Setup {
                offer: Some(Box::new(super::super::account::recorded_offer())),
                ..Setup::new(State::Off)
            });
            assert!(state.snapshot().state == terminal.state);
            assert_eq!(state.snapshot().reason, terminal.reason);
            assert!(state.snapshot().offer.is_some());
            state.finish_read_sample(Setup::new(State::NeedsCredit));
            assert!(state.snapshot().state == State::NeedsCredit);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn off_says_that_it_is_unchecked_until_the_first_answer() {
        let coordinator = SetupCoordinator::default();
        coordinator.recover(None);
        assert!(coordinator.snapshot().checking);
        // Startup found no unfinished setup, and nothing has asked yet.
        coordinator.finished(coordinator.off_snapshot());
        assert!(coordinator.snapshot().checking);
        let read = coordinator.start_read().unwrap();
        assert!(coordinator.snapshot().checking);
        let mut updates = coordinator.subscribe();
        coordinator.finish_read(read, Setup::new(State::Off), None);
        assert!(!updates.try_recv().unwrap().checking);
        // A later look must not take the offer away again.
        tokio::time::advance(Duration::from_secs(300)).await;
        assert!(coordinator.start_read().is_some());
        assert!(!coordinator.snapshot().checking);
    }

    #[tokio::test(start_paused = true)]
    async fn the_computers_that_can_help_are_read_at_once_after_an_attempt() {
        let coordinator = SetupCoordinator::default();
        coordinator.transition(Setup::new(State::NeedsApproval));
        assert!(coordinator.start_computers_read());
        coordinator.finish_computers_read(Some(Vec::new()));
        assert!(!coordinator.start_computers_read(), "it has just looked");
        assert!(coordinator.begin_join("key", false).is_ok());
        coordinator.finished(Setup {
            reason: Some("declined"),
            ..Setup::new(State::NeedsApproval)
        });
        assert!(coordinator.snapshot().computers.is_none());
        assert!(coordinator.start_computers_read());
    }

    #[test]
    fn a_different_way_back_replaces_the_previous_attempt_result() {
        let coordinator = SetupCoordinator::default();
        assert!(coordinator.begin_join("key", true).is_ok());
        coordinator.finished(Setup {
            request_key: Some("key".into()),
            reason: Some("cancelled"),
            ..Setup::new(State::Removed)
        });
        coordinator.show_way_back(Some(Setup::new(State::Copied)), false);
        let shown = coordinator.snapshot();
        assert!(shown.state == State::Copied);
        assert!(shown.reason.is_none());
        assert!(shown.request_key.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_setup_whose_account_is_gone_becomes_one_that_is_off_and_unchecked() {
        for before in [State::On, State::Removed] {
            let coordinator = SetupCoordinator::default();
            coordinator.finished(Setup::new(State::Off));
            let read = coordinator.start_read().unwrap();
            coordinator.finish_read(read, Setup::new(before), None);
            coordinator.leave_enrollment();
            let shown = coordinator.snapshot();
            assert!(shown.state == State::Off && shown.checking);
            let read = coordinator.start_read().expect("it is asked about at once");
            coordinator.finish_read(read, Setup::new(State::NeedsApproval), None);
            coordinator.leave_enrollment();
            assert!(coordinator.snapshot().state == State::NeedsApproval);
        }
        // An attempt that is running decides itself.
        let coordinator = SetupCoordinator::default();
        coordinator.finished(Setup::new(State::On));
        assert!(coordinator.begin("key", 1_000_000_000).is_ok());
        coordinator.leave_enrollment();
        assert!(coordinator.snapshot().state == State::SettingUp);
    }

    #[tokio::test(start_paused = true)]
    async fn a_needs_recovery_key_overview_rechecks_when_the_vault_gets_a_key() {
        let coordinator = SetupCoordinator::default();
        let read = coordinator.start_read().unwrap();
        let mut updates = coordinator.subscribe();
        coordinator.finish_read(read, Setup::new(State::NeedsRecoveryKey), None);
        assert!(updates.try_recv().unwrap().state == State::NeedsRecoveryKey);
        tokio::time::advance(Duration::from_secs(14)).await;
        assert!(coordinator.start_read().is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        let read = coordinator.start_read().unwrap();
        coordinator.finish_read(read, Setup::new(State::Off), None);
        assert!(updates.try_recv().unwrap().state == State::Off);
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(coordinator.start_read().is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(coordinator.start_read().is_some());
    }
}
