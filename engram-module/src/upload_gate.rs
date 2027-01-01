//! The one place that answers whether Engram may upload by itself now, and if
//! not, why. The backup schedule, the conversation writer and `session.cover`
//! ask it, and so do a scheduled upload and a conversation upload that are
//! already running. Health and the overview report the same answer.
//!
//! It isn't asked for what a person started: that goes ahead. It isn't asked
//! for leases, hand-offs and takeovers either. They are tiny, and they end or
//! protect something.

use crate::backup_app::{self, credit};
use crate::capture::scheduler::{SignalsSnapshot, NETWORK_LOOK_EVERY};
use crate::settings;
use engram_store::EngramStore;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Why Engram uploads nothing by itself now. If there are several reasons, the
/// first one in this order counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UploadHold {
    /// Connected Devices says this computer no longer belongs to the backup.
    AccountChanged,
    /// Give Connected Devices its first chance to answer before sending data.
    CheckingAccount,
    /// The person paused backups.
    Paused,
    /// The cloud refused an upload for lack of credit, and it isn't time to
    /// try again yet.
    OutOfCredit,
    /// The network is metered, and the setting that allows uploads there is off.
    MeteredNetwork,
}

impl UploadHold {
    /// The code that the overview has for the same state.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::AccountChanged => crate::enrollment::account_change::CODE,
            Self::CheckingAccount => "checking_account",
            Self::Paused => backup_app::pause::PAUSED,
            Self::OutOfCredit => credit::PAUSED,
            Self::MeteredNetwork => backup_app::METERED_CODE,
        }
    }
}

/// Everything the answer depends on. A running upload keeps its own copy.
#[derive(Clone)]
pub(crate) struct UploadGate {
    signals: Arc<SignalsSnapshot>,
    settings: Arc<settings::Current>,
    credit: credit::Tracker,
    membership: crate::enrollment::membership::Membership,
    store: Option<EngramStore>,
}

impl UploadGate {
    /// Why nothing may upload now. Looks at the network again if the latest
    /// look is too old, which can start a program and take two seconds.
    pub(crate) fn hold(&self, account: [u8; 16]) -> Option<UploadHold> {
        self.answer(account, || self.metered_now())
    }

    /// The same answer from the latest look at the network. For reports, which
    /// must not wait.
    pub(crate) fn known_hold(&self, account: [u8; 16]) -> Option<UploadHold> {
        self.answer(account, || self.metered_when_last_seen())
    }

    fn answer(&self, account: [u8; 16], metered: impl FnOnce() -> bool) -> Option<UploadHold> {
        if self.membership.account_holds_uploads(account) {
            Some(UploadHold::AccountChanged)
        } else if self.membership.waiting_at_startup() {
            Some(UploadHold::CheckingAccount)
        } else if self.paused(account) {
            Some(UploadHold::Paused)
        } else if self.credit.waiting(account, crate::session_wait_now_ms()) {
            Some(UploadHold::OutOfCredit)
        } else {
            metered().then_some(UploadHold::MeteredNetwork)
        }
    }

    /// Whether the network holds uploads now, by a look that is recent enough.
    pub(crate) fn metered_now(&self) -> bool {
        !self.metered_allowed() && self.signals.current().is_metered()
    }

    /// Whether the network held uploads at the latest look.
    pub(crate) fn metered_when_last_seen(&self) -> bool {
        !self.metered_allowed() && self.signals.metered()
    }

    fn metered_allowed(&self) -> bool {
        self.settings
            .get()
            .is_ok_and(|config| config.metered_upload_optin)
    }

    fn paused(&self, account: [u8; 16]) -> bool {
        self.store.as_ref().is_some_and(|store| {
            store
                .backup_pause(account, backup_app::now_ms())
                // Without an answer, the person may have paused.
                .map_or(true, |pause| pause.is_some())
        })
    }
}

/// When the network was seen to be metered, it may have been so since right
/// after the look before. The time that a stopped upload has to finish counts
/// from there, or it would go on for longer than a minute after the change.
pub(crate) fn metered_since() -> Instant {
    let now = Instant::now();
    now.checked_sub(NETWORK_LOOK_EVERY).unwrap_or(now)
}

/// Tells the uploads of one conversation that they have to stop. Credit is no
/// reason here: the cloud itself refuses what it doesn't take, and an upload
/// that finds out whether there is credit again must not stop itself.
pub(crate) struct UploadStop {
    gate: UploadGate,
    account: [u8; 16],
    automatic: bool,
    state: Mutex<StopState>,
}

#[derive(Default)]
struct StopState {
    asked_at: Option<Instant>,
    stop_since: Option<Instant>,
}

/// An upload asks several times a second, and a pause is read from the store.
const ASK_EVERY: Duration = Duration::from_secs(1);

impl UploadStop {
    /// Since when the uploads have been asked to stop. Once they were, that
    /// stays so for this pass, even if the reason is gone.
    pub(crate) fn since(&self) -> Option<Instant> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let asked = state.asked_at.is_some_and(|at| at.elapsed() < ASK_EVERY);
        if state.stop_since.is_none() && self.gate.membership.account_holds_uploads(self.account) {
            state.stop_since = Some(Instant::now());
        } else if self.automatic && state.stop_since.is_none() && !asked {
            state.stop_since = if self.gate.paused(self.account) {
                Some(Instant::now())
            } else {
                self.gate.metered_now().then(metered_since)
            };
            state.asked_at = Some(Instant::now());
        }
        state.stop_since
    }
}

impl crate::EngramState {
    pub(crate) fn upload_gate(&self) -> UploadGate {
        UploadGate {
            signals: Arc::clone(&self.signals),
            settings: Arc::clone(&self.settings),
            credit: self.backup_usage_cache.credit.clone(),
            membership: self.membership.clone(),
            store: self.store.clone(),
        }
    }

    pub(crate) fn upload_stop(&self, account: [u8; 16]) -> Arc<UploadStop> {
        self.upload_stop_for(account, true)
    }

    pub(crate) fn account_change_upload_stop(&self, account: [u8; 16]) -> Arc<UploadStop> {
        self.upload_stop_for(account, false)
    }

    fn upload_stop_for(&self, account: [u8; 16], automatic: bool) -> Arc<UploadStop> {
        Arc::new(UploadStop {
            gate: self.upload_gate(),
            account,
            automatic,
            state: Mutex::default(),
        })
    }

    /// Whether a conversation has records that aren't in the cloud yet, by the
    /// latest look of the conversation writer.
    pub(crate) fn conversations_wait_to_upload(&self) -> bool {
        self.health_cache
            .read()
            .is_ok_and(|health| health.session_backup.uploads_waiting)
    }

    /// Whether uploads wait for another network, by the latest look. For
    /// reports and for refusals that name the reason.
    pub(crate) fn metered_network_holds_uploads(&self) -> bool {
        self.upload_gate().metered_when_last_seen()
    }
}
