use std::{sync::Mutex, time::Duration};

use serde::Serialize;
use tokio::{sync::broadcast, time::Instant};
use tokio_util::sync::CancellationToken;

use super::account::{FirstComputer, Offer};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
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
    Failed,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Setup {
    pub(super) state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) request_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) quota_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) confirm_by_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) first_computer: Option<FirstComputer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) offer: Option<Offer>,
}

impl Setup {
    pub(super) fn new(state: State) -> Self {
        Self {
            state,
            reason: None,
            request_key: None,
            quota_bytes: None,
            confirm_by_ms: None,
            first_computer: None,
            offer: None,
        }
    }

    pub(super) fn failure(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Self::new(State::Failed)
        }
    }

    pub(super) fn stopped(reason: &'static str) -> Self {
        Self {
            reason: Some(reason),
            ..Self::new(State::Off)
        }
    }

    pub(super) fn request(mut self, key: &str, quota: u64) -> Self {
        if self.state != State::On {
            self.request_key = Some(key.into());
            self.quota_bytes = Some(quota);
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
    recovering: bool,
}

pub(crate) struct SetupCoordinator {
    current: Mutex<Current>,
    changes: broadcast::Sender<Setup>,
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
                recovering: false,
            }),
            changes: broadcast::channel(32).0,
        }
    }
}

impl SetupCoordinator {
    pub(crate) fn snapshot(&self) -> Setup {
        self.current.lock().unwrap().setup.clone()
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
        if let (Some(key), Some(quota)) = (&current.setup.request_key, current.setup.quota_bytes) {
            setup = setup.request(key, quota);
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
        current.active = Some(token.clone());
        let mut setup = Setup::new(State::SettingUp).request(key, quota);
        setup.offer.clone_from(&current.setup.offer);
        self.broadcast(&mut current, setup);
        Ok(token)
    }

    pub(super) fn recover(&self, found: Option<(&str, u64)>) {
        let mut current = self.current.lock().unwrap();
        current.recovering = true;
        if let Some((key, quota)) = found {
            current.uploading = true;
            self.broadcast(
                &mut current,
                Setup::new(State::SettingUp).request(key, quota),
            );
        }
    }

    pub(super) fn cancel(&self, key: Option<&str>) -> Result<Setup, Setup> {
        let current = self.current.lock().unwrap();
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
        if setup.state != State::On && setup.offer.is_none() {
            setup.offer.clone_from(&current.setup.offer);
        }
        current.active = None;
        current.uploading = false;
        current.recovering = false;
        self.broadcast(&mut current, setup);
    }

    pub(super) fn start_read(&self) -> bool {
        let mut current = self.current.lock().unwrap();
        if current.active.is_some()
            || current.recovering
            || current.reading
            || current
                .read_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(300))
        {
            return false;
        }
        current.read_at = Some(Instant::now());
        current.reading = true;
        true
    }

    pub(super) fn finish_read(&self, mut setup: Setup) {
        let mut current = self.current.lock().unwrap();
        current.reading = false;
        if current.active.is_some() || current.recovering {
            return;
        }
        setup.request_key.clone_from(&current.setup.request_key);
        setup.quota_bytes = current.setup.quota_bytes;
        if setup.state == State::Off && setup.reason.is_none() && current.setup.state == State::Off
        {
            setup.reason = current.setup.reason;
        }
        self.broadcast(&mut current, setup);
    }
}
