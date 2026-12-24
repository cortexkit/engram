use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::{vault_failure, KeystoreError};

const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct VaultRetry {
    observation: Mutex<Observation>,
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct Observation {
    failure: Option<KeyFailure>,
    retry: Option<(Duration, Instant)>,
    /// The first and the last time in a row that the vault said it has no keys.
    missing: Option<(Instant, Instant)>,
}

/// How long the vault has to keep saying that it has no keys before they count
/// as lost. A vault that is just starting could say so by mistake.
const LOST_AFTER: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub(crate) enum KeyFailure {
    Unavailable(String),
    Conflict(String),
    Missing,
}

impl KeyFailure {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "keys_unavailable",
            Self::Conflict(_) => "keystore_vault_conflict",
            Self::Missing => "keys_missing",
        }
    }

    pub(super) fn from_error(error: &KeystoreError) -> Option<Self> {
        match error {
            KeystoreError::KeysUnavailable(detail) => Some(Self::Unavailable(detail.clone())),
            KeystoreError::VaultConflict(detail) => Some(Self::Conflict(detail.clone())),
            KeystoreError::KeysMissing => Some(Self::Missing),
            _ => None,
        }
    }

    pub(crate) fn report(&self) -> String {
        let error = match self {
            Self::Unavailable(detail) => KeystoreError::KeysUnavailable(detail.clone()),
            Self::Conflict(detail) => KeystoreError::VaultConflict(detail.clone()),
            Self::Missing => KeystoreError::KeysMissing,
        };
        let (code, detail) = vault_failure(&error).expect("a vault failure");
        format!("{code}: {detail}")
    }

    /// What to tell a person. `lost` says whether the keys count as lost, and
    /// then whether the account lists no other computer.
    pub(crate) fn sentence(&self, lost: Option<bool>) -> &'static str {
        match (self, lost) {
            (Self::Conflict(_), _) => "The vault's backup keys do not match the keystore.",
            (Self::Missing, Some(false)) => "This computer lost its backup keys.",
            (Self::Missing, Some(true)) => {
                "This computer lost its backup keys. You need your recovery key."
            }
            // A vault that says so for the first time may just be starting.
            (Self::Unavailable(_) | Self::Missing, _) => {
                "The backup keys are unavailable from the vault."
            }
        }
    }
}

impl VaultRetry {
    fn observation(&self) -> MutexGuard<'_, Observation> {
        self.observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn failure(&self) -> Option<KeyFailure> {
        self.observation().failure.clone()
    }

    /// Whether the vault, and nothing else, has said for a while that it has no
    /// keys. One other answer in between, or none, starts over.
    pub(super) fn lost(&self) -> bool {
        self.observation()
            .missing
            .is_some_and(|(first, last)| last.duration_since(first) >= LOST_AFTER)
    }

    #[cfg(test)]
    pub(super) fn backdate_missing(&self) {
        if let Some((first, _)) = self.observation().missing.as_mut() {
            *first -= LOST_AFTER;
        }
    }

    pub(super) fn cooling_down(&self) -> Option<KeystoreError> {
        let observation = self.observation();
        match (&observation.failure, observation.retry) {
            (Some(KeyFailure::Unavailable(detail)), Some((_, ready_at)))
                if Instant::now() < ready_at =>
            {
                Some(KeystoreError::KeysUnavailable(detail.clone()))
            }
            _ => None,
        }
    }

    /// Called only for an actual vault attempt, not for a refusal during the
    /// cooldown. Operator calls cannot extend the cooldown by polling.
    pub(super) fn record(&self, error: Option<&KeystoreError>) {
        let mut observation = self.observation();
        observation.failure = error.and_then(KeyFailure::from_error);
        observation.missing = matches!(observation.failure, Some(KeyFailure::Missing)).then(|| {
            let now = Instant::now();
            (observation.missing.map_or(now, |(first, _)| first), now)
        });
        observation.retry = if matches!(observation.failure, Some(KeyFailure::Unavailable(_))) {
            let delay = observation
                .retry
                .map_or(FIRST_DELAY, |(delay, _)| (delay * 2).min(MAX_DELAY));
            self.changed.notify_one();
            Some((delay, Instant::now() + delay))
        } else {
            None
        };
    }

    pub(super) fn due(&self) -> bool {
        self.observation()
            .retry
            .is_some_and(|(_, ready_at)| Instant::now() >= ready_at)
    }

    #[cfg(test)]
    pub(super) fn expire_cooldown(&self) {
        if let Some((_, ready_at)) = self.observation().retry.as_mut() {
            *ready_at = Instant::now();
        }
    }

    pub(super) async fn wait_until_due(&self) {
        loop {
            let retry = self.observation().retry;
            if let Some((_, ready_at)) = retry {
                tokio::time::sleep_until(ready_at.into()).await;
                return;
            }
            self.changed.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_count_as_lost_only_if_the_vault_keeps_saying_so() {
        let retry = VaultRetry::default();
        let missing = Some(&KeystoreError::KeysMissing);
        let locked = KeystoreError::KeysUnavailable("locked".into());
        retry.record(missing);
        assert!(!retry.lost(), "one answer may come from a starting vault");
        retry.record(missing);
        assert!(!retry.lost());
        retry.backdate_missing();
        retry.record(missing);
        assert!(retry.lost());
        for other in [None, Some(&locked)] {
            retry.record(other);
            assert!(!retry.lost());
            retry.record(missing);
            assert!(!retry.lost(), "it starts over");
            retry.backdate_missing();
        }
    }

    #[test]
    fn unavailable_attempts_back_off_until_a_terminal_result_or_success() {
        let retry = VaultRetry::default();
        let unavailable = KeystoreError::KeysUnavailable("test vault is offline".into());
        for seconds in [1, 2, 4, 8, 16, 30, 30] {
            retry.record(Some(&unavailable));
            assert_eq!(retry.observation().retry.unwrap().0.as_secs(), seconds);
            assert!(retry.cooling_down().is_some());
            retry.expire_cooldown();
            assert!(retry.due());
        }
        for terminal in [None, Some(&KeystoreError::KeysMissing)] {
            retry.record(terminal);
            assert!(retry.observation().retry.is_none());
            retry.record(Some(&unavailable));
            assert_eq!(retry.observation().retry.unwrap().0, FIRST_DELAY);
        }
    }
}
