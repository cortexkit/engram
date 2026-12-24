//! Whether the account still lists this computer, as far as the cloud says.
//!
//! The cloud answers every sign-in of this computer, so each of them is also
//! news about its place in the account. The answer is only shown to the person
//! and starts a way back. It never deletes or replaces anything here, because
//! the cloud alone is no proof that a computer was removed.

use super::ensure_worker_token_resyncing;
use crate::cloud::CloudError;
use crate::{backup_app, EngramState};
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::{sync::watch, time::Instant};

type Id = [u8; 16];

/// How often an open app may make this computer ask the cloud.
const LOOK_INTERVAL: Duration = Duration::from_secs(300);

/// Kept in memory only: the check after a start finds it out again.
#[derive(Clone, Default)]
pub(crate) struct Membership(Arc<Inner>);

#[derive(Default)]
struct Inner {
    /// The identity that the cloud last refused as not listed.
    removed: watch::Sender<Option<Id>>,
    looked_at: Mutex<Option<Instant>>,
}

impl Membership {
    /// Take note of how the cloud answered when `device` identified itself. An
    /// answer about its place is as good as a look, so a page that opens soon
    /// after doesn't ask again.
    pub(crate) fn observe(&self, device: Id, refusal: Option<&CloudError>) {
        if refusal.is_none_or(CloudError::is_device_not_enrolled_refusal) {
            *self.looked_at() = Some(Instant::now());
        }
        self.0.removed.send_if_modified(|removed| {
            let next = match refusal {
                None if *removed == Some(device) => None,
                Some(error) if error.is_device_not_enrolled_refusal() => Some(device),
                _ => return false,
            };
            std::mem::replace(removed, next) != next
        });
    }

    pub(crate) fn is_removed(&self, device: Id) -> bool {
        *self.0.removed.borrow() == Some(device)
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Option<Id>> {
        self.0.removed.subscribe()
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
        let Ok(Some(ks)) = self.enrollment_checked() else {
            return;
        };
        if ks.cloud_purged || !ks.is_cloud_enrollment() {
            return;
        }
        let Ok(Some(target)) = self.cloud_target_for_read(&Value::Null) else {
            return;
        };
        let outdated = ks.require_current_bmks().is_err();
        let _ = ensure_worker_token_resyncing(&target, &ks, self.keystore.as_ref());
        let now_outdated = self
            .enrollment_checked()
            .ok()
            .flatten()
            .is_some_and(|ks| ks.require_current_bmks().is_err());
        if outdated != now_outdated {
            self.refresh_health_cache();
            self.backup_activity.notify();
        }
    }

    /// `explain_read_refusal` for the result of an operation as a whole.
    pub(crate) fn explain_read<T>(
        &self,
        result: Result<T, (String, String)>,
    ) -> Result<T, (String, String)> {
        result.map_err(|refusal| match self.enrollment() {
            Some(ks) => self.explain_read_refusal(ks.device_pseudonym, refusal),
            None => refusal,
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
        let unavailable = from_cloud
            || matches!(
                refusal.0.as_str(),
                "objects_unavailable" | "object_corrupt" | "restore_failed" | "restore_pin_failed"
            );
        let ks = unavailable.then(|| self.enrollment()).flatten();
        if ks.as_ref().is_some_and(|ks| ks.cloud_purged) {
            backup_app::backups_deleted()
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
        }
        assert!(!changes.has_changed().unwrap());

        membership.observe([1; 16], Some(&removed()));
        assert!(membership.is_removed([1; 16]));
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        // The same identity on a computer that was set up again is another one.
        assert!(!membership.is_removed([2; 16]));
        membership.observe([2; 16], None);
        membership.observe([1; 16], Some(&CloudError::Http("offline".into())));
        assert!(membership.is_removed([1; 16]));
        assert!(!changes.has_changed().unwrap());

        membership.observe([1; 16], None);
        assert!(!membership.is_removed([1; 16]));
        assert!(changes.has_changed().unwrap());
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
