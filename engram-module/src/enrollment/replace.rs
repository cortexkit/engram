//! A computer that fell out of the backup gets a new place in it.
//!
//! It fell out if the account no longer lists it, or if its vault lost the
//! backup keys. It then joins like a new computer, or recovers with the
//! recovery key, and the new enrollment takes the place of the old one. The
//! old one has to stay unless the account's signed history proves the removal,
//! or the vault itself says that the keys are gone: the cloud's word alone
//! only offers the way back. If the account's backup was deleted and started
//! again, no history can prove that. Then it takes a person's yes on a computer
//! that is in the new one, or the recovery key that opens it, and the old backup
//! keys are kept.

use super::*;
use crate::keystore::ceremony::{Ceremonies, CeremonyGuard};
use crate::keystore::{KeystoreError, KeystoreFile, PersistedState};
use engram_core::control::{record_hash, ControlRecord, RosterState};
use engram_core::jwt::b64url_encode;
use std::sync::atomic::{AtomicBool, Ordering};

type Refusal = (String, String);

/// How long a replacement waits for the cloud to release this computer's open
/// conversations. Nobody can write to them here in that time.
const LET_GO_WITHIN: std::time::Duration = std::time::Duration::from_secs(5);

/// A backup waits here for its upload that the person didn't agree to lose.
pub(crate) const BACKUP_ADDED: &str = "backup_added";

/// Why this computer needs a new place in the backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FellOut {
    Removed,
    KeysLost {
        /// The account lists no other computer that could let this one in.
        alone: bool,
    },
    /// Another computer backs up under this one's entry.
    Copied,
}

#[derive(Default)]
pub(crate) struct Replacement {
    /// Whether the records of the enrollment that is being replaced are gone. A
    /// restart clears them again, which does no harm.
    records_cleared: AtomicBool,
    /// A replacement stopped halfway, for example because the vault was locked.
    /// So can setting an old setup aside.
    unfinished: tokio::sync::Notify,
}

impl Replacement {
    pub(super) fn wake(&self) {
        self.unfinished.notify_one();
    }
}

/// The enrollment that a new one may replace.
pub(super) struct Replaced {
    state: PersistedState,
    /// The device key, unless it is lost. The history has to show that this key
    /// was taken off the list: a computer that is on it and has its keys can't
    /// be made to start over.
    key: Option<[u8; 32]>,
    /// The old entry belongs to another computer now, and stays on the list.
    shared: bool,
}

impl Replaced {
    /// An enrollment that another computer uses as well. A person has agreed to
    /// replace it on this one.
    pub(super) fn shared(ks: &keystore::Keystore) -> Self {
        Self {
            state: ks.persisted(),
            key: None,
            shared: true,
        }
    }

    pub(super) fn is_shared(&self) -> bool {
        self.shared
    }

    /// This computer's own old entry, if the list still has it. It has to go.
    pub(super) fn leftover(&self, roster: &RosterState) -> Option<[u8; 32]> {
        self.entry(roster).filter(|_| !self.shared)
    }

    /// An enrollment that may be replaced only if the account's history shows
    /// that it was taken off the list.
    pub(super) fn if_removed(ks: &keystore::Keystore) -> Self {
        Self {
            state: ks.persisted(),
            key: Some(
                ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
                    .verifying_key()
                    .to_bytes(),
            ),
            shared: false,
        }
    }

    pub(super) fn account_id(&self) -> [u8; 16] {
        self.state.account_id
    }

    /// Check that `chain`, a verified history of the account, continues the one
    /// this computer knows. If this computer was removed, the history has to
    /// show that, too.
    pub(super) fn check(
        &self,
        chain: &[ControlRecord],
        roster: &RosterState,
    ) -> Result<(), Refusal> {
        let hashes: Vec<_> = chain.iter().map(record_hash).collect();
        let continues =
            check_persisted_root(&hashes, self.state.control_seq, self.state.control_head).is_ok()
                && roster.account_id == self.state.account_id
                && roster.keyset_id == self.state.keyset_id;
        if continues && !self.still_listed(roster) {
            return Ok(());
        }
        Err((
            key_refresh::HISTORY_MISMATCH.into(),
            "The two computers know different histories of this backup account.".into(),
        ))
    }

    /// The same for a history that comes with a proof that the person wants in: a
    /// person allowed the join on another computer, or the recovery key opens the
    /// copy that the history names. It may also be the one of a backup that started again
    /// in this account after the old one was deleted. Such a history can't
    /// continue the one known here, and it has another keyset. The backup keys
    /// here are kept in that case (see `keystore::earlier_keys`), so nothing is
    /// lost even if it is wrong. If the vault can't keep them, this refuses.
    ///
    /// The cloud alone can show any history, and a key refresh asks nobody, so
    /// they have to pass `check`.
    pub(super) fn check_answer(
        &self,
        kf: &KeystoreFile,
        chain: &[ControlRecord],
        roster: &RosterState,
    ) -> Result<(), Refusal> {
        let started_again = !self.shared
            && roster.account_id == self.state.account_id
            && roster.keyset_id != self.state.keyset_id;
        if started_again && !self.still_listed(roster) {
            return kf.check_can_keep_keys().map_err(ceremony_failure);
        }
        self.check(chain, roster)
    }

    fn still_listed(&self, roster: &RosterState) -> bool {
        self.key
            .is_some_and(|key| roster.devices.contains_key(&key) || self.entry(roster).is_some())
    }

    /// The device key under which the account still lists the old enrollment.
    fn entry(&self, roster: &RosterState) -> Option<[u8; 32]> {
        roster
            .devices
            .iter()
            .find(|(_, device)| **device == self.state.device_pseudonym)
            .map(|(key, _)| *key)
    }
}

/// Delete the staged backups and the cached session history, which only the
/// enrollment that made them can use.
pub(super) fn remove_local_copies(kf: &KeystoreFile) -> Result<(), Refusal> {
    fn failed(what: &str, error: impl std::fmt::Display) -> Refusal {
        (
            "local_cleanup_failed".into(),
            format!("removing {what}: {error}"),
        )
    }
    let staging_root = kf.data_dir().join("staging");
    if staging_root.exists() {
        std::fs::remove_dir_all(&staging_root)
            .map_err(|error| failed("staged backup data", error))?;
    }
    session::read_cache::remove_all(&session_door::read_cache_dir(&kf.data_dir()))
        .map_err(|error| failed("the session read cache", error))
}

impl EngramState {
    /// Whether to offer the way back.
    pub(crate) fn fell_out(&self) -> Option<FellOut> {
        let report = self.keystore.as_ref()?.reporting_enrollment(false).ok()??;
        self.fell_out_of(&report.state)
    }

    pub(crate) fn fell_out_of(&self, state: &PersistedState) -> Option<FellOut> {
        let kf = self.keystore.as_ref()?;
        if self.account_is_gone(state)
            || !(state.cloud_account || state.cloud_quota_bytes.is_some())
        {
            return None;
        }
        if self.membership.is_removed(state.device_pseudonym) {
            return Some(FellOut::Removed);
        }
        if kf.keys_lost() {
            return Some(FellOut::KeysLost {
                // This computer's own earlier entry can help nobody.
                alone: state.roster_devices.iter().all(|(key, device)| {
                    *device == state.device_pseudonym || Some(*key) == state.old_entry()
                }),
            });
        }
        self.stopped_as_a_copy().then_some(FellOut::Copied)
    }

    /// The enrollment here, or the state of one whose keys are gone. That is
    /// what the vault answers to this call, not an earlier observation.
    pub(super) fn installed_or_lost(
        &self,
        may_replace: bool,
    ) -> Result<(Option<keystore::Keystore>, Option<Replaced>), Refusal> {
        let Some(kf) = self.keystore.as_ref() else {
            return Ok((None, None));
        };
        match kf.load() {
            Ok(installed) => Ok((installed, None)),
            Err(KeystoreError::KeysMissing) if may_replace && kf.keys_lost() => {
                let recorded = kf.reporting_enrollment(false).map_err(ceremony_failure)?;
                let lost = recorded.map(|report| Replaced {
                    state: report.state,
                    key: None,
                    shared: false,
                });
                Ok((None, lost))
            }
            Err(error) => Err(crate::state::enrollment_load_failure(error)),
        }
    }

    /// Put `ks` in the place of the enrollment here. After an error, either the
    /// old enrollment is untouched, or the replacement is noted and
    /// `resume` finishes it. `run` is the guard that keeps other runs
    /// out, if the caller holds it.
    pub(super) fn replace_enrollment(
        &self,
        guard: &CeremonyGuard,
        ceremonies: &mut Ceremonies<'_>,
        ks: &keystore::Keystore,
        run: Option<RunGuard>,
    ) -> Result<(), Refusal> {
        let replaced = self.replace_enrollment_inner(guard, ceremonies, ks, run);
        if replaced.is_err() {
            self.replacement.wake();
        }
        replaced
    }

    fn replace_enrollment_inner(
        &self,
        guard: &CeremonyGuard,
        ceremonies: &mut Ceremonies<'_>,
        ks: &keystore::Keystore,
        run: Option<RunGuard>,
    ) -> Result<(), Refusal> {
        let (store, kf) = self.store_and_keystore()?;
        let _run = match run {
            Some(run) => run,
            None => RunGuard::acquire_over_upload(self, RunKind::Backup)?,
        };
        let setup_scope = crate::backup_enable::setup_scope(kf);
        ceremonies.hold_replacement(ks).map_err(ceremony_failure)?;
        let mut begun = Ok(());
        // The key of a shared identity still works. The lease of any other old
        // identity ends by itself: its key is refused, or it is lost.
        let releases = ks
            .replaces_shared_identity()
            .then(|| self.enrollment_checked().ok().flatten())
            .flatten()
            .and_then(|old| Some((self.cloud_worker_target(&json!({}), &old, Some(kf))?, old)))
            .filter(|(target, old)| target.ensure_worker_token(old).is_ok());
        self.with_session_clear(store, || {
            if let Some((target, old)) = &releases {
                crate::session::device_lease::let_go(
                    target,
                    old.account_id,
                    old.device_pseudonym,
                    LET_GO_WITHIN,
                );
            }
            begun = guard.begin_replacement(kf, ks, || {
                crate::restore_runtime::confirmed::reuse::forget_other_account(self, ks.account_id)
                    .map_err(|(_, detail)| std::io::Error::other(detail))?;
                crate::publication::newest_backup::forget(kf)
                    .map_err(|(_, detail)| std::io::Error::other(detail))?;
                store
                    .clear_for_replacement(setup_scope, kf.replaces_shared_identity()?)
                    .map_err(|error| std::io::Error::other(error.to_string()))?;
                self.replacement
                    .records_cleared
                    .store(true, Ordering::Release);
                Ok(())
            });
            Ok(())
        })?;
        begun.map_err(ceremony_failure)?;
        remove_local_copies(kf)?;
        let installed = guard
            .finish_replacement(kf, ceremonies)
            .map_err(ceremony_failure)?;
        self.replacement
            .records_cleared
            .store(false, Ordering::Release);
        if !installed {
            return Err(crate::state::enrollment_load_failure(
                KeystoreError::KeysMissing,
            ));
        }
        tracing::info!("this computer has a new place in the backup");
        Ok(())
    }

    /// Give this computer an entry beside the one it shares with another
    /// computer, and put it in the place of the enrollment here. The shared key
    /// signs the new entry, so the caller has asked the person at this computer
    /// first. Nothing about the shared entry changes. Repeating the call goes on
    /// where an earlier one stopped.
    ///
    /// The new entry can't upload what waits here, so that is deleted. `agreed`
    /// has the backups that the person agreed to lose, or is `None` if an older
    /// version asked and didn't note them. Refuses with `BACKUP_ADDED` if another
    /// one waits by now.
    pub(crate) fn make_own_entry(&self, agreed: Option<&[[u8; 16]]>) -> Result<(), Refusal> {
        let account = self
            .enrollment_checked()?
            .ok_or(("not_enrolled".into(), "backup is off".into()))?
            .account_id;
        let (store, _) = self.store_and_keystore()?;
        // Held until the waiting backups are gone, so none can be added after the
        // comparison. It comes before the entry is signed, because an entry that
        // the account has and this computer doesn't use would stay in the list.
        let run = RunGuard::acquire_over_upload(self, RunKind::Backup)?;
        if let Some(agreed) = agreed {
            let waiting = store.list_unpublished_generations().map_err(store_error)?;
            if waiting
                .iter()
                .any(|backup| !agreed.contains(&backup.pub_id))
            {
                return Err((
                    BACKUP_ADDED.into(),
                    "Another backup was made since you agreed. Nothing was deleted. Try again."
                        .into(),
                ));
            }
        }
        let own = Joining::Own;
        let request = self.enroll_request_for(&json!({"accountId": hex16(&account)}), own)?;
        let digest = decode_fixed_blob(&request, "requestDigest")?;
        let signed = store
            .enrollment_intent_for_request(digest)
            .map_err(store_error)?;
        let (id, challenge) = match signed {
            // The new entry may be in the history since an earlier call. Only its
            // own approval can go on from there.
            Some(intent) => (
                json!(b64url_encode(&intent.challenge_id)),
                json!(b64url_encode(&intent.challenge_blob)),
            ),
            None => {
                let blob = json!({"requestBlob": request["requestBlob"]});
                let mut challenge = self.enroll_challenge_for(&blob, own)?;
                (
                    challenge["challengeId"].take(),
                    challenge["challengeBlob"].take(),
                )
            }
        };
        let approval = json!({"challengeId": id, "confirm": true});
        let mut approved = self.enroll_approve_for(&approval, own)?;
        let mut blobs = json!({
            "challengeBlob": challenge,
            "approveBlob": approved["approveBlob"].take(),
        });
        let completed = self.enroll_complete_for(&blobs, own, Some(run));
        crate::backup_join::scrub_reply(&mut blobs);
        completed.map(|_| ())
    }

    /// What a replacement still needs once the locks for it are released.
    pub(super) fn after_replacement(&self) {
        // The daily check does the same and goes on from there.
        let _ = self.take_old_entry_off();
        // Health still names the old identity, and with it the reason why this
        // computer was out.
        self.update_last_publish_failure(None);
        self.refresh_health_cache();
        SESSION_WRITER_WAKE.notify_one();
    }

    /// Finish a replacement that a crash or a locked vault interrupted.
    /// `Ok(false)` if there is none.
    pub(crate) fn resume_replacement(&self) -> Result<bool, Refusal> {
        let guard = ceremony_lock();
        let Ok((_, kf)) = self.store_and_keystore() else {
            return Ok(false);
        };
        if !kf.replacement_pending().map_err(ceremony_failure)? {
            return Ok(false);
        }
        let _run = RunGuard::acquire(self, RunKind::Backup)?;
        self.clear_replaced_records()?;
        remove_local_copies(kf)?;
        let mut ceremonies = guard.open(kf).map_err(|error| {
            kf.vault_did_not_answer();
            ceremony_failure(error)
        })?;
        let installed = guard
            .finish_replacement(kf, &mut ceremonies)
            .map_err(ceremony_failure)?;
        self.replacement
            .records_cleared
            .store(false, Ordering::Release);
        drop(ceremonies);
        drop(guard);
        if installed {
            tracing::info!("this computer has a new place in the backup, after an interruption");
        } else {
            tracing::warn!(
                "the vault was emptied while this computer got a new place in the backup; it has \
                to start over"
            );
        }
        self.after_replacement();
        Ok(true)
    }

    /// Without the old enrollment, nothing may see its records either: a
    /// conversation would count as held for an account that isn't set up.
    pub(crate) fn clear_replaced_records(&self) -> Result<(), Refusal> {
        let (store, kf) = self.store_and_keystore()?;
        if !kf.replacement_pending().map_err(ceremony_failure)?
            || self.replacement.records_cleared.load(Ordering::Acquire)
        {
            return Ok(());
        }
        let setup_scope = crate::backup_enable::setup_scope(kf);
        let shared = kf.replaces_shared_identity().map_err(ceremony_failure)?;
        let account = kf.replacement_account().map_err(ceremony_failure)?;
        crate::restore_runtime::confirmed::reuse::forget_other_account(self, account)?;
        crate::publication::newest_backup::forget(kf)?;
        self.with_session_clear(store, || store.clear_for_replacement(setup_scope, shared))?;
        self.replacement
            .records_cleared
            .store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn store_and_keystore(
        &self,
    ) -> Result<(&engram_store::EngramStore, &KeystoreFile), Refusal> {
        self.store
            .as_ref()
            .zip(self.keystore.as_ref())
            .ok_or_else(|| ("no_storage".into(), "no managed storage".into()))
    }
}

/// Finish every replacement that was interrupted, as soon as the vault allows
/// it, and every old setup that was being set aside.
pub(crate) async fn resume(state: std::sync::Arc<EngramState>) {
    loop {
        let task = std::sync::Arc::clone(&state);
        let resumed = tokio::task::spawn_blocking(move || {
            task.finish_setting_aside()?;
            task.resume_replacement()
        })
        .await;
        match resumed {
            Ok(Ok(_)) => {
                state.replacement.unfinished.notified().await;
                continue;
            }
            Ok(Err((code, detail))) => {
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        code = %code,
                        detail = %detail,
                        "could not finish replacing this computer's old backup setup; trying \
                        again"
                    );
                }
            }
            Err(join) => {
                tracing::error!(
                    error = %join,
                    "giving this computer its new place in the backup stopped unexpectedly"
                );
                return;
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}
