use super::replace::Replaced;
use super::rotation::{recovery_generation, RecoveryRekeyMode};
use crate::keystore::erasure::erasure_failure;
use crate::keystore::{ceremony::lock as ceremony_lock, ceremony_failure};
use crate::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use engram_core::account::{
    recover_account, recover_account_with_nonce, RecoverError, RecoveryInput,
};
use engram_core::control::{self, ControlRecord, RecordBody, RosterState};
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) mod recovery_interrupt;

/// `backup.status.roster`: how many devices are enrolled on the account, read
/// from the roster the keystore saved from the last verified control chain this
/// device read. It makes no cloud call, so it can lag a change another device
/// made since; `controlSeq` names the chain position it describes.
///
/// `onlyDevice` is true when this device is the sole enrolled one. After a
/// total-loss recovery it stays false until every lost device is revoked,
/// which is the signal an app uses to keep prompting for that.
pub(crate) fn roster_status(ks: &keystore::PersistedState) -> serde_json::Value {
    let pseudonyms: std::collections::BTreeSet<[u8; 16]> = ks
        .roster_devices
        .iter()
        .map(|(_, pseudonym)| *pseudonym)
        .collect();
    json!({
        "enrolledDevices": pseudonyms.len(),
        "onlyDevice": pseudonyms.len() == 1 && pseudonyms.contains(&ks.device_pseudonym),
        "controlSeq": ks.control_seq,
    })
}

/// The plain-language warning that accompanies [`other_enrolled_devices`] in a
/// recovery reply. It is part of the reply contract, so an app can show it
/// verbatim next to the device list.
pub(crate) const OTHER_DEVICES_NOTICE: &str = "these devices are still enrolled on the account and can still back up, restore and change it until they are revoked with engram.revoke; revoke every device you no longer control";

/// Every device OTHER than `own_pseudonym` that the verified chain still
/// authorises, for replies to total-loss recovery and legacy confirmation.
///
/// Recovery adds the recovering machine and leaves every earlier device
/// enrolled. Which of those were destroyed and which were stolen is the user's
/// call, so nothing is revoked automatically; the reply lists them so a desktop
/// or phone app can ask. The wire shape is a stable contract, one object per
/// device, sorted by pseudonym:
///
/// - `devicePseudonym`: 32 hex chars, the value `engram.revoke` takes.
/// - `addedSeq`: the control-chain sequence of the record that enrolled the
///   pseudonym (GENESIS, ROSTER_ADD or RECOVERY_RESET), or null if the chain
///   has no such record.
/// - `addedAtMicros`: that record's signed timestamp, in microseconds since the
///   Unix epoch, or null alongside a null `addedSeq`.
/// - `addedBy`: `"genesis"`, `"roster_add"` or `"recovery_reset"`, or null.
///
/// A device whose key was replaced by ROSTER_REKEY keeps its original
/// enrolment record: the rekey changes its key, not when it joined.
pub(crate) fn other_enrolled_devices(
    chain: &[engram_core::control::ControlRecord],
    roster: &engram_core::control::RosterState,
    own_pseudonym: &[u8; 16],
) -> serde_json::Value {
    let pseudonyms: std::collections::BTreeSet<[u8; 16]> = roster
        .devices
        .values()
        .filter(|pseudonym| *pseudonym != own_pseudonym)
        .copied()
        .collect();
    let devices = pseudonyms
        .iter()
        .map(|pseudonym| {
            let added = chain.iter().find_map(|record| {
                use engram_core::control::RecordBody;
                match &record.body {
                    RecordBody::Genesis {
                        device_pseudonym,
                        ts,
                        ..
                    } if device_pseudonym == pseudonym => Some((record.seq, *ts, "genesis")),
                    RecordBody::RosterAdd {
                        device_pseudonym,
                        ts,
                        ..
                    } if device_pseudonym == pseudonym => Some((record.seq, *ts, "roster_add")),
                    RecordBody::RecoveryReset {
                        device_pseudonym,
                        ts,
                        ..
                    } if device_pseudonym == pseudonym => Some((record.seq, *ts, "recovery_reset")),
                    _ => None,
                }
            });
            json!({
                "devicePseudonym": hex16(pseudonym),
                "addedSeq": added.map(|(seq, _, _)| seq),
                "addedAtMicros": added.map(|(_, ts, _)| ts),
                "addedBy": added.map(|(_, _, kind)| kind),
            })
        })
        .collect::<Vec<_>>();
    json!(devices)
}

/// Delay before re-sending `DELETE /purge` after the cloud reports the purge
/// incomplete for the `incomplete_slices`-th time in a row. An incomplete
/// answer does not always mean another page of objects is ready: the account
/// may be waiting for the billing service to acknowledge its final usage, so
/// re-sending at once only spins. Doubles from 250 ms, capped at 5 s.
pub(crate) fn purge_slice_backoff(incomplete_slices: u32) -> std::time::Duration {
    std::time::Duration::from_millis((250u64 << incomplete_slices.min(5)).min(5000))
}

/// What the cloud's account lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountListing {
    /// The account doesn't exist, or it lists no computer at all.
    Nobody,
    /// It lists other computers, but not this one.
    OnlyOthers,
    ThisDevice,
}

/// Is this device's enrollment gone from the cloud?
///
/// Not "does the account exist": a purged account and a never-used one are
/// indistinguishable, because purge deletes the rows rather than marking them.
/// The answerable question is whether the cloud still lists THIS device, and
/// the local keystore supplies the subject. `/state` is also the only account
/// read an account JWT may make -- `/chain` and `/roster` require a device
/// token, which an account with an empty roster cannot mint, so a 404 there is
/// unobservable by construction.
///
/// Fails closed in every direction that matters: a transport failure returns
/// Err rather than "absent", and so does a 404 that isn't the account's own
/// answer, for example for a route that the cloud doesn't know. A response with NO roster field returns Err,
/// rather than reading a missing field as an empty roster. The caller deletes
/// the only copy of a device key on the strength of this answer.
fn account_listing(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
    device_pseudonym: [u8; 16],
) -> Result<AccountListing, cloud::CloudError> {
    match target.get_state(&account_id) {
        Ok(state) => {
            let roster = state.get("roster").and_then(|value| value.as_array()).ok_or(
                cloud::CloudError::Http(
                    "account state has no roster field; refusing to read an absent field as an empty roster".into(),
                ),
            )?;
            let mine = hex16(&device_pseudonym);
            Ok(if roster.is_empty() {
                AccountListing::Nobody
            } else if roster
                .iter()
                .any(|device| device.as_str() == Some(mine.as_str()))
            {
                AccountListing::ThisDevice
            } else {
                AccountListing::OnlyOthers
            })
        }
        Err(error) if error.is_account_gone_refusal() => Ok(AccountListing::Nobody),
        Err(error) => Err(error),
    }
}

pub(crate) fn complete_local_purge(
    state: &EngramState,
    keystore: &keystore::KeystoreFile,
    store: &engram_store::EngramStore,
    account_id: [u8; 16],
    result: serde_json::Value,
) -> Result<serde_json::Value, (String, String)> {
    keystore
        .mark_cloud_purged()
        .map_err(crate::keystore::ceremony_failure)?;
    crate::restore_runtime::confirmed::reuse::forget(state, None)?;
    state.with_session_clear(store, || store.complete_pending_purge(account_id))?;
    // The cached session objects are ciphertext of the account the purge just
    // deleted. They go after the purge is recorded, so a failure here leaves a
    // finished purge plus files nothing refers to; re-running engram.purge
    // finds the account absent, records the purge again and retries this.
    session::read_cache::remove_all(&session_door::read_cache_dir(&keystore.data_dir())).map_err(
        |error| {
            (
                "local_cleanup_failed".into(),
                format!(
                    "the cloud purge is recorded, but removing the session read cache failed: \
                     {error}; re-run engram.purge or engram.unenroll to finish"
                ),
            )
        },
    )?;
    let cleanup_until_ms = result["cleanupUntilMs"].as_u64();
    state.backup_setup.purged(account_id, cleanup_until_ms);
    let cleanup = cloud::purge_cleanup_message(cleanup_until_ms);
    Ok(
        json!({ "purged": true, "complete": true, "status": "purged", "detail": "the backup account and its backups were deleted from the cloud; the data of uploaded backups is gone from this computer, too, and nothing is backed up here until backup is turned on again", "cloudCleanup": cleanup, "job": result }),
    )
}

pub(crate) fn fresh_pseudonym(
    devices: &std::collections::BTreeMap<[u8; 32], [u8; 16]>,
) -> [u8; 16] {
    loop {
        let mut candidate = [0u8; 16];
        // Called mid-ceremony after the ceremony's own draws succeeded; a
        // failure here is answered as an internal_error by the dispatcher.
        getrandom::getrandom(&mut candidate).expect("OS CSPRNG");
        if !devices.values().any(|value| value == &candidate) {
            return candidate;
        }
    }
}

pub(crate) fn retention_policy_params(
    params: &serde_json::Value,
) -> Result<(u64, Option<u32>), (String, String)> {
    let keep_generations = params["keepGenerations"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or((
            "invalid_request".into(),
            "keepGenerations must be an integer >= 1".into(),
        ))?;
    let keep_days = match params.get("keepDays") {
        None => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or((
                    "invalid_request".into(),
                    "keepDays must be an integer in the range 1..=4294967295".into(),
                ))?,
        ),
    };
    Ok((keep_generations, keep_days))
}

fn unenrolled_reply(account_id: &[u8; 16]) -> serde_json::Value {
    json!({
        "unenrolled": true,
        "account": hex16(account_id),
        "stagedDataRemoved": true,
        "detail": "deleted this computer's local enrollment, staged backup data, session read cache, and account-bound Engram state",
    })
}

impl EngramState {
    pub(crate) fn retention_set(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::GarbageCollection)?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let (keep_generations, keep_days) = retention_policy_params(params)?;
        let target = self.cloud_target(params).ok_or((
            "cloud_unconfigured".into(),
            "setting retention policy requires a cloud enrollment and address".into(),
        ))?;
        // The act is device-signed and sent under this device's worker token,
        // so no account JWT is needed.
        signed_op_fresh(self, &target, kf, |target, current| {
            target.retention_set(
                current.account_id,
                current.device_seed,
                keep_generations,
                keep_days,
            )
        })
    }

    pub(crate) fn purge(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        const REQUIRED: &str = "delete my cloud backups permanently";
        if params["confirmPhrase"].as_str() != Some(REQUIRED) {
            return Err((
                "confirmation_required".into(),
                format!("confirmPhrase must exactly equal {REQUIRED:?}"),
            ));
        }
        // Held for the whole sweep: a publish in flight would keep uploading
        // objects into the account the sweep is deleting.
        let _guard = RunGuard::acquire_over_upload(self, RunKind::Lifecycle)?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let mut ks = self.enrollment_checked()?.ok_or((
            "not_enrolled".into(),
            crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
        ))?;
        let target = self.cloud_target(params).ok_or((
            "cloud_required".into(),
            "purge requires the cloud control plane".into(),
        ))?;
        // A person asks for this, so the cloud answers it, not our memory.
        let target = target.with_account_gone(false);
        // The sweep and the signed request both run on self-minted device
        // credentials. Deleting this account's objects takes ~250 slices of
        // 1000 keys, far longer than an account JWT's 900s lifetime, and the
        // `PurgeRequest` act is authorized by this device's signature, so no
        // human login is needed at any step. The edge admits worker tokens on
        // DELETE /purge because that route carries no authority of its own:
        // only the signed ACCOUNT_PURGE_REQUEST sets the flag it obeys.
        // Minting is best-effort here so that a device that cannot mint still
        // reaches the cloud's own refusal (or uses a configured account JWT).
        // The outcome is logged rather than discarded: without it, a mint
        // refusal is invisible and the caller sees only the fallback
        // credential's error instead of the refusal that decided the request.
        let mint_outcome = match ensure_worker_token_resyncing(&target, &ks, Some(kf)) {
            Ok(_) => "ok".to_string(),
            Err(error) => {
                let detail = format!("{error:?}");
                tracing::warn!(
                    detail = %detail,
                    "could not get a cloud access token for the purge; using the account sign-in \
                    instead"
                );
                detail
            }
        };

        let pending = store.pending_purge().map_err(store_error)?;
        if let Some(pending) = pending {
            if pending.account_id != ks.account_id {
                return Err((
                    "store_failed".into(),
                    "pending purge belongs to another account".into(),
                ));
            }
            // With a dispatched intent, an account without this device means
            // PURGED, even if it lists others: they can have started a new
            // backup since. Without that intent, the same observation means NOT
            // ENROLLED. The local intent is the only witness because successful
            // deletion destroys the server-side purge flag and roster.
            if account_listing(&target, ks.account_id, ks.device_pseudonym)
                .map_err(cloud_route_error)?
                != AccountListing::ThisDevice
            {
                return complete_local_purge(
                    self,
                    kf,
                    store,
                    ks.account_id,
                    json!({"ok":"purged","reconciled":true}),
                );
            }
        } else {
            // A purge completed by any route other than this method leaves the
            // module holding keys for an account that no longer exists, and the
            // unenroll gate reads a LOCAL flag only this method sets -- so
            // without this branch the enrollment can never be deleted and there
            // is deliberately no force flag. The v1->v2 cutover produces
            // exactly that state: the pre-cutover account's device is not in
            // the new roster, so the sweep had to be driven by a bootstrap
            // identity outside the module.
            //
            // The ambiguity the pending-intent witness exists to resolve
            // (absent means purged, or absent means never enrolled) cannot
            // arise here: a keystore naming this account IS the witness that we
            // were enrolled to it. A transport failure still returns Err and is
            // propagated, so nothing is recorded on a network outage -- only a
            // definitive answer that the account is gone.
            let listing = account_listing(&target, ks.account_id, ks.device_pseudonym)
                .map_err(cloud_route_error)?;
            // An account that lists others is alive. This device was removed
            // from it, so nothing was deleted, and it can't sign a deletion.
            if listing == AccountListing::OnlyOthers {
                return Err((
                    "device_not_enrolled".into(),
                    "this computer is no longer in the backup account, so it can't delete the \
                     account's backups; nothing was deleted"
                        .into(),
                ));
            }
            if listing == AccountListing::Nobody {
                // Completion is only recordable against a dispatched intent, so
                // write the intent first rather than adding a second way to set
                // the purged flag. The ordering invariant is unchanged (intent,
                // then completion) and both rows describe what is now true.
                store
                    .put_pending_purge(engram_store::PendingPurge {
                        account_id: ks.account_id,
                    })
                    .map_err(store_error)?;
                return complete_local_purge(
                    self,
                    kf,
                    store,
                    ks.account_id,
                    json!({"ok":"purged","reconciled":true,"detail":"the account was already absent; recorded the purge that another route completed"}),
                );
            }
            sync_chain(&target, &ks, kf)?;
            ks = self.enrollment_checked()?.ok_or((
                "keystore_failed".into(),
                "keystore disappeared during purge preflight".into(),
            ))?;
            let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            target
                .purge_request(ks.account_id, &signer)
                .map_err(cloud_route_error)?;
            store
                .put_pending_purge(engram_store::PendingPurge {
                    account_id: ks.account_id,
                })
                .map_err(store_error)?;
            // The request appended a signed `PurgeRequest`, moving the cloud's
            // control head. The sweep below outlives one worker token, and its
            // re-mints sign at the head the last sync learned, which the
            // Worker refuses for any head but its current one. Syncing here
            // moves both the persisted head and the re-mint credentials past
            // the new record. The local intent is recorded first, so a failed
            // sync leaves a re-run on the resume branch above.
            sync_chain(&target, &ks, kf).map_err(|failure| {
                let (code, message) = landed_but_unreconciled("the purge request", failure);
                (
                    code,
                    format!("{message}; re-run engram.purge with the same confirmation phrase to resume the sweep"),
                )
            })?;
        }

        // Drive slices until the Worker acknowledges the account wipe. Its
        // durable alarm owns the later sweep for still-valid upload receipts;
        // waiting for that sweep here can outlive the management request by hours.
        // The wall-clock cap bounds paging and usage acknowledgement, not the
        // receipt window. A re-run resumes the same idempotent wipe.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
        let mut incomplete_slices = 0;
        loop {
            let result = match target.purge_execute(ks.account_id) {
                Ok(result) => result,
                Err(error) => {
                    match account_listing(&target, ks.account_id, ks.device_pseudonym) {
                        Ok(AccountListing::Nobody | AccountListing::OnlyOthers) => {
                            return complete_local_purge(
                                self,
                                kf,
                                store,
                                ks.account_id,
                                json!({"ok":"purged","reconciled":true}),
                            );
                        }
                        // Name the mint outcome alongside the sweep error. A bare
                        // fallback error reports the expired account JWT and hides
                        // whichever refusal actually stopped the sweep.
                        Ok(AccountListing::ThisDevice) | Err(_) => {
                            return Err((
                                "cloud_unreachable".into(),
                                format!(
                                "purge sweep failed ({error:?}); worker token mint: {mint_outcome}"
                            ),
                            ))
                        }
                    }
                }
            };
            let terminal = result["ok"].as_str() == Some("purged")
                || result["status"].as_str() == Some("purged")
                || result["terminal"].as_bool() == Some(true)
                || result["complete"].as_bool() == Some(true);
            if terminal {
                return complete_local_purge(self, kf, store, ks.account_id, result);
            }
            let status = match target.purge_status(ks.account_id) {
                Ok(status) => status,
                Err(cloud::CloudError::Rejected(404, _)) => result.clone(),
                Err(error) => return Err(cloud_route_error(error)),
            };
            if std::time::Instant::now() >= deadline {
                return Ok(
                    json!({ "purged": false, "complete": false, "status": "in_progress", "resume": "re-run engram.purge with the same confirmation phrase to resume polling", "job": status }),
                );
            }
            std::thread::sleep(purge_slice_backoff(incomplete_slices));
            incomplete_slices = incomplete_slices.saturating_add(1);
        }
    }

    /// Remove only this computer's enrollment after a purge or verified removal.
    pub(crate) fn unenroll(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.unenroll_prepared(params, None)
    }

    pub(crate) fn unenroll_prepared(
        &self,
        params: &serde_json::Value,
        approved: Option<&super::unenroll::UnenrollPlan>,
    ) -> Result<serde_json::Value, (String, String)> {
        const REQUIRED: &str = "delete my local engram enrollment";
        if params["confirmPhrase"].as_str() != Some(REQUIRED) {
            return Err((
                "confirmation_required".into(),
                format!("confirmPhrase must exactly equal {REQUIRED:?}"),
            ));
        }

        let ceremony_guard = ceremony_lock();
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        if let Some(marker) = ceremony_guard.erasure_marker(kf).map_err(erasure_failure)? {
            super::unenroll::UnenrollPlan::resuming(&marker).recheck(approved)?;
            ceremony_guard.finish_erasure(kf).map_err(erasure_failure)?;
            return Ok(unenrolled_reply(&marker.account_id));
        }

        let _run_guard = RunGuard::acquire_over_upload(self, RunKind::Backup)?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let plan = self.unenroll_candidate(kf, params)?;
        plan.recheck(approved)?;
        let marker = plan.marker();
        crate::restore_runtime::confirmed::reuse::forget(self, None)?;
        crate::publication::newest_backup::forget(kf)?;
        crate::store_check::forget(&kf.data_dir())?;
        self.with_session_clear(store, || store.clear_for_unenroll())?;
        // Deleted after the store transaction commits: a crash in between
        // leaves at most orphaned ciphertext that no row refers to, never a
        // store that still names an account whose cache is gone.
        super::replace::remove_local_copies(kf)?;
        // The marker's directory barrier also persists the staging and cache
        // removals, so a retry has only the remaining erasure steps to finish.
        ceremony_guard
            .begin_erasure(kf, &marker)
            .map_err(erasure_failure)?;
        ceremony_guard.finish_erasure(kf).map_err(erasure_failure)?;
        Ok(unenrolled_reply(&marker.account_id))
    }

    /// `engram.quota_set` — set the account's data quota. Params: `{quotaBytes: <u64>}`.
    /// Sent as a device-signed `QuotaLower` or `QuotaRaise` act under this
    /// device's worker token, so no account JWT is needed. The gateway enforces
    /// the monotonic floor: a lower below current `used_bytes` is refused, so
    /// this can never strand the account over-quota. See `DESTRUCTIVE_AUTH.md`.
    pub(crate) fn quota_set(
        &self,
        params: &serde_json::Value,
        raise_only: bool,
    ) -> Result<serde_json::Value, (String, String)> {
        let new_quota = params["quotaBytes"].as_u64().ok_or((
            "invalid_request".into(),
            "quotaBytes must be a non-negative integer byte count".into(),
        ))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let ks = self.enrollment_checked()?.ok_or((
            "not_enrolled".into(),
            crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
        ))?;
        let target = self.cloud_target(params).ok_or((
            "cloud_required".into(),
            "quota_set requires the cloud control plane".into(),
        ))?;
        sync_chain(&target, &ks, kf)?;
        let ks = self.enrollment_checked()?.ok_or((
            "keystore_failed".into(),
            "keystore disappeared during quota_set preflight".into(),
        ))?;
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        if raise_only {
            target.quota_raise(ks.account_id, &signer, new_quota)
        } else {
            target.quota_adjust(ks.account_id, &signer, new_quota)
        }
        .map_err(|error| {
            if raise_only
                && matches!(&error, cloud::CloudError::Rejected(409, body)
                    if cloud::typed_refusal_code(body).as_deref() == Some("quota_raise_must_not_lower"))
            {
                return (
                    "gateway_refused".into(),
                    "The backup storage quota is already higher than requested; no quota was lowered. Refresh the current quota and try again.".into(),
                );
            }
            cloud::quota::quota_above_account_limit(&error)
                .or_else(|| quota_below_used_refusal(&error))
                .unwrap_or_else(|| cloud_route_error(error))
        })?;
        // Either act appends a signed record, which moves the cloud's control
        // head; the Worker refuses to mint a worker token for any other head,
        // so sync before reporting success.
        sync_chain(&target, &ks, kf)
            .map_err(|failure| landed_but_unreconciled("the quota change", failure))?;
        Ok(json!({
            "ok": true,
            "quotaBytes": new_quota,
            "detail": "account data quota updated",
        }))
    }

    pub(crate) fn check_recovery_rekey_pending(&self) -> Result<(), (String, String)> {
        if let Some(store) = &self.store {
            if store
                .pending_recovery_confirm()
                .map_err(store_error)?
                .as_ref()
                .is_some_and(super::has_recovery_witness)
            {
                return Err((
                    "restore_recovery_pending".into(),
                    "Finish backup recovery before restoring files.".into(),
                ));
            }
        }
        Ok(())
    }

    /// The cloud a total-loss recovery talks to. The computer has no usable
    /// enrollment yet, so this is the cloud address itself, or in development
    /// builds the request's own `workerUrl`.
    pub(crate) fn recovery_worker_url(
        &self,
        params: &serde_json::Value,
    ) -> Result<String, (String, String)> {
        if let Some(url) = params
            .get("workerUrl")
            .filter(|_| cloud_address::REQUEST_OVERRIDE_ALLOWED)
        {
            return url
                .as_str()
                .filter(|url| !url.is_empty())
                .map(|url| url.trim_end_matches('/').to_owned())
                .ok_or_else(|| ("invalid_request".into(), "workerUrl must be a URL".into()));
        }
        self.cloud_address().ok_or_else(|| {
            (
                "invalid_request".into(),
                "This development build has no cloud address.".into(),
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn recover(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.recover_prepared(params, None)
    }

    /// `engram.recover` — total-loss recovery under an explicit question and
    /// the account sign-in. A confirmed restore uses the same durable join.
    ///
    /// A computer of this account that only lacks changed backup keys gets those
    /// and nothing else. One that the account no longer lists gets a new entry, as
    /// a join would give it, and its old enrollment makes room for that: here the
    /// recovery key is the proof, and not a person on another computer.
    /// `approved` is what the question to the person named, and
    /// nothing else happens under that yes.
    pub(crate) fn recover_prepared(
        &self,
        params: &serde_json::Value,
        approved: Option<RecoveryEffect>,
    ) -> Result<serde_json::Value, (String, String)> {
        let (account_hex, input) = recovery_request(params)?;
        let account_id = hex_to_16(account_hex).expect("validated account id");
        let target = cloud::CloudTarget::new(
            self.recovery_worker_url(params)?,
            params["accountJwt"]
                .as_str()
                .expect("validated account JWT")
                .to_owned(),
            None,
        );
        self.recover_authorized(
            account_id,
            account_hex,
            RecoveryCall::Manual {
                params,
                target: Box::new(target),
                input,
                approved,
            },
        )
        .and_then(|reply| reply.ok_or_else(already_enrolled))
    }

    pub(crate) fn recover_for_restore(
        &self,
        account_id: [u8; 16],
        mut prove: impl FnMut() -> Result<RestoreRecoveryProof, (String, String)>,
    ) -> Result<bool, (String, String)> {
        for _ in 0..3 {
            match self.recover_authorized(
                account_id,
                &hex16(&account_id),
                RecoveryCall::Restore(&mut prove),
            ) {
                Err((code, _))
                    if matches!(
                        code.as_str(),
                        "restore_recovery_raced" | "recovery_rekey_conflict"
                    ) =>
                {
                    continue
                }
                result => return result.map(|reply| reply.is_some()),
            }
        }
        Err((
            "restore_account_busy".into(),
            "Another computer is changing this backup account. Try again.".into(),
        ))
    }

    fn recover_authorized(
        &self,
        account_id: [u8; 16],
        account_hex: &str,
        call: RecoveryCall<'_>,
    ) -> Result<Option<serde_json::Value>, (String, String)> {
        let manual_params = match &call {
            RecoveryCall::Manual { params, .. } => Some(*params),
            RecoveryCall::Restore(_) => None,
        };
        let restore = manual_params.is_none();
        let busy = || {
            (
                "busy".into(),
                "Wait for this computer's backup setup, join or disconnect to finish.".into(),
            )
        };
        let ceremony_guard = if restore {
            crate::keystore::ceremony::try_lock_for_restore().ok_or_else(busy)?
        } else {
            ceremony_lock()
        };
        if self.backup_setup.joining() || (restore && self.backup_setup.busy()) {
            return Err((
                "busy".into(),
                "Backup join is running on this computer".into(),
            ));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self.keystore.as_ref().ok_or((
            "no_storage".into(),
            "no managed storage: keystore has no home".into(),
        ))?;
        kf.require_no_erasure().map_err(ceremony_failure)?;
        let enrollment = kf
            .reporting_enrollment(false)
            .map_err(crate::keystore::ceremony_failure)?;
        kf.require_no_replacement().map_err(ceremony_failure)?;
        let existing = enrollment.as_ref().map(|report| &report.state);
        if restore || self.backup_setup.busy() {
            kf.require_no_backup_setup()?;
        }
        if existing.is_some_and(|state| state.account_id != account_id || !state.cloud_account) {
            if restore {
                return Err(restore_other_backup());
            }
            return Err(already_enrolled());
        }
        // An enrollment whose keys the vault has lost is worth nothing any
        // more. The recovered one takes its place. A vault that is locked or
        // doesn't answer has lost nothing.
        let mut installed = None;
        let mut replaced = match existing.map(|_| kf.load()) {
            Some(Err(keystore::KeystoreError::KeysMissing)) => {
                if !kf.keys_lost() {
                    if restore {
                        return Err((
                            "keys_unavailable".into(),
                            "The Credential Vault may still be starting. Try again in a minute."
                                .into(),
                        ));
                    }
                    return Err((
                        "busy".into(),
                        "The Credential Vault may still be starting. Try again in a minute.".into(),
                    ));
                }
                self.installed_or_lost(true)?.1
            }
            Some(Ok(ks)) => {
                installed = ks;
                None
            }
            Some(Err(error)) if restore => return Err(ceremony_failure(error)),
            _ => None,
        };
        let mut existing = existing.filter(|_| replaced.is_none());

        let pending_confirmation = store.pending_recovery_confirm().map_err(store_error)?;
        if pending_confirmation.as_ref().is_some_and(|pending| {
            super::has_recovery_witness(pending) && pending.account_id != account_id
        }) {
            return Err((
                "recovery_confirmation_pending".into(),
                "A different account has an unfinished recovery on this computer.".into(),
            ));
        }
        let pending_reset = pending_confirmation
            .as_ref()
            .and_then(|pending| pending.reset_record.as_ref())
            .map(|wire| {
                control::record_from_bytes(wire)
                    .filter(|record| matches!(record.body, RecordBody::RecoveryReset { .. }))
                    .map(|record| (record, wire.as_slice()))
                    .ok_or_else(|| {
                        (
                            "recovery_rekey_invalid".into(),
                            "The durable RECOVERY_RESET witness is malformed.".into(),
                        )
                    })
            })
            .transpose()?;
        let pending_rekey = pending_confirmation
            .as_ref()
            .and_then(|row| row.rekey_record.clone());
        let made_here = pending_reset
            .as_ref()
            .and_then(|(reset, _)| match reset.body {
                RecordBody::RecoveryReset {
                    device_pseudonym, ..
                } => Some(device_pseudonym),
                _ => None,
            });
        // The enrollment from before this recovery. One that an unfinished
        // recovery has installed goes on below.
        let mut earlier = installed
            .filter(|ks| pending_rekey.is_none() && made_here != Some(ks.device_pseudonym));
        let mut outdated = None;
        let mut has_its_place = false;
        if let Some(ks) = earlier.as_ref().filter(|_| restore) {
            // Read the current epoch, not just the epoch cached here. Don't
            // run the ordinary sync's upload/cleanup callbacks before proof.
            let base = self.recovery_worker_url(&json!({}))?;
            let read = cloud::CloudTarget::new(base, String::new(), None);
            match super::chain::sync_chain_settling_with_cause(&read, ks, kf) {
                Ok(_) => {
                    earlier = kf.load().map_err(ceremony_failure)?;
                    let refreshed = earlier.as_ref().ok_or_else(already_enrolled)?;
                    if pending_reset.is_some() {
                        return Err(already_enrolled());
                    }
                    if refreshed.require_current_bmks().is_ok() {
                        return Ok(None);
                    }
                    outdated = Some(refreshed);
                }
                Err(error)
                    if error
                        .cloud
                        .as_ref()
                        .is_some_and(|cause| cause.is_device_not_enrolled_refusal()) =>
                {
                    replaced = Some(Replaced::if_removed(ks));
                    existing = None;
                }
                Err(error) => return Err(error.reason),
            }
        } else if let (Some(ks), RecoveryCall::Manual { params, .. }) = (&earlier, &call) {
            let lacks_keys = pending_reset.is_none() && ks.require_current_bmks().is_err();
            // Without its first record, it can come from a finished recovery that
            // is only being repeated. The history will tell.
            let repeated = pending_reset.is_none() && ks.genesis_wire.is_empty();
            if lacks_keys || !repeated {
                if self.is_unlisted(params, ks)? {
                    replaced = Some(Replaced::if_removed(ks));
                    existing = None;
                } else if lacks_keys {
                    outdated = Some(ks);
                } else {
                    has_its_place = true;
                }
            }
        }
        if enrollment.is_none() {
            // Before anything in the account changes: at the end the recovered
            // keys need the place of those that the vault still holds. With an
            // enrollment here, the account's history says below whether it has
            // other keys.
            kf.check_can_keep_keys().map_err(ceremony_failure)?;
        }
        let effect = match &outdated {
            Some(_) => RecoveryEffect::MissingKeys,
            None => RecoveryEffect::NewDeviceKey,
        };
        if matches!(&call, RecoveryCall::Manual { approved: Some(approved), .. } if *approved != effect)
        {
            return Err((
                "recovery_changed".into(),
                "What this recovery does to this computer changed while you were confirming. \
                 Nothing was changed. Try again."
                    .into(),
            ));
        }
        if has_its_place {
            return Err(already_enrolled());
        }
        let (target, input, picked) = match call {
            RecoveryCall::Manual { target, input, .. } => (*target, input, None),
            RecoveryCall::Restore(prove) => {
                let RestoreRecoveryProof {
                    target,
                    key,
                    chain,
                    wrapper,
                    has_two_slots,
                } = prove()?;
                (
                    target,
                    RecoveryCredential::Key(key),
                    Some((chain, wrapper, has_two_slots)),
                )
            }
        };
        if let Some(ks) = outdated {
            let reply = self.recover_missing_keys(
                &target,
                kf,
                ks,
                &input,
                picked
                    .as_ref()
                    .map(|(chain, wrapper, _)| (chain.as_slice(), wrapper.as_slice())),
            )?;
            drop(ceremony_guard);
            self.refresh_health_cache();
            self.backup_activity.notify();
            SESSION_WRITER_WAKE.notify_one();
            return Ok(Some(reply));
        }
        // This machine is not on the roster, so it has no device key to mint a
        // worker token with. Until its RECOVERY_RESET lands, the account JWT is
        // its only credential: the chain read and the reset append use it.
        let mut chain = if let Some((prefix, _, _)) = &picked {
            let chain = super::rotation::read_restore_recovery_chain(&target, account_id, prefix)?;
            if chain.last() != prefix.last() {
                return Err(restore_recovery_raced());
            }
            chain
        } else {
            decode_verified_chain(
                &target
                    .get_chain_with_account_jwt(&account_id, 0)
                    .map_err(cloud_route_error)?,
            )?
        };
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        if roster.account_id != account_id {
            return Err((
                "account_mismatch".into(),
                "the recovery history belongs to another account".into(),
            ));
        }
        let completed_key = existing
            .filter(|_| pending_reset.is_none())
            .and_then(|state| completed_recovery_key(&chain, &roster, state));
        if completed_key.is_none() && pending_reset.is_none() {
            if let Some((params, ks)) =
                manual_params.zip(earlier.as_ref().filter(|_| existing.is_some()))
            {
                if !self.is_unlisted(params, ks)? {
                    return Err(already_enrolled());
                }
                replaced = Some(Replaced::if_removed(ks));
                existing = None;
            }
        }
        if let Some(old) = &replaced {
            // Whether the key belongs to this account's backup shows when it opens
            // the copy that this history names. Nothing changes before that.
            old.check_answer(kf, &chain, &roster)?;
        }
        let can_retire = existing.is_none() && pending_rekey.is_none();
        let displaced = pending_reset
            .as_ref()
            .filter(|(reset, wire)| can_retire && reset_displaced(&chain, reset, wire));
        let (wrapper_wire, has_two_slots) = match picked {
            Some((_, wrapper, slots)) => (wrapper, slots),
            None => (
                target
                    .get_wrapper(&roster.wrapper_locator)
                    .map_err(cloud_route_error)?
                    .ok_or((
                        "wrapper_missing".into(),
                        "the chain-named wrapper is not stored cloud-side".into(),
                    ))?,
                true,
            ),
        };
        let rekey_landed = pending_rekey.as_ref().is_some_and(|wire| {
            chain
                .iter()
                .any(|record| control::record_to_bytes(record) == *wire)
        });
        // The core opener only accepts pending resets whose bootstrap key is
        // still active. After a rekey, it checks the current copy without that
        // reset; the signed rekey and the local seed prove the device identity.
        let reset_to_open = if rekey_landed || displaced.is_some() {
            None
        } else {
            pending_reset.as_ref().map(|(record, _)| record)
        };
        let mut recovered = recover_account_with_nonce(
            &chain,
            &wrapper_wire,
            input.as_input(),
            account_id,
            reset_to_open.map(|record| {
                (
                    record,
                    pending_confirmation
                        .as_ref()
                        .and_then(|row| row.derivation_seed.as_ref()),
                )
            }),
            now_micros(),
        )
        .map_err(recovery_open_refusal)?;
        drop(input);
        let existing_keystore = if replaced.is_some() {
            None
        } else {
            kf.load().map_err(crate::keystore::ceremony_failure)?
        };
        if let Some(operational_pubkey) = completed_key {
            let ks = existing_keystore
                .filter(|ks| {
                    ks.pending_device_seed.is_none()
                        && ks.account_id == account_id
                        && ks.keyset_id == roster.keyset_id
                        && roster.devices.get(&operational_pubkey) == Some(&ks.device_pseudonym)
                        && ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
                            .verifying_key()
                            .to_bytes()
                            == operational_pubkey
                })
                .ok_or_else(already_enrolled)?;
            record_opened_copy(kf, &ks, &wrapper_wire)?;
            let mut reply = completed_recovery_reply(&chain, &roster, &ks.device_pseudonym);
            add_recovered_fields(
                &mut reply,
                account_hex,
                ks.device_pseudonym,
                &recovered.bmks,
            );
            return Ok(Some(reply));
        }
        if rekey_landed {
            let (reset, reset_wire) = pending_reset.ok_or_else(already_enrolled)?;
            let ks = existing_keystore.ok_or_else(already_enrolled)?;
            record_opened_copy(kf, &ks, &wrapper_wire)?;
            let pseudonym = ks.device_pseudonym;
            let mut reply = self.finish_recovery_rekey(
                store,
                kf,
                &target,
                ks,
                reset,
                reset_wire.to_vec(),
                pending_rekey,
                RecoveryRekeyMode::OneCall {
                    generation_at: None,
                    restore_prefix: restore.then_some(&chain),
                },
            )?;
            add_recovered_fields(&mut reply, account_hex, pseudonym, &recovered.bmks);
            return Ok(Some(reply));
        }
        let reset_wire = engram_core::control::record_to_bytes(&recovered.reset_record);
        // A reset that no longer extends the served head is not this check's
        // to judge: the append below is refused and reconciled as a conflict.
        let extends_head = chain.last().is_some_and(|tip| {
            recovered.reset_record.parent == engram_core::control::record_hash(tip)
                && recovered.reset_record.seq == tip.seq + 1
        });
        if !recovered.reset_already_landed && extends_head {
            if !has_two_slots {
                return Err(restore_account_full());
            }
            admit_control_record(
                &chain,
                &recovered.reset_record,
                "recovery_key_refused",
                "the RECOVERY_RESET device key",
            )?;
        }

        if let Some((_, wire)) = displaced {
            store
                .retire_pending_recovery_reset(account_id, wire)
                .map_err(store_error)?;
        }
        if reset_to_open.is_none() {
            store
                .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                    account_id,
                    // This column is required by the legacy schema. The signed
                    // records, not a hash of the input, witness new recoveries.
                    code_hash: [0; 32],
                    key_epoch: recovered.roster_after.key_epoch,
                    derivation_seed: recovered.reset_nonce,
                    reset_record: Some(reset_wire.clone()),
                    rekey_record: None,
                })
                .map_err(store_error)?;
            #[cfg(test)]
            recovery_interrupt::after(kf, recovery_interrupt::Stage::ResetRecorded)?;
        }
        if !recovered.reset_already_landed {
            let append_error = target.recovery_reset_append(&account_id, &reset_wire).err();
            if restore {
                if let Some(error) = append_error.as_ref().and_then(restore_cloud_rate) {
                    return Err(error);
                }
            }

            chain = if restore {
                super::rotation::read_restore_recovery_chain(&target, account_id, &chain)?
            } else {
                let readback = target
                .get_chain_with_account_jwt(&account_id, 0)
                .map_err(|error| {
                (
                    "recovery_reset_reconcile_failed".into(),
                    match append_error.as_ref() {
                        Some(append) => format!(
                            "RECOVERY_RESET send was uncertain ({append:?}) and chain readback failed: {error:?}"
                        ),
                        None => format!(
                            "RECOVERY_RESET send succeeded but chain readback failed: {error:?}"
                        ),
                    },
                )
            })?;
                decode_verified_chain(&readback)?
            };
            roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            if roster.account_id != account_id {
                return Err((
                    "account_mismatch".into(),
                    "the recovery history belongs to another account".into(),
                ));
            }
            let exact_landed = chain
                .iter()
                .any(|record| engram_core::control::record_to_bytes(record) == reset_wire);
            if !exact_landed {
                let foreign_at_position = chain
                    .iter()
                    .any(|record| record.seq == recovered.reset_record.seq);
                if can_retire && reset_displaced(&chain, &recovered.reset_record, &reset_wire) {
                    store
                        .retire_pending_recovery_reset(account_id, &reset_wire)
                        .map_err(store_error)?;
                }
                if restore {
                    if foreign_at_position {
                        return Err(restore_recovery_raced());
                    }
                    if append_error
                        .as_ref()
                        .is_some_and(super::chain::is_control_chain_full)
                    {
                        return Err(restore_account_full());
                    }
                }
                return Err((
                    if foreign_at_position {
                        "recovery_reset_conflict"
                    } else {
                        "recovery_reset_not_committed"
                    }
                    .into(),
                    if foreign_at_position {
                        "a different control record occupies the witnessed RECOVERY_RESET sequence"
                            .into()
                    } else {
                        append_error.map(|error| format!("{error:?}")).unwrap_or_else(|| {
                            "the server acknowledged RECOVERY_RESET but exact readback did not contain it"
                                .into()
                        })
                    },
                ));
            }
            // The reset did not change the key epoch, but a surviving device
            // could rotate it before this read. Keep the reset witness without
            // installing an older wrapper's keys under the newer roster.
            if !engram_core::account::bmks_cover_epochs(&recovered.bmks, roster.key_epoch) {
                if restore {
                    return Err(restore_recovery_raced());
                }
                return Err((
                    "recovery_epoch_advanced".into(),
                    "Another computer changed the account keys during recovery. Add this computer from that computer through normal enrollment. The unfinished recovery entry can be removed from there.".into(),
                ));
            }
            if roster.wrapper_locator != recovered.roster_after.wrapper_locator {
                if restore {
                    return Err(restore_recovery_raced());
                }
                return Err((
                    "recovery_reset_conflict".into(),
                    "The recovery copy changed during recovery.".into(),
                ));
            }
            recovered.roster_after = roster;
        }

        #[cfg(test)]
        recovery_interrupt::after(kf, recovery_interrupt::Stage::ResetLanded)?;

        let recovered_pubkey = recovered.device_key.verifying_key().to_bytes();
        if recovered.roster_after.devices.get(&recovered_pubkey)
            != Some(&recovered.device_pseudonym)
        {
            return Err((
                "recovery_reset_conflict".into(),
                "the exact RECOVERY_RESET landed but its bootstrap device is no longer active"
                    .into(),
            ));
        }
        let mut unknown = keystore::UnknownFields::default();
        unknown.record_verified_recovery_copy(keystore::VerifiedRecoveryCopy {
            locator: recovered.roster_after.wrapper_locator,
            ct_hash: Some(*blake3::hash(&wrapper_wire).as_bytes()),
        });
        // Opening the copy proves that this person holds its recovery key. A
        // key that this computer's vault gets later is therefore the newer
        // one, and the copy moves to it. Without this note the daily check
        // would take it for an outdated key.
        if let Some(id) = recovery_key_of(&wrapper_wire) {
            unknown.record_recovery_renewal(keystore::RecoveryRenewalState::matched(id));
        }
        let mut bootstrap = keystore::Keystore {
            unknown: unknown.into_inner(),
            account_id,
            keyset_id: recovered.roster_after.keyset_id,
            device_pseudonym: recovered.device_pseudonym,
            device_seed: recovered.device_key.to_bytes(),
            pending_device_seed: None,
            bmks: recovered.bmks.to_vec(),
            wrapper_locator: recovered.roster_after.wrapper_locator,
            control_head: recovered.roster_after.head,
            control_seq: recovered.roster_after.head_seq,
            verified_key_epoch: Some(recovered.roster_after.key_epoch),
            genesis_wire: Vec::new(),
            wrapper_wire,
            roster_devices: recovered
                .roster_after
                .devices
                .iter()
                .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                .collect(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
            cloud_quota_bytes: None,
            // Recovery rebuilds this device from the cloud's own chain, so
            // the account is a cloud account even though no quota is known.
            cloud_account: true,
        };
        let generation_at = if existing_keystore.is_none() {
            let head = bootstrap.control_head;
            bootstrap.account_generation = recovery_generation(&target, &bootstrap, head)?;
            Some((head, bootstrap.account_generation))
        } else {
            None
        };
        // Written before the enrollment is in place, because the next start can
        // finish the rest of a recovery without coming through here again.
        if let RecordBody::RecoveryReset { ts, .. } = recovered.reset_record.body {
            let others = recovered.roster_after.devices.values().copied();
            store
                .record_lost_computers(
                    others.filter(|device| *device != recovered.device_pseudonym),
                    ts / 1_000,
                )
                .map_err(store_error)?;
            #[cfg(test)]
            recovery_interrupt::after(kf, recovery_interrupt::Stage::LostComputers)?;
        }
        let ks = if let Some(existing) = existing_keystore {
            if existing.account_id != bootstrap.account_id
                || existing.keyset_id != bootstrap.keyset_id
                || existing.device_seed != bootstrap.device_seed
                || existing.device_pseudonym != bootstrap.device_pseudonym
            {
                return Err((
                    "already_enrolled".into(),
                    "the existing enrollment is not the witnessed recovery identity".into(),
                ));
            }
            record_opened_copy(kf, &existing, &bootstrap.wrapper_wire)?;
            existing
        } else if let Some(old) = &replaced {
            if let Some(key) = old.leftover(&recovered.roster_after) {
                bootstrap.note_old_entry(key);
            }
            let mut ceremonies = ceremony_guard.open(kf).map_err(ceremony_failure)?;
            self.replace_enrollment(&ceremony_guard, &mut ceremonies, &bootstrap, None)?;
            bootstrap
        } else {
            kf.store_recovered(&bootstrap)
                .map_err(crate::keystore::ceremony_failure)?;
            bootstrap
        };
        #[cfg(test)]
        recovery_interrupt::after(kf, recovery_interrupt::Stage::BootstrapInstalled)?;
        store
            .prune_backup_app_accounts(ks.account_id)
            .map_err(store_error)?;
        #[cfg(test)]
        recovery_interrupt::after(kf, recovery_interrupt::Stage::AccountsPruned)?;
        kf.remember_roster_additions(&chain, &recovered.roster_after);

        let mut reply = self.finish_recovery_rekey(
            store,
            kf,
            &target,
            ks,
            recovered.reset_record,
            reset_wire,
            pending_rekey,
            RecoveryRekeyMode::OneCall {
                generation_at,
                restore_prefix: restore.then_some(&chain),
            },
        )?;
        add_recovered_fields(
            &mut reply,
            account_hex,
            recovered.device_pseudonym,
            &recovered.bmks,
        );
        let current = kf.load().ok().flatten();
        // Also after a crash: then the enrollment was replaced before this call.
        let current_old_entry = current.as_ref().is_some_and(|ks| ks.old_entry().is_some());
        drop(ceremony_guard);
        if let Some(current) = current.filter(|_| !restore) {
            if target.ensure_worker_token(&current).is_ok() {
                super::device_name::publish(&target, kf, &current);
            }
        }
        if replaced.is_some() || current_old_entry {
            self.after_replacement();
        }
        Ok(Some(reply))
    }
}

/// What a recovery does to this computer. The person agrees to exactly one of
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecoveryEffect {
    /// It gets a new entry in the account, in the place of what is here.
    NewDeviceKey,
    /// It keeps its entry and gets the backup keys that it lacks.
    MissingKeys,
}

enum RecoveryCall<'a> {
    Manual {
        params: &'a serde_json::Value,
        target: Box<cloud::CloudTarget>,
        input: RecoveryCredential<'a>,
        approved: Option<RecoveryEffect>,
    },
    Restore(&'a mut dyn FnMut() -> Result<RestoreRecoveryProof, (String, String)>),
}

pub(crate) struct RestoreRecoveryProof {
    pub(crate) target: cloud::CloudTarget,
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) chain: std::sync::Arc<Vec<control::ControlRecord>>,
    pub(crate) wrapper: Vec<u8>,
    pub(crate) has_two_slots: bool,
}

pub(crate) fn restore_other_backup() -> (String, String) {
    (
        "restore_other_backup".into(),
        "This computer is in the backup of another account.".into(),
    )
}

fn restore_account_full() -> (String, String) {
    (
        "restore_account_full".into(),
        "The backup account can't take in another computer. Contact support.".into(),
    )
}

pub(crate) fn restore_recovery_raced() -> (String, String) {
    (
        "restore_recovery_raced".into(),
        "The backup account changed during recovery.".into(),
    )
}

pub(crate) fn restore_rate_limited(retry_ms: Option<u64>) -> (String, String) {
    let message = match retry_ms {
        Some(ms) => format!(
            "Cloud backup storage is limiting requests. Try again in {} seconds.",
            ms.div_ceil(1000)
        ),
        None => "Cloud backup storage is limiting requests. Try again later.".into(),
    };
    ("restore_rate_limited".into(), message)
}

pub(super) fn restore_cloud_rate(error: &cloud::CloudError) -> Option<(String, String)> {
    match error {
        cloud::CloudError::Rejected(429, body) => {
            let ms = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v["retry_after_ms"].as_u64());
            Some(restore_rate_limited(ms))
        }
        _ => None,
    }
}

impl EngramState {
    /// What a recovery of `account` would do now, for the question about it.
    pub(crate) fn recovery_effect(&self, account: &str) -> RecoveryEffect {
        let same = |state: &keystore::PersistedState| {
            state.cloud_account && hex_to_16(account) == Some(state.account_id)
        };
        let known = self
            .keystore
            .as_ref()
            .and_then(|kf| kf.load_read_only(same).ok().flatten());
        let pending = self
            .store
            .as_ref()
            .and_then(|store| store.pending_recovery_confirm().ok().flatten());
        let gets_keys = |ks: keystore::Keystore| {
            ks.require_current_bmks().is_err() && !self.membership.is_removed(ks.device_pseudonym)
        };
        if known.is_some_and(gets_keys)
            && !pending.as_ref().is_some_and(super::has_recovery_witness)
        {
            RecoveryEffect::MissingKeys
        } else {
            RecoveryEffect::NewDeviceKey
        }
    }

    /// Add the backup keys that this computer lacks, from the recovery copy. The
    /// computer keeps its entry and its device key. This is a key refresh (see
    /// `key_refresh`) for the case that no other computer has the changed keys
    /// any more, so the same has to be true: the history continues the one known
    /// here and lists this computer, and every key is the one it names.
    fn recover_missing_keys(
        &self,
        target: &cloud::CloudTarget,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        input: &RecoveryCredential<'_>,
        picked: Option<(&[control::ControlRecord], &[u8])>,
    ) -> Result<serde_json::Value, (String, String)> {
        let chain = if let Some((prefix, _)) = picked {
            let chain =
                super::rotation::read_restore_recovery_chain(target, ks.account_id, prefix)?;
            if chain.last() != prefix.last() {
                return Err(restore_recovery_raced());
            }
            chain
        } else {
            let wires = target
                .get_chain_with_account_jwt(&ks.account_id, 0)
                .map_err(cloud_route_error)?;
            decode_verified_chain(&wires)?
        };
        let roster = control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        let hashes: Vec<_> = chain.iter().map(control::record_hash).collect();
        let continues = check_persisted_root(&hashes, ks.control_seq, ks.control_head).is_ok()
            && (roster.account_id, roster.keyset_id) == (ks.account_id, ks.keyset_id);
        if !continues {
            return Err((
                super::key_refresh::HISTORY_MISMATCH.into(),
                "The cloud shows another history of this backup account than this computer knows. \
                 Nothing was changed."
                    .into(),
            ));
        }
        let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        if roster.devices.get(&own_key) != Some(&ks.device_pseudonym) {
            return Err(backup_app::not_in_backup());
        }
        let wrapper_wire = if let Some((_, wrapper)) = picked {
            wrapper.to_vec()
        } else {
            target
                .get_wrapper(&roster.wrapper_locator)
                .map_err(cloud_route_error)?
                .ok_or((
                    "wrapper_missing".into(),
                    "the chain-named wrapper is not stored cloud-side".into(),
                ))?
        };
        // Opening the copy also checks its keys against the history and that
        // none is missing. The reset that comes with it is for a computer
        // without a place in the account, and is never sent.
        let recovered = recover_account(
            &chain,
            &wrapper_wire,
            input.as_input(),
            ks.account_id,
            None,
            now_micros(),
        )
        .map_err(recovery_open_refusal)?;
        let mut epochs: Vec<_> = recovered.bmks.iter().map(|(epoch, _)| *epoch).collect();
        epochs.retain(|epoch| ks.bmk_ref_for_epoch(*epoch).is_none());
        kf.add_received_keys(ks.account_id, ks.keyset_id, &recovered.bmks)
            .map_err(ceremony_failure)?;
        tracing::info!("got the changed backup keys with the recovery key");
        let mut reply = completed_recovery_reply(&chain, &roster, &ks.device_pseudonym);
        reply["detail"] = json!("The missing backup keys were added. Nothing else was changed.");
        add_recovered_fields(&mut reply, &hex16(&ks.account_id), ks.device_pseudonym, &[]);
        reply["recoveredEpochs"] = json!(epochs);
        Ok(reply)
    }
}

pub(crate) fn validate_recovery_request(
    params: &serde_json::Value,
) -> Result<&str, (String, String)> {
    recovery_request(params).map(|(account, _)| account)
}

enum RecoveryCredential<'a> {
    Code(&'a str),
    Key(Zeroizing<[u8; 32]>),
}

impl RecoveryCredential<'_> {
    fn as_input(&self) -> RecoveryInput<'_> {
        match self {
            Self::Code(code) => RecoveryInput::Code(code),
            Self::Key(key) => RecoveryInput::DerivedKey(key),
        }
    }
}

fn recovery_request(
    params: &serde_json::Value,
) -> Result<(&str, RecoveryCredential<'_>), (String, String)> {
    if params["accountJwt"]
        .as_str()
        .is_none_or(|jwt| jwt.trim().is_empty())
    {
        return Err((
            "account_jwt_required".into(),
            "An account JWT is required to recover backups.".into(),
        ));
    }
    let account = params["accountId"]
        .as_str()
        .filter(|value| hex_to_16(value).is_some())
        .ok_or_else(|| {
            (
                "invalid_request".into(),
                "accountId must be 32 hex chars".into(),
            )
        })?;
    let credential = match (params.get("derivedKey"), params.get("recoveryCode")) {
        (Some(serde_json::Value::String(encoded)), None) => {
            RecoveryCredential::Key(decode_recovery_key(encoded)?)
        }
        (None, Some(serde_json::Value::String(code))) => RecoveryCredential::Code(code),
        _ => {
            return Err((
                "invalid_request".into(),
                "Supply exactly one of derivedKey or recoveryCode as a string.".into(),
            ))
        }
    };
    Ok((account, credential))
}

fn decode_recovery_key(encoded: &str) -> Result<Zeroizing<[u8; 32]>, (String, String)> {
    // The base64 decoder can require room for a third byte in the last group.
    let invalid = || {
        (
            "invalid_request".into(),
            "derivedKey must be 32 bytes encoded as unpadded base64url.".into(),
        )
    };
    let mut decoded = Zeroizing::new([0; 33]);
    if encoded.len() != 43
        || URL_SAFE_NO_PAD
            .decode_slice(encoded, decoded.as_mut())
            .map_err(|_| invalid())?
            != 32
    {
        return Err(invalid());
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&decoded[..32]);
    Ok(key)
}

/// The vault recovery key that locks `wire`, or `None` for a copy that still
/// uses the old recovery code.
fn recovery_key_of(wire: &[u8]) -> Option<[u8; 16]> {
    engram_core::wrapper::parse_wrapper_frame(wire)
        .ok()?
        .recovery_key_id
}

/// Note that the person's recovery key opened the copy `wire`, on a computer
/// that already holds the recovered enrollment. Versions before this note
/// existed left it out, and repeating the recovery makes up for that.
fn record_opened_copy(
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    wire: &[u8],
) -> Result<(), (String, String)> {
    let recovery = ks.recovery_renewal();
    match recovery_key_of(wire) {
        Some(id) if recovery.last_matched_id != Some(id) => kf
            .update_recovery_renewal(
                ks,
                ks.wrapper_locator,
                recovery,
                keystore::RecoveryRenewalState {
                    last_matched_id: Some(id),
                    different_key: false,
                    ..recovery
                },
            )
            .map_err(crate::keystore::ceremony_failure),
        _ => Ok(()),
    }
}

fn recovery_open_refusal(error: RecoverError) -> (String, String) {
    let (code, message) = match error {
        RecoverError::InputMismatch => ("recovery_input_mismatch", "The credential type does not match the current backup recovery copy."),
        RecoverError::WrongKey => ("recovery_key_wrong", "The supplied key or code does not open the current backup recovery copy."),
        RecoverError::RecoveryWrapperIncomplete => ("recovery_wrapper_incomplete", "The recovery copy does not contain all committed backup key epochs."),
        _ => ("recovery_rejected", "The current backup recovery copy or recovery witness does not match the verified account history."),
    };
    (code.into(), message.into())
}

fn already_enrolled() -> (String, String) {
    (
        "already_enrolled".into(),
        "This device already holds an enrollment; total-loss recovery is for empty machines."
            .into(),
    )
}

/// Once the pending row is gone, prove the earlier success from the verified
/// chain and the local control root. An ordinary device rekey is not enough:
/// the old public key must have been enrolled by a reset for this pseudonym.
fn completed_recovery_key(
    chain: &[ControlRecord],
    roster: &RosterState,
    state: &keystore::PersistedState,
) -> Option<[u8; 32]> {
    if state.keyset_id != roster.keyset_id
        || !chain
            .get(usize::try_from(state.control_seq).ok()?)
            .is_some_and(|record| control::record_hash(record) == state.control_head)
    {
        return None;
    }
    let (&operational, _) = roster
        .devices
        .iter()
        .find(|(_, pseudonym)| **pseudonym == state.device_pseudonym)?;
    let mut records = chain
        .iter()
        .take_while(|record| record.seq <= state.control_seq);
    let bootstrap = records.find_map(|record| match record.body {
        RecordBody::RecoveryReset {
            new_device_pubkey,
            device_pseudonym,
            ..
        } if device_pseudonym == state.device_pseudonym => Some(new_device_pubkey),
        _ => None,
    })?;
    let (old, new) = records.find_map(|record| match record.body {
        RecordBody::RosterRekey {
            old_pubkey,
            new_pubkey,
            device_pseudonym,
            ..
        } if device_pseudonym == state.device_pseudonym => Some((old_pubkey, new_pubkey)),
        _ => None,
    })?;
    (old == bootstrap && new == operational).then_some(operational)
}

pub(super) fn completed_recovery_reply(
    chain: &[ControlRecord],
    roster: &RosterState,
    pseudonym: &[u8; 16],
) -> serde_json::Value {
    json!({
        "complete": true,
        "keyEpoch": roster.key_epoch,
        "controlSeq": roster.head_seq,
        "detail": "The bootstrap key was replaced by a fresh operational key.",
        "otherDevices": other_enrolled_devices(chain, roster, pseudonym),
        "otherDevicesNotice": OTHER_DEVICES_NOTICE,
    })
}

fn add_recovered_fields(
    reply: &mut serde_json::Value,
    account: &str,
    pseudonym: [u8; 16],
    bmks: &[(u32, [u8; 32])],
) {
    reply["account"] = json!(account);
    reply["devicePseudonym"] = json!(hex16(&pseudonym));
    reply["recoveredEpochs"] = json!(bmks.iter().map(|(epoch, _)| *epoch).collect::<Vec<_>>());
}

fn quota_below_used_refusal(error: &cloud::CloudError) -> Option<(String, String)> {
    let cloud::CloudError::Rejected(409, body) = error else {
        return None;
    };
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    if body["code"] != "quota_below_used_bytes" {
        return None;
    }
    let detail: serde_json::Map<_, _> = ["usedBytes", "quotaBytes"]
        .into_iter()
        .filter_map(|field| {
            body["detail"][field]
                .as_u64()
                .map(|n| (field.into(), json!(n)))
        })
        .collect();
    Some((
        "quota_below_used".into(),
        json!({
            "message": "The quota cannot be lowered below the bytes already stored.",
            "detail": detail,
        })
        .to_string(),
    ))
}

#[cfg(test)]
#[test]
fn quota_below_used_omits_detail_missing_from_an_older_worker() {
    let old = cloud::CloudError::Rejected(409, r#"{"code":"quota_below_used_bytes"}"#.into());
    let (code, payload) = quota_below_used_refusal(&old).unwrap();
    assert_eq!(code, "quota_below_used");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&payload).unwrap()["detail"],
        json!({})
    );
    assert!(quota_below_used_refusal(&cloud::CloudError::Rejected(
        409,
        r#"{"code":"other","message":"quota_below_used_bytes"}"#.into(),
    ))
    .is_none());
}

fn reset_displaced(
    chain: &[engram_core::control::ControlRecord],
    reset: &engram_core::control::ControlRecord,
    wire: &[u8],
) -> bool {
    use engram_core::control::{record_hash, record_to_bytes, RecordBody};
    let Ok(seq) = usize::try_from(reset.seq) else {
        return false;
    };
    // Signed records bind their sequence; verifying the chain already proved
    // there cannot be another record at that position.
    matches!(reset.body, RecordBody::RecoveryReset { .. })
        && seq > 0
        && chain
            .get(seq - 1)
            .is_some_and(|parent| record_hash(parent) == reset.parent)
        && chain
            .get(seq)
            .is_some_and(|record| record_to_bytes(record) != wire)
}

pub(super) fn retire_superseded_recovery_for_join(
    store: &engram_store::EngramStore,
    chain: &[engram_core::control::ControlRecord],
    roster: &engram_core::control::RosterState,
) -> Result<(), (String, String)> {
    use engram_core::control::{record_from_bytes, record_to_bytes, RecordBody};
    let Some(pending) = store.pending_recovery_confirm().map_err(store_error)? else {
        return Ok(());
    };
    let Some((reset, wire)) = pending
        .reset_record
        .as_deref()
        .and_then(|wire| record_from_bytes(wire).map(|reset| (reset, wire)))
    else {
        return Ok(());
    };
    if pending.account_id == roster.account_id
        && pending.rekey_record.is_none()
        && (reset_displaced(chain, &reset, wire)
            || (matches!(reset.body, RecordBody::RecoveryReset { .. })
                && roster.key_epoch > pending.key_epoch
                && chain.iter().any(|record| record_to_bytes(record) == wire)))
    {
        store
            .retire_pending_recovery_reset(roster.account_id, wire)
            .map_err(store_error)?;
    }
    Ok(())
}
