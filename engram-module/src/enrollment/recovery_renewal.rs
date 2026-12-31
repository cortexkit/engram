use super::recovery_seal::{clear_moved_recovery_state, current_copy, RecoverySealKey};
use super::revoke::read_revoke_chain;
use super::{admit_control_record, cloud_route_error, ensure_worker_token_resyncing, fill_random};
use crate::cloud::CloudTarget;
use crate::keystore::{
    ceremony_failure, CompletedRecoveryCheck, Keystore, KeystoreFile, PersistedState,
    RecoveryRenewalJournal, RecoveryRenewalState,
};
use crate::EngramState;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody, RosterState};
use engram_core::recovery_derivation::{derive_recovery_renewal, RecoveryRenewalMaterial};
use engram_core::wrapper::{parse_wrapper_frame, WrapperFrame};
use engram_store::EngramStore;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

type Refusal = (String, String);
const DAILY: Duration = Duration::from_secs(24 * 60 * 60);
const HOURLY: Duration = Duration::from_secs(60 * 60);
const FIRST_RETRY: Duration = Duration::from_secs(2 * 60);
const MAX_RETRY: Duration = Duration::from_secs(30 * 60);
/// How soon to look again while a recovery on this computer is unfinished.
const AFTER_RECOVERY: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    Done,
    NotDue,
    /// Put off until the recovery that is running here has finished.
    RecoveryUnfinished,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RecoveryHealth {
    DifferentKey,
    NoLocalKey,
    Due,
}

pub(crate) const NO_LOCAL_KEY_CODE: &str = "recovery_key_none";
pub(crate) const NO_LOCAL_KEY_SENTENCE: &str = "This computer has no recovery key. If it's lost, its sign-ins and saved keys can't come back from the backup.";

impl RecoveryHealth {
    pub(crate) fn detail(self) -> &'static str {
        match self {
            Self::DifferentKey => "Your backups open with the recovery key of another computer, not with this one's, so keep that key or import it here.",
            Self::NoLocalKey => NO_LOCAL_KEY_SENTENCE,
            Self::Due => "Backup recovery uses an old recovery key",
        }
    }
}

pub(crate) fn health(state: &PersistedState) -> Option<RecoveryHealth> {
    if state.cloud_purged || !state.cloud_account {
        return None;
    }
    if state
        .unknown
        .completed_recovery_check()
        .is_some_and(|check| check.local_key_id.is_none())
        && state
            .current_recovery_frame()
            .is_some_and(|frame| frame.recovery_key_id.is_some())
    {
        return Some(RecoveryHealth::NoLocalKey);
    }
    let copy_id = parse_wrapper_frame(&state.wrapper_wire)
        .ok()?
        .recovery_key_id?;
    let recovery = state.unknown.recovery_renewal();
    if recovery.different_key || recovery.last_matched_id.is_some_and(|id| id != copy_id) {
        Some(RecoveryHealth::DifferentKey)
    } else if recovery
        .journal
        .is_some_and(|row| row.recovery_key_id != copy_id)
    {
        Some(RecoveryHealth::Due)
    } else {
        None
    }
}

pub(crate) async fn run(state: Arc<EngramState>) {
    let mut delay = Duration::ZERO;
    let mut retry = FIRST_RETRY;
    let mut startup = true;
    let mut enrollment = state
        .keystore
        .as_ref()
        .map(KeystoreFile::subscribe_enrollment_changes);
    loop {
        let changed = tokio::select! {
            _ = wait_for_check(delay) => false,
            _ = async {
                if let Some(enrollment) = &mut enrollment { let _ = enrollment.changed().await; }
                else { std::future::pending::<()>().await; }
            } => true,
        };
        let for_check = Arc::clone(&state);
        let result = tokio::task::spawn_blocking(move || {
            let state = for_check;
            let result = check_scheduled(&state, changed);
            // These other maintenance steps keep their startup and daily cadence,
            // rather than making cloud requests on each local recovery-key check.
            if startup || changed || result == Ok(Checked::Done) {
                if let Err((code, detail)) = state.take_old_entry_off() {
                    tracing::warn!(
                        code = %code,
                        detail = %detail,
                        "this computer's earlier entry is still on the account's list; trying again \
                         tomorrow"
                    );
                }
                state.finish_owed_key_change();
            }
            state.refresh_health_cache();
            if result == Ok(Checked::Done) {
                state.backup_activity.notify();
            }
            result
        })
        .await
        .unwrap_or_else(|error| Err(("recovery_check_stopped".into(), error.to_string())));
        if result == Ok(Checked::Done) {
            if let Some(published) = super::device_name::publish_in_background(&state) {
                let _ = published.await;
            }
        }
        startup = false;
        delay = match result {
            Ok(Checked::RecoveryUnfinished) => AFTER_RECOVERY,
            Ok(Checked::Done | Checked::NotDue) => {
                retry = FIRST_RETRY;
                HOURLY
            }
            Err((code, detail)) => {
                tracing::warn!(code = %code, detail = %detail, "the check of the recovery key did not finish");
                let delay = retry;
                retry = (retry * 2).min(MAX_RETRY);
                delay
            }
        };
    }
}

async fn wait_for_check(delay: Duration) {
    // A laptop can spend most of a long wait asleep while Tokio's clock
    // stands still. Recheck wall time without making any vault or cloud call.
    const CLOCK_LOOK: Duration = Duration::from_secs(2 * 60);
    let instant = tokio::time::Instant::now() + delay;
    let wall = crate::backup_app::now_ms();
    let delay_ms = delay.as_millis() as u64;
    while let Some(left) = instant.checked_duration_since(tokio::time::Instant::now()) {
        let wall_left = crate::backup_app::now_ms()
            .checked_sub(wall)
            .map_or(0, |elapsed| delay_ms.saturating_sub(elapsed));
        let sleep = left.min(CLOCK_LOOK).min(Duration::from_millis(wall_left));
        if sleep.is_zero() {
            break;
        }
        tokio::time::sleep(sleep).await;
    }
}

fn recovery_check_due(
    check: Option<CompletedRecoveryCheck>,
    key_id: Option<[u8; 16]>,
    now_ms: u64,
) -> bool {
    check.is_none_or(|check| {
        check.local_key_id != key_id
            || now_ms
                .checked_sub(check.at_ms)
                .is_none_or(|age| age >= DAILY.as_millis() as u64)
    })
}

pub(super) fn check_scheduled(
    state: &EngramState,
    enrollment_changed: bool,
) -> Result<Checked, Refusal> {
    check_enrollment_inner(state, &serde_json::Value::Null, Some(enrollment_changed))
}

#[cfg(test)]
pub(crate) fn check_enrollment(state: &EngramState) -> Result<Checked, Refusal> {
    check_enrollment_for(state, &serde_json::Value::Null)
}

/// The same check for a request, which may name its own server in a development
/// build.
pub(super) fn check_enrollment_for(
    state: &EngramState,
    params: &serde_json::Value,
) -> Result<Checked, Refusal> {
    check_enrollment_inner(state, params, None)
}

fn check_enrollment_inner(
    state: &EngramState,
    params: &serde_json::Value,
    scheduled: Option<bool>,
) -> Result<Checked, Refusal> {
    let skipped = if scheduled.is_some() {
        Checked::NotDue
    } else {
        Checked::Done
    };
    let (Some(kf), Some(store), Some(ks)) = (
        state.keystore.as_ref(),
        state.store.as_ref(),
        state.enrollment_checked()?,
    ) else {
        return Ok(skipped);
    };
    // Installing a recovered enrollment wakes this check while the recovery
    // still has a step to go. If it locked the copy to the vault's new key now,
    // repeating an interrupted recovery with the old key could no longer open
    // it. The recovery is recorded before its enrollment is installed, so it
    // has to be read after the enrollment.
    if store
        .pending_recovery_confirm()
        .map_err(crate::store_error)?
        .as_ref()
        .is_some_and(super::has_recovery_witness)
    {
        return Ok(Checked::RecoveryUnfinished);
    }
    if ks.cloud_purged || !ks.is_cloud_enrollment() {
        return Ok(skipped);
    }
    let observed = if let Some(force) = scheduled {
        let key = state.recovery_seal_key();
        let id = match &key {
            Ok(key) => Some(key.id),
            Err((code, _)) if code == "recovery_key_missing" => None,
            Err(error) => return Err(error.clone()),
        };
        let last = ks.persisted().unknown.completed_recovery_check();
        if !force && !recovery_check_due(last, id, crate::backup_app::now_ms()) {
            return Ok(Checked::NotDue);
        }
        Some((key, id))
    } else {
        None
    };
    let Some(target) = state.cloud_target_for_read(params)? else {
        return Ok(skipped);
    };
    ensure_worker_token_resyncing(&target, &ks, Some(kf)).map_err(cloud_route_error)?;
    let ks = kf
        .load()
        .map_err(ceremony_failure)?
        .ok_or_else(enrollment_changed)?;
    let (account, device, keyset) = (ks.account_id, ks.device_pseudonym, ks.keyset_id);
    check_all(&target, kf, store, ks, || match &observed {
        Some((Ok(key), _)) => Ok(RecoverySealKey {
            id: key.id,
            key: key.key.clone(),
        }),
        Some((Err(error), _)) => Err(error.clone()),
        None => state.recovery_seal_key(),
    })?;
    if let Some((_, id)) = observed {
        kf.record_completed_recovery_check(
            account,
            device,
            keyset,
            CompletedRecoveryCheck {
                at_ms: crate::backup_app::now_ms(),
                local_key_id: id,
            },
        )
        .map_err(ceremony_failure)?;
    }
    Ok(Checked::Done)
}

/// The start-up and daily check: renew a format-2 copy whose vault key
/// changed, then, for a format-1 copy, record whether backup recovery can
/// move to the vault's recovery key.
pub(super) fn check_all(
    target: &CloudTarget,
    kf: &KeystoreFile,
    store: &EngramStore,
    ks: Keystore,
    get_key: impl Fn() -> Result<RecoverySealKey, Refusal>,
) -> Result<(), Refusal> {
    check(target, kf, store, ks, &get_key)?;
    let ks = kf
        .load()
        .map_err(ceremony_failure)?
        .ok_or_else(enrollment_changed)?;
    if super::recovery_seal::uses_vault_key(&ks.wrapper_wire) {
        return Ok(());
    }
    super::recovery_move::observe_gate(target, kf, &ks, &get_key).map(|_| ())
}

pub(super) fn enrollment_changed() -> Refusal {
    (
        "keystore_changed".into(),
        "the enrollment changed during the recovery key check".into(),
    )
}

pub(super) fn cache_copy(
    target: &CloudTarget,
    kf: &KeystoreFile,
    store: &EngramStore,
    ks: &Keystore,
    chain: &[ControlRecord],
    roster: &RosterState,
) -> Result<WrapperFrame, Refusal> {
    let (wire, frame) = current_copy(target, chain, roster)?;
    if ks.wrapper_locator != roster.wrapper_locator
        || ks.wrapper_wire != wire
        || ks.control_head != roster.head
        || ks.verified_key_epoch != Some(roster.key_epoch)
        || ks
            .verified_recovery_copy()
            .is_none_or(|copy| copy.locator != roster.wrapper_locator || copy.ct_hash.is_none())
    {
        kf.advance_verified_roster_with_copy(roster, None, Some(wire), None)
            .map_err(ceremony_failure)?;
    }
    if frame.recovery_key_id.is_some() {
        clear_moved_recovery_state(store, kf, ks.account_id)?;
    }
    Ok(frame)
}

fn derive(ks: &Keystore, row: RecoveryRenewalJournal, epoch: u32) -> RecoveryRenewalMaterial {
    derive_recovery_renewal(
        &ks.device_seed,
        &ks.account_id,
        &ks.keyset_id,
        &row.derivation_seed,
        epoch,
    )
}

pub(super) fn journal_landed(
    ks: &Keystore,
    row: RecoveryRenewalJournal,
    chain: &[ControlRecord],
) -> bool {
    let signer = SigningKey::from_bytes(&ks.device_seed)
        .verifying_key()
        .to_bytes();
    chain.iter().rev().any(|record| {
        if let RecordBody::RecoveryRenew {
            new_wrapper_locator,
            wrapper_epoch,
            ..
        } = record.body
        {
            // The timestamp and parent can differ after restarting. The
            // signer and journal-derived locator identify this upload instead.
            record.signer_pubkey == signer
                && new_wrapper_locator == derive(ks, row, wrapper_epoch).wrapper_locator
        } else {
            false
        }
    })
}

pub(super) fn check(
    target: &CloudTarget,
    kf: &KeystoreFile,
    store: &EngramStore,
    ks: Keystore,
    get_key: impl FnOnce() -> Result<RecoverySealKey, Refusal>,
) -> Result<(), Refusal> {
    let (chain, roster) = read_revoke_chain(target, &ks)?;
    // A computer with paused backups and no active conversation may read the
    // signed history nowhere else.
    if kf
        .observe_cloud_wipe(ks.account_id, ks.device_pseudonym, &chain)
        .map_err(ceremony_failure)?
    {
        crate::SESSION_WRITER_WAKE.notify_one();
    }
    super::key_change::observe(kf, ks.account_id, &chain);
    let frame = cache_copy(target, kf, store, &ks, &chain, &roster)?;
    let Some(copy_id) = frame.recovery_key_id else {
        return Ok(());
    };
    let ks = kf
        .load()
        .map_err(ceremony_failure)?
        .ok_or_else(enrollment_changed)?;
    if ks.control_head != roster.head || ks.wrapper_locator != roster.wrapper_locator {
        return Err(enrollment_changed());
    }
    let mut recovery = ks.recovery_renewal();
    if let Some(row) = recovery
        .journal
        .filter(|row| journal_landed(&ks, *row, &chain))
    {
        let next = RecoveryRenewalState::matched(row.recovery_key_id);
        kf.update_recovery_renewal(&ks, roster.wrapper_locator, recovery, next)
            .map_err(ceremony_failure)?;
        recovery = next;
    }

    // A locked vault or one changing its recovery key supplies no observation.
    // Keep the journal and the last known match until the next check.
    let Ok(key) = get_key() else {
        return Ok(());
    };
    let next = if key.id == copy_id {
        RecoveryRenewalState::matched(copy_id)
    } else if recovery.last_matched_id != Some(copy_id) {
        RecoveryRenewalState {
            journal: None,
            different_key: true,
            ..recovery
        }
    } else {
        let journal =
            if let Some(row) = recovery.journal.filter(|row| row.recovery_key_id == key.id) {
                row
            } else {
                // A locator that already holds ciphertext cannot be reused under
                // another vault key. Persist the replacement seed before uploading.
                let mut derivation_seed = [0; 32];
                fill_random(&mut derivation_seed)?;
                RecoveryRenewalJournal {
                    derivation_seed,
                    recovery_key_id: key.id,
                }
            };
        RecoveryRenewalState {
            journal: Some(journal),
            different_key: false,
            ..recovery
        }
    };
    let Some(row) = next.journal else {
        drop(key);
        return kf
            .update_recovery_renewal(&ks, roster.wrapper_locator, recovery, next)
            .map_err(ceremony_failure);
    };
    let at = Current {
        target,
        kf,
        store,
        ks: &ks,
        chain: &chain,
        roster: &roster,
    };
    renew(at, recovery, next, row, key).map_err(RenewFailure::into_refusal)
}

/// The verified account state a renewal starts from.
pub(super) struct Current<'a> {
    pub(super) target: &'a CloudTarget,
    pub(super) kf: &'a KeystoreFile,
    pub(super) store: &'a EngramStore,
    pub(super) ks: &'a Keystore,
    pub(super) chain: &'a [ControlRecord],
    pub(super) roster: &'a RosterState,
}

pub(super) enum RenewFailure {
    /// The Worker refused the append because these active computers have not
    /// reported a control reader that decodes RecoveryRenew. Nothing landed.
    ReadersNotReady(Vec<[u8; 16]>),
    Refused(Refusal),
}

impl From<Refusal> for RenewFailure {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl RenewFailure {
    pub(super) fn into_refusal(self) -> Refusal {
        match self {
            Self::ReadersNotReady(_) => (
                "readers_not_ready".into(),
                "Another computer must update before backups use your vault's recovery key".into(),
            ),
            Self::Refused(refusal) => refusal,
        }
    }
}

/// The computers a `readers_not_ready` append refusal names, or `None` for
/// any other outcome.
fn readers_not_ready(error: &crate::cloud::CloudError) -> Option<Vec<[u8; 16]>> {
    let crate::cloud::CloudError::Rejected(409, body) = error else {
        return None;
    };
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    if body["code"] != "readers_not_ready" {
        return None;
    }
    body["detail"]["computers"]
        .as_array()?
        .iter()
        .map(|id| id.as_str().and_then(crate::hex_to_16))
        .collect()
}

/// Persist `next` (whose journal names the seed and vault key id), upload the
/// copy it derives, append RecoveryRenew and reconcile against the chain. A
/// lost reply or a competing append is settled by reading the chain back.
pub(super) fn renew(
    at: Current<'_>,
    recovery: RecoveryRenewalState,
    next: RecoveryRenewalState,
    row: RecoveryRenewalJournal,
    key: RecoverySealKey,
) -> Result<(), RenewFailure> {
    let Current {
        target,
        kf,
        store,
        ks,
        chain,
        roster,
    } = at;
    kf.update_recovery_renewal(ks, roster.wrapper_locator, recovery, next)
        .map_err(ceremony_failure)?;
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let record = upload_copy(target, ks, chain, roster, row, key, &signer)?;
    let append = target.control_append(
        ks.account_id,
        &signer,
        roster.head,
        control::record_to_bytes(&record),
    );
    let (current_chain, current_roster) = read_revoke_chain(target, ks)?;
    let landed = journal_landed(ks, row, &current_chain);
    if !landed && current_roster.head == roster.head {
        return Err(match append {
            Err(error) => match readers_not_ready(&error) {
                Some(computers) => RenewFailure::ReadersNotReady(computers),
                None => RenewFailure::Refused(cloud_route_error(error)),
            },
            Ok(_) => RenewFailure::Refused((
                "recovery_renew_reconcile_failed".into(),
                "the verified chain does not contain the recovery renewal".into(),
            )),
        });
    }

    let current_frame = cache_copy(target, kf, store, ks, &current_chain, &current_roster)?;
    if landed || current_frame.recovery_key_id == Some(row.recovery_key_id) {
        kf.update_recovery_renewal(
            ks,
            current_roster.wrapper_locator,
            next,
            RecoveryRenewalState::matched(row.recovery_key_id),
        )
        .map_err(ceremony_failure)?;
    } else if current_roster.wrapper_locator != roster.wrapper_locator {
        // Another operation changed the current copy. Do not retry this
        // renewal against the new locator.
        // Keep the old match until a subsequent check sees the vault match.
        kf.update_recovery_renewal(
            ks,
            current_roster.wrapper_locator,
            next,
            RecoveryRenewalState {
                journal: None,
                ..next
            },
        )
        .map_err(ceremony_failure)?;
    }
    Ok(())
}

fn upload_copy(
    target: &CloudTarget,
    ks: &Keystore,
    chain: &[ControlRecord],
    roster: &RosterState,
    row: RecoveryRenewalJournal,
    key: RecoverySealKey,
    signer: &SigningKey,
) -> Result<ControlRecord, Refusal> {
    ks.require_bmks_through(roster.key_epoch)?;
    // Iterate the verified commitments, not the vault's storage order. Keys
    // staged for an uncommitted rotation must not change a resumed upload.
    let mut bmks = Zeroizing::new(Vec::with_capacity(roster.bmk_commitments.len()));
    for (epoch, commitment) in &roster.bmk_commitments {
        let bmk = ks.bmk_ref_for_epoch(*epoch).ok_or((
            "keys_out_of_date".into(),
            crate::keystore::KEYS_OUT_OF_DATE_MESSAGE.into(),
        ))?;
        if control::bmk_commitment(&ks.keyset_id, *epoch, bmk) != *commitment {
            return Err((
                "chain_invalid".into(),
                "a backup key does not match the verified chain".into(),
            ));
        }
        bmks.push((*epoch, *bmk));
    }
    let material = derive(ks, row, roster.key_epoch);
    let signing_key = SigningKey::from_bytes(&material.recovery_signing_seed);
    let payload = engram_core::account::build_wrapper_payload(
        &ks.keyset_id,
        &bmks,
        &signing_key,
        &control::record_hash(&chain[0]),
    );
    let wire = engram_core::wrapper::seal_wrapper_v2(
        &key.key,
        &ks.account_id,
        &ks.keyset_id,
        roster.key_epoch,
        key.id,
        material.wrapper_nonce,
        &payload,
    )
    .map_err(|_| {
        (
            "recovery_renew_failed".into(),
            "could not seal the recovery copy".into(),
        )
    })?;
    drop(key);
    let record = control::sign_record(
        roster.head,
        roster.head_seq + 1,
        signer,
        RecordBody::RecoveryRenew {
            new_recovery_authority_pubkey: signing_key.verifying_key().to_bytes(),
            new_wrapper_locator: material.wrapper_locator,
            new_wrapper_ct_hash: *blake3::hash(&wire).as_bytes(),
            wrapper_epoch: roster.key_epoch,
            ts: crate::now_micros(),
        },
    );
    admit_control_record(
        chain,
        &record,
        "recovery_renew_refused",
        "the recovery renewal",
    )?;
    target
        .put_rotation_wrapper(
            &ks.account_id,
            signer,
            &material.wrapper_locator,
            &wire,
            u64::from(roster.key_epoch),
        )
        .map_err(cloud_route_error)?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_renewal_uses_wall_time_and_the_vault_key_id() {
        let day = 86_400_000;
        let key = Some([1; 16]);
        let last = Some(CompletedRecoveryCheck {
            at_ms: day,
            local_key_id: key,
        });
        assert!(recovery_check_due(None, key, day));
        assert!(!recovery_check_due(last, key, day * 2 - 1));
        assert!(recovery_check_due(last, key, day * 2));
        assert!(recovery_check_due(last, key, day - 1));
        assert!(recovery_check_due(last, Some([2; 16]), day));
        assert!(recovery_check_due(last, None, day));
    }
}
