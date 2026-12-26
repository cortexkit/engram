use super::recovery_seal::{clear_moved_recovery_state, current_copy, RecoverySealKey};
use super::revoke::read_revoke_chain;
use super::{admit_control_record, cloud_route_error, ensure_worker_token_resyncing, fill_random};
use crate::cloud::CloudTarget;
use crate::keystore::{
    ceremony_failure, Keystore, KeystoreFile, PersistedState, RecoveryRenewalJournal,
    RecoveryRenewalState,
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
/// How soon to look again while a recovery on this computer is unfinished.
const AFTER_RECOVERY: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    Done,
    /// Put off until the recovery that is running here has finished.
    RecoveryUnfinished,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RecoveryHealth {
    DifferentKey,
    Due,
}

impl RecoveryHealth {
    pub(crate) fn detail(self) -> &'static str {
        match self {
            Self::DifferentKey => "Your backups open with the recovery key of another computer, not with this one's, so keep that key or import it here.",
            Self::Due => "Backup recovery uses an old recovery key",
        }
    }
}

pub(crate) fn health(state: &PersistedState) -> Option<RecoveryHealth> {
    if state.cloud_purged || !state.cloud_account {
        return None;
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
    let mut timer = daily_timer();
    let mut enrollment = state
        .keystore
        .as_ref()
        .map(KeystoreFile::subscribe_enrollment_changes);
    loop {
        // Check a new enrollment without waiting until tomorrow's tick.
        tokio::select! {
            _ = timer.tick() => {},
            _ = async {
                if let Some(enrollment) = &mut enrollment { let _ = enrollment.changed().await; }
                else { std::future::pending::<()>().await; }
            } => {},
        }
        let state = Arc::clone(&state);
        let result = tokio::task::spawn_blocking(move || {
            let result = check_enrollment(&state);
            if let Err((code, detail)) = state.take_old_entry_off() {
                tracing::warn!(
                    code = %code,
                    detail = %detail,
                    "this computer's earlier entry is still on the account's list; trying again \
                    tomorrow"
                );
            }
            // The schedule does the same later. At a start, a removal that a
            // crash interrupted goes on at once.
            state.finish_owed_key_change();
            state.refresh_health_cache();
            result
        })
        .await;
        match result {
            Ok(Ok(Checked::RecoveryUnfinished)) => timer.reset_after(AFTER_RECOVERY),
            Ok(Err((code, detail))) => tracing::warn!(
                code = %code,
                detail = %detail,
                "the check of the recovery key did not finish"
            ),
            _ => {}
        }
    }
}

fn daily_timer() -> tokio::time::Interval {
    let mut timer = tokio::time::interval(DAILY);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    timer
}

pub(crate) fn check_enrollment(state: &EngramState) -> Result<Checked, Refusal> {
    check_enrollment_for(state, &serde_json::Value::Null)
}

/// The same check for a request, which may name its own server in a development
/// build.
pub(super) fn check_enrollment_for(
    state: &EngramState,
    params: &serde_json::Value,
) -> Result<Checked, Refusal> {
    let (Some(kf), Some(store), Some(ks)) = (
        state.keystore.as_ref(),
        state.store.as_ref(),
        state.enrollment_checked()?,
    ) else {
        return Ok(Checked::Done);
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
        return Ok(Checked::Done);
    }
    let Some(target) = state.cloud_target_for_read(params)? else {
        return Ok(Checked::Done);
    };
    ensure_worker_token_resyncing(&target, &ks, Some(kf)).map_err(cloud_route_error)?;
    let ks = kf
        .load()
        .map_err(ceremony_failure)?
        .ok_or_else(enrollment_changed)?;
    check_all(&target, kf, store, ks, || state.recovery_seal_key())?;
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

    #[tokio::test(start_paused = true)]
    async fn recovery_renewal_timer_checks_at_start_and_daily() {
        let start = tokio::time::Instant::now();
        let mut timer = daily_timer();
        assert_eq!(timer.tick().await, start);
        assert_eq!(timer.tick().await - start, Duration::from_secs(86_400));
        assert_eq!(timer.tick().await - start, Duration::from_secs(172_800));
    }
}
