use super::recovery_seal::{CopySeal, RecoverySealKey, SealPlan};
use super::{genesis_confirmation, has_recovery_witness};
use crate::keystore::ceremony::lock as ceremony_lock;
use crate::keystore::RecoveryRenewalJournal;
use crate::*;
use engram_core::control;

pub(super) enum RecoveryRekeyMode<'a> {
    LegacyConfirmation {
        key_epoch: u32,
    },
    OneCall {
        generation_at: Option<([u8; 32], u32)>,
        restore_prefix: Option<&'a [control::ControlRecord]>,
    },
}

/// A restore token has a read budget independent of the device token. Read
/// back the known tip and its successors, verifying the entire joined chain,
/// rather than downloading a large account history after each write.
pub(super) fn read_restore_recovery_chain(
    target: &cloud::CloudTarget,
    account: [u8; 16],
    prefix: &[control::ControlRecord],
) -> Result<Vec<control::ControlRecord>, (String, String)> {
    let get = |from| {
        target
            .get_chain_with_account_jwt(&account, from)
            .map_err(|error| {
                super::lifecycle::restore_cloud_rate(&error).unwrap_or_else(|| {
                    (
                        "restore_cloud_unavailable".into(),
                        "Cloud backup storage could not verify the selected backup or its hold."
                            .into(),
                    )
                })
            })
    };
    if let Some(tip) = prefix.last() {
        let wires = get(tip.seq)?;
        if wires
            .first()
            .is_some_and(|wire| *wire == control::record_to_bytes(tip))
        {
            let mut records = prefix.to_vec();
            let tail: Option<Vec<_>> = wires
                .iter()
                .skip(1)
                .map(|wire| control::record_from_bytes(wire))
                .collect();
            if let Some(tail) = tail {
                records.extend(tail);
                if control::verify_chain(&records).is_ok_and(|roster| roster.account_id == account)
                {
                    return Ok(records);
                }
            }
        }
    }
    decode_verified_chain(&get(0)?)
}

pub(super) fn recovery_generation(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    verified_head: [u8; 32],
) -> Result<u32, (String, String)> {
    let synced = target.sync_state(ks).map_err(cloud_route_error)?;
    if synced.current_head != verified_head {
        return Err((
            "recovery_rekey_conflict".into(),
            "The account history changed before the recovery key exchange.".into(),
        ));
    }
    u32::try_from(synced.account_generation).map_err(|_| {
        (
            "cloud_sync_failed".into(),
            "The backup account generation exceeds the client range.".into(),
        )
    })
}

pub(crate) fn derive_rotation_bytes<const N: usize>(
    ks: &keystore::Keystore,
    derivation_seed: &[u8; 32],
    new_epoch: u32,
    label: &[u8],
) -> [u8; N] {
    derive_device_keyed_bytes(
        ROTATION_DERIVATION_CONTEXT,
        &ks.device_seed,
        &ks.account_id,
        &ks.keyset_id,
        derivation_seed,
        new_epoch,
        label,
    )
}

pub(crate) fn derived_rotation_code(
    ks: &keystore::Keystore,
    derivation_seed: &[u8; 32],
    new_epoch: u32,
) -> zeroize::Zeroizing<String> {
    engram_core::wrapper::generate_code(&derive_rotation_bytes(
        ks,
        derivation_seed,
        new_epoch,
        b"recovery-code",
    ))
}

pub(crate) fn pending_rotation_response(
    ks: &keystore::Keystore,
    pending: &engram_store::PendingRecoveryConfirm,
) -> Result<serde_json::Value, (String, String)> {
    if pending.account_id != ks.account_id {
        return Err((
            "rotation_state_invalid".into(),
            "pending recovery confirmation belongs to another account".into(),
        ));
    }
    let mut response = json!({
        "revoked": true,
        "rotation": "landed",
        "keyEpoch": pending.key_epoch,
        "complete": false,
        "recoveryConfirmationRequired": true,
        "detail": "type the recovery code again with engram.recovery_confirm before treating rotation as complete",
    });
    if let Some(seed) = pending.derivation_seed {
        let code = derived_rotation_code(ks, &seed, pending.key_epoch);
        let normalized = engram_core::wrapper::normalize_code(&code)
            .map_err(|error| ("rotation_state_invalid".into(), format!("{error:?}")))?;
        if *blake3::hash(normalized.as_bytes()).as_bytes() != pending.code_hash {
            return Err((
                "rotation_state_invalid".into(),
                "pending recovery code no longer matches its derivation".into(),
            ));
        }
        response["recoveryCode"] = json!(code.as_str());
    }
    Ok(response)
}

fn legacy_rotation_confirmation(
    ks: &keystore::Keystore,
    pending: &engram_store::PendingRecoveryConfirm,
) -> Result<serde_json::Value, (String, String)> {
    if has_recovery_witness(pending)
        || !ks.genesis_recovery_confirmed
        || genesis_confirmation(ks, pending).is_some()
    {
        return Err((
            "recovery_confirmation_pending".into(),
            "finish the pending recovery confirmation before rotating account keys".into(),
        ));
    }
    pending_rotation_response(ks, pending)
}

pub(crate) struct DerivedRotationPayload {
    pub(crate) bmk: [u8; 32],
    pub(crate) code: Option<zeroize::Zeroizing<String>>,
    pub(crate) recovery_authority: [u8; 32],
    pub(crate) wrapper_locator: [u8; 32],
    pub(crate) wrapper_wire: Vec<u8>,
}

impl zeroize::ZeroizeOnDrop for DerivedRotationPayload {}

impl Drop for DerivedRotationPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bmk.zeroize();
    }
}

#[cfg(test)]
pub(crate) fn derive_rotation_payload(
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    derivation_seed: &[u8; 32],
    new_epoch: u32,
) -> Result<DerivedRotationPayload, (String, String)> {
    seal_rotation_payload(ks, chain, derivation_seed, new_epoch, None)
}

/// The parts of a rotation that come from its seed. None of them depends on
/// the key that locks the recovery copy.
struct RotationSecrets {
    bmk: zeroize::Zeroizing<[u8; 32]>,
    recovery_key: ed25519_dalek::SigningKey,
    wrapper_locator: [u8; 32],
}

fn rotation_secrets(
    ks: &keystore::Keystore,
    derivation_seed: &[u8; 32],
    new_epoch: u32,
) -> RotationSecrets {
    let bmk = zeroize::Zeroizing::new(derive_rotation_bytes(
        ks,
        derivation_seed,
        new_epoch,
        b"backup-master-key",
    ));
    let mut recovery_seed =
        derive_rotation_bytes(ks, derivation_seed, new_epoch, b"recovery-signing-seed");
    let recovery_key = ed25519_dalek::SigningKey::from_bytes(&recovery_seed);
    use zeroize::Zeroize;
    recovery_seed.zeroize();
    let locator_salt: [u8; 32] =
        derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-locator");
    let mut locator_material = Vec::with_capacity(48);
    locator_material.extend_from_slice(&locator_salt);
    locator_material.extend_from_slice(b"engram/v1/wrapper");
    RotationSecrets {
        bmk,
        recovery_key,
        wrapper_locator: *blake3::hash(&locator_material).as_bytes(),
    }
}

/// A rotation's recovery copy as an earlier attempt uploaded it, sealed with
/// the vault key `sealed_with`, or `None` if nothing was uploaded. Finishing
/// with it does not need that key.
fn uploaded_rotation_payload(
    ks: &keystore::Keystore,
    target: &cloud::CloudTarget,
    (derivation_seed, new_epoch): (&[u8; 32], u32),
    sealed_with: [u8; 16],
    signed_hash: Option<[u8; 32]>,
) -> Result<Option<DerivedRotationPayload>, (String, String)> {
    if let Some(previous_epoch) = new_epoch.checked_sub(1) {
        ks.require_bmks_through(previous_epoch)?;
    }
    let secrets = rotation_secrets(ks, derivation_seed, new_epoch);
    let Some(wrapper_wire) = target
        .get_wrapper_as_device(&secrets.wrapper_locator)
        .map_err(cloud_route_error)?
    else {
        return Ok(None);
    };
    let expected = engram_core::wrapper::parse_wrapper_frame(&wrapper_wire).is_ok_and(|frame| {
        frame.wrapper_epoch == new_epoch && frame.recovery_key_id == Some(sealed_with)
    }) && signed_hash
        .is_none_or(|hash| *blake3::hash(&wrapper_wire).as_bytes() == hash);
    if !expected {
        return Err((
            "recovery_key_unavailable".into(),
            "The recovery copy uploaded for this removal could not be verified".into(),
        ));
    }
    Ok(Some(DerivedRotationPayload {
        bmk: *secrets.bmk,
        code: None,
        recovery_authority: secrets.recovery_key.verifying_key().to_bytes(),
        wrapper_locator: secrets.wrapper_locator,
        wrapper_wire,
    }))
}

/// Continue under a changed vault key only if it is the one the person was
/// told about.
fn require_confirmed_key(
    key: &RecoverySealKey,
    renewal: Option<RecoveryRenewalJournal>,
) -> Result<(), (String, String)> {
    if renewal.is_some_and(|row| row.recovery_key_id == key.id) {
        Ok(())
    } else {
        Err(super::recovery_seal::key_changed_refusal())
    }
}

pub(super) fn seal_rotation_payload(
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    derivation_seed: &[u8; 32],
    new_epoch: u32,
    vault_key: Option<RecoverySealKey>,
) -> Result<DerivedRotationPayload, (String, String)> {
    if let Some(previous_epoch) = new_epoch.checked_sub(1) {
        // The payload below keeps every earlier epoch and adds the derived
        // key for new_epoch. Refuse before sealing (and therefore uploading)
        // if that recipe would leave any committed epoch out of the wrapper.
        ks.require_bmks_through(previous_epoch)?;
    }
    let genesis_hash = chain
        .first()
        .map(engram_core::control::record_hash)
        .ok_or(("chain_invalid".into(), "empty chain".into()))?;
    let RotationSecrets {
        bmk,
        recovery_key,
        wrapper_locator,
    } = rotation_secrets(ks, derivation_seed, new_epoch);
    let wrapper_nonce = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-nonce");

    // Reserve room for the new epoch before any key is copied in.
    let mut bmks = zeroize::Zeroizing::new(Vec::with_capacity(ks.bmks.len() + 1));
    bmks.extend(
        ks.bmks
            .iter()
            .filter(|(epoch, _)| *epoch < new_epoch)
            .copied(),
    );
    bmks.push((new_epoch, *bmk));
    let payload = engram_core::account::build_wrapper_payload(
        &ks.keyset_id,
        &bmks,
        &recovery_key,
        &genesis_hash,
    );
    let (wire, code) = if let Some(key) = vault_key {
        (
            engram_core::wrapper::seal_wrapper_v2(
                &key.key,
                &ks.account_id,
                &ks.keyset_id,
                new_epoch,
                key.id,
                wrapper_nonce,
                &payload,
            ),
            None,
        )
    } else {
        let code = derived_rotation_code(ks, derivation_seed, new_epoch);
        let salt = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-salt");
        (
            engram_core::wrapper::seal_wrapper(
                &code,
                &ks.account_id,
                &ks.keyset_id,
                new_epoch,
                engram_core::wrapper::ArgonParams::default(),
                salt,
                wrapper_nonce,
                &payload,
            ),
            Some(code),
        )
    };
    let wrapper_wire =
        wire.map_err(|error| ("rotation_failed".into(), format!("wrapper: {error:?}")))?;

    Ok(DerivedRotationPayload {
        bmk: *bmk,
        code,
        recovery_authority: recovery_key.verifying_key().to_bytes(),
        wrapper_locator,
        wrapper_wire,
    })
}

fn rotation_material_from_wal(
    state: &EngramState,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    row: &engram_store::RotationWalRow,
    (landed, renewal): (bool, Option<RecoveryRenewalJournal>),
) -> Result<RotationMaterial, (String, String)> {
    let stored = engram_core::control::record_from_bytes(&row.control_record).ok_or((
        "rotation_wal_invalid".into(),
        "stored KEY_ROTATE record is undecodable".into(),
    ))?;
    let seal = |key| seal_rotation_payload(ks, chain, &row.derivation_seed, row.new_epoch, key);
    let derived = match SealPlan::from_journal(row.seal_format, row.recovery_key_id)? {
        SealPlan::Code => seal(None)?,
        SealPlan::Vault(started_with) => match state.recovery_seal_key() {
            Ok(key) if key.id == started_with => seal(Some(key))?,
            key => {
                // A rotation that landed needs no recovery key to finish.
                if !landed {
                    require_confirmed_key(&key?, renewal)?;
                }
                let signed_hash = match stored.body {
                    engram_core::control::RecordBody::KeyRotate {
                        new_wrapper_ct_hash,
                        ..
                    } => Some(new_wrapper_ct_hash),
                    _ => None,
                };
                uploaded_rotation_payload(
                    ks,
                    target,
                    (&row.derivation_seed, row.new_epoch),
                    started_with,
                    signed_hash,
                )?
                .ok_or_else(super::recovery_seal::key_changed_refusal)?
            }
        },
    };
    let ts = match stored.body {
        engram_core::control::RecordBody::KeyRotate {
            new_key_epoch,
            new_wrapper_locator,
            new_wrapper_ct_hash,
            new_recovery_authority_pubkey,
            bmk_commitment,
            ts,
        } if new_key_epoch == row.new_epoch
            && new_wrapper_locator == derived.wrapper_locator
            && new_wrapper_ct_hash == *blake3::hash(&derived.wrapper_wire).as_bytes()
            && new_recovery_authority_pubkey == derived.recovery_authority
            && bmk_commitment
                == engram_core::control::bmk_commitment(
                    &ks.keyset_id,
                    row.new_epoch,
                    &derived.bmk,
                ) =>
        {
            ts
        }
        _ => {
            return Err((
                "rotation_wal_invalid".into(),
                "stored KEY_ROTATE does not match its device-keyed derivation".into(),
            ))
        }
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let expected = engram_core::control::sign_record(
        stored.parent,
        stored.seq,
        &signer,
        engram_core::control::RecordBody::KeyRotate {
            new_key_epoch: row.new_epoch,
            new_wrapper_locator: derived.wrapper_locator,
            new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
            new_recovery_authority_pubkey: derived.recovery_authority,
            bmk_commitment: engram_core::control::bmk_commitment(
                &ks.keyset_id,
                row.new_epoch,
                &derived.bmk,
            ),
            ts,
        },
    );
    if engram_core::control::record_to_bytes(&expected) != row.control_record {
        return Err((
            "rotation_wal_invalid".into(),
            "stored KEY_ROTATE signature or chain position changed".into(),
        ));
    }

    Ok(RotationMaterial {
        bmk: derived.bmk,
        code: derived.code.clone(),
        wrapper_locator: derived.wrapper_locator,
        wrapper_wire: derived.wrapper_wire.clone(),
        control_record: row.control_record.clone(),
    })
}

pub(crate) fn degraded_rotation_blocker(
    chain: &[engram_core::control::ControlRecord],
    locally_journaled: &[[u8; 32]],
) -> Option<serde_json::Value> {
    let revoke = super::key_change::owed_removals(chain)
        .find(|record| !locally_journaled.contains(&super::key_change::digest(record)))?;
    Some(json!({
        "name": "revocation_rotation_required",
        "severity": "loud",
        "message": "revoked device may retain pre-rotation keys; rotate to restore full protection",
        "revokeSeq": revoke.seq,
    }))
}

fn settle_superseded_revoke(
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
    store: &engram_store::EngramStore,
    roster: &engram_core::control::RosterState,
    id: [u8; 32],
    derivation_seed: [u8; 32],
    wal: Option<&engram_store::RotationWalRow>,
) -> Result<serde_json::Value, (String, String)> {
    // Save the winning epoch before unblocking the journal. Even an offline
    // retry must refuse to write with the losing computer's older keys.
    persist_verified_roster(kf, roster)?;
    let _ceremony = ceremony_lock();
    store
        .supersede_revoke_rotation(id, derivation_seed, wal)
        .map_err(store_error)?;
    ks.require_bmks_through(roster.key_epoch)?;
    Err((
        "rotation_conflict".into(),
        "another device rotated the backup keys after this revoke landed".into(),
    ))
}

/// Give a pending removal that started with the old recovery code a new seed
/// and the vault key `vault`, now that the account has moved to that key.
/// Finishing the prepared rotation instead would lock the account's only
/// recovery copy to a code that nobody has seen.
///
/// The old seed is what recreates that rotation's backup key, so it may go only
/// if the rotation can't reach the account any more. That is so when another
/// record already holds its position. It is also so when it was signed on the
/// current, moved history: it was never sent then, because every send first
/// checks that same history for the move. Builds that record no seal format
/// sent without that check, so for theirs only the first reason counts.
fn use_vault_key(
    store: &engram_store::EngramStore,
    journal: &mut engram_store::RevokeJournal,
    roster: &engram_core::control::RosterState,
    vault: [u8; 16],
) -> Result<(), (String, String)> {
    let wal = store.rotation_wal().map_err(store_error)?;
    if let Some(wal) = &wal {
        let signed = engram_core::control::record_from_bytes(&wal.control_record).ok_or((
            "rotation_wal_invalid".into(),
            "stored KEY_ROTATE record is undecodable".into(),
        ))?;
        let cannot_land = roster.head_seq >= signed.seq
            || (wal.seal_format.is_some() && roster.head == signed.parent);
        if wal.state != engram_store::RotationWalState::Prepared || !cannot_land {
            return Err((
                "rotation_unsettled".into(),
                "The key rotation prepared for this removal may still reach the account, so it was kept and nothing changed. Try again later.".into(),
            ));
        }
    }
    let seed = journal.derivation_seed.ok_or((
        "revoke_journal_invalid".into(),
        "the revoke did not record a rotation derivation input".into(),
    ))?;
    let mut next_seed = [0; 32];
    fill_random(&mut next_seed)?;
    {
        let _ceremony = ceremony_lock();
        store
            .replace_revoke_recovery_key(journal.id, seed, next_seed, vault, wal.as_ref())
            .map_err(store_error)?;
    }
    journal.derivation_seed = Some(next_seed);
    (journal.seal_format, journal.recovery_key_id) = SealPlan::Vault(vault).journal_fields();
    Ok(())
}

type VerifiedChain = (
    Vec<engram_core::control::ControlRecord>,
    engram_core::control::RosterState,
);

/// When the person said yes to a removal.
enum Answer<'a> {
    /// Just now, to this question.
    Now(&'a crate::approval::RevokePlan),
    /// Nobody was asked. Only tests of the removal itself may do that.
    #[cfg(test)]
    NotAsked,
    /// When the removal began. This run goes on with it in the background, and
    /// may do only what that answer still covers. `owed` if the history is
    /// known to wait for the key change.
    Earlier { owed: bool },
}

impl EngramState {
    /// The same rule before the person is asked, so that nobody agrees to a
    /// removal that is refused right afterwards. `noted` is this computer's
    /// record. It is enough to go on, but it can be behind, for example after
    /// the right key was imported. So the daily check, which asks nobody, runs
    /// once before a refusal. Returns what locks the copy now.
    pub(crate) fn vault_key_for_question(
        &self,
        params: &serde_json::Value,
        noted: &keystore::PersistedState,
        vault: [u8; 16],
    ) -> Result<CopySeal, (String, String)> {
        let outdated = |state: &keystore::PersistedState| {
            super::recovery_seal::vault_key_is_outdated(
                vault,
                CopySeal::cached(state),
                state.unknown.recovery_renewal().last_matched_id,
            )
        };
        if !outdated(noted) {
            return Ok(CopySeal::cached(noted));
        }
        let checked = super::recovery_renewal::check_enrollment_for(self, params);
        let now = self
            .keystore
            .as_ref()
            .map_or(Ok(None), |kf| kf.reporting_enrollment(false))
            .map_err(crate::state::enrollment_load_failure)?
            .ok_or_else(super::recovery_renewal::enrollment_changed)?;
        if outdated(&now.state) {
            return Err(checked
                .err()
                .unwrap_or_else(super::recovery_seal::outdated_key_refusal));
        }
        Ok(CopySeal::cached(&now.state))
    }

    /// This computer's recovery key, for a removal that keeps the backup keys. It
    /// seals nothing then, but the removed computer could go on reading every
    /// backup, so this is no way round importing the current key first. `None`
    /// if the vault has no recovery key, because then none is outdated.
    pub(crate) fn vault_key_of_a_removal_without_key_change(
        &self,
        copy: CopySeal,
    ) -> Result<Option<[u8; 16]>, (String, String)> {
        // An old recovery code can't be outdated.
        if !matches!(copy, CopySeal::Vault(_)) {
            return Ok(None);
        }
        match self.recovery_seal_key() {
            Ok(key) => Ok(Some(key.id)),
            Err((code, _)) if code == "recovery_key_missing" => Ok(None),
            Err(refusal) => Err(refusal),
        }
    }

    /// Refuse a removal while this computer's recovery key is one that the account
    /// has moved on from. A key change would even lock the recovery copy to it.
    /// This computer's record of the copy can be behind, so the daily check runs
    /// once before that answer is final.
    fn require_current_vault_key(
        &self,
        (target, kf, store): (
            &cloud::CloudTarget,
            &keystore::KeystoreFile,
            &engram_store::EngramStore,
        ),
        ks: keystore::Keystore,
        verified: VerifiedChain,
        vault: [u8; 16],
    ) -> Result<(keystore::Keystore, VerifiedChain), (String, String)> {
        let outdated = |ks: &keystore::Keystore, (chain, roster): &VerifiedChain| {
            let frame = super::recovery_seal::current_frame(target, chain, roster)?;
            Ok::<_, (String, String)>(super::recovery_seal::vault_key_is_outdated(
                vault,
                CopySeal::from(&frame),
                ks.recovery_renewal().last_matched_id,
            ))
        };
        if !outdated(&ks, &verified)? {
            return Ok((ks, verified));
        }
        let checked =
            super::recovery_renewal::check(target, kf, store, ks, || self.recovery_seal_key());
        let ks = self.enrollment_checked()?.ok_or((
            "not_enrolled".into(),
            "the keystore disappeared during the recovery key check".into(),
        ))?;
        let verified = super::revoke::read_revoke_chain(target, &ks)?;
        if outdated(&ks, &verified)? {
            return Err(checked
                .err()
                .unwrap_or_else(super::recovery_seal::outdated_key_refusal));
        }
        Ok((ks, verified))
    }

    /// The same for a removal that keeps the backup keys.
    fn require_no_outdated_key(
        &self,
        cloud: (
            &cloud::CloudTarget,
            &keystore::KeystoreFile,
            &engram_store::EngramStore,
        ),
        ks: keystore::Keystore,
        verified: VerifiedChain,
    ) -> Result<(keystore::Keystore, VerifiedChain), (String, String)> {
        let frame = super::recovery_seal::current_frame(cloud.0, &verified.0, &verified.1)?;
        match self.vault_key_of_a_removal_without_key_change(CopySeal::from(&frame))? {
            Some(vault) => self.require_current_vault_key(cloud, ks, verified, vault),
            None => Ok((ks, verified)),
        }
    }

    /// Remove a computer without asking anybody.
    #[cfg(test)]
    pub(crate) fn revoke(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.remove_computer(params, Answer::NotAsked)
    }

    /// Remove a computer after a person said yes to `approved`. The question is
    /// the only thing that stands before a removal, so without one this refuses.
    pub(crate) fn revoke_prepared(
        &self,
        params: &serde_json::Value,
        approved: Option<&crate::approval::RevokePlan>,
    ) -> Result<serde_json::Value, (String, String)> {
        let approved = approved.ok_or((
            "confirmation_required".into(),
            "a person has to confirm the removal of a computer".into(),
        ))?;
        self.remove_computer(params, Answer::Now(approved))
    }

    /// Go on with the removal in the journal without asking anybody again. This
    /// refuses if the removal never reached the account's history, or if the
    /// person would have to agree to something else by now.
    pub(super) fn resume_removal(&self, owed: bool) -> Result<serde_json::Value, (String, String)> {
        self.remove_computer(&json!({}), Answer::Earlier { owed })
    }

    fn remove_computer(
        &self,
        params: &serde_json::Value,
        answer: Answer<'_>,
    ) -> Result<serde_json::Value, (String, String)> {
        use super::revoke::{
            committed_revoke, prepare_revoke, read_revoke_chain, reconcile_revoke_error,
            resume_revoke, still_seals_a_copy,
        };

        // Capture and publish must not keep using an epoch while a revoke retires it.
        // A backup whose upload steps aside for this is made again under the new key.
        let _guard = match answer {
            // Only a look at how far the removal got. No upload has to stop for it.
            Answer::Earlier { owed: false } => RunGuard::acquire(self, RunKind::Lifecycle)?,
            _ => RunGuard::acquire_over_upload(self, RunKind::Lifecycle)?,
        };
        use crate::approval::RevokePlan;
        let mut plan = crate::approval::prepare_revoke(self, params)?;
        let check_plan = |plan: &RevokePlan| match answer {
            Answer::Now(approved) => approved.require_unchanged(plan),
            #[cfg(test)]
            Answer::NotAsked => Ok(()),
            Answer::Earlier { .. } => Ok(()),
        };
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let ks = self.enrollment_checked()?.ok_or((
            "not_enrolled".into(),
            crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
        ))?;
        if let Some(mut journal) = store.revoke_journal().map_err(store_error)? {
            let copy = kf
                .reporting_enrollment(false)
                .map_err(crate::state::enrollment_load_failure)?
                .map_or(CopySeal::Unread, |enrollment| {
                    CopySeal::cached(&enrollment.state)
                });
            plan.note_key_change(self, copy);
            check_plan(&plan)?;
            // A pending removal continues with the copy it already uploaded
            // under its old recovery key. This renewal then locks that copy to
            // the new key. It needs a seed of its own, because a renewal is
            // recognised in the account's history by what its seed derives.
            let renewal = plan
                .new_key()
                .filter(|_| !matches!(answer, Answer::Earlier { .. }))
                .map(|recovery_key_id| {
                    let mut derivation_seed = [0; 32];
                    fill_random(&mut derivation_seed)?;
                    Ok::<_, (String, String)>(RecoveryRenewalJournal {
                        derivation_seed,
                        recovery_key_id,
                    })
                })
                .transpose()?;
            let target = self.cloud_target(params).ok_or((
                "cloud_required".into(),
                "resuming revocation requires the cloud control plane".into(),
            ))?;
            // A bearer-less sync can mint at the latest head even when our
            // own committed rotation's BMK is not installed yet. Only exact
            // reconciliation of the journal can authorize that key write.
            sync_chain_settling(&target, &ks, kf).map_err(reconcile_revoke_error)?;
            let ks = self.enrollment_checked()?.ok_or((
                "not_enrolled".into(),
                "the keystore disappeared during revoke sync".into(),
            ))?;
            let mut ks = ks;
            let mut verified = read_revoke_chain(&target, &ks).map_err(reconcile_revoke_error)?;
            let mut key = None;
            let still_seals = !journal.decline_rotation
                && still_seals_a_copy(&ks, store, &journal, (&verified.0, &verified.1))?;
            if matches!(answer, Answer::Earlier { .. }) {
                let wal = store.rotation_wal().map_err(store_error)?;
                let reached = super::key_change::Reached {
                    removal: committed_revoke(&verified.0, &journal).is_some(),
                    key_change: wal.is_some_and(|wal| {
                        verified.0.iter().any(|record| {
                            engram_core::control::record_to_bytes(record) == wal.control_record
                        })
                    }),
                    still_seals,
                };
                super::key_change::require_earlier_answer(
                    &journal,
                    plan.new_key().is_some(),
                    reached,
                )?;
            }
            // One that keeps the keys and that is in the history already has nothing
            // left to refuse.
            let still_removes = journal.decline_rotation
                && committed_revoke(&verified.0, &journal).is_none()
                && verified.1.devices.values().any(|id| *id == journal.target);
            if still_removes {
                (ks, verified) =
                    self.require_no_outdated_key((&target, kf, store), ks, verified)?;
            }
            if still_seals {
                if journal.recovery_key_id.is_some() {
                    let vault = self.recovery_seal_key()?.id;
                    (ks, verified) =
                        self.require_current_vault_key((&target, kf, store), ks, verified, vault)?;
                } else if super::recovery_seal::current_frame(&target, &verified.0, &verified.1)?
                    .recovery_key_id
                    .is_some()
                {
                    // Remember the moved copy before comparing the answer, so
                    // that the next question says what changed.
                    let frame = super::recovery_renewal::cache_copy(
                        &target,
                        kf,
                        store,
                        &ks,
                        &verified.0,
                        &verified.1,
                    )?;
                    plan.note_key_change(self, CopySeal::from(&frame));
                    check_plan(&plan)?;
                    let vault = self.recovery_seal_key()?;
                    ks = self.enrollment_checked()?.ok_or((
                        "not_enrolled".into(),
                        "the keystore disappeared during the revoke".into(),
                    ))?;
                    (ks, verified) = self.require_current_vault_key(
                        (&target, kf, store),
                        ks,
                        verified,
                        vault.id,
                    )?;
                    use_vault_key(store, &mut journal, &verified.1, vault.id)?;
                    key = Some(vault);
                }
            }
            return resume_revoke(
                self,
                &ks,
                kf,
                store,
                &target,
                journal,
                (verified, key, renewal),
            );
        }
        if matches!(answer, Answer::Earlier { .. }) {
            // Another call finished it a moment ago.
            return Ok(json!({"revoked": true, "complete": true}));
        }
        if let Some(wal) = store.rotation_wal().map_err(store_error)? {
            check_plan(&plan)?;
            // Legacy rotations started before the revoke journal was written.
            let target = self
                .cloud_worker_target(params, &ks, None)
                .or_else(|| self.cloud_target(params))
                .ok_or((
                    "cloud_required".into(),
                    "resuming key rotation requires the cloud control plane".into(),
                ))?;
            if target.ensure_worker_token(&ks).is_err() {
                if let Some(record) = engram_core::control::record_from_bytes(&wal.control_record) {
                    for head in [record.parent, engram_core::control::record_hash(&record)] {
                        match target.mint_with_synced_head(&ks, head, ks.account_generation) {
                            Ok(_) => break,
                            Err(error) => {
                                tracing::warn!(
                                    error = ?error,
                                    "could not get a cloud access token while continuing a key \
                                    change"
                                )
                            }
                        }
                    }
                }
            }
            return self.resume_rotation(&ks, kf, store, &target, wal, None, None, None);
        }
        ks.require_current_bmks()?;
        if super::recovery_seal::uses_vault_key(&ks.wrapper_wire) {
            super::recovery_seal::clear_moved_recovery_state(store, kf, ks.account_id)?;
        }
        let pending = store.pending_recovery_confirm().map_err(store_error)?;
        if matches!(plan, RevokePlan::ShowRecoveryCode(_)) {
            check_plan(&plan)?;
            let pending = pending.as_ref().ok_or((
                "revoke_changed".into(),
                "The pending confirmation was cleared; please retry".into(),
            ))?;
            return legacy_rotation_confirmation(&ks, pending);
        }
        if ks.cloud_purged && self.cloud_target(params).is_some() {
            return Err((
                "cloud_purged".into(),
                "cloud backups were purged; this operation is local-only".into(),
            ));
        }
        let pseudonym = params["devicePseudonym"]
            .as_str()
            .and_then(hex_to_16)
            .ok_or((
                "invalid_request".into(),
                "devicePseudonym must be 32 hex chars".into(),
            ))?;
        let target = self.cloud_target(params).ok_or((
            "cloud_credential_failed".into(),
            "revocation requires the cloud control plane".into(),
        ))?;
        let ks = sync_cloud(self, &target, kf)?;
        let verified = read_revoke_chain(&target, &ks)?;
        // The computer may be off the list already, with the key change still
        // owed. The same call then finishes that.
        let owed = if plan.declines_key_change() {
            None
        } else {
            self.owed_removal(store, &verified.0, &verified.1, pseudonym)?
        };
        let finished = |key_epoch: u32| {
            json!({
                "revoked": true,
                "rotation": "landed",
                "keyEpoch": key_epoch,
                "complete": true,
            })
        };
        let listed = verified.1.devices.values().any(|id| *id == pseudonym);
        let asked = match answer {
            Answer::Now(approved) => approved,
            _ => &plan,
        };
        if asked.finishes_removal_of(pseudonym) && owed.is_none() && !listed {
            // Another computer changed the keys while the question was open.
            return Ok(finished(verified.1.key_epoch));
        }
        plan.note_owed_removal(owed.map(super::key_change::digest));
        let owed = owed.cloned();
        require_verified_roster_bmks(&ks, kf, &verified.1)?;
        let key = plan.resolve_seal(self, || {
            super::recovery_seal::current_frame(&target, &verified.0, &verified.1)
                .map(|frame| CopySeal::from(&frame))
        })?;
        check_plan(&plan)?;
        let (ks, verified) = match &key {
            Some(key) => {
                self.require_current_vault_key((&target, kf, store), ks, verified, key.id)?
            }
            None if listed && plan.declines_key_change() => {
                self.require_no_outdated_key((&target, kf, store), ks, verified)?
            }
            None => (ks, verified),
        };
        if let Some(pending) = pending.as_ref() {
            let supersedes_code = match &plan {
                RevokePlan::Remove {
                    seal: Some(SealPlan::Vault(_)),
                    ..
                } => true,
                RevokePlan::Remove {
                    decline_rotation: true,
                    ..
                } => super::recovery_seal::current_frame(&target, &verified.0, &verified.1)?
                    .recovery_key_id
                    .is_some(),
                _ => false,
            };
            if !supersedes_code {
                return legacy_rotation_confirmation(&ks, pending);
            }
        }
        let RevokePlan::Remove { seal, .. } = plan else {
            return Err((
                "revoke_changed".into(),
                "The pending removal changed; please retry".into(),
            ));
        };
        let journal = match (&owed, seal) {
            (Some(removal), Some(seal)) => {
                super::key_change::begin(&ks, store, (&verified.0, &verified.1), removal, seal)?
            }
            _ => prepare_revoke(
                params,
                &ks,
                store,
                &verified.0,
                &verified.1,
                (pseudonym, seal),
            )?,
        };
        let done = resume_revoke(
            self,
            &ks,
            kf,
            store,
            &target,
            journal,
            (verified, key, None),
        );
        match done {
            // The other computer's key change is as good as one from here. This
            // computer gets the new keys by itself, like every other one.
            Err((code, _))
                if owed.is_some()
                    && matches!(code.as_str(), "rotation_conflict" | "keys_out_of_date")
                    && store.revoke_journal().map_err(store_error)?.is_none() =>
            {
                let known = self.enrollment_checked()?;
                Ok(finished(
                    known.and_then(|ks| ks.verified_key_epoch).unwrap_or(0),
                ))
            }
            done => done,
        }
    }

    /// The recovery copy for a pending removal's rotation to `epoch`.
    ///
    /// If the vault's recovery key changed since the removal started, the copy
    /// uploaded under the old key still finishes the rotation. Its seed has to
    /// survive: a rotation sent earlier can still reach the account, and only
    /// that seed recreates its backup key. While nothing has been uploaded
    /// there is nothing to keep, so the journal takes the new key instead.
    pub(super) fn pending_rotation_payload(
        &self,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        chain: &[engram_core::control::ControlRecord],
        journal: &mut engram_store::RevokeJournal,
        (epoch, renewal): (u32, Option<RecoveryRenewalJournal>),
    ) -> Result<DerivedRotationPayload, (String, String)> {
        let seed = journal.derivation_seed.ok_or((
            "revoke_journal_invalid".into(),
            "the revoke did not record a rotation derivation input".into(),
        ))?;
        let started_with =
            match SealPlan::from_journal(journal.seal_format, journal.recovery_key_id)? {
                SealPlan::Code => return seal_rotation_payload(ks, chain, &seed, epoch, None),
                SealPlan::Vault(id) => id,
            };
        let key = self.recovery_seal_key()?;
        if key.id == started_with {
            return seal_rotation_payload(ks, chain, &seed, epoch, Some(key));
        }
        require_confirmed_key(&key, renewal)?;
        if let Some(uploaded) =
            uploaded_rotation_payload(ks, target, (&seed, epoch), started_with, None)?
        {
            return Ok(uploaded);
        }
        let mut next_seed = [0; 32];
        fill_random(&mut next_seed)?;
        {
            let _ceremony = ceremony_lock();
            store
                .replace_revoke_recovery_key(journal.id, seed, next_seed, key.id, None)
                .map_err(store_error)?;
        }
        journal.derivation_seed = Some(next_seed);
        journal.recovery_key_id = Some(key.id);
        seal_rotation_payload(ks, chain, &next_seed, epoch, Some(key))
    }

    /// Lock the recovery copy to the vault's new key, right after a rotation
    /// that had to use the old one. The rotation is complete whatever happens
    /// here: the keystore already records this renewal as due, so health says
    /// so and the daily check tries again without asking anyone.
    fn renew_after_rotation(
        &self,
        target: &cloud::CloudTarget,
        kf: &keystore::KeystoreFile,
        store: &engram_store::EngramStore,
    ) {
        let renewed = kf
            .load()
            .map_err(crate::keystore::ceremony_failure)
            .and_then(|ks| ks.ok_or_else(super::recovery_renewal::enrollment_changed))
            .and_then(|ks| {
                ensure_worker_token_resyncing(target, &ks, Some(kf)).map_err(cloud_route_error)?;
                super::recovery_renewal::check(target, kf, store, ks, || self.recovery_seal_key())
            });
        if let Err((code, detail)) = renewed {
            tracing::warn!(
                code = %code,
                detail = %detail,
                "could not renew the recovery copy after a key change"
            );
        }
        self.refresh_health_cache();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn rotate_after_revoke(
        &self,
        ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        (chain, roster): (
            &[engram_core::control::ControlRecord],
            &engram_core::control::RosterState,
        ),
        journal: &mut engram_store::RevokeJournal,
        (revoke_seq, prepared, renewal): (
            u64,
            Option<(u32, DerivedRotationPayload)>,
            Option<RecoveryRenewalJournal>,
        ),
    ) -> Result<serde_json::Value, (String, String)> {
        // From now on every look at the history says that the keys have to change.
        super::key_change::observe(kf, ks.account_id, chain);
        let derivation_seed = journal.derivation_seed.ok_or((
            "revoke_journal_invalid".into(),
            "the revoke did not record a rotation derivation input".into(),
        ))?;
        if let Some(wal) = store.rotation_wal().map_err(store_error)? {
            if (wal.derivation_seed, wal.seal_format, wal.recovery_key_id)
                != (
                    derivation_seed,
                    journal.seal_format,
                    journal.recovery_key_id,
                )
            {
                return Err((
                    "rotation_wal_invalid".into(),
                    "the rotation belongs to another revoke".into(),
                ));
            }
            return self.resume_rotation(
                ks,
                kf,
                store,
                target,
                wal,
                None,
                Some(journal.id),
                renewal,
            );
        }
        // The wrapper was prepared for the epoch after the revoke's parent.
        // The first rotation after the revoke can take that epoch before we
        // even create the rotation WAL.
        if chain
            .iter()
            .rev()
            .take_while(|record| record.seq > revoke_seq)
            .any(|record| {
                matches!(
                    record.body,
                    engram_core::control::RecordBody::KeyRotate { .. }
                )
            })
        {
            return settle_superseded_revoke(
                ks,
                kf,
                store,
                roster,
                journal.id,
                derivation_seed,
                None,
            );
        }
        require_verified_roster_bmks(ks, kf, roster)?;
        let new_epoch = roster
            .key_epoch
            .checked_add(1)
            .ok_or(("rotation_failed".into(), "key epoch is exhausted".into()))?;
        let derived = match prepared {
            Some((epoch, material)) if epoch == new_epoch => material,
            _ => self.pending_rotation_payload(
                ks,
                store,
                target,
                chain,
                journal,
                (new_epoch, renewal),
            )?,
        };
        // The payload may just have given the journal another seed and key.
        let derivation_seed = journal.derivation_seed.unwrap_or(derivation_seed);
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let rotate = engram_core::control::sign_record(
            roster.head,
            roster.head_seq + 1,
            &signer,
            engram_core::control::RecordBody::KeyRotate {
                new_key_epoch: new_epoch,
                new_wrapper_locator: derived.wrapper_locator,
                new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
                new_recovery_authority_pubkey: derived.recovery_authority,
                bmk_commitment: engram_core::control::bmk_commitment(
                    &ks.keyset_id,
                    new_epoch,
                    &derived.bmk,
                ),
                ts: now_micros(),
            },
        );
        admit_control_record(
            chain,
            &rotate,
            "rotation_key_refused",
            "the KEY_ROTATE recovery authority",
        )?;
        let wal = engram_store::RotationWalRow {
            derivation_seed,
            new_epoch,
            control_record: engram_core::control::record_to_bytes(&rotate),
            state: engram_store::RotationWalState::Prepared,
            seal_format: journal.seal_format,
            recovery_key_id: journal.recovery_key_id,
        };
        {
            let _ceremony = ceremony_lock();
            store.put_rotation_wal(&wal).map_err(store_error)?;
        }
        // The material was just derived from this WAL's seed; handing it on
        // spares the resume a second Argon2id wrapper seal. A resume from a
        // stored WAL (after a crash) re-derives it instead.
        let prepared = RotationMaterial {
            bmk: derived.bmk,
            code: derived.code.clone(),
            wrapper_locator: derived.wrapper_locator,
            wrapper_wire: derived.wrapper_wire.clone(),
            control_record: wal.control_record.clone(),
        };
        drop(derived);
        self.resume_rotation(
            ks,
            kf,
            store,
            target,
            wal,
            Some(prepared),
            Some(journal.id),
            renewal,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resume_rotation(
        &self,
        ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        mut wal: engram_store::RotationWalRow,
        prepared: Option<RotationMaterial>,
        revoke_id: Option<[u8; 32]>,
        renewal: Option<RecoveryRenewalJournal>,
    ) -> Result<serde_json::Value, (String, String)> {
        use engram_core::control::{record_from_bytes, record_to_bytes, sign_record};
        let (mut chain, mut roster) = super::revoke::read_revoke_chain(target, ks)?;
        super::key_change::observe(kf, ks.account_id, &chain);
        let mut landed = chain
            .iter()
            .any(|record| engram_core::control::record_to_bytes(record) == wal.control_record);
        if let Some(id) = revoke_id.filter(|_| {
            wal.state == engram_store::RotationWalState::Prepared
                && !landed
                && roster.key_epoch >= wal.new_epoch
        }) {
            return settle_superseded_revoke(
                ks,
                kf,
                store,
                &roster,
                id,
                wal.derivation_seed,
                Some(&wal),
            );
        }
        // Only the exact journaled record proves that this device can derive
        // the missing current key. Any earlier gap still refuses the resume.
        if landed && roster.key_epoch == wal.new_epoch {
            if let Some(previous_epoch) = wal.new_epoch.checked_sub(1) {
                ks.require_bmks_through(previous_epoch)?;
            }
        } else {
            require_verified_roster_bmks(ks, kf, &roster)?;
        }
        let mut material = match prepared {
            Some(material) => material,
            None => rotation_material_from_wal(self, target, ks, &chain, &wal, (landed, renewal))?,
        };
        let mut stored = record_from_bytes(&material.control_record).ok_or((
            "rotation_wal_invalid".into(),
            "stored KEY_ROTATE record is undecodable".into(),
        ))?;
        if !landed && wal.state == engram_store::RotationWalState::Prepared {
            let head_moved = roster.head != stored.parent || roster.head_seq + 1 != stored.seq;
            if head_moved && revoke_id.is_none() {
                persist_verified_roster(kf, &roster)?;
                store
                    .clear_rotation_wal(wal.derivation_seed)
                    .map_err(store_error)?;
                return Err((
                    "rotation_conflict".into(),
                    "the prepared KEY_ROTATE no longer names the cloud head; no rotation landed"
                        .into(),
                ));
            }
            if material.code.is_some() {
                super::recovery_seal::prevent_legacy_downgrade(target, &chain, &roster)?;
            }
            let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            if head_moved {
                if roster.key_epoch.checked_add(1) != Some(wal.new_epoch) {
                    return Err((
                        "rotation_conflict".into(),
                        "the prepared KEY_ROTATE no longer names the next key epoch".into(),
                    ));
                }
                // Only the control position changed: the same wrapper and
                // BMK still belong to the same next key epoch.
                stored = sign_record(roster.head, roster.head_seq + 1, &signer, stored.body);
                let wire = record_to_bytes(&stored);
                let _ceremony = ceremony_lock();
                store
                    .rebase_revoke_rotation(&wal, &wire)
                    .map_err(store_error)?;
                wal.control_record = wire.clone();
                material.control_record = wire;
            }
            // A legacy WAL can predate key admission and hold a record that
            // will never pass it. Only that WAL can be cleared on refusal:
            // a journaled revoke still needs a durable outcome.
            if let Err(refusal) = admit_control_record(
                &chain,
                &stored,
                "rotation_key_refused",
                "the prepared KEY_ROTATE recovery authority",
            ) {
                if revoke_id.is_none() {
                    store
                        .clear_rotation_wal(wal.derivation_seed)
                        .map_err(store_error)?;
                }
                return Err(refusal);
            }
            let upload_and_append = || {
                target
                    .put_rotation_wrapper(
                        &ks.account_id,
                        &signer,
                        &material.wrapper_locator,
                        &material.wrapper_wire,
                        u64::from(wal.new_epoch),
                    )
                    .map_err(cloud_route_error)?;
                Ok::<_, (String, String)>(
                    target
                        .control_append(
                            ks.account_id,
                            &signer,
                            stored.parent,
                            material.control_record.clone(),
                        )
                        .err(),
                )
            };
            let mut append_error = upload_and_append()?;
            // The cloud takes a rotation only while it has the copy that the
            // record names. Nothing landed, so the same record can go again.
            if append_error.as_ref().is_some_and(is_recovery_copy_missing) {
                append_error = upload_and_append()?;
            }

            (chain, roster) = super::revoke::read_revoke_chain(target, ks).map_err(|(code, detail)| {
                if code == "chain_rollback_detected" || (revoke_id.is_none() && code == "chain_invalid") {
                    return (code, detail);
                }
                (
                    "rotation_reconcile_failed".into(),
                    format!("KEY_ROTATE chain readback failed after send ({append_error:?}): {code}: {detail}"),
                )
            })?;
            super::key_change::observe(kf, ks.account_id, &chain);
            landed = chain.iter().any(|record| {
                engram_core::control::record_to_bytes(record) == material.control_record
            });
            if let Some(id) = revoke_id.filter(|_| !landed && roster.key_epoch >= wal.new_epoch) {
                return settle_superseded_revoke(
                    ks,
                    kf,
                    store,
                    &roster,
                    id,
                    wal.derivation_seed,
                    Some(&wal),
                );
            }
            if !landed || roster.key_epoch != wal.new_epoch {
                require_verified_roster_bmks(ks, kf, &roster)?;
            }
            if !landed {
                persist_verified_roster(kf, &roster)?;
                if append_error.as_ref().is_some_and(is_control_chain_full) {
                    return Err(cloud_route_error(append_error.unwrap()));
                }
                return Err((
                    "rotation_not_committed".into(),
                    format!("verified chain readback did not contain the sent KEY_ROTATE: {append_error:?}"),
                ));
            }
        }

        if !landed {
            return Err((
                "rotation_wal_invalid".into(),
                "rotation WAL says the record committed, but chain readback does not contain it"
                    .into(),
            ));
        }
        if wal.state == engram_store::RotationWalState::Prepared {
            store
                .advance_rotation_wal(
                    wal.derivation_seed,
                    engram_store::RotationWalState::RecordCommitted,
                )
                .map_err(store_error)?;
            wal.state = engram_store::RotationWalState::RecordCommitted;
        }

        // Another computer may have replaced this rotation's copy by the time
        // its reply is known. Its code, if it had one, opens nothing then.
        let copy_replaced = roster.wrapper_locator != material.wrapper_locator;
        let renewal = renewal.filter(|row| Some(row.recovery_key_id) != wal.recovery_key_id);
        kf.update_after_rotation_and_renew(
            wal.new_epoch,
            material.bmk,
            (material.wrapper_locator, material.wrapper_wire.clone()),
            (roster.head, roster.head_seq),
            roster
                .devices
                .iter()
                .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                .collect(),
            renewal,
        )
        .map_err(crate::keystore::ceremony_failure)?;
        if material.code.is_some() {
            if wal.seal_format == Some(1) && !copy_replaced {
                kf.record_missing_recovery_key(ks.account_id)
                    .map_err(crate::keystore::ceremony_failure)?;
            }
            kf.confirm_genesis_recovery(ks.account_id)
                .map_err(crate::keystore::ceremony_failure)?;
        } else {
            super::recovery_seal::clear_moved_recovery_state(store, kf, ks.account_id)?;
        }
        if wal.state != engram_store::RotationWalState::Applied {
            store
                .advance_rotation_wal(wal.derivation_seed, engram_store::RotationWalState::Applied)
                .map_err(store_error)?;
        }
        if let Some(id) = revoke_id {
            let _ceremony = ceremony_lock();
            store
                .finish_revoke_rotation(id, wal.derivation_seed)
                .map_err(store_error)?;
        } else {
            store
                .clear_rotation_wal(wal.derivation_seed)
                .map_err(store_error)?;
        }
        if let Some(current) = kf.load().ok().flatten() {
            device_name::publish(target, kf, &current);
            if copy_replaced {
                // The start-up and daily check also does this, so a failure
                // only delays it.
                if let Err((code, detail)) = super::recovery_renewal::cache_copy(
                    target, kf, store, &current, &chain, &roster,
                ) {
                    tracing::warn!(
                        code = %code,
                        detail = %detail,
                        "could not read the recovery copy after a key change; trying again later"
                    );
                }
            }
        }
        if renewal.is_some() {
            self.renew_after_rotation(target, kf, store);
        }

        let mut reply = json!({
            "revoked": true,
            "rotation": "landed",
            "keyEpoch": wal.new_epoch,
            "complete": true,
        });
        if let Some(code) = material.code.as_ref().filter(|_| !copy_replaced) {
            reply["recoveryCode"] = json!(code.as_str());
        }
        Ok(reply)
    }

    pub(crate) fn recovery_confirm(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let ceremony_guard = ceremony_lock();
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        kf.require_no_erasure()
            .map_err(crate::keystore::ceremony_failure)?;
        let value = params["recoveryCode"]
            .as_str()
            .ok_or(("invalid_request".into(), "recoveryCode is required".into()))?;
        let normalized = engram_core::wrapper::normalize_code(value)
            .map_err(|error| ("recovery_code_invalid".into(), format!("{error:?}")))?;
        let ks = kf.load().map_err(crate::keystore::ceremony_failure)?;
        if let Some(ks) = &ks {
            if super::recovery_seal::uses_vault_key(&ks.wrapper_wire) {
                super::recovery_seal::clear_moved_recovery_state(store, kf, ks.account_id)?;
            }
        }
        let pending = store.pending_recovery_confirm().map_err(store_error)?;

        let Some(pending) = pending else {
            let Some(ks) = ks else {
                return Err((
                    "no_confirmation_pending".into(),
                    "no recovery-code confirmation is pending".into(),
                ));
            };
            if ks.genesis_recovery_confirmed
                || super::recovery_seal::uses_vault_key(&ks.wrapper_wire)
            {
                return Err((
                    "no_confirmation_pending".into(),
                    "no recovery-code confirmation is pending".into(),
                ));
            }
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the legacy genesis wrapper; enrollment remains unconfirmed"
                        .into(),
                )
            })?;
            kf.confirm_genesis_recovery(ks.account_id)
                .map_err(crate::keystore::ceremony_failure)?;
            return Ok(json!({
                "complete": true,
                "keyEpoch": 0,
                "detail": "genesis recovery code confirmed",
            }));
        };

        if *blake3::hash(normalized.as_bytes()).as_bytes() != pending.code_hash {
            return Err((
                "recovery_code_mismatch".into(),
                "recovery code re-entry did not match; recovery remains unconfirmed".into(),
            ));
        }
        if let Some(reset_wire) = pending.reset_record.clone() {
            let reset = engram_core::control::record_from_bytes(&reset_wire)
                .filter(|record| {
                    matches!(
                        record.body,
                        engram_core::control::RecordBody::RecoveryReset { .. }
                    )
                })
                .ok_or((
                    "recovery_rekey_invalid".into(),
                    "the durable RECOVERY_RESET witness is malformed".into(),
                ))?;
            let ks = ks.ok_or((
                "enrollment_state_invalid".into(),
                "recovery confirmation exists without its keystore".into(),
            ))?;
            if ks.account_id != pending.account_id {
                return Err((
                    "enrollment_state_invalid".into(),
                    "recovery confirmation belongs to another account".into(),
                ));
            }
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the recovery wrapper; recovery remains unconfirmed"
                        .into(),
                )
            })?;
            let target = self.cloud_worker_target(params, &ks, Some(kf))
                .or_else(|| self.cloud_target(params))
                .ok_or((
                    "cloud_required".into(),
                    "confirming a recovered device requires the cloud control plane so its bootstrap key can be replaced"
                        .into(),
                ))?;
            let completed = self.finish_recovery_rekey(
                store,
                kf,
                &target,
                ks,
                reset,
                reset_wire,
                pending.rekey_record.clone(),
                RecoveryRekeyMode::LegacyConfirmation {
                    key_epoch: pending.key_epoch,
                },
            )?;
            // Read the enrollment whose rekey just committed before releasing
            // the lock. The optional cloud write must run outside the ceremony.
            let current = kf.load().ok().flatten();
            drop(ceremony_guard);
            if let Some(current) = current {
                if target.ensure_worker_token(&current).is_ok() {
                    device_name::publish(&target, kf, &current);
                }
            }
            return Ok(completed);
        }

        if pending.rekey_record.is_some() {
            return Err((
                "recovery_rekey_invalid".into(),
                "the durable ROSTER_REKEY witness has no RECOVERY_RESET".into(),
            ));
        }
        let genesis = ks
            .as_ref()
            .filter(|ks| genesis_confirmation(ks, &pending).is_some());
        if let Some(ks) = genesis {
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the genesis wrapper; enrollment remains unconfirmed"
                        .into(),
                )
            })?;
            // Write the durable confirmation marker first. If SQLite cleanup
            // fails, re-entry is idempotent and can finish deleting the row.
            kf.confirm_genesis_recovery(ks.account_id)
                .map_err(crate::keystore::ceremony_failure)?;
        } else if ks.as_ref().is_some_and(|ks| !ks.genesis_recovery_confirmed)
            || (ks.is_none() && pending.derivation_seed.is_some())
        {
            return Err((
                "enrollment_state_invalid".into(),
                "the pending row does not match this device's unconfirmed genesis".into(),
            ));
        }
        store
            .clear_pending_recovery_confirm()
            .map_err(store_error)?;
        Ok(json!({
            "complete": true,
            "keyEpoch": pending.key_epoch,
            "detail": if genesis.is_some() {
                "genesis recovery code confirmed"
            } else {
                "revocation and key rotation confirmed"
            },
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_recovery_rekey(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        target: &cloud::CloudTarget,
        ks: keystore::Keystore,
        reset: engram_core::control::ControlRecord,
        reset_wire: Vec<u8>,
        rekey_record: Option<Vec<u8>>,
        mode: RecoveryRekeyMode<'_>,
    ) -> Result<serde_json::Value, (String, String)> {
        #[cfg(test)]
        use super::lifecycle::recovery_interrupt::{after, Stage};

        let (bootstrap_pubkey, pseudonym) = match reset.body {
            engram_core::control::RecordBody::RecoveryReset {
                new_device_pubkey,
                device_pseudonym,
                ..
            } => (new_device_pubkey, device_pseudonym),
            _ => unreachable!("caller selected a RECOVERY_RESET"),
        };
        if ks.device_pseudonym != pseudonym {
            return Err((
                "recovery_rekey_invalid".into(),
                "the recovery witness pseudonym does not match the keystore".into(),
            ));
        }

        // After the rekey lands, even its old signing key can no longer mint
        // a token. One-call recovery already has a JWT for exact readback.
        let read_chain = |prefix| match mode {
            RecoveryRekeyMode::LegacyConfirmation { .. } => target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error),
            RecoveryRekeyMode::OneCall {
                restore_prefix: Some(_),
                ..
            } => read_restore_recovery_chain(target, ks.account_id, prefix)
                .map(|records| records.iter().map(control::record_to_bytes).collect()),
            RecoveryRekeyMode::OneCall {
                restore_prefix: None,
                ..
            } => target
                .get_chain_with_account_jwt(&ks.account_id, 0)
                .map_err(cloud_route_error),
        };
        let prefix = match mode {
            RecoveryRekeyMode::OneCall {
                restore_prefix: Some(prefix),
                ..
            } => prefix,
            _ => &[],
        };
        let wires = read_chain(prefix)?;
        let mut chain = decode_verified_chain(&wires)?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        if roster.account_id != ks.account_id || !wires.contains(&reset_wire) {
            return Err((
                "recovery_reset_conflict".into(),
                "the exact witnessed RECOVERY_RESET is absent from the verified chain".into(),
            ));
        }

        let (witnessed_rekey, superseded) = if let Some(wire) = rekey_record {
            let record = engram_core::control::record_from_bytes(&wire)
                .filter(|record| {
                    matches!(record.body, engram_core::control::RecordBody::RosterRekey {
                    old_pubkey, device_pseudonym, ..
                } if old_pubkey == bootstrap_pubkey && device_pseudonym == pseudonym)
                })
                .ok_or((
                    "recovery_rekey_invalid".into(),
                    "the durable ROSTER_REKEY witness does not match the recovery reset".into(),
                ))?;
            // A verified competitor at the signed position rules out a late
            // commit. Prepare a replacement only while the bootstrap key can
            // still sign for this roster identity.
            if chain.iter().any(|landed| landed.seq == record.seq)
                && roster.devices.get(&bootstrap_pubkey) == Some(&pseudonym)
                && !wires.contains(&wire)
            {
                (None, Some(wire))
            } else {
                (Some((record, wire)), None)
            }
        } else {
            (None, None)
        };

        let current_pubkey = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        let (rekey, rekey_wire, operational_seed) = if let Some((record, wire)) = witnessed_rekey {
            let new_pubkey = match record.body {
                engram_core::control::RecordBody::RosterRekey { new_pubkey, .. } => new_pubkey,
                _ => unreachable!("witness was filtered by type"),
            };
            let seed = ks
                .pending_device_seed
                .filter(|seed| {
                    ed25519_dalek::SigningKey::from_bytes(seed)
                        .verifying_key()
                        .to_bytes()
                        == new_pubkey
                })
                .or_else(|| (current_pubkey == new_pubkey).then_some(ks.device_seed))
                .ok_or((
                    "recovery_rekey_invalid".into(),
                    "the witnessed operational public key has no private seed in the keystore"
                        .into(),
                ))?;
            (record, wire, seed)
        } else {
            if current_pubkey != bootstrap_pubkey
                || roster.devices.get(&bootstrap_pubkey) != Some(&pseudonym)
            {
                return Err((
                    "recovery_rekey_invalid".into(),
                    "the derived bootstrap key is not the active recovered device".into(),
                ));
            }
            let operational_seed = if let Some(seed) = ks.pending_device_seed {
                seed
            } else {
                let mut seed = [0u8; 32];
                getrandom::getrandom(&mut seed)
                    .map_err(|error| ("entropy_failed".into(), error.to_string()))?;
                kf.prepare_device_rekey(ks.device_seed, seed)
                    .map_err(crate::keystore::ceremony_failure)?;
                #[cfg(test)]
                after(kf, Stage::OperationalKeyPrepared)?;
                seed
            };
            let operational_key = ed25519_dalek::SigningKey::from_bytes(&operational_seed);
            let record = engram_core::control::sign_record(
                roster.head,
                roster.head_seq + 1,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                engram_core::control::RecordBody::RosterRekey {
                    old_pubkey: bootstrap_pubkey,
                    new_pubkey: operational_key.verifying_key().to_bytes(),
                    device_pseudonym: pseudonym,
                    ts: now_micros(),
                },
            );
            admit_control_record(
                &chain,
                &record,
                "recovery_rekey_key_refused",
                "the ROSTER_REKEY operational key",
            )?;
            let wire = engram_core::control::record_to_bytes(&record);
            // The exact public record is stored in the recovery-specific witness
            // after the fresh private seed is durable and before the server mutation.
            if let Some(old_wire) = superseded {
                store.replace_pending_recovery_rekey_record(&reset_wire, &old_wire, &wire)
            } else {
                store.put_pending_recovery_rekey_record(&wire)
            }
            .map_err(store_error)?;
            #[cfg(test)]
            after(kf, Stage::RekeyRecorded)?;
            (record, wire, operational_seed)
        };

        if !wires.contains(&rekey_wire) {
            if roster.head != rekey.parent || roster.head_seq + 1 != rekey.seq {
                return Err((
                    "recovery_rekey_conflict".into(),
                    "the witnessed ROSTER_REKEY does not extend the verified chain head".into(),
                ));
            }
            admit_control_record(
                &chain,
                &rekey,
                "recovery_rekey_key_refused",
                "the witnessed ROSTER_REKEY operational key",
            )?;
            if let RecoveryRekeyMode::OneCall { generation_at, .. } = mode {
                let generation = match generation_at {
                    Some((head, generation)) if head == roster.head => generation,
                    _ => recovery_generation(target, &ks, roster.head)?,
                };
                // Older interrupted recoveries may have persisted generation
                // zero. Use the generation returned by sync for this exact verified head.
                if ks.account_generation != generation {
                    kf.advance_verified_roster(&roster, Some(generation))
                        .map_err(crate::keystore::ceremony_failure)?;
                }
                target
                    .mint_with_synced_head(&ks, roster.head, generation)
                    .map_err(cloud_route_error)?;
            }
            let append_error = target
                .control_append(
                    ks.account_id,
                    &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                    rekey.parent,
                    rekey_wire.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));
            let readback = read_chain(&chain).map_err(|error| {
                if error.0 == "restore_rate_limited" {
                    return error;
                }
                (
                    "recovery_rekey_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "ROSTER_REKEY send was uncertain ({append}) and chain readback failed: {error:?}"
                        ),
                        None => format!(
                            "ROSTER_REKEY send succeeded but chain readback failed: {error:?}"
                        ),
                    },
                )
            })?;
            chain = decode_verified_chain(&readback)?;
            roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            if !readback.contains(&rekey_wire) {
                let foreign_at_position = chain.iter().any(|record| record.seq == rekey.seq);
                return Err((
                    if foreign_at_position {
                        "recovery_rekey_conflict"
                    } else {
                        "recovery_rekey_not_committed"
                    }
                    .into(),
                    if foreign_at_position {
                        "a different control record occupies the witnessed ROSTER_REKEY sequence"
                            .into()
                    } else {
                        append_error.unwrap_or_else(|| {
                            "the server acknowledged ROSTER_REKEY but exact readback did not contain it"
                                .into()
                        })
                    },
                ));
            }
        }

        #[cfg(test)]
        after(kf, Stage::RekeyLanded)?;
        let operational_pubkey = ed25519_dalek::SigningKey::from_bytes(&operational_seed)
            .verifying_key()
            .to_bytes();
        if roster.devices.get(&operational_pubkey) != Some(&pseudonym)
            || roster.devices.contains_key(&bootstrap_pubkey)
        {
            return Err((
                "recovery_rekey_invalid".into(),
                "exact ROSTER_REKEY readback did not replace the bootstrap roster key".into(),
            ));
        }
        // If interruption happens before this promotion, the keystore still
        // holds both the enrolled bootstrap key and the prepared random key.
        // A retry reopens the copy and reconciles the exact record;
        // it never costs account access or creates another roster identity.
        kf.complete_device_rekey(
            bootstrap_pubkey,
            operational_seed,
            roster.head,
            roster.head_seq,
            roster
                .devices
                .iter()
                .map(|(pubkey, device_pseudonym)| (*pubkey, *device_pseudonym))
                .collect(),
        )
        .map_err(crate::keystore::ceremony_failure)?;
        #[cfg(test)]
        after(kf, Stage::OperationalKeyInstalled)?;
        let mut reply = super::lifecycle::completed_recovery_reply(&chain, &roster, &pseudonym);
        if let RecoveryRekeyMode::LegacyConfirmation { key_epoch } = mode {
            reply["keyEpoch"] = json!(key_epoch);
        }
        store
            .complete_recovery_confirmation()
            .map_err(store_error)?;
        #[cfg(test)]
        after(kf, Stage::WitnessCleared)?;

        Ok(reply)
    }
}
