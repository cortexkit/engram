use super::old_entry::{self, Verdict};
use crate::keystore::ceremony::lock as ceremony_lock;
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody, RosterState};
use engram_core::enrollment::EnrollmentRequest;
use engram_store::{EngramStore, RevokeJournal};

pub(super) const ORDINARY_CONTROL_LIMIT: usize = 4_088;
const LOST_COMPUTER: u8 = 1;

/// The reason in a signed removal that needs no key change. Either it takes the
/// keys from nobody: the entry's computer never received them, or it has another
/// entry on the list by now. Or the person declined the change. Without this
/// reason, every other computer takes the change for one that is still owed. A
/// caller of `engram.revoke` can only choose it by declining.
pub(super) const KEYS_STAY: u8 = u8::MAX;

type Refusal = (String, String);

pub(super) fn read_revoke_chain(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
) -> Result<(Vec<ControlRecord>, RosterState), Refusal> {
    let wires = target
        .get_chain(&ks.account_id, 0)
        .map_err(cloud_route_error)?;
    let chain = wires
        .iter()
        .map(|wire| control::record_from_bytes(wire))
        .collect::<Option<Vec<_>>>()
        .ok_or(("chain_invalid".into(), "undecodable control record".into()))?;
    let roster = control::verify_chain(&chain)
        .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
    let hashes: Vec<_> = chain.iter().map(control::record_hash).collect();
    check_persisted_root(&hashes, ks.control_seq, ks.control_head)?;
    Ok((chain, roster))
}

pub(super) fn reconcile_revoke_error((code, detail): Refusal) -> Refusal {
    if code == "chain_rollback_detected" {
        return (code, detail);
    }
    (
        "revoke_reconcile_failed".into(),
        format!(
            "the journaled ROSTER_REVOKE could not be checked against the chain: {code}: {detail}"
        ),
    )
}

fn revoke_wire(
    roster: &RosterState,
    signer: &SigningKey,
    revoked_pubkey: [u8; 32],
    reason_class: u8,
) -> Vec<u8> {
    revoke_wire_at(roster, signer, revoked_pubkey, reason_class, now_micros())
}

fn revoke_wire_at(
    roster: &RosterState,
    signer: &SigningKey,
    revoked_pubkey: [u8; 32],
    reason_class: u8,
    ts: u64,
) -> Vec<u8> {
    control::record_to_bytes(&control::sign_record(
        roster.head,
        roster.head_seq + 1,
        signer,
        RecordBody::RosterRevoke {
            revoked_pubkey,
            reason_class,
            ts,
        },
    ))
}

/// Sign the same removal as for a lost computer, but don't try to seal the
/// next recovery copy until the cloud has taken this one off the list.
pub(super) fn stage_account_removal(
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    chain: &[ControlRecord],
    roster: &RosterState,
    device: [u8; 16],
) -> Result<Vec<u8>, Refusal> {
    if chain.len() >= ORDINARY_CONTROL_LIMIT {
        return Err((
            "control_chain_full".into(),
            "The backup has no room to record another removal.".into(),
        ));
    }
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let key = roster_key(roster, device)
        .filter(|key| *key != signer.verifying_key().to_bytes())
        .ok_or((
            "not_in_backup".into(),
            "That other computer is not in the backup.".into(),
        ))?;
    let ts = ks
        .persisted()
        .account_removal_ts(device, roster.head)
        .unwrap_or_else(now_micros);
    let wire = revoke_wire_at(roster, &signer, key, LOST_COMPUTER, ts);
    kf.remember_account_attempt(ks, device, roster.head, ts, &wire)
        .map_err(crate::keystore::ceremony_failure)?;
    Ok(wire)
}

fn roster_key(roster: &RosterState, pseudonym: [u8; 16]) -> Option<[u8; 32]> {
    roster
        .devices
        .iter()
        .find_map(|(key, value)| (*value == pseudonym).then_some(*key))
}

pub(super) fn prepare_revoke(
    params: &serde_json::Value,
    ks: &keystore::Keystore,
    store: &EngramStore,
    chain: &[ControlRecord],
    roster: &RosterState,
    (pseudonym, seal): ([u8; 16], Option<super::recovery_seal::SealPlan>),
) -> Result<RevokeJournal, Refusal> {
    if chain.len() >= ORDINARY_CONTROL_LIMIT {
        return Err((
            "control_chain_full".into(),
            "the control chain has no ordinary append slots left".into(),
        ));
    }
    let revoked_pubkey = roster_key(roster, pseudonym).ok_or((
        "device_not_found".into(),
        "device pseudonym is not in the current roster".into(),
    ))?;
    let signer = SigningKey::from_bytes(&ks.device_seed);
    if revoked_pubkey == signer.verifying_key().to_bytes() {
        return Err((
            "invalid_request".into(),
            "a remaining device cannot revoke itself".into(),
        ));
    }
    let decline_rotation = params["declineRotation"].as_bool() == Some(true);
    let reason_class = if decline_rotation {
        KEYS_STAY
    } else {
        params["reasonClass"]
            .as_u64()
            .unwrap_or(u64::from(LOST_COMPUTER))
            .min(u64::from(KEYS_STAY - 1)) as u8
    };
    let wire = revoke_wire(roster, &signer, revoked_pubkey, reason_class);
    let derivation_seed = if decline_rotation {
        None
    } else {
        let mut seed = [0; 32];
        fill_random(&mut seed)?;
        Some(seed)
    };
    let journal = RevokeJournal {
        id: *blake3::hash(&wire).as_bytes(),
        account_id: ks.account_id,
        target: pseudonym,
        attempts: vec![wire],
        derivation_seed,
        decline_rotation,
        capacity_blocked: false,
        seal_format: seal.and_then(|plan| plan.journal_fields().0),
        recovery_key_id: seal.and_then(|plan| plan.journal_fields().1),
    };
    let _ceremony = ceremony_lock();
    store.put_revoke_journal(&journal).map_err(store_error)?;
    Ok(journal)
}

pub(super) fn committed_revoke<'a>(
    chain: &[ControlRecord],
    journal: &'a RevokeJournal,
) -> Option<(u64, &'a [u8])> {
    journal.attempts.iter().find_map(|wire| {
        let signed = control::record_from_bytes(wire)?;
        let committed = chain.get(usize::try_from(signed.seq).ok()?)?;
        (matches!(committed.body, RecordBody::RosterRevoke { .. })
            && control::record_to_bytes(committed) == *wire)
            .then_some((committed.seq, wire.as_slice()))
    })
}

/// Whether a pending removal still has to put its own recovery copy in place.
/// It does not once its rotation landed, once another computer rotated the
/// keys after it or removed the target first, or while this computer lacks
/// newer account keys. Those outcomes are settled without sealing anything.
pub(super) fn still_seals_a_copy(
    ks: &keystore::Keystore,
    store: &EngramStore,
    journal: &RevokeJournal,
    (chain, roster): (&[ControlRecord], &RosterState),
) -> Result<bool, Refusal> {
    let landed = store
        .rotation_wal()
        .map_err(store_error)?
        .is_some_and(|wal| {
            chain
                .iter()
                .any(|record| control::record_to_bytes(record) == wal.control_record)
        });
    if landed || ks.require_bmks_through(roster.key_epoch).is_err() {
        return Ok(false);
    }
    Ok(match committed_revoke(chain, journal) {
        Some((revoke_seq, _)) => !chain
            .iter()
            .rev()
            .take_while(|record| record.seq > revoke_seq)
            .any(|record| matches!(record.body, RecordBody::KeyRotate { .. })),
        None => roster_key(roster, journal.target).is_some(),
    })
}

fn next_revoke_attempt(
    store: &EngramStore,
    journal: &mut RevokeJournal,
    roster: &RosterState,
    signer: &SigningKey,
    revoked_pubkey: [u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), Refusal> {
    let previous = journal
        .attempts
        .last()
        .and_then(|wire| control::record_from_bytes(wire));
    let Some(ControlRecord {
        parent,
        seq,
        body: RecordBody::RosterRevoke { reason_class, .. },
        ..
    }) = previous
    else {
        return Err((
            "revoke_journal_invalid".into(),
            "revoke journal has no signed ROSTER_REVOKE".into(),
        ));
    };
    // An earlier version didn't write into the record that the person declined
    // the key change. Only one of the two records can land.
    let says_so = !journal.decline_rotation || reason_class == KEYS_STAY;
    let reason_class = if says_so { reason_class } else { KEYS_STAY };
    let wire = if says_so && parent == roster.head && seq == roster.head_seq + 1 {
        journal.attempts.last().unwrap().clone()
    } else {
        let wire = revoke_wire(roster, signer, revoked_pubkey, reason_class);
        let _ceremony = ceremony_lock();
        store
            .append_revoke_attempt(journal.id, &wire)
            .map_err(store_error)?;
        journal.attempts.push(wire.clone());
        wire
    };
    Ok((wire, roster.head))
}

pub(super) fn resume_revoke(
    state: &EngramState,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
    store: &EngramStore,
    target: &cloud::CloudTarget,
    mut journal: RevokeJournal,
    ((mut chain, mut roster), mut initial_key, renewal): (
        (Vec<ControlRecord>, RosterState),
        Option<super::recovery_seal::RecoverySealKey>,
        Option<keystore::RecoveryRenewalJournal>,
    ),
) -> Result<serde_json::Value, Refusal> {
    if journal.account_id != ks.account_id {
        return Err((
            "revoke_journal_invalid".into(),
            "journaled revoke belongs to another account".into(),
        ));
    }
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let mut sent: Option<([u8; 32], Option<cloud::CloudError>)> = None;
    let mut retried_at_capacity = false;
    let mut prepared = None;
    loop {
        if let Some((revoke_seq, wire)) = committed_revoke(&chain, &journal) {
            if journal.decline_rotation {
                require_verified_roster_bmks(ks, kf, &roster)?;
                persist_verified_roster(kf, &roster)?;
                let _ceremony = ceremony_lock();
                store
                    .complete_declined_revoke(journal.id, *blake3::hash(wire).as_bytes())
                    .map_err(store_error)?;
                return Ok(json!({
                    "revoked": true,
                    "rotationDeclined": true,
                    "complete": true,
                    "degraded": "revoked device may retain pre-rotation keys; rotate to restore full protection",
                    "controlSeq": roster.head_seq,
                }));
            }
            return state.rotate_after_revoke(
                ks,
                kf,
                store,
                target,
                (&chain, &roster),
                &mut journal,
                (revoke_seq, prepared, renewal),
            );
        }

        require_verified_roster_bmks(ks, kf, &roster)?;
        let Some(revoked_pubkey) = roster_key(&roster, journal.target) else {
            persist_verified_roster(kf, &roster)?;
            let _ceremony = ceremony_lock();
            store.abandon_revoke(journal.id).map_err(store_error)?;
            return Err((
                "already_revoked".into(),
                "another device revoked the target".into(),
            ));
        };

        if let Some((sent_parent, error)) = sent.take() {
            let error = match error {
                Some(error) if is_control_chain_full(&error) => {
                    let _ceremony = ceremony_lock();
                    store
                        .block_revoke_at_capacity(journal.id)
                        .map_err(store_error)?;
                    return Err(cloud_route_error(error));
                }
                error => error,
            };
            // The Worker checks the supplied head before capacity. If the
            // race filled the ordinary slots, send once at the now-full head
            // so the definitive refusal is control_chain_full, not stale head.
            if chain.len() < ORDINARY_CONTROL_LIMIT
                || roster.head == sent_parent
                || retried_at_capacity
            {
                persist_verified_roster(kf, &roster)?;
                return Err((
                    "revoke_not_committed".into(),
                    format!(
                        "verified chain readback did not contain the sent ROSTER_REVOKE: {error:?}"
                    ),
                ));
            }
            retried_at_capacity = true;
        }

        let (wire, parent) =
            next_revoke_attempt(store, &mut journal, &roster, &signer, revoked_pubkey)?;
        if let Some(seed) = journal.derivation_seed {
            // Claim the wrapper slot before removing the device. Rotation
            // derives the same locator and bytes, so its later PUT is a retry.
            let epoch = roster
                .key_epoch
                .checked_add(1)
                .ok_or(("rotation_failed".into(), "key epoch is exhausted".into()))?;
            if prepared
                .as_ref()
                .is_none_or(|(prepared_epoch, _)| *prepared_epoch != epoch)
            {
                let plan = super::recovery_seal::SealPlan::from_journal(
                    journal.seal_format,
                    journal.recovery_key_id,
                )?;
                if plan == super::recovery_seal::SealPlan::Code {
                    super::recovery_seal::prevent_legacy_downgrade(target, &chain, &roster)?;
                }
                let payload = match initial_key.take() {
                    Some(key) => {
                        super::rotation::seal_rotation_payload(ks, &chain, &seed, epoch, Some(key))?
                    }
                    None => state.pending_rotation_payload(
                        ks,
                        store,
                        target,
                        &chain,
                        &mut journal,
                        (epoch, renewal),
                    )?,
                };
                prepared = Some((epoch, payload));
            }
            let (_, payload) = prepared.as_ref().expect("rotation payload just sealed");
            match target.put_rotation_wrapper(
                &ks.account_id,
                &signer,
                &payload.wrapper_locator,
                &payload.wrapper_wire,
                u64::from(epoch),
            ) {
                Err(cloud::CloudError::WrapperRefusal {
                    code: "wrapper_count_limit",
                    ..
                }) => {
                    let _ceremony = ceremony_lock();
                    store.abandon_revoke(journal.id).map_err(store_error)?;
                    return Err((
                        "recovery_copy_limit".into(),
                        "the account has no free recovery copy slot; the revoke was not appended"
                            .into(),
                    ));
                }
                result => result.map_err(cloud_route_error)?,
            }
        }
        let error = target
            .control_append(ks.account_id, &signer, parent, wire)
            .err();
        (chain, roster) = read_revoke_chain(target, ks).map_err(reconcile_revoke_error)?;
        sent = Some((parent, error));
    }
}

impl EngramState {
    /// Take the computer that made `request` off the account's list again, if
    /// this one added it under the approval `challenge_id`. Only for a join
    /// that has ended and whose sealed answer never left this computer: the
    /// keys stay as they are.
    ///
    /// `Ok` means that no such entry is left. After an error the caller tries
    /// again later. Nothing has to be recorded for that, because the signed
    /// history says whether the removal is still needed.
    pub(crate) fn undo_unanswered_add(
        &self,
        request: &EnrollmentRequest,
        challenge_id: [u8; 32],
    ) -> Result<(), Refusal> {
        use super::ceremony::{intent_placement, retire_approval, IntentPlacement};

        let guard = ceremony_lock();
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let ks = self
            .enrollment_checked()?
            .filter(|ks| ks.account_id == request.account_id)
            .ok_or((
                "not_enrolled".into(),
                crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
            ))?;
        if store.revoke_journal().map_err(store_error)?.is_some() {
            // A record of ours would take the place of the one being sent.
            return Err((
                "busy".into(),
                "The removal of another computer is running".into(),
            ));
        }
        let mut ceremonies = guard.open(kf).map_err(crate::keystore::ceremony_failure)?;
        let params = json!({});
        let target = self
            .cloud_worker_target(&params, &ks, Some(kf))
            .or_else(|| self.cloud_target(&params))
            .ok_or(("cloud_required".into(), "No cloud address".into()))?;
        let (chain, mut roster) = read_revoke_chain(&target, &ks)?;
        let signer = SigningKey::from_bytes(&ks.device_seed);
        let added = request.initiator_signing_public;
        if roster.devices.contains_key(&added) {
            let added_here = chain.iter().any(|record| {
                record.signer_pubkey == signer.verifying_key().to_bytes()
                    && matches!(record.body, RecordBody::RosterAdd { new_pubkey, .. }
                        if new_pubkey == added)
            });
            // Another computer may have let it join after all.
            if added_here {
                roster = take_off_list(&target, &ks, &chain, &roster, added)?;
            }
        } else if store
            .enrollment_intent(challenge_id)
            .map_err(store_error)?
            .is_some_and(|intent| {
                intent_placement(&chain, intent.expected_seq + 1, &intent.record_wire)
                    == IntentPlacement::Ambiguous
            })
        {
            return Err((
                "enrollment_unsettled".into(),
                "The signed addition may still reach the account".into(),
            ));
        }
        persist_verified_roster(kf, &roster)?;
        retire_approval(store, &mut ceremonies, challenge_id)
    }

    /// Take this computer's earlier entry off the account's list, if it got a
    /// new one after its vault lost the keys. The keys stay as they are,
    /// because it is the same computer.
    ///
    /// Or so it seems: a computer that was set up from a copy of another one's
    /// disk, without its keychain, also finds an enrollment without keys, and
    /// the other one goes on under that entry. So the entry goes only after this
    /// computer found it unused on `old_entry::QUIET_DAYS`, and stays for good if
    /// somebody made a backup or was in contact under it.
    pub(crate) fn take_old_entry_off(&self) -> Result<(), Refusal> {
        let _guard = ceremony_lock();
        let (Some(store), Some(kf)) = (&self.store, &self.keystore) else {
            return Ok(());
        };
        let Some((ks, old)) = self
            .enrollment_checked()?
            .and_then(|ks| ks.old_entry().map(|old| (ks, old)))
        else {
            return Ok(());
        };
        if store.revoke_journal().map_err(store_error)?.is_some() {
            // A record of ours would take the place of the one being sent.
            return Err((
                "busy".into(),
                "The removal of another computer is running".into(),
            ));
        }
        let params = json!({});
        let target = self
            .cloud_worker_target(&params, &ks, Some(kf))
            .ok_or(("cloud_unreachable".into(), "No cloud connection".into()))?;
        let (chain, mut roster) = read_revoke_chain(&target, &ks)?;
        let own = SigningKey::from_bytes(&ks.device_seed).verifying_key();
        let listed = roster.devices.get(&old).copied();
        if let Some(device) = listed.filter(|_| old != own.to_bytes()) {
            let newest = newest_backup(&target, &ks, device)?;
            let noted = ks.old_entry_quiet();
            let contact = target
                .last_contact(&ks.account_id, &device)
                .map_err(cloud_route_error)?;
            match old_entry::judge(noted, newest, &contact) {
                Verdict::InUse => {
                    tracing::info!(
                        "another computer uses this computer's earlier entry, so the entry stays \
                        on the account's list"
                    );
                    return kf
                        .forget_old_entry(old)
                        .map_err(crate::keystore::ceremony_failure);
                }
                Verdict::Wait(quiet) => {
                    return kf
                        .note_quiet_entry(old, &quiet)
                        .map_err(crate::keystore::ceremony_failure);
                }
                Verdict::Unused => {}
            }
            roster = take_off_list(&target, &ks, &chain, &roster, old)?;
        }
        persist_verified_roster(kf, &roster)?;
        kf.forget_old_entry(old)
            .map_err(crate::keystore::ceremony_failure)
    }
}

/// The number and manifest of the newest backup that the cloud lists for
/// `device`.
fn newest_backup(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    device: [u8; 16],
) -> Result<Option<(u64, [u8; 16])>, Refusal> {
    let rows = target
        .get_generations(&ks.account_id)
        .map_err(cloud_route_error)?;
    let mut newest: Option<(u64, [u8; 16])> = None;
    for row in &rows {
        let read = |name: &str| row[name].as_str().and_then(crate::hex_to_16);
        let (Some(owner), Some(rank), Some(manifest)) =
            (read("device"), row["rank"].as_u64(), read("manifest_id"))
        else {
            return Err((
                "cloud_unreachable".into(),
                "the cloud's list of backups is malformed".into(),
            ));
        };
        if owner == device {
            newest = newest.max(Some((rank, manifest)));
        }
    }
    Ok(newest)
}

/// Sign `key` off the account's list without changing the keys, and return the
/// list without it.
pub(super) fn take_off_list(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    chain: &[ControlRecord],
    roster: &RosterState,
    key: [u8; 32],
) -> Result<RosterState, Refusal> {
    // The last places of the history are reserved for changing the keys.
    if chain.len() >= ORDINARY_CONTROL_LIMIT {
        return Err((
            "control_chain_full".into(),
            "the control chain has no ordinary append slots left".into(),
        ));
    }
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let error = target
        .control_append(
            ks.account_id,
            &signer,
            roster.head,
            revoke_wire(roster, &signer, key, KEYS_STAY),
        )
        .err();
    let (_, roster) = read_revoke_chain(target, ks)?;
    if roster.devices.contains_key(&key) {
        return Err(error.map(cloud_route_error).unwrap_or((
            "revoke_not_committed".into(),
            "the history does not contain the removal".into(),
        )));
    }
    Ok(roster)
}
