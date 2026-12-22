use crate::keystore::ceremony::lock as ceremony_lock;
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody, RosterState};
use engram_store::{EngramStore, RevokeJournal};

const ORDINARY_CONTROL_LIMIT: usize = 4_088;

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
    control::record_to_bytes(&control::sign_record(
        roster.head,
        roster.head_seq + 1,
        signer,
        RecordBody::RosterRevoke {
            revoked_pubkey,
            reason_class,
            ts: now_micros(),
        },
    ))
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
    let reason_class = params["reasonClass"]
        .as_u64()
        .unwrap_or(1)
        .min(u8::MAX as u64) as u8;
    let wire = revoke_wire(roster, &signer, revoked_pubkey, reason_class);
    let decline_rotation = params["declineRotation"].as_bool() == Some(true);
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

fn committed_revoke<'a>(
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
    let wire = if parent == roster.head && seq == roster.head_seq + 1 {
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
