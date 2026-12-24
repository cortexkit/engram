use super::ceremony::approval_now_ms;
use super::{check_persisted_root, cloud_route_error};
use crate::cloud::CloudTarget;
use crate::keystore::ceremony::{Ceremonies, CeremonyKey};
use crate::keystore::{ceremony_failure, Keystore};
use crate::{hex16, store_error};
use engram_core::control::{self, record_to_bytes, ControlRecord, RosterState};
use engram_core::enrollment::{seal_approve_blob, EnrollmentTransfer};
use engram_store::EngramStore;
use serde_json::{json, Value};

type Refusal = (String, String);

pub(super) fn expired() -> Refusal {
    (
        "enrollment_expired".into(),
        "the enrollment challenge or approval is missing or expired".into(),
    )
}

pub(super) fn displaced() -> Refusal {
    (
        "enrollment_conflict".into(),
        "Another account change took the approved record’s place. Start a new challenge and compare the new code before approving again.".into(),
    )
}

pub(super) fn read_chain(
    target: &CloudTarget,
    ks: &Keystore,
) -> Result<(Vec<ControlRecord>, RosterState), Refusal> {
    let wires = target
        .get_chain(&ks.account_id, 0)
        .map_err(cloud_route_error)?;
    if wires.is_empty() {
        return Err((
            "genesis_unresolved".into(),
            "enrollment is refused until genesis is resolved".into(),
        ));
    }
    let chain = wires
        .iter()
        .map(|wire| control::record_from_bytes(wire))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| ("chain_invalid".into(), "undecodable control record".into()))?;
    let roster =
        control::verify_chain(&chain).map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
    if roster.account_id != ks.account_id {
        return Err((
            "account_mismatch".into(),
            "served control chain names another account".into(),
        ));
    }
    // A valid prefix older than our verified root cannot establish absence
    // or justify deleting a possibly committed approval.
    let hashes: Vec<_> = chain.iter().map(control::record_hash).collect();
    check_persisted_root(&hashes, ks.control_seq, ks.control_head)?;
    Ok((chain, roster))
}

fn check_retention(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    id: [u8; 32],
) -> Result<(), Refusal> {
    if store
        .retire_ended_enrollment_intent(id, approval_now_ms())
        .map_err(store_error)?
    {
        ceremonies
            .remove([CeremonyKey::Responder(id)])
            .map_err(ceremony_failure)?;
        return Err(expired());
    }
    Ok(())
}

pub(super) fn retained_reply(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    ks: &Keystore,
    chain: &[ControlRecord],
    roster: &RosterState,
    id: [u8; 32],
) -> Result<Value, Refusal> {
    // A reply is not a delivery acknowledgment. Keep both the ciphertext
    // and the responder secret until retirement so a lost reply is retryable.
    check_retention(store, ceremonies, id)?;
    let intent = store
        .enrollment_intent(id)
        .map_err(store_error)?
        .ok_or_else(expired)?;
    let secret = ceremonies.responder(id).map_err(ceremony_failure)?;
    let approve_blob = match store
        .enrollment_approval(id, roster.key_epoch)
        .map_err(store_error)?
    {
        Some(blob) => blob,
        None => {
            // The format has room for one root per conversation, but only for
            // 256, and a computer in use has more. The new computer needs
            // none: it reads the history of a conversation it takes over from
            // the cloud and checks it there. So the fields stay empty.
            let no_roots = engram_core::roots::RootSet::default()
                .canonical_bytes()
                .map_err(|e| ("roots_invalid".into(), format!("{e:?}")))?;
            let transfer = EnrollmentTransfer {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                bmks: ks.bmks.clone(),
                genesis_wire: chain.first().map(record_to_bytes).unwrap_or_default(),
                control_records: chain.iter().map(record_to_bytes).collect(),
                last_data_root: no_roots,
                last_control_root: roster.head,
                token_roots: Vec::new(),
                retired_terminal_roots: Vec::new(),
            };
            let blob = seal_approve_blob(
                &intent.request_blob,
                &intent.challenge_blob,
                *secret,
                &transfer,
            )
            .map_err(|e| ("transfer_failed".into(), format!("{e}")))?;
            // The ceremony lock covers both the re-read and this UPDATE. A
            // missing row is expired, never an invitation to recreate it.
            if !store
                .put_enrollment_approval(id, roster.key_epoch, &blob)
                .map_err(store_error)?
            {
                return Err(expired());
            }
            blob
        }
    };
    check_retention(store, ceremonies, id)?;
    Ok(json!({
        "account": hex16(&ks.account_id),
        "devicePseudonym": hex16(&intent.new_pseudonym),
        "challengeId": engram_core::jwt::b64url_encode(&id),
        "approveBlob": engram_core::jwt::b64url_encode(&approve_blob),
        "detail": "copy this approval blob back to the new device; it is bound to the displayed challenge",
    }))
}
