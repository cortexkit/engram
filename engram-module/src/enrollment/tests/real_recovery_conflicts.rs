use super::super::{real_conflicts::append_quota_change, wrapper_signed::enrolled_worker};
use crate::test_support::{ceremony_test_state, kdf};
use crate::*;
use engram_core::control::{self, RecordBody};
use engram_worker_harness::proxy::RecordingProxy;

#[test]
fn recovery_conflict_quota_race_allows_retry_with_same_code_real_worker() {
    let _slot = kdf();
    let account = [0xBE; 16];
    let Some((worker, source_path, source, code)) = enrolled_worker(account) else {
        return;
    };
    let (path, recovering) = ceremony_test_state();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let original = source.enrollment().unwrap();
    let worker_url = worker.base_url();
    let mut raced = false;
    proxy.set_refusal(Some(Box::new(move |r| {
        if !raced && r.method == "POST" && r.path.ends_with("/recovery") {
            raced = true;
            append_quota_change(&worker_url, &original);
        }
        false
    })));
    let client = worker.client_for_account(account).unwrap();
    let params = json!({"accountId": hex16(&account), "recoveryCode": code,
                        "workerUrl": proxy.url(), "accountJwt": client.account_jwt()});
    let mut wrong_kind = params.clone();
    wrong_kind.as_object_mut().unwrap().remove("recoveryCode");
    wrong_kind["derivedKey"] = json!(engram_core::jwt::b64url_encode(&[0_u8; 32]));
    assert_eq!(
        recovering.recover(&wrong_kind).unwrap_err().0,
        "recovery_input_mismatch"
    );
    assert_eq!(
        recovering.recover(&params).unwrap_err().0,
        "recovery_reset_conflict"
    );
    let recovered = recovering.recover(&params).unwrap();
    assert_eq!(recovered["complete"], true);
    assert!(recovered.get("recoveryConfirmationRequired").is_none());
    assert_eq!(recovered["controlSeq"], 3);
    assert!(recovering
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
    drop((source, recovering));
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(source_path).unwrap();
}

fn rotate_at_worker_tip(source: &EngramState, url: &str, jwt: &str) {
    let ks = source.enrollment().unwrap();
    let target = cloud::CloudTarget::new(url.into(), jwt.into(), None);
    let wires = target
        .get_chain_with_account_jwt(&ks.account_id, 0)
        .unwrap();
    let mut chain = decode_verified_chain(&wires).unwrap();
    let roster = control::verify_chain(&chain).unwrap();
    assert!(matches!(
        chain.last().unwrap().body,
        RecordBody::RecoveryReset { .. }
    ));
    let derived =
        enrollment::rotation::derive_rotation_payload(&ks, &chain, &[0xF5; 32], 1).unwrap();
    target
        .mint_with_synced_head(&ks, roster.head, ks.account_generation)
        .unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    target
        .put_rotation_wrapper(
            &ks.account_id,
            &signer,
            &derived.wrapper_locator,
            &derived.wrapper_wire,
            1,
        )
        .unwrap();
    let record = control::sign_record(
        roster.head,
        roster.head_seq + 1,
        &signer,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: derived.wrapper_locator,
            new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
            new_recovery_authority_pubkey: derived.recovery_authority,
            bmk_commitment: control::bmk_commitment(&ks.keyset_id, 1, &derived.bmk),
            ts: now_micros(),
        },
    );
    target
        .control_append(
            ks.account_id,
            &signer,
            roster.head,
            control::record_to_bytes(&record),
        )
        .unwrap();
    chain.push(record);
    let advanced = control::verify_chain(&chain).unwrap();
    source
        .keystore
        .as_ref()
        .unwrap()
        .update_after_rotation(
            1,
            derived.bmk,
            derived.wrapper_locator,
            derived.wrapper_wire.clone(),
            advanced.head,
            advanced.head_seq,
            advanced.devices.into_iter().collect(),
        )
        .unwrap();
}

#[test]
fn recovery_conflict_join_after_epoch_advanced_can_revoke_real_worker() {
    let _slot = kdf();
    let account = [0xBF; 16];
    let Some((worker, source_path, source, code)) = enrolled_worker(account) else {
        return;
    };
    let source = Arc::new(source);
    let (path, recovering) = ceremony_test_state();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let rotation_jwt = jwt.clone();
    let worker_url = worker.base_url();
    let rotation_source = Arc::clone(&source);
    let mut reset_sent = false;
    let mut rotated = false;
    proxy.set_refusal(Some(Box::new(move |r| {
        if r.method == "POST" && r.path.ends_with("/recovery") {
            reset_sent = true;
        } else if reset_sent && !rotated && r.method == "GET" && r.path.contains("/chain?") {
            rotated = true;
            rotate_at_worker_tip(&rotation_source, &worker_url, &rotation_jwt);
        }
        false
    })));
    let recovery_params = json!({"accountId": hex16(&account), "recoveryCode": code,
                        "workerUrl": proxy.url(), "accountJwt": jwt});
    assert_eq!(
        recovering.recover(&recovery_params).unwrap_err().0,
        "recovery_epoch_advanced"
    );
    assert!(recovering.enrollment().is_none());
    let target = cloud::CloudTarget::new(worker.base_url(), jwt, None);
    let chain =
        decode_verified_chain(&target.get_chain_with_account_jwt(&account, 0).unwrap()).unwrap();
    let bootstrap = chain
        .iter()
        .find_map(|r| match r.body {
            RecordBody::RecoveryReset {
                device_pseudonym, ..
            } => Some(device_pseudonym),
            _ => None,
        })
        .unwrap();

    let request = recovering
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let challenge = source
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approval = source.enroll_approve(&json!({"confirm": true, "challengeId": challenge["challengeId"], "workerUrl": worker.base_url()})).unwrap();
    recovering.enroll_complete(&json!({"challengeBlob": challenge["challengeBlob"], "approveBlob": approval["approveBlob"], "workerUrl": worker.base_url()})).unwrap();
    let revoke = recovering
        .revoke(&json!({"confirm": true, "declineRotation": true,
                    "devicePseudonym": hex16(&bootstrap), "workerUrl": worker.base_url()}))
        .unwrap();
    assert_eq!(revoke["revoked"], true);
    drop((proxy, source, recovering));
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(source_path).unwrap();
}
