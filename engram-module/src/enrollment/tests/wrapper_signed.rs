use crate::test_support::{ceremony_test_state, ceremony_test_state_at, kdf};
use crate::*;
use engram_core::control::{record_from_bytes, verify_chain, RecordBody};
use engram_worker_harness::proxy::{ProxiedRequest, RecordingProxy};
use engram_worker_harness::{RuntimeAvailability, V2Credential, WorkerHarness};
use std::path::PathBuf;

fn is_wrapper_put(request: &ProxiedRequest) -> bool {
    request.method == "PUT" && request.path.starts_with("/wrapper/")
}

fn append_body(request: &ProxiedRequest) -> Option<RecordBody> {
    request.path.ends_with("/roster").then_some(())?;
    let body = request.json_body.as_ref()?;
    let wire: Vec<u8> = serde_json::from_value(body["record"].clone()).ok()?;
    record_from_bytes(&wire).map(|record| record.body)
}

fn is_rotation_append(request: &ProxiedRequest) -> bool {
    matches!(append_body(request), Some(RecordBody::KeyRotate { .. }))
}

pub(super) fn enrolled_worker(
    account: [u8; 16],
) -> Option<(WorkerHarness, PathBuf, EngramState, String)> {
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP wrapper rotation: {reason}");
            return None;
        }
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let reader = worker.client_for_account(account).unwrap();
    let jwt = reader.account_jwt();
    let (path, state) = ceremony_test_state();
    let enrolled = state
        .enroll_legacy(&json!({"accountJwt": jwt, "quotaBytes": 1_000_000}))
        .unwrap();
    state
        .recovery_confirm(&json!({"recoveryCode": enrolled["recoveryCode"]}))
        .unwrap();
    let ks = state.enrollment().unwrap();
    let bootstrap = cloud::CloudTarget::new(worker.base_url(), jwt.into(), None);
    bootstrap
        .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
        .unwrap();
    cloud::publish_genesis_blocking(
        &bootstrap,
        account,
        ks.device_seed,
        ks.genesis_wire.clone(),
        1_000_000,
    )
    .unwrap();
    Some((
        worker,
        path,
        state,
        enrolled["recoveryCode"].as_str().unwrap().to_owned(),
    ))
}

#[test]
fn vault_recovery_seal_retires_the_old_copy_on_the_real_worker() {
    use crate::enrollment::recovery_seal::with_test_reply;
    use engram_core::wrapper::{open_wrapper_v2, parse_wrapper_frame, WRAPPER_FORMAT_V2};

    let _kdf = kdf();
    let account = [0x9c; 16];
    let Some((worker, path, state, old_code)) = enrolled_worker(account) else {
        return;
    };
    let reader = worker.client_for_account(account).unwrap();
    let jwt = reader.account_jwt();
    let old = state.enrollment().unwrap();
    let other = fold_scale_worker::second_device(&worker, &state);
    let cloud = cloud::CloudTarget::new(worker.base_url(), jwt.into(), None);
    assert!(engram_core::wrapper::open_wrapper(
        &old_code,
        &old.account_id,
        &old.keyset_id,
        &cloud.get_wrapper(&old.wrapper_locator).unwrap().unwrap()
    )
    .is_ok());

    let params = json!({"confirm": true, "devicePseudonym": hex16(&other.device_pseudonym), "workerUrl": worker.base_url(), "accountJwt": jwt});
    with_test_reply(
        include_bytes!("recovery-derived-key-v1/success.json"),
        || {
            let approval = crate::approval::prepare_call(&state, REVOKE_OP, &params).unwrap();
            assert!(approval
                .summary
                .unwrap()
                .contains("the old recovery code stops working"));
            let reply = state
                .revoke_prepared(&params, approval.revoke.as_ref())
                .unwrap();
            assert_eq!(reply["complete"], true);
            assert!(reply.get("recoveryCode").is_none());
            assert!(cloud.get_wrapper(&old.wrapper_locator).unwrap().is_none());
            let new = state.enrollment().unwrap();
            let wire = cloud.get_wrapper(&new.wrapper_locator).unwrap().unwrap();
            assert_eq!(
                parse_wrapper_frame(&wire).unwrap().format,
                WRAPPER_FORMAT_V2
            );
            let key = state.recovery_seal_key().unwrap();
            assert_eq!(new.recovery_renewal().last_matched_id, Some(key.id));
            assert_eq!(
                open_wrapper_v2(&key.key, &new.account_id, &new.keyset_id, &wire)
                    .unwrap()
                    .0,
                1
            );
        },
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn revoke_under_attestation(crash_after_append: bool) {
    let _kdf = kdf();
    let account = [if crash_after_append { 0x9b } else { 0x9a }; 16];
    let Some((mut worker, path, state, genesis_code)) = enrolled_worker(account) else {
        return;
    };
    let reader = worker.client_for_account(account).unwrap();
    let jwt = reader.account_jwt();
    let ks = state.enrollment().unwrap();
    let genesis_locator = ks.wrapper_locator;
    let bootstrap = cloud::CloudTarget::new(worker.base_url(), jwt.into(), None);
    let lost = fold_scale_worker::second_device(&worker, &state);

    std::fs::write(worker.persist_dir().join("attestation-enforced"), []).unwrap();
    worker.restart().unwrap();
    let reader = worker.client_for_account(account).unwrap();
    let refused = reader
        .put_wrapper(&[1; 32], &ks.wrapper_wire, V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(
        refused.status,
        401,
        "attestation must actually be enforced: {}",
        refused.text()
    );

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let params = json!({"confirm": true, "devicePseudonym": hex16(&lost.device_pseudonym),
                        "workerUrl": proxy.url(), "accountJwt": jwt});
    let mut appended = false;
    proxy.set_refusal(Some(Box::new(move |request| {
        if !crash_after_append {
            return is_rotation_append(request);
        }
        if appended {
            return true;
        }
        appended = is_rotation_append(request);
        false
    })));
    let refusal = state.revoke(&params).unwrap_err();
    let interrupted = proxy.take_requests();
    assert_eq!(
        refusal.0,
        if crash_after_append {
            "rotation_reconcile_failed"
        } else {
            "rotation_not_committed"
        },
        "{refusal:?}"
    );
    let put = interrupted
        .iter()
        .position(|request| is_wrapper_put(request) && !request.refused)
        .unwrap();
    let revoke = interrupted
        .iter()
        .position(|request| matches!(append_body(request), Some(RecordBody::RosterRevoke { .. })))
        .unwrap();
    let append = interrupted.iter().position(is_rotation_append).unwrap();
    assert!(
        put < revoke && revoke < append,
        "wrapper PUT must precede the revoke"
    );
    assert_eq!(interrupted[append].refused, !crash_after_append);

    let store = state.store.as_ref().unwrap();
    let wal = store.rotation_wal().unwrap().unwrap();
    let record = record_from_bytes(&wal.control_record).unwrap();
    let RecordBody::KeyRotate {
        new_wrapper_locator,
        new_wrapper_ct_hash,
        ..
    } = record.body
    else {
        panic!("rotation WAL does not hold a KEY_ROTATE");
    };
    let wrapper_path = format!("/wrapper/{}", hex32(&new_wrapper_locator));
    assert_eq!(interrupted[put].path, wrapper_path);
    assert_eq!(
        interrupted
            .iter()
            .filter(|request| is_wrapper_put(request))
            .map(|request| request.path.as_str())
            .collect::<Vec<_>>(),
        [wrapper_path.as_str(), wrapper_path.as_str()]
    );
    let uploaded = reader
        .get_wrapper(&new_wrapper_locator, V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(uploaded.status, 200, "{}", uploaded.text());
    assert_eq!(
        *blake3::hash(&uploaded.body).as_bytes(),
        new_wrapper_ct_hash
    );
    assert!(state.enrollment().unwrap().bmk_for_epoch(1).is_none());
    drop(state);

    proxy.set_refusal(None);
    let (path, state) = ceremony_test_state_at(path);
    let resumed = state.revoke(&params).unwrap();
    assert_eq!(resumed["rotation"], "landed", "{resumed}");
    let retried = proxy.take_requests();
    assert_eq!(
        retried
            .iter()
            .filter(|request| is_wrapper_put(request))
            .count(),
        usize::from(!crash_after_append)
    );
    assert_eq!(
        retried
            .iter()
            .filter(|request| is_rotation_append(request))
            .count(),
        usize::from(!crash_after_append)
    );
    let ks = state.enrollment().unwrap();
    assert!(ks.bmk_for_epoch(1).is_some());
    let chain = bootstrap.get_chain_with_account_jwt(&account, 0).unwrap();
    let chain: Vec<_> = chain
        .iter()
        .map(|wire| record_from_bytes(wire).unwrap())
        .collect();
    let roster = verify_chain(&chain).unwrap();
    assert_eq!(chain.len(), 4);
    assert!(matches!(chain[2].body, RecordBody::RosterRevoke { .. }));
    assert_eq!(
        engram_core::control::record_to_bytes(&chain[3]),
        wal.control_record
    );
    assert!(!roster
        .devices
        .values()
        .any(|device| *device == lost.device_pseudonym));
    engram_core::wrapper::open_wrapper(
        resumed["recoveryCode"].as_str().unwrap(),
        &ks.account_id,
        &ks.keyset_id,
        &uploaded.body,
    )
    .unwrap();
    assert!(bootstrap.get_wrapper(&genesis_locator).unwrap().is_none());
    let (recovery_path, fresh) = ceremony_test_state();
    let old_code = fresh.recover(&json!({
        "accountId": hex16(&account),
        "accountJwt": jwt,
        "workerUrl": worker.base_url(),
        "recoveryCode": genesis_code,
    }));
    assert_eq!(old_code.unwrap_err().0, "recovery_key_wrong");
    assert!(fresh.enrollment().is_none());
    drop(fresh);
    std::fs::remove_dir_all(recovery_path).unwrap();
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .is_none());
    assert_eq!(resumed["complete"], true, "{resumed}");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn wrapper_signed_resume_after_wrapper_upload_under_attestation() {
    revoke_under_attestation(false);
}

#[test]
fn wrapper_signed_resume_after_rotation_append_under_attestation() {
    revoke_under_attestation(true);
}

#[test]
fn rotating_revoke_at_wrapper_limit_does_not_append_or_leave_a_journal() {
    let _kdf = kdf();
    let account = [0x9c; 16];
    let Some((worker, path, state, _)) = enrolled_worker(account) else {
        return;
    };
    let lost = fold_scale_worker::second_device(&worker, &state);
    let ks = state.enrollment().unwrap();
    // Fill the table as this device's own signed uploads for the next key
    // epoch: the Worker refuses an unsigned upload once the account exists.
    let mut client = worker.client_for_account(account).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    client
        .mint_worker_token(account, &signer, ks.control_head, ks.account_generation)
        .unwrap();
    // Their headers must say so as well, or the Worker makes room from them.
    let mut next_copy = ks.wrapper_wire.clone();
    next_copy[5..9].copy_from_slice(&1u32.to_le_bytes());
    for i in 1..=63 {
        let locator = [i; 32];
        assert_ne!(locator, ks.wrapper_locator);
        let reply = client
            .put_device_wrapper(account, &signer, &locator, &next_copy, 1)
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
    }

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let params = json!({"confirm": true, "devicePseudonym": hex16(&lost.device_pseudonym),
                        "workerUrl": proxy.url(), "accountJwt": client.account_jwt()});
    let refusal = state.revoke(&params).unwrap_err();
    assert_eq!(refusal.0, "recovery_copy_limit", "{refusal:?}");
    let requests = proxy.take_requests();
    assert!(requests.iter().any(is_wrapper_put));
    assert!(requests
        .iter()
        .all(|request| append_body(request).is_none()));
    let store = state.store.as_ref().unwrap();
    assert!(store.revoke_journal().unwrap().is_none());
    assert!(store.rotation_wal().unwrap().is_none());
    let target = cloud::CloudTarget::new(worker.base_url(), client.account_jwt().into(), None);
    let chain = target.get_chain_with_account_jwt(&account, 0).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(
        engram_core::control::record_hash(&record_from_bytes(&chain[1]).unwrap()),
        ks.control_head,
    );

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
