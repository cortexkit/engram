use crate::test_support::{ceremony_test_state, ceremony_test_state_at, kdf};
use crate::*;
use engram_core::control::{record_from_bytes, verify_chain, RecordBody};
use engram_worker_harness::proxy::{ProxiedRequest, RecordingProxy};
use engram_worker_harness::{RuntimeAvailability, V2Credential, WorkerHarness};

fn is_wrapper_put(request: &ProxiedRequest) -> bool {
    request.method == "PUT" && request.path.starts_with("/wrapper/")
}

fn is_rotation_append(request: &ProxiedRequest) -> bool {
    request.path.ends_with("/roster")
        && request.json_body.as_ref().is_some_and(|body| {
            serde_json::from_value::<Vec<u8>>(body["record"].clone())
                .ok()
                .and_then(|wire| record_from_bytes(&wire))
                .is_some_and(|record| matches!(record.body, RecordBody::KeyRotate { .. }))
        })
}

fn revoke_under_attestation(crash_after_append: bool) {
    let _kdf = kdf();
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP attested wrapper rotation: {reason}");
            return;
        }
    };
    let mut worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [if crash_after_append { 0x9b } else { 0x9a }; 16];
    let reader = worker.client_for_account(account).unwrap();
    let jwt = reader.account_jwt();
    let (path, state) = ceremony_test_state();
    let enrolled = state
        .enroll(&json!({"accountJwt": jwt, "quotaBytes": 1_000_000}))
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
    let append = interrupted.iter().position(is_rotation_append).unwrap();
    assert!(put < append);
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
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .is_none());
    let confirmed = state
        .recovery_confirm(&json!({"recoveryCode": resumed["recoveryCode"]}))
        .unwrap();
    assert_eq!(confirmed["complete"], true, "{confirmed}");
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
