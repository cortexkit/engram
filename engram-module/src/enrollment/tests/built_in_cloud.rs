use crate::test_support::{backup_test_source, ceremony_test_state, kdf, session_fix_pub};
use crate::*;
use engram_worker_harness::{RuntimeAvailability, WorkerHarness};

const VAULT_RECOVERY_KEY: &[u8] = include_bytes!("recovery-derived-key-v1/success.json");

// Test the built-in address even when running with development overrides enabled.
pub(super) fn release_params(params: serde_json::Value) -> serde_json::Value {
    assert!(params.get("workerUrl").is_none());
    params
}

#[test]
fn built_in_cloud_new_computer_enrolls_backs_up_restores_and_unenrolls() {
    let _slot = kdf();
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP real-Worker enable: {reason}");
            return;
        }
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0x2d; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt();
    let (path, state) = ceremony_test_state();
    let _home = crate::session::TestDirectory(path.clone());
    state.settings.test_cloud_url(&worker.base_url());
    let enrolled = enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
        state.enroll(&release_params(
            json!({"accountJwt": jwt, "quotaBytes": 1_u64 << 30}),
        ))
    })
    .unwrap();
    assert_eq!(enrolled["complete"], true);

    let (source, descriptor) = backup_test_source(&path);
    let capture = json!({"descriptorPath": descriptor, "sourceRoot": source});
    let mut first_params = capture.clone();
    first_params["accountJwt"] = json!(jwt);
    let first = state
        .backup_run_management(&release_params(first_params))
        .unwrap();
    assert_eq!(first["published"], true);

    std::fs::write(source.join("tree/data.bin"), b"new backup contents").unwrap();
    let second = state
        .backup_run_management(&release_params(capture))
        .unwrap();
    assert_eq!(second["published"], true);
    assert_ne!(first["generation"], second["generation"]);
    let status = state.status(&release_params(json!({"accountJwt": jwt})));
    assert_eq!(status["lastGeneration"]["published"], true);
    assert!(status["cloudStateError"].is_null());

    let target = path.join("restored");
    state
        .restore_run(&release_params(json!({
            "generation": second["generation"], "entry": "configs/tree", "targetRoot": target,
            "accountJwt": jwt,
        })))
        .unwrap();
    assert_eq!(
        std::fs::read(target.join("configs_tree/data.bin")).unwrap(),
        b"new backup contents"
    );

    let quota = release_params(json!({"quotaBytes": 2_u64 << 30}));
    let approved = crate::approval::prepare_call(&state, QUOTA_SET_OP, &quota).unwrap();
    assert!(approved.quota_raise_only);
    assert_eq!(
        state.quota_set(&quota, approved.quota_raise_only).unwrap()["quotaBytes"],
        2_u64 << 30
    );

    let export = release_params(json!({
        "generationSeq": second["generation"], "dir": path.join("exported"), "accountJwt": jwt,
    }));
    assert!(crate::approval::prepare_call(&state, EXPORT_GENERATION_OP, &export).is_ok());
    assert_eq!(
        state.export_generation(&export).unwrap()["missing"],
        json!([])
    );

    let unenroll = release_params(json!({
        "confirmPhrase": "delete my local engram enrollment", "accountJwt": jwt,
    }));
    assert_eq!(
        state.unenroll(&unenroll).unwrap_err().0,
        "account_still_live"
    );

    let (peer_path, peer) = ceremony_test_state();
    let _peer_home = crate::session::TestDirectory(peer_path);
    peer.settings.test_cloud_url(&worker.base_url());
    let request = peer
        .enroll_request(&release_params(json!({"accountId": hex16(&account)})))
        .unwrap();
    let challenge = state
        .enroll_challenge(&release_params(
            json!({"requestBlob": request["requestBlob"]}),
        ))
        .unwrap();
    let approval = state
        .enroll_approve(&release_params(
            json!({"confirm": true, "challengeId": challenge["challengeId"]}),
        ))
        .unwrap();
    let complete = release_params(json!({
        "challengeBlob": challenge["challengeBlob"], "approveBlob": approval["approveBlob"],
    }));
    assert!(crate::approval::prepare_call(&peer, ENROLL_COMPLETE_OP, &complete).is_ok());
    peer.enroll_complete(&complete).unwrap();
    let device = hex16(&state.enrollment().unwrap().device_pseudonym);
    let revoke = release_params(json!({"confirm": true, "devicePseudonym": device}));
    let revoked =
        enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || peer.revoke(&revoke))
            .unwrap();
    assert_eq!(revoked["rotation"], "landed");
    let approved = crate::approval::prepare_call(&state, UNENROLL_OP, &unenroll).unwrap();
    state
        .unenroll_prepared(&unenroll, approved.unenroll.as_ref())
        .unwrap();
    assert!(state.enrollment_checked().unwrap().is_none());
}

#[test]
fn built_in_cloud_session_operations_use_device_credentials() {
    let _slot = kdf();
    let account = [0x2e; 16];
    let Some((worker, path, state, _)) = super::wrapper_signed::enrolled_worker(account) else {
        return;
    };
    let _home = crate::session::TestDirectory(path);
    state.settings.test_cloud_url(&worker.base_url());
    let session = [0x2f; 16];
    let session_ref = hex16(&session);
    let params = release_params(json!({"sessionRef": session_ref}));
    assert_eq!(state.session_register(&params).unwrap()["registered"], true);
    let take = release_params(json!({"sessionRef": session_ref, "confirm": true}));
    assert_eq!(
        state.session_force_take(&take).unwrap()["leaseState"],
        "active"
    );
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(session).unwrap().unwrap();
    row.state = engram_store::LeaseState::Parked;
    store.put_lease_state(&row).unwrap();
    let repair = release_params(json!({"sessionRef": session_ref, "retryGeneration": 1}));
    assert_eq!(
        state.session_park_repair(&repair).unwrap()["leaseState"],
        "active"
    );

    session_fix_pub(&state, session, engram_store::LeasePubOk::Ok);
    let admit = release_params(json!({"sessionRef": session_ref, "walBytes": "6162"}));
    state.session_admit(&admit).unwrap();
    let status = release_params(json!({"sessionRef": session_ref, "includeCloudArchives": true}));
    state.session_status(&status).unwrap();
    assert!(state.session_stop_eval(&params).unwrap()["classification"].is_object());
    state.session_handoff(&params).unwrap();
    assert_eq!(
        state.session_read(&params).unwrap()["records"][0]["walBytes"],
        "6162"
    );
    assert!(state.session_seed_fence(&params).unwrap()["fenceEpoch"].is_u64());

    let fork = release_params(json!({"sessionRef": session_ref, "baseTokenHash": "00".repeat(32)}));
    assert_eq!(
        state.session_fork_publish(&fork).unwrap()["registered"],
        true
    );
}
