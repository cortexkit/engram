use super::test_cloud::{SyncFault, TestCloud};
use crate::test_support::{ceremony_test_state, kdf};
use crate::*;
use engram_core::control::{self, ControlRecord, RecordBody};

pub(super) struct TestHome(pub(super) std::path::PathBuf);

impl Drop for TestHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) fn primary() -> (TestHome, EngramState, serde_json::Value) {
    let (path, state) = ceremony_test_state();
    let path = TestHome(path);
    let claims =
        engram_core::jwt::b64url_encode(json!({"sub": "ab".repeat(16)}).to_string().as_bytes());
    state
        .enroll_legacy(&json!({"accountJwt": format!("h.{claims}.s"), "quotaBytes": 10_000_000}))
        .unwrap();
    let source = path.0.join("keys-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/data"), b"captured offline").unwrap();
    let descriptor = path.0.join("keys-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[
          {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    (
        path,
        state,
        json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true}),
    )
}

pub(super) fn signer(ks: &keystore::Keystore) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
}

fn rotation(ks: &keystore::Keystore) -> Vec<ControlRecord> {
    let genesis = control::record_from_bytes(&ks.genesis_wire).unwrap();
    let other_device = ed25519_dalek::SigningKey::from_bytes(&[24; 32]);
    let add = control::sign_record(
        control::record_hash(&genesis),
        1,
        &signer(ks),
        RecordBody::RosterAdd {
            new_pubkey: other_device.verifying_key().to_bytes(),
            device_pseudonym: [25; 16],
            ts: 2,
        },
    );
    let rotate = control::sign_record(
        control::record_hash(&add),
        2,
        &other_device,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [26; 32],
            new_wrapper_ct_hash: [27; 32],
            new_recovery_authority_pubkey: other_device.verifying_key().to_bytes(),
            bmk_commitment: [28; 32],
            ts: 3,
        },
    );
    vec![genesis, add, rotate]
}

pub(super) fn stage(
    state: &EngramState,
    capture: &serde_json::Value,
) -> engram_store::GenerationRow {
    state.backup_run_management(capture).unwrap();
    state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap()
}

fn target(cloud: &TestCloud) -> cloud::CloudTarget {
    cloud::CloudTarget::new(cloud.url.clone(), "test-jwt".into(), None)
}

fn publish(
    state: &EngramState,
    generation: &engram_store::GenerationRow,
    cloud: &TestCloud,
) -> (String, String) {
    state
        .publish_generation(
            &json!({"workerUrl": cloud.url, "accountJwt": "test-jwt"}),
            generation,
        )
        .unwrap_err()
}

fn assert_no_uploads(cloud: &TestCloud) {
    let cloud = cloud.state.lock().unwrap();
    assert!(cloud
        .requests
        .iter()
        .any(|(_, path)| path.ends_with("/sync-challenge")));
    assert!(
        cloud.requests.iter().all(|(method, path)| {
            method == "GET"
                || (method == "POST" && (path.ends_with("/sync") || path.ends_with("/auth")))
        }),
        "unexpected upload in {:?}",
        cloud.requests
    );
}

#[test]
fn verified_missing_bmk_refuses_offline_capture_and_health_explains_why() {
    let _slot = kdf();
    let (_path, state, capture) = primary();
    let kf = state.keystore.as_ref().unwrap();
    let ks = kf.load().unwrap().unwrap();
    let cloud = TestCloud::start(rotation(&ks), Some(signer(&ks).verifying_key().to_bytes()));
    sync_chain(&target(&cloud), &ks, kf).unwrap();
    drop(cloud);

    let error = state
        .backup_run_management(&capture)
        .expect_err("offline sealing must stop");
    assert_eq!(error.0, "keys_out_of_date");
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .is_none());
    let report = state.health_report();
    assert!(format!("{report:?}").contains(
        "This computer needs the new backup keys. It gets them from one of your other computers by itself."
    ));

    // The page says it too right after a start, when the health doesn't know it yet.
    state.settings.test_cloud_url("http://127.0.0.1:9");
    state.refresh_startup_health_cache();
    assert!(!state.health_cache.read().unwrap().keys_out_of_date);
    let page = state.backup_overview(&json!({})).unwrap();
    assert_eq!(page["code"], "keys_out_of_date", "{page}");
}

#[test]
fn unseen_rotation_allows_offline_capture_but_refuses_publication_without_uploads() {
    let _slot = kdf();
    let (_path, state, capture) = primary();
    let ks = state.enrollment().unwrap();
    assert!(!ks.genesis_wire.is_empty() && !ks.wrapper_wire.is_empty());
    let cloud = TestCloud::start(rotation(&ks), Some(signer(&ks).verifying_key().to_bytes()));
    let generation = stage(&state, &capture);
    assert_eq!(generation.key_epoch, 0);
    assert!(cloud.state.lock().unwrap().requests.is_empty());

    let error = publish(&state, &generation, &cloud);
    assert_no_uploads(&cloud);
    assert_eq!(error.0, "keys_out_of_date", "{error:?}");
}

#[test]
fn successful_genesis_only_sync_prevents_bootstrap_on_later_sync_failures() {
    let _slot = kdf();
    let (_path, state, capture) = primary();
    let kf = state.keystore.as_ref().unwrap();
    let ks = kf.load().unwrap().unwrap();
    let rotated = rotation(&ks);
    let cloud = TestCloud::start(
        rotated[..1].to_vec(),
        Some(signer(&ks).verifying_key().to_bytes()),
    );
    sync_chain(&target(&cloud), &ks, kf).unwrap();
    let generation = stage(&state, &capture);
    {
        let mut worker = cloud.state.lock().unwrap();
        worker.chain = rotated;
        worker.requests.clear();
    }
    for (fault, code) in [
        (SyncFault::NotEnrolled, "device_not_enrolled"),
        (SyncFault::Auth, "cloud_sync_failed"),
        (SyncFault::Transport, "cloud_sync_failed"),
        (SyncFault::Malformed, "cloud_sync_failed"),
    ] {
        cloud.state.lock().unwrap().sync_fault = Some(fault);
        let error = publish(&state, &generation, &cloud);
        assert_no_uploads(&cloud);
        assert_eq!(error.0, code, "{error:?}");
        cloud.state.lock().unwrap().requests.clear();
    }
    assert!(kf.load().unwrap().unwrap().cloud_account);
}

#[test]
fn a_removed_computer_says_that_it_was_removed() {
    let _slot = kdf();
    let (_path, state, capture) = primary();
    let kf = state.keystore.as_ref().unwrap();
    let ks = kf.load().unwrap().unwrap();
    let cloud = TestCloud::start(
        rotation(&ks)[..1].to_vec(),
        Some(signer(&ks).verifying_key().to_bytes()),
    );
    sync_chain(&target(&cloud), &ks, kf).unwrap();
    let generation = stage(&state, &capture);
    cloud.state.lock().unwrap().sync_fault = Some(SyncFault::NotEnrolled);
    let error = publish(&state, &generation, &cloud);
    state.record_publish_outcome(generation.device_seq, &Err(error.clone()), None);

    const SENTENCE: &str = "This computer was removed from your backups.";
    state.refresh_health_cache();
    let (_, detail, metrics, summary) = state.health_report_with_summary();
    assert!(detail.contains(SENTENCE), "{detail}");
    assert!(summary.is_some_and(|summary| summary.contains("was removed from your backups")));
    assert_eq!(
        metrics["lastPublishFailure"]["code"],
        "publish_device_not_enrolled"
    );
    state.settings.test_cloud_url(&cloud.url);
    assert_eq!(
        state.backup_overview(&json!({})).unwrap()["sentence"],
        SENTENCE
    );
    assert_eq!(
        crate::health::backup_run_failure_sentence("publish_device_not_enrolled", 0, true),
        SENTENCE
    );
}

#[test]
fn never_synced_primary_bootstraps_and_records_cloud_genesis() {
    let _slot = kdf();
    let (_path, state, capture) = primary();
    let ks = state.enrollment().unwrap();
    let cloud = TestCloud::start(Vec::new(), Some(signer(&ks).verifying_key().to_bytes()));
    let generation = stage(&state, &capture);
    let _ = publish(&state, &generation, &cloud);
    let worker = cloud.state.lock().unwrap();
    assert_eq!(worker.chain.len(), 1);
    let writes: Vec<_> = worker
        .requests
        .iter()
        .filter(|(method, path)| method == "PUT" || path.ends_with("/lifecycle"))
        .collect();
    assert_eq!(writes.len(), 2, "{:?}", worker.requests);
    assert!(writes[0].1.starts_with("/wrapper/"));
    assert!(writes[1].1.ends_with("/lifecycle"));
    assert!(state.enrollment().unwrap().cloud_account);
}

#[test]
fn synced_primary_does_not_bootstrap_when_remote_purge_removes_the_account() {
    let _slot = kdf();
    let (_path, state, capture) = primary();
    let kf = state.keystore.as_ref().unwrap();
    let ks = kf.load().unwrap().unwrap();
    let chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
    let cloud = TestCloud::start(chain, Some(signer(&ks).verifying_key().to_bytes()));
    sync_chain(&target(&cloud), &ks, kf).unwrap();
    let generation = stage(&state, &capture);
    {
        let mut worker = cloud.state.lock().unwrap();
        worker.chain.clear();
        worker.requests.clear();
    }

    let error = publish(&state, &generation, &cloud);
    assert_no_uploads(&cloud);
    assert_eq!(error.0, "cloud_sync_failed", "{error:?}");
    assert!(error.1.contains("account not found"), "{error:?}");
    assert!(cloud.state.lock().unwrap().chain.is_empty());
}

#[test]
fn own_genesis_does_not_bootstrap_on_an_unrelated_route_404() {
    let _slot = kdf();
    let (_path, state, capture) = primary();
    let ks = state.enrollment().unwrap();
    let chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
    let cloud = TestCloud::start(chain, Some(signer(&ks).verifying_key().to_bytes()));
    cloud.state.lock().unwrap().sync_fault = Some(SyncFault::RouteMissing);
    let generation = stage(&state, &capture);

    let error = publish(&state, &generation, &cloud);
    assert_no_uploads(&cloud);
    assert_eq!(error.0, "cloud_sync_failed", "{error:?}");
    assert!(error.1.contains("not found"), "{error:?}");
    assert!(!state.enrollment().unwrap().cloud_account);
}

#[test]
fn preparing_a_rotation_refuses_to_seal_a_wrapper_missing_an_earlier_epoch() {
    let _slot = kdf();
    let (_path, state, _) = primary();
    let mut ks = state.enrollment().unwrap();
    let chain = rotation(&ks);
    ks.bmks = vec![(1, [31; 32])];
    let result = derive_rotation_payload(&ks, &chain, &[32; 32], 2);
    assert_eq!(
        result.err().expect("the wrapper must include epoch zero").0,
        "keys_out_of_date"
    );
}
