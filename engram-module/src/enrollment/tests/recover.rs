use super::super::recovery_seal::{self, RecoverySealKey};
use super::test_cloud::TestCloud;
use crate::test_support::{ceremony_test_state, ceremony_test_state_at};
use crate::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::SigningKey;
use engram_core::control::{self, RecordBody};
use engram_store::PendingRecoveryConfirm;
use std::path::PathBuf;
use zeroize::Zeroizing;

const ACCOUNT: [u8; 16] = [0x11; 16];

fn recovery_samples() -> serde_json::Value {
    let samples: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contract-samples/engram-recover-vault-key-v1/samples.json"
    ))
    .unwrap();
    assert_eq!(samples["contract"], "engram-recover-vault-key-v1");
    samples
}

fn vault_vector() -> (String, RecoverySealKey) {
    let reply: serde_json::Value =
        serde_json::from_slice(include_bytes!("recovery-derived-key-v1/success.json")).unwrap();
    let encoded = reply["result"]["key_b64url"].as_str().unwrap();
    let decoded = URL_SAFE_NO_PAD.decode(encoded).unwrap();
    (
        encoded.to_owned(),
        RecoverySealKey {
            id: hex_to_16(reply["result"]["recovery_key_id"].as_str().unwrap()).unwrap(),
            key: Zeroizing::new(decoded.try_into().unwrap()),
        },
    )
}

struct Fresh {
    path: PathBuf,
    state: EngramState,
}

impl Fresh {
    fn new() -> Self {
        let (path, state) = ceremony_test_state();
        Self { path, state }
    }

    fn pending(&self) -> Option<PendingRecoveryConfirm> {
        self.state
            .store
            .as_ref()
            .unwrap()
            .pending_recovery_confirm()
            .unwrap()
    }

    fn restart(self) -> Self {
        let Self { path, state } = self;
        drop(state);
        let (path, state) = ceremony_test_state_at(path);
        Self { path, state }
    }

    fn cleanup(self) {
        drop(self.state);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

fn format_two_cloud() -> (TestCloud, keystore::Keystore, String) {
    let (encoded, key) = vault_vector();
    let source = recovery_seal::vault_genesis(ACCOUNT, Some(1_000_000), key).unwrap();
    let genesis = control::record_from_bytes(&source.genesis_wire).unwrap();
    let server = TestCloud::start(vec![genesis], None);
    server
        .state
        .lock()
        .unwrap()
        .wrappers
        .insert(hex32(&source.wrapper_locator), source.wrapper_wire.clone());
    (server, source, encoded)
}

fn key_request(url: &str, key: &str) -> serde_json::Value {
    json!({"accountId": hex16(&ACCOUNT), "accountJwt": "fixture-account-jwt", "workerUrl": url, "derivedKey": key})
}

fn assert_completed(fresh: &Fresh, chain: &[control::ControlRecord], reply: &serde_json::Value) {
    assert_eq!(reply["complete"], true, "{reply}");
    assert!(reply.get("recoveryConfirmationRequired").is_none());
    assert_eq!(reply["recoveredEpochs"], json!([0]));
    assert!(fresh.pending().is_none());
    let ks = fresh.state.enrollment().unwrap();
    assert!(ks.pending_device_seed.is_none());
    let roster = control::verify_chain(chain).unwrap();
    assert_eq!(ks.control_head, roster.head);
    assert_eq!(reply["controlSeq"], roster.head_seq);
    let operational = SigningKey::from_bytes(&ks.device_seed)
        .verifying_key()
        .to_bytes();
    let RecordBody::RecoveryReset {
        new_device_pubkey: bootstrap,
        device_pseudonym,
        ..
    } = chain[chain.len() - 2].body
    else {
        panic!("the penultimate record is not a reset");
    };
    assert_ne!(bootstrap, operational);
    assert_eq!(roster.devices.get(&operational), Some(&device_pseudonym));
    assert!(!roster.devices.contains_key(&bootstrap));
    assert!(
        matches!(chain.last().unwrap().body, RecordBody::RosterRekey { old_pubkey, new_pubkey, .. }
        if old_pubkey == bootstrap && new_pubkey == operational)
    );
}

#[test]
fn daemon_recover_wrong_input_leaves_displaced_reset_and_local_state_untouched() {
    let (server, source, key) = format_two_cloud();
    let fresh = Fresh::new();
    let params = key_request(&server.url, &key);
    server.state.lock().unwrap().refuse_append = true;
    assert_eq!(
        fresh.state.recover(&params).unwrap_err().0,
        "recovery_reset_not_committed"
    );
    let pending = fresh.pending().unwrap();
    assert_eq!(pending.code_hash, [0; 32]);
    assert_eq!(pending.derivation_seed, None);
    {
        let mut cloud = server.state.lock().unwrap();
        let signer = SigningKey::from_bytes(&source.device_seed);
        let pubkey = SigningKey::from_bytes(&[0x8a; 32])
            .verifying_key()
            .to_bytes();
        cloud.chain.push(control::sign_record(
            source.control_head,
            1,
            &signer,
            RecordBody::RosterAdd {
                new_pubkey: pubkey,
                device_pseudonym: engram_core::cloud::sync::device_pseudonym(&pubkey),
                ts: 2,
            },
        ));
        cloud.refuse_append = false;
        cloud.requests.clear();
        cloud.sent.clear();
    }
    let head = control::verify_chain(&server.state.lock().unwrap().chain)
        .unwrap()
        .head;
    let mut wrong_kind = params.clone();
    wrong_kind.as_object_mut().unwrap().remove("derivedKey");
    wrong_kind["recoveryCode"] = json!("not the expected credential type");
    let mut wrong_key = params.clone();
    wrong_key["derivedKey"] = json!(URL_SAFE_NO_PAD.encode([0x42; 32]));
    for (input, code) in [
        (&wrong_kind, "recovery_input_mismatch"),
        (&wrong_key, "recovery_key_wrong"),
    ] {
        let (actual, message) = fresh.state.recover(input).unwrap_err();
        assert_eq!(actual, code);
        assert_eq!(
            message,
            recovery_samples()["samples"][code]["reply"]["message"]
        );
        assert_eq!(fresh.pending(), Some(pending.clone()));
        let keystore = fresh.state.keystore.as_ref().unwrap();
        assert!(!keystore.exists());
        assert!(keystore.test_vault().state().items.is_empty());
        assert_eq!(
            control::verify_chain(&server.state.lock().unwrap().chain)
                .unwrap()
                .head,
            head
        );
    }
    {
        let cloud = server.state.lock().unwrap();
        assert!(cloud.requests.iter().all(|(method, _)| method == "GET"));
        assert!(cloud.sent.is_empty());
    }
    let reply = fresh.state.recover(&params).unwrap();
    assert_completed(&fresh, &server.state.lock().unwrap().chain, &reply);
    fresh.cleanup();
}

#[test]
fn daemon_recover_vault_vector_replaces_the_bootstrap_key_on_the_real_worker() {
    use engram_worker_harness::{RuntimeAvailability, WorkerHarness};

    let path = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP real-Worker vault recovery: {reason}");
            return;
        }
    };
    let worker = WorkerHarness::start(path, &[]).unwrap();
    let client = worker.client_for_account(ACCOUNT).unwrap();
    let url = worker.base_url();
    let jwt = client.account_jwt();
    let target = cloud::CloudTarget::new(url.clone(), jwt.into(), None);
    let (encoded, key) = vault_vector();
    let source = recovery_seal::vault_genesis(ACCOUNT, Some(1_000_000), key).unwrap();
    target
        .put_wrapper(&source.wrapper_locator, &source.wrapper_wire)
        .unwrap();
    cloud::publish_genesis_blocking(
        &target,
        ACCOUNT,
        source.device_seed,
        source.genesis_wire.clone(),
        1_000_000,
    )
    .unwrap();

    let fresh = Fresh::new();
    fresh.state.settings.test_cloud_url(&url);
    let params = super::built_in_cloud::release_params(json!({
        "accountId": hex16(&ACCOUNT), "accountJwt": jwt, "derivedKey": encoded,
    }));
    let reply = fresh.state.recover(&params).unwrap();
    assert!(fresh.state.cloud_configured(&params));
    let chain =
        decode_verified_chain(&target.get_chain_with_account_jwt(&ACCOUNT, 0).unwrap()).unwrap();
    assert_eq!(chain.len(), 3);
    assert_completed(&fresh, &chain, &reply);
    target
        .ensure_worker_token(&fresh.state.enrollment().unwrap())
        .unwrap();
    fresh.cleanup();
}

#[test]
fn daemon_recover_reconciles_exact_pair_when_worker_rekey_reply_is_lost() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    let params = key_request(&server.url, &key);
    server.state.lock().unwrap().drop_rekey_and_readback = true;
    assert_eq!(
        fresh.state.recover(&params).unwrap_err().0,
        "recovery_rekey_reconcile_failed"
    );
    let pending = fresh.pending().unwrap();
    assert_eq!(pending.code_hash, [0; 32]);
    assert!(pending.derivation_seed.is_none());
    let expected = vec![pending.reset_record.unwrap(), pending.rekey_record.unwrap()];
    {
        let mut cloud = server.state.lock().unwrap();
        assert_eq!(cloud.sent, expected);
        assert_eq!(cloud.chain.len(), 3);
        cloud.unreadable = false;
        cloud.requests.clear();
    }
    let fresh = fresh.restart();
    let target = fresh.path.join("untouched");
    std::fs::create_dir(&target).unwrap();
    let (code, message) = fresh
        .state
        .restore_run(&json!({"targetRoot": target}))
        .unwrap_err();
    assert_eq!(code, "restore_recovery_pending");
    assert_eq!(
        message,
        recovery_samples()["samples"][code]["reply"]["message"]
    );
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
    let reply = fresh.state.recover(&params).unwrap();
    {
        let cloud = server.state.lock().unwrap();
        assert_eq!(
            cloud.sent, expected,
            "retry must not resend either signed record"
        );
        assert_completed(&fresh, &cloud.chain, &reply);
    }
    fresh.cleanup();
}

#[test]
fn daemon_recover_lost_daemon_reply_can_use_the_managed_worker_after_cleanup() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    fresh.state.settings.test_cloud_url(&server.url);
    let samples = recovery_samples();
    let request = &samples["samples"]["request-vault-key"]["request"];
    let mut params = request["params"].clone();
    assert_eq!(params["derivedKey"], key);
    params["accountJwt"] = json!("fixture-account-jwt");
    let approval = crate::approval::prepare_call(&fresh.state, RECOVER_OP, &params).unwrap();
    assert!(
        approval.summary.is_some(),
        "recovery still asks for the computer's check"
    );
    let reply = fresh.state.recover(&params).unwrap();
    let mut sampled_reply = reply.clone();
    sampled_reply["devicePseudonym"] = json!("<recovered-device>");
    sampled_reply["otherDevices"][0]["devicePseudonym"] = json!("<source-device>");
    sampled_reply["otherDevices"][0]["addedAtMicros"] = json!(1);
    assert_eq!(
        json!({"result": sampled_reply}),
        samples["samples"]["success"]["reply"]
    );
    {
        let mut cloud = server.state.lock().unwrap();
        assert_completed(&fresh, &cloud.chain, &reply);
        cloud.requests.clear();
    }
    let fresh = fresh.restart();
    fresh.state.settings.test_cloud_url(&server.url);
    let mut wrong_key = params.clone();
    wrong_key["derivedKey"] = json!(URL_SAFE_NO_PAD.encode([0x42; 32]));
    let file = fresh.path.join("keystore.json");
    let before = std::fs::read(&file).unwrap();
    assert_eq!(
        fresh.state.recover(&wrong_key).unwrap_err().0,
        "recovery_key_wrong"
    );
    assert_eq!(fresh.state.recover(&params).unwrap(), reply);
    assert_eq!(std::fs::read(file).unwrap(), before);
    assert!(fresh.pending().is_none());
    let cloud = server.state.lock().unwrap();
    assert_eq!(cloud.sent.len(), 2);
    assert!(cloud.requests.iter().all(|(method, _)| method == "GET"));
    drop(cloud);
    fresh.cleanup();
}

#[test]
fn daemon_recover_checks_request_shape_before_contacting_the_worker() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    let mut params = key_request(&server.url, &key);
    params.as_object_mut().unwrap().remove("accountJwt");
    let samples = recovery_samples();
    for refusal in [
        fresh.state.recover(&params).unwrap_err(),
        crate::approval::prepare(&fresh.state, RECOVER_OP, &params).unwrap_err(),
    ] {
        assert_eq!(refusal.0, "account_jwt_required");
        assert_eq!(
            refusal.1,
            samples["samples"]["account_jwt_required"]["reply"]["message"]
        );
    }
    params["accountJwt"] = json!("fixture-account-jwt");
    let mut both = params.clone();
    both["recoveryCode"] = json!("also-supplied");
    let mut neither = params.clone();
    neither.as_object_mut().unwrap().remove("derivedKey");
    for invalid in [both, neither] {
        assert_eq!(
            fresh.state.recover(&invalid).unwrap_err().0,
            "invalid_request"
        );
    }
    assert!(server.state.lock().unwrap().requests.is_empty());
    params["derivedKey"] = json!(format!("{key}="));
    assert_eq!(
        fresh.state.recover(&params).unwrap_err().0,
        "invalid_request"
    );
    assert_eq!(
        crate::approval::prepare(&fresh.state, RECOVER_OP, &params)
            .unwrap_err()
            .0,
        "invalid_request"
    );
    assert!(server.state.lock().unwrap().requests.is_empty());
    assert!(fresh.pending().is_none());
    assert!(!fresh.state.keystore.as_ref().unwrap().exists());
    fresh.cleanup();
}
