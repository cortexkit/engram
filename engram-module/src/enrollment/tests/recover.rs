use super::super::recovery_renewal;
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
    assert!(pending.derivation_seed.is_some());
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

/// The recovered keys would find no place at the end, and by then the account's
/// history would name a computer that can't use them.
#[test]
fn daemon_recover_changes_nothing_while_the_vault_cant_give_up_old_keys() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    let params = key_request(&server.url, &key);
    let vault = fresh.state.keystore.as_ref().unwrap().test_vault();
    vault.set_item("keys", 7, br#"{"format":2}"#.to_vec());
    let refused = |code: &str| {
        assert_eq!(fresh.state.recover(&params).unwrap_err().0, code);
        assert_eq!(server.state.lock().unwrap().chain.len(), 1);
        assert!(fresh.pending().is_none());
    };
    refused("old_keys_unreadable");
    let locked = keystore::vault::VaultError::Unavailable("vault_locked".into());
    vault.state().refuse_all = Some(locked);
    refused("keys_unavailable");

    vault.state().refuse_all = None;
    vault.state().items.clear();
    let reply = fresh.state.recover(&params).unwrap();
    assert_completed(&fresh, &server.state.lock().unwrap().chain, &reply);
    fresh.cleanup();
}

#[test]
fn daemon_recover_vault_vector_replaces_the_bootstrap_key_on_the_real_worker() {
    daemon_recover_vault_on_real_worker(0);
}

#[test]
fn daemon_recover_sign_in_succeeds_at_nonzero_generation_on_real_worker() {
    daemon_recover_vault_on_real_worker(1);
}

fn daemon_recover_vault_on_real_worker(generation: u32) {
    use engram_worker_harness::{RuntimeAvailability, V2Credential, WorkerHarness};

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
    let mut worker = WorkerHarness::start(path, &[]).unwrap();
    std::fs::write(worker.persist_dir().join("restore-preview-enabled"), []).unwrap();
    worker.restart().unwrap();
    let client = worker.client_for_account(ACCOUNT).unwrap();
    let url = worker.base_url();
    let jwt = client.account_jwt();
    let target = cloud::CloudTarget::new(url.clone(), jwt.into(), None);
    let (encoded, key) = vault_vector();
    let source = recovery_seal::vault_genesis(ACCOUNT, Some(1_000_000), key).unwrap();
    target
        .put_wrapper(&source.wrapper_locator, &source.wrapper_wire)
        .unwrap();
    let published = client.post_v2(ACCOUNT, "lifecycle", &json!({
        "operation":"genesis_create", "account_generation":generation, "quota_bytes":1_000_000,
        "device":source.device_pseudonym, "control_head":source.control_head,"control_record":source.genesis_wire,
    }), V2Credential::AccountJwt).unwrap();
    assert_eq!(published.status, 200);

    let fresh = Fresh::new();
    fresh.state.settings.test_cloud_url(&url);
    let params = super::built_in_cloud::release_params(json!({
        "accountId": hex16(&ACCOUNT), "accountJwt": jwt, "derivedKey": encoded,
    }));
    let reply = fresh
        .state
        .recover(&params)
        .unwrap_or_else(|(code, _)| panic!("account sign-in recovery refused: {code}"));
    assert!(fresh.state.cloud_configured(&params));
    let chain =
        decode_verified_chain(&target.get_chain_with_account_jwt(&ACCOUNT, 0).unwrap()).unwrap();
    assert_eq!(chain.len(), 3);
    assert_completed(&fresh, &chain, &reply);
    let installed = fresh.state.enrollment().unwrap();
    assert_eq!(installed.account_generation, generation);
    target.ensure_worker_token(&installed).unwrap();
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
    assert!(pending.derivation_seed.is_some());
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
fn daemon_recover_finishes_nonce_witness_after_restart_before_install() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    let params = key_request(&server.url, &key);
    server.state.lock().unwrap().drop_append_and_readback = true;
    assert_eq!(
        fresh.state.recover(&params).unwrap_err().0,
        "recovery_reset_reconcile_failed"
    );
    let witness = fresh.pending().unwrap();
    assert!(witness.derivation_seed.is_some());
    assert!(!fresh.state.keystore.as_ref().unwrap().exists());
    {
        let mut cloud = server.state.lock().unwrap();
        assert_eq!(cloud.chain.len(), 2);
        assert!(cloud.sent.first() == witness.reset_record.as_ref());
        cloud.unreadable = false;
    }
    let fresh = fresh.restart();
    let reply = fresh.state.recover(&params).unwrap();
    let cloud = server.state.lock().unwrap();
    assert_eq!(cloud.sent.len(), 2, "retry appended more than the rekey");
    assert_completed(&fresh, &cloud.chain, &reply);
    drop(cloud);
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

/// Run with a vault whose recovery key is not the one that locks the copy.
fn with_new_vault_key<T>(run: impl FnOnce() -> T) -> T {
    let reply = json!({"result": {
        "key_b64url": URL_SAFE_NO_PAD.encode([9; 32]),
        "recovery_key_id": hex16(&[9; 16]),
    }});
    recovery_seal::with_test_reply(
        Box::leak(reply.to_string().into_bytes().into_boxed_slice()),
        run,
    )
}

fn opened_by_new_key(fresh: &Fresh) -> bool {
    let ks = fresh.state.enrollment().unwrap();
    engram_core::wrapper::open_wrapper_v2(
        &Zeroizing::new([9; 32]),
        &ks.account_id,
        &ks.keyset_id,
        &ks.wrapper_wire,
    )
    .is_ok()
}

/// The cloud as the recovered computer sees it with its own key.
fn serve_recovered(fresh: &Fresh, server: &TestCloud) -> TestCloud {
    let ks = fresh.state.enrollment().unwrap();
    let device = server.for_device(
        SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes(),
    );
    fresh.state.settings.test_cloud_url(&device.url);
    device
}

fn recovery_health(fresh: &Fresh) -> Option<recovery_renewal::RecoveryHealth> {
    fresh.state.refresh_health_cache();
    fresh.state.health_cache.read().unwrap().recovery_health
}

#[test]
fn a_recovered_computer_moves_the_copy_to_the_new_recovery_key_of_its_vault() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    fresh
        .state
        .recover(&key_request(&server.url, &key))
        .unwrap();
    let _device = serve_recovered(&fresh, &server);
    with_new_vault_key(|| recovery_renewal::check_enrollment(&fresh.state)).unwrap();
    assert_eq!(recovery_health(&fresh), None);
    assert!(opened_by_new_key(&fresh));
    fresh.cleanup();
}

#[test]
fn scheduled_recovery_check_keeps_its_last_completion_and_checks_a_changed_key_early() {
    use crate::backup_app::with_test_clock;

    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    fresh
        .state
        .recover(&key_request(&server.url, &key))
        .unwrap();
    let _device = serve_recovered(&fresh, &server);
    let start = 1_800_000_000_000;
    let check = |fresh: &Fresh, now| {
        with_test_clock(now, || {
            recovery_renewal::check_scheduled(&fresh.state, false)
        })
    };
    assert_eq!(
        check(&fresh, start).unwrap(),
        recovery_renewal::Checked::Done
    );
    let fresh = fresh.restart();
    let _device = serve_recovered(&fresh, &server);
    // The history that the vault is told about isn't kept across a start.
    let start = start + 60_000;
    assert_eq!(
        check(&fresh, start).unwrap(),
        recovery_renewal::Checked::Done,
        "a start reads the history once"
    );
    let reads = || server.state.lock().unwrap().requests.len();
    let before = reads();
    let hour = 60 * 60 * 1000;
    assert_eq!(
        check(&fresh, start + hour).unwrap(),
        recovery_renewal::Checked::NotDue
    );
    assert_eq!(
        reads(),
        before,
        "an unchanged key needs no hourly cloud read"
    );
    assert!(recovery_seal::with_test_reply(b"{}", || check(&fresh, start + 2 * hour)).is_err());
    let completed = fresh
        .state
        .enrollment()
        .unwrap()
        .persisted()
        .unknown
        .completed_recovery_check()
        .unwrap();
    assert_eq!(completed.at_ms, start, "a failed check is not a completion");
    assert_eq!(
        with_new_vault_key(|| check(&fresh, start + 2 * hour + 120_000)).unwrap(),
        recovery_renewal::Checked::Done
    );
    assert!(reads() > before);
    assert!(opened_by_new_key(&fresh));
    fresh.cleanup();
}

#[test]
fn no_recovery_key_warns_in_health_and_overview_without_changing_the_backup_state() {
    use crate::backup_app::with_test_clock;
    use recovery_renewal::{Checked, RecoveryHealth};

    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    fresh
        .state
        .recover(&key_request(&server.url, &key))
        .unwrap();
    let _device = serve_recovered(&fresh, &server);
    let start = 1_800_000_000_000;
    let hour = 60 * 60 * 1000;
    let check = |now| {
        with_test_clock(now, || {
            recovery_renewal::check_scheduled(&fresh.state, false)
        })
    };
    let overview = || with_test_clock(start, || fresh.state.backup_overview(&json!({})).unwrap());

    assert_eq!(recovery_health(&fresh), None, "no completed check");
    let unavailable = include_bytes!("recovery-derived-key-v1/recovery_key_unreadable.json");
    assert!(recovery_seal::with_test_reply(unavailable, || check(start)).is_err());
    assert_eq!(
        recovery_health(&fresh),
        None,
        "the vault did not report absence"
    );
    let before = overview();
    assert_eq!(before["state"], "behind");
    assert!(before["nextBackupAt"].is_u64());

    let pause = || recovery_renewal::next_look(&fresh.state).as_secs();
    assert_eq!(pause(), 60 * 60);
    assert_eq!(check(start).unwrap(), Checked::Done);
    assert_eq!(recovery_health(&fresh), Some(RecoveryHealth::NoLocalKey));
    assert_eq!(pause(), 60, "the person may be importing the key now");
    let sentence = "This computer has no recovery key. If it's lost, its sign-ins and saved keys can't come back from the backup.";
    let health = fresh.state.current_health_report();
    assert!(health.detail.contains(sentence), "{}", health.detail);
    assert_eq!(health.summary.as_deref(), Some(sentence));
    let warned = overview();
    assert_eq!(warned["code"], "recovery_key_none");
    assert_eq!(warned["sentence"], sentence);
    assert_eq!(warned["state"], before["state"]);
    assert_eq!(warned["nextBackupAt"], before["nextBackupAt"]);

    assert!(recovery_seal::with_test_reply(unavailable, || check(start + hour / 2)).is_err());
    assert_eq!(recovery_health(&fresh), Some(RecoveryHealth::NoLocalKey));
    let matching = include_bytes!("recovery-derived-key-v1/success.json");
    assert_eq!(
        recovery_seal::with_test_reply(matching, || check(start + hour)).unwrap(),
        Checked::Done,
        "the changed key must be checked before the daily interval"
    );
    assert_eq!(recovery_health(&fresh), None);
    assert_ne!(overview()["code"], "recovery_key_none");
    assert_eq!(pause(), 60 * 60);

    use crate::enrollment::recovery_lock::{record_for_test, LockState};
    record_for_test(
        fresh.state.keystore.as_ref().unwrap(),
        LockState::WrongEntry,
        Vec::new(),
    );
    fresh.state.refresh_health_cache();
    let sentence = "The entry for your recovery key in the cloud backup isn't yours. Somebody may control one of your computers. Check the computers in your backup, and remove any that you don't know.";
    let report = fresh.state.current_health_report();
    assert_eq!(report.summary.as_deref(), Some(sentence));
    assert_eq!(
        report.status,
        subc_protocol::session::HealthStatus::Degraded
    );
    assert_eq!(
        overview()["state"],
        before["state"],
        "the backup itself works"
    );
    fresh.cleanup();
}

#[test]
fn a_recovered_computer_with_a_new_recovery_key_can_lock_out_the_lost_one() {
    let (server, source, key) = format_two_cloud();
    let fresh = Fresh::new();
    fresh
        .state
        .recover(&key_request(&server.url, &key))
        .unwrap();
    let device = serve_recovered(&fresh, &server);
    let params = json!({
        "confirm": true, "workerUrl": device.url,
        "devicePseudonym": hex16(&source.device_pseudonym),
    });
    let reply = with_new_vault_key(|| {
        let approval = crate::approval::prepare_call(&fresh.state, REVOKE_OP, &params)?;
        fresh
            .state
            .revoke_prepared(&params, approval.revoke.as_ref())
    })
    .unwrap();
    assert_eq!(reply["complete"], true);
    let roster = control::verify_chain(&server.state.lock().unwrap().chain).unwrap();
    assert_eq!((roster.devices.len(), roster.key_epoch), (1, 1));
    assert!(opened_by_new_key(&fresh));
    fresh.cleanup();
}

#[test]
fn repeating_a_recovery_makes_up_for_a_version_that_did_not_note_the_match() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    let params = key_request(&server.url, &key);
    let reply = fresh.state.recover(&params).unwrap();
    // What such a version left behind, after its daily check met the new key.
    let file = fresh.path.join("keystore.json");
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    stored["recovery_renewal"] = json!({"different_key": true});
    std::fs::write(&file, stored.to_string()).unwrap();
    let fresh = fresh.restart();
    assert_eq!(
        recovery_health(&fresh),
        Some(recovery_renewal::RecoveryHealth::DifferentKey)
    );
    assert_eq!(recovery_renewal::next_look(&fresh.state).as_secs(), 60);

    assert_eq!(fresh.state.recover(&params).unwrap(), reply);
    let _device = serve_recovered(&fresh, &server);
    with_new_vault_key(|| recovery_renewal::check_enrollment(&fresh.state)).unwrap();
    assert_eq!(recovery_health(&fresh), None);
    assert!(opened_by_new_key(&fresh));
    fresh.cleanup();
}

#[test]
fn an_unfinished_recovery_can_still_be_repeated_after_the_vault_got_a_new_key() {
    let (server, _, key) = format_two_cloud();
    let fresh = Fresh::new();
    let params = key_request(&server.url, &key);
    server.state.lock().unwrap().refuse_rekey = true;
    assert_eq!(
        fresh.state.recover(&params).unwrap_err().0,
        "recovery_rekey_not_committed"
    );
    let device = serve_recovered(&fresh, &server);
    let sent = server.state.lock().unwrap().sent.len();
    assert_eq!(
        with_new_vault_key(|| recovery_renewal::check_enrollment(&fresh.state)).unwrap(),
        recovery_renewal::Checked::RecoveryUnfinished
    );
    assert_eq!(server.state.lock().unwrap().sent.len(), sent);
    drop(device);

    server.state.lock().unwrap().refuse_rekey = false;
    assert_eq!(fresh.state.recover(&params).unwrap()["complete"], true);
    let _device = serve_recovered(&fresh, &server);
    with_new_vault_key(|| recovery_renewal::check_enrollment(&fresh.state)).unwrap();
    assert!(opened_by_new_key(&fresh));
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
