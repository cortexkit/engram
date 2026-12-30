use super::test_cloud::TestCloud;
use crate::keystore::{vault::VaultError, Keystore};
use crate::test_support::{ceremony_test_state, ceremony_test_state_at};
use crate::EngramState;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody};
use engram_core::wrapper::normalize_code;
use engram_store::PendingRecoveryConfirm;
use serde_json::{json, Value};
use std::path::PathBuf;
use zeroize::Zeroizing;

struct Recovery {
    path: PathBuf,
    initial_path: PathBuf,
    state: EngramState,
    code: Zeroizing<String>,
    original: Keystore,
    bootstrap: Keystore,
    chain: Vec<ControlRecord>,
}

impl Recovery {
    fn new(install: bool) -> Self {
        let (initial_path, initial) = ceremony_test_state();
        let enrollment = initial.enroll(&json!({"localOnly": true})).unwrap();
        let code = Zeroizing::new(enrollment["recoveryCode"].as_str().unwrap().to_owned());
        let original = initial.enrollment().unwrap();
        let mut chain = vec![control::record_from_bytes(&original.genesis_wire).unwrap()];
        let recovered = engram_core::account::recover_account(
            &chain,
            &original.wrapper_wire,
            &code,
            original.account_id,
            None,
            2,
        )
        .unwrap();
        chain.push(recovered.reset_record.clone());
        let roster = control::verify_chain(&chain).unwrap();
        let (path, state) = ceremony_test_state();
        let bootstrap = Keystore {
            unknown: Default::default(),
            account_id: original.account_id,
            keyset_id: original.keyset_id,
            device_seed: recovered.device_key.to_bytes(),
            pending_device_seed: None,
            device_pseudonym: recovered.device_pseudonym,
            bmks: recovered.bmks.to_vec(),
            control_head: roster.head,
            control_seq: roster.head_seq,
            verified_key_epoch: Some(roster.key_epoch),
            wrapper_locator: original.wrapper_locator,
            wrapper_wire: original.wrapper_wire.clone(),
            genesis_wire: Vec::new(),
            roster_devices: roster.devices.into_iter().collect(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
            cloud_quota_bytes: None,
            cloud_account: true,
        };
        let normalized = normalize_code(&code).unwrap();
        state
            .store
            .as_ref()
            .unwrap()
            .put_pending_recovery_confirm(&PendingRecoveryConfirm {
                account_id: original.account_id,
                code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
                key_epoch: roster.key_epoch,
                derivation_seed: recovered.reset_nonce,
                reset_record: Some(control::record_to_bytes(&recovered.reset_record)),
                rekey_record: None,
            })
            .unwrap();
        if install {
            state
                .keystore
                .as_ref()
                .unwrap()
                .store_recovered(&bootstrap)
                .unwrap();
        }
        Self {
            path,
            initial_path,
            state,
            code,
            original,
            bootstrap,
            chain,
        }
    }

    fn pending(&self) -> Option<PendingRecoveryConfirm> {
        self.state
            .store
            .as_ref()
            .unwrap()
            .pending_recovery_confirm()
            .unwrap()
    }

    fn restart(&mut self) {
        drop(self.state.store.take());
        let (_, restarted) = ceremony_test_state_at(self.path.clone());
        self.state = restarted;
    }

    fn params(&self, cloud: &TestCloud) -> Value {
        json!({"recoveryCode": self.code.as_str(), "workerUrl": cloud.url})
    }

    fn prepare(&self, cloud: &TestCloud) -> Vec<u8> {
        cloud.state.lock().unwrap().refuse_append = true;
        let error = self
            .state
            .recovery_confirm(&self.params(cloud))
            .unwrap_err();
        assert_eq!(error.0, "recovery_rekey_not_committed", "{error:?}");
        let witness = self.pending().unwrap().rekey_record.unwrap();
        let mut remote = cloud.state.lock().unwrap();
        assert_eq!(remote.sent.as_slice(), std::slice::from_ref(&witness));
        remote.refuse_append = false;
        witness
    }

    fn competing_record(&self, revoke_bootstrap: bool) -> ControlRecord {
        let roster = control::verify_chain(&self.chain).unwrap();
        let signer = SigningKey::from_bytes(&self.original.device_seed);
        let body = if revoke_bootstrap {
            RecordBody::RosterRevoke {
                revoked_pubkey: SigningKey::from_bytes(&self.bootstrap.device_seed)
                    .verifying_key()
                    .to_bytes(),
                reason_class: 1,
                ts: 3,
            }
        } else {
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::getrandom(&mut *seed).unwrap();
            let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            RecordBody::RosterAdd {
                new_pubkey: public,
                device_pseudonym: engram_core::cloud::sync::device_pseudonym(&public),
                ts: 3,
            }
        };
        control::sign_record(roster.head, roster.head_seq + 1, &signer, body)
    }

    fn clean(self) {
        drop(self.state);
        std::fs::remove_dir_all(self.path).unwrap();
        std::fs::remove_dir_all(self.initial_path).unwrap();
    }
}

#[test]
fn recovery_refuses_a_rotation_between_reset_and_readback() {
    let _slot = crate::test_support::kdf();
    let recovery = Recovery::new(false);
    let pending = recovery.pending().unwrap();
    let signer = SigningKey::from_bytes(&recovery.original.device_seed);
    let rotation = control::sign_record(
        control::record_hash(recovery.chain.last().unwrap()),
        2,
        &signer,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [81; 32],
            new_wrapper_ct_hash: [82; 32],
            new_recovery_authority_pubkey: SigningKey::from_bytes(&[83; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: control::bmk_commitment(&recovery.original.keyset_id, 1, &[84; 32]),
            ts: 3,
        },
    );
    let cloud = TestCloud::start(recovery.chain[..1].to_vec(), None);
    {
        let mut remote = cloud.state.lock().unwrap();
        remote.wrappers.insert(
            crate::hex32(&recovery.original.wrapper_locator),
            recovery.original.wrapper_wire.clone(),
        );
        remote.after_reset = Some(rotation);
    }
    let result = recovery.state.recover(&json!({
        "accountId": crate::hex16(&recovery.original.account_id),
        "recoveryCode": recovery.code.as_str(),
        "workerUrl": cloud.url,
        "accountJwt": "fixture-account-jwt",
    }));
    assert_eq!(
        result.as_ref().err().map(|error| error.0.as_str()),
        Some("recovery_epoch_advanced"),
        "{result:?}"
    );
    assert!(recovery.state.enrollment_checked().unwrap().is_none());
    assert_eq!(recovery.pending(), Some(pending));
    let remote = cloud.state.lock().unwrap();
    let roster = control::verify_chain(&remote.chain).unwrap();
    assert_eq!(roster.key_epoch, 1);
    assert_eq!(remote.chain.len(), 3);
    assert_eq!(
        control::record_to_bytes(&remote.chain[1]),
        control::record_to_bytes(&recovery.chain[1]),
    );
    let bootstrap_pubkey = SigningKey::from_bytes(&recovery.bootstrap.device_seed)
        .verifying_key()
        .to_bytes();
    assert_eq!(
        roster.devices.get(&bootstrap_pubkey),
        Some(&recovery.bootstrap.device_pseudonym),
    );
    drop(remote);
    recovery.clean();
}

#[test]
fn enrollment_does_not_erase_epoch_zero_recovery_or_rekey_witness() {
    let _slot = crate::test_support::kdf();
    let recovery = Recovery::new(true);
    let cloud = TestCloud::start(recovery.chain.clone(), None);
    let staged = recovery.prepare(&cloud);
    let reset = recovery.pending().unwrap().reset_record.unwrap();
    assert_eq!(recovery.pending().unwrap().key_epoch, 0);
    assert_eq!(
        recovery
            .state
            .enroll(&json!({"localOnly": true}))
            .unwrap_err()
            .0,
        "already_enrolled"
    );
    let pending = recovery
        .pending()
        .expect("enroll erased the recovery confirmation");
    assert_eq!(pending.reset_record, Some(reset));
    assert_eq!(pending.rekey_record, Some(staged));
    assert_eq!(
        recovery
            .state
            .recovery_confirm(&recovery.params(&cloud))
            .unwrap()["complete"],
        true
    );
    recovery.clean();
}

#[test]
fn daemon_recover_finishes_an_installed_legacy_reset_with_the_old_code() {
    let _slot = crate::test_support::kdf();
    let recovery = Recovery::new(true);
    let cloud = TestCloud::start(recovery.chain.clone(), None);
    cloud.state.lock().unwrap().wrappers.insert(
        crate::hex32(&recovery.original.wrapper_locator),
        recovery.original.wrapper_wire.clone(),
    );
    let params = json!({
        "accountId": crate::hex16(&recovery.original.account_id),
        "accountJwt": "fixture-account-jwt",
        "recoveryCode": recovery.code.as_str(),
        "workerUrl": cloud.url,
    });
    let reply = recovery.state.recover(&params).unwrap();
    assert_eq!(reply["complete"], true);
    assert!(recovery.pending().is_none());
    let remote = cloud.state.lock().unwrap();
    assert_eq!(
        remote.sent.len(),
        1,
        "the already-landed reset was not resent"
    );
    assert!(matches!(
        remote.chain.last().unwrap().body,
        RecordBody::RosterRekey { .. }
    ));
    drop(remote);
    recovery.clean();
}

#[test]
fn daemon_recover_restore_waits_for_a_pending_bootstrap_rekey() {
    let _slot = crate::test_support::kdf();
    let recovery = Recovery::new(true);
    let target = recovery.path.join("restore-target");
    std::fs::create_dir(&target).unwrap();
    let error = recovery
        .state
        .restore_run(&json!({"targetRoot": target}))
        .unwrap_err();
    assert_eq!(error.0, "restore_recovery_pending");
    assert_eq!(std::fs::read_dir(target).unwrap().count(), 0);
    recovery.clean();
}

#[test]
fn recovery_confirmation_succeeds_when_worker_refuses_computer_name() {
    let _slot = crate::test_support::kdf();
    let recovery = Recovery::new(true);
    let cloud = TestCloud::start(recovery.chain.clone(), None);
    recovery.state.settings.test_cloud_url(&cloud.url);
    recovery.prepare(&cloud);
    cloud.state.lock().unwrap().refuse_device_name = true;

    let completed = super::device_names::with_name("Recovered computer", || {
        recovery
            .state
            .recovery_confirm(&json!({"recoveryCode": recovery.code.as_str()}))
    })
    .unwrap();
    assert_eq!(completed["complete"], true);
    assert!(recovery.pending().is_none());
    let recovered = recovery.state.enrollment().unwrap();
    let remote = cloud.state.lock().unwrap();
    let rekey = remote.chain.last().unwrap();
    assert!(matches!(rekey.body, RecordBody::RosterRekey { .. }));
    assert_eq!(recovered.control_head, control::record_hash(rekey));
    let (method, path) = remote.requests.last().unwrap();
    assert_eq!(method, "PUT");
    assert!(path.ends_with("/device-name"), "{path}");
    drop(remote);
    recovery.clean();
}

#[test]
fn enrollment_refuses_to_replace_a_reset_witness_before_keystore_write() {
    let _slot = crate::test_support::kdf();
    let recovery = Recovery::new(false);
    let pending = recovery.pending().unwrap();
    let reply = recovery.state.enroll(&json!({"localOnly": true}));
    assert_eq!(
        reply.err().map(|error| error.0).as_deref(),
        Some("recovery_confirmation_pending")
    );
    assert!(recovery.state.enrollment().is_none());
    assert_eq!(
        recovery.pending().unwrap().reset_record,
        pending.reset_record
    );
    recovery.clean();
}

#[test]
fn enrollment_can_replace_an_interrupted_genesis_before_keystore_write() {
    let _slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let vault = state.keystore.as_ref().unwrap().test_vault();
    vault.state().fail_next.push_back((
        "put",
        VaultError::Unavailable("interrupted before genesis install".into()),
    ));
    let params = json!({"localOnly": true});
    assert_eq!(
        state.enroll_legacy(&params).unwrap_err().0,
        "keys_unavailable"
    );
    assert!(state.enrollment().is_none());
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_some());
    drop(state);

    let (_, restarted) = ceremony_test_state_at(path.clone());
    let enrollment = restarted.enroll(&params).unwrap();
    assert_eq!(enrollment["complete"], true);
    assert!(restarted
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
    drop(restarted);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn enrollment_redisplays_genesis_from_its_witness_not_the_epoch_field() {
    let _slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let params = json!({"localOnly": true});
    let first = state.enroll_legacy(&params).unwrap();
    let store = state.store.as_ref().unwrap();
    let mut pending = store.pending_recovery_confirm().unwrap().unwrap();
    pending.key_epoch = 7;
    store.put_pending_recovery_confirm(&pending).unwrap();
    let resumed = state.enroll(&params).unwrap();
    assert!(
        resumed["recoveryCode"] == first["recoveryCode"],
        "genesis code changed on redisplay"
    );
    state
        .recovery_confirm(&json!({"recoveryCode": resumed["recoveryCode"]}))
        .unwrap();
    assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn legacy_genesis_witness_can_be_confirmed_but_cannot_redisplay_the_code() {
    let _slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let params = json!({"localOnly": true});
    let first = state.enroll_legacy(&params).unwrap();
    let store = state.store.as_ref().unwrap();
    let mut pending = store.pending_recovery_confirm().unwrap().unwrap();
    pending.derivation_seed = None;
    store.put_pending_recovery_confirm(&pending).unwrap();
    let reply = state.enroll(&params);
    assert_eq!(
        reply.err().map(|error| error.0).as_deref(),
        Some("recovery_confirmation_pending")
    );
    assert!(store.pending_recovery_confirm().unwrap().is_some());
    state
        .recovery_confirm(&json!({"recoveryCode": first["recoveryCode"]}))
        .unwrap();
    assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn recovery_rekeys_at_new_head_when_another_record_won_the_witness_position() {
    let _slot = crate::test_support::kdf();
    let mut recovery = Recovery::new(true);
    let cloud = TestCloud::start(recovery.chain.clone(), None);
    let staged = recovery.prepare(&cloud);
    let RecordBody::RosterRekey { new_pubkey, .. } =
        control::record_from_bytes(&staged).unwrap().body
    else {
        panic!("expected a staged rekey");
    };
    let foreign = recovery.competing_record(false);
    let foreign_head = control::record_hash(&foreign);
    cloud.state.lock().unwrap().chain.push(foreign);
    recovery.restart();

    cloud.state.lock().unwrap().refuse_append = true;
    let error = recovery
        .state
        .recovery_confirm(&recovery.params(&cloud))
        .unwrap_err();
    assert_eq!(error.0, "recovery_rekey_not_committed", "{error:?}");
    let replacement = recovery.pending().unwrap().rekey_record.unwrap();
    assert_ne!(replacement, staged);
    cloud.state.lock().unwrap().refuse_append = false;
    recovery.restart();

    assert_eq!(
        recovery
            .state
            .recovery_confirm(&recovery.params(&cloud))
            .unwrap()["complete"],
        true
    );
    let remote = cloud.state.lock().unwrap();
    assert_eq!(remote.sent.len(), 3);
    assert_eq!(remote.sent[1], replacement);
    assert_eq!(remote.sent[2], replacement);
    let landed = remote.chain.last().unwrap();
    assert_eq!(landed.parent, foreign_head);
    assert_eq!(landed.seq, 3);
    assert_eq!(control::record_to_bytes(landed), replacement);
    let promoted = recovery.state.enrollment().unwrap();
    assert_eq!(
        SigningKey::from_bytes(&promoted.device_seed)
            .verifying_key()
            .to_bytes(),
        new_pubkey
    );
    assert!(promoted.pending_device_seed.is_none());
    assert!(recovery.pending().is_none());
    drop(remote);
    recovery.clean();
}

#[test]
fn recovery_keeps_exact_rekey_on_unreadable_chain_and_reconciles_a_lost_reply() {
    let _slot = crate::test_support::kdf();
    let mut recovery = Recovery::new(true);
    let cloud = TestCloud::start(recovery.chain.clone(), None);
    let staged = recovery.prepare(&cloud);
    recovery.restart();
    cloud.state.lock().unwrap().unreadable = true;
    assert!(recovery
        .state
        .recovery_confirm(&recovery.params(&cloud))
        .is_err());
    assert_eq!(
        recovery.pending().unwrap().rekey_record.as_ref(),
        Some(&staged)
    );
    {
        let mut remote = cloud.state.lock().unwrap();
        assert_eq!(remote.sent.len(), 1);
        remote.unreadable = false;
        remote
            .chain
            .push(control::record_from_bytes(&staged).unwrap());
    }
    assert_eq!(
        recovery
            .state
            .recovery_confirm(&recovery.params(&cloud))
            .unwrap()["complete"],
        true
    );
    assert_eq!(cloud.state.lock().unwrap().sent, [staged]);
    assert!(recovery.pending().is_none());
    recovery.clean();
}

#[test]
fn recovery_keeps_exact_rekey_if_the_bootstrap_device_was_revoked() {
    let _slot = crate::test_support::kdf();
    let mut recovery = Recovery::new(true);
    let cloud = TestCloud::start(recovery.chain.clone(), None);
    let staged = recovery.prepare(&cloud);
    cloud
        .state
        .lock()
        .unwrap()
        .chain
        .push(recovery.competing_record(true));
    recovery.restart();
    assert_eq!(
        recovery
            .state
            .recovery_confirm(&recovery.params(&cloud))
            .unwrap_err()
            .0,
        "recovery_rekey_conflict"
    );
    assert_eq!(
        recovery.pending().unwrap().rekey_record.as_ref(),
        Some(&staged)
    );
    assert_eq!(cloud.state.lock().unwrap().sent, [staged]);
    recovery.clean();
}
#[path = "real_recovery_conflicts.rs"]
mod real_recovery_conflicts;
