use super::test_cloud::TestCloud;
use crate::test_support::{ceremony_test_state, ceremony_test_state_at, kdf};
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

mod waiting_backups;

struct Fixture {
    path: PathBuf,
    state: EngramState,
    cloud: TestCloud,
    params: serde_json::Value,
    signer: SigningKey,
    other: SigningKey,
    victim: SigningKey,
    code: zeroize::Zeroizing<String>,
    journaled_at_send: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn signed(chain: &[ControlRecord], signer: &SigningKey, body: RecordBody) -> ControlRecord {
    control::sign_record(
        control::record_hash(chain.last().unwrap()),
        chain.len() as u64,
        signer,
        body,
    )
}

fn unrelated(chain: &[ControlRecord], signer: &SigningKey) -> ControlRecord {
    signed(
        chain,
        signer,
        RecordBody::GcPlan {
            plan_digest: [7; 32],
            sweep_epoch: chain.len() as u64,
            ts: chain.len() as u64,
        },
    )
}

/// Taking the store's writer lease proves every SQLite connection to `store.db`
/// is closed, because `SqliteStore` releases that lease after its connections.
/// Windows refuses to delete a database that is still open; fail loudly instead
/// of retrying deletion if a handle is actually leaked.
fn wait_for_store_closed(store_dir: &std::path::Path) {
    let descriptor = crate::test_support::ceremony_test_storage_descriptor(store_dir);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
    loop {
        match cortexkit_store::acquire_store_lease(&descriptor) {
            Ok(lease) => {
                drop(lease);
                return;
            }
            Err(cortexkit_store::StoreError::Lease(cortexkit_store::LeaseError::Held {
                ..
            })) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "store lease at {} is still held after dropping state",
                    store_dir.display()
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(error) => panic!("store lease at {} failed: {error:?}", store_dir.display()),
        }
    }
}

impl Fixture {
    fn new(length: usize) -> Self {
        let (path, state) = ceremony_test_state();
        let reply = state.enroll_legacy(&json!({"localOnly": true})).unwrap();
        let code = zeroize::Zeroizing::new(reply["recoveryCode"].as_str().unwrap().to_owned());
        state
            .recovery_confirm(&json!({"recoveryCode": code.as_str()}))
            .unwrap();
        let ks = state.enrollment().unwrap();
        let signer = SigningKey::from_bytes(&ks.device_seed);
        let other = SigningKey::from_bytes(&[72; 32]);
        let victim = SigningKey::from_bytes(&[73; 32]);
        let mut chain = decode_verified_chain(std::slice::from_ref(&ks.genesis_wire)).unwrap();
        for key in [&other, &victim] {
            let pubkey = key.verifying_key().to_bytes();
            chain.push(signed(
                &chain,
                &signer,
                RecordBody::RosterAdd {
                    new_pubkey: pubkey,
                    device_pseudonym: engram_core::cloud::sync::device_pseudonym(&pubkey),
                    ts: 1,
                },
            ));
        }
        while chain.len() < length {
            chain.push(unrelated(&chain, &other));
        }
        let cloud = TestCloud::start(chain, Some(signer.verifying_key().to_bytes()));
        cloud
            .state
            .lock()
            .unwrap()
            .wrappers
            .insert(hex32(&ks.wrapper_locator), ks.wrapper_wire.clone());
        let journaled_at_send = Arc::<Mutex<Vec<Vec<u8>>>>::default();
        let observed = Arc::clone(&journaled_at_send);
        let store_path = path.clone();
        cloud.state.lock().unwrap().observe_send = Some(Box::new(move |wire| {
            if store_contains(&store_path, wire) {
                observed.lock().unwrap().push(wire.to_vec());
            }
        }));
        let params = json!({
            "confirm": true,
            "workerUrl": cloud.url,
            "devicePseudonym": hex16(&engram_core::cloud::sync::device_pseudonym(&victim.verifying_key().to_bytes())),
        });
        Self {
            path,
            state,
            cloud,
            params,
            signer,
            other,
            victim,
            code,
            journaled_at_send,
        }
    }

    fn revoke(&self) -> Result<serde_json::Value, (String, String)> {
        self.state.revoke(&self.params)
    }

    fn restart(&mut self) {
        // Reopen the same store and vault without retaining the first
        // daemon instance's operation state.
        drop(self.state.store.take());
        wait_for_store_closed(&self.path);
        let (_, next) = ceremony_test_state_at(self.path.clone());
        self.state = next;
        self.state.reconcile_ceremony_vault().unwrap();
    }

    fn finish(self) {
        drop(self.state);
        wait_for_store_closed(&self.path);
        std::fs::remove_dir_all(self.path).unwrap();
    }

    fn first_sent(&self) -> Vec<u8> {
        self.cloud.state.lock().unwrap().sent[0].clone()
    }

    fn journal(&self) -> Option<engram_store::RevokeJournal> {
        self.state.store.as_ref().unwrap().revoke_journal().unwrap()
    }

    fn assert_journaled(&self, wire: &[u8]) {
        assert!(
            self.journaled_at_send
                .lock()
                .unwrap()
                .iter()
                .any(|observed| observed == wire),
            "signed revoke was sent without a durable witness"
        );
        assert!(
            store_contains(&self.path, wire),
            "a sent witness was not retained"
        );
    }
}

fn store_contains(path: &Path, needle: &[u8]) -> bool {
    ["store.db", "store.db-wal", "store.db-shm"]
        .iter()
        .any(|name| {
            let bytes = match std::fs::read(path.join(name)) {
                Ok(bytes) => bytes,
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound && *name != "store.db" =>
                {
                    return false
                }
                Err(error) => panic!("read {name}: {error}"),
            };
            bytes.windows(needle.len()).any(|window| window == needle)
        })
}

const VAULT_RECOVERY_KEY: &[u8] = include_bytes!("recovery-derived-key-v1/success.json");
const UNFINISHED_RECOVERY_KEY: &[u8] =
    include_bytes!("recovery-derived-key-v1/recovery_change_unfinished.json");

fn stage_legacy_confirmation(f: &Fixture, epoch: u32, code: &str, reset_record: Option<Vec<u8>>) {
    let ks = f.state.enrollment().unwrap();
    let normalized = engram_core::wrapper::normalize_code(code).unwrap();
    let store = f.state.store.as_ref().unwrap();
    store
        .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
            account_id: ks.account_id,
            code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
            key_epoch: epoch,
            derivation_seed: None,
            reset_record,
            rekey_record: None,
        })
        .unwrap();
    store
        .with_backup_app_write(ks.account_id, |tx| tx.record_recovery_code_set_at(123))
        .unwrap();
}

fn unconfirm_genesis(f: &Fixture) {
    let path = f.path.join("keystore.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["genesis_recovery_confirmed"] = json!(false);
    std::fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
}

#[test]
fn recovery_key_status_ignores_a_stale_code_row_on_a_moved_account() {
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let f = Fixture::new(3);
    with_test_reply(VAULT_RECOVERY_KEY, || f.revoke()).unwrap();
    stage_legacy_confirmation(&f, 0, &f.code, None);
    for reply in [
        f.state.status(&json!({})),
        f.state.backup_overview(&json!({})).unwrap(),
    ] {
        assert_eq!(
            reply["recoveryKey"],
            json!({"set": true, "id": "98eb754175c8f03265af4994858466a0"})
        );
        assert!(reply.get("recoveryCode").is_none());
    }
    f.finish();
}

#[test]
fn legacy_state_startup_discards_only_confirmation_for_the_superseded_code() {
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let mut f = Fixture::new(3);
    let code = f.code.clone();
    with_test_reply(VAULT_RECOVERY_KEY, || f.revoke()).unwrap();
    unconfirm_genesis(&f);
    stage_legacy_confirmation(&f, 0, &code, None);

    f.restart();
    let moved = f.state.enrollment().unwrap();
    assert!(moved.genesis_recovery_confirmed);
    let store = f.state.store.as_ref().unwrap();
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    assert!(store
        .recovery_code_set_at(moved.account_id)
        .unwrap()
        .is_none());

    stage_legacy_confirmation(&f, 1, &code, Some(vec![1, 2, 3]));
    f.restart();
    let store = f.state.store.as_ref().unwrap();
    let pending = store.pending_recovery_confirm().unwrap().unwrap();
    assert_eq!(pending.reset_record, Some(vec![1, 2, 3]));
    assert!(store
        .recovery_code_set_at(moved.account_id)
        .unwrap()
        .is_none());
    f.finish();
}

#[test]
fn legacy_state_moved_account_can_publish_name_with_a_stale_flag() {
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let f = Fixture::new(3);
    with_test_reply(VAULT_RECOVERY_KEY, || f.revoke()).unwrap();
    unconfirm_genesis(&f);
    let ks = f.state.enrollment().unwrap();
    assert!(!ks.genesis_recovery_confirmed);
    let target = f.state.cloud_target(&f.params).unwrap();
    target.ensure_worker_token(&ks).unwrap();
    let kf = f.state.keystore.as_ref().unwrap();
    super::device_names::with_name("Moved computer", || device_name::publish(&target, kf, &ks));
    let roster = target.get_roster(&ks.account_id).unwrap();
    assert_eq!(
        device_name::roster_names(&ks, &roster)
            .get(&ks.device_pseudonym)
            .map(String::as_str),
        Some("Moved computer")
    );
    // `target` carries store handles for sync cleanup and usage reports.
    drop(target);
    f.finish();
}

#[test]
fn legacy_state_moved_account_can_revoke_with_a_stale_flag_and_row() {
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let mut f = Fixture::new(3);
    with_test_reply(VAULT_RECOVERY_KEY, || f.revoke()).unwrap();
    unconfirm_genesis(&f);
    stage_legacy_confirmation(&f, 0, &f.code, None);
    f.params["devicePseudonym"] = json!(hex16(&engram_core::cloud::sync::device_pseudonym(
        &f.other.verifying_key().to_bytes()
    )));
    f.params["declineRotation"] = json!(true);
    let reply = f.revoke().unwrap();
    assert_eq!(reply["revoked"], true);
    let store = f.state.store.as_ref().unwrap();
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    assert!(f.state.enrollment().unwrap().genesis_recovery_confirmed);
    f.finish();
}

#[test]
fn legacy_state_reopens_and_finishes_a_rotation_confirmation() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    let rotated = f.revoke().unwrap();
    let code = rotated["recoveryCode"].as_str().unwrap();
    stage_legacy_confirmation(&f, 1, code, None);
    f.restart();
    let reply = f
        .state
        .recovery_confirm(&json!({"recoveryCode": code}))
        .unwrap();
    assert_eq!(reply["complete"], true);
    assert_eq!(reply["keyEpoch"], 1);
    assert!(f
        .state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
    f.finish();
}

#[test]
fn vault_recovery_seal_revoke_moves_an_unmoved_account_with_its_approval() {
    use engram_core::wrapper::{
        open_wrapper, open_wrapper_v2, parse_wrapper_frame, WRAPPER_FORMAT_V2,
    };
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let mut f = Fixture::new(3);
    unconfirm_genesis(&f);
    let old = f.state.enrollment().unwrap();
    assert!(!old.genesis_recovery_confirmed);
    let store = f.state.store.as_ref().unwrap();
    store
        .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
            account_id: old.account_id,
            code_hash: [2; 32],
            key_epoch: 0,
            derivation_seed: None,
            reset_record: None,
            rekey_record: None,
        })
        .unwrap();
    store
        .with_backup_app_write(old.account_id, |tx| tx.record_recovery_code_set_at(123))
        .unwrap();
    assert!(store
        .recovery_code_set_at(old.account_id)
        .unwrap()
        .is_some());
    f.restart();
    let store = f.state.store.as_ref().unwrap();
    with_test_reply(VAULT_RECOVERY_KEY, || {
        let approval = crate::approval::prepare_call(&f.state, REVOKE_OP, &f.params).unwrap();
        assert!(approval
            .summary
            .unwrap()
            .contains("use your vault's recovery key; the old recovery code stops working"));
        let reply = f
            .state
            .revoke_prepared(&f.params, approval.revoke.as_ref())
            .unwrap();
        assert_eq!(reply["complete"], true);
        assert!(reply.get("recoveryCode").is_none());
        assert!(reply.get("recoveryConfirmationRequired").is_none());
        let ks = f.state.enrollment().unwrap();
        assert!(ks.genesis_recovery_confirmed);
        let cloud = f.cloud.state.lock().unwrap();
        let roster = control::verify_chain(&cloud.chain).unwrap();
        assert!(!roster
            .devices
            .contains_key(&f.victim.verifying_key().to_bytes()));
        assert_ne!(
            roster.recovery_authority,
            control::verify_chain(&cloud.chain[..3])
                .unwrap()
                .recovery_authority
        );
        assert_ne!(roster.wrapper_locator, old.wrapper_locator);
        let wire = &cloud.wrappers[&hex32(&roster.wrapper_locator)];
        let frame = parse_wrapper_frame(wire).unwrap();
        assert_eq!(frame.format, WRAPPER_FORMAT_V2);
        assert_eq!(
            hex16(&frame.recovery_key_id.unwrap()),
            "98eb754175c8f03265af4994858466a0"
        );
        let key = f.state.recovery_seal_key().unwrap();
        let (epoch, payload) =
            open_wrapper_v2(&key.key, &ks.account_id, &ks.keyset_id, wire).unwrap();
        assert_eq!(epoch, 1);
        assert_eq!(
            engram_core::account::parse_wrapper_payload(&payload)
                .unwrap()
                .bmks,
            ks.bmks
        );
        assert!(open_wrapper(&f.code, &old.account_id, &old.keyset_id, &old.wrapper_wire).is_ok());
        assert!(open_wrapper(&f.code, &ks.account_id, &ks.keyset_id, wire).is_err());
        assert!(store.pending_recovery_confirm().unwrap().is_none());
        assert!(store
            .recovery_code_set_at(old.account_id)
            .unwrap()
            .is_none());
        assert!(!store_contains(&f.path, key.key.as_ref()));
    });
    f.finish();
}

#[test]
fn vault_recovery_seal_revoke_uses_code_and_reports_missing_key_on_an_unmoved_account() {
    use engram_core::wrapper::{open_wrapper, parse_wrapper_frame, WRAPPER_FORMAT_V1};

    let _kdf = kdf();
    let f = Fixture::new(3);
    let approval = crate::approval::prepare_call(&f.state, REVOKE_OP, &f.params).unwrap();
    assert!(approval
        .summary
        .unwrap()
        .contains("show a new recovery code; the old one stops working"));
    let reply = f
        .state
        .revoke_prepared(&f.params, approval.revoke.as_ref())
        .unwrap();
    assert_eq!(reply["complete"], true);
    assert!(reply.get("recoveryConfirmationRequired").is_none());
    assert!(f
        .state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
    let ks = f.state.enrollment().unwrap();
    assert_eq!(
        parse_wrapper_frame(&ks.wrapper_wire).unwrap().format,
        WRAPPER_FORMAT_V1
    );
    assert!(open_wrapper(
        reply["recoveryCode"].as_str().unwrap(),
        &ks.account_id,
        &ks.keyset_id,
        &ks.wrapper_wire
    )
    .is_ok());
    f.state.refresh_health_cache();
    assert!(f
        .state
        .health_report()
        .1
        .contains("Create your recovery key"));
    f.finish();
}

#[test]
fn vault_recovery_seal_refusal_and_changed_resume_do_not_append() {
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let mut f = Fixture::new(3);
    assert_eq!(
        with_test_reply(UNFINISHED_RECOVERY_KEY, || f.revoke())
            .unwrap_err()
            .0,
        "unavailable"
    );
    assert!(f.cloud.state.lock().unwrap().sent.is_empty());
    assert!(f.journal().is_none());

    f.cloud.state.lock().unwrap().refuse_rotation = true;
    assert_eq!(
        with_test_reply(VAULT_RECOVERY_KEY, || f.revoke())
            .unwrap_err()
            .0,
        "rotation_not_committed"
    );
    let before = f.cloud.state.lock().unwrap().sent.len();
    let journal = f.journal().unwrap();
    assert_eq!(journal.seal_format, Some(2));
    let wal = f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .unwrap();
    assert_eq!(
        (wal.seal_format, wal.recovery_key_id),
        (journal.seal_format, journal.recovery_key_id)
    );
    f.restart();
    let changed = br#"{"result":{"key_b64url":"lu2Ps5UzJvPPp2UoAKu7dtzxdzSeG49qDcFr4DkIt7Y","recovery_key_id":"01010101010101010101010101010101"}}"#;
    f.cloud.state.lock().unwrap().refuse_rotation = false;
    let answered = with_test_reply(VAULT_RECOVERY_KEY, || {
        crate::approval::prepare_call(&f.state, REVOKE_OP, &f.params)
    })
    .unwrap();
    assert_eq!(
        with_test_reply(changed, || f
            .state
            .revoke_prepared(&f.params, answered.revoke.as_ref()))
        .unwrap_err()
        .0,
        "revoke_changed"
    );
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), before);
    assert_eq!(
        with_test_reply(VAULT_RECOVERY_KEY, || f.revoke()).unwrap()["complete"],
        true
    );
    assert!(f.journal().is_none());
    f.finish();
}

#[test]
fn vault_recovery_seal_does_not_move_under_a_legacy_approval() {
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let f = Fixture::new(3);
    let approval = crate::approval::prepare_call(&f.state, REVOKE_OP, &f.params).unwrap();
    let prompt = approval.summary.unwrap();
    assert!(prompt.contains("show a new recovery code"), "{prompt}");
    assert!(f.cloud.state.lock().unwrap().requests.is_empty());
    let (code, message) = with_test_reply(VAULT_RECOVERY_KEY, || {
        f.state.revoke_prepared(&f.params, approval.revoke.as_ref())
    })
    .unwrap_err();
    assert_eq!(code, "revoke_changed");
    assert!(
        message.contains("the old recovery code stops working"),
        "{message}"
    );
    assert!(!message.contains(".."), "{message}");
    assert!(f.journal().is_none());
    let cloud = f.cloud.state.lock().unwrap();
    assert!(cloud.sent.is_empty());
    assert!(!cloud.requests.iter().any(|(method, _)| method == "PUT"));
    drop(cloud);
    f.finish();
}

#[test]
fn vault_recovery_seal_rotating_a_moved_account_never_returns_to_format_one() {
    use engram_core::wrapper::{parse_wrapper_frame, WRAPPER_FORMAT_V2};
    use enrollment::recovery_seal::with_test_reply;

    let _kdf = kdf();
    let mut f = Fixture::new(3);
    assert_eq!(
        with_test_reply(VAULT_RECOVERY_KEY, || f.revoke()).unwrap()["keyEpoch"],
        1
    );
    let other = engram_core::cloud::sync::device_pseudonym(&f.other.verifying_key().to_bytes());
    f.params["devicePseudonym"] = json!(hex16(&other));
    let before = f.cloud.state.lock().unwrap().sent.len();
    assert_eq!(f.revoke().unwrap_err().0, "recovery_key_missing");
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), before);
    with_test_reply(VAULT_RECOVERY_KEY, || {
        let approval = crate::approval::prepare_call(&f.state, REVOKE_OP, &f.params).unwrap();
        assert!(!approval.summary.unwrap().contains("old recovery code"));
        let reply = f
            .state
            .revoke_prepared(&f.params, approval.revoke.as_ref())
            .unwrap();
        assert_eq!(reply["keyEpoch"], 2);
        assert!(reply.get("recoveryCode").is_none());
    });
    let ks = f.state.enrollment().unwrap();
    let frame = parse_wrapper_frame(&ks.wrapper_wire).unwrap();
    assert_eq!(frame.format, WRAPPER_FORMAT_V2);
    assert_eq!(frame.wrapper_epoch, 2);
    f.finish();
}

#[test]
fn lost_revoke_reply_resumes_exact_record_and_boot_keeps_uncommitted_rotation() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    f.cloud.state.lock().unwrap().drop_append_and_readback = true;
    assert_eq!(f.revoke().unwrap_err().0, "revoke_reconcile_failed");
    let revoke = f.first_sent();
    f.assert_journaled(&revoke);
    let journal = f.journal().unwrap();
    assert_eq!(journal.id, *blake3::hash(&revoke).as_bytes());
    assert_eq!(journal.attempts.as_slice(), std::slice::from_ref(&revoke));
    assert!(journal.derivation_seed.is_some());
    assert_eq!(f.revoke().unwrap_err().0, "revoke_reconcile_failed");
    assert_eq!(f.journal().unwrap(), journal);
    f.assert_journaled(&revoke);
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.unreadable = false;
        cloud.refuse_rotation = true;
        assert_eq!(control::record_to_bytes(&cloud.chain[3]), revoke);
    }
    assert_eq!(f.revoke().unwrap_err().0, "rotation_not_committed");
    let wal = f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .unwrap();
    assert_eq!(journal.derivation_seed, Some(wal.derivation_seed));
    f.restart();
    assert_eq!(f.journal().unwrap(), journal);
    assert_eq!(
        f.state
            .store
            .as_ref()
            .unwrap()
            .rotation_wal()
            .unwrap()
            .unwrap(),
        wal
    );
    f.cloud.state.lock().unwrap().refuse_rotation = false;
    let reply = f.revoke().unwrap();
    assert_eq!(reply["rotation"], "landed");
    let ks = f.state.enrollment().unwrap();
    assert!(engram_core::wrapper::open_wrapper(
        reply["recoveryCode"].as_str().unwrap(),
        &ks.account_id,
        &ks.keyset_id,
        &ks.wrapper_wire,
    )
    .is_ok());
    let status = f.state.status(&json!({}));
    assert_eq!(status["recoveryKey"], json!({"set": false, "id": null}));
    assert!(status.get("recoveryCode").is_none());
    assert!(f.journal().is_none());
    let cloud = f.cloud.state.lock().unwrap();
    assert_eq!(cloud.sent.iter().filter(|wire| **wire == revoke).count(), 1);
    assert_eq!(
        control::record_to_bytes(&cloud.chain[4]),
        wal.control_record
    );
    drop(cloud);
    f.finish();
}

#[test]
fn moved_head_rejournals_revoke_and_finds_its_second_lost_reply() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.before_append = Some(unrelated(&cloud.chain, &f.other));
    }
    assert_eq!(f.revoke().unwrap_err().0, "revoke_not_committed");
    let first = f.first_sent();
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.drop_append_and_readback = true;
    }
    assert_eq!(f.revoke().unwrap_err().0, "revoke_reconcile_failed");
    let second = {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.unreadable = false;
        assert_eq!(cloud.sent.len(), 2);
        assert_ne!(cloud.sent[1], first);
        assert_eq!(control::record_to_bytes(&cloud.chain[4]), cloud.sent[1]);
        cloud.sent[1].clone()
    };
    f.assert_journaled(&first);
    f.assert_journaled(&second);
    assert_eq!(f.journal().unwrap().attempts, [first, second]);
    f.restart();
    assert_eq!(f.revoke().unwrap()["rotation"], "landed");
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), 3);
    f.finish();
}

#[test]
fn competing_revoke_reports_already_revoked_without_rotating() {
    let _kdf = kdf();
    let f = Fixture::new(3);
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.before_append = Some(signed(
            &cloud.chain,
            &f.other,
            RecordBody::RosterRevoke {
                revoked_pubkey: f.victim.verifying_key().to_bytes(),
                reason_class: 5,
                ts: 3,
            },
        ));
    }
    assert_eq!(f.revoke().unwrap_err().0, "already_revoked");
    assert!(f.journal().is_none());
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), 1);
    // The other computer hasn't changed the keys yet. Repeating the call does
    // that, and then the computer is an unknown one.
    assert_eq!(f.revoke().unwrap()["rotation"], "landed");
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), 2);
    assert_eq!(f.revoke().unwrap_err().0, "device_not_found");
    f.finish();
}

#[test]
fn moved_rotation_head_reuses_derivation_and_commits_without_conflict() {
    let _kdf = kdf();
    let f = Fixture::new(3);
    f.cloud.state.lock().unwrap().refuse_rotation = true;
    assert_eq!(f.revoke().unwrap_err().0, "rotation_not_committed");
    let old = f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .unwrap();
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        let next = unrelated(&cloud.chain, &f.other);
        cloud.chain.push(next);
        cloud.refuse_rotation = false;
    }
    let reply = f.revoke().unwrap();
    assert_eq!(reply["rotation"], "landed");
    let cloud = f.cloud.state.lock().unwrap();
    let new = cloud.chain.last().unwrap();
    assert_eq!(new.seq, 5);
    assert_ne!(control::record_to_bytes(new), old.control_record);
    let old_record = control::record_from_bytes(&old.control_record).unwrap();
    let RecordBody::KeyRotate {
        new_wrapper_locator: old_locator,
        bmk_commitment: old_commitment,
        ..
    } = old_record.body
    else {
        panic!("old witness was not a rotation")
    };
    let RecordBody::KeyRotate {
        new_wrapper_locator,
        bmk_commitment,
        ..
    } = new.body
    else {
        panic!("new witness was not a rotation")
    };
    assert_eq!(
        (new_wrapper_locator, bmk_commitment),
        (old_locator, old_commitment)
    );
    drop(cloud);
    f.finish();
}

#[test]
fn competing_device_rotation_supersedes_the_losers_journal() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    let (winner_path, winner) = crate::test_support::ceremony_test_state();
    let winner_pubkey = f.other.verifying_key().to_bytes();
    let winner_pseudonym = engram_core::cloud::sync::device_pseudonym(&winner_pubkey);
    let winner_kf = winner.keystore.as_ref().unwrap();
    let original = f.state.enrollment().unwrap();
    let mut winner_keys = f.state.enrollment().unwrap();
    winner_keys.device_seed = f.other.to_bytes();
    winner_keys.device_pseudonym = winner_pseudonym;
    winner_kf.store_recovered(&winner_keys).unwrap();
    let winner_cloud = f.cloud.for_device(winner_pubkey);
    let second_victim = SigningKey::from_bytes(&[74; 32]).verifying_key().to_bytes();
    let second_pseudonym = engram_core::cloud::sync::device_pseudonym(&second_victim);
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        let add = signed(
            &cloud.chain,
            &f.signer,
            RecordBody::RosterAdd {
                new_pubkey: second_victim,
                device_pseudonym: second_pseudonym,
                ts: 1,
            },
        );
        cloud.chain.push(add);
        cloud.refuse_rotation = true;
    }
    assert_eq!(f.revoke().unwrap_err().0, "rotation_not_committed");
    let journal = f.journal().unwrap();
    let wal = f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .unwrap();
    f.cloud.state.lock().unwrap().refuse_rotation = false;

    let advanced = winner
        .revoke(&json!({
            "confirm": true,
            "workerUrl": winner_cloud.url,
            "devicePseudonym": hex16(&second_pseudonym),
        }))
        .unwrap();
    assert_eq!(advanced["rotation"], "landed");
    assert_eq!(advanced["keyEpoch"], wal.new_epoch);
    let winner_keys = winner.enrollment().unwrap();
    let (chain, roster) = {
        let cloud = f.cloud.state.lock().unwrap();
        assert_eq!(
            control::record_to_bytes(&cloud.chain[4]),
            journal.attempts[0]
        );
        assert_ne!(
            control::record_to_bytes(cloud.chain.last().unwrap()),
            wal.control_record
        );
        (
            cloud.chain.clone(),
            control::verify_chain(&cloud.chain).unwrap(),
        )
    };

    let refusal = f.revoke().unwrap_err();
    assert_eq!(refusal.0, "keys_out_of_date");
    assert!(refusal.1.contains("needs the new backup keys"));
    assert!(
        f.journal().is_none(),
        "foreign rotation left a pending revoke"
    );
    assert!(f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .is_none());
    f.restart();
    let db = rusqlite::Connection::open(f.path.join("store.db")).unwrap();
    let superseded: bool = db
        .query_row(
            "SELECT superseded FROM revoke_journal WHERE id=?1",
            [journal.id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(superseded);
    drop(db);
    let kf = f.state.keystore.as_ref().unwrap();
    let target = f.state.cloud_target(&f.params).unwrap();
    let synced = sync_cloud(&f.state, &target, kf).unwrap();
    assert_eq!(synced.verified_key_epoch, Some(wal.new_epoch));
    assert_eq!(synced.bmks, original.bmks);
    assert_eq!(f.revoke().unwrap_err().0, "keys_out_of_date");
    f.state.refresh_health_cache();
    assert!(f
        .state
        .health_report()
        .1
        .contains("needs the new backup keys"));
    assert_eq!(f.state.status(&f.params)["lifecycleBlockers"], json!([]));
    assert_eq!(f.cloud.state.lock().unwrap().chain, chain);

    // Re-enrollment replaces the device identity. Supply the verified winning
    // key to this same store to isolate whether the old journal blocks new work.
    engram_core::account::verify_transferred_bmks(&roster, &winner_keys.bmks).unwrap();
    kf.update_after_rotation(
        roster.key_epoch,
        winner_keys.bmk_for_epoch(roster.key_epoch).unwrap(),
        winner_keys.wrapper_locator,
        winner_keys.wrapper_wire.clone(),
        roster.head,
        roster.head_seq,
        roster.devices.into_iter().collect(),
    )
    .unwrap();
    f.params["devicePseudonym"] = json!(hex16(&winner_pseudonym));
    let later = f.revoke().unwrap();
    assert_eq!(later["rotation"], "landed");
    assert_eq!(later["keyEpoch"], wal.new_epoch + 1);
    let cloud = f.cloud.state.lock().unwrap();
    let roster = control::verify_chain(&cloud.chain).unwrap();
    assert!(!roster.devices.contains_key(&winner_pubkey));
    drop(cloud);
    drop(target);
    drop(winner);
    std::fs::remove_dir_all(winner_path).unwrap();
    f.finish();
}

#[test]
fn competing_rotation_settles_on_revoke_and_rotation_readback() {
    let _kdf = kdf();
    for before_rotation_send in [false, true] {
        let f = Fixture::new(3);
        let other = f.other.clone();
        let keyset_id = f.state.enrollment().unwrap().keyset_id;
        let compete = move |chain: &[ControlRecord]| {
            signed(
                chain,
                &other,
                RecordBody::KeyRotate {
                    new_key_epoch: 1,
                    new_wrapper_locator: [81; 32],
                    new_wrapper_ct_hash: [82; 32],
                    new_recovery_authority_pubkey: SigningKey::from_bytes(&[83; 32])
                        .verifying_key()
                        .to_bytes(),
                    bmk_commitment: control::bmk_commitment(&keyset_id, 1, &[84; 32]),
                    ts: 3,
                },
            )
        };
        if before_rotation_send {
            f.cloud.state.lock().unwrap().before_rotation = Some(Box::new(compete));
        } else {
            f.cloud.state.lock().unwrap().drop_append_and_readback = true;
            assert_eq!(f.revoke().unwrap_err().0, "revoke_reconcile_failed");
            assert!(f
                .state
                .store
                .as_ref()
                .unwrap()
                .rotation_wal()
                .unwrap()
                .is_none());
            let mut cloud = f.cloud.state.lock().unwrap();
            cloud.unreadable = false;
            let rotation = compete(&cloud.chain);
            cloud.chain.push(rotation);
        }
        assert_eq!(f.revoke().unwrap_err().0, "keys_out_of_date");
        assert!(f.journal().is_none());
        assert!(f
            .state
            .store
            .as_ref()
            .unwrap()
            .rotation_wal()
            .unwrap()
            .is_none());
        let cloud = f.cloud.state.lock().unwrap();
        assert_eq!(cloud.sent.len(), if before_rotation_send { 2 } else { 1 });
        assert_eq!(cloud.chain.len(), 5);
        assert_eq!(control::record_to_bytes(&cloud.chain[3]), cloud.sent[0]);
        assert_eq!(control::verify_chain(&cloud.chain).unwrap().key_epoch, 1);
        drop(cloud);
        f.finish();
    }
}

#[test]
fn a_rotation_whose_copy_is_gone_uploads_it_again() {
    let _kdf = kdf();
    let uploads = |f: &Fixture| {
        let cloud = f.cloud.state.lock().unwrap();
        cloud
            .requests
            .iter()
            .filter(|(method, path)| method == "PUT" && path.starts_with("/wrapper/"))
            .count()
    };
    let f = Fixture::new(3);
    f.cloud.state.lock().unwrap().lose_copies = 1;
    assert_eq!(f.revoke().unwrap()["rotation"], "landed");
    // One before the removal, one before the rotation, one after the refusal.
    assert_eq!(uploads(&f), 3);
    f.finish();

    // It doesn't go on for ever, and the next call finishes the removal.
    let f = Fixture::new(3);
    f.cloud.state.lock().unwrap().lose_copies = 2;
    assert_eq!(f.revoke().unwrap_err().0, "rotation_not_committed");
    assert_eq!(uploads(&f), 3);
    assert!(f.journal().is_some());
    assert_eq!(f.revoke().unwrap()["rotation"], "landed");
    assert!(f.journal().is_none());
    f.finish();
}

#[test]
fn revoke_capacity_refuses_before_writing_and_completes_at_last_ordinary_slot() {
    let _kdf = kdf();
    let f = Fixture::new(4_088);
    f.cloud.state.lock().unwrap().enforce_capacity = true;
    assert_eq!(f.revoke().unwrap_err().0, "control_chain_full");
    assert!(f.journal().is_none());
    assert!(f.cloud.state.lock().unwrap().sent.is_empty());
    assert!(f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .is_none());
    f.finish();
    let f = Fixture::new(4_087);
    f.cloud.state.lock().unwrap().enforce_capacity = true;
    assert_eq!(f.revoke().unwrap()["rotation"], "landed");
    let cloud = f.cloud.state.lock().unwrap();
    assert_eq!(cloud.chain.len(), 4_089);
    assert!(matches!(
        cloud.chain[4_087].body,
        RecordBody::RosterRevoke { .. }
    ));
    assert!(matches!(
        cloud.chain[4_088].body,
        RecordBody::KeyRotate { .. }
    ));
    drop(cloud);
    f.finish();
}

#[test]
fn capacity_race_preserves_revoke_and_reports_the_worker_refusal_on_each_retry() {
    let _kdf = kdf();
    let mut f = Fixture::new(4_087);
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.enforce_capacity = true;
        cloud.before_append = Some(unrelated(&cloud.chain, &f.other));
    }
    assert_eq!(f.revoke().unwrap_err().0, "control_chain_full");
    f.assert_journaled(&f.first_sent());
    let blocked = f.journal().unwrap();
    assert!(blocked.capacity_blocked && blocked.derivation_seed.is_some());
    f.restart();
    for sent in 3..=4 {
        assert_eq!(f.revoke().unwrap_err().0, "control_chain_full");
        assert_eq!(f.journal().unwrap(), blocked);
        let cloud = f.cloud.state.lock().unwrap();
        assert_eq!(cloud.sent.len(), sent);
        assert_eq!(cloud.chain.len(), 4_088);
        assert!(control::verify_chain(&cloud.chain)
            .unwrap()
            .devices
            .contains_key(&f.victim.verifying_key().to_bytes()));
        for wire in &cloud.sent {
            f.assert_journaled(wire);
        }
    }
    let status = f.state.status(&f.params);
    assert!(
        status["lifecycleBlockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|blocker| blocker["code"] == "control_chain_full"),
        "{status}"
    );
    f.finish();
}

#[test]
fn declined_revoke_sends_no_reserve_rotation_and_is_not_unfinished_after_boot() {
    let _kdf = kdf();
    let mut f = Fixture::new(4_087);
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.enforce_capacity = true;
        cloud.drop_append_and_readback = true;
    }
    f.params["declineRotation"] = json!(true);
    assert_eq!(f.revoke().unwrap_err().0, "revoke_reconcile_failed");
    let journal = f.journal().unwrap();
    assert!(journal.decline_rotation && journal.derivation_seed.is_none());
    f.cloud.state.lock().unwrap().unreadable = false;
    f.params["declineRotation"] = json!(false);
    assert_eq!(f.revoke().unwrap()["rotationDeclined"], true);
    assert!(f.journal().is_none());
    f.restart();
    let status = f.state.status(&f.params);
    assert_eq!(status["lifecycleBlockers"], json!([]), "{status}");
    let cloud = f.cloud.state.lock().unwrap();
    assert_eq!(cloud.chain.len(), 4_088);
    assert_eq!(cloud.sent.len(), 1);
    assert!(!cloud
        .requests
        .iter()
        .any(|(method, path)| method == "PUT" && path.starts_with("/wrapper/")));
    drop(cloud);
    f.finish();
}

#[test]
fn a_caller_cannot_use_the_reason_that_needs_no_key_change() {
    let _slot = kdf();
    let mut f = Fixture::new(3);
    f.params["reasonClass"] = json!(255);
    f.cloud.state.lock().unwrap().refuse_rotation = true;
    assert_eq!(f.revoke().unwrap_err().0, "rotation_not_committed");
    let cloud = f.cloud.state.lock().unwrap();
    let removal = cloud.chain.last().unwrap();
    assert!(matches!(removal.body, RecordBody::RosterRevoke { .. }));
    // The removed computer may hold the keys, so another computer has to say
    // that they still need to change.
    assert!(degraded_rotation_blocker(&cloud.chain, &[]).is_some());
    drop(cloud);
    f.finish();

    // Only a person who declines the change does, and the record says so.
    // Otherwise every other computer would take it for one that broke off.
    let mut f = Fixture::new(3);
    f.params["declineRotation"] = json!(true);
    f.revoke().unwrap();
    let cloud = f.cloud.state.lock().unwrap();
    assert!(matches!(
        cloud.chain.last().unwrap().body,
        RecordBody::RosterRevoke {
            reason_class: 255,
            ..
        }
    ));
    assert!(degraded_rotation_blocker(&cloud.chain, &[]).is_none());
    drop(cloud);
    f.finish();
}

#[test]
fn exact_committed_rotation_repairs_missing_bmk_after_boot_without_sqlite_secrets() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    f.cloud.state.lock().unwrap().drop_append_and_readback = true;
    assert_eq!(f.revoke().unwrap_err().0, "revoke_reconcile_failed");
    f.assert_journaled(&f.first_sent());
    let mut ks = f.state.enrollment().unwrap();
    let seed = &f.journal().unwrap().derivation_seed.unwrap();
    let epoch = 1;
    let bmk = derive_rotation_bytes::<32>(&ks, seed, epoch, b"backup-master-key");
    let recovery_seed = derive_rotation_bytes::<32>(&ks, seed, epoch, b"recovery-signing-seed");
    let code = derived_rotation_code(&ks, seed, epoch);
    let check_at_rest = |f: &Fixture| {
        for secret in [
            bmk.as_slice(),
            recovery_seed.as_slice(),
            code.as_bytes(),
            f.signer.as_bytes(),
        ] {
            assert!(
                !store_contains(&f.path, secret),
                "a derived rotation secret or its device key reached SQLite"
            );
        }
    };
    check_at_rest(&f);
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.unreadable = false;
        cloud.refuse_rotation = true;
    }
    assert_eq!(f.revoke().unwrap_err().0, "rotation_not_committed");
    let wal = f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .unwrap();
    assert_eq!((wal.new_epoch, &wal.derivation_seed), (epoch, seed));
    check_at_rest(&f);
    // Substituting the only seed in SQLite for the device key does not
    // reproduce the BMK that the committed record will identify.
    ks.device_seed = *seed;
    assert_ne!(
        derive_rotation_bytes::<32>(&ks, seed, epoch, b"backup-master-key"),
        bmk
    );
    assert_ne!(
        derive_rotation_bytes::<32>(&ks, seed, epoch, b"recovery-signing-seed"),
        recovery_seed
    );
    assert_ne!(
        derived_rotation_code(&ks, seed, epoch).as_str(),
        code.as_str()
    );
    {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.refuse_rotation = false;
        cloud.drop_append_and_readback = true;
    }
    assert_eq!(f.revoke().unwrap_err().0, "rotation_reconcile_failed");
    check_at_rest(&f);
    assert_eq!(f.state.enrollment().unwrap().bmk_for_epoch(epoch), None);
    assert_eq!(
        control::record_to_bytes(f.cloud.state.lock().unwrap().chain.last().unwrap()),
        wal.control_record
    );
    f.cloud.state.lock().unwrap().unreadable = false;
    f.restart();
    let reply = f.revoke().unwrap();
    assert_eq!(reply["recoveryCode"], code.as_str());
    assert_eq!(
        f.state.enrollment().unwrap().bmk_for_epoch(epoch),
        Some(bmk)
    );
    assert!(f.journal().is_none());
    assert!(f
        .state
        .store
        .as_ref()
        .unwrap()
        .rotation_wal()
        .unwrap()
        .is_none());
    check_at_rest(&f);
    assert_eq!(
        f.state
            .recovery_confirm(&json!({"recoveryCode": code.as_str()}))
            .unwrap_err()
            .0,
        "no_confirmation_pending"
    );
    check_at_rest(&f);
    f.finish();
}
