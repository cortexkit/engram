use super::test_cloud::TestCloud;
use crate::test_support::{ceremony_test_state_at, enrolled_local_state, kdf};
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

struct Fixture {
    path: PathBuf,
    state: EngramState,
    cloud: TestCloud,
    params: serde_json::Value,
    signer: SigningKey,
    other: SigningKey,
    victim: SigningKey,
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

impl Fixture {
    fn new(length: usize) -> Self {
        let (path, state, _) = enrolled_local_state();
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
        let (_, next) = ceremony_test_state_at(self.path.clone());
        self.state = next;
        self.state.reconcile_ceremony_vault().unwrap();
    }

    fn finish(self) {
        drop(self.state);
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
    assert_eq!(f.revoke().unwrap()["rotation"], "landed");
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
    assert_eq!(f.revoke().unwrap()["recoveryCode"], code.as_str());
    check_at_rest(&f);
    assert_eq!(
        f.state
            .recovery_confirm(&json!({"recoveryCode": code.as_str()}))
            .unwrap()["complete"],
        true
    );
    check_at_rest(&f);
    f.finish();
}
