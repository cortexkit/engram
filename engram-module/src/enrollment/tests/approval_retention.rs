use super::test_cloud::TestCloud;
use crate::enrollment::ceremony::{approval_now_ms, APPROVAL_CLOCK};
use crate::keystore::ceremony::lock;
use crate::keystore::vault::VaultError;
use crate::test_support::{ceremony_test_state, ceremony_test_state_at, enrolled_local_state, kdf};
use crate::{decode_fixed_blob, hex16, hex32, EngramState};
use ed25519_dalek::SigningKey;
use engram_core::control::{self, RecordBody};
use engram_core::enrollment::EnrollmentRequest;
use engram_core::jwt::b64url_decode;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const WEEK_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

struct Clock(Arc<AtomicI64>);

impl Clock {
    fn new() -> Self {
        let now = Arc::new(AtomicI64::new(approval_now_ms()));
        let shared = Arc::clone(&now);
        APPROVAL_CLOCK.with_borrow_mut(|clock| {
            assert!(clock
                .replace(Box::new(move || shared.load(Ordering::Relaxed)))
                .is_none());
        });
        Self(now)
    }

    fn set(&self, now_ms: i64) {
        self.0.store(now_ms, Ordering::Relaxed);
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        APPROVAL_CLOCK.with_borrow_mut(|clock| *clock = None);
    }
}

struct Device {
    path: PathBuf,
    state: Option<Arc<EngramState>>,
}

impl Device {
    fn new((path, state): (PathBuf, EngramState)) -> Self {
        Self {
            path,
            state: Some(Arc::new(state)),
        }
    }

    fn state(&self) -> &EngramState {
        self.state.as_deref().unwrap()
    }

    fn reopen(&mut self) {
        drop(self.state.take());
        self.state = Some(Arc::new(ceremony_test_state_at(self.path.clone()).1));
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.path.join("store.db")).unwrap()
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        drop(self.state.take());
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct Request {
    device: Device,
    wire: EnrollmentRequest,
    challenge: Value,
    key: [u8; 32],
}

impl Request {
    fn new(approver: &EngramState) -> Self {
        let device = Device::new(ceremony_test_state());
        let account = approver.enrollment().unwrap().account_id;
        let request = device
            .state()
            .enroll_request(&json!({"accountId": hex16(&account)}))
            .unwrap();
        let wire = b64url_decode(request["requestBlob"].as_str().unwrap()).unwrap();
        let wire = EnrollmentRequest::decode(&wire).unwrap();
        let key = wire.initiator_signing_public;
        let challenge = approver.enroll_challenge(&request).unwrap();
        let compare = device
            .state()
            .enroll_complete(&json!({"challengeBlob": challenge["challengeBlob"]}))
            .unwrap();
        assert_eq!(compare["sas"], challenge["sas"]);
        Self {
            device,
            wire,
            challenge,
            key,
        }
    }

    fn id(&self) -> [u8; 32] {
        decode_fixed_blob(&self.challenge, "challengeId").unwrap()
    }
}

struct Fixture {
    approver: Device,
    request: Request,
    cloud: TestCloud,
    signer: SigningKey,
    other: SigningKey,
}

impl Fixture {
    fn new() -> Self {
        let (path, state, _) = enrolled_local_state();
        let ks = state.enrollment().unwrap();
        let signer = SigningKey::from_bytes(&ks.device_seed);
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *seed).unwrap();
        let other = SigningKey::from_bytes(&seed);
        let other_pubkey = other.verifying_key().to_bytes();
        let request = Request::new(&state);
        let cloud = TestCloud::start(
            vec![control::record_from_bytes(&ks.genesis_wire).unwrap()],
            Some(signer.verifying_key().to_bytes()),
        );
        cloud
            .state
            .lock()
            .unwrap()
            .wrappers
            .insert(hex32(&ks.wrapper_locator), ks.wrapper_wire.clone());
        let fixture = Self {
            approver: Device::new((path, state)),
            request,
            cloud,
            signer,
            other,
        };
        fixture.append(
            &fixture.signer,
            RecordBody::RosterAdd {
                new_pubkey: other_pubkey,
                device_pseudonym: engram_core::cloud::sync::device_pseudonym(&other_pubkey),
                ts: 1,
            },
        );
        fixture
    }

    fn append(&self, signer: &SigningKey, body: RecordBody) {
        let mut cloud = self.cloud.state.lock().unwrap();
        let parent = control::record_hash(cloud.chain.last().unwrap());
        let record = control::sign_record(parent, cloud.chain.len() as u64, signer, body);
        cloud.chain.push(record);
        control::verify_chain(&cloud.chain).unwrap();
    }

    fn approve(&self, request: &Request) -> Result<Value, (String, String)> {
        self.approver.state().enroll_approve(&json!({
            "challengeId": request.challenge["challengeId"], "confirm": true, "workerUrl": self.cloud.url,
        }))
    }

    fn undo(&self, request: &Request) -> Result<(), (String, String)> {
        let state = self.approver.state();
        state.settings.test_cloud_url(&self.cloud.url);
        state.undo_unanswered_add(&request.wire, request.id())
    }

    fn listed(&self, request: &Request) -> bool {
        control::verify_chain(&self.cloud.state.lock().unwrap().chain)
            .unwrap()
            .devices
            .contains_key(&request.key)
    }

    fn responder_exists(&self, request: &Request) -> bool {
        lock()
            .open(self.approver.state().keystore.as_ref().unwrap())
            .unwrap()
            .responder(request.id())
            .is_ok()
    }

    fn row_exists(&self, request: &Request) -> bool {
        self.approver
            .db()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM enrollment_intents WHERE challenge_id=?1)",
                [request.id()],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn age_past_challenge_expiry(&self, request: &Request) {
        assert_eq!(
            self.approver
                .db()
                .execute(
                    "UPDATE enrollment_intents SET expires_at=0 WHERE challenge_id=?1",
                    [request.id()]
                )
                .unwrap(),
            1
        );
    }

    fn committed_at(&self, request: &Request) -> Option<i64> {
        self.approver
            .db()
            .query_row(
                "SELECT committed_at FROM enrollment_intents WHERE challenge_id=?1",
                [request.id()],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn copy_intents(&self, request: &Request, ids: std::ops::Range<u8>, committed_at: Option<i64>) {
        let db = self.approver.db();
        let mut insert = db
            .prepare(
                "INSERT INTO enrollment_intents(challenge_id,account_id,request_digest,request_blob,
                     challenge_blob,transcript_hash,responder_signing_public,initiator_signing_public,
                     initiator_ephemeral_public,expected_head,expected_seq,new_pseudonym,record_wire,
                     created_at,expires_at,committed_at)
                 SELECT ?1,account_id,request_digest,request_blob,challenge_blob,transcript_hash,
                     responder_signing_public,initiator_signing_public,initiator_ephemeral_public,
                     expected_head,expected_seq,new_pseudonym,record_wire,created_at,0,?2
                 FROM enrollment_intents WHERE challenge_id=?3",
            )
            .unwrap();
        for id in ids {
            assert_eq!(
                insert
                    .execute(rusqlite::params![[id; 32], committed_at, request.id()])
                    .unwrap(),
                1
            );
        }
    }

    fn intent_count(&self) -> i64 {
        self.approver
            .db()
            .query_row("SELECT COUNT(*) FROM enrollment_intents", [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    fn assert_persisted(&self, request: &Request, epoch: u32, reply: &Value) {
        let store = self.approver.state().store.as_ref().unwrap();
        let blob = b64url_decode(reply["approveBlob"].as_str().unwrap()).unwrap();
        assert!(store
            .enrollment_approval(request.id(), epoch)
            .unwrap()
            .is_some_and(|stored| stored == blob));
    }

    fn restart(&mut self) {
        self.approver.reopen();
        self.approver.state().reconcile_ceremony_vault().unwrap();
    }

    fn abandon_three_intents(&self) -> (Request, Request) {
        self.cloud.state.lock().unwrap().refuse_append = true;
        assert!(self.approve(&self.request).is_err());
        self.append(
            &self.signer,
            RecordBody::GcPlan {
                plan_digest: [9; 32],
                sweep_epoch: 1,
                ts: 2,
            },
        );

        let landed = Request::new(self.approver.state());
        {
            let mut cloud = self.cloud.state.lock().unwrap();
            cloud.refuse_append = false;
            cloud.drop_append_and_readback = true;
        }
        assert!(self.approve(&landed).is_err());
        let ambiguous = Request::new(self.approver.state());
        {
            let mut cloud = self.cloud.state.lock().unwrap();
            cloud.unreadable = false;
            cloud.refuse_append = true;
        }
        assert!(self.approve(&ambiguous).is_err());
        for request in [&self.request, &landed, &ambiguous] {
            assert_eq!(self.committed_at(request), None);
            assert!(self.responder_exists(request));
        }
        (landed, ambiguous)
    }

    fn assert_intents_reconciled(&self, landed: &Request, ambiguous: &Request, observed: i64) {
        assert_eq!(self.committed_at(landed), Some(observed));
        assert!(self.responder_exists(landed));
        assert!(!self.row_exists(&self.request));
        assert!(!self.responder_exists(&self.request));
        assert!(self.row_exists(ambiguous));
        assert_eq!(self.committed_at(ambiguous), None);
        assert!(self.responder_exists(ambiguous));
        assert_eq!(self.cloud.state.lock().unwrap().sent.len(), 3);
    }

    fn other_rotation(&self) {
        self.append(
            &self.other,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [26; 32],
                new_wrapper_ct_hash: [27; 32],
                new_recovery_authority_pubkey: self.other.verifying_key().to_bytes(),
                bmk_commitment: [28; 32],
                ts: 3,
            },
        );
    }
}

#[test]
fn same_epoch_returns_the_dropped_blob_after_a_non_rotation_and_challenge_expiry() {
    let _slot = kdf();
    let mut f = Fixture::new();
    let dropped = f.approve(&f.request).unwrap();
    f.append(
        &f.other,
        RecordBody::GcPlan {
            plan_digest: [3; 32],
            sweep_epoch: 1,
            ts: 2,
        },
    );
    f.age_past_challenge_expiry(&f.request);
    f.restart();
    let later_challenge = Request::new(f.approver.state());
    assert!(f.responder_exists(&later_challenge));
    let retry = f.approve(&f.request).unwrap();
    assert!(
        retry["approveBlob"] == dropped["approveBlob"],
        "same-epoch retry changed the blob"
    );
    f.assert_persisted(&f.request, 0, &dropped);
    assert!(f.responder_exists(&f.request));
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), 1);
}

#[test]
fn a_computer_with_more_conversations_than_the_format_has_room_for_can_share_its_backup() {
    let _slot = kdf();
    let f = Fixture::new();
    let store = f.approver.state().store.as_ref().unwrap();
    for n in 0..257u32 {
        let mut session_ref = [1; 16];
        session_ref[..4].copy_from_slice(&n.to_be_bytes());
        f.approver
            .state()
            .session_register(&json!({"sessionRef": hex16(&session_ref)}))
            .unwrap();
        store
            .put_session_root(&engram_store::SessionRootRow {
                session_ref,
                last_verified_token_hash: [3; 32],
                token_seq: 1,
            })
            .unwrap();
    }
    let reply = f.approve(&f.request).unwrap();
    let join_cloud = f.cloud.for_device(f.request.key);
    let joiner = f.request.device.state();
    joiner
        .enroll_complete(&json!({
            "challengeBlob": f.request.challenge["challengeBlob"],
            "approveBlob": reply["approveBlob"],
            "workerUrl": join_cloud.url,
        }))
        .unwrap();
    assert_eq!(
        joiner.enrollment().unwrap().bmks,
        f.approver.state().enrollment().unwrap().bmks
    );
}

/// Finish the join of the waiting computer. Right after the cloud `answered`,
/// another computer puts the record that `change` makes in the history, after
/// the first `kept` ones. Returns the head that the join ended at, and the head
/// after the change.
fn join_during_a_change(
    answered: &'static str,
    kept: usize,
    change: impl FnOnce(&Fixture) -> (SigningKey, RecordBody),
) -> (Result<[u8; 32], String>, [u8; 32]) {
    let f = Fixture::new();
    let reply = f.approve(&f.request).unwrap();
    let join_cloud = f.cloud.for_device(f.request.key);
    let (signer, body) = change(&f);
    let changed = {
        let mut state = join_cloud.state.lock().unwrap();
        // Refuse a sign-in at an older head, as the Worker does.
        state.judge_by_key = true;
        let last = &state.chain[kept - 1];
        let record = control::sign_record(control::record_hash(last), kept as u64, &signer, body);
        let head = control::record_hash(&record);
        state.after_answer = Some((
            answered,
            Box::new(move |chain: &mut Vec<control::ControlRecord>| {
                chain.truncate(kept);
                chain.push(record);
            }),
        ));
        head
    };
    let joiner = f.request.device.state();
    let joined = joiner.enroll_complete(&json!({
        "challengeBlob": f.request.challenge["challengeBlob"],
        "approveBlob": reply["approveBlob"],
        "workerUrl": join_cloud.url,
    }));
    let joined = joined
        .map(|_| joiner.enrollment().unwrap().control_head)
        .map_err(|(code, _)| code);
    (joined, changed)
}

/// Another computer changes the account between two requests of the join.
#[test]
fn a_join_reads_again_after_the_account_changed_in_the_middle() {
    let _slot = kdf();
    for answered in ["sync", "auth"] {
        let (joined, changed) = join_during_a_change(answered, 3, |f| {
            let body = RecordBody::GcPlan {
                plan_digest: [3; 32],
                sweep_epoch: 1,
                ts: 2,
            };
            (f.other.clone(), body)
        });
        assert_eq!(joined, Ok(changed), "after {answered}");
    }
}

/// Reading again must not accept a history without the record that the approval
/// came with.
#[test]
fn a_join_refuses_a_history_that_was_replaced_in_the_middle() {
    let _slot = kdf();
    for answered in ["sync", "auth"] {
        let (joined, _) = join_during_a_change(answered, 2, |f| {
            let body = RecordBody::RosterAdd {
                new_pubkey: f.request.key,
                device_pseudonym: engram_core::cloud::sync::device_pseudonym(&f.request.key),
                ts: 9,
            };
            (f.other.clone(), body)
        });
        assert_eq!(joined, Err("chain_fork".to_owned()), "after {answered}");
    }
}

#[test]
fn own_rotation_reseals_with_a_fresh_nonce_and_the_joiner_completes() {
    let _slot = kdf();
    let f = Fixture::new();
    let dropped = f.approve(&f.request).unwrap();
    let victim = engram_core::cloud::sync::device_pseudonym(&f.other.verifying_key().to_bytes());
    f.approver
        .state()
        .revoke(
            &json!({"confirm": true, "devicePseudonym": hex16(&victim), "workerUrl": f.cloud.url}),
        )
        .unwrap();
    let join_cloud = TestCloud::start(
        f.cloud.state.lock().unwrap().chain.clone(),
        Some(f.request.key),
    );
    let joiner = f.request.device.state();
    let complete = |reply: &Value| {
        joiner.enroll_complete(&json!({
            "challengeBlob": f.request.challenge["challengeBlob"],
            "approveBlob": reply["approveBlob"],
            "workerUrl": join_cloud.url,
        }))
    };
    let store = joiner.store.as_ref().unwrap();
    let pending = store.pending_enrollment().unwrap().unwrap();
    assert_eq!(complete(&dropped).unwrap_err().0, "approval_out_of_date");
    assert!(joiner.enrollment().is_none());
    assert_eq!(store.pending_enrollment().unwrap(), Some(pending));

    let retry = f.approve(&f.request).unwrap();
    let wire = |reply: &Value| b64url_decode(reply["approveBlob"].as_str().unwrap()).unwrap();
    const NONCE: std::ops::Range<usize> = (8 + 1 + 16 + 5 * 32)..(8 + 1 + 16 + 5 * 32 + 24);
    assert_ne!(wire(&dropped)[NONCE], wire(&retry)[NONCE]);
    let repeated = f.approve(&f.request).unwrap();
    assert!(
        wire(&repeated) == wire(&retry),
        "persist and replay the replacement"
    );
    f.assert_persisted(&f.request, 1, &retry);
    assert!(f
        .approver
        .state()
        .store
        .as_ref()
        .unwrap()
        .enrollment_approval(f.request.id(), 0)
        .unwrap()
        .is_none());
    let completed = complete(&retry).unwrap();
    assert_eq!(completed["epochs"], json!([0, 1]));
    let keys = joiner.enrollment().unwrap();
    assert!(keys.bmks.iter().any(|(epoch, _)| *epoch == 1));
    assert!(store.pending_enrollment().unwrap().is_none());
}

#[test]
fn another_devices_rotation_refuses_but_keeps_the_committed_intent() {
    let _slot = kdf();
    let mut f = Fixture::new();
    f.approve(&f.request).unwrap();
    f.age_past_challenge_expiry(&f.request);
    f.other_rotation();
    f.restart();
    assert_eq!(f.approve(&f.request).unwrap_err().0, "keys_out_of_date");
    assert!(f.row_exists(&f.request));
    assert!(f.responder_exists(&f.request));
}

#[test]
fn revoked_recipient_wins_over_missing_keys_and_retires_only_its_intent() {
    let _slot = kdf();
    let f = Fixture::new();
    f.approve(&f.request).unwrap();
    let unrelated = Request::new(f.approver.state());
    f.append(
        &f.other,
        RecordBody::RosterRevoke {
            revoked_pubkey: f.request.key,
            reason_class: 1,
            ts: 2,
        },
    );
    f.other_rotation();
    assert_eq!(
        f.approve(&f.request).unwrap_err().0,
        "enrollment_recipient_revoked"
    );
    assert!(!f.row_exists(&f.request));
    assert!(!f.responder_exists(&f.request));
    assert!(f.responder_exists(&unrelated));
}

#[test]
fn lost_readback_past_challenge_expiry_survives_restart_and_unreadable_chain() {
    let _slot = kdf();
    let clock = Clock::new();
    let started = approval_now_ms();
    let mut f = Fixture::new();
    f.cloud.state.lock().unwrap().drop_append_and_readback = true;
    assert!(f.approve(&f.request).is_err());
    assert_eq!(f.cloud.state.lock().unwrap().chain.len(), 3);
    let restarted = started + 16 * 60 * 1_000;
    clock.set(restarted);
    f.restart();
    assert!(f.approve(&f.request).is_err());
    assert!(f.row_exists(&f.request));
    assert!(f.responder_exists(&f.request));
    assert_eq!(f.committed_at(&f.request), None);
    f.cloud.state.lock().unwrap().unreadable = false;
    let first_observation = restarted + 19;
    clock.set(first_observation);
    let first = f.approve(&f.request).unwrap();
    assert_eq!(f.committed_at(&f.request), Some(first_observation));
    clock.set(first_observation + WEEK_MS - 1);
    let retry = f.approve(&f.request).unwrap();
    assert!(
        retry["approveBlob"] == first["approveBlob"],
        "last millisecond of retention must still serve the original blob"
    );
    assert_eq!(f.committed_at(&f.request), Some(first_observation));
    clock.set(first_observation + WEEK_MS);
    assert_eq!(f.approve(&f.request).unwrap_err().0, "enrollment_expired");
    assert!(!f.row_exists(&f.request));
    assert!(!f.responder_exists(&f.request));
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), 1);
}

#[test]
fn two_interrupted_approvals_keep_their_own_ciphertexts_and_vault_entries() {
    let _slot = kdf();
    let mut f = Fixture::new();
    let second = Request::new(f.approver.state());
    let first_dropped = f.approve(&f.request).unwrap();
    let second_dropped = f.approve(&second).unwrap();
    assert_ne!(first_dropped["approveBlob"], second_dropped["approveBlob"]);
    f.assert_persisted(&f.request, 0, &first_dropped);
    f.assert_persisted(&second, 0, &second_dropped);
    f.restart();
    assert!(
        f.approve(&f.request).unwrap()["approveBlob"] == first_dropped["approveBlob"],
        "first blob was replaced"
    );
    assert!(
        f.approve(&second).unwrap()["approveBlob"] == second_dropped["approveBlob"],
        "second blob was replaced"
    );
    assert!(f.responder_exists(&f.request));
    assert!(f.responder_exists(&second));
    let cloud = f.cloud.state.lock().unwrap();
    assert_eq!(cloud.sent.len(), 2);
    assert_eq!(
        control::record_from_bytes(&cloud.sent[1]).unwrap().parent,
        control::record_hash(&control::record_from_bytes(&cloud.sent[0]).unwrap())
    );
}

#[test]
fn boot_retires_at_the_deadline_and_recovers_an_interrupted_vault_erase() {
    let _slot = kdf();
    let clock = Clock::new();
    let mut f = Fixture::new();
    f.approve(&f.request).unwrap();
    let deadline = f.committed_at(&f.request).unwrap() + WEEK_MS;
    let id = f.request.id();
    // A referring challenge, if present, must be deleted with its intent
    // even when the challenge itself is not expired.
    f.approver
        .db()
        .execute(
            "INSERT INTO enrollment_challenges(challenge_id,account_id,request_digest,request_blob,
            challenge_blob,transcript_hash,responder_signing_public,created_at,expires_at)
         SELECT challenge_id,account_id,request_digest,request_blob,challenge_blob,transcript_hash,
            responder_signing_public,created_at,?2 FROM enrollment_intents WHERE challenge_id=?1",
            rusqlite::params![id, deadline / 1_000 + 900],
        )
        .unwrap();
    clock.set(deadline - 1);
    f.restart();
    assert!(f.row_exists(&f.request));
    assert!(f.responder_exists(&f.request));
    let vault = f.approver.state().keystore.as_ref().unwrap().test_vault();
    vault.state().fail_next.push_back((
        "delete",
        VaultError::Unavailable("interrupted before approval secret erase".into()),
    ));
    clock.set(deadline);
    f.approver.reopen();
    assert_eq!(
        f.approver.state().reconcile_ceremony_vault().unwrap_err().0,
        "keys_unavailable"
    );
    let store = f.approver.state().store.as_ref().unwrap();
    assert!(
        !store.has_approval_ceremony(id).unwrap(),
        "both referring rows must be gone before erasure"
    );
    assert!(f.responder_exists(&f.request));

    f.restart();
    assert!(!f.responder_exists(&f.request));
    assert!(!f.row_exists(&f.request));
}

#[test]
fn reseal_crossing_the_deadline_while_boot_waits_recreates_nothing() {
    let _slot = kdf();
    let f = Fixture::new();
    f.approve(&f.request).unwrap();
    let deadline = f.committed_at(&f.request).unwrap() + WEEK_MS;
    let victim = engram_core::cloud::sync::device_pseudonym(&f.other.verifying_key().to_bytes());
    f.approver
        .state()
        .revoke(
            &json!({"confirm": true, "devicePseudonym": hex16(&victim), "workerUrl": f.cloud.url}),
        )
        .unwrap();
    f.approver
        .db()
        .execute_batch(
            "CREATE TRIGGER no_expired_seal BEFORE UPDATE OF approve_blob ON enrollment_intents
         BEGIN SELECT RAISE(ABORT, 'an expired approval must not be sealed'); END;",
        )
        .unwrap();

    let clock = Clock::new();
    clock.set(deadline - 1);
    std::thread::scope(|scope| {
        let (verified, verifying) = std::sync::mpsc::channel();
        let (advanced, advancing) = std::sync::mpsc::channel();
        let state = f.approver.state();
        scope.spawn(move || {
            let boot_clock = Clock::new();
            verifying.recv().unwrap();
            boot_clock.set(deadline);
            advanced.send(()).unwrap();
            state.reconcile_ceremony_vault().unwrap();
        });
        let calls = std::cell::Cell::new(0);
        APPROVAL_CLOCK.with_borrow_mut(|read| {
            *read = Some(Box::new(move || {
                let call = calls.get();
                calls.set(call + 1);
                if call == 0 {
                    deadline - 1
                } else {
                    if call == 1 {
                        // The second read is after chain verification, while
                        // approval still owns the ceremony lock.
                        verified.send(()).unwrap();
                        advancing.recv().unwrap();
                    }
                    deadline
                }
            }));
        });
        let refused = f.approve(&f.request);
        // Drop the sender before joining the boot task, including on an early refusal.
        APPROVAL_CLOCK.with_borrow_mut(|read| *read = None);
        assert_eq!(refused.unwrap_err().0, "enrollment_expired");
    });
    assert!(!f.row_exists(&f.request));
    assert!(!f.responder_exists(&f.request));
    assert_eq!(f.approve(&f.request).unwrap_err().0, "enrollment_expired");
}

#[test]
fn boot_and_ceremony_open_reconcile_expired_intents_by_verified_slot() {
    let _slot = kdf();
    for at_boot in [true, false] {
        let clock = Clock::new();
        let mut f = Fixture::new();
        let (landed, ambiguous) = f.abandon_three_intents();
        let observed = approval_now_ms() + 16 * 60 * 1_000;
        clock.set(observed);
        if at_boot {
            f.approver.reopen();
        }
        let state = f.approver.state();
        state.settings.test_cloud_url(&f.cloud.url);
        f.cloud.state.lock().unwrap().unreadable = true;
        state.reconcile_ceremony_vault().unwrap();
        for request in [&f.request, &landed, &ambiguous] {
            assert_eq!(f.committed_at(request), None);
            assert!(f.responder_exists(request));
        }
        f.cloud.state.lock().unwrap().unreadable = false;
        if at_boot {
            state.reconcile_ceremony_vault().unwrap();
        } else {
            Request::new(state);
        }
        f.assert_intents_reconciled(&landed, &ambiguous, observed);
        clock.set(observed + 60 * 60 * 1_000);
        state.reconcile_ceremony_vault().unwrap();
        f.assert_intents_reconciled(&landed, &ambiguous, observed);
    }
}

#[test]
fn hourly_tick_reconciles_expired_intents_only_when_due() {
    let _slot = kdf();
    let f = Fixture::new();
    let (landed, ambiguous) = f.abandon_three_intents();
    for request in [&f.request, &landed, &ambiguous] {
        f.age_past_challenge_expiry(request);
    }
    let state = f.approver.state.as_ref().unwrap();
    state.settings.test_cloud_url(&f.cloud.url);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let start = tokio::time::Instant::now();
    let mut last_run = start;
    let hour = Duration::from_secs(60 * 60);
    let due = start + hour;

    runtime.block_on(
        state.reconcile_ceremony_vault_on_tick(&mut last_run, due - Duration::from_millis(1)),
    );
    assert_eq!(f.committed_at(&landed), None);
    assert!(f.row_exists(&f.request));

    let before = approval_now_ms();
    runtime.block_on(state.reconcile_ceremony_vault_on_tick(&mut last_run, due));
    let observed = f.committed_at(&landed).unwrap();
    assert!((before..=approval_now_ms()).contains(&observed));
    f.assert_intents_reconciled(&landed, &ambiguous, observed);
    assert_eq!(last_run, due);
}

#[test]
fn expired_intent_reconciliation_shares_one_page_with_ended_retention() {
    let _slot = kdf();
    let clock = Clock::new();
    let f = Fixture::new();
    let (landed, ambiguous) = f.abandon_three_intents();
    f.copy_intents(&f.request, 1..64, None);
    f.copy_intents(&f.request, 64..65, Some(1));
    f.copy_intents(&ambiguous, 65..129, None);
    assert_eq!(f.intent_count(), 131);
    let observed = approval_now_ms() + 16 * 60 * 1_000;
    clock.set(observed);
    let state = f.approver.state();
    state.settings.test_cloud_url(&f.cloud.url);

    state.reconcile_ceremony_vault().unwrap();
    assert_eq!(f.intent_count(), 131 - 64);
    assert_eq!(f.committed_at(&landed), None);
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .enrollment_intent([64; 32])
        .unwrap()
        .is_none());

    state.reconcile_ceremony_vault().unwrap();
    assert_eq!(f.intent_count(), 66);
    f.assert_intents_reconciled(&landed, &ambiguous, observed);
}

#[test]
fn an_expired_approval_is_refused_but_its_intent_survives_until_displaced() {
    let _slot = kdf();
    let clock = Clock::new();
    let f = Fixture::new();
    f.cloud.state.lock().unwrap().refuse_append = true;
    assert!(f.approve(&f.request).is_err());
    assert!(f.row_exists(&f.request));
    assert_eq!(f.committed_at(&f.request), None);
    clock.set(approval_now_ms() + 16 * 60 * 1_000);
    assert_eq!(f.approve(&f.request).unwrap_err().0, "enrollment_expired");
    assert!(f.row_exists(&f.request));
    assert!(f.responder_exists(&f.request));
    f.append(
        &f.signer,
        RecordBody::GcPlan {
            plan_digest: [9; 32],
            sweep_epoch: 1,
            ts: 2,
        },
    );
    assert_eq!(f.approve(&f.request).unwrap_err().0, "enrollment_expired");
    assert!(!f.row_exists(&f.request));
    assert!(!f.responder_exists(&f.request));
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), 1);
}

#[test]
fn unenroll_retires_an_approval_before_its_deadline() {
    let _slot = kdf();
    let f = Fixture::new();
    f.approve(&f.request).unwrap();
    assert!(f.responder_exists(&f.request));
    let state = f.approver.state();
    state
        .keystore
        .as_ref()
        .unwrap()
        .mark_cloud_purged()
        .unwrap();
    state
        .unenroll(&json!({"confirmPhrase": "delete my local engram enrollment"}))
        .unwrap();
    assert!(!f.row_exists(&f.request));
    assert!(!f.responder_exists(&f.request));
}

#[test]
fn undoing_an_unanswered_add_removes_only_that_computer_and_keeps_the_keys() {
    let _slot = kdf();
    let mut f = Fixture::new();
    f.approve(&f.request).unwrap();
    let keys = f.approver.state().enrollment().unwrap().bmks.clone();
    f.append(
        &f.other,
        RecordBody::GcPlan {
            plan_digest: [3; 32],
            sweep_epoch: 1,
            ts: 2,
        },
    );
    f.restart();
    // The removal of another computer that is still being sent goes first.
    let store = f.approver.state().store.as_ref().unwrap();
    let removal = engram_store::RevokeJournal {
        id: [1; 32],
        account_id: f.approver.state().enrollment().unwrap().account_id,
        target: [2; 16],
        attempts: vec![vec![3]],
        derivation_seed: None,
        decline_rotation: true,
        capacity_blocked: false,
        seal_format: None,
        recovery_key_id: None,
    };
    store.put_revoke_journal(&removal).unwrap();
    assert_eq!(f.undo(&f.request).unwrap_err().0, "busy");
    assert!(f.listed(&f.request));
    store.abandon_revoke(removal.id).unwrap();
    f.undo(&f.request).unwrap();
    assert!(!f.listed(&f.request));
    assert!(!f.row_exists(&f.request));
    assert!(!f.responder_exists(&f.request));
    let state = f.approver.state();
    assert_eq!(state.enrollment().unwrap().bmks, keys);
    {
        let cloud = f.cloud.state.lock().unwrap();
        let roster = control::verify_chain(&cloud.chain).unwrap();
        assert_eq!((roster.devices.len(), roster.key_epoch), (2, 0));
        // No computer may ask for a key change because of it.
        assert!(crate::degraded_rotation_blocker(&cloud.chain, &[]).is_none());
    }
    let sent = f.cloud.state.lock().unwrap().sent.len();
    f.undo(&f.request).unwrap();
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), sent);
}

#[test]
fn undoing_an_add_survives_lost_replies_and_a_list_that_moved_on() {
    let _slot = kdf();
    let mut f = Fixture::new();
    // The reply to the addition was lost, so this computer never saw it land.
    f.cloud.state.lock().unwrap().drop_append_and_readback = true;
    assert!(f.approve(&f.request).is_err());
    assert!(f.undo(&f.request).is_err());
    let moved_on = {
        let mut cloud = f.cloud.state.lock().unwrap();
        cloud.unreadable = false;
        control::sign_record(
            control::record_hash(cloud.chain.last().unwrap()),
            cloud.chain.len() as u64,
            &f.other,
            RecordBody::GcPlan {
                plan_digest: [4; 32],
                sweep_epoch: 1,
                ts: 2,
            },
        )
    };
    f.cloud.state.lock().unwrap().before_append = Some(moved_on);
    assert!(f.undo(&f.request).is_err());
    assert!(f.listed(&f.request));

    // Now the reply to the removal is lost as well.
    f.cloud.state.lock().unwrap().drop_append_and_readback = true;
    assert!(f.undo(&f.request).is_err());
    assert!(!f.listed(&f.request));
    f.cloud.state.lock().unwrap().unreadable = false;
    f.restart();
    let sent = f.cloud.state.lock().unwrap().sent.len();
    f.undo(&f.request).unwrap();
    assert_eq!(f.cloud.state.lock().unwrap().sent.len(), sent);
}

#[test]
fn undoing_an_add_waits_while_it_may_still_land_and_leaves_another_computers_entry_alone() {
    let _slot = kdf();
    let f = Fixture::new();
    f.cloud.state.lock().unwrap().refuse_append = true;
    assert!(f.approve(&f.request).is_err());
    assert_eq!(f.undo(&f.request).unwrap_err().0, "enrollment_unsettled");
    f.cloud.state.lock().unwrap().refuse_append = false;
    f.append(
        &f.other,
        RecordBody::RosterAdd {
            new_pubkey: f.request.key,
            device_pseudonym: engram_core::cloud::sync::device_pseudonym(&f.request.key),
            ts: 2,
        },
    );
    f.undo(&f.request).unwrap();
    assert!(f.listed(&f.request));
}
