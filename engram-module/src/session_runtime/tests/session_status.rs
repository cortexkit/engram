//! What a computer without a conversation's history says about where it lives.
//! The computers are called by their part: `rig` begins on the one that had the
//! conversation, and `switch` continues on another one of the account.
use super::container_removal::{Computer, Rig};
use super::scheduler::RecoveryClock;
use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
use engram_worker_harness::{proxy::ProxyFault, V2Credential};
use std::collections::BTreeMap;

pub(super) const SAID: &[u8] = b"said before the backup";

impl Rig {
    /// The computer uploads the conversation and then leaves it alone.
    pub(super) fn said(&self, from: usize, bytes: &[u8]) {
        session_fix_acquire(&self.state, &self.target, self.id);
        session_fix_pub(&self.state, self.id, engram_store::LeasePubOk::Ok);
        door_admit(&self.state, self.id, from as u64, bytes).unwrap();
        session_idle_settle(&self.state, &self.target, self.id);
    }

    pub(super) fn quiet(&self) {
        assert_eq!(self.idle_pass().unwrap(), IdleSessionRelease::Released);
    }

    /// What the program does in the cloud after a move or an archive.
    pub(super) fn give_away(&self) {
        use session::device_lease::moved;
        let ks = self.ks();
        let found = moved::read_with_moved(&self.target, ks.account_id, self.id)
            .unwrap()
            .unwrap();
        moved::give_away(
            &self.target,
            ks.account_id,
            ks.device_pseudonym,
            self.id,
            &found,
            "test",
            moved::ObservedRelease::CurrentTermOnly,
        )
        .unwrap();
    }

    pub(super) fn device(&self) -> [u8; 16] {
        self.ks().device_pseudonym
    }

    /// Append to the account's signed list, by this computer.
    fn sign(&self, body: RecordBody, roster: Vec<([u8; 32], [u8; 16])>) {
        let ks = self.ks();
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut client = self.worker.client_for_account(ks.account_id).unwrap();
        client
            .mint_worker_token(
                ks.account_id,
                &signer,
                ks.control_head,
                ks.account_generation,
            )
            .unwrap();
        let record = sign_record(ks.control_head, ks.control_seq + 1, &signer, body);
        let head = record_hash(&record);
        let devices: Vec<_> = roster.iter().map(|(_, device)| *device).collect();
        let reply = client
            .post_v2(
                ks.account_id,
                "roster",
                &json!({"operation":"control_head_cas","expected_head":ks.control_head,
                    "new_head":head,"seq":ks.control_seq + 1,"record":record_to_bytes(&record),
                    "devices":devices}),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        self.state
            .keystore
            .as_ref()
            .unwrap()
            .advance_control_root_with_roster(head, ks.control_seq + 1, roster)
            .unwrap();
        self.target.ensure_worker_token(&self.ks()).unwrap();
    }

    /// A new computer of the account, let in by this one.
    pub(super) fn join(&self, seed: u8) -> Computer {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let new_pubkey = key.verifying_key().to_bytes();
        let device_pseudonym = engram_core::cloud::sync::device_pseudonym(&new_pubkey);
        let mut roster = self.ks().roster_devices.clone();
        roster.push((new_pubkey, device_pseudonym));
        self.sign(
            RecordBody::RosterAdd {
                new_pubkey,
                device_pseudonym,
                ts: session_wall_now_ms(),
            },
            roster,
        );
        let mut keys = self.ks();
        keys.device_seed = key.to_bytes();
        keys.device_pseudonym = device_pseudonym;
        let (path, state) = ceremony_test_state();
        state
            .keystore
            .as_ref()
            .unwrap()
            .write_legacy_for_test(&keys);
        self.computer(path, state)
    }

    pub(super) fn remove_from_account(&self, device: [u8; 16]) {
        let mut roster = self.ks().roster_devices.clone();
        let at = roster.iter().position(|(_, id)| *id == device).unwrap();
        let (revoked_pubkey, _) = roster.remove(at);
        self.sign(
            RecordBody::RosterRevoke {
                revoked_pubkey,
                reason_class: 0,
                ts: session_wall_now_ms(),
            },
            roster,
        );
    }

    /// This computer is lost, and the person gets the account back on a new one
    /// with the recovery code. Continues there and returns the lost one.
    pub(super) fn recover(&mut self) -> Computer {
        let code = WORKER_FIXTURE_RECOVERY_CODE.with_borrow(Clone::clone);
        let (path, state) = ceremony_test_state();
        let reply = state
            .recover(
                &json!({"accountId":hex16(&self.ks().account_id),"recoveryCode":code,
                "workerUrl":self.worker.base_url(),"accountJwt":self.target.jwt.clone()}),
            )
            .unwrap();
        assert_eq!(reply["complete"], true, "{reply}");
        let mut lost = self.computer(path, state);
        self.switch(&mut lost);
        assert_ne!(
            self.device(),
            lost.state.enrollment().unwrap().device_pseudonym
        );
        lost
    }

    /// The module on this computer opened data from a backup of `author`.
    pub(super) fn restored_from(&self, author: [u8; 16]) {
        self.store().record_restored_author(["mc"], author).unwrap();
    }

    pub(super) fn status(&self) -> serde_json::Value {
        self.door("session.status", json!({}))
    }

    pub(super) fn answer(&self, place: &str, in_use: Option<bool>) -> serde_json::Value {
        let mut answer = json!({"sessionRef":hex16(&self.id),"place":place});
        if let Some(in_use) = in_use {
            answer["inUse"] = in_use.into();
        }
        answer
    }
}

pub(super) fn serial() -> impl Drop {
    SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The conversation moved to a second computer and back again. Then the first
/// one is lost, and a third one gets its data. Continues there.
pub(super) fn moved_there_and_back(id: [u8; 16]) -> Option<(Rig, Vec<Computer>)> {
    let mut rig = Rig::new(id)?;
    let first = rig.device();
    rig.said(0, SAID);
    rig.quiet();
    rig.give_away();
    let mut other = rig.join(0xb1);
    rig.switch(&mut other);
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    session_idle_settle(&rig.state, &rig.target, rig.id);
    rig.quiet();
    rig.give_away();
    rig.switch(&mut other);
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.quiet();
    let mut third = rig.join(0xc1);
    rig.switch(&mut third);
    rig.restored_from(first);
    Some((rig, vec![third, other]))
}

#[test]
fn after_the_loss_of_the_only_computer_every_conversation_is_free_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"status-recovered") else {
        return;
    };
    rig.said(0, SAID);
    rig.quiet();
    let lost = rig.recover();
    // Nobody told this computer whose data its modules will open.
    assert_eq!(rig.status(), rig.answer("free", Some(false)));
    lost.close();
    rig.close();
}

#[test]
fn a_restored_backup_frees_only_the_conversations_of_the_modules_in_it_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"status-replaced1") else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    rig.said(0, SAID);
    let old = rig.device();
    let mut new = rig.join(0xc1);
    rig.switch(&mut new);
    assert_eq!(rig.status(), rig.answer("another_computer", Some(true)));
    rig.restored_from(old);
    assert_eq!(rig.status(), rig.answer("free", Some(true)));
    // The old computer is gone, and its lease ends.
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    assert_eq!(rig.status(), rig.answer("free", Some(false)));
    let other_module = session_door::execute(
        &rig.state,
        "reserved:thalamus",
        "session.status",
        &json!({"sessionRef":hex16(&rig.id)}),
    )
    .unwrap();
    assert_eq!(other_module, rig.answer("another_computer", Some(false)));
    new.close();
    rig.close();
}

#[test]
fn a_conversation_that_came_back_before_the_loss_is_free_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some((rig, others)) = moved_there_and_back(*b"status-came-back") else {
        return;
    };
    assert_eq!(rig.status(), rig.answer("free", Some(false)));
    others.into_iter().for_each(Computer::close);
    rig.close();
}

/// The conversation moved, and the computer that was lost is the receiver.
#[test]
fn a_backup_of_the_receiver_frees_what_moved_there_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"status-receivers") else {
        return;
    };
    let first = rig.device();
    rig.said(0, SAID);
    rig.quiet();
    rig.give_away();
    let mut receiver = rig.join(0xb1);
    let mut third = rig.join(0xc1);

    // A backup of the first computer is from before the move.
    rig.switch(&mut third);
    rig.restored_from(first);
    assert_eq!(rig.status(), rig.answer("moved_away", None));
    rig.switch(&mut third);

    rig.switch(&mut receiver);
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    session_idle_settle(&rig.state, &rig.target, rig.id);
    rig.quiet();
    let second = rig.device();
    assert_eq!(rig.status(), rig.answer("this_computer", None));
    rig.switch(&mut receiver);

    rig.switch(&mut third);
    assert_eq!(rig.status(), rig.answer("another_computer", Some(false)));
    rig.restored_from(second);
    assert_eq!(rig.status(), rig.answer("free", Some(false)));
    third.close();
    receiver.close();
    rig.close();
}

/// A computer that hasn't heard of a new one must not take its silence for a
/// removal, and a question that fails has no answer.
#[test]
fn an_unknown_holder_is_looked_up_and_a_failed_question_is_not_an_answer_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"status-roster-ol") else {
        return;
    };
    let mut asking = rig.join(0xc1);
    let mut newest = rig.join(0xd1);
    rig.switch(&mut newest);
    rig.said(0, SAID);
    let holder = rig.device();
    rig.switch(&mut newest);
    rig.switch(&mut asking);
    assert!(!rig.ks().roster_devices.iter().any(|(_, id)| *id == holder));

    let unavailable = |rig: &Rig| assert_eq!(rig.status()["error"], "unavailable");
    // The list of computers can't be read.
    rig.proxy.set_fault(Some(Box::new(|request| {
        let read = request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "v3.container_read");
        (!read).then_some(ProxyFault::Status(503))
    })));
    unavailable(&rig);
    // The container can't be read.
    rig.proxy
        .set_fault(Some(Box::new(|_| Some(ProxyFault::Status(503)))));
    unavailable(&rig);
    rig.proxy.set_fault(None);
    assert_eq!(rig.status(), rig.answer("another_computer", Some(true)));

    // Once the account no longer lists the holder, nobody else goes on.
    rig.switch(&mut asking);
    rig.remove_from_account(holder);
    rig.switch(&mut asking);
    rig.state.keystore.as_ref().unwrap().forget_cached_keys();
    let kf = rig.state.keystore.as_ref().unwrap();
    crate::sync_chain(&rig.target, &rig.ks(), kf).unwrap();
    assert_eq!(rig.status()["place"], "free");
    newest.close();
    asking.close();
    rig.close();
}

/// Nothing about the question touches the container.
#[test]
fn asking_sends_only_reads_and_local_answers_send_nothing_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"status-only-read") else {
        return;
    };
    rig.said(0, SAID);
    let before = rig.container();
    let sent = rig.requests(|| {
        assert_eq!(rig.status(), rig.answer("this_computer", None));
    });
    assert!(sent.is_empty(), "{sent:?}");
    let mut other = rig.join(0xc1);
    rig.switch(&mut other);
    let sent = rig.requests(|| {
        rig.status();
    });
    let operations: Vec<_> = sent
        .iter()
        .filter_map(|request| request.json_body.as_ref()?["operation"].as_str())
        .collect();
    assert_eq!(operations, ["v3.container_read"]);
    assert_eq!(rig.container(), before);
    assert_eq!(rig.lease(), None);
    other.close();
    rig.close();
}

/// The recorded replies that other modules build against.
#[test]
fn session_status_contract_samples_real_worker() {
    struct Name(Option<&'static str>);
    impl Drop for Name {
        fn drop(&mut self) {
            enrollment::device_name::TEST_NAME.set(self.0);
        }
    }
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let _name = Name(enrollment::device_name::TEST_NAME.replace(Some("Studio")));
    let Some(mut rig) = Rig::new([1; 16]) else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    let kf = rig.state.keystore.as_ref().unwrap();
    enrollment::device_name::publish(&rig.target, kf, &rig.ks());
    let mut samples = BTreeMap::new();
    let mut record = |rig: &Rig, name: &'static str, when: &str| {
        let params = json!({"sessionRef":hex16(&rig.id)});
        let mut sample = json!({"when":when,"method":"session.status","params":params.clone()});
        match session_door::execute(&rig.state, "reserved:mc", "session.status", &params) {
            Ok(result) => sample["reply"] = json!({"result":result}),
            Err(error) => sample["error"] = session_door::error_body(error),
        }
        assert!(samples.insert(name, sample).is_none());
    };
    rig.said(0, SAID);
    record(&rig, "this_computer", "This computer has the conversation.");
    let first = rig.device();
    rig.id = [3; 16];
    rig.said(0, SAID);
    rig.quiet();
    rig.give_away();
    rig.id = [1; 16];

    let mut unnamed = rig.join(0xb1);
    rig.switch(&mut unnamed);
    record(
        &rig,
        "another_computer_in_use",
        "Another computer has it and works on it now.",
    );
    rig.id = [2; 16];
    record(
        &rig,
        "none",
        "Neither this computer nor the account knows the conversation.",
    );
    rig.said(0, SAID);
    rig.quiet();
    rig.switch(&mut unnamed);
    record(
        &rig,
        "another_computer_without_name",
        "Another computer has it. The account doesn't know the computer's name.",
    );

    let mut restored = rig.join(0xc1);
    rig.switch(&mut restored);
    rig.id = [1; 16];
    rig.restored_from(first);
    record(
        &rig,
        "free_in_use",
        "The caller's data was restored from the computer that has it, but that computer still works on it.",
    );
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    record(
        &rig,
        "free",
        "The caller's data was restored from the computer that had it. The conversation can go on here.",
    );
    rig.switch(&mut restored);
    rig.switch(&mut unnamed);
    record(
        &rig,
        "another_computer",
        "Another computer has it, but doesn't work on it now.",
    );
    rig.id = [3; 16];
    record(
        &rig,
        "moved_away",
        "The computer that had it moved it to another one.",
    );
    rig.id = [1; 16];

    // Neither a token nor a connection from before.
    rig.switch(&mut unnamed);
    let mut offline = rig.join(0xd1);
    rig.switch(&mut offline);
    rig.proxy
        .set_fault(Some(Box::new(|_| Some(ProxyFault::Status(503)))));
    record(
        &rig,
        "cloud_unreachable",
        "The cloud can't be reached. This is never an answer about the conversation; ask again later.",
    );
    rig.proxy.set_fault(None);

    let (path, state) = ceremony_test_state();
    let mut without = Computer {
        path,
        state,
        target: rig.target.clone(),
    };
    rig.switch(&mut without);
    record(
        &rig,
        "backup_off",
        "Cloud backup is off on this computer, and it has no history of the conversation.",
    );
    rig.switch(&mut without);

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("contract-samples/engram-session-status-v1/samples.json");
    let current = format!("{}\n", serde_json::to_string_pretty(&samples).unwrap());
    if std::env::var("ENGRAM_UPDATE_SAMPLES").as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, current).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(&path).unwrap(), current);
    }
    for computer in [without, offline, restored, unnamed] {
        computer.close();
    }
    rig.close();
}
