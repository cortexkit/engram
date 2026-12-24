//! A conversation is written on one computer. A module that opens restored data
//! may go on with a conversation only if nobody else has it.
use super::container_removal::{Computer, Rig};
use super::scheduler::RecoveryClock;
use super::session_status::{moved_there_and_back, serial, SAID};
use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;

const MORE: &[u8] = b" and more";

impl Rig {
    /// A module tries to write, and nothing in the cloud changes.
    fn assert_locked(&self) {
        let before = self.container();
        let sent = self.requests(|| {
            let admit = |from| door_admit(&self.state, self.id, from, MORE).unwrap_err();
            // No offset either, because a module would go on from it.
            for from in [0, SAID.len() as u64] {
                assert_eq!(admit(from)["error"], "container_handed_off");
            }
            self.tick();
        });
        for request in &sent {
            let operation = request
                .json_body
                .as_ref()
                .and_then(|body| body["operation"].as_str())
                .unwrap_or_default();
            assert!(
                !["v3.container_take", "v3.container_bind"].contains(&operation),
                "{operation}"
            );
        }
        assert_eq!(self.container(), before);
        assert_eq!(self.lease(), None);
        self.assert_healthy();
    }

    /// The history arrives from the cloud, because a module wants to write.
    fn arrives(&self) {
        // A module that knows more than this computer's records gets the offset
        // back, and the history arrives when it tries to write from there.
        for _ in 0..5 {
            let refused = door_admit(&self.state, self.id, 0, MORE).unwrap_err();
            if refused == json!({"error":"offset_mismatch","expectedOffset":SAID.len()}) {
                break;
            }
            assert_eq!(refused["error"], "lease_acquiring", "{refused}");
            self.tick();
        }
    }

    /// The conversation goes on here after what the account has of it.
    fn assert_goes_on(&self) {
        self.arrives();
        self.admit(SAID.len(), MORE);
        session_fix_pub(&self.state, self.id, engram_store::LeasePubOk::Ok);
        session_idle_settle(&self.state, &self.target, self.id);
        assert_eq!(
            self.door("session.offsets", json!({})),
            json!({"durableOffset":SAID.len() + MORE.len(),
                "cloudOffset":SAID.len() + MORE.len(),"cloudBackup":true})
        );
        assert_eq!(self.container().unwrap().holder_device.0, self.device());
        assert_eq!(self.status(), self.answer("this_computer", None));
        self.assert_healthy();
    }
}

/// The hole that this closes: the receiver never wrote, so the cloud still names
/// the old computer, and the new one was set up from its older backup.
#[test]
fn a_conversation_that_moved_before_the_loss_stays_where_it_is_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    for idle in [false, true] {
        let Some(mut rig) = Rig::new(*b"onehome-moved-aw") else {
            return;
        };
        rig.said(0, SAID);
        if idle {
            rig.quiet();
        }
        rig.give_away();
        let first = rig.device();
        let mut new = rig.join(0xc1);
        rig.switch(&mut new);
        rig.restored_from(first);
        assert_eq!(rig.status(), rig.answer("moved_away", None));
        rig.assert_locked();
        new.close();
        rig.close();
    }
}

#[test]
fn a_conversation_of_a_computer_in_use_is_locked_until_a_person_takes_it_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-in-use-1") else {
        return;
    };
    rig.said(0, SAID);
    // Released and free to take, as after every half hour of silence.
    rig.quiet();
    let mut other = rig.join(0xc1);
    rig.switch(&mut other);
    assert_eq!(rig.status(), rig.answer("another_computer", Some(false)));
    rig.assert_locked();

    let take = json!({"sessionRef":hex16(&rig.id),"confirm":true});
    let mut unknown = take.clone();
    unknown["sessionRef"] = hex16(&[0xfe; 16]).into();
    assert_eq!(
        rig.state.session_force_take(&unknown).unwrap_err().0,
        "not_found"
    );
    assert_eq!(rig.state.session_force_take(&take).unwrap()["force"], true);
    rig.assert_goes_on();
    other.close();
    rig.close();
}

#[test]
fn after_the_loss_of_the_only_computer_conversations_go_on_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-recovere") else {
        return;
    };
    rig.said(0, SAID);
    rig.quiet();
    let lost = rig.recover();
    rig.assert_goes_on();
    lost.close();
    rig.close();
}

/// The first computer is lost, then the one that took its place. Nobody touched
/// the conversation in between, so the cloud still names the first one.
#[test]
fn after_a_second_loss_quiet_conversations_go_on_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-two-loss") else {
        return;
    };
    let first = rig.device();
    rig.said(0, SAID);
    rig.quiet();
    let lost = rig.recover();
    rig.restored_from(first);
    let second = rig.device();
    let lost_too = rig.recover();
    rig.restored_from(second);
    assert_eq!(rig.container().unwrap().holder_device.0, first);
    assert_eq!(rig.status(), rig.answer("free", Some(false)));
    rig.assert_goes_on();
    lost.close();
    lost_too.close();
    rig.close();
}

/// Two computers are lost, and only the backup of one is restored. If the other
/// one shows up again, its conversations are its own.
#[test]
fn a_computer_lost_with_the_others_keeps_its_conversations_once_it_is_seen_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-both-los") else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    let first = rig.device();
    let mut other = rig.join(0xb1);
    rig.switch(&mut other);
    let (goes_on, stays, seen) = (rig.id, *b"onehome-both-two", *b"onehome-both-new");
    for id in [stays, goes_on] {
        rig.id = id;
        rig.said(0, SAID);
        rig.quiet();
    }
    let second = rig.device();
    rig.switch(&mut other);

    let lost = rig.recover();
    rig.restored_from(first);
    assert_eq!(rig.container().unwrap().holder_device.0, second);
    assert_eq!(rig.status(), rig.answer("free", Some(false)));
    rig.assert_goes_on();
    rig.id = stays;
    assert_eq!(rig.status(), rig.answer("free", Some(false)));

    // It works on another conversation, and leaves this one alone.
    let awake = started + 2 * 60 * 60 * 1000;
    cloud::SESSION_TEST_NOW_MS.set(Some(awake));
    let this_process = session::device_lease::instance_id();
    session::device_lease::TEST_INSTANCE_ID.set(Some([0xb1; 16]));
    rig.switch(&mut other);
    rig.id = seen;
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    rig.id = stays;
    rig.switch(&mut other);
    session::device_lease::TEST_INSTANCE_ID.set(Some(this_process));
    cloud::SESSION_TEST_NOW_MS.set(Some(awake + LEASE_TTL_MS + 1_000));
    assert_eq!(rig.status(), rig.answer("another_computer", Some(false)));
    rig.assert_locked();
    lost.close();
    other.close();
    rig.close();
}

/// A chat that is new here, or that has a history here, gets the offset as ever,
/// and the second one without a question to the cloud.
#[test]
fn a_wrong_offset_is_named_unless_the_conversation_lives_elsewhere_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-offsets1") else {
        return;
    };
    let wrong = |rig: &Rig| door_admit(&rig.state, rig.id, 99, MORE).unwrap_err();
    let mismatch = |end: usize| json!({"error":"offset_mismatch","expectedOffset":end});
    assert_eq!(wrong(&rig), mismatch(0));
    assert_eq!(rig.container(), None);
    rig.said(0, SAID);
    rig.quiet();
    let sent = rig.requests(|| assert_eq!(wrong(&rig), mismatch(SAID.len())));
    assert!(sent.is_empty(), "{sent:?}");
    // What the account has can't be read, so there is no offset to name.
    rig.id = *b"onehome-offsets2";
    rig.proxy.set_fault(Some(Box::new(|_| {
        Some(engram_worker_harness::proxy::ProxyFault::Status(503))
    })));
    let refused = wrong(&rig);
    assert!(
        ["unavailable", "lease_unavailable"].contains(&refused["error"].as_str().unwrap()),
        "{refused}"
    );
    rig.proxy.set_fault(None);
    rig.close();
}

#[test]
fn a_replaced_computer_gives_its_conversations_to_the_restored_modules_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-replaced") else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    rig.said(0, SAID);
    let old = rig.device();
    let mut new = rig.join(0xc1);
    rig.switch(&mut new);
    rig.restored_from(old);
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    // A module whose data didn't come from there has no claim to it.
    let other_module = session_door::execute(
        &rig.state,
        "reserved:thalamus",
        "session.admit",
        &json!({"sessionRef":hex16(&rig.id),"fromOffset":0,"bytes":"00"}),
    );
    assert_eq!(other_module.unwrap_err()["error"], "container_handed_off");
    rig.assert_goes_on();
    new.close();
    rig.close();
}

#[test]
fn a_conversation_that_came_back_before_the_loss_goes_on_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some((rig, others)) = moved_there_and_back(*b"onehome-cameback") else {
        return;
    };
    rig.assert_goes_on();
    others.into_iter().for_each(Computer::close);
    rig.close();
}

#[test]
fn a_backup_of_the_receiver_lets_a_moved_conversation_go_on_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-receiver") else {
        return;
    };
    let first = rig.device();
    rig.said(0, SAID);
    rig.quiet();
    rig.give_away();
    let mut receiver = rig.join(0xb1);
    let mut third = rig.join(0xc1);

    // The receiver has accepted the move. So it may write, although the cloud
    // says that the conversation was moved and still names the first computer.
    rig.switch(&mut receiver);
    rusqlite::Connection::open(rig.path.join("store.db"))
        .unwrap()
        .execute_batch(&format!(
            "INSERT INTO session_cuts(cut_id,data) VALUES(zeroblob(16),x'');
             INSERT INTO session_accepted_hub_imports(session_ref,cut_id)
             VALUES(x'{}',zeroblob(16));",
            hex16(&rig.id)
        ))
        .unwrap();
    rig.arrives();
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.quiet();
    let second = rig.device();
    assert_eq!(rig.container().unwrap().holder_device.0, second);
    rig.switch(&mut receiver);

    rig.switch(&mut third);
    rig.restored_from(first);
    rig.assert_locked();
    rig.restored_from(second);
    rig.assert_goes_on();
    third.close();
    receiver.close();
    rig.close();
}

/// The same computer with a new place in the account, after it lost its keys.
/// Its old place is still listed and still has the container.
#[test]
fn a_computer_with_the_history_is_never_locked_out_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-same-com") else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    rig.said(0, SAID);
    let old = rig.device();
    let store = rig.snapshot();
    let replaced = rig.join(0xc1);
    let keys = replaced.state.enrollment().unwrap();
    let (path, state) = {
        let path = ceremony_test_dir();
        std::fs::copy(&store, path.join("store.db")).unwrap();
        ceremony_test_state_at(path)
    };
    state
        .keystore
        .as_ref()
        .unwrap()
        .write_legacy_for_test(&keys);
    state
        .store
        .as_ref()
        .unwrap()
        .clear_for_replacement(None, false)
        .unwrap();
    let mut same = rig.computer(path, state);
    rig.switch(&mut same);
    assert_ne!(rig.device(), old);
    assert_eq!(rig.container().unwrap().holder_device.0, old);
    assert_eq!(rig.status(), rig.answer("this_computer", None));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    rig.assert_goes_on();
    same.close();
    replaced.close();
    rig.close();
}

/// Between the look and the take, another computer takes the conversation and
/// lets it go again.
#[test]
fn a_take_names_the_container_that_was_found_free_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"onehome-taken-in") else {
        return;
    };
    let old = rig.device();
    rig.said(0, SAID);
    rig.quiet();
    let quicker = rig.join(0xb1);
    let mut restored = rig.join(0xc1);
    let session = rig.id;
    let direct = cloud::CloudTarget::new(rig.worker.base_url(), rig.target.jwt.clone(), None);
    let ks = quicker.state.enrollment().unwrap();
    // The first computer has let in another one since.
    crate::sync_chain(
        &quicker.target,
        &ks,
        quicker.state.keystore.as_ref().unwrap(),
    )
    .unwrap();
    let ks = quicker.state.enrollment().unwrap();
    direct.ensure_worker_token(&ks).unwrap();
    let taker = ks.device_pseudonym;
    let mut take = Some(move || {
        use session::lease_driver::{CloudLeaseTransport, LeaseTransport};
        let mut transport = CloudLeaseTransport {
            target: direct,
            account_id: ks.account_id,
            session_ref: session,
            holder: ks.device_pseudonym,
        };
        let term = transport.acquire(session, [2; 16], false).unwrap().term;
        transport.release(session, term).unwrap();
    });
    rig.proxy.set_fault(Some(Box::new(move |request| {
        if request.json_body.as_ref()?["operation"] == "v3.container_take" {
            if let Some(take) = take.take() {
                take();
            }
        }
        None
    })));
    rig.switch(&mut restored);
    rig.restored_from(old);
    assert_eq!(rig.status()["place"], "free");
    assert_eq!(
        door_admit(&rig.state, rig.id, 0, MORE).unwrap_err()["error"],
        "lease_held_elsewhere"
    );
    assert_eq!(rig.container().unwrap().holder_device.0, taker);
    for _ in 0..3 {
        rig.tick();
        assert_eq!(rig.container().unwrap().holder_device.0, taker);
    }
    assert_eq!(
        door_admit(&rig.state, rig.id, 0, MORE).unwrap_err()["error"],
        "container_handed_off"
    );
    assert_eq!(rig.container().unwrap().holder_device.0, taker);
    quicker.close();
    restored.close();
    rig.close();
}
