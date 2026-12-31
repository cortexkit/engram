//! A conversation is deleted on one computer while another one has its lease,
//! so the cloud can hear of it only after the next takeover.
use super::*;

fn ready(rig: &Rig) {
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
}

#[test]
fn discard_of_unsent_records_is_signed_after_restart_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let (rig, second) = computers!(*b"discard-unsent!!");
    second.close();
    ready(&rig);
    rig.admit(0, &said(0, 1));
    rig.settle();
    door_admit(&rig.state, rig.id, LEN as u64, &said(1, 2)).unwrap();
    assert_eq!(rig.door("session.discard", json!({}))["floor"], 2 * LEN);
    assert!(rig.deletion_queued());

    let mut rig = rig.restart();
    let before = rig.store().test_sql_total_changes().unwrap();
    let requests = rig.requests(|| {
        rig.tick();
        rig.ticks_until(|| rig.lease() == Some(engram_store::LeaseState::Active));
        session_door::execute(
            &rig.state,
            "reserved:peer",
            "session.admit",
            &json!({"sessionRef":hex16(&rig.id),"fromOffset":0,"bytes":"6869"}),
        )
        .unwrap();
        rig.ticks_until(|| rig.signed_floor() == 2);
    });
    let written = rig.store().test_sql_total_changes().unwrap() - before;
    println!(
        "unsent discard after restart: {} cloud requests, {written} local rows written",
        requests.len()
    );
    assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
    rig.close();
}

impl Rig {
    /// Second has the lease, and First deletes the conversation.
    fn deleted_while_held(&mut self, second: &mut Computer) {
        self.on_both(second);
        self.switch(second);
        self.bound();
        self.switch(second);
        assert_eq!(
            self.door("session.discard", json!({})),
            json!({"floor":OLD * LEN})
        );
        assert_eq!(self.floor(), OLD);
        assert!(self.deletion_queued());
        assert_eq!(self.signed_floor(), 0);
    }

    fn deletion_queued(&self) -> bool {
        self.store()
            .session_cloud_discard_target(self.id, "reserved:mc")
            .unwrap()
            .is_some()
    }
}

/// The other computer has only the end of the conversation by now, because the
/// cloud has the rest.
#[test]
fn messages_from_elsewhere_keep_a_conversation_that_was_deleted_here_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"deleted-but-used");
    rig.deleted_while_held(&mut second);
    rig.switch(&mut second);
    let mut end = OLD + 2;
    rig.goes_on(OLD, end);
    assert_eq!(rig.held(), Some((end as u64, end as u64)));
    rig.released();

    rig.switch(&mut second);
    rig.bound();
    assert!(!rig.deletion_queued());
    assert_eq!(rig.floor(), 0);
    rig.assert_whole(end);
    rig.goes_on(end, end + 1);
    end += 1;
    assert_eq!((rig.floor(), rig.signed_floor()), (0, 0));
    rig.assert_whole(end);
    // This also reads it on a computer that has only the cloud.
    rig.assert_stays_whole(&mut second, end);
    second.close();
    rig.close();
}

#[test]
fn a_deletion_goes_through_if_nobody_went_on_elsewhere_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"deleted-and-done");
    rig.deleted_while_held(&mut second);
    rig.switch(&mut second);
    rig.released();

    rig.switch(&mut second);
    rig.bound();
    assert!(rig.deletion_queued());
    rig.settle();
    assert_eq!((rig.floor(), rig.signed_floor()), (OLD, OLD));
    assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
    second.close();
    rig.close();
}

/// What is written here after the deletion doesn't take it back, and neither
/// does what another computer writes once the cloud has confirmed it.
#[test]
fn a_deletion_goes_through_before_newer_messages_from_here_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"deleted-then-new");
    rig.deleted_while_held(&mut second);
    rig.switch(&mut second);
    rig.released();

    rig.switch(&mut second);
    rig.goes_on(OLD, OLD + 1);
    assert_eq!((rig.floor(), rig.signed_floor()), (OLD, OLD));
    rig.released();

    // Second still has every record, but without proof of loss the signed
    // deletion stands. The earlier records are held apart, not lost.
    rig.switch(&mut second);
    rig.goes_on(OLD + 1, OLD + 2);
    assert_eq!((rig.floor(), rig.signed_floor()), (OLD, OLD));
    assert_eq!(
        rig.door("session.read", json!({"fromOffset":0,"limit":LEN}))["error"],
        "below_floor"
    );
    assert_eq!(prefix_proof::held_aside(&rig), OLD);
    rig.released();
    rig.switch(&mut second);
    rig.goes_on(OLD + 2, OLD + 3);
    assert_eq!((rig.floor(), rig.signed_floor()), (OLD, OLD));
    assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
    second.close();
    rig.close();
}
