//! A conversation is deleted on one computer while another one has its lease,
//! so the cloud can hear of it only after the next takeover.
use super::*;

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

    // Second still has every record, so the cloud gets a whole copy again.
    rig.switch(&mut second);
    rig.goes_on(OLD + 1, OLD + 2);
    rig.assert_whole(OLD + 2);
    assert_eq!(rig.signed_floor(), 0);
    rig.released();
    rig.switch(&mut second);
    rig.goes_on(OLD + 2, OLD + 3);
    assert_eq!((rig.floor(), rig.signed_floor()), (OLD, 0));
    second.close();
    rig.close();
}
