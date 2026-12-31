use super::*;

fn discard_on_either_side_of_a_lapse(id: [u8; 16], discard_first: bool) {
    let _kdf = kdf();
    let _serial = serial();
    let (mut rig, second) = computers!(id);
    second.close();
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    rig.goes_on(0, 1);
    if discard_first {
        rig.door("session.discard", json!({}));
    }
    rig.lapse();
    if !discard_first {
        rig.door("session.discard", json!({}));
    }
    // A deletion is an upload, too, so it waits as long as uploads are paused.
    rig.pause(true);
    let sent = rig.requests(|| {
        for _ in 0..3 {
            rig.tick();
        }
    });
    assert!(sent.is_empty(), "{} requests", sent.len());
    rig.pause(false);
    for _ in 0..5 {
        rig.tick();
    }
    assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
    rig.close();
}

#[test]
fn discard_after_a_lapse_is_signed_real_worker() {
    discard_on_either_side_of_a_lapse(*b"discard-after!!!", false);
}

#[test]
fn discard_before_a_lapse_is_signed_real_worker() {
    discard_on_either_side_of_a_lapse(*b"discard-before!!", true);
}

#[test]
fn a_previously_unqueued_discard_is_signed_after_restart_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let (rig, second) = computers!(*b"discard-unqueued");
    second.close();
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    rig.goes_on(0, 1);
    rig.lapse();
    rig.store()
        .discard_session_stream(rig.id, "reserved:mc", false, false)
        .unwrap();
    while rig
        .store()
        .prune_session_discard_batch(rig.id, "reserved:mc")
        .unwrap()
    {}
    assert!(rig.held().is_none());

    let mut rig = rig.restart();
    for _ in 0..5 {
        rig.tick();
    }
    assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
    rig.close();
}

#[test]
fn a_pruned_unsent_discard_cannot_delete_unproved_cloud_history_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(rig) = Rig::new(*b"discard-old-gap!") else {
        return;
    };
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    rig.goes_on(0, 1);
    door_admit(&rig.state, rig.id, LEN as u64, &said(1, 2)).unwrap();
    rig.lapse();
    rig.store()
        .discard_session_stream(rig.id, "reserved:mc", false, false)
        .unwrap();
    while rig
        .store()
        .prune_session_discard_batch(rig.id, "reserved:mc")
        .unwrap()
    {}
    assert!(rig.held().is_none());

    let mut rig = rig.restart();
    rig.tick();
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::TakeoverVerify));
    let (code, reason) = rig
        .state
        .complete_takeover_verify(&rig.target, &rig.ks(), rig.id)
        .unwrap_err();
    assert_eq!(code, "takeover_verification_failed");
    assert!(reason.contains("indexed cloud prefix"), "{reason}");
    assert_eq!(rig.read_from_cloud(0)["bytes"], hex_bytes(&said(0, 1)));
    rig.close();
}
