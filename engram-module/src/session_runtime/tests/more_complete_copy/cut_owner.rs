use super::*;
use crate::hub_cut_jobs::cut_owner_test::{
    finish_handoff, hand_off_cloud, rewind, snapshot, wait_for, waiting, Daemon, AGENT,
};
use engram_core::cut::CutItem;
use sha2::{Digest, Sha256};

#[test]
fn returned_owner_compares_and_recovers_the_newer_cloud_history_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let Some(mut rig) = Rig::new(*b"cut-owner-return") else {
        return;
    };
    let mut second = rig.second_computer();
    rig.on_both(&mut second);
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    let cut = [0x62; 16];
    let item = CutItem {
        session_ref: rig.id,
        stream: "reserved:mc".into(),
        end_offset: (OLD * LEN) as u64,
        digest: Sha256::digest(said(0, OLD)).into(),
    };
    hand_off_cloud(&mut rig.state, cut, &[item], (AGENT, 1));
    assert!(rig
        .store()
        .session_confirmed_state(rig.id)
        .unwrap()
        .is_some());
    assert_eq!(
        rig.store().session_cut_fence(rig.id).unwrap(),
        Some((cut, true))
    );
    assert_eq!(rig.store().pending_hub_handoffs().unwrap().len(), 1);
    snapshot(&rig.path);
    finish_handoff(&rig.state);
    assert!(rig.container().unwrap().released);

    rig.switch(&mut second);
    rig.goes_on(OLD, OLD + 2);
    rig.released();
    rig.switch(&mut second);
    let mut rig = rig.restart_with(rewind);
    rig.state.connection_file_path = rig.path.join("run/connection.json");
    let daemon = Daemon::start(&rig.state.connection_file_path);
    rig.asks_to_write();
    let mut reply = waiting();
    reply["result"]["epoch"] = json!(2);
    daemon.answer(AGENT, Some(reply));
    wait_for(|| {
        rig.store()
            .session_cut_fence(rig.id)
            .unwrap()
            .is_none()
            .then_some(())
    });

    assert!(rig
        .store()
        .session_confirmed_state(rig.id)
        .unwrap()
        .is_none());
    assert!(rig.lease().is_none());
    assert_eq!(
        crate::cut_ops::execute(
            &rig.state,
            "reserved:entorhinal",
            "cut.status",
            &json!({"cutId":hex16(&cut)})
        )
        .unwrap()["handoff"]["state"],
        "released"
    );
    // At the old end, the participant cannot append over the other computer's
    // newer messages. The next bind must verify and recover them first.
    rig.asks_to_write();
    rig.bound();
    rig.assert_whole(OLD + 2);
    rig.goes_on(OLD + 2, OLD + 3);
    rig.assert_whole(OLD + 3);
    second.close();
    rig.close();
}
