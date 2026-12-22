use super::*;
use crate::session_offsets_watch::Binding;
use std::sync::Arc;
use subc_protocol::{Frame, FrameType};
use tokio::sync::mpsc;

fn request(id: [u8; 16], corr: u64) -> Frame {
    Frame::build(FrameType::Request,
        subc_protocol::Flags(crate::control_flags().0 | subc_protocol::FLAG_SUBSCRIPTION),
        10, 2, corr,
        serde_json::to_vec(&json!({"method":OFFSETS_WATCH,"params":{
            "sessionRef":crate::hex16(&id),"stream":"reserved:other"
        }})).unwrap()).unwrap()
}

fn bind(state: &EngramState, principal: Option<Principal>, scoped: bool) {
    state.management_routes.lock().unwrap().insert(10, Binding { epoch: 2, principal, scoped, operator_app: None, paired_desktop: false, paired_peer_name: None, local_module: false, join_computer: None });
}

async fn next(rx: &mut mpsc::Receiver<Frame>) -> Frame {
    tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
        .await.expect("offsets watch did not wake").unwrap()
}

async fn pair(rx: &mut mpsc::Receiver<Frame>) -> Value {
    let frame = next(rx).await;
    assert_eq!(frame.header.ty, FrameType::StreamData, "{}", String::from_utf8_lossy(&frame.body));
    assert_eq!((frame.header.channel, frame.header.epoch, frame.header.corr), (10, 2, 99));
    serde_json::from_slice(&frame.body).unwrap()
}

async fn open(state: &Arc<EngramState>, id: [u8; 16]) -> (mpsc::Sender<Frame>, mpsc::Receiver<Frame>) {
    bind(state, Some(Principal::Reserved { module_id: "mc".into() }), false);
    let (tx, rx) = mpsc::channel(1);
    crate::handle_frame(request(id, 99), &tx, state).await.unwrap();
    (tx, rx)
}

async fn cancel(state: &Arc<EngramState>, tx: &mpsc::Sender<Frame>, rx: &mut mpsc::Receiver<Frame>) {
    let frame = Frame::build(FrameType::Cancel, crate::control_flags(), 10, 2, 99, vec![]).unwrap();
    crate::handle_frame(frame, tx, state).await.unwrap();
    assert_eq!(next(rx).await.header.ty, FrameType::StreamEnd);
}

#[test]
fn offsets_watch_is_a_declared_management_query_not_a_door_method() {
    let manifest = crate::manifest(crate::DEFAULT_MODULE_ID);
    assert!(manifest.is_watch_operation(OFFSETS_WATCH));
    assert!(crate::MANAGEMENT_OPS.contains(&OFFSETS_WATCH));
    assert!(!METHODS.contains(&OFFSETS_WATCH));
}

#[tokio::test]
async fn offsets_watch_opens_unknown_snapshot_then_pushes_admit_and_confirmed_upload() {
    let (_dir, state) = fixture();
    let state = Arc::new(state);
    let id = [81; 16];
    let (tx, mut rx) = open(&state, id).await;
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":0,"cloudOffset":0,"cloudBackup":true}));
    active(&state, id);
    admit(&state, id, "reserved:other", 0, b"secret");
    admit(&state, id, "reserved:mc", 0, b"abc");
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":true}));
    let store = state.store.as_ref().unwrap();
    let mut journal = crate::read_fold_journal(store, id).unwrap();
    journal.confirmed_last_seq = 2;
    store.complete_session_cas_v3(id, b"confirmed upload", [1;16], 1, &[[2;16]],
        &serde_json::to_vec(&journal).unwrap()).unwrap();
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":3,"cloudOffset":3,"cloudBackup":true}));
    cancel(&state, &tx, &mut rx).await;
}

#[tokio::test]
async fn offsets_watch_coalesces_a_burst_and_suppresses_unchanged_pairs() {
    let (_dir, state) = fixture();
    let state = Arc::new(state);
    let id = [82; 16];
    active(&state, id);
    let (tx, mut rx) = open(&state, id).await;
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":0,"cloudOffset":0,"cloudBackup":true}));
    for offset in 0..100 {
        admit(&state, id, "reserved:mc", offset, b"x");
    }
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":100,"cloudOffset":0,"cloudBackup":true}));
    crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 0).unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await.is_err());
    cancel(&state, &tx, &mut rx).await;
}

#[tokio::test]
async fn offsets_watch_move_release_ends_but_idle_release_does_not() {
    for idle in [true, false] {
        let (_dir, state) = fixture();
        let state = Arc::new(state);
        let id = [83; 16];
        active(&state, id);
        let (tx, mut rx) = open(&state, id).await;
        pair(&mut rx).await;
        let store = state.store.as_ref().unwrap();
        let previous = store.get_lease_state(id).unwrap().unwrap();
        if idle {
            let mut journal = crate::read_fold_journal(store, id).unwrap();
            journal.idle_release_term = previous.classification_term;
            crate::write_fold_journal(store, id, &journal).unwrap();
        }
        let mut row = previous.clone();
        row.state = LeaseState::Inactive;
        assert!(store.compare_lease_state(&previous, &row).unwrap());
        if idle {
            assert!(tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await.is_err());
            cancel(&state, &tx, &mut rx).await;
        } else {
            let frame = next(&mut rx).await;
            assert_eq!(frame.header.ty, FrameType::Error);
            let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(error.code, "container_handed_off");
        }
    }
}

#[tokio::test]
async fn offsets_watch_survives_rebind_after_reading_the_old_lease() {
    let (dir, state) = fixture();
    let state = Arc::new(state);
    let id = [79; 16];
    active(&state, id);
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(id).unwrap().unwrap();
    let mut journal = crate::read_fold_journal(store, id).unwrap();
    journal.idle_release_term = row.classification_term;
    crate::write_fold_journal(store, id, &journal).unwrap();
    row.state = LeaseState::Inactive;
    store.put_lease_state(&row).unwrap();
    journal.idle_release_term = None;
    let rebound_journal = serde_json::to_vec(&journal).unwrap();
    let path = dir.0.join("store.db");
    *crate::session_offsets_watch::AFTER_LEASE_READ.lock().unwrap() = Some((id, Box::new(move || {
        // Complete the same writes as a successful rebind on a second connection.
        let db = rusqlite::Connection::open(path).unwrap();
        assert_eq!(db.execute("UPDATE lease_state SET state='active' WHERE session_ref=?1", [id]).unwrap(), 1);
        assert_eq!(db.execute("UPDATE writer_fold_state SET fold_recovery_journal=?2 WHERE session_ref=?1", rusqlite::params![id, rebound_journal]).unwrap(), 1);
    })));
    let (tx, mut rx) = open(&state, id).await;
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":0,"cloudOffset":0,"cloudBackup":true}));
    assert!(crate::session_offsets_watch::AFTER_LEASE_READ.lock().unwrap().is_none());
    admit(&state, id, "reserved:mc", 0, b"wake");
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":4,"cloudOffset":0,"cloudBackup":true}));
    cancel(&state, &tx, &mut rx).await;
}

#[tokio::test]
async fn offsets_watch_handoff_ends_with_the_documented_stop_code() {
    let (_dir, state) = fixture();
    let state = Arc::new(state);
    let id = [87;16];
    active(&state, id);
    admit(&state, id, "reserved:mc", 0, b"abc");
    let (_tx, mut rx) = open(&state, id).await;
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":true}));
    assert_eq!(state.offsets_watches.open_by_caller(), [("reserved:mc".into(), 1)].into());
    assert_eq!(state.health_report().2["sessionDoor"]["openOffsetsWatches"], json!({"reserved:mc": 1}));
    let store = state.store.as_ref().unwrap();
    store.seal_session_cut([9;16], &[engram_core::cut::CutItem {
        session_ref:id, stream:"reserved:mc".into(), end_offset:3, digest:sha256(b"abc"),
    }], [10;16]).unwrap();
    store.resolve_session_cut([9;16], engram_store::CutState::Published, None).unwrap();
    store.start_cut_handoff([9;16]).unwrap();
    let frame = next(&mut rx).await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "container_handed_off");
    assert!(state.offsets_watches.open_by_caller().is_empty());
    assert_eq!(state.session_door_metrics.snapshot()["reserved:mc"][OFFSETS_WATCH]["total"],
        json!({"count": 1, "refusals": {"container_handed_off": 1}}));
    assert_eq!(STREAM_REFUSALS.iter().find(|row| row.code == error.code
        && row.methods.contains(&OFFSETS_WATCH)).unwrap().next, RefusalNext::Stop);
}

#[tokio::test]
async fn offsets_watch_handoff_then_clear_keeps_durable_offset_and_stays_open() {
    let (_dir, state) = fixture();
    let state = Arc::new(state);
    let id = [88; 16];
    active(&state, id);
    admit(&state, id, "reserved:mc", 0, b"abc");
    crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 1).unwrap();
    let (tx, mut rx) = open(&state, id).await;
    assert_eq!(
        pair(&mut rx).await,
        json!({"durableOffset":3,"cloudOffset":3,"cloudBackup":true})
    );
    let store = state.store.as_ref().unwrap();
    store
        .seal_session_cut(
            [9; 16],
            &[engram_core::cut::CutItem {
                session_ref: id,
                stream: "reserved:mc".into(),
                end_offset: 3,
                digest: sha256(b"abc"),
            }],
            [10; 16],
        )
        .unwrap();
    store
        .resolve_session_cut([9; 16], engram_store::CutState::Published, None)
        .unwrap();
    // This single-threaded runtime cannot poll the watch between the two
    // synchronous commits, so the watch observes the cleared cloud pair next.
    store.start_cut_handoff([9; 16]).unwrap();
    store.wipe_backup_plane().unwrap();
    assert_eq!(
        pair(&mut rx).await,
        json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":true})
    );
    assert!(store.session_cuts().unwrap().is_empty());
    assert_eq!(store.session_cut_fence(id).unwrap(), None);
    assert!(store.get_lease_state(id).unwrap().is_none());
    assert_eq!(store.writer_fold_recovery_journal(id).unwrap(), None);
    assert_eq!(store.session_stream_offsets(id).unwrap()["reserved:mc"], 3);
    assert_eq!(store.session_wal_watermark(id).unwrap(), 1);
    assert!(store.read_held_session_wal(id, 1).unwrap().is_some());
    assert_eq!(
        store
            .session_stream_digest(id, "reserved:mc", 3)
            .unwrap()
            .unwrap()
            .digest,
        sha256(b"abc")
    );

    // A repeated clear leaves the pair unchanged, so the open watch suppresses
    // a duplicate frame.
    store.wipe_backup_plane().unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
            .await
            .is_err()
    );

    active(&state, id);
    admit(&state, id, "reserved:mc", 3, b"d");
    assert_eq!(store.session_wal_watermark(id).unwrap(), 2);
    assert!(store.read_held_session_wal(id, 2).unwrap().is_some());
    assert_eq!(store.session_stream_offsets(id).unwrap()["reserved:mc"], 4);
    assert_eq!(
        store
            .session_stream_digest(id, "reserved:mc", 4)
            .unwrap()
            .unwrap()
            .digest,
        sha256(b"abcd")
    );
    assert_eq!(
        pair(&mut rx).await,
        json!({"durableOffset":4,"cloudOffset":0,"cloudBackup":true})
    );
    cancel(&state, &tx, &mut rx).await;
}


#[tokio::test]
async fn offsets_watch_clears_keep_durable_offset_reset_cloud_and_stay_open() {
    for cleanup in ["wipe", "unenroll", "journaled_wipe", "adopted_wipe"] {
        let (_dir, state) = fixture();
        let state = Arc::new(state);
        let id = [84; 16];
        active(&state, id);
        admit(&state, id, "reserved:mc", 0, b"abc");
        crate::confirm_session_coverage(state.store.as_ref().unwrap(), id, 1).unwrap();
        let (tx, mut rx) = open(&state, id).await;
        assert_eq!(
            pair(&mut rx).await,
            json!({"durableOffset":3,"cloudOffset":3,"cloudBackup":true})
        );
        let store = state.store.as_ref().unwrap();
        match cleanup {
            "unenroll" => store.clear_for_unenroll().unwrap(),
            "wipe" => store.wipe_backup_plane().unwrap(),
            "journaled_wipe" => {
                store
                    .prepare_backup_wipe([1; 16], b"local act", false)
                    .unwrap();
                store
                    .advance_backup_wipe(&store.backup_wipe_journal().unwrap().unwrap(), None)
                    .unwrap();
                store
                    .advance_backup_wipe(&store.backup_wipe_journal().unwrap().unwrap(), None)
                    .unwrap();
            }
            "adopted_wipe" => {
                let wiped: Vec<_> = store
                    .session_cloud_records()
                    .unwrap()
                    .into_iter()
                    .map(|record| engram_store::WipedSession {
                        record,
                        held_here: true,
                    })
                    .collect();
                assert!(store
                    .adopt_backup_wipe([1; 16], b"foreign act", "{}", true, &wiped)
                    .unwrap());
            }
            _ => unreachable!(),
        }
        assert_eq!(
            pair(&mut rx).await,
            json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":true})
        );
        assert!(store.get_lease_state(id).unwrap().is_none());
        assert_eq!(store.writer_fold_recovery_journal(id).unwrap(), None);
        assert_eq!(store.session_stream_offsets(id).unwrap()["reserved:mc"], 3);
        assert_eq!(store.session_wal_watermark(id).unwrap(), 1);
        assert!(store.read_held_session_wal(id, 1).unwrap().is_some());
        assert_eq!(
            store
                .session_stream_digest(id, "reserved:mc", 3)
                .unwrap()
                .unwrap()
                .digest,
            sha256(b"abc")
        );

        active(&state, id);
        admit(&state, id, "reserved:mc", 3, b"z");
        assert_eq!(store.session_wal_watermark(id).unwrap(), 2);
        assert!(store.read_held_session_wal(id, 2).unwrap().is_some());
        assert_eq!(store.session_stream_offsets(id).unwrap()["reserved:mc"], 4);
        assert_eq!(
            pair(&mut rx).await,
            json!({"durableOffset":4,"cloudOffset":0,"cloudBackup":true})
        );
        cancel(&state, &tx, &mut rx).await;
    }
}

#[tokio::test]
async fn offsets_watch_notices_enrollment_without_offset_changes_and_survives_purge() {
    let (_dir, state) = local_fixture();
    let state = Arc::new(state);
    let id = [103; 16];
    let store = state.store.as_ref().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    admit(&state, id, S, 0, b"abc");
    let (tx, mut rx) = open(&state, id).await;
    let local = json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":false});
    assert_eq!(pair(&mut rx).await, local);

    kf.enroll_for_test();
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":3,"cloudOffset":0,"cloudBackup":true}));
    let account_id = state.enrollment_checked().unwrap().unwrap().account_id;
    store.put_pending_purge(engram_store::PendingPurge { account_id }).unwrap();
    crate::complete_local_purge(&state, kf, store, account_id, json!({})).unwrap();
    assert_eq!(pair(&mut rx).await, local);

    // Unenroll requires an already-purged account. Removing that enrollment
    // leaves backup off; the same watch still receives new local admissions.
    state.unenroll(&json!({"confirmPhrase":"delete my local engram enrollment"})).unwrap();
    admit(&state, id, S, 3, b"d");
    assert_eq!(pair(&mut rx).await, json!({"durableOffset":4,"cloudOffset":0,"cloudBackup":false}));
    cancel(&state, &tx, &mut rx).await;
}

#[tokio::test]
async fn offsets_watch_refuses_unreadable_enrollment() {
    let (dir, state) = fixture();
    std::fs::write(dir.0.join("keystore.json"), b"unreadable enrollment").unwrap();
    let (_tx, mut rx) = open(&Arc::new(state), [104; 16]).await;
    let frame = next(&mut rx).await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "unavailable");
}


#[tokio::test]
async fn offsets_watch_refuses_non_attested_scoped_and_stale_callers() {
    for (principal, scoped, epoch) in [
        (None, false, 2),
        (Some(Principal::Direct), false, 2),
        (Some(Principal::Reserved { module_id: "mc".into() }), true, 2),
        (Some(Principal::Reserved { module_id: "mc".into() }), false, 1),
    ] {
        let (_dir, state) = fixture();
        let state = Arc::new(state);
        bind(&state, principal, scoped);
        state.management_routes.lock().unwrap().get_mut(&10).unwrap().epoch = epoch;
        let (tx, mut rx) = mpsc::channel(1);
        crate::handle_frame(request([85;16], 99), &tx, &state).await.unwrap();
        let frame = next(&mut rx).await;
        assert_eq!(frame.header.ty, FrameType::Error);
        let error: subc_protocol::ErrorBody = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(error.code, "caller_forbidden");
    }
}

#[tokio::test]
async fn offsets_watch_immediate_cancel_and_route_close_do_not_leak() {
    for goodbye in [false, true] {
        let (_dir, state) = fixture();
        let state = Arc::new(state);
        let (tx, mut rx) = open(&state, [86;16]).await;
        assert_eq!(state.offsets_watches.open_by_caller(), [("reserved:mc".into(), 1)].into());
        let ty = if goodbye { FrameType::Goodbye } else { FrameType::Cancel };
        let frame = Frame::build(ty, crate::control_flags(), 10, 2, 99, vec![]).unwrap();
        crate::handle_frame(frame, &tx, &state).await.unwrap();
        assert!(state.offsets_watches.open_by_caller().is_empty());
        assert_eq!(next(&mut rx).await.header.ty, FrameType::StreamEnd);
    }
}

#[tokio::test]
async fn offsets_watch_route_cannot_race_close_into_operator_admission() {
    let (_dir, state) = fixture();
    let state = Arc::new(state);
    bind(&state, Some(Principal::Reserved { module_id:"mc".into() }), false);
    let (tx, mut rx) = mpsc::channel(1);
    let request = Frame::build(FrameType::Request, crate::control_flags(), 10, 2, 100,
        serde_json::to_vec(&json!({"method":"backup.status","params":{}})).unwrap()).unwrap();
    crate::handle_frame(request, &tx, &state).await.unwrap();
    let close = Frame::build(FrameType::Goodbye, crate::control_flags(), 10, 2, 0, vec![]).unwrap();
    crate::handle_frame(close, &tx, &state).await.unwrap();
    let response = next(&mut rx).await;
    assert_eq!(response.header.ty, FrameType::Error);
    let error: subc_protocol::ErrorBody = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(error.code, "caller_forbidden");
}
