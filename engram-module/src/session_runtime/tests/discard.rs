use super::*;
use engram_core::commit::{DecodedSessionCommit, SessionCommitV2};
use engram_worker_harness::{HarnessBindings, WorkerHarness};

const CALLER: &str = "reserved:mc";
const PEER: &str = "reserved:peer";

fn fixture(id: [u8; 16]) -> Option<SessionFixFixture> {
    let fixture = session_fix_worker_with_bindings(
        id,
        HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    )?;
    session_fix_acquire(&fixture.2, &fixture.3, id);
    session_fix_pub(&fixture.2, id, engram_store::LeasePubOk::Ok);
    Some(fixture)
}

struct WriterLimits;
impl WriterLimits {
    fn small() -> Self {
        WRITER_FOLD_LIMITS.with(|limits| {
            limits.set(Some(FoldLimits {
                tail_byte_budget: 128,
                fanout: 8,
                slots: 128,
            }))
        });
        Self
    }
}
impl Drop for WriterLimits {
    fn drop(&mut self) {
        WRITER_FOLD_LIMITS.with(|limits| limits.set(None));
    }
}

fn head(target: &cloud::CloudTarget, ks: &keystore::Keystore, id: [u8; 16]) -> SessionCommitV2 {
    let (_, signed) = read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other).unwrap().unwrap();
    let DecodedSessionCommit::V2(commit) = session::state::read_authenticated_commit(
        target,
        ks,
        signed.body.folded_commit.as_ref().unwrap(),
        None, crate::ObjectReadCaller::Other,
    )
    .unwrap() else {
        panic!("discard requires format 3")
    };
    commit.body
}

fn closure(worker: &WorkerHarness, ks: &keystore::Keystore, id: [u8; 16]) -> BTreeSet<[u8; 16]> {
    let (db, _) =
        engram_worker_harness::open_account_do(worker.persist_dir(), ks.account_id).unwrap();
    stored_closure(&db, id)
}

fn discard(state: &EngramState, stream: &str, id: [u8; 16], end: u64) {
    assert_eq!(
        session_door::execute(
            state,
            stream,
            "session.discard",
            &json!({"sessionRef":hex16(&id)}),
        )
        .unwrap(),
        json!({"floor":end})
    );
}

fn finish(state: &EngramState, target: &cloud::CloudTarget, id: [u8; 16]) {
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    for _ in 0..8 {
        state.drive_session_writer(target, &ks, id, false).unwrap();
        if !session_trim_pending(store, id).unwrap() {
            return;
        }
    }
    panic!("discard sweep did not finish");
}

#[test]
fn parked_discard_queues_cloud_work_until_the_writer_is_active_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xdb; 16];
    let Some((_worker, _path, state, target, _)) = fixture(id) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let payload = b"cloud history";
    append(&state, id, CALLER, payload.to_vec());
    state.drive_session_writer(&target, &ks, id, true).unwrap();
    assert_eq!(head(&target, &ks, id).streams[0].floor, 0);

    let active = store.get_lease_state(id).unwrap().unwrap();
    let mut parked = active.clone();
    parked.state = engram_store::LeaseState::Parked;
    store.put_lease_state(&parked).unwrap();
    discard(&state, CALLER, id, payload.len() as u64);
    assert!(store.session_discard_upload_pending(id).unwrap());
    assert_eq!(head(&target, &ks, id).streams[0].floor, 0);

    store.put_lease_state(&active).unwrap();
    finish(&state, &target, id);
    assert_eq!(head(&target, &ks, id).streams[0].floor, payload.len() as u64);
}

#[test]
fn discard_releases_open_history_from_real_worker_closure_and_replays_with_archives() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _limits = WriterLimits::small();
    let id = [0xda; 16];
    let Some((worker, _path, state, target, _)) = fixture(id) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    append(&state, id, CALLER, vec![b'a'; 80]);
    state.drive_session_writer(&target, &ks, id, true).unwrap();
    append(&state, id, CALLER, b"caller".to_vec());
    append(&state, id, PEER, b"peer".to_vec());
    state.drive_session_writer(&target, &ks, id, true).unwrap();

    let old = head(&target, &ks, id).history;
    let mixed = old.open_slab.unwrap().object_id;
    let leaf = old.open_leaf.unwrap();
    let entries = session::state::read_index(&target, &ks, &leaf, Level::Leaf, crate::ObjectReadCaller::Other)
        .unwrap()
        .entries;
    let closed = entries
        .iter()
        .find(|e| e.kind == Kind::Slab)
        .unwrap()
        .obj
        .object_id;
    let archive = entries
        .iter()
        .find(|e| e.kind == Kind::HeaderArchive)
        .unwrap()
        .obj
        .object_id;
    let before = closure(&worker, &ks, id);
    assert!(before.contains(&mixed) && before.contains(&closed) && before.contains(&archive));

    discard(&state, CALLER, id, 86);
    finish(&state, &target, id);
    let middle = closure(&worker, &ks, id);
    assert!(
        middle.contains(&mixed),
        "shared open slab protects the peer"
    );
    assert!(!middle.contains(&closed) && !middle.contains(&leaf.object_id));
    assert!(
        middle.contains(&archive),
        "rewrite keeps the signed header archive"
    );
    // This reader has no local WAL or cached objects and must replay the
    // rewritten open leaf and the remaining mixed slab from cloud alone.
    let fresh = cloud::CloudTarget::new(worker.base_url(), target.jwt.clone(), None);
    fresh.ensure_worker_token(&ks).unwrap();
    let (_, token) = read_current_session_token(&fresh, &ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    let (records, offsets) = session::state::read_records(&fresh, &ks, &token.body, crate::ObjectReadCaller::Other).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].stream.as_str(), records[0].bytes.as_slice()),
        (PEER, b"peer".as_slice())
    );
    assert_eq!(offsets[CALLER], 86);
    assert_eq!(offsets[PEER], 4);

    discard(&state, PEER, id, 4);
    finish(&state, &target, id);
    let after = closure(&worker, &ks, id);
    assert!(!after.contains(&mixed) && !after.contains(&closed));
    assert!(after.contains(&archive));
    let empty = head(&fresh, &ks, id);
    assert!(empty.history.open_slab.is_none());
    assert_eq!(empty.history.retention_floor, empty.history.folded_seq + 1);
    assert!(empty.streams.iter().all(|s| s.floor == s.end));
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store
            .writer_fold_watermarks(id)
            .unwrap()
            .unwrap()
            .retention_floor,
        empty.history.retention_floor
    );
    while store.prune_session_discard_batch(id, CALLER).unwrap() {}
    while store.prune_session_discard_batch(id, PEER).unwrap() {}
    assert!(store.session_wal_page(id, 1, 10).unwrap().is_empty());
    let (_, token) = read_current_session_token(&fresh, &ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    assert!(session::state::read_records(&fresh, &ks, &token.body, crate::ObjectReadCaller::Other)
        .unwrap()
        .0
        .is_empty());
}

#[test]
fn discard_one_stream_keeps_peer_bytes_in_shared_open_slab_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xdb; 16];
    let Some((worker, _path, state, target, _)) = fixture(id) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    append(&state, id, CALLER, b"retired".to_vec());
    append(&state, id, PEER, b"untouched".to_vec());
    state.drive_session_writer(&target, &ks, id, true).unwrap();
    let mixed = head(&target, &ks, id).history.open_slab.unwrap().object_id;
    discard(&state, CALLER, id, 7);
    finish(&state, &target, id);
    assert!(closure(&worker, &ks, id).contains(&mixed));
    let read = |stream, from| {
        session_door::execute(
            &state,
            stream,
            "session.read",
            &json!({"sessionRef":hex16(&id),"fromOffset":from,"limit":100}),
        )
        .unwrap()
    };
    assert_eq!(read(CALLER, 7)["bytes"], "");
    assert_eq!(read(PEER, 0)["bytes"], hex_bytes(b"untouched"));
}
