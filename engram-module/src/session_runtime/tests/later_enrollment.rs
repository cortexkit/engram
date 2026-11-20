use crate::test_support::*;
use crate::*;
use engram_core::session_index::RunningSha256;
use engram_store::{EngramStore, LeaseState};
use std::path::Path;

const A: &str = "reserved:mc";
const B: &str = "reserved:other";

fn admit(
    state: &EngramState,
    session: [u8; 16],
    stream: &str,
    from: u64,
    bytes: &[u8],
) -> Result<serde_json::Value, serde_json::Value> {
    session_door::execute(
        state,
        stream,
        "session.admit",
        &json!({
            "sessionRef": hex16(&session), "fromOffset": from, "bytes": hex_bytes(bytes),
        }),
    )
}

fn release(state: &EngramState, target: &cloud::CloudTarget, session: [u8; 16]) {
    use session::lease_driver::LeaseTransport;
    let ks = state.enrollment().unwrap();
    let term = state
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(session)
        .unwrap()
        .unwrap()
        .classification_term
        .unwrap();
    session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: session,
        holder: ks.device_pseudonym,
    }
    .release(session, term)
    .unwrap();
}

fn install_enrollment(state: &EngramState, keys: &keystore::Keystore) {
    state.keystore.as_ref().unwrap().write_legacy_for_test(keys);
    assert_eq!(
        state.enrollment().unwrap().device_pseudonym,
        keys.device_pseudonym
    );
}

// Seed the state an agent move leaves on its receiving computer once the
// move is accepted: the stream floor, end and sequence head copied from the
// source. Then write the moved records at their original sequences through
// the store APIs.
fn import_floor(
    path: &Path,
    store: &EngramStore,
    session: [u8; 16],
    stream: &str,
    prefix: &[u8],
    seq_head: u64,
) {
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    let mut sha = RunningSha256::new();
    sha.update(prefix);
    db.execute(
        "INSERT INTO session_stream_floors VALUES(?1,?2,?3,?4,?5)",
        rusqlite::params![session, stream, sha.len(), sha.chaining_value(), sha.tail()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO session_stream_offsets VALUES(?1,?2,?3)",
        rusqlite::params![session, stream, sha.len()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO session_local_only_floors VALUES(?1,?2)",
        rusqlite::params![session, stream],
    )
    .unwrap();
    store
        .raise_session_sequence_floor(session, seq_head)
        .unwrap();
    store.mark_session_local_authority(session).unwrap();
}

fn import_record(
    store: &EngramStore,
    session: [u8; 16],
    seq: u64,
    stream: &str,
    offset: u64,
    bytes: &[u8],
) {
    store
        .import_session_record(
            session,
            seq,
            &engram_core::session_index::encode_record_frame(stream, offset, bytes).unwrap(),
        )
        .unwrap();
}

fn held_fixture(plane: u64, id: [u8; 16]) -> Option<SessionFixFixture> {
    session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: plane,
            ..Default::default()
        },
    )
}

#[test]
fn later_enrollment_scheduler_publishes_local_writes_and_a_floor_only_stream() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, source_path, source, target, params)) = held_fixture(3, [0x95; 16]) else {
        return;
    };
    let (path, receiver) = ceremony_test_state();
    let stream_only = [0x96; 16];
    let floor_only = [0x97; 16];
    let sparse = [0x94; 16];
    let store = receiver.store.as_ref().unwrap();
    assert!(receiver.enrollment().is_none());
    assert_eq!(
        admit(&receiver, stream_only, A, 0, b"local").unwrap()["durableOffset"],
        5
    );
    import_floor(&path, store, floor_only, A, b"gone", 70);
    import_floor(&path, store, sparse, A, b"a", 5);
    import_floor(&path, store, sparse, B, b"b", 5);
    import_record(store, sparse, 2, A, 1, b"c");
    import_record(store, sparse, 4, B, 1, b"d");
    assert_eq!(store.session_wal_held_range(floor_only).unwrap(), None);
    let receiver_keys = fold_scale_worker::second_device(&worker, &source);
    install_enrollment(&receiver, &receiver_keys);
    receiver.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    let mut read = params;
    read["sessionRef"] = json!(hex16(&stream_only));
    assert_eq!(
        receiver.session_read(&read).unwrap()["records"],
        json!([{"stream": A, "offset": 0, "walBytes": "6c6f63616c"}])
    );

    let (_, token) = read_current_session_token(&target, &receiver_keys, floor_only)
        .unwrap()
        .unwrap();
    assert_eq!(token.body.last_seq, 70);
    let commit = session::state::read_authenticated_commit(
        &target,
        &receiver_keys,
        token.body.folded_commit.as_ref().unwrap(),
        None,
    )
    .unwrap();
    let engram_core::commit::DecodedSessionCommit::V2(commit) = commit else {
        panic!("unsigned floor");
    };
    assert_eq!(
        (commit.body.streams[0].floor, commit.body.streams[0].end),
        (4, 4)
    );
    assert_eq!(commit.body.streams[0].sha_tail, b"gone");
    assert!(!store.session_floor_is_local_only(floor_only, A).unwrap());
    assert_eq!(store.session_wal_held_range(floor_only).unwrap(), None);
    let (_, sparse_head) = read_current_session_token(&target, &receiver_keys, sparse)
        .unwrap()
        .unwrap();
    assert_eq!(sparse_head.body.last_seq, 5);
    let mut retained = Vec::new();
    session::state::visit_records(
        &target,
        &receiver_keys,
        &sparse_head.body,
        None,
        |seq, record| {
            retained.push((seq, record.stream, record.offset, record.bytes));
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        retained,
        [
            (2, A.into(), 1, b"c".to_vec()),
            (4, B.into(), 1, b"d".to_vec())
        ]
    );
    release(&receiver, &target, floor_only);

    // Taking the floor-only first copy on another computer advances the next
    // append from the signed sequence head, not the number of retained frames.
    let ks = source.enrollment().unwrap();
    target.ensure_worker_token(&ks).unwrap();
    let takeover = session_door::require_writable_lease(&source, floor_only, Some(target.clone()));
    let error = takeover.unwrap_err();
    assert_eq!(error["error"], "lease_acquiring", "{error}");
    assert_eq!(
        source
            .store
            .as_ref()
            .unwrap()
            .get_lease_state(floor_only)
            .unwrap()
            .unwrap()
            .state,
        LeaseState::Active
    );
    admit(&source, floor_only, A, 4, b"!").unwrap();
    assert_eq!(
        source
            .store
            .as_ref()
            .unwrap()
            .session_wal_held_range(floor_only)
            .unwrap(),
        Some((71, 71))
    );
    assert_ne!(ks.device_pseudonym, receiver_keys.device_pseudonym);
    drop(receiver);
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(source_path).unwrap();
}

#[test]
fn later_enrollment_stops_nonzero_first_copy_below_retention() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, target, _)) = held_fixture(2, [0x98; 16]) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    let session = [0x99; 16];
    import_floor(&path, store, session, A, b"gone", 70);
    import_record(store, session, 71, A, 4, b"kept");
    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    let ks = state.enrollment().unwrap();
    assert!(read_current_session_token(&target, &ks, session)
        .unwrap()
        .is_none());
    assert_eq!(
        read_fold_journal(store, session)
            .unwrap()
            .history_unrepairable
            .as_deref(),
        Some("first_copy_floor_plane_version_unsupported")
    );
    assert!(store.session_floor_is_local_only(session, A).unwrap());
    assert_eq!(
        store.writer_uploaded_through(session).unwrap().unwrap_or(0),
        0
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Overlap {
    Extension,
    LateMismatch,
    FloorAboveHead,
}

fn continuation(case: Overlap) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x9a; 16];
    let Some((worker, source_path, source, target, _)) = held_fixture(3, id) else {
        return;
    };
    session_fix_acquire(&source, &target, id);
    session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
    for (offset, a, b) in [(0, b"a", b"b"), (1, b"c", b"d"), (2, b"e", b"f")] {
        admit(&source, id, A, offset, a).unwrap();
        admit(&source, id, B, offset, b).unwrap();
    }
    let source_keys = source.enrollment().unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, true)
        .unwrap();
    assert_eq!(
        read_current_session_token(&target, &source_keys, id)
            .unwrap()
            .unwrap()
            .1
            .body
            .last_seq,
        6
    );
    release(&source, &target, id);

    let (path, receiver) = ceremony_test_state();
    let store = receiver.store.as_ref().unwrap();
    let floor = if case == Overlap::FloorAboveHead {
        b"ace!".as_slice()
    } else {
        b"ac".as_slice()
    };
    import_floor(&path, store, id, A, floor, 6);
    import_floor(&path, store, id, B, b"b", 6);
    if case != Overlap::FloorAboveHead {
        import_record(store, id, 5, A, 2, b"e");
    }
    import_record(store, id, 4, B, 1, b"d");
    import_record(
        store,
        id,
        6,
        B,
        2,
        if case == Overlap::LateMismatch {
            b"X"
        } else {
            b"f"
        },
    );
    assert!(receiver.enrollment().is_none());
    admit(
        &receiver,
        id,
        A,
        floor.len() as u64 + u64::from(case != Overlap::FloorAboveHead),
        b"g",
    )
    .unwrap();
    admit(&receiver, id, B, 3, b"h").unwrap();
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    // Verify against the index-only entry in the first stream, then either
    // accept the entire extension or find the different last shared record.
    db.execute(
        "DELETE FROM session_wal_records WHERE session_ref=?1 AND seq=5",
        [id],
    )
    .unwrap();
    db.execute_batch(
        "CREATE TABLE imports_during_verify(seq INTEGER);
        CREATE TRIGGER observe_imports AFTER INSERT ON session_wal_records
        WHEN (SELECT state FROM lease_state WHERE session_ref=NEW.session_ref) = 'takeover_verify'
        BEGIN INSERT INTO imports_during_verify VALUES(NEW.seq); END;",
    )
    .unwrap();
    let snapshot = || {
        [
            "SELECT hex(bytes) FROM session_wal_records WHERE session_ref=?1 ORDER BY seq",
            "SELECT json_array(stream,seq,start_offset,end_offset,hex(sha_chaining),hex(sha_tail)) FROM session_record_index WHERE session_ref=?1 ORDER BY seq",
            "SELECT json_array(stream,floor,hex(sha_chaining),hex(sha_tail)) FROM session_stream_floors WHERE session_ref=?1 ORDER BY stream",
            "SELECT json_array(stream,end_offset) FROM session_stream_offsets WHERE session_ref=?1 ORDER BY stream",
        ].map(|sql| {
            let mut q = db.prepare(sql).unwrap();
            let rows = q.query_map([id], |row| row.get::<_, String>(0)).unwrap();
            rows.collect::<Result<Vec<_>, _>>().unwrap()
        })
    };
    let before = snapshot();
    let keys = fold_scale_worker::second_device(&worker, &source);
    install_enrollment(&receiver, &keys);
    receiver.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    let (_, token) = read_current_session_token(&target, &keys, id)
        .unwrap()
        .unwrap();
    let lease = store.get_lease_state(id).unwrap().unwrap();
    if case == Overlap::Extension {
        assert_eq!(lease.state, LeaseState::Active);
        assert_eq!(token.body.last_seq, 8);
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(8));
        assert_eq!(
            store.session_stream_read_floor(id, A).unwrap().unwrap().0,
            2
        );
        assert_eq!(
            store.session_stream_read_floor(id, B).unwrap().unwrap().0,
            1
        );
        let imports: u64 = db
            .query_row("SELECT count(*) FROM imports_during_verify", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(imports, 0, "takeover must not reimport pruned bytes");
        let mut sha = RunningSha256::new();
        sha.update(b"ace");
        assert!(store
            .session_record_index_matches(id, 5, A, 2, &sha)
            .unwrap());
        let mut records = Vec::new();
        session::state::visit_records(&target, &keys, &token.body, None, |seq, record| {
            records.push((seq, record.stream, record.offset, record.bytes));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            &records[6..],
            &[
                (7, A.into(), 3, b"g".to_vec()),
                (8, B.into(), 3, b"h".to_vec())
            ]
        );
    } else {
        assert_eq!(lease.state, LeaseState::TakeoverVerify);
        assert_eq!(token.body.last_seq, 6);
        let err = receiver
            .complete_takeover_verify(&target, &keys, id)
            .unwrap_err();
        assert_eq!(err.0, "takeover_verification_failed");
        assert!(
            err.1.contains(if case == Overlap::LateMismatch {
                "diverge"
            } else {
                "above the cloud head"
            }),
            "{err:?}"
        );
        assert_eq!(store.get_lease_state(id).unwrap(), Some(lease));
        assert_eq!(snapshot(), before);
        assert!(store.session_confirmed_state(id).unwrap().is_none());
        assert!(store.writer_uploaded_through(id).unwrap().is_none());
        assert!(admit(&receiver, id, B, 4, b"!").is_err());
        assert_eq!(snapshot(), before);
    }
    drop(receiver);
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(source_path).unwrap();
}

#[test]
fn later_enrollment_takes_and_extends_matching_hub_import() {
    continuation(Overlap::Extension);
}

#[test]
fn later_enrollment_late_mismatch_does_not_mutate_any_stream() {
    continuation(Overlap::LateMismatch);
}

#[test]
fn later_enrollment_rejects_a_floor_above_the_cloud_head() {
    continuation(Overlap::FloorAboveHead);
}
