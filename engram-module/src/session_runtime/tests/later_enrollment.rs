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

fn take_verified_hub_stream(
    state: &EngramState,
    cut: [u8; 16],
    id: [u8; 16],
    records: &[&[u8]],
    (author, receiver): ([u8; 16], [u8; 16]),
) {
    use engram_store::{HubImportItem, HubManifestInstall, HubTakeoverRequest};
    let store = state.store.as_ref().unwrap();
    store
        .start_hub_takeover(
            cut,
            &HubTakeoverRequest {
                author,
                manifest_sha256: [2; 32],
                sealed_key: [3; 80],
            },
            receiver,
        )
        .unwrap();
    let mut sha = RunningSha256::new();
    let mut ends = Vec::new();
    let mut payload = Vec::new();
    for (i, data) in records.iter().enumerate() {
        sha.update(data);
        payload.extend_from_slice(data);
        ends.push((i as u64 + 1, sha.len()));
    }
    let item = HubImportItem {
        index: 0,
        session_ref: id,
        stream: A,
        end_offset: sha.len(),
        digest: sha.finish(),
        floor: 0,
        chaining: RunningSha256::new().chaining_value(),
        tail: &[],
        records: &ends,
        seq_head: records.len() as u64,
    };
    assert_eq!(
        store
            .install_hub_manifest(cut, std::slice::from_ref(&item), "aaaaaaaaaaaaaaaaaaaaaa")
            .unwrap(),
        HubManifestInstall::Ready
    );
    assert!(store
        .import_hub_takeover_stream(cut, &item, "bbbbbbbbbbbbbbbbbbbbbb", 1024, || Ok(
            std::io::Cursor::new(payload.as_slice())
        ))
        .unwrap());
}

fn hub_accept_runs_writer(enroll_after_accept: bool) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x9c; 16];
    let cut = [0x9d; 16];
    let Some((worker, source_path, source, target, params)) = held_fixture(3, id) else {
        return;
    };
    let (path, receiver) = ceremony_test_state();
    let store = receiver.store.as_ref().unwrap();
    let keys = fold_scale_worker::second_device(&worker, &source);
    let source_keys = source.enrollment().unwrap();
    if !enroll_after_accept {
        target.ensure_worker_token(&source_keys).unwrap();
        session_fix_acquire(&source, &target, id);
        session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
        admit(&source, id, A, 0, b"prefix").unwrap();
        source
            .drive_session_writer(&target, &source_keys, id, false)
            .unwrap();
        release(&source, &target, id);
        install_enrollment(&receiver, &keys);
        take_verified_hub_stream(
            &receiver,
            cut,
            id,
            &[b"prefix", b"suffix"],
            ([1; 16], [4; 16]),
        );
    } else {
        assert!(receiver.enrollment().is_none());
        target.ensure_worker_token(&keys).unwrap();
        take_verified_hub_stream(&receiver, cut, id, &[b"local"], ([1; 16], [4; 16]));
        assert!(read_current_session_token(&target, &keys, id)
            .unwrap()
            .is_none());
    }
    assert!(store.locally_held_containers().unwrap().is_empty());
    let cut_params = json!({"cutId":hex16(&cut)});
    assert_eq!(
        cut_ops::execute(&receiver, "reserved:entorhinal", "cut.accept", &cut_params).unwrap(),
        json!({"lifted":[]})
    );
    if enroll_after_accept {
        install_enrollment(&receiver, &keys);
    }
    target.ensure_worker_token(&keys).unwrap();
    let cloud_before = read_current_session_token(&target, &keys, id)
        .unwrap()
        .map(|(_, token)| token.body);
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE upload_progress(seq INTEGER);
         CREATE TRIGGER capture_initial_upload_progress AFTER INSERT ON writer_upload_watermarks
         BEGIN INSERT INTO upload_progress VALUES(NEW.uploaded_through); END;
         CREATE TRIGGER capture_later_upload_progress AFTER UPDATE ON writer_upload_watermarks
         WHEN NEW.uploaded_through<>OLD.uploaded_through
         BEGIN INSERT INTO upload_progress VALUES(NEW.uploaded_through); END;",
    )
    .unwrap();
    receiver.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    let (_, head) = read_current_session_token(&target, &keys, id)
        .unwrap()
        .unwrap();
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    assert_eq!(head.body.holder, keys.device_pseudonym);
    assert_eq!(head.body.last_seq, if enroll_after_accept { 1 } else { 2 });
    if let Some(before) = cloud_before {
        assert_eq!(before.last_seq, 1);
        // Verification adopts the existing cloud prefix before the writer
        // publishes the new sequence. Compacting the cloud history can repack
        // the prefix's objects, so object identity wouldn't prove this order.
        let mut q = db
            .prepare("SELECT seq FROM upload_progress ORDER BY rowid")
            .unwrap();
        let progress = q
            .query_map([], |r| r.get::<_, u64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(progress, [1, 2]);
    }
    assert_eq!(
        receiver.session_read(&params).unwrap()["records"],
        if enroll_after_accept {
            json!([{"stream": A, "offset": 0, "walBytes":hex_bytes(b"local")}])
        } else {
            json!([{"stream": A, "offset": 0, "walBytes":hex_bytes(b"prefix")},
            {"stream": A, "offset": 6, "walBytes":hex_bytes(b"suffix")}])
        }
    );
    drop(db);
    drop(receiver);
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(source_path).unwrap();
}

#[test]
fn hub_accept_then_enroll_publishes_imported_history_without_an_admit() {
    hub_accept_runs_writer(true);
}

#[test]
fn hub_accept_enrolled_receiver_takes_existing_history_and_uploads_only_the_suffix() {
    hub_accept_runs_writer(false);
}

fn sealed_hub_source(
    store: &EngramStore,
    cut: [u8; 16],
    item: &engram_core::cut::CutItem,
    author: [u8; 16],
    receiver: [u8; 16],
) {
    assert!(matches!(
        store
            .seal_hub_session_cut(cut, std::slice::from_ref(item), author, receiver)
            .unwrap()
            .outcome,
        engram_store::CutOutcome::Row(_)
    ));
    for suffix in ["0", "manifest"] {
        let name = format!("{}/{suffix}", hex16(&cut));
        assert!(store
            .record_hub_source_token(cut, &name, "cccccccccccccccccccccc")
            .unwrap());
        assert!(store.record_hub_source_chunk(cut, &name, 1).unwrap());
        assert!(store.complete_hub_source_object(cut, &name).unwrap());
    }
    assert!(store
        .finish_hub_source_upload(cut, [0; 32], [0; 80])
        .unwrap());
}

fn cut_command(
    state: &EngramState,
    method: &str,
    id: [u8; 16],
) -> Result<serde_json::Value, serde_json::Value> {
    cut_ops::execute(
        state,
        "reserved:entorhinal",
        method,
        &json!({"cutId":hex16(&id)}),
    )
}

#[test]
fn hub_move_back_releases_both_hosts_and_accept_drops_any_earlier_source_reservation() {
    use sha2::Digest;
    for release_first_source in [false, true] {
        let (first_path, first) = ceremony_test_state();
        let (second_path, second) = ceremony_test_state();
        let session = [0xe1; 16];
        let out = [0xe2; 16];
        let back = [0xe3; 16];
        let first_box = [1; 16];
        let second_box = [4; 16];
        let item = engram_core::cut::CutItem {
            session_ref: session,
            stream: A.into(),
            end_offset: 4,
            digest: sha2::Sha256::digest(b"data").into(),
        };
        admit(&first, session, A, 0, b"data").unwrap();
        sealed_hub_source(
            first.store.as_ref().unwrap(),
            out,
            &item,
            first_box,
            second_box,
        );
        cut_command(&first, "cut.handoff", out).unwrap();
        take_verified_hub_stream(&second, out, session, &[b"data"], (first_box, second_box));
        assert_eq!(
            cut_command(&second, "cut.accept", out).unwrap(),
            json!({"lifted":[]})
        );
        assert_eq!(
            cut_command(&second, "cut.release", out).unwrap()["outcome"],
            "published"
        );
        if release_first_source {
            assert_eq!(
                cut_command(&first, "cut.release", out).unwrap()["outcome"],
                "published"
            );
        }

        sealed_hub_source(
            second.store.as_ref().unwrap(),
            back,
            &item,
            second_box,
            first_box,
        );
        cut_command(&second, "cut.handoff", back).unwrap();
        assert_eq!(
            cut_command(&second, "cut.accept", out).unwrap(),
            json!({"lifted":[]})
        );
        assert_eq!(
            admit(&second, session, A, 4, b"!").unwrap_err()["error"],
            "container_handed_off"
        );
        take_verified_hub_stream(&first, back, session, &[b"data"], (second_box, first_box));
        let lifted = json!({"lifted":[hex16(&session)]});
        assert_eq!(cut_command(&first, "cut.accept", back).unwrap(), lifted);
        let first_db = rusqlite::Connection::open(first_path.join("store.db")).unwrap();
        let second_db = rusqlite::Connection::open(second_path.join("store.db")).unwrap();
        let count = |db: &rusqlite::Connection, table| {
            db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                r.get::<_, u64>(0)
            })
            .unwrap()
        };
        assert_eq!(count(&first_db, "session_cut_containers"), 0);
        for state in [&first, &second] {
            assert_eq!(
                cut_command(state, "cut.release", back).unwrap()["outcome"],
                "published"
            );
        }
        assert_eq!(cut_command(&first, "cut.accept", back).unwrap(), lifted);
        for db in [&first_db, &second_db] {
            assert_eq!(count(db, "session_cut_containers"), 0);
            assert_eq!(count(db, "session_hub_receiver_reservations"), 0);
        }
        assert_eq!(
            admit(&first, session, A, 4, b"!").unwrap()["durableOffset"],
            5
        );
        drop((first_db, second_db, first, second));
        std::fs::remove_dir_all(first_path).unwrap();
        std::fs::remove_dir_all(second_path).unwrap();
    }
}

#[test]
fn hub_rows_skip_cloud_reads_and_a_delayed_cloud_accept_cannot_lift_a_hub_latch() {
    use engram_core::{agent_sync::CutKind, cut::CutItem};
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [0xa1; 16];
    let Some((worker, source_path, mut source, _, _)) = held_fixture(3, session) else {
        return;
    };
    let (path, mut receiver) = ceremony_test_state();
    let keys = fold_scale_worker::second_device(&worker, &source);
    install_enrollment(&receiver, &keys);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let config = config::EngramConfig {
        worker_url: Some(proxy.url()),
        ..Default::default()
    };
    source.settings = settings::Current::for_test(config.clone());
    receiver.settings = settings::Current::for_test(config.clone());
    let cut = [0xa2; 16];
    let mut sha = RunningSha256::new();
    sha.update(b"data");
    let item = CutItem {
        session_ref: session,
        stream: A.into(),
        end_offset: 4,
        digest: sha.finish(),
    };
    agent_sync::cut_write(
        &source,
        cut,
        CutKind::Manifest,
        std::slice::from_ref(&item),
        source.enrollment().unwrap().device_pseudonym,
    )
    .unwrap();
    let command = cut_command;
    let session_read = |state: &EngramState, id| {
        session_door::execute(
            state,
            A,
            "session.read",
            &json!({
                "cutId":hex16(&id),"sessionRef":hex16(&session),"fromOffset":0,"limit":64,
            }),
        )
    };
    assert_eq!(
        command(&receiver, "cut.accept", cut).unwrap(),
        json!({"lifted":[]})
    );
    let hub_in = [0xa3; 16];
    take_verified_hub_stream(&receiver, hub_in, session, &[b"data"], ([1; 16], [4; 16]));
    assert!(
        !proxy.take_requests().is_empty(),
        "cloud accept contacted the Worker"
    );
    assert_eq!(
        command(&receiver, "cut.status", hub_in).unwrap()["takeover"]["state"],
        "taken"
    );
    assert_eq!(
        command(&receiver, "cut.read", hub_in).unwrap()["items"][0]["stream"],
        A
    );
    assert_eq!(
        session_read(&receiver, hub_in).unwrap()["bytes"],
        hex_bytes(b"data")
    );
    assert_eq!(
        command(&receiver, "cut.accept", hub_in).unwrap(),
        json!({"lifted":[]})
    );
    assert_eq!(
        command(&receiver, "cut.release", hub_in).unwrap()["outcome"],
        "published"
    );

    let hub_out = [0xa4; 16];
    let store = receiver.store.as_ref().unwrap();
    sealed_hub_source(store, hub_out, &item, [4; 16], [1; 16]);
    assert_eq!(
        command(&receiver, "cut.status", hub_out).unwrap()["state"],
        "sealed"
    );
    assert_eq!(
        command(&receiver, "cut.read", hub_out).unwrap()["items"][0]["stream"],
        A
    );
    assert_eq!(
        session_read(&receiver, hub_out).unwrap()["bytes"],
        hex_bytes(b"data")
    );
    assert!(
        proxy.take_requests().is_empty(),
        "hub receiver and source calls stay local"
    );
    command(&receiver, "cut.handoff", hub_out).unwrap();

    let miss = [0xa5; 16];
    for method in ["cut.read", "cut.status"] {
        assert_eq!(
            command(&receiver, method, miss).unwrap_err()["error"],
            "not_found"
        );
    }
    assert_eq!(
        session_read(&receiver, miss).unwrap_err()["error"],
        "cut_not_published"
    );
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|r| r.method == "GET" && r.path.ends_with(&format!("/cut/{}", hex16(&miss))))
            .count(),
        3
    );
    for restart in [false, true] {
        if restart {
            drop(receiver);
            receiver = ceremony_test_state_at(path.clone()).1;
            receiver.settings = settings::Current::for_test(config.clone());
        }
        assert_eq!(
            command(&receiver, "cut.accept", cut).unwrap(),
            json!({"lifted":[]})
        );
        assert_eq!(
            admit(&receiver, session, A, 4, b"!").unwrap_err()["error"],
            "container_handed_off"
        );
    }
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|r| r.method == "GET" && r.path.ends_with(&format!("/cut/{}", hex16(&cut))))
            .count(),
        2
    );
    drop(receiver);
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(source_path).unwrap();
}
