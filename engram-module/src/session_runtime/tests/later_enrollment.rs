use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;
use engram_core::session_index::RunningSha256;
use engram_store::{EngramStore, LeaseState};
use std::path::Path;

mod old_container;
mod repaired;
mod transfer_start;

const A: &str = "reserved:mc";
const B: &str = "reserved:other";
const HUB_MANIFEST_FILE: &str =
    "01010101010101010101010101010101.02020202020202020202020202020202.manifest-of-this-cut__";
const HUB_STREAM_FILE: &str =
    "01010101010101010101010101010101.02020202020202020202020202020202.stream-0-of-this-cut__";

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

pub(super) fn install_enrollment(state: &EngramState, keys: &keystore::Keystore) {
    release_store_device_leases(state);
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
    let len = i64::try_from(sha.len()).unwrap();
    db.execute(
        &format!(
            "INSERT INTO {floors} VALUES(?1,?2,?3,?4,?5)",
            floors = engram_store::test_history_tables().floors
        ),
        rusqlite::params![session, stream, len, sha.chaining_value(), sha.tail()],
    )
    .unwrap();
    db.execute(
        &format!(
            "INSERT INTO {offsets} VALUES(?1,?2,?3)",
            offsets = engram_store::test_history_tables().offsets
        ),
        rusqlite::params![session, stream, len],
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
fn the_new_backup_receives_chats_written_before_and_after_leaving_the_old_account() {
    use crate::backup_join::ports::computers_test_transport::Computers;
    use crate::enrollment::account_change::tests::{apply, install, recording, NEW, OLD};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, source_path, source, target, _)) = held_fixture(3, NEW) else {
        return;
    };
    let (path, receiver) = ceremony_test_state();
    let continued = [0x62; 16];
    let started_after_leaving = [0x63; 16];
    admit(&receiver, continued, A, 0, b"before").unwrap();
    install(&receiver, OLD);
    apply(&receiver, recording("in_another_account"));
    admit(&receiver, continued, A, 6, b"after").unwrap();
    admit(&receiver, started_after_leaving, A, 0, b"new chat").unwrap();

    let computers = Computers::install();
    computers.answer(recording("in_another_account"));
    receiver.set_old_setup_aside_for(Some(NEW)).unwrap();
    let new_keys = source.enrollment().unwrap();
    assert_eq!(new_keys.account_id, NEW);
    receiver
        .keystore
        .as_ref()
        .unwrap()
        .install(&new_keys)
        .unwrap();
    receiver.settings.test_cloud_url(&worker.base_url());
    receiver.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());

    for (chat, expected) in [
        (continued, b"beforeafter".as_slice()),
        (started_after_leaving, b"new chat".as_slice()),
    ] {
        let (_, token) =
            read_current_session_token(&target, &new_keys, chat, crate::ObjectReadCaller::Other)
                .unwrap()
                .expect("the new account has this chat");
        let mut bytes = Vec::new();
        session::state::visit_records(
            &target,
            &new_keys,
            &token.body,
            None,
            crate::ObjectReadCaller::Other,
            |_, record| {
                assert_eq!(record.stream, A);
                bytes.extend(record.bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(bytes, expected);
    }
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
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

    let (_, token) = read_current_session_token(
        &target,
        &receiver_keys,
        floor_only,
        crate::ObjectReadCaller::Other,
    )
    .unwrap()
    .unwrap();
    assert_eq!(token.body.last_seq, 70);
    let commit = session::state::read_authenticated_commit(
        &target,
        &receiver_keys,
        token.body.folded_commit.as_ref().unwrap(),
        None,
        crate::ObjectReadCaller::Other,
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
    let (_, sparse_head) = read_current_session_token(
        &target,
        &receiver_keys,
        sparse,
        crate::ObjectReadCaller::Other,
    )
    .unwrap()
    .unwrap();
    assert_eq!(sparse_head.body.last_seq, 5);
    let mut retained = Vec::new();
    session::state::visit_records(
        &target,
        &receiver_keys,
        &sparse_head.body,
        None,
        crate::ObjectReadCaller::Other,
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
    goes_on_for(&source, receiver_keys.device_pseudonym);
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
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

#[test]
fn later_enrollment_first_copy_publishes_all_258_gaps() {
    // Every record ends its slab, and one commit takes 257 of them.
    let partial = first_copy_in_two_parts([0x93; 16], 258, 1, 515);
    if let Some(partial) = partial {
        assert_eq!(record_bytes(&partial).0, 257);
    }
}

#[test]
fn later_enrollment_first_copy_stops_a_part_at_the_byte_limit() {
    const RECORD: usize = 1024 * 1024;
    // 61 MiB leave less than a full slab below the limit, so the first part
    // ends before the 62nd record, which has sequence 124.
    let partial = first_copy_in_two_parts([0x92; 16], 66, RECORD, 123);
    if let Some(partial) = partial {
        let (slabs, bytes) = record_bytes(&partial);
        assert_eq!(slabs, 61, "far fewer than one commit may hold");
        assert!(bytes <= session::writer::LOCAL_BACKLOG_FOLD_BYTES as u64);
    }
}

/// How many record slabs a saved fold uploads, and their plaintext bytes.
fn record_bytes(plan: &engram_store::WriterFoldPlan) -> (usize, u64) {
    let slabs: Vec<_> = plan
        .objects
        .iter()
        .filter(|object| object.sealed_metadata.is_none())
        .map(|object| object.raw_len)
        .collect();
    (slabs.len(), slabs.iter().sum())
}

/// Copy `records` records of `size` bytes, each after a discarded one of
/// another stream, to the cloud. The reply to the first published head gets
/// lost and the daemon restarts before the rest. Returns the first part's saved plan, or `None`
/// without a Worker runtime.
fn first_copy_in_two_parts(
    session: [u8; 16],
    records: u64,
    size: usize,
    first_part: u64,
) -> Option<engram_store::WriterFoldPlan> {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (worker, path, state, target, _) = held_fixture(3, session)?;
    let _clock = super::scheduler::RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    let keys = state.enrollment().unwrap();
    let (local_path, local) = ceremony_test_state();
    let store = local.store.as_ref().unwrap();
    let content = |at: u64| vec![at as u8; size];
    for at in 0..records {
        admit(&local, session, A, at, b"a").unwrap();
        admit(&local, session, B, at * size as u64, &content(at)).unwrap();
    }
    assert_eq!(
        session_door::execute(
            &local,
            A,
            "session.discard",
            &json!({"sessionRef":hex16(&session)}),
        )
        .unwrap(),
        json!({"floor":records}),
    );
    while store.prune_session_discard_batch(session, A).unwrap() {}
    install_enrollment(&local, &keys);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    let lost_reply = Arc::new(AtomicBool::new(false));
    let dropped = Arc::clone(&lost_reply);
    proxy.set_fault(Some(Box::new(move |r| {
        if r.json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "v3.session_cas")
            && !dropped.swap(true, Ordering::Relaxed)
        {
            return Some(ProxyFault::DropResponse);
        }
        None
    })));
    // Interrupt local completion after the cloud accepted the first prefix.
    WRITER_FOLD_CRASH.with(|point| point.set(Some("after_v3_cas")));
    local.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    WRITER_FOLD_CRASH.with(|point| point.set(None));
    let journal = read_fold_journal(store, session).unwrap();
    assert_eq!(journal.history_unrepairable, None);
    assert!(
        lost_reply.load(Ordering::Relaxed),
        "the first CAS reply was not dropped"
    );
    let partial = store.pending_writer_fold_plan(session).unwrap().unwrap();
    assert_eq!(partial.last_seq, first_part);
    let (_, head) =
        read_current_session_token(&observed, &keys, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(head.body.last_seq, partial.last_seq);
    let commit = session::state::read_authenticated_commit(
        &observed,
        &keys,
        head.body.folded_commit.as_ref().unwrap(),
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    let engram_core::commit::DecodedSessionCommit::V2(commit) = commit else {
        panic!("unsigned floor");
    };
    let floors: Vec<_> = commit
        .body
        .streams
        .iter()
        .map(|stream| (stream.label.as_str(), stream.floor))
        .collect();
    assert_eq!(floors, [(A, records), (B, 0)], "the first part signs them");
    drop(local);

    session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
    let (local_path, local) = ceremony_test_state_at(local_path);
    let store = local.store.as_ref().unwrap();
    let mut scheduler = SessionWriterScheduler::default();
    let mut head = None;
    for pass in 0..8 {
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000 + pass * 1_000));
        local.session_writer_scheduler_tick(&observed, &mut scheduler);
        let journal = read_fold_journal(store, session).unwrap();
        assert_eq!(journal.history_unrepairable, None);
        head =
            read_current_session_token(&observed, &keys, session, crate::ObjectReadCaller::Other)
                .unwrap();
        if head
            .as_ref()
            .is_some_and(|(_, token)| token.body.last_seq == 2 * records)
        {
            break;
        }
    }
    let (_, head) = head.expect("promotion published no head");
    assert_eq!(head.body.last_seq, 2 * records);
    let confirmed = store.session_confirmed_state(session).unwrap().unwrap();
    let floor = confirmed
        .streams
        .iter()
        .find(|stream| stream.label == A)
        .unwrap();
    let mut sha = RunningSha256::new();
    sha.update(&vec![b'a'; records as usize]);
    assert_eq!((floor.floor, floor.end), (records, records));
    assert_eq!(floor.sha_chaining, sha.chaining_value());
    assert_eq!(floor.sha_tail, sha.tail());
    let mut at = 0;
    session::state::visit_records(
        &observed,
        &keys,
        &head.body,
        None,
        crate::ObjectReadCaller::Other,
        |seq, record| {
            assert_eq!(record.stream, B);
            assert_eq!(seq, 2 * at + 2);
            assert_eq!(record.offset, at * size as u64);
            assert!(record.bytes == content(at));
            at += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(at, records);
    close_state_and_remove_dir(local, &local_path);
    close_state_and_remove_dir(state, &path);
    Some(partial)
}

#[test]
fn later_enrollment_first_copy_stops_on_a_missing_stream_prefix() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, target, _)) = held_fixture(3, [0x92; 16]) else {
        return;
    };
    let session = [0x91; 16];
    let store = state.store.as_ref().unwrap();
    import_floor(&path, store, session, A, b"gone", 70);
    import_record(store, session, 71, A, 5, b"gap");
    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    assert_eq!(
        read_fold_journal(store, session)
            .unwrap()
            .history_unrepairable
            .as_deref(),
        Some("first_copy_floor_history_incomplete")
    );
    let keys = state.enrollment().unwrap();
    assert!(
        read_current_session_token(&target, &keys, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .is_none()
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn later_enrollment_retries_first_copy_after_a_failed_cloud_version_read() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, target, _)) = held_fixture(3, [0x9A; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    proxy.set_fault(Some(Box::new(|r| {
        (r.path == "/health").then_some(ProxyFault::InternalError)
    })));
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    let store = state.store.as_ref().unwrap();
    let session = [0x9B; 16];
    import_floor(&path, store, session, A, b"gone", 70);
    import_record(store, session, 71, A, 4, b"kept");
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&observed, &mut scheduler);
    let journal = read_fold_journal(store, session).unwrap();
    assert_eq!(journal.history_unrepairable, None);
    let retry = journal.writer_retry.expect("a failed read must be retried");

    proxy.set_fault(None);
    cloud::SESSION_TEST_NOW_MS.set(Some(retry.not_before_unix_ms + 1));
    state.session_writer_scheduler_tick(&observed, &mut scheduler);
    let ks = state.enrollment().unwrap();
    let (_, head) =
        read_current_session_token(&observed, &ks, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .expect("the first copy should reach the cloud on retry");
    assert_eq!(head.body.last_seq, 71);
    cloud::SESSION_TEST_NOW_MS.set(None);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn later_enrollment_retries_a_stop_recorded_by_an_old_program() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, target, _)) = held_fixture(3, [0x9C; 16]) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    let session = [0x9D; 16];
    import_floor(&path, store, session, A, b"gone", 70);
    import_record(store, session, 71, A, 4, b"kept");
    let mut journal = read_fold_journal(store, session).unwrap();
    journal.history_unrepairable = Some("writer_defect: invalid_input".into());
    write_fold_journal(store, session, &journal).unwrap();

    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    assert_eq!(
        read_fold_journal(store, session)
            .unwrap()
            .history_unrepairable,
        None
    );
    let ks = state.enrollment().unwrap();
    let (_, head) =
        read_current_session_token(&target, &ks, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(head.body.last_seq, 71);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn later_enrollment_waits_when_the_reported_cloud_version_cannot_copy_the_floor() {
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
    assert!(
        read_current_session_token(&target, &ks, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .is_none()
    );
    let journal = read_fold_journal(store, session).unwrap();
    assert!(journal.history_unrepairable.is_none());
    assert!(journal.writer_retry.is_some());
    assert!(store.session_floor_is_local_only(session, A).unwrap());
    assert_eq!(
        store.writer_uploaded_through(session).unwrap().unwrap_or(0),
        0
    );
    close_state_and_remove_dir(state, &path);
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
        read_current_session_token(&target, &source_keys, id, crate::ObjectReadCaller::Other)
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
        &format!(
            "DELETE FROM {records} WHERE session_ref=?1 AND seq=5",
            records = engram_store::test_history_tables().records
        ),
        [id],
    )
    .unwrap();
    db.execute_batch(&format!(
        "CREATE TABLE imports_during_verify(seq INTEGER);
        CREATE TRIGGER observe_imports AFTER INSERT ON {records}
        WHEN (SELECT state FROM lease_state WHERE session_ref=NEW.session_ref) = 'takeover_verify'
        BEGIN INSERT INTO imports_during_verify VALUES(NEW.seq); END;",
        records = engram_store::test_history_tables().records
    ))
    .unwrap();
    let snapshot = || {
        [
            &format!("SELECT hex(bytes) FROM {records} WHERE session_ref=?1 ORDER BY seq", records = engram_store::test_history_tables().records),
            &format!("SELECT json_array(stream,seq,start_offset,end_offset,hex(sha_chaining),hex(sha_tail)) FROM {index} WHERE session_ref=?1 ORDER BY seq", index = engram_store::test_history_tables().index),
            &format!("SELECT json_array(stream,floor,hex(sha_chaining),hex(sha_tail)) FROM {floors} WHERE session_ref=?1 ORDER BY stream", floors = engram_store::test_history_tables().floors),
            &format!("SELECT json_array(stream,end_offset) FROM {offsets} WHERE session_ref=?1 ORDER BY stream", offsets = engram_store::test_history_tables().offsets),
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
    let (_, token) = read_current_session_token(&target, &keys, id, crate::ObjectReadCaller::Other)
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
        let imports: i64 = db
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
        session::state::visit_records(
            &target,
            &keys,
            &token.body,
            None,
            crate::ObjectReadCaller::Other,
            |seq, record| {
                records.push((seq, record.stream, record.offset, record.bytes));
                Ok(())
            },
        )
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
    drop(db);
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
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

pub(super) fn take_verified_hub_stream(
    state: &EngramState,
    cut: [u8; 16],
    id: [u8; 16],
    records: &[&[u8]],
    (author, receiver): ([u8; 16], [u8; 16]),
) {
    take_hub_stream(state, cut, id, records, (author, receiver), || {});
}

fn take_in_place_hub_stream(
    state: &EngramState,
    path: &Path,
    cut: [u8; 16],
    id: [u8; 16],
    records: &[&[u8]],
    boxes: ([u8; 16], [u8; 16]),
) {
    take_hub_stream(state, cut, id, records, boxes, || seed_in_place(path, cut));
}

fn seed_in_place(path: &Path, cut: [u8; 16]) {
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(&db, cut);
}

fn take_hub_stream(
    state: &EngramState,
    cut: [u8; 16],
    id: [u8; 16],
    records: &[&[u8]],
    (author, receiver): ([u8; 16], [u8; 16]),
    after_queue: impl FnOnce(),
) {
    use engram_store::{HubImportItem, HubManifestInstall, HubTakeoverRequest};
    let store = state.store.as_ref().unwrap();
    store
        .start_hub_takeover(
            cut,
            &HubTakeoverRequest {
                author,
                manifest_sha256: [2; 32],
                sealed_key: vec![3; 81],
            },
            receiver,
        )
        .unwrap();
    after_queue();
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
            .install_hub_manifest(cut, std::slice::from_ref(&item), HUB_MANIFEST_FILE)
            .unwrap(),
        HubManifestInstall::Ready
    );
    assert!(store
        .import_hub_takeover_stream(cut, &item, HUB_STREAM_FILE, 1024, || Ok(
            std::io::Cursor::new(payload.as_slice())
        ))
        .unwrap());
    store.finish_hub_takeover_parts(cut).unwrap();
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
        take_in_place_hub_stream(
            &receiver,
            &path,
            cut,
            id,
            &[b"prefix", b"suffix"],
            ([1; 16], [4; 16]),
        );
    } else {
        assert!(receiver.enrollment().is_none());
        target.ensure_worker_token(&keys).unwrap();
        take_in_place_hub_stream(&receiver, &path, cut, id, &[b"local"], ([1; 16], [4; 16]));
        assert!(
            read_current_session_token(&target, &keys, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .is_none()
        );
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
    let cloud_before =
        read_current_session_token(&target, &keys, id, crate::ObjectReadCaller::Other)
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
    let (_, head) = read_current_session_token(&target, &keys, id, crate::ObjectReadCaller::Other)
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
            .query_map([], |r| r.get::<_, i64>(0))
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
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

#[test]
fn hub_accept_then_enroll_publishes_imported_history_without_an_admit() {
    hub_accept_runs_writer(true);
}

#[test]
fn hub_accept_enrolled_receiver_takes_existing_history_and_uploads_only_the_suffix() {
    hub_accept_runs_writer(false);
}

#[test]
fn failed_hub_handoff_retries_without_foreign_verification_even_after_cut_release() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xca; 16];
    let cut = [0xcb; 16];
    let Some((worker, source_path, source, target, _)) = held_fixture(3, id) else {
        return;
    };
    let (path, receiver) = ceremony_test_state();
    let store = receiver.store.as_ref().unwrap();
    let source_store = source.store.as_ref().unwrap();
    let keys = fold_scale_worker::second_device(&worker, &source);
    let source_keys = source.enrollment().unwrap();
    session_fix_acquire(&source, &target, id);
    session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
    admit(&source, id, A, 0, b"prefix").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();
    admit(&source, id, A, 6, b"suffix").unwrap();
    sealed_hub_source(
        source_store,
        cut,
        &engram_core::cut::CutItem {
            session_ref: id,
            stream: A.into(),
            end_offset: 12,
            digest: <sha2::Sha256 as sha2::Digest>::digest(b"prefixsuffix").into(),
        },
        [1; 16],
        [4; 16],
    );

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    source.settings.test_cloud_url(&proxy.url());
    receiver.settings.test_cloud_url(&proxy.url());
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    install_enrollment(&receiver, &keys);
    observed.ensure_worker_token(&keys).unwrap();
    goes_on_for(&receiver, source_keys.device_pseudonym);
    assert_eq!(
        session_door::require_writable_lease(&receiver, id, Some(observed.clone())).unwrap_err()
            ["error"],
        "lease_held_elsewhere"
    );
    assert!(
        proxy
            .take_requests()
            .iter()
            .any(|r| r.method == "GET" && r.path.starts_with("/o/")),
        "the ordinary ForeignHolder path verifies the published token"
    );

    proxy.set_fault(Some(Box::new(|request| {
        request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.container_release")
            .then_some(ProxyFault::InternalError)
    })));
    cut_command(&source, "cut.handoff", cut).unwrap();
    crate::hub_cut_jobs::test_handoff_pass(&source, source_store).unwrap();
    assert_eq!(
        cut_command(&source, "cut.status", cut).unwrap()["handoff"]["state"],
        "failed"
    );
    assert!(proxy
        .take_requests()
        .iter()
        .any(|r| r.fault == Some(ProxyFault::InternalError)));

    take_in_place_hub_stream(
        &receiver,
        &path,
        cut,
        id,
        &[b"prefix", b"suffix"],
        ([1; 16], [4; 16]),
    );
    cut_command(&receiver, "cut.accept", cut).unwrap();
    let preserved = store.session_wal_page(id, 1, 8).unwrap();
    assert_eq!(preserved.len(), 2);
    let mut scheduler = SessionWriterScheduler::default();
    for released in [false, true] {
        if released {
            cut_command(&receiver, "cut.release", cut).unwrap();
            scheduler.retry_after.insert(id, 0);
        }
        assert!(
            proxy.take_requests().is_empty(),
            "receiver cut calls must stay local"
        );
        assert_eq!(
            session_door::require_writable_lease(&receiver, id, Some(observed.clone()))
                .unwrap_err()["error"],
            "lease_acquiring"
        );
        receiver.session_writer_scheduler_tick(&observed, &mut scheduler);
        assert_eq!(
            store.lease_loss_cause(id).unwrap(),
            Some(engram_store::LeaseLossCause::ForeignHolder)
        );
        assert_eq!(store.accepted_hub_import_cut(id).unwrap(), Some(cut));
        assert_eq!(store.session_wal_page(id, 1, 8).unwrap(), preserved);
        assert_eq!(store.writer_uploaded_through(id).unwrap(), None);
        let requests = proxy.take_requests();
        assert!(!requests.is_empty());
        assert!(
            requests
                .iter()
                .all(|r| r.method != "PUT" && !r.path.starts_with("/o/")),
            "foreign history must not be read or uploaded: {requests:?}"
        );
        let wait = scheduler.retry_after[&id].saturating_sub(session_wait_now_ms());
        assert!(
            (if released { 1_500..=2_000 } else { 500..=1_000 }).contains(&wait),
            "retry remaining {wait}ms"
        );
        receiver.session_writer_scheduler_tick(&observed, &mut scheduler);
        assert!(
            proxy.take_requests().is_empty(),
            "writer retries must back off"
        );
    }

    proxy.set_fault(None);
    cut_command(&source, "cut.handoff", cut).unwrap();
    crate::hub_cut_jobs::test_handoff_pass(&source, source_store).unwrap();
    assert_eq!(
        cut_command(&source, "cut.status", cut).unwrap()["handoff"]["state"],
        "released"
    );
    let handoff = proxy.take_requests();
    let operations: Vec<_> = handoff
        .iter()
        .filter_map(|r| r.json_body.as_ref()?.get("operation")?.as_str())
        .filter(|op| *op != "v3.container_read")
        .collect();
    assert_eq!(operations, ["v3.container_release"]);
    assert!(handoff
        .iter()
        .all(|r| r.method != "PUT" && !r.path.starts_with("/o/")));
    scheduler.retry_after.insert(id, 0);
    receiver.session_writer_scheduler_tick(&observed, &mut scheduler);
    let tick = proxy.take_requests();
    let take: Vec<_> = tick
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .filter(|body| body["operation"] == "v3.container_take")
        .collect();
    assert_eq!(take.len(), 1);
    assert_eq!(take[0]["force"], false);
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    assert_eq!(store.accepted_hub_import_cut(id).unwrap(), None);
    assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(2));
    assert_eq!(store.session_wal_page(id, 1, 8).unwrap(), preserved);
    assert_eq!(
        admit(&receiver, id, A, 12, b"!").unwrap()["durableOffset"],
        13
    );
    assert!(
        proxy.take_requests().is_empty(),
        "first admit uses the lease acquired by the tick"
    );
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

#[test]
fn writer_passes_skip_a_partly_imported_container_and_its_abort_latch() {
    use engram_store::{HubImportItem, HubManifestInstall, HubTakeoverRequest};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xcc; 16];
    let cut = [0xcd; 16];
    let Some((worker, path, state, target, _)) = held_fixture(3, id) else {
        return;
    };
    let keys = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt, None);
    observed.ensure_worker_token(&keys).unwrap();
    store
        .start_hub_takeover(
            cut,
            &HubTakeoverRequest {
                author: [1; 16],
                manifest_sha256: [2; 32],
                sealed_key: vec![3; 81],
            },
            [4; 16],
        )
        .unwrap();
    seed_in_place(&path, cut);
    let items = [
        (A, b"first".as_slice(), &[(1, 5)][..]),
        (B, b"second".as_slice(), &[(2, 6)][..]),
    ]
    .map(|(stream, data, records)| HubImportItem {
        index: usize::from(stream == B),
        session_ref: id,
        stream,
        end_offset: data.len() as u64,
        digest: <sha2::Sha256 as sha2::Digest>::digest(data).into(),
        floor: 0,
        chaining: RunningSha256::new().chaining_value(),
        tail: &[],
        records,
        seq_head: 9,
    });
    assert_eq!(
        store
            .install_hub_manifest(cut, &items, HUB_MANIFEST_FILE)
            .unwrap(),
        HubManifestInstall::Ready
    );
    assert!(store
        .import_hub_takeover_stream(cut, &items[0], HUB_STREAM_FILE, 1024, || Ok(
            std::io::Cursor::new(b"first")
        ))
        .unwrap());
    assert_eq!(store.session_wal_page(id, 1, 8).unwrap().len(), 1);
    // Exercise both scheduler eligibility lists: a local-authority row may
    // predate the fence installed when the receiver verifies the manifest.
    store.mark_session_local_authority(id).unwrap();
    request_session_flush(&state, id).unwrap();
    proxy.take_requests();
    for (abort, expected) in [
        (false, "cut_pending_handoff"),
        (true, "container_handed_off"),
    ] {
        if abort {
            cut_command(&state, "cut.abort", cut).unwrap();
        }
        state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
        assert_eq!(
            state
                .drive_session_writer_once(&observed, &keys, id, true)
                .err()
                .expect("writer must refuse")
                .0,
            expected
        );
        let rejected = store.put_writer_uploaded_through(id, 1).unwrap_err();
        assert!(rejected.to_string().contains(expected), "{rejected}");
        let rejected = store
            .complete_session_cas_v3(id, b"request", [7; 16], 1, &[], b"{}")
            .unwrap_err();
        assert!(rejected.to_string().contains(expected), "{rejected}");
        assert!(store.session_protected_union(id).unwrap().is_none());
        assert_eq!(store.writer_uploaded_through(id).unwrap(), None);
        assert_eq!(store.session_wal_page(id, 1, 8).unwrap().len(), 1);
        assert!(
            proxy.take_requests().is_empty(),
            "writer must make no per-session call: {expected}"
        );
    }
    close_state_and_remove_dir(state, &path);
}

#[test]
fn ordinary_writer_resumes_a_forced_take_without_retiring_the_accepted_import() {
    recover_forced_take(false);
}

#[test]
fn restart_recovery_preserves_forced_origin_and_accepted_import() {
    recover_forced_take(true);
}

fn recover_forced_take(restart: bool) {
    use session::lease_driver::{CloudLeaseTransport, LeaseDriver};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xce; 16];
    let cut = [0xcf; 16];
    let Some((worker, path, state, target, _)) = held_fixture(3, id) else {
        return;
    };
    let _clock = super::scheduler::RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    let keys = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    target.ensure_worker_token(&keys).unwrap();
    take_in_place_hub_stream(&state, &path, cut, id, &[b"accepted"], ([1; 16], [4; 16]));
    cut_command(&state, "cut.accept", cut).unwrap();
    // Leave the durable state a process crash after the forced acquire, but
    // before activation, would leave for the normal scheduler to recover.
    LeaseDriver::load(
        store,
        id,
        CloudLeaseTransport {
            target: target.clone(),
            account_id: keys.account_id,
            session_ref: id,
            holder: keys.device_pseudonym,
        },
    )
    .unwrap()
    .acquire_takeover(true)
    .unwrap();
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::TakeoverVerify
    );
    assert_eq!(store.accepted_hub_import_cut(id).unwrap(), Some(cut));
    if restart {
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x78; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1));
        let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
        let observed = cloud::CloudTarget::new(proxy.url(), target.jwt, None);
        state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
        let requests = proxy.take_requests();
        assert!(requests.iter().any(|request| request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.container_bind")));
        assert!(!requests.iter().any(|request| request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.container_take" || b["force"] == true)));
    } else {
        state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    }
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    assert_eq!(store.accepted_hub_import_cut(id).unwrap(), Some(cut));
    close_state_and_remove_dir(state, &path);
}

#[test]
fn token_read_uses_one_snapshot_for_the_signed_head_and_header_interval() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xd0; 16];
    let Some((worker, path, state, target, _)) = held_fixture(3, id) else {
        return;
    };
    let keys = state.enrollment().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    admit(&state, id, A, 0, b"record").unwrap();
    state
        .drive_session_writer(&target, &keys, id, true)
        .unwrap();

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt, None);
    observed.ensure_worker_token(&keys).unwrap();
    let cache = session_door::read_cache(&state, &keys, id).unwrap();
    for cache in [None, Some(&cache)] {
        let mut snapshots = 0;
        proxy.take_requests();
        proxy.set_fault(Some(Box::new(move |request| {
            if request
                .json_body
                .as_ref()
                .is_some_and(|body| body["operation"] == "v3.container_read")
            {
                snapshots += 1;
                // A second snapshot after a fold could name a different head
                // and omit the interval that authenticates the first one.
                return (snapshots > 1).then_some(ProxyFault::InternalError);
            }
            None
        })));
        let (_, token) = read_current_session_token_classified(
            &observed,
            &keys,
            id,
            cache,
            crate::ObjectReadCaller::Other,
        )
        .unwrap()
        .unwrap();
        assert_eq!(token.body.last_seq, 1);
        assert_eq!(
            proxy
                .take_requests()
                .iter()
                .filter(|r| {
                    r.json_body
                        .as_ref()
                        .is_some_and(|body| body["operation"] == "v3.container_read")
                })
                .count(),
            1
        );
    }
    close_state_and_remove_dir(state, &path);
}

pub(super) fn sealed_hub_source(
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
    record_hub_source_published(store, cut, author, receiver);
}

pub(super) fn record_hub_source_published(
    store: &EngramStore,
    cut: [u8; 16],
    author: [u8; 16],
    receiver: [u8; 16],
) {
    for name in [HUB_STREAM_FILE, HUB_MANIFEST_FILE] {
        assert!(store.record_hub_source_object(cut, name).unwrap());
        assert!(store.record_hub_source_chunk(cut, name, 1).unwrap());
        assert!(store.complete_hub_source_object(cut, name).unwrap());
    }
    let identity = engram_core::hub_cut::CutIdentity {
        author_box: author,
        cut_id: cut,
        receiver_box: receiver,
    };
    let public = x25519_dalek::x25519([8; 32], x25519_dalek::X25519_BASEPOINT_BYTES);
    let sealed_key = engram_core::hub_cut::seal_key(&[0; 32], &identity, &public).unwrap();
    assert!(store
        .finish_hub_source_upload(cut, [0; 32], &sealed_key.to_bytes())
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
                r.get::<_, i64>(0)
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
        drop((first_db, second_db));
        close_state_and_remove_dir(first, &first_path);
        close_state_and_remove_dir(second, &second_path);
    }
}

#[test]
fn hub_and_unknown_cut_reads_do_not_contact_the_worker() {
    use engram_core::cut::CutItem;
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [0xa1; 16];
    let Some((worker, source_path, source, _, _)) = held_fixture(3, session) else {
        return;
    };
    let (path, mut receiver) = ceremony_test_state();
    let keys = fold_scale_worker::second_device(&worker, &source);
    install_enrollment(&receiver, &keys);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    receiver.settings.test_cloud_url(&proxy.url());
    let mut sha = RunningSha256::new();
    sha.update(b"data");
    let item = CutItem {
        session_ref: session,
        stream: A.into(),
        end_offset: 4,
        digest: sha.finish(),
    };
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
    let hub_in = [0xa3; 16];
    take_verified_hub_stream(&receiver, hub_in, session, &[b"data"], ([1; 16], [4; 16]));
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
    for method in [
        "cut.read",
        "cut.status",
        "cut.abort",
        "cut.accept",
        "cut.handoff",
        "cut.release",
    ] {
        assert_eq!(
            command(&receiver, method, miss).unwrap_err()["error"],
            "not_found"
        );
    }
    assert_eq!(
        session_read(&receiver, miss).unwrap_err()["error"],
        "cut_not_published"
    );
    assert!(proxy.take_requests().is_empty(), "unknown cuts stay local");
    for restart in [false, true] {
        if restart {
            drop(receiver);
            receiver = ceremony_test_state_at(path.clone()).1;
            receiver.settings.test_cloud_url(&proxy.url());
        }
        assert_eq!(
            command(&receiver, "cut.accept", miss).unwrap_err()["error"],
            "not_found"
        );
        assert_eq!(
            admit(&receiver, session, A, 4, b"!").unwrap_err()["error"],
            "container_handed_off"
        );
    }
    assert!(proxy.take_requests().is_empty());
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

/// A computer that comes back into the backup has conversations that the cloud
/// still counts as another device's. Asking for them must not become a loop,
/// although the check of the other device's history wakes the scheduler.
#[test]
fn a_conversation_that_another_device_holds_is_asked_for_after_a_pause() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x9d; 16];
    let Some((worker, source_path, source, target, _params)) = held_fixture(3, id) else {
        return;
    };
    session_fix_acquire(&source, &target, id);
    let (path, receiver) = ceremony_test_state();
    let store = receiver.store.as_ref().unwrap();
    import_floor(&path, store, id, A, b"held", 3);
    let receiver_keys = fold_scale_worker::second_device(&worker, &source);
    install_enrollment(&receiver, &receiver_keys);
    // Adding the second device moved the account's history on.
    let source_keys = source.enrollment().unwrap();

    let checks = Arc::new(AtomicUsize::new(0));
    let mut scheduler = SessionWriterScheduler::default();
    scheduler.before_verification = Some({
        let checks = Arc::clone(&checks);
        Arc::new(move || {
            checks.fetch_add(1, Ordering::SeqCst);
        })
    });
    let now = session_wall_now_ms();
    let mut tick_at = |ms: u64| {
        cloud::SESSION_TEST_NOW_MS.set(Some(now + ms));
        receiver.session_writer_scheduler_tick(&target, &mut scheduler);
        checks.load(Ordering::SeqCst)
    };
    assert_eq!([0, 10, 20].map(&mut tick_at), [1, 1, 1]);
    assert_eq!([31_000, 31_010].map(&mut tick_at), [2, 2]);
    assert_eq!([62_000, 92_000].map(&mut tick_at), [2, 3], "a longer pause");
    assert_eq!(store.locally_held_containers().unwrap(), [id]);

    // The other device lets go.
    cloud::SESSION_TEST_NOW_MS.set(None);
    target.ensure_worker_token(&source_keys).unwrap();
    release(&source, &target, id);
    let mut scheduler = SessionWriterScheduler::default();
    receiver.session_writer_scheduler_tick(&target, &mut scheduler);
    receiver.session_writer_scheduler_tick(&target, &mut scheduler);
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    assert!(store.locally_held_containers().unwrap().is_empty());
    receiver.session_background.uploads.wait_until_idle();
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

/// Binding containers held under local authority runs any history
/// verification as a job on the verification queue, never on the writer tick:
/// a walk on the tick would hold every other session's recovery and uploads.
/// The verification hook blocks every job, so a tick that returns while the
/// jobs wait proves it did not verify on its own thread.
#[test]
fn binding_held_sessions_verifies_through_the_queue_not_on_the_tick() {
    use std::sync::{Arc, Condvar, Mutex};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, source_path, source, target, _params)) = held_fixture(3, [0x9a; 16]) else {
        return;
    };
    let (path, receiver) = ceremony_test_state();
    let held = [[0x9b; 16], [0x9c; 16]];
    let store = receiver.store.as_ref().unwrap();
    for id in held {
        import_floor(&path, store, id, A, b"held", 3);
    }
    let receiver_keys = fold_scale_worker::second_device(&worker, &source);
    install_enrollment(&receiver, &receiver_keys);
    let receiver = Arc::new(receiver);

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut scheduler = SessionWriterScheduler::default();
    scheduler.before_verification = Some({
        let gate = Arc::clone(&gate);
        Arc::new(move || {
            let (open, changed) = &*gate;
            let _open = changed
                .wait_while(open.lock().unwrap(), |open| !*open)
                .unwrap();
        })
    });
    receiver.session_writer_scheduler_tick_detached(&target, &mut scheduler);
    let store = receiver.store.as_ref().unwrap();
    let jobs = &receiver.session_background.verification;
    let queued: Vec<bool> = held.iter().map(|id| jobs.is_scheduled(*id)).collect();
    let states: Vec<_> = held
        .iter()
        .map(|id| store.get_lease_state(*id).unwrap().map(|row| row.state))
        .collect();
    {
        let (open, changed) = &*gate;
        *open.lock().unwrap() = true;
        changed.notify_all();
    }
    jobs.wait_until_idle();
    receiver.session_background.uploads.wait_until_idle();
    assert_eq!(
        queued,
        [true, true],
        "the tick must hand each held session's verification to the queue; lease states {states:?}"
    );
    assert_eq!(
        states,
        [
            Some(LeaseState::TakeoverVerify),
            Some(LeaseState::TakeoverVerify)
        ],
        "no session may finish verifying on the tick thread"
    );

    // The queued jobs verified the sessions; the next tick completes the bind.
    scheduler.before_verification = None;
    receiver.session_writer_scheduler_tick(&target, &mut scheduler);
    for id in held {
        assert_eq!(
            store.get_lease_state(id).unwrap().unwrap().state,
            LeaseState::Active
        );
    }
    assert!(store.locally_held_containers().unwrap().is_empty());
    receiver.session_background.uploads.wait_until_idle();
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}
