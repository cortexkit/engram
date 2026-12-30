use crate::test_support::*;
use crate::*;
use engram_worker_harness::proxy::RecordingProxy;
use serde_json::Value;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug)]
enum Clear {
    Unenroll,
    Wipe,
    Purge,
}

impl Clear {
    /// Supply the cloud completion evidence without wiping the test Worker's
    /// head; that head is needed to check what the paused writer committed.
    fn prepare(self, state: &EngramState, mut params: Value) -> (&'static str, Value) {
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        match self {
            Self::Unenroll => {
                state
                    .keystore
                    .as_ref()
                    .unwrap()
                    .mark_cloud_purged()
                    .unwrap();
                (
                    UNENROLL_OP,
                    json!({"confirmPhrase":"delete my local engram enrollment"}),
                )
            }
            Self::Wipe => {
                store
                    .prepare_backup_wipe(ks.account_id, b"completed wipe act", false)
                    .unwrap();
                let journal = store.backup_wipe_journal().unwrap().unwrap();
                store.advance_backup_wipe(&journal, None).unwrap();
                (BACKUP_WIPE_OP, params)
            }
            Self::Purge => {
                // The deleted account cannot mint a token. The account JWT's
                // state read then witnesses that the account is gone.
                let responses = std::iter::once((403, "device refused".into()))
                    .chain(std::iter::repeat_n(
                        (200, json!({"roster":[]}).to_string()),
                        4,
                    ))
                    .collect();
                let (url, _) = health_double(responses);
                params["workerUrl"] = json!(url);
                params["confirmPhrase"] = json!("delete my cloud backups permanently");
                (PURGE_OP, params)
            }
        }
    }
}

#[test]
fn lifecycle_clear_waits_for_first_bind_before_any_lease_row_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let account = [0xe0; 16];
    let session = [0xe1; 16];
    let Some((_worker, path, state, target, params)) = session_fix_worker(account) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    store
        .append_session_local_record(session, "reserved:mc", 0, 3, |offset| {
            session::records::encode(&session::records::Record {
                stream: "reserved:mc".into(),
                offset,
                bytes: b"abc".to_vec(),
            })
        })
        .unwrap();
    let ks = state.enrollment().unwrap();
    target.ensure_worker_token(&ks).unwrap();
    let lane = state.session_lane_for(session);
    let guard = lane.lock().unwrap();
    assert!(store.get_lease_state(session).unwrap().is_none());
    assert!(session::device_lease::read(&target, ks.account_id, session)
        .unwrap()
        .1
        .is_none());
    let (method, params) = Clear::Unenroll.prepare(&state, params);
    std::thread::scope(|scope| {
        let (done, finished) = mpsc::channel();
        let state = &state;
        let clear = scope.spawn(move || {
            let result = dispatch_management_op(state, method, &params);
            done.send(()).unwrap();
            result
        });
        let early = finished.recv_timeout(Duration::from_millis(400));
        if early.is_ok() {
            drop(guard);
            panic!("clear overtook first bind before its lease row existed");
        }
        session_fix_acquire(state, &target, session);
        session_fix_pub(state, session, engram_store::LeasePubOk::Ok);
        state
            .drive_session_writer(&target, &ks, session, true)
            .unwrap();
        assert_eq!(store.writer_uploaded_through(session).unwrap(), Some(1));
        let (_, token) =
            read_current_session_token(&target, &ks, session, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        assert_eq!(token.body.last_seq, 1);
        drop(guard);
        assert_eq!(clear.join().unwrap().unwrap()["unenrolled"], true);
    });
    assert_eq!(store.get_lease_state(session).unwrap(), None);
    assert_eq!(store.writer_uploaded_through(session).unwrap(), None);
    assert_eq!(store.session_sequence_floor(session).unwrap(), 1);
    assert_eq!(
        door_admit(&state, session, 3, b"d").unwrap()["durableOffset"],
        4
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn lifecycle_clears_wait_for_cloud_cas_and_preserve_local_tables_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (i, operation) in [Clear::Unenroll, Clear::Wipe, Clear::Purge]
        .into_iter()
        .enumerate()
    {
        let id = [0xf0 + i as u8; 16];
        let Some((worker, path, state, target, params)) = session_fix_worker(id) else {
            return;
        };
        let store = state.store.as_ref().unwrap();
        let ks = state.enrollment().unwrap();
        seed_inventory(&state, &path);
        let before = kept_rows(&path);
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"abc").unwrap();
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let observed = cloud::CloudTarget::new(
            proxy.url(),
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        observed.ensure_worker_token(&ks).unwrap();
        session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
        let (entered, blocked) = mpsc::channel();
        let (resume, continued) = mpsc::channel();
        let mut first = true;
        proxy.set_fault(Some(Box::new(move |request| {
            if request
                .json_body
                .as_ref()
                .is_some_and(|body| body["operation"] == "v3.session_cas")
                && std::mem::take(&mut first)
            {
                entered.send(()).unwrap();
                continued.recv_timeout(WAIT).unwrap();
            }
            None
        })));
        std::thread::scope(|scope| {
            let pass = scope.spawn(|| {
                let lane = state.session_lane_for(id);
                let _lane = lane.lock().unwrap();
                state
                    .drive_session_writer(&observed, &ks, id, true)
                    .unwrap();
                assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(1));
                assert_eq!(read_fold_journal(store, id).unwrap().confirmed_last_seq, 1);
                let (_, token) =
                    read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                        .unwrap()
                        .unwrap();
                assert_eq!(token.body.last_seq, 1);
            });
            blocked.recv_timeout(WAIT).unwrap();
            let (method, params) = operation.prepare(&state, params);
            let (done, finished) = mpsc::channel();
            let state = &state;
            let clear = scope.spawn(move || {
                let result = dispatch_management_op(state, method, &params);
                done.send(()).unwrap();
                result
            });
            let early = finished.recv_timeout(Duration::from_millis(400));
            resume.send(()).unwrap();
            assert!(
                early.is_err(),
                "{operation:?} overtook the paused writer CAS"
            );
            pass.join().unwrap();
            clear.join().unwrap().unwrap();
        });
        assert_eq!(
            store.writer_uploaded_through(id).unwrap(),
            None,
            "{operation:?}"
        );
        assert_eq!(read_fold_journal(store, id).unwrap().confirmed_last_seq, 0);
        assert!(store.get_lease_state(id).unwrap().is_none());
        assert_eq!(store.session_sequence_floor(id).unwrap(), 1);
        assert_eq!(store.session_cut_fence([2; 16]).unwrap(), None);
        assert!(store.session_cut([7; 16]).unwrap().is_none());
        assert!(store.session_cut([9; 16]).unwrap().is_some());
        assert_eq!(
            door_admit(&state, [1; 16], 3, b"d").unwrap_err()["error"],
            "container_handed_off"
        );
        for ((table, rows), (after_table, after)) in before.into_iter().zip(kept_rows(&path)) {
            assert_eq!(table, after_table);
            assert!(
                rows.iter().all(|row| after.contains(row)),
                "{operation:?} lost rows from {table}"
            );
        }
        close_state_and_remove_dir(state, &path);
    }
}

fn seed_inventory(state: &EngramState, path: &Path) {
    build_session_door_state(state);
    let store = state.store.as_ref().unwrap();
    store
        .resolve_session_cut([7; 16], engram_store::CutState::Published, None)
        .unwrap();
    store.start_cut_handoff([7; 16]).unwrap();
    store.mark_session_local_authority([1; 16]).unwrap();
    store.raise_session_sequence_floor([1; 16], 1).unwrap();
    // The hub driver isn't needed to exercise a clear of already-persisted
    // hub coordination. Give every kept table a real row, including the
    // source latch, a receiver fence and a pending delete.
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute_batch(
        &format!("UPDATE session_cuts SET route='hub',receiver=zeroblob(16) WHERE cut_id=X'09090909090909090909090909090909';
         INSERT INTO {floors} SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM {index} WHERE session_ref=X'01010101010101010101010101010101';
         INSERT INTO session_local_only_floors SELECT session_ref,stream FROM {floors};
         INSERT INTO session_hub_latches SELECT session_ref,cut_id FROM session_handed_off WHERE cut_id=X'09090909090909090909090909090909';
         INSERT INTO session_hub_upload_jobs(cut_id,state) SELECT cut_id,'uploading' FROM session_cuts WHERE route='hub';
         INSERT INTO session_hub_object_tokens(cut_id,name,chunk_token) SELECT cut_id,'stream','1234567890123456789012' FROM session_hub_upload_jobs;
         INSERT INTO session_hub_handoff_progress(cut_id,session_ref,state) SELECT cut_id,session_ref,'released' FROM session_hub_latches;
         INSERT INTO session_hub_takeover_jobs(cut_id,author,manifest_sha256,sealed_key,phase,job_state) SELECT cut_id,zeroblob(16),zeroblob(32),zeroblob(81),'importing','running' FROM session_hub_upload_jobs;
         INSERT INTO session_hub_takeover_streams(cut_id,object_index,state) SELECT cut_id,0,'pending' FROM session_hub_takeover_jobs;
         INSERT INTO session_hub_object_receipts SELECT cut_id,'manifest','1234567890123456789012' FROM session_hub_takeover_jobs;
         INSERT INTO session_hub_receiver_fences SELECT cut_id,zeroblob(16) FROM session_hub_takeover_jobs;
         INSERT INTO session_hub_receiver_reservations SELECT * FROM session_hub_receiver_fences;
         INSERT INTO session_hub_payload_pins SELECT * FROM session_hub_receiver_fences;
         INSERT INTO session_accepted_hub_imports SELECT X'03030303030303030303030303030303',cut_id FROM session_hub_takeover_jobs;
         INSERT INTO session_hub_outstanding_deletes SELECT cut_id,name,chunk_token,0,1 FROM session_hub_object_receipts;", floors = engram_store::test_history_tables().floors, index = engram_store::test_history_tables().index),
    ).unwrap();
}

type TableRows = Vec<Vec<rusqlite::types::Value>>;

fn kept_rows(path: &Path) -> Vec<(&'static str, TableRows)> {
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    [
        engram_store::test_history_tables().records,
        engram_store::test_history_tables().offsets,
        engram_store::test_history_tables().floors,
        engram_store::test_history_tables().index,
        "session_sequence_floors",
        "session_local_authority",
        "session_local_only_floors",
        "session_hub_latches",
        "session_hub_upload_jobs",
        "session_hub_object_tokens",
        "session_hub_handoff_progress",
        "session_hub_takeover_jobs",
        "session_hub_takeover_streams",
        "session_hub_object_receipts",
        "session_hub_receiver_fences",
        "session_hub_receiver_reservations",
        "session_hub_payload_pins",
        "session_accepted_hub_imports",
        "session_hub_outstanding_deletes",
    ]
    .into_iter()
    .map(|table| {
        let mut select = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let width = select.column_count();
        let rows: TableRows = select
            .query_map([], |row| (0..width).map(|i| row.get(i)).collect())
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(!rows.is_empty(), "{table} was not exercised");
        (table, rows)
    })
    .collect()
}

#[test]
fn lifecycle_backup_wipe_reuploads_held_history_with_its_signed_floor_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [0xe5; 16];
    let trimmed = [0xe6; 16];
    let Some((worker, path, state, target, mut params)) = session_fix_worker_with_bindings(
        session,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    let ks = state.enrollment().unwrap();
    for id in [session, trimmed] {
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"old").unwrap();
        door_admit(&state, id, 3, b"kept").unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(2));
    }
    // Keep the index/digest but remove one uploaded WAL payload, as pruning
    // does. The clear must move the local floor before it drops cloud coverage.
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .execute(
            &format!(
                "DELETE FROM {records} WHERE session_ref=?1 AND seq=1",
                records = engram_store::test_history_tables().records
            ),
            [&trimmed[..]],
        )
        .unwrap();

    params["fresh"] = json!(true);
    let draining = dispatch_management_op(&state, BACKUP_WIPE_OP, &params).unwrap();
    assert_eq!(draining["status"], "draining", "{draining}");
    let deadline = draining["readyAtMs"].as_u64().unwrap();
    let client = worker.client_for_account(ks.account_id).unwrap();
    let drained = (0..16).any(|_| {
        let response = client
            .post_v2_with_header(
                ks.account_id,
                "test-v3?quiet_wipe=1",
                &json!({"operation":"wipe_fixture","data":{"action":"drain"}}),
                engram_worker_harness::V2Credential::AccountJwt,
                "x-engram-test-now-ms",
                &deadline.to_string(),
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        response.json().unwrap()["drained"] == true
    });
    assert!(drained);
    params["fresh"] = json!(false);
    let wiped = dispatch_management_op(&state, BACKUP_WIPE_OP, &params).unwrap();
    assert_eq!(wiped["complete"], true, "{wiped}");
    assert!(wiped["detail"]
        .as_str()
        .unwrap()
        .contains("locally held sessions will be uploaded again"));
    let ks = state.enrollment().unwrap();
    assert!(!ks.cloud_purged);
    for id in [session, trimmed] {
        assert!(store.get_lease_state(id).unwrap().is_none());
        assert!(store.writer_uploaded_through(id).unwrap().is_none());
        assert_eq!(store.session_sequence_floor(id).unwrap(), 2);
    }
    target.ensure_worker_token(&ks).unwrap();
    assert!(session::device_lease::read(&target, ks.account_id, session)
        .unwrap()
        .1
        .is_none());
    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    let (_, token) =
        read_current_session_token(&target, &ks, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(token.body.last_seq, 2);
    assert_eq!(store.writer_uploaded_through(session).unwrap(), Some(2));
    assert_eq!(
        door_admit(&state, session, 7, b"!").unwrap()["durableOffset"],
        8
    );
    assert_eq!(store.session_wal_watermark(session).unwrap(), 3);

    let (_, token) =
        read_current_session_token(&target, &ks, trimmed, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(token.body.last_seq, 2);
    let signed = session::state::read_authenticated_commit(
        &target,
        &ks,
        token.body.folded_commit.as_ref().unwrap(),
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    let engram_core::commit::DecodedSessionCommit::V2(signed) = signed else {
        panic!("trimmed first copy must sign its floor");
    };
    let s = &signed.body.streams[0];
    assert_eq!((s.floor, s.end), (3, 7));
    assert_eq!(s.sha_tail, b"old");
    assert_eq!(store.writer_uploaded_through(trimmed).unwrap(), Some(2));
    assert!(!store
        .session_floor_is_local_only(trimmed, "reserved:mc")
        .unwrap());
    let read = |from| {
        session_door::execute(
            &state,
            "reserved:mc",
            "session.read",
            &json!({
                "sessionRef":hex16(&trimmed), "fromOffset":from, "limit":4,
            }),
        )
    };
    assert_eq!(read(0).unwrap_err()["error"], "below_floor");
    assert_eq!(read(3).unwrap()["bytes"], "6b657074");
    assert_eq!(
        door_admit(&state, trimmed, 7, b"!").unwrap()["durableOffset"],
        8
    );
    assert_eq!(store.session_wal_watermark(trimmed).unwrap(), 3);
    close_state_and_remove_dir(state, &path);
}
