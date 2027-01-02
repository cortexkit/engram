use super::*;
use crate::{
    cut_ops,
    hub_objects::memory::{Fault, Gate, MemoryHubObjects, Operation},
    session_door,
};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

pub(crate) mod cut_owner;

const AUTHOR: [u8; 16] = [1; 16];
const RECEIVER: [u8; 16] = [2; 16];
pub(super) const SESSION: [u8; 16] = [3; 16];
pub(super) const ID: [u8; 16] = [4; 16];
pub(super) const A: &str = "reserved:a";

#[tokio::test]
async fn delayed_hub_acks_fill_but_do_not_exceed_the_upload_window() {
    use crate::hub_objects::tests::{
        nats::{create_ready_stream, cuts_config, Federation},
        object, SENDER,
    };
    use futures_util::StreamExt;

    let federation = Federation::launch().await;
    let _stream = create_ready_stream(&federation, cuts_config()).await;
    let hub = federation.hub(SENDER).await;
    let object = object(1);
    let probe = hub.delay_chunk_acks();
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    seal(&state, ID, &[]).unwrap();

    let frames = stream::iter((0..17).map(|i| Ok(vec![i; FRAME_WIRE_LEN])));
    write_object(store, &hub, ID, object.clone(), frames)
        .await
        .unwrap();

    assert_eq!(probe.peak(), 8, "peak outstanding publish acknowledgements");
    let mut object = hub.get(&object).await.unwrap();
    for i in 0..17 {
        assert_eq!(
            object.chunks.next().await.unwrap().unwrap(),
            vec![i; FRAME_WIRE_LEN]
        );
    }
    assert!(object.chunks.next().await.is_none());
    assert_eq!(
        source_status(store, ID).unwrap()["upload"]["bytes"],
        17 * FRAME_WIRE_LEN
    );
}

#[test]
fn idle_daemon_with_600_settled_sessions_runs_under_50_statements_per_minute() {
    idle_daemon_with_600_sessions("inactive", None);
}

#[test]
fn idle_daemon_with_600_lapsed_sessions_runs_under_50_statements_per_minute() {
    idle_daemon_with_600_sessions("local_only", Some("expired"));
}

fn idle_daemon_with_600_sessions(lease_state: &str, loss_cause: Option<&str>) {
    use rusqlite::trace::TraceEvent;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = crate::test_support::enrolled_local_state();
    let state = Arc::new(state);
    let store = state.store.as_ref().unwrap();
    let mut db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    let tx = db.transaction().unwrap();
    for session in 0..600u16 {
        let mut id = [0xaa; 16];
        id[..2].copy_from_slice(&session.to_le_bytes());
        tx.execute(
            "INSERT INTO lease_state(session_ref,state,classification_term,updated_at,loss_cause)
             VALUES(?1,?2,1,0,?3)",
            rusqlite::params![id, lease_state, loss_cause],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO writer_fold_state(session_ref,fold_recovery_journal) VALUES(?1,?2)",
            rusqlite::params![id, b"{\"idle_release_term\":1}".as_slice()],
        )
        .unwrap();
    }
    let now = crate::unix_now_secs();
    for day in (0..365u16).rev() {
        let mut id = [0xbb; 16];
        id[..2].copy_from_slice(&day.to_le_bytes());
        let captured = now - 60 - i64::from(day) * 86_400;
        tx.execute("INSERT INTO generations(pub_id,commit_hash,manifest_object_id,entry_count,staged_bytes,published,created_at,published_at) VALUES(?1,zeroblob(32),zeroblob(16),40,0,1,?2,?2)", rusqlite::params![id, captured]).unwrap();
    }
    tx.commit().unwrap();
    let verify = state
        .scheduled_verify_tick(&json!({}), u64::try_from(now).unwrap(), false)
        .expect("seed a skipped verify before the idle window");
    assert_eq!(
        verify.outcome,
        engram_store::ScheduledVerifyOutcome::Skipped
    );

    let count = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&count);
    let duration = Duration::from_secs(605);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    store
        .with_test_sql_trace(
            move |event| {
                if matches!(event, TraceEvent::Stmt(..)) {
                    observed.fetch_add(1, Ordering::Relaxed);
                }
            },
            || {
                runtime.block_on(async {
                    let tasks = [
                        tokio::spawn(crate::scheduler_loop(Arc::clone(&state))),
                        tokio::spawn(crate::session_scheduler_loop(Arc::clone(&state))),
                        tokio::spawn(run(Arc::clone(&state), Some(path.clone()))),
                        tokio::spawn(crate::archive::import::expiry_loop(Arc::clone(&state))),
                    ];
                    tokio::time::sleep(duration).await;
                    for task in tasks {
                        task.abort();
                        let _ = task.await;
                    }
                })
            },
        )
        .unwrap();
    let statements = count.load(Ordering::Relaxed);
    println!("{statements} SQLite statements in 605 simulated idle seconds ({lease_state})");
    assert!(statements > 0, "the trace did not see daemon SQL");
    assert!(statements * 60 < 50 * duration.as_secs() as usize);

    drop(db);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_new_source_cut_wakes_the_idle_uploader_before_the_safety_poll() {
    let (_dir, _, state) = setup();
    let state = Arc::new(state);
    let task = tokio::spawn({
        let state = Arc::clone(&state);
        async move { run_uploads(&state, state.store.as_ref().unwrap()).await }
    });
    tokio::time::sleep(Duration::from_secs(2)).await;
    let store = state.store.as_ref().unwrap();
    seal(&state, ID, &[]).unwrap();
    assert!(store.hub_source_upload_pending(ID).unwrap());

    // This fixture has no hub registration. A cut that waits for another
    // attempt proves the uploader tried it, without needing a live key service
    // or object store.
    let attempted = || source_status(store, ID).unwrap()["upload"]["detail"] == "hub connect";
    tokio::time::timeout(Duration::from_millis(900), async {
        while !attempted() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("a committed cut must wake the uploader before the safety poll");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn s14_delete_pass_backoff_doubles_caps_and_resets() {
    let wake = Arc::new(Notify::new());
    let (tx, mut passes) = tokio::sync::mpsc::unbounded_channel();
    let driver = tokio::spawn({
        let wake = Arc::clone(&wake);
        async move {
            let mut pass = 0;
            run_delete_passes(&wake, || {
                tx.send(tokio::time::Instant::now()).unwrap();
                pass += 1;
                std::future::ready(if pass == 12 {
                    Ok(true)
                } else {
                    Err(HubError::Unavailable.into())
                })
            })
            .await;
        }
    });
    let mut last = passes.recv().await.unwrap();
    for seconds in [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300] {
        if seconds == 300 {
            // A newly queued delete cannot bypass an existing failure's delay.
            wake.notify_one();
        }
        let next = passes.recv().await.unwrap();
        assert_eq!(next - last, Duration::from_secs(seconds));
        last = next;
    }
    wake.notify_one();
    assert_eq!(
        passes.recv().await.unwrap(),
        last,
        "success allows an immediate wake"
    );
    assert_eq!(
        passes.recv().await.unwrap() - last,
        Duration::from_secs(1),
        "success resets backoff"
    );
    driver.abort();
    assert!(driver.await.unwrap_err().is_cancelled());
}

#[derive(Default)]
pub(super) struct FixtureHub {
    objects: MemoryHubObjects,
    key_calls: std::sync::atomic::AtomicUsize,
    key_error: Mutex<Option<hub_keys::PeerKeyError>>,
}

#[async_trait::async_trait]
impl HubAccess for FixtureHub {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        Ok(&self.objects)
    }

    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], hub_keys::PeerKeyError> {
        assert_eq!(receiver, RECEIVER);
        self.key_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(error) = self.key_error.lock().unwrap().take() {
            return Err(error);
        }
        Ok(x25519_dalek::x25519(
            [8; 32],
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ))
    }
}

pub(super) fn setup() -> (
    crate::session::TestDirectory,
    StorageDescriptor,
    EngramState,
) {
    let mut unique = [0; 16];
    getrandom::getrandom(&mut unique).unwrap();
    let dir = crate::session::TestDirectory(
        std::env::temp_dir().join(format!("hub-cut-{}", crate::hex16(&unique))),
    );
    std::fs::create_dir_all(&dir.0).unwrap();
    let descriptor = StorageDescriptor {
        module_id: "engram".into(),
        storage_namespace: "engram".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.0.join("store.db").to_string_lossy().into(),
        },
    };
    let state = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    (dir, descriptor, state)
}

pub(super) fn append(store: &EngramStore, stream: &str, bytes: &[u8]) -> CutItem {
    append_to(store, SESSION, stream, bytes)
}

pub(super) fn append_to(
    store: &EngramStore,
    session: [u8; 16],
    stream: &str,
    bytes: &[u8],
) -> CutItem {
    store
        .append_session_record(session, stream, Some(0), bytes.len() as u64, |offset| {
            crate::session::records::encode(&crate::session::records::Record {
                stream: stream.into(),
                offset,
                bytes: bytes.to_vec(),
            })
        })
        .unwrap();
    CutItem {
        session_ref: session,
        stream: stream.into(),
        end_offset: bytes.len() as u64,
        digest: Sha256::digest(bytes).into(),
    }
}

/// The files of a sealed cut, manifest last, from what the receiver is given.
fn sealed_objects(id: [u8; 16], status: &Value, streams: usize) -> Vec<ObjectRef> {
    let identity = CutIdentity {
        author_box: AUTHOR,
        cut_id: id,
        receiver_box: RECEIVER,
    };
    let key = hub_cut::SealedKey::from_hex(status["sealedKey"].as_str().unwrap()).unwrap();
    (0..streams)
        .map(ObjectIndex::Stream)
        .chain([ObjectIndex::Manifest])
        .map(|index| ObjectRef::new(&identity, &key, index))
        .collect()
}

fn owed_objects(store: &EngramStore) -> Vec<ObjectRef> {
    store
        .hub_outstanding_deletes()
        .unwrap()
        .iter()
        .map(|delete| ObjectRef::parse(&delete.name).unwrap())
        .collect()
}

fn params(id: [u8; 16], items: &[CutItem]) -> Value {
    json!({"cutId":crate::hex16(&id),"receiver":crate::hex16(&RECEIVER),"items":items.iter().map(|i| json!({
        "stream":i.stream,"sessionRef":crate::hex16(&i.session_ref),"endOffset":i.end_offset,"digest":crate::hex_bytes(&i.digest)
    })).collect::<Vec<_>>()})
}

pub(super) fn seal(state: &EngramState, id: [u8; 16], items: &[CutItem]) -> DoorResult<Value> {
    cut_ops::execute_with_identity(
        state,
        "reserved:entorhinal",
        "cut.seal",
        &params(id, items),
        || Ok(AUTHOR),
    )
}

fn read(state: &EngramState, id: [u8; 16], stream: &str, limit: usize) -> DoorResult<Value> {
    session_door::execute(
        state,
        stream,
        "session.read",
        &json!({"cutId":crate::hex16(&id),"sessionRef":crate::hex16(&SESSION),"fromOffset":0,"limit":limit}),
    )
}

fn assert_hub_work(descriptor: &StorageDescriptor) {
    let conn = db(descriptor);
    let mut q = conn
        .prepare(
            "SELECT c.cut_id,c.route,c.data,c.hub_work,
             EXISTS(SELECT 1 FROM session_hub_outstanding_deletes d WHERE d.cut_id=c.cut_id)
         FROM session_cuts c",
        )
        .unwrap();
    let mut rows = q.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        let id: Vec<u8> = row.get(0).unwrap();
        let route: String = row.get(1).unwrap();
        let cut: engram_store::CutRow =
            serde_json::from_slice(row.get_ref(2).unwrap().as_blob().unwrap()).unwrap();
        let indexed: i64 = row.get(3).unwrap();
        let delete: bool = row.get(4).unwrap();
        let upload =
            route == "hub" && cut.local && cut.state == CutState::Pending && !cut.abort_requested;
        assert_eq!(
            indexed,
            i64::from(upload) + 2 * i64::from(delete),
            "durable work for cut {}",
            crate::hex_bytes(&id)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn s15_aborted_cut_retries_deletes_after_restart_without_resealing() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let items = [append(store, A, b"payload")];
    let request = json!({"cutId":crate::hex16(&ID)});
    let call = |state: &EngramState, method: &str| {
        let response = cut_ops::execute(state, "reserved:entorhinal", method, &request);
        assert_hub_work(&descriptor);
        response
    };
    assert_eq!(seal(&state, ID, &items).unwrap()["state"], "pending");
    assert_hub_work(&descriptor);
    Driver::default().tick(store, &access).await.unwrap();
    assert_hub_work(&descriptor);
    let mut expected = params(ID, &items);
    expected["items"][0]["floor"] = json!(0);
    assert_eq!(
        call(&state, "cut.read").unwrap()["items"],
        expected["items"]
    );
    assert_eq!(
        read(&state, ID, A, 64).unwrap()["bytes"],
        crate::hex_bytes(b"payload")
    );

    let abort = json!({"outcome":"aborted","reservationDropped":true});
    assert_eq!(call(&state, "cut.abort").unwrap(), abort);
    assert_eq!(store.hub_outstanding_deletes().unwrap().len(), 2);
    let defer_delete = || {
        access
            .objects
            .inject(Operation::Release, Fault::Fail(HubError::Unavailable));
    };
    defer_delete();
    assert!(release_objects(store, &access).await.is_err());
    assert_eq!(store.hub_outstanding_deletes().unwrap().len(), 1);
    assert_hub_work(&descriptor);

    let answers = |state: &EngramState| {
        let mut answers = [
            "cut.status",
            "cut.read",
            "cut.handoff",
            "cut.release",
            "cut.abort",
            "cut.takeover",
            "cut.accept",
        ]
        .map(|method| call(state, method))
        .to_vec();
        answers.push(seal(state, ID, &items));
        assert_hub_work(&descriptor);
        answers.push(read(state, ID, A, 64));
        answers
    };
    let before_cleanup = answers(&state);
    assert_eq!(
        before_cleanup[0],
        Ok(json!({"state":"aborted","handoff":{"state":"not_started"}}))
    );
    assert_eq!(before_cleanup[1], Err(json!({"error":"cut_not_published"})));
    assert_eq!(before_cleanup[2], Err(json!({"error":"cut_not_published"})));
    assert_eq!(before_cleanup[3], Ok(abort.clone()));
    assert_eq!(before_cleanup[4], Ok(abort));
    assert_eq!(before_cleanup[5], Err(step_unavailable()));
    assert_eq!(before_cleanup[6], Err(step_unavailable()));
    assert_eq!(
        before_cleanup[7],
        Ok(json!({"state":"aborted","handoff":{"state":"not_started"},"cancelledFloors":[]}))
    );
    assert_eq!(
        before_cleanup[8],
        Err(json!({"error":"cut_takeover_closed"}))
    );
    drop(state);

    let restarted = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let store = restarted.store.as_ref().unwrap();
    assert_hub_work(&descriptor);
    store.recover_hub_source_uploads().unwrap();
    assert_eq!(store.hub_outstanding_deletes().unwrap().len(), 1);
    assert_hub_work(&descriptor);
    defer_delete();
    defer_delete();
    let wake = Notify::new();
    let (tx, mut passes) = tokio::sync::mpsc::unbounded_channel();
    tokio::select! {
        () = run_delete_passes(&wake, || async {
            let mut changed = false;
            let result = release_objects_observed(store, &access, &mut changed).await;
            assert_hub_work(&descriptor);
            tx.send((tokio::time::Instant::now(), result.is_ok(), store.hub_outstanding_deletes().unwrap().len())).unwrap();
            result.map(|()| changed)
        }) => unreachable!("the production delete loop does not exit"),
        () = async {
            let (first, false, 1) = passes.recv().await.unwrap() else { panic!("the first retry did not defer") };
            let (second, false, 1) = passes.recv().await.unwrap() else { panic!("the second retry did not defer") };
            let (third, true, 0) = passes.recv().await.unwrap() else { panic!("the third retry did not finish cleanup") };
            assert_eq!(second - first, Duration::from_secs(1));
            assert_eq!(third - second, Duration::from_secs(2));
        } => {}
    }

    let calls = access.objects.calls();
    assert_eq!(answers(&restarted), before_cleanup);
    assert_eq!(seal(&restarted, ID, &[]).unwrap_err()["error"], "id_reused");
    assert_hub_work(&descriptor);
    Driver::default().tick(store, &access).await.unwrap();
    assert_hub_work(&descriptor);
    assert_eq!(
        access.objects.calls(),
        calls,
        "terminal seal replay must not reupload or requeue deletes"
    );
    assert!(
        store.pending_hub_source_cuts().unwrap().is_empty(),
        "a cleaned-up terminal cut must leave the periodic upload set"
    );
}

#[tokio::test]
async fn seals_zero_one_and_three_streams_with_manifest_last_and_replays_after_restart() {
    for count in [0, 1, 3] {
        let (_dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let access = FixtureHub::default();
        let items: Vec<_> = (0..count)
            .map(|n| append(store, &format!("reserved:s{n}"), &[n as u8; 7]))
            .collect();
        assert_eq!(
            seal(&state, ID, &items).unwrap(),
            json!({"state":"pending","handoff":{"state":"not_started"},"upload":{"state":"queued","objects":0,"objectCount":count+1,"bytes":0},"cancelledFloors":[]})
        );
        assert!(store.cloud_session_cuts().unwrap().is_empty());
        assert!(state.enrollment().is_none());
        Driver::default().tick(store, &access).await.unwrap();
        let prefix = crate::hex16(&ID);
        let status = source_status(store, ID).unwrap();
        let expected = sealed_objects(ID, &status, count);
        assert_eq!(access.objects.published(), expected);
        assert_eq!(
            cut_ops::execute(
                &state,
                "reserved:entorhinal",
                "cut.status",
                &json!({"cutId":prefix})
            )
            .unwrap(),
            status
        );
        let cut = cut_ops::execute(
            &state,
            "reserved:entorhinal",
            "cut.read",
            &json!({"cutId":prefix}),
        )
        .unwrap();
        assert_eq!(cut["author"], crate::hex16(&AUTHOR));
        assert_eq!(cut["items"].as_array().unwrap().len(), count);
        let mut wire_bytes = 0;
        for object in &expected {
            wire_bytes += access.objects.info(object).await.unwrap().size;
        }
        assert_eq!(
            status,
            json!({"state":"sealed","handoff":{"state":"not_started"},"objectCount":count+1,"bytes":wire_bytes,
            "manifestSha256": status["manifestSha256"], "sealedKey":status["sealedKey"]})
        );
        assert!(wire_hex::decode::<32>(status["manifestSha256"].as_str().unwrap()).is_some());
        let sealed = status["sealedKey"].as_str().unwrap();
        assert_eq!(sealed.len(), 162);
        assert!(hub_cut::SealedKey::from_hex(sealed).is_ok());
        drop(state);
        let store = EngramStore::open(&descriptor).unwrap();
        store.recover_hub_source_uploads().unwrap();
        let state = EngramState {
            store: Some(store),
            ..Default::default()
        };
        let store = state.store.as_ref().unwrap();
        let calls = access.objects.calls();
        Driver::default().tick(store, &access).await.unwrap();
        assert_eq!(
            access.objects.calls(),
            calls,
            "sealed rows do not upload again"
        );
        assert_eq!(source_status(store, ID).unwrap(), status);
        let mut replay = cut_ops::execute(
            &state,
            "reserved:entorhinal",
            "cut.seal",
            &params(ID, &items),
        )
        .unwrap();
        assert_eq!(
            replay.as_object_mut().unwrap().remove("cancelledFloors"),
            Some(json!([]))
        );
        assert_eq!(replay, status);
        let mut changed = params(ID, &items);
        changed["receiver"] = json!(crate::hex16(&[7; 16]));
        assert_eq!(
            cut_ops::execute(&state, "reserved:entorhinal", "cut.seal", &changed).unwrap_err()
                ["error"],
            "id_reused"
        );
    }
}

#[tokio::test]
async fn oversized_upload_never_seals_a_key_or_publishes_and_repeated_failures_do_not_reserve() {
    let (_dir, _descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    access.objects.set_max_bytes(1);
    let item = append(store, A, b"payload");
    let mut driver = Driver::default();
    for n in 0..17 {
        let id = [n; 16];
        seal(&state, id, std::slice::from_ref(&item)).unwrap();
        driver.tick(store, &access).await.unwrap();
        assert_eq!(
            source_status(store, id).unwrap(),
            json!({"state":"failed","handoff":{"state":"not_started"},"upload":{"state":"failed","code":"hub_move_too_large","detail":"stream capacity","objects":0,"objectCount":2,"bytes":0},"failure":{"code":"hub_move_too_large","detail":"stream capacity"}})
        );
        assert!(store.session_cut_fence(SESSION).unwrap().is_none());
        assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    }
    assert_eq!(access.objects.calls(), vec![Operation::StreamInfo; 17]);
    assert_eq!(
        access.key_calls.load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert!(store.hub_outstanding_deletes().unwrap().is_empty());
}

#[test]
fn oversized_move_is_refused_at_seal_without_reading_payloads() {
    let (_dir, descriptor, mut state) = setup();
    state.hub_cuts.seal_size_limit = Some(5_000);
    let store = state.store.as_ref().unwrap();
    // Both streams' plaintext fits; their encrypted frames, metadata and
    // shared manifest push the move over the cap.
    let items = [
        append(store, A, &[7; 1_500]),
        append(store, "reserved:b", &[8; 1_500]),
    ];
    let refusal = seal(&state, ID, &items).unwrap_err();
    let body = session_door::error_body(refusal.clone());
    assert_eq!(body["code"], "hub_move_too_large");
    assert_eq!(body["detail"]["limitBytes"], 5_000);
    assert!(body["detail"]["sizeBytes"].as_u64().unwrap() > 5_000);
    let message = body["message"].as_str().unwrap();
    assert!(message.starts_with("This Fonso's history is too large to move to another computer ("));
    assert!(message.ends_with(" GB, limit 0.000005000 GB)."));
    assert!(store.hub_source_cut(ID).unwrap().is_none());
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());

    // The index survives corrupted WAL payloads; a seal that walked them
    // before checking capacity would report cut_range_not_local instead.
    db(&descriptor)
        .execute(
            &format!(
                "UPDATE {records} SET bytes=X'00' WHERE session_ref=?1",
                records = engram_store::test_history_tables().records
            ),
            rusqlite::params![SESSION],
        )
        .unwrap();
    assert_eq!(seal(&state, ID, &items), Err(refusal));
}

#[tokio::test]
async fn the_hub_space_check_runs_before_any_payload_read() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    access.objects.set_max_bytes(1);
    let item = append(store, A, b"payload");
    seal(&state, ID, std::slice::from_ref(&item)).unwrap();
    // The estimate needs only index lengths. A payload lost after the seal
    // must not be read, or reported, before the space check refuses.
    db(&descriptor)
        .execute(
            &format!(
                "DELETE FROM {records} WHERE session_ref=?1",
                records = engram_store::test_history_tables().records
            ),
            rusqlite::params![SESSION],
        )
        .unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    let status = source_status(store, ID).unwrap();
    assert_eq!(status["upload"]["code"], "hub_move_too_large", "{status}");
    assert_eq!(access.objects.calls(), vec![Operation::StreamInfo]);
}

#[tokio::test]
async fn mid_upload_refusal_leaves_receipts_and_deletes_even_the_incomplete_object() {
    let (_dir, _descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let items = [
        append(store, A, b"abc"),
        append(store, "reserved:b", &vec![5; FRAME_PLAIN_LEN + 1]),
    ];
    seal(&state, ID, &items).unwrap();
    let first = Arc::new(Gate::default());
    let second = Arc::new(Gate::default());
    access
        .objects
        .inject(Operation::Chunk, Fault::Block(Arc::clone(&first)));
    access
        .objects
        .inject(Operation::Chunk, Fault::Block(Arc::clone(&second)));
    access
        .objects
        .inject(Operation::Chunk, Fault::Fail(HubError::StorageRefused));
    let mut driver = Driver::default();
    let pass = driver.tick(store, &access);
    let inspect = async {
        first.entered().await;
        first.release();
        second.entered().await;
        assert_eq!(
            source_status(store, ID).unwrap(),
            json!({"state":"pending","handoff":{"state":"not_started"},"upload":{"state":"uploading","objects":1,"objectCount":3,"bytes":43}})
        );
        second.release();
    };
    let (result, ()) = tokio::join!(pass, inspect);
    result.unwrap();
    assert_eq!(
        source_status(store, ID).unwrap(),
        json!({"state":"failed","handoff":{"state":"not_started"},"upload":{"state":"failed","code":"cut_store_full","detail":"object write","objects":1,"objectCount":3,"bytes":43+FRAME_WIRE_LEN},"failure":{"code":"cut_store_full","detail":"object write"}})
    );
    assert!(store.session_cut_fence(SESSION).unwrap().is_none());
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    let owed = owed_objects(store);
    assert_eq!(owed.len(), 2);
    assert!(owed.iter().all(|object| access.objects.has_chunks(object)));
    state.refresh_hub_cut_delete_count();
    assert_eq!(state.health_report().2["hubCutDeletesOutstanding"], 2);
    driver.tick(store, &access).await.unwrap();
    state.refresh_hub_cut_delete_count();
    assert!(state
        .health_report()
        .2
        .get("hubCutDeletesOutstanding")
        .is_none());
    assert!(store.hub_outstanding_deletes().unwrap().is_empty());
    assert!(access.objects.is_empty());
    for object in owed {
        assert!(matches!(
            access.objects.get(&object).await,
            Err(HubError::NotFound)
        ));
    }
}

#[tokio::test]
async fn a_restart_goes_on_with_pending_uploads_and_releases_what_they_wrote() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let item = append(store, A, b"abc");
    seal(&state, ID, std::slice::from_ref(&item)).unwrap();
    let blocked = Arc::new(Gate::default());
    access
        .objects
        .inject(Operation::Meta, Fault::Block(Arc::clone(&blocked)));
    let mut driver = Driver::default();
    let mut pass = Box::pin(driver.tick(store, &access));
    tokio::select! {
        () = blocked.entered() => {},
        result = &mut pass => panic!("upload did not reach the blocked publish: {result:?}"),
    }
    drop(pass);
    let queued = [5; 16];
    seal(&state, queued, &[]).unwrap();
    drop(state);
    let restarted = EngramStore::open(&descriptor).unwrap();
    restarted.recover_hub_source_uploads().unwrap();
    let mut begun = json!({"state":"queued","objects":0,"objectCount":2,"bytes":0});
    begun["detail"] = json!("restart recovery");
    let waiting = json!({"state":"queued","objects":0,"objectCount":1,"bytes":0});
    for (id, upload) in [(ID, begun), (queued, waiting)] {
        assert_eq!(
            source_status(&restarted, id).unwrap(),
            json!({"state":"pending","handoff":{"state":"not_started"},"upload":upload})
        );
    }
    assert_eq!(
        restarted.session_cut_fence(SESSION).unwrap(),
        Some((ID, false))
    );
    assert!(restarted
        .session_reserving_cuts(SESSION)
        .unwrap()
        .contains(&ID));
    let owed = owed_objects(&restarted);
    assert_eq!(owed.len(), 1);
    assert!(access.objects.has_chunks(&owed[0]));
    // The new attempt doesn't wait until the hub has removed the old file.
    access
        .objects
        .inject(Operation::Release, Fault::Fail(HubError::Unavailable));
    let mut driver = Driver::default();
    driver.tick(&restarted, &access).await.unwrap();
    for id in [ID, queued] {
        assert_eq!(source_status(&restarted, id).unwrap()["state"], "sealed");
    }
    let published = access.objects.published();
    assert!(!published.contains(&owed[0]));
    driver.tick(&restarted, &access).await.unwrap();
    assert_eq!(access.objects.published(), published);
    assert!(!access.objects.has_chunks(&owed[0]));
    for object in published {
        assert!(access.objects.get(&object).await.is_ok());
    }
}

fn complete_fold(store: &EngramStore, last_seq: u64, token_seq: u64) {
    let hash = [token_seq as u8; 32];
    let plan = engram_store::WriterFoldPlan {
        kind: engram_store::WriterFoldKind::Fold,
        plane_version: 2,
        confirmed_state: None,
        dropped_entries: Vec::new(),
        written_summaries: Vec::new(),
        bytes_verified: Default::default(),
        next_compaction_seq: None,
        covered_through: last_seq,
        last_seq,
        retention_floor: last_seq + 1,
        lease_term: 1,
        account_generation: 1,
        token_seq,
        token_header_hash: hash,
        signed_token_header: Vec::new(),
        objects: Vec::new(),
        memberships: Vec::new(),
    };
    store
        .put_writer_uploaded_through(SESSION, last_seq)
        .unwrap();
    store.put_writer_fold_plan(SESSION, &plan, &[]).unwrap();
    store.complete_writer_fold_plan(SESSION, hash).unwrap();
    store
        .put_session_root(&engram_store::SessionRootRow {
            session_ref: SESSION,
            last_verified_token_hash: hash,
            token_seq,
        })
        .unwrap();
}

fn db(descriptor: &StorageDescriptor) -> rusqlite::Connection {
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        unreachable!()
    };
    rusqlite::Connection::open(path).unwrap()
}

#[tokio::test]
async fn pending_hub_range_survives_normal_fold_pruning_then_reads_refuse_pruned_bytes() {
    let (dir, descriptor, mut state) = setup();
    state.keystore = Some(crate::keystore::KeystoreFile::new(&dir.0));
    crate::test_support::enroll_local_only(&state);
    assert!(!state.enrollment().unwrap().is_cloud_enrollment());
    let store = state.store.as_ref().unwrap();
    append(store, A, b"abc");
    store
        .append_session_record(SESSION, A, Some(3), 3, |offset| {
            crate::session::records::encode(&crate::session::records::Record {
                stream: A.into(),
                offset,
                bytes: b"def".to_vec(),
            })
        })
        .unwrap();
    db(&descriptor).execute(&format!("INSERT INTO {floors} SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM {index} WHERE seq=1", floors = engram_store::test_history_tables().floors, index = engram_store::test_history_tables().index), []).unwrap();
    store
        .declare_session_checkpoint(SESSION, A, 3, 6, 3)
        .unwrap();
    let item = CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: 6,
        digest: Sha256::digest(b"abcdef").into(),
    };
    seal(&state, ID, std::slice::from_ref(&item)).unwrap();
    assert!(
        !crate::read_fold_journal(store, SESSION)
            .unwrap()
            .flush_requested
    );
    complete_fold(store, 2, 1);
    assert!(
        store.read_held_session_wal(SESSION, 1).unwrap().is_none(),
        "pre-floor payload need not be held"
    );
    assert!(
        store.read_held_session_wal(SESSION, 2).unwrap().is_some(),
        "pending hub range was pruned"
    );
    let access = FixtureHub::default();
    Driver::default().tick(store, &access).await.unwrap();
    assert_eq!(source_status(store, ID).unwrap()["state"], "sealed");
    let request = json!({"cutId":crate::hex16(&ID),"sessionRef":crate::hex16(&SESSION),"fromOffset":3,"limit":3});
    let reply = session_door::execute(&state, A, "session.read", &request).unwrap();
    assert_eq!(reply["floor"], 3);
    let cut = cut_ops::execute(&state, "reserved:entorhinal", "cut.read", &request).unwrap();
    assert_eq!(cut["items"][0]["floor"], reply["floor"]);
    assert_eq!(reply["bytes"], "646566");
    assert_eq!(reply["digest"], crate::hex_bytes(&item.digest));
    for error in [
        store.request_session_trim(SESSION, A, 3, 3).unwrap_err(),
        store.prune_session_below_floors(SESSION, 1).unwrap_err(),
    ] {
        assert!(
            matches!(error, engram_store::EngramStoreError::Conflict(conflict) if conflict.reason == "trim_cut_reserved")
        );
    }
    complete_fold(store, 2, 2);
    assert!(
        store.read_held_session_wal(SESSION, 2).unwrap().is_none(),
        "sealed ends only the payload pin"
    );
    assert_eq!(
        session_door::execute(&state, A, "session.read", &request).unwrap_err()["error"],
        "cut_range_not_local"
    );
    let retry = [8; 16];
    assert_eq!(
        seal(&state, retry, &[item]).unwrap_err()["error"],
        "cut_range_not_local"
    );
    assert!(store.session_cut(retry).unwrap().is_none());
    // A lifecycle clear can promote the local floor over missing payload. It
    // must not turn the same sealed cut into a shorter readable range.
    db(&descriptor).execute(&format!("UPDATE {floors} SET (floor,sha_chaining,sha_tail)=(SELECT end_offset,sha_chaining,sha_tail FROM {index} WHERE seq=2)", floors = engram_store::test_history_tables().floors, index = engram_store::test_history_tables().index), []).unwrap();
    let mut at_new_floor = request;
    at_new_floor["fromOffset"] = json!(6);
    assert_eq!(
        session_door::execute(&state, A, "session.read", &at_new_floor).unwrap_err()["error"],
        "cut_range_not_local"
    );
    assert_eq!(
        cut_ops::execute(&state, "reserved:entorhinal", "cut.read", &at_new_floor).unwrap()
            ["items"][0]["floor"],
        3
    );
}

#[test]
fn seal_checks_whole_containers_and_self_receiver_and_fences_unlisted_new_streams() {
    let (_dir, _descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let a = append(store, A, b"a");
    let b = append(store, "reserved:b", b"b");
    assert_eq!(
        seal(&state, ID, std::slice::from_ref(&a)).unwrap_err()["error"],
        "cut_container_incomplete"
    );
    assert!(store.session_cut(ID).unwrap().is_none());
    assert!(store.session_cut_fence(SESSION).unwrap().is_none());
    let items = [a.clone(), b];
    let mut own = params(ID, &items);
    own["receiver"] = json!(crate::hex16(&AUTHOR));
    let error =
        cut_ops::execute_with_identity(&state, "reserved:entorhinal", "cut.seal", &own, || {
            Ok(AUTHOR)
        })
        .unwrap_err();
    assert_eq!(error["error"], "invalid_request");
    assert_eq!(
        crate::session_door::error_body(error)["detail"]["field"],
        "receiver"
    );
    seal(&state, ID, &items).unwrap();
    assert_eq!(seal(&state, ID, &[a]).unwrap_err()["error"], "id_reused");
    let error = session_door::execute(
        &state,
        "reserved:new",
        "session.admit",
        &json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":0,"bytes":"ab"}),
    )
    .unwrap_err();
    assert_eq!(error["error"], "cut_pending_handoff");
    assert_eq!(
        read(&state, ID, A, 1).unwrap_err()["error"],
        "cut_not_published"
    );
}

pub(super) mod ended_backup;
pub(super) mod frozen_source;
mod frozen_upload;
mod interrupted;
pub(super) mod lifecycle;
mod real_nats;
pub(super) mod refused_sign_in;
mod releases;
mod removed_computer;
mod source_reads;

pub(super) struct FoldedSource {
    pub worker: engram_worker_harness::WorkerHarness,
    pub path: std::path::PathBuf,
    pub source: Arc<EngramState>,
    pub target: crate::cloud::CloudTarget,
    pub item: CutItem,
    pub bytes: Vec<u8>,
    pub closed_slab: [u8; 16],
}

/// A real fold closes its first slab, leaving both cloud-only and held
/// records above the trim floor in the same stream.
pub(super) fn folded_source() -> Option<FoldedSource> {
    use crate::{session, test_support::*};
    use engram_core::commit::{SessionIndexChildKind, SessionIndexLevel};

    const SIZE: usize = 900_000;
    let (worker, path, source, target, _) = session_fix_worker(SESSION)?;
    source.settings.test_cloud_url(&worker.base_url());
    session_fix_acquire(&source, &target, SESSION);
    session_fix_pub(&source, SESSION, engram_store::LeasePubOk::Ok);
    let ks = source.enrollment().unwrap();
    let store = source.store.as_ref().unwrap();
    let mut bytes = Vec::new();
    for seed in 1..=4 {
        let payload = vec![seed; SIZE];
        store
            .append_session_record(
                SESSION,
                A,
                Some(bytes.len() as u64),
                SIZE as u64,
                |offset| {
                    engram_core::session_index::encode_record_frame(A, offset, &payload)
                        .map_err(|error| error.to_string())
                },
            )
            .unwrap();
        bytes.extend(payload);
    }
    source
        .drive_session_writer(&target, &ks, SESSION, true)
        .unwrap();
    assert_eq!(store.session_wal_held_range(SESSION).unwrap(), Some((4, 4)));
    let (_, token) =
        crate::read_current_session_token(&target, &ks, SESSION, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    let commit = session::state::read_commit(
        &target,
        &ks,
        token.body.folded_commit.as_ref().unwrap(),
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    let index = session::state::read_index(
        &target,
        &ks,
        &commit.open_leaf.unwrap(),
        SessionIndexLevel::Leaf,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    let closed_slab = index
        .entries
        .into_iter()
        .find(|entry| entry.kind == SessionIndexChildKind::Slab)
        .unwrap()
        .obj
        .object_id;
    let item = CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: bytes.len() as u64,
        digest: Sha256::digest(&bytes).into(),
    };
    Some(FoldedSource {
        worker,
        path,
        source: Arc::new(source),
        target,
        item,
        bytes,
        closed_slab,
    })
}
