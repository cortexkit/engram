use super::*;
use crate::{
    cut_ops,
    hub_objects::memory::{Fault, Gate, MemoryHubObjects, Operation},
    session_door,
};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

const AUTHOR: [u8; 16] = [1; 16];
const RECEIVER: [u8; 16] = [2; 16];
const SESSION: [u8; 16] = [3; 16];
const ID: [u8; 16] = [4; 16];
const A: &str = "reserved:a";

#[derive(Default)]
struct FixtureHub {
    objects: MemoryHubObjects,
    key_calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl HubAccess for FixtureHub {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        Ok(&self.objects)
    }

    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], &'static str> {
        assert_eq!(receiver, RECEIVER);
        self.key_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(x25519_dalek::x25519(
            [8; 32],
            x25519_dalek::X25519_BASEPOINT_BYTES,
        ))
    }
}

fn setup() -> (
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

fn append(store: &EngramStore, stream: &str, bytes: &[u8]) -> CutItem {
    store
        .append_session_record(SESSION, stream, Some(0), bytes.len() as u64, |offset| {
            crate::session::records::encode(&crate::session::records::Record {
                stream: stream.into(),
                offset,
                bytes: bytes.to_vec(),
            })
        })
        .unwrap();
    CutItem {
        session_ref: SESSION,
        stream: stream.into(),
        end_offset: bytes.len() as u64,
        digest: Sha256::digest(bytes).into(),
    }
}

fn params(id: [u8; 16], items: &[CutItem]) -> Value {
    json!({"cutId":crate::hex16(&id),"receiver":crate::hex16(&RECEIVER),"items":items.iter().map(|i| json!({
        "stream":i.stream,"sessionRef":crate::hex16(&i.session_ref),"endOffset":i.end_offset,"digest":crate::hex_bytes(&i.digest)
    })).collect::<Vec<_>>()})
}

fn seal(state: &EngramState, id: [u8; 16], items: &[CutItem]) -> DoorResult<Value> {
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
        let expected: Vec<_> = (0..count)
            .map(|n| format!("{prefix}/{n}"))
            .chain([format!("{prefix}/manifest")])
            .collect();
        assert_eq!(access.objects.published_names(), expected);
        let status = source_status(store, ID).unwrap();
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
        for name in expected {
            wire_bytes += access.objects.info(&name).await.unwrap().size;
        }
        assert_eq!(
            status,
            json!({"state":"sealed","handoff":{"state":"not_started"},"objectCount":count+1,"bytes":wire_bytes,
            "manifestSha256": status["manifestSha256"], "sealedKey":status["sealedKey"]})
        );
        assert!(wire_hex::decode::<32>(status["manifestSha256"].as_str().unwrap()).is_some());
        assert!(wire_hex::decode::<80>(status["sealedKey"].as_str().unwrap()).is_some());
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
        changed.as_object_mut().unwrap().remove("receiver");
        assert_eq!(
            cut_ops::execute(&state, "reserved:entorhinal", "cut.seal", &changed).unwrap_err()
                ["error"],
            "id_reused"
        );
    }
}

#[tokio::test]
async fn store_full_precheck_never_seals_a_key_or_publishes_and_repeated_failures_do_not_reserve() {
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
            json!({"state":"failed","handoff":{"state":"not_started"},"upload":{"state":"failed","objects":0,"objectCount":2,"bytes":0},"failure":{"code":"cut_store_full"}})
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
        json!({"state":"failed","handoff":{"state":"not_started"},"upload":{"state":"failed","objects":1,"objectCount":3,"bytes":43+FRAME_WIRE_LEN},"failure":{"code":"cut_store_full"}})
    );
    assert!(store.session_cut_fence(SESSION).unwrap().is_none());
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    let deletes = store.hub_outstanding_deletes().unwrap();
    let prefix = crate::hex16(&ID);
    assert_eq!(
        deletes.iter().map(|d| d.name.clone()).collect::<Vec<_>>(),
        [format!("{prefix}/0"), format!("{prefix}/1")]
    );
    let tokens: Vec<_> = deletes
        .iter()
        .map(|d| ChunkToken::parse(&d.chunk_token).unwrap())
        .collect();
    assert!(tokens.iter().all(|t| access.objects.has_chunks(t)));
    state.refresh_hub_cut_delete_count();
    assert_eq!(state.health_report().2["hubCutDeletesOutstanding"], 2);
    driver.tick(store, &access).await.unwrap();
    assert!(store.hub_outstanding_deletes().unwrap().is_empty());
    assert!(tokens.iter().all(|t| !access.objects.has_chunks(t)));
    assert!(matches!(
        access.objects.get(&format!("{prefix}/0")).await,
        Err(HubError::NotFound)
    ));
    assert!(matches!(
        access.objects.get(&format!("{prefix}/1")).await,
        Err(HubError::NotFound)
    ));
}

#[tokio::test]
async fn restart_fails_pending_uploads_with_or_without_a_token_and_reclaims_old_names() {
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
    for (id, count, bytes) in [(ID, 2, 43), (queued, 1, 0)] {
        assert_eq!(
            source_status(&restarted, id).unwrap(),
            json!({"state":"failed","handoff":{"state":"not_started"},"upload":{"state":"failed","objects":0,"objectCount":count,"bytes":bytes},"failure":{"code":"cut_upload_interrupted"}})
        );
    }
    assert!(restarted.session_cut_fence(SESSION).unwrap().is_none());
    assert!(restarted
        .session_reserving_cuts(SESSION)
        .unwrap()
        .is_empty());
    let deletes = restarted.hub_outstanding_deletes().unwrap();
    assert_eq!(deletes.len(), 1);
    let token = ChunkToken::parse(&deletes[0].chunk_token).unwrap();
    assert!(access.objects.has_chunks(&token));
    let retry = [6; 16];
    restarted
        .seal_hub_session_cut(retry, &[item], AUTHOR, RECEIVER)
        .unwrap();
    // Let the new upload finish even though the previous cut's delete failed.
    access
        .objects
        .inject(Operation::Tombstone, Fault::Fail(HubError::Unavailable));
    let mut driver = Driver::default();
    driver.tick(&restarted, &access).await.unwrap();
    assert_eq!(source_status(&restarted, retry).unwrap()["state"], "sealed");
    let names = access.objects.published_names();
    driver.tick(&restarted, &access).await.unwrap();
    assert_eq!(access.objects.published_names(), names);
    assert!(!access.objects.has_chunks(&token));
    for name in names {
        assert!(access.objects.get(&name).await.is_ok());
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
    assert!(state.enrollment().is_some());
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
    db(&descriptor).execute("INSERT INTO session_stream_floors SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM session_record_index WHERE seq=1", []).unwrap();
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
    db(&descriptor).execute("UPDATE session_stream_floors SET (floor,sha_chaining,sha_tail)=(SELECT end_offset,sha_chaining,sha_tail FROM session_record_index WHERE seq=2)", []).unwrap();
    let mut at_new_floor = request;
    at_new_floor["fromOffset"] = json!(6);
    assert_eq!(
        session_door::execute(&state, A, "session.read", &at_new_floor).unwrap_err()["error"],
        "cut_range_not_local"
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
        crate::agent_sync::error_body(error)["detail"]["field"],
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

#[tokio::test]
async fn deferred_handoff_keeps_parked_state_and_reports_persisted_terminal_shapes() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    seal(&state, ID, &[append(store, A, b"a")]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    let conn = db(&descriptor);
    // Exercise status and driver routing with persisted lifecycle rows.
    conn.execute(
        "UPDATE session_hub_upload_jobs SET release_outcome='published' WHERE cut_id=?1",
        [ID],
    )
    .unwrap();
    conn.execute("INSERT INTO session_hub_handoff_progress(cut_id,session_ref,state,lease_term,failure_code) VALUES(?1,?2,'failed',17,'unavailable')", rusqlite::params![ID,SESSION]).unwrap();
    let parked = store.hub_source_cut(ID).unwrap().unwrap();
    assert_eq!(
        source_status(store, ID).unwrap(),
        json!({"state":"released","handoff":{"state":"failed","sessionRef":crate::hex16(&SESSION),"code":"unavailable"}})
    );
    let calls = access.objects.calls();
    assert_eq!(
        Driver::dispatch(store, &access, &parked).await,
        Err(UploadStop::Failed(STEP_UNAVAILABLE))
    );
    Driver::default().tick(store, &access).await.unwrap();
    assert_eq!(store.hub_source_cut(ID).unwrap().unwrap(), parked);
    assert_eq!(
        cut_ops::execute(
            &state,
            "reserved:entorhinal",
            "cut.handoff",
            &params(ID, &[])
        )
        .unwrap_err()["error"],
        STEP_UNAVAILABLE
    );
    assert_eq!(
        read(&state, ID, A, 1).unwrap_err()["error"],
        "cut_not_published"
    );
    let aborted = [9; 16];
    seal(&state, aborted, &[]).unwrap();
    conn.execute("UPDATE session_cuts SET data=CAST(json_set(CAST(data AS TEXT),'$.state','aborted','$.abort_requested',json('true'),'$.fenced',json('false')) AS BLOB) WHERE cut_id=?1", [aborted]).unwrap();
    drop(state);
    let store = EngramStore::open(&descriptor).unwrap();
    store.recover_hub_source_uploads().unwrap();
    Driver::default().tick(&store, &access).await.unwrap();
    assert_eq!(store.hub_source_cut(ID).unwrap().unwrap(), parked);
    let lease_term: u64 = conn.query_row("SELECT lease_term FROM session_hub_handoff_progress WHERE cut_id=?1 AND session_ref=?2", rusqlite::params![ID, SESSION], |r| r.get(0)).unwrap();
    assert_eq!(lease_term, 17);
    assert_eq!(access.objects.calls(), calls);
    assert_eq!(
        source_status(&store, aborted).unwrap(),
        json!({"state":"aborted","handoff":{"state":"not_started"}})
    );
}
