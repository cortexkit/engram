use super::*;

pub(in crate::hub_cut_jobs) fn call(
    state: &EngramState,
    method: &str,
    id: [u8; 16],
) -> DoorResult<Value> {
    cut_ops::execute(
        state,
        "reserved:entorhinal",
        method,
        &json!({"cutId":crate::hex16(&id)}),
    )
}

#[tokio::test]
async fn blocked_publish_holds_abort_deletes_until_success_or_error_returns() {
    for fail in [false, true] {
        let (_dir, _, state) = setup();
        let store = state.store.as_ref().unwrap();
        let access = FixtureHub::default();
        seal(&state, ID, &[append(store, A, b"abort me")]).unwrap();
        let blocked = Arc::new(Gate::default());
        let fault = if fail {
            Fault::BlockFail(Arc::clone(&blocked), HubError::Unavailable)
        } else {
            Fault::Block(Arc::clone(&blocked))
        };
        access.objects.inject(Operation::Meta, fault);
        let mut driver = Driver::default();
        let job = driver.uploads(store, &access, &state.hub_cuts);
        let abort = async {
            blocked.entered().await;
            let reply = json!({"outcome":"aborted","reservationDropped":true});
            assert_eq!(call(&state, "cut.abort", ID).unwrap(), reply);
            assert_eq!(call(&state, "cut.abort", ID).unwrap(), reply);
            assert!(store.session_cut_fence(SESSION).unwrap().is_none());
            assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
            assert_eq!(store.hub_outstanding_delete_count().unwrap(), 1);
            assert!(store.hub_outstanding_deletes().unwrap().is_empty());
            delete_objects(store, &access).await.unwrap();
            assert!(!access.objects.calls().contains(&Operation::Tombstone));
            blocked.release();
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(job, abort).0.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(
            call(&state, "cut.status", ID).unwrap(),
            json!({"state":"aborted","handoff":{"state":"not_started"}})
        );
        let deletions = store.hub_outstanding_deletes().unwrap();
        assert_eq!(deletions.len(), 1);
        assert!(!deletions[0].complete);
        delete_objects(store, &access).await.unwrap();
        assert!(access
            .objects
            .calls()
            .ends_with(&[Operation::Purge, Operation::PurgeMeta]));
        assert!(matches!(
            access.objects.info(&deletions[0].name).await,
            Err(HubError::NotFound)
        ));
        assert!(!access
            .objects
            .has_chunks(&ChunkToken::parse(&deletions[0].chunk_token).unwrap()));
        assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    }
}

#[tokio::test]
async fn sealed_abort_and_failed_abort_return_the_persisted_outcomes() {
    for fail in [false, true] {
        let (_dir, _, state) = setup();
        let store = state.store.as_ref().unwrap();
        let access = FixtureHub::default();
        seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
        if fail {
            access
                .objects
                .inject(Operation::Meta, Fault::Fail(HubError::StorageRefused));
        }
        Driver::default().tick(store, &access).await.unwrap();
        let reply =
            json!({"outcome":if fail { "failed" } else { "aborted" },"reservationDropped":true});
        assert_eq!(call(&state, "cut.abort", ID).unwrap(), reply);
        assert_eq!(
            store.hub_outstanding_delete_count().unwrap(),
            if fail { 1 } else { 2 }
        );
        delete_objects(store, &access).await.unwrap();
        assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
        assert_eq!(call(&state, "cut.abort", ID).unwrap(), reply);
        assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
        assert_eq!(
            call(&state, "cut.status", ID).unwrap()["state"],
            reply["outcome"]
        );
    }
}

#[tokio::test]
async fn cut_failed_before_any_object_aborts_twice_without_hub() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    {
        let access = FixtureHub::default();
        *access.key_error.lock().unwrap() = Some(hub_keys::PeerKeyError::Internal);
        Driver::default().tick(store, &access).await.unwrap();
    }
    let status = call(&state, "cut.status", ID).unwrap();
    assert_eq!(status["state"], "failed");
    assert_eq!(status["upload"]["objects"], 0);
    assert_eq!(
        status["failure"],
        json!({"code":"unavailable","detail":"receiver key"})
    );
    assert_eq!(
        read(&state, ID, A, 1).unwrap_err(),
        json!({"error":"cut_not_published"})
    );

    for _ in 0..2 {
        let reply = cut_ops::execute_with_identity(
            &state,
            "reserved:entorhinal",
            "cut.abort",
            &json!({"cutId":crate::hex16(&ID)}),
            || panic!("a source abort must not look up the hub box ID"),
        );
        assert_eq!(
            reply.unwrap(),
            json!({"outcome":"failed","reservationDropped":true})
        );
        assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
        assert_eq!(call(&state, "cut.status", ID).unwrap(), status);
    }
    assert_eq!(
        read(&state, ID, A, 1).unwrap_err(),
        json!({"error":"cut_takeover_closed"})
    );
}

#[tokio::test(start_paused = true)]
async fn peer_runtimes_not_ready_retries_same_upload() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let mut driver = Driver::default();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    *access.key_error.lock().unwrap() = Some(hub_keys::PeerKeyError::NotReady);
    assert!(driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap());

    let queued = call(&state, "cut.status", ID).unwrap();
    assert_eq!(queued["state"], "pending");
    assert_eq!(queued["upload"]["state"], "queued");
    assert_eq!(queued["upload"]["objects"], 0);
    assert_eq!(queued["upload"]["detail"], "receiver key");
    assert!(queued.get("failure").is_none());
    assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));
    assert!(access.objects.published_names().is_empty());

    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap());
    assert_eq!(call(&state, "cut.status", ID).unwrap()["state"], "sealed");
    assert!(store
        .hub_source_cut(ID)
        .unwrap()
        .unwrap()
        .failure_detail
        .is_none());
}

#[tokio::test(start_paused = true)]
async fn a_blocked_upload_backs_off_without_delaying_another_cut() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let mut driver = Driver::default();
    let block = || *access.key_error.lock().unwrap() = Some(hub_keys::PeerKeyError::NotReady);
    let attempts = || access.key_calls.load(std::sync::atomic::Ordering::Relaxed);
    let blocked = [append(store, A, b"abc")];
    seal(&state, ID, &blocked).unwrap();
    block();
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(attempts(), 1);

    let other = [0x55; 16];
    seal(
        &state,
        other,
        &[append_to(store, [0x56; 16], A, b"another agent")],
    )
    .unwrap();
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(
        call(&state, "cut.status", other).unwrap()["state"],
        "sealed"
    );
    assert_eq!(call(&state, "cut.status", ID).unwrap()["state"], "pending");
    assert_eq!(attempts(), 2, "the blocked cut must wait for its own delay");

    for seconds in [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300] {
        block();
        let before = attempts();
        tokio::time::advance(Duration::from_secs(seconds) - Duration::from_millis(1)).await;
        driver
            .uploads(store, &access, &state.hub_cuts)
            .await
            .unwrap();
        assert_eq!(attempts(), before, "retried before {seconds} seconds");
        tokio::time::advance(Duration::from_millis(1)).await;
        driver
            .uploads(store, &access, &state.hub_cuts)
            .await
            .unwrap();
        assert_eq!(
            attempts(),
            before + 1,
            "did not retry after {seconds} seconds"
        );
    }

    // Asking to seal the same cut again does not wait for the delay.
    assert_eq!(seal(&state, ID, &blocked).unwrap()["state"], "pending");
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(call(&state, "cut.status", ID).unwrap()["state"], "sealed");
}

#[tokio::test(start_paused = true)]
async fn aborting_a_waiting_upload_frees_the_agent_for_a_new_move_at_once() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let mut driver = Driver::default();
    let items = [append(store, A, b"abc")];
    seal(&state, ID, &items).unwrap();
    *access.key_error.lock().unwrap() = Some(hub_keys::PeerKeyError::NotReady);
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();

    assert_eq!(
        call(&state, "cut.abort", ID).unwrap(),
        json!({"outcome":"aborted","reservationDropped":true})
    );
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    let next = [0x55; 16];
    seal(&state, next, &items).unwrap();
    driver
        .uploads(store, &access, &state.hub_cuts)
        .await
        .unwrap();
    assert_eq!(call(&state, "cut.status", next).unwrap()["state"], "sealed");
}

#[tokio::test]
async fn sealed_release_requires_handoff_or_abort_and_abort_leaves_the_source_writable() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    let status = call(&state, "cut.status", ID).unwrap();
    assert_eq!(status["state"], "sealed");
    assert_eq!(status["handoff"]["state"], "not_started");
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, false)));
    assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));

    assert_eq!(
        call(&state, "cut.release", ID).unwrap_err(),
        json!({"error":"cut_handoff_required"})
    );
    assert_eq!(call(&state, "cut.status", ID).unwrap(), status);
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, false)));
    assert!(store.session_reserving_cuts(SESSION).unwrap().contains(&ID));
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);

    let reply = json!({"outcome":"aborted","reservationDropped":true});
    assert_eq!(call(&state, "cut.abort", ID).unwrap(), reply);
    assert_eq!(call(&state, "cut.release", ID).unwrap(), reply);
    assert_eq!(call(&state, "cut.release", ID).unwrap(), reply);
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    assert!(store.session_cut_fence(SESSION).unwrap().is_none());
    let deletes = store.hub_outstanding_deletes().unwrap();
    assert_eq!(deletes.len(), 2);
    assert!(deletes
        .iter()
        .all(|delete| delete.cut_id == ID && delete.complete));
    let admit = session_door::execute(
        &state,
        A,
        "session.admit",
        &json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":3,"bytes":"ab"}),
    )
    .unwrap();
    assert_eq!(admit["durableOffset"], 4);
}

#[tokio::test]
async fn handed_off_container_cannot_be_sealed_under_a_new_cut_id() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    let items = [append(store, A, b"abc")];
    seal(&state, ID, &items).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    assert_eq!(
        call(&state, "cut.handoff", ID).unwrap(),
        json!({"state":"released"})
    );
    let replay = seal(&state, ID, &items).unwrap();
    assert_eq!(replay["state"], "sealed");
    assert_eq!(replay["handoff"], json!({"state":"released"}));
    assert_eq!(seal(&state, ID, &[]).unwrap_err()["error"], "id_reused");

    let another = [0x55; 16];
    assert_eq!(
        seal(&state, another, &items).unwrap_err()["error"],
        "container_handed_off"
    );
    assert!(store.session_cut(another).unwrap().is_none());
}

#[tokio::test]
async fn own_sealed_cut_cannot_be_taken_over_before_bus_identity_lookup() {
    let (_dir, _, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    seal(&state, ID, &[]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    let status = call(&state, "cut.status", ID).unwrap();
    assert_eq!(status["state"], "sealed");
    let params = json!({"cutId":crate::hex16(&ID), "author":crate::hex16(&AUTHOR),
        "manifestSha256":status["manifestSha256"], "sealedKey":status["sealedKey"]});
    let mut looked_up_identity = false;
    let error = cut_ops::execute_with_identity(
        &state,
        "reserved:entorhinal",
        "cut.takeover",
        &params,
        || {
            looked_up_identity = true;
            Err(json!({"error":"unavailable"}))
        },
    )
    .unwrap_err();
    assert_eq!(error["error"], "hub_cut_step_unavailable");
    assert!(!looked_up_identity);
}

#[tokio::test]
async fn release_after_handoff_preserves_latch_when_hub_is_down_and_replays_after_restart() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, false)));
    assert_eq!(
        call(&state, "cut.handoff", ID).unwrap(),
        json!({"state":"released"})
    );
    let healthy = state.health_report().0;
    let reply = json!({"outcome":"published","reservationDropped":true});
    assert_eq!(call(&state, "cut.release", ID).unwrap(), reply);
    let admit = session_door::execute(
        &state,
        A,
        "session.admit",
        &json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":3,"bytes":"ab"}),
    );
    assert_eq!(admit.unwrap_err()["error"], "container_handed_off");
    assert_eq!(
        call(&state, "cut.abort", ID).unwrap_err()["error"],
        "cut_handoff_started"
    );
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    let deletes = store.hub_outstanding_deletes().unwrap();
    assert_eq!(deletes.len(), 2);
    for operation in [
        Operation::Tombstone,
        Operation::Purge,
        Operation::Tombstone,
        Operation::Purge,
    ] {
        access
            .objects
            .inject(operation, Fault::Fail(HubError::Unavailable));
    }
    assert!(delete_objects(store, &access).await.is_err());
    state.refresh_hub_cut_delete_count();
    let (status, _, metrics) = state.health_report();
    assert_eq!(status, healthy);
    assert_eq!(metrics["hubCutDeletesOutstanding"], 2);
    drop(state);
    let state = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let store = state.store.as_ref().unwrap();
    store.recover_hub_source_uploads().unwrap();
    assert_eq!(call(&state, "cut.release", ID).unwrap(), reply);
    assert_eq!(
        call(&state, "cut.handoff", ID).unwrap(),
        json!({"state":"released"})
    );
    assert_eq!(
        call(&state, "cut.status", ID).unwrap(),
        json!({"state":"released","handoff":{"state":"released"}})
    );
    assert_eq!(
        call(&state, "cut.read", ID).unwrap_err(),
        json!({"error":"cut_not_published"})
    );
    assert_eq!(
        read(&state, ID, A, 1).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    delete_objects(store, &access).await.unwrap();
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
    assert_eq!(call(&state, "cut.release", ID).unwrap(), reply);
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
}

#[tokio::test]
async fn interrupted_delete_retries_the_chunk_filter_after_its_tombstone() {
    let (_dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    seal(&state, ID, &[]).unwrap();
    Driver::default().tick(store, &access).await.unwrap();
    call(&state, "cut.abort", ID).unwrap();
    let item = store.hub_outstanding_deletes().unwrap().pop().unwrap();
    let token = ChunkToken::parse(&item.chunk_token).unwrap();
    let gate = Arc::new(Gate::default());
    access
        .objects
        .inject(Operation::DeletePurge, Fault::Block(Arc::clone(&gate)));
    let mut job = Box::pin(delete_objects(store, &access));
    tokio::select! {
        () = gate.entered() => {},
        result = &mut job => panic!("delete did not reach chunk purge: {result:?}"),
        () = tokio::time::sleep(Duration::from_secs(10)) => panic!("timed out waiting for delete"),
    }
    drop(job);
    assert!(matches!(
        access.objects.info(&item.name).await,
        Err(HubError::NotFound)
    ));
    assert!(access.objects.has_chunks(&token));
    drop(state);
    let reopened = EngramStore::open(&descriptor).unwrap();
    // A tombstone can make the ObjectStore delete return NotFound without
    // touching chunks. The independent filtered step must still run.
    access
        .objects
        .inject(Operation::Tombstone, Fault::Fail(HubError::NotFound));
    delete_objects(&reopened, &access).await.unwrap();
    assert!(access
        .objects
        .calls()
        .ends_with(&[Operation::Tombstone, Operation::Purge]));
    assert!(!access.objects.has_chunks(&token));
    assert_eq!(reopened.hub_outstanding_delete_count().unwrap(), 0);
}

#[test]
fn release_replays_after_process_is_killed_with_a_held_abort() {
    const CHILD_PATH: &str = "ENGRAM_TEST_ABORT_CHILD_DB";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let descriptor = StorageDescriptor {
            module_id: "engram".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into(),
            },
        };
        let state = EngramState {
            store: Some(EngramStore::open(&descriptor).unwrap()),
            ..Default::default()
        };
        let store = state.store.as_ref().unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let access = FixtureHub::default();
                let blocked = Arc::new(Gate::default());
                access
                    .objects
                    .inject(Operation::Meta, Fault::Block(Arc::clone(&blocked)));
                let mut driver = Driver::default();
                let job = driver.uploads(store, &access, &state.hub_cuts);
                let abort = async {
                    blocked.entered().await;
                    assert_eq!(
                        call(&state, "cut.release", ID).unwrap(),
                        json!({"outcome":"aborted","reservationDropped":true})
                    );
                    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 1);
                    assert!(store.hub_outstanding_deletes().unwrap().is_empty());
                    let token: String = db(&descriptor)
                        .query_row(
                            "SELECT chunk_token FROM session_hub_object_tokens WHERE cut_id=?1",
                            [ID],
                            |r| r.get(0),
                        )
                        .unwrap();
                    std::fs::write(
                        std::path::Path::new(&path).with_extension("abort_committed"),
                        token,
                    )
                    .unwrap();
                    std::future::pending::<()>().await;
                };
                tokio::join!(job, abort).0.unwrap();
            });
        unreachable!("the parent kills this process while the publish is blocked");
    }
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    seal(&state, ID, &[append(store, A, b"abc")]).unwrap();
    drop(state);
    let path = dir.0.join("store.db");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "hub_cut_jobs::tests::lifecycle::release_replays_after_process_is_killed_with_a_held_abort"])
        .env(CHILD_PATH, &path)
        .spawn().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let seen = loop {
        if path.with_extension("abort_committed").exists() {
            break true;
        }
        if std::time::Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            break false;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let _ = child.kill();
    let result = child.wait().unwrap();
    assert!(seen, "child exited before committing abort: {result}");
    assert!(!result.success());
    let store = EngramStore::open(&descriptor).unwrap();
    assert!(store.hub_outstanding_deletes().unwrap().is_empty());
    store.recover_hub_source_uploads().unwrap();
    let deletes = store.hub_outstanding_deletes().unwrap();
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].name, format!("{}/0", crate::hex16(&ID)));
    assert_eq!(
        deletes[0].chunk_token,
        std::fs::read_to_string(path.with_extension("abort_committed")).unwrap()
    );
    let state = EngramState {
        store: Some(store),
        ..Default::default()
    };
    let store = state.store.as_ref().unwrap();
    let access = FixtureHub::default();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            Driver::default().tick(store, &access).await.unwrap();
        });
    assert_eq!(
        access.objects.calls(),
        [Operation::Tombstone, Operation::Purge, Operation::PurgeMeta]
    );
    assert!(store.session_reserving_cuts(SESSION).unwrap().is_empty());
    assert_eq!(
        call(&state, "cut.abort", ID).unwrap(),
        json!({"outcome":"aborted","reservationDropped":true})
    );
    assert_eq!(
        call(&state, "cut.release", ID).unwrap(),
        json!({"outcome":"aborted","reservationDropped":true})
    );
    assert_eq!(store.hub_outstanding_delete_count().unwrap(), 0);
}
