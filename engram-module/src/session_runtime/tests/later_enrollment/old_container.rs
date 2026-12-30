use super::*;

mod deletion;

fn staged_accept(
    state: &EngramState,
    _path: &Path,
    cut: [u8; 16],
    id: [u8; 16],
    records: &[&[u8]],
) {
    take_hub_stream(state, cut, id, records, ([1; 16], [4; 16]), || {});
    cut_command(state, "cut.accept", cut).unwrap();
    cut_command(state, "cut.release", cut).unwrap();
}

fn session_operation(request: &engram_worker_harness::proxy::ProxiedRequest) -> Option<&str> {
    request.json_body.as_ref()?.get("operation")?.as_str()
}

fn reacquire_released_source(state: &EngramState, target: &cloud::CloudTarget, id: [u8; 16]) {
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(id).unwrap().unwrap();
    row.state = LeaseState::Inactive;
    store.put_lease_state(&row).unwrap();
    session_fix_acquire(state, target, id);
    session_fix_pub(state, id, engram_store::LeasePubOk::Ok);
}

fn assert_no_lease_request(proxy: &engram_worker_harness::proxy::RecordingProxy) {
    let requests = proxy.take_requests();
    assert!(
        requests
            .iter()
            .any(|r| session_operation(r) == Some("v3.container_read")),
        "{requests:?}"
    );
    assert!(
        requests.iter().all(|r| r.method != "PUT"
            && !session_operation(r).is_some_and(|op| {
                op.starts_with("v3.device_lease")
                    || matches!(
                        op,
                        "v3.container_bind"
                            | "v3.container_take"
                            | "v3.session_claim_batch"
                            | "v3.session_cas"
                            | "v3.container_release"
                    )
            })),
        "{requests:?}"
    );
}

#[test]
fn staged_old_container_requires_cloud_to_reach_each_discarded_stream_floor() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for cloud_has_b in [false, true] {
        let id = [0x90 + u8::from(cloud_has_b); 16];
        let (worker, source_path, source, target, _) =
            held_fixture(3, id).expect("isolated Worker required");
        let (path, receiver) = ceremony_test_state();
        let keys = fold_scale_worker::second_device(&worker, &source);
        let source_keys = source.enrollment().unwrap();
        target.ensure_worker_token(&source_keys).unwrap();
        session_fix_acquire(&source, &target, id);
        session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
        admit(&source, id, A, 0, b"agrees").unwrap();
        if cloud_has_b {
            admit(&source, id, B, 0, b"discarded").unwrap();
        }
        source
            .drive_session_writer(&target, &source_keys, id, false)
            .unwrap();
        release(&source, &target, id);

        let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
        receiver.settings.test_cloud_url(&proxy.url());
        install_enrollment(&receiver, &keys);
        let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        staged_accept(&receiver, &path, [0x92; 16], id, &[b"agrees"]);
        admit(&receiver, id, B, 0, b"discarded").unwrap();
        let store = receiver.store.as_ref().unwrap();
        assert_eq!(
            store.discard_session_stream(id, B, false, false).unwrap(),
            9
        );
        admit(&receiver, id, B, 9, b"remaining").unwrap();
        let before = (
            store.session_stream_read_floor(id, B).unwrap(),
            store.session_stream_offsets(id).unwrap(),
            store
                .read_session_wal(id, 1, store.session_wal_watermark(id).unwrap())
                .unwrap(),
        );
        assert_eq!(before.0.as_ref().map(|floor| floor.0), Some(9));
        receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
        if cloud_has_b {
            let requests = proxy.take_requests();
            assert!(
                requests.iter().any(|r| matches!(
                    session_operation(r),
                    Some("v3.container_take" | "v3.container_bind")
                )),
                "{requests:?}"
            );
            assert!(!store.session_has_old_container(id).unwrap());
        } else {
            assert_no_lease_request(&proxy);
            assert_eq!(store.session_old_container_status(id).unwrap(), Some(true));
            assert_eq!(
                (
                    store.session_stream_read_floor(id, B).unwrap(),
                    store.session_stream_offsets(id).unwrap(),
                    store
                        .read_session_wal(id, 1, store.session_wal_watermark(id).unwrap())
                        .unwrap()
                ),
                before
            );
        }
        close_state_and_remove_dir(receiver, &path);
        close_state_and_remove_dir(source, &source_path);
    }
}

#[test]
fn staged_old_container_does_not_follow_the_other_holder_through_two_accepts() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x81; 16];
    let first = [0x82; 16];
    let second = [0x83; 16];
    let Some((worker, source_path, source, target, cloud_params)) = held_fixture(3, id) else {
        return;
    };
    let (path, mut receiver) = ceremony_test_state();
    let keys = fold_scale_worker::second_device(&worker, &source);
    let source_keys = source.enrollment().unwrap();
    target.ensure_worker_token(&source_keys).unwrap();
    session_fix_acquire(&source, &target, id);
    session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
    admit(&source, id, A, 0, b"old").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();

    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    receiver.settings.test_cloud_url(&proxy.url());
    install_enrollment(&receiver, &keys);
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    staged_accept(&receiver, &path, first, id, &[b"received"]);
    let read = |state: &EngramState, expected: &[u8]| {
        let reply = session_door::execute(
            state,
            A,
            "session.read",
            &json!({
                "sessionRef":hex16(&id),"fromOffset":0,"limit":100,
            }),
        )
        .unwrap();
        assert_eq!(reply["bytes"], hex_bytes(expected));
        assert_eq!(reply["streamEnd"], expected.len());
        let digest = session_door::execute(
            state,
            A,
            "session.digest",
            &json!({"sessionRef":hex16(&id)}),
        )
        .unwrap();
        let mut hash = RunningSha256::new();
        hash.update(expected);
        assert_eq!(digest["digest"], hex_bytes(&hash.finish()));
    };
    admit(&source, id, A, 3, b"!").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();
    admit(&receiver, id, A, 8, b" here").unwrap();
    read(&receiver, b"received here");
    assert!(
        proxy.take_requests().is_empty(),
        "local reads and appends do not consult the other copy"
    );
    release(&source, &target, id);
    receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert_no_lease_request(&proxy);
    assert_eq!(
        receiver
            .store
            .as_ref()
            .unwrap()
            .session_old_container_status(id)
            .unwrap(),
        Some(true)
    );

    drop(receiver);
    (_, receiver) = ceremony_test_state_at(path.clone());
    receiver.settings.test_cloud_url(&proxy.url());
    reacquire_released_source(&source, &target, id);
    admit(&source, id, A, 4, b" a much longer cloud continuation").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();
    staged_accept(
        &receiver,
        &path,
        second,
        id,
        &[b"received", b" here", b" again"],
    );
    admit(&receiver, id, A, 19, b".").unwrap();
    release(&source, &target, id);
    let mut scheduler = SessionWriterScheduler::default();
    for _ in 0..3 {
        receiver.session_writer_scheduler_tick(&observed, &mut scheduler);
        read(&receiver, b"received here again.");
    }
    assert_no_lease_request(&proxy);
    assert_eq!(
        receiver
            .store
            .as_ref()
            .unwrap()
            .session_old_container_status(id)
            .unwrap(),
        Some(true)
    );
    let cloud = source.session_read(&cloud_params).unwrap();
    assert_eq!(
        cloud["records"],
        json!([
            {"stream":A,"offset":0,"walBytes":hex_bytes(b"old")},
            {"stream":A,"offset":3,"walBytes":hex_bytes(b"!")},
            {"stream":A,"offset":4,"walBytes":hex_bytes(b" a much longer cloud continuation")},
        ])
    );
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

#[test]
fn staged_old_container_defers_live_holder_and_backs_off_failed_walks() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x88; 16];
    let other = [0x89; 16];
    let Some((worker, source_path, source, target, _)) = held_fixture(3, id) else {
        return;
    };
    let (path, receiver) = ceremony_test_state();
    let keys = fold_scale_worker::second_device(&worker, &source);
    let source_keys = source.enrollment().unwrap();
    session_fix_acquire(&source, &target, id);
    session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
    admit(&source, id, A, 0, b"agrees").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();
    let (_, signed) = crate::session_runtime::token::read_current_session_token(
        &target,
        &source_keys,
        id,
        ObjectReadCaller::Other,
    )
    .unwrap()
    .unwrap();
    let slab = format!(
        "/o/{}",
        hex16(&signed.body.tails.first().unwrap().object_id)
    );
    let (now, container) =
        session::device_lease::read(&target, source_keys.account_id, id).unwrap();
    let container = container.unwrap();
    assert!(container.holder_lease_unexpired && !container.released);
    let due = (container.holder_lease_expires_at + 3_000).max(now + 30_000);

    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    receiver.settings.test_cloud_url(&proxy.url());
    install_enrollment(&receiver, &keys);
    staged_accept(&receiver, &path, [0x8a; 16], id, &[b"agrees"]);
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    let failed_slab = slab.clone();
    proxy.set_refusal(Some(Box::new(move |r| {
        r.method == "GET" && r.path == failed_slab
    })));
    let _clock = super::super::scheduler::RecoveryClock;
    let mut scheduler = SessionWriterScheduler::default();
    let mut tick = |at| {
        cloud::SESSION_TEST_NOW_MS.set(Some(at));
        receiver.session_writer_scheduler_tick(&observed, &mut scheduler);
        proxy.take_requests()
    };
    let count_slab = |requests: &[engram_worker_harness::proxy::ProxiedRequest]| {
        requests
            .iter()
            .filter(|r| r.method == "GET" && r.path == slab)
            .count()
    };
    let first = tick(now);
    assert_eq!(
        first
            .iter()
            .filter(|r| session_operation(r) == Some("v3.container_read"))
            .count(),
        1,
        "{first:?}"
    );
    assert!(
        !first.iter().any(|r| r.path.starts_with("/o/")
            || matches!(
                session_operation(r),
                Some("v3.container_take" | "v3.device_lease")
            )),
        "{first:?}"
    );
    assert!(tick(due - 1).is_empty());
    assert_eq!(count_slab(&tick(due)), 1);

    // Neither the append nor accepting a different chat spends this chat's
    // retry slot. The other chat can immediately bind its empty container.
    admit(&receiver, id, A, 6, b"!").unwrap();
    staged_accept(&receiver, &path, [0x8b; 16], other, &[b"new chat"]);
    let parallel = tick(due + 29_999);
    assert_eq!(count_slab(&parallel), 0);
    assert!(
        parallel
            .iter()
            .any(|r| session_operation(r) == Some("v3.container_bind")
                && r.json_body.as_ref().unwrap()["session_ref"] == hex16(&other)),
        "{parallel:?}"
    );
    assert_eq!(count_slab(&tick(due + 30_000)), 1);
    assert_eq!(count_slab(&tick(due + 89_999)), 0);
    assert_eq!(count_slab(&tick(due + 90_000)), 1);
    assert_eq!(count_slab(&tick(due + 90_001)), 0);

    staged_accept(&receiver, &path, [0x8c; 16], id, &[b"agrees", b"!"]);
    assert_eq!(
        count_slab(&tick(due + 90_001)),
        1,
        "the new cut compares without waiting for the old deadline"
    );
    assert_eq!(count_slab(&tick(due + 120_000)), 0);
    assert_eq!(
        count_slab(&tick(due + 120_001)),
        1,
        "a new cut starts again at 30 seconds"
    );
    let store = receiver.store.as_ref().unwrap();
    assert_eq!(store.session_old_container_status(id).unwrap(), Some(false));
    assert!(!store.session_has_old_container(other).unwrap());
    drop(_clock);
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

#[test]
fn staged_old_container_retry_own_replay_and_paused_admission() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x85; 16];
    let Some((worker, source_path, source, target, _)) = held_fixture(3, id) else {
        return;
    };
    let (path, mut receiver) = ceremony_test_state();
    let keys = fold_scale_worker::second_device(&worker, &source);
    let source_keys = source.enrollment().unwrap();
    session_fix_acquire(&source, &target, id);
    session_fix_pub(&source, id, engram_store::LeasePubOk::Ok);
    admit(&source, id, A, 0, b"agrees").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();

    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    receiver.settings.test_cloud_url(&proxy.url());
    install_enrollment(&receiver, &keys);
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    staged_accept(&receiver, &path, [0x86; 16], id, &[b"agrees"]);
    let mut store = receiver.store.as_ref().unwrap().clone();
    let (_, signed) = crate::session_runtime::token::read_current_session_token(
        &target,
        &source_keys,
        id,
        ObjectReadCaller::Other,
    )
    .unwrap()
    .unwrap();
    let slab = format!(
        "/o/{}",
        hex16(&signed.body.tails.first().unwrap().object_id)
    );
    release(&source, &target, id);
    let failed_slab = slab.clone();
    proxy.set_refusal(Some(Box::new(move |r| {
        r.method == "GET" && r.path == failed_slab
    })));
    receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert_no_lease_request(&proxy);
    assert_eq!(store.session_old_container_status(id).unwrap(), Some(false));
    proxy.set_refusal(None);

    // Both sides append while the old head's slab reply is held. The local
    // append does not wait; the new cloud head must not be used by the take.
    let (arrived, wait_for_walk) = std::sync::mpsc::channel();
    let (resume_walk, wait_for_writes) = std::sync::mpsc::channel();
    let mut hold = Some((arrived, wait_for_writes));
    proxy.hold_responses(Box::new(move |r| {
        if r.method != "GET" || r.path != slab {
            return None;
        }
        let (arrived, wait_for_writes) = hold.take()?;
        Some(Box::new(move || {
            arrived.send(()).unwrap();
            wait_for_writes
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap();
        }))
    }));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            receiver
                .session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default())
        });
        wait_for_walk
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        admit(&receiver, id, A, 6, b"!").unwrap();
        reacquire_released_source(&source, &target, id);
        admit(&source, id, A, 6, b"!").unwrap();
        source
            .drive_session_writer(&target, &source_keys, id, false)
            .unwrap();
        resume_walk.send(()).unwrap();
    });
    proxy.set_fault(None);
    assert!(proxy
        .take_requests()
        .iter()
        .all(|r| session_operation(r) != Some("v3.container_take")));
    assert_eq!(store.session_old_container_status(id).unwrap(), Some(false));
    admit(&receiver, id, A, 7, b"~").unwrap();
    release(&source, &target, id);

    // A take reply with the expected sequence but another head never activates.
    session::device_lease::EDIT_COMPARED_REPLY_HEAD.with(|hook| {
        *hook.borrow_mut() = Some(|head| {
            head.token_object_id = Some(engram_core::cloud::v3::session::Hex([0xff; 16]))
        });
    });
    receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let requests = proxy.take_requests();
    let take = requests
        .iter()
        .find(|r| session_operation(r) == Some("v3.container_take"))
        .expect("matching foreign copy was not taken");
    assert_eq!(take.json_body.as_ref().unwrap()["force"], false);
    assert!(
        !requests.iter().any(|r| r.method == "PUT"
            || matches!(
                session_operation(r),
                Some("v3.container_release" | "v3.session_claim_batch" | "v3.session_cas")
            )),
        "{requests:?}"
    );
    assert!(store.get_lease_state(id).unwrap().is_none());
    assert_eq!(store.session_old_container_status(id).unwrap(), Some(false));

    // Interrupt the daemon after the cloud grants the own bind, before any
    // active lease row or binding metadata is committed locally.
    crate::session_runtime::old_container::AFTER_COMPARED_CONTAINER_GRANT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| panic!("interrupted after compared grant")));
    });
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    }))
    .is_err());
    assert!(store.get_lease_state(id).unwrap().is_none());
    assert_eq!(store.session_old_container_status(id).unwrap(), Some(false));
    assert!(store.session_protected_union(id).unwrap().is_none());
    assert!(proxy
        .take_requests()
        .iter()
        .any(|r| session_operation(r) == Some("v3.container_bind")));
    drop(store);
    drop(receiver);
    (_, receiver) = ceremony_test_state_at(path.clone());
    receiver.settings.test_cloud_url(&proxy.url());
    store = receiver.store.as_ref().unwrap().clone();

    let (chosen, observed_choice) = std::sync::mpsc::channel();
    let (resume, wait_for_bind) = std::sync::mpsc::channel();
    let reply = std::thread::scope(|scope| {
        let receiver = &receiver;
        let admitting = scope.spawn(move || {
            session_door::ADMIT_AFTER_ISOLATED_CHOICE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    chosen.send(()).unwrap();
                    wait_for_bind
                        .recv_timeout(std::time::Duration::from_secs(30))
                        .unwrap();
                }));
            });
            admit(receiver, id, A, 8, b"+")
        });
        observed_choice
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
        resume.send(()).unwrap();
        admitting.join().unwrap().unwrap()
    });
    assert_eq!(reply["durableOffset"], 9);
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    assert!(!store.session_has_old_container(id).unwrap());
    assert_eq!(store.session_stream_offsets(id).unwrap()[A], 9);
    assert_eq!(store.session_wal_watermark(id).unwrap(), 4);
    let requests = proxy.take_requests();
    assert!(
        requests
            .iter()
            .any(|r| session_operation(r) == Some("v3.container_bind")),
        "{requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|r| session_operation(r) == Some("v3.container_take")),
        "{requests:?}"
    );
    drop(store);
    close_state_and_remove_dir(receiver, &path);
    close_state_and_remove_dir(source, &source_path);
}

/// A save can stop between its claim and its first upload. If the chat then
/// comes back from another computer, everything has to reach the cloud: what
/// the stopped save had sealed, and what was written on the other computer.
#[test]
fn staged_accept_finishes_a_save_that_stopped_before_the_chat_moved_away() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x9c; 16];
    let (_worker, path, state, target, params) =
        held_fixture(3, id).expect("isolated Worker required");
    let keys = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    target.ensure_worker_token(&keys).unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    admit(&state, id, A, 0, b"agrees").unwrap();
    state
        .drive_session_writer(&target, &keys, id, false)
        .unwrap();

    admit(&state, id, A, 6, b" old").unwrap();
    store.put_writer_schedule(id, 0, 250).unwrap();
    WRITER_FOLD_CRASH.set(Some("after_checkpoint_claim"));
    let stopped = state.drive_session_writer_once(&target, &keys, id, false);
    WRITER_FOLD_CRASH.set(None);
    assert_eq!(stopped.err().unwrap().0, "injected_crash");
    assert!(read_fold_journal(store, id)
        .unwrap()
        .checkpoint_batch
        .is_some());

    release(&state, &target, id);
    staged_accept(
        &state,
        &path,
        [0x9d; 16],
        id,
        &[b"agrees", b" old", b" new"],
    );
    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert!(!store.session_has_old_container(id).unwrap());
    state
        .drive_session_writer(&target, &keys, id, false)
        .unwrap();
    let saved = state.session_read(&params).unwrap();
    let saved: String = saved["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["walBytes"].as_str().unwrap())
        .collect();
    assert_eq!(saved, hex_bytes(b"agrees old new"));
    close_state_and_remove_dir(state, &path);
}
