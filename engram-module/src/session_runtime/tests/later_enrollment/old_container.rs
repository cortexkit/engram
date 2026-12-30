use super::*;

fn staged_accept(state: &EngramState, path: &Path, cut: [u8; 16], id: [u8; 16], records: &[&[u8]]) {
    take_hub_stream(state, cut, id, records, ([1; 16], [4; 16]), || {
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        db.execute(
            "DELETE FROM session_in_place_takeovers WHERE cut_id=?1",
            [cut],
        )
        .unwrap();
    });
    cut_command(state, "cut.accept", cut).unwrap();
    cut_command(state, "cut.release", cut).unwrap();
}

fn session_operation(request: &engram_worker_harness::proxy::ProxiedRequest) -> Option<&str> {
    request.json_body.as_ref()?.get("operation")?.as_str()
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
                            | "v3.session_cas"
                            | "v3.container_release"
                    )
            })),
        "{requests:?}"
    );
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
    let failed_slab = slab.clone();
    proxy.set_refusal(Some(Box::new(move |r| {
        r.method == "GET" && r.path == failed_slab
    })));
    receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert_no_lease_request(&proxy);
    assert_eq!(store.session_old_container_status(id).unwrap(), Some(false));
    proxy.set_refusal(None);

    // The authenticated history agrees, but its foreign holder still has a lease.
    receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let requests = proxy.take_requests();
    let take = requests
        .iter()
        .find(|r| session_operation(r) == Some("v3.container_take"))
        .expect("matching foreign copy was not taken");
    assert_eq!(take.json_body.as_ref().unwrap()["force"], false);
    assert!(store.get_lease_state(id).unwrap().is_none());
    assert_eq!(store.session_old_container_status(id).unwrap(), Some(false));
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
    assert!(
        requests
            .iter()
            .any(|r| session_operation(r) == Some("v3.container_take")),
        "{requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|r| session_operation(r) == Some("v3.container_release")),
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
