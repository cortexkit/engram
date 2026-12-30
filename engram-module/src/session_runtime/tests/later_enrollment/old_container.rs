use super::*;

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
    let accept = |state: &EngramState, cut, records: &[&[u8]]| {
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
    };
    accept(&receiver, first, &[b"received"]);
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
    receiver.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert!(
        proxy.take_requests().is_empty(),
        "the receiver must not inspect or mutate the shorter old copy"
    );

    drop(receiver);
    (_, receiver) = ceremony_test_state_at(path.clone());
    receiver.settings.test_cloud_url(&proxy.url());
    admit(&source, id, A, 4, b" a much longer cloud continuation").unwrap();
    source
        .drive_session_writer(&target, &source_keys, id, false)
        .unwrap();
    accept(&receiver, second, &[b"received", b" here", b" again"]);
    admit(&receiver, id, A, 19, b".").unwrap();
    let mut scheduler = SessionWriterScheduler::default();
    for _ in 0..3 {
        receiver.session_writer_scheduler_tick(&observed, &mut scheduler);
        read(&receiver, b"received here again.");
    }
    assert!(
        proxy.take_requests().is_empty(),
        "the restarted receiver must not inspect or mutate the longer old copy"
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
