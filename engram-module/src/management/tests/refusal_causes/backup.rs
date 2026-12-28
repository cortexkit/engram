use super::*;

async fn run_frame(state: &Arc<EngramState>, method: &str, params: Value) -> Frame {
    let (tx, mut rx) = mpsc::channel(1);
    handle_frame(call(3, method, params), &tx, state)
        .await
        .unwrap();
    rx.recv().await.unwrap()
}

#[tokio::test]
async fn capture_space_values_come_from_the_live_estimate_not_the_saved_refusal() {
    let _kdf = kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "alpha", "alpha/tree", 1);
    let state = Arc::new(state);
    bind_operator(&state, 9, 3);
    let (tx, mut rx) = mpsc::channel(1);
    let free = 300_000_007u64;
    handle_frame(
        call(
            3,
            BACKUP_RUN_OP,
            json!({"captureOnly":true, "testFreeDiskBytes":free}),
        ),
        &tx,
        &state,
    )
    .await
    .unwrap();
    let frame = rx.recv().await.unwrap();
    let mut error = decode_error(&frame);
    assert_eq!(error["code"], "not_enough_disk_space");
    assert_eq!(
        error["detail"]["causes"],
        json!([{
            "code":"not_enough_disk_space", "group":"disk", "started":"unknown",
            "values":{"free":300_000_007u64, "needed":1_073_837_824u64}
        }])
    );
    let legacy = crate::route_error_body("not_enough_disk_space",
        "Not enough free disk space for the next backup: it needs about 1.1 GB, and 0.3 GB is free.").unwrap();
    let detail = error["detail"].as_object_mut().unwrap();
    detail.remove("causes");
    assert!(detail.is_empty());
    match legacy.get("detail") {
        None => {
            error.as_object_mut().unwrap().remove("detail");
        }
        Some(Value::Null) => error["detail"] = Value::Null,
        _ => (),
    }
    assert_eq!(error, legacy);

    let health = Frame::build(
        FrameType::Request,
        control_flags(),
        0,
        0,
        44,
        serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap(),
    )
    .unwrap();
    handle_frame(health, &tx, &state).await.unwrap();
    let health = rx.recv().await.unwrap();
    assert_eq!(health.header.ty, FrameType::Response);
    let health = String::from_utf8(health.body).unwrap();
    assert!(
        health.contains("Not enough free disk space for the next backup"),
        "{health}"
    );
    assert!(!health.contains("\"free\""), "{health}");
    assert!(!health.contains("\"needed\""), "{health}");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn upload_egress_uses_the_proven_stop_or_generic_fallback() {
    use crate::state::UploadStopReason;
    use app_causes::{AppContext, BackupObservation};

    let state = EngramState::default();
    bind_operator(&state, 9, 3);
    let header = call(3, BACKUP_PUBLISH_OP, json!({})).header;
    let app = AppContext::for_request(
        &header,
        Some(BACKUP_PUBLISH_OP),
        state.management_routes.lock().unwrap().get(&9),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    let stopped = json!({"published":false,"uploadSteppedAside":true,"detail":"old sentence"});
    for (reason, code, group) in [
        (UploadStopReason::Paused, "upload_paused_by_person", "other"),
        (UploadStopReason::Metered, "network_metered", "settings"),
        (UploadStopReason::WaitingRequest, "upload_yielded", "wait"),
        (UploadStopReason::Unknown, "upload_stepped_aside", "other"),
    ] {
        let enriched = app.stopped_upload(&stopped, reason);
        send_route_response(&tx, 1, 9, 3, 43, stopped.clone(), enriched)
            .await
            .unwrap();
        let frame = rx.recv().await.unwrap();
        assert_eq!(frame.header.ty, FrameType::Response);
        let mut body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            body["result"]["causes"],
            json!([{"code":code,"group":group}])
        );
        body["result"].as_object_mut().unwrap().remove("causes");
        assert_eq!(body, json!({"result":stopped}));

        let waiting = "waiting_backup_not_uploaded";
        let context = app
            .with_stage(Some(started::Stage::Uncertain))
            .classify(waiting)
            .with_backup_observation(Some(BackupObservation::UploadStopped(reason)));
        let original = json!({"code":waiting,"message":"old sentence","detail":{"retryable":true}});
        let merged = context.enrich(&original, None).unwrap();
        assert_eq!(
            merged["detail"]["causes"],
            json!([
                {"code":waiting,"group":"wait","started":"unknown"},
                {"code":code,"group":group,"started":"unknown"},
            ])
        );
        assert_eq!(merged["detail"]["retryable"], true);
    }
    // Neither a legacy code nor old detail text proves why it stopped.
    let legacy = json!({"code":"upload_stepped_aside", "message":"paused by person"});
    let rendered = app
        .classify("upload_stepped_aside")
        .enrich(&legacy, None)
        .unwrap();
    assert_eq!(
        rendered["detail"]["causes"],
        json!([{"code":"upload_stepped_aside","group":"other"}])
    );

    let published = json!({"published":true,"detail":"old success sentence"});
    send_route_response(&tx, 1, 9, 3, 43, published.clone(), None)
        .await
        .unwrap();
    assert_eq!(
        rx.recv().await.unwrap().body,
        serde_json::to_vec(&json!({"result":published})).unwrap()
    );
}

#[test]
fn live_worker_storage_ceiling_has_a_cause_on_capture_and_publish() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, _target, mut params)) =
        session_worker_fixture_with_quota([0x47; 16], Default::default(), 1024)
    else {
        return;
    };
    let state = Arc::new(state);
    bind_operator(&state, 9, 3);
    write_fleet_module(&path, "module-a", "module-a/tree", 1);
    // The enrollment wrapper fits under the ceiling; a noncompressible backup doesn't.
    let data: Vec<_> = (0..1024u32)
        .flat_map(|block| *blake3::hash(&block.to_le_bytes()).as_bytes())
        .collect();
    std::fs::write(path.join("module-a/tree/data.bin"), data).unwrap();
    params["sourceRoot"] = json!(path.join("module-a"));
    params["descriptorPath"] = json!(path.join("module-a/engram-catalog.json"));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    for method in [BACKUP_RUN_OP, BACKUP_PUBLISH_OP] {
        let frame = runtime.block_on(run_frame(&state, method, params.clone()));
        let error = decode_error(&frame);
        assert_eq!(
            error["code"], "publish_storage_ceiling_exceeded",
            "{method}: {error}"
        );
        assert_eq!(
            error["detail"]["causes"],
            json!([{
                "code":"publish_storage_ceiling_exceeded", "group":"limit", "started":"unknown"
            }]),
            "{method}"
        );
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_live_pause_is_reported_on_a_stopped_publish_and_on_a_waiting_backup_refusal() {
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = fleet_worker_fixture([0x48; 16]) else {
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let state = Arc::new(state);
    bind_operator(&state, 9, 3);
    write_fleet_module(&path, "module-a", "module-a/tree", 1);
    let mut capture = params.clone();
    capture["captureOnly"] = json!(true);
    state.backup_run_management(&capture).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    let pause_while_uploading = || {
        let state = Arc::clone(&state);
        proxy.set_fault(Some(Box::new(move |request| {
            if request.method == "POST" && request.path.ends_with("/publish") {
                state.pause_running_upload();
            }
            None
        })));
    };
    pause_while_uploading();
    let stopped = runtime.block_on(run_frame(&state, BACKUP_PUBLISH_OP, params.clone()));
    assert_eq!(stopped.header.ty, FrameType::Response);
    let stopped: Value = serde_json::from_slice(&stopped.body).unwrap();
    assert_eq!(stopped["result"]["published"], false);
    assert_eq!(stopped["result"]["uploadSteppedAside"], true);
    assert_eq!(
        stopped["result"]["detail"],
        backup_app::UPLOAD_PAUSED_SENTENCE
    );
    assert_eq!(
        stopped["result"]["causes"],
        json!([{"code":"upload_paused_by_person","group":"other"}])
    );

    let mut partial = params.clone();
    partial["sourceRoot"] = json!(path.join("module-a"));
    partial["descriptorPath"] = json!(path.join("module-a/engram-catalog.json"));
    let waiting = runtime.block_on(run_frame(&state, BACKUP_RUN_OP, partial));
    let waiting = decode_error(&waiting);
    assert_eq!(waiting["code"], "waiting_backup_not_uploaded");
    assert_eq!(waiting["detail"]["retryable"], true);
    assert_eq!(
        waiting["detail"]["causes"],
        json!([
            {"code":"waiting_backup_not_uploaded","group":"wait","started":"unknown"},
            {"code":"upload_paused_by_person","group":"other","started":"unknown"},
        ])
    );

    proxy.set_fault(None);
    let account = state.enrollment().unwrap().account_id;
    state
        .store
        .as_ref()
        .unwrap()
        .with_backup_app_write(account, |write| {
            write.put_pause(engram_store::BackupPause {
                started_at_ms: backup_app::now_ms(),
                until_at_ms: None,
            })
        })
        .unwrap();
    let published = runtime.block_on(run_frame(&state, BACKUP_PUBLISH_OP, params));
    assert_eq!(published.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&published.body).unwrap();
    let legacy = json!({"result": {
        "generation": value["result"]["generation"],
        "commitHash": value["result"]["commitHash"],
        "published":true,
        "cloud": value["result"]["cloud"],
        "detail":"published the existing staged generation without recapturing",
    }});
    assert_eq!(
        published.body,
        serde_json::to_vec(&legacy).unwrap(),
        "a pause merely holding now did not stop this upload"
    );
    drop(proxy);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
