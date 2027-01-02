use crate::test_support::*;
use crate::*;
use serde_json::Value;

/// Drive the real channel-0 handler and assert its store-backed health
/// metrics rather than a hardcoded startup string.
#[tokio::test]
async fn an_undecodable_control_request_is_refused_and_the_loop_keeps_serving() {
    let _kdf_slot = crate::test_support::kdf();
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let control = |corr: u64, body: Vec<u8>| {
        Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            corr,
            body,
        )
        .unwrap()
    };
    let state = Arc::new(EngramState::default());
    // A route.bind whose scope carries a field this build does not know.
    let unknown = serde_json::to_vec(&json!({
        "op": "route.bind",
        "route": 9,
        "a_field_from_a_newer_daemon": true
    }))
    .unwrap();
    assert!(
        serde_json::from_slice::<ModuleControlRequest>(&unknown).is_err(),
        "the fixture must be undecodable, or this test proves nothing"
    );
    assert!(handle_frame(control(7, unknown), &tx, &state)
        .await
        .unwrap());
    let refusal = rx.try_recv().expect("the bad request is answered");
    assert_eq!(refusal.header.ty, FrameType::Error);
    assert_eq!(refusal.header.corr, 7);
    let error: ErrorBody = serde_json::from_slice(&refusal.body).unwrap();
    assert_eq!(error.code, "invalid_request");

    let health = serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap();
    assert!(handle_frame(control(8, health), &tx, &state).await.unwrap());
    let answer = rx.try_recv().expect("the module still answers health");
    assert_eq!(answer.header.ty, FrameType::Response);
    assert_eq!(answer.header.corr, 8);
}

#[tokio::test]
async fn management_scoped_bind_is_refused() {
    let _kdf_slot = crate::test_support::kdf();
    let frame = management_bind_frame(
        json!({"kind": "direct"}),
        json!({
            "owner": {"kind": "reserved", "module_id": "alfonso"},
            "ref": "head-session",
            "scope_epoch": 1,
            "kind": "head",
            "owner_authorized": true
        }),
    );
    let error = management_bind_refusal(frame).await;
    assert_eq!(error.message, "engram management refuses scoped binds");
}

#[tokio::test]
async fn management_reserved_bind_denies_operator_methods() {
    let _kdf_slot = crate::test_support::kdf();
    for module_id in ["alfonso", "quota", "engram"] {
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let state = Arc::new(EngramState::default());
        let frame = management_bind_frame(
            json!({"kind": "reserved", "module_id": module_id}),
            serde_json::Value::Null,
        );
        handle_frame(frame, &tx, &state).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
        for method in MANAGEMENT_OPS.iter().filter(|&&method| {
            !matches!(
                method,
                session_door::OFFSETS_WATCH | project_files::SOURCES | project_files::WATCH
            )
        }) {
            let frame = Frame::build(
                FrameType::Request,
                control_flags(),
                9,
                3,
                43,
                serde_json::to_vec(&json!({"method":method,"params":{}})).unwrap(),
            )
            .unwrap();
            handle_management_request(frame, &tx, &state).await.unwrap();
            let error: ErrorBody = serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
            assert_eq!(error.code, "caller_forbidden", "{method}");
        }
    }
}

fn federated_scope(owner: &Value, class: &str, remote_claim: Value) -> Value {
    json!({
        "owner":owner,"ref":"paired-desktop","scope_epoch":1,"kind":"federated",
        "owner_authorized":false,"attributes":{"federated":{
            "peer_class":class,"peer_fingerprint":"my-fingerprint","pairing_id":"test-pairing",
            "peer_name":"Paired Desktop","remote_claim":remote_claim,
        }}
    })
}

#[tokio::test]
async fn project_files_admits_local_and_paired_desktops_but_not_other_federated_peers() {
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let state = Arc::new(EngramState::default());
    let principal = json!({"kind":"reserved","module_id":"callosum"});
    for (bind, local_module) in [
        (desktop_management_bind_frame(), false),
        (
            management_bind_frame(
                principal.clone(),
                federated_scope(&principal, "app", Value::Null),
            ),
            false,
        ),
        (
            management_bind_frame(
                json!({"kind":"reserved","module_id":"prefrontal"}),
                Value::Null,
            ),
            true,
        ),
    ] {
        handle_frame(bind, &tx, &state).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
        let params = json!({"projectId":"p", "requestKey":"request", "targetRoot":std::env::current_dir().unwrap(),
            "from":{"computer":"01010101010101010101010101010101", "path":"/source"}});
        for (method, wanted) in [
            (project_files::SOURCES, "no_storage"),
            (
                BACKUP_COMPUTERS_OP,
                if local_module {
                    "caller_forbidden"
                } else {
                    "not_enrolled"
                },
            ),
            (
                project_files::PREVIEW,
                if local_module {
                    "caller_forbidden"
                } else {
                    "not_enrolled"
                },
            ),
            (
                project_files::BRING,
                if local_module {
                    "caller_forbidden"
                } else {
                    "no_storage"
                },
            ),
            (
                project_files::WATCH,
                if local_module {
                    "invalid_request"
                } else {
                    "caller_forbidden"
                },
            ),
        ] {
            let frame = Frame::build(
                FrameType::Request,
                control_flags(),
                9,
                3,
                43,
                serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
            )
            .unwrap();
            handle_frame(frame, &tx, &state).await.unwrap();
            let answer: ErrorBody = serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
            assert_eq!(answer.code, wanted, "{method}: {answer:?}");
        }
    }
    for (caller, class, claim) in [
        (principal.clone(), "computer", Value::Null),
        (
            principal.clone(),
            "app",
            json!(subc_protocol::scope::RemoteClaim::agent("worker")),
        ),
        (
            json!({"kind":"reserved","module_id":"other"}),
            "app",
            Value::Null,
        ),
    ] {
        let bind = management_bind_frame(caller, federated_scope(&principal, class, claim));
        handle_frame(bind, &tx, &state).await.unwrap();
        let answer: ErrorBody = serde_json::from_slice(&rx.recv().await.unwrap().body).unwrap();
        assert_eq!(answer.code, "management_bind_forbidden");
    }
}

#[tokio::test]
async fn management_direct_unscoped_bind_is_acked_and_serves_status() {
    let _kdf_slot = crate::test_support::kdf();
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let state = Arc::new(EngramState::default());
    let bind = management_bind_frame(json!({"kind": "direct"}), serde_json::Value::Null);
    assert!(handle_frame(bind, &tx, &state).await.unwrap());
    let response = rx.try_recv().expect("bind receives an ack");
    assert_eq!(response.header.ty, FrameType::Response);
    assert_eq!(response.header.channel, 0);
    assert_eq!(response.header.corr, 42);
    assert!(matches!(
        serde_json::from_slice::<ModuleControlResponse>(&response.body).unwrap(),
        ModuleControlResponse::RouteBindAck {}
    ));

    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        9,
        3,
        43,
        serde_json::to_vec(&json!({"method": "backup.status", "params": {}})).unwrap(),
    )
    .unwrap();
    assert!(handle_frame(request, &tx, &state).await.unwrap());
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("management call completes")
        .unwrap();
    assert_eq!(response.header.ty, FrameType::Response);
    assert_eq!(response.header.channel, 9);
    assert_eq!(response.header.epoch, 3);
    assert_eq!(response.header.corr, 43);
    let status: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(status["result"]["enrolled"], json!(false));
}

#[tokio::test]
async fn backup_computers_remains_readable_on_a_plain_local_route() {
    let _kdf_slot = kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let own = hex16(&state.enrollment().unwrap().device_pseudonym);
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let bind = management_bind_frame(json!({"kind": "direct"}), Value::Null);
    handle_frame(bind, &tx, &state).await.unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);

    let request = Frame::build(
        FrameType::Request,
        control_flags(),
        9,
        3,
        43,
        serde_json::to_vec(&json!({"method": BACKUP_COMPUTERS_OP, "params": {}})).unwrap(),
    )
    .unwrap();
    handle_frame(request, &tx, &state).await.unwrap();
    let response = rx.recv().await.unwrap();
    let reply: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(response.header.ty, FrameType::Response, "{reply}");
    let items = reply["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["computer"], own);
    assert_eq!(items[0]["thisComputer"], true);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn backup_computers_keeps_paired_restrictions_after_route_close() {
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let state = Arc::new(EngramState::default());
    let principal = json!({"kind":"reserved","module_id":"callosum"});
    let scope = federated_scope(&principal, "app", Value::Null);
    handle_frame(management_bind_frame(principal, scope), &tx, &state)
        .await
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);

    let request = Frame::build(
        FrameType::Request,
        control_flags(),
        9,
        3,
        43,
        serde_json::to_vec(&json!({"method": BACKUP_COMPUTERS_OP,
            "params": {"workerUrl": "https://different.example"}}))
        .unwrap(),
    )
    .unwrap();
    handle_frame(request, &tx, &state).await.unwrap();
    // On the current-thread runtime the queued request cannot run until this
    // test yields. Close the route first so the binding is gone when it runs.
    let close = Frame::build(FrameType::Goodbye, control_flags(), 9, 3, 0, Vec::new()).unwrap();
    handle_frame(close, &tx, &state).await.unwrap();
    assert!(!state.management_routes.lock().unwrap().contains_key(&9));
    let response = rx.recv().await.unwrap();
    assert_eq!(response.header.ty, FrameType::Error);
    let error: ErrorBody = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(error.code, "invalid_request");
    assert_eq!(
        error.message,
        "a paired desktop must use this computer's backup settings"
    );
}

/// The answer to a status request on channel 9, epoch 3.
async fn ask_for_status(state: &Arc<EngramState>) -> Frame {
    let (tx, mut rx) = mpsc::channel::<Frame>(1);
    let body = serde_json::to_vec(&json!({"method": BACKUP_STATUS_OP, "params": {}})).unwrap();
    let request = Frame::build(FrameType::Request, control_flags(), 9, 3, 43, body).unwrap();
    handle_frame(request, &tx, state).await.unwrap();
    rx.recv().await.unwrap()
}

#[tokio::test]
async fn a_request_without_a_known_caller_is_refused() {
    let refusal = |frame: &Frame| {
        assert_eq!(frame.header.ty, FrameType::Error);
        serde_json::from_slice::<ErrorBody>(&frame.body)
            .unwrap()
            .code
    };
    let state = Arc::new(EngramState::default());
    assert_eq!(refusal(&ask_for_status(&state).await), "caller_forbidden");
    crate::test_support::bind_operator(&state, 9, 3);
    let answered = ask_for_status(&state).await;
    assert_eq!(answered.header.ty, FrameType::Response);

    // Channel 9 could belong to a module by now. Nobody can tell.
    for poison_sessions in [true, false] {
        let state = Arc::new(EngramState::default());
        crate::test_support::bind_operator(&state, 9, 3);
        let broken = Arc::clone(&state);
        std::thread::spawn(move || {
            let _sessions = poison_sessions.then(|| broken.session_routes.lock().unwrap());
            let _others = (!poison_sessions).then(|| broken.management_routes.lock().unwrap());
            panic!("injected: a failure while the table is locked");
        })
        .join()
        .unwrap_err();
        assert_eq!(refusal(&ask_for_status(&state).await), "internal_error");
    }
}

#[tokio::test]
async fn a_panicking_management_op_still_answers_its_caller() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, _) = backup_verification_fixture();
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(PanickingCloud));
    let state = Arc::new(state);
    crate::test_support::bind_operator(&state, 9, 3);
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        9,
        3,
        77,
        serde_json::to_vec(&json!({
            "method": VERIFY_OP,
            "params": { "generation": generation, "source": "cloud" },
        }))
        .unwrap(),
    )
    .unwrap();

    handle_management_request(request, &tx, &state)
        .await
        .expect("a panicking op is answered, not turned into a dropped request");
    let reply = rx
        .try_recv()
        .expect("a panicking op must still answer its caller with a frame");
    assert_eq!(reply.header.ty, FrameType::Error);
    assert_eq!(
        (reply.header.channel, reply.header.epoch, reply.header.corr),
        (9, 3, 77)
    );
    let body: ErrorBody = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body.code, "internal_error");
    assert!(
        body.message.contains(VERIFY_OP) && body.message.contains("cloud reader invariant broken"),
        "{}",
        body.message
    );
    assert!(
        state.run_slot.lock().unwrap().run.is_none(),
        "the panic unwound through the run guard and released it"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn manifest_lists_only_routine_confirmation_operations() {
    let manifest = manifest(DEFAULT_MODULE_ID);
    manifest.validate_confirm_operations().unwrap();
    let wire = serde_json::to_value(manifest).unwrap();
    let mut names = wire["confirm_operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "backup.pause",
            "backup.resume",
            "engram.generation_retirement_backfill",
            "engram.quota_set",
            "session.park_repair",
        ]
    );
}

#[test]
fn every_served_management_op_is_declared_in_the_manifest() {
    let _kdf_slot = crate::test_support::kdf();
    let declared = crate::test_support::manifest_operations();
    let served: std::collections::BTreeSet<String> = MANAGEMENT_OPS
        .iter()
        .chain(&crate::restore_runtime::preview::OPS)
        .chain(&crate::restore_runtime::confirmed::OPS)
        .map(|op| op.to_string())
        .collect();
    assert_eq!(declared, served);
}
