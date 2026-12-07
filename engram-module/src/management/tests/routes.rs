use crate::test_support::*;
use crate::*;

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
async fn management_reserved_bind_only_allows_offsets_watch() {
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
        for method in MANAGEMENT_OPS
            .iter()
            .filter(|&&method| method != session_door::OFFSETS_WATCH)
        {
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
async fn a_panicking_management_op_still_answers_its_caller() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, _) = backup_verification_fixture();
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(PanickingCloud));
    let state = Arc::new(state);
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
        state.run_slot.lock().unwrap().is_none(),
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
    let declared: std::collections::BTreeSet<String> = manifest(DEFAULT_MODULE_ID)
        .provides
        .iter()
        .find_map(|role| match role {
            ProviderRole::ManagementSurface { operations, .. } => Some(
                operations
                    .iter()
                    .map(|operation| operation.name.clone())
                    .collect(),
            ),
            _ => None,
        })
        .unwrap();
    let served: std::collections::BTreeSet<String> =
        MANAGEMENT_OPS.iter().map(|op| op.to_string()).collect();
    assert_eq!(declared, served);
}
