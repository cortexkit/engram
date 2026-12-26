use crate::test_support::*;
use crate::*;
use serde_json::Value;

async fn confirmation_exchange(
    state: &Arc<EngramState>,
    method: &str,
    params: Value,
) -> (Frame, mpsc::Receiver<Frame>, tokio::task::JoinHandle<()>) {
    let request = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        3,
        7,
        1,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap();
    bind_operator(state, 3, 7);
    let (writer, mut outgoing) = mpsc::channel(2);
    let state = Arc::clone(state);
    let task = tokio::spawn(async move {
        handle_management_request(request, &writer, &state)
            .await
            .unwrap();
    });
    let sent = confirmation_frame(&mut outgoing).await;
    assert_eq!(
        (sent.header.ty, sent.header.channel),
        (FrameType::Request, 0),
        "{method}: {:?}",
        sent.body
    );
    (sent, outgoing, task)
}

async fn confirmation_frame(outgoing: &mut mpsc::Receiver<Frame>) -> Frame {
    tokio::time::timeout(std::time::Duration::from_secs(30), outgoing.recv())
        .await
        .expect("management frame timed out")
        .expect("management task dropped its writer before replying")
}

fn confirmation_fixture() -> Option<SessionFixFixture> {
    session_worker_fixture_with_quota([0xCC; 16], Default::default(), 1_000_000)
}

fn confirmation_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn routine_confirmation_requests_name_the_operation_on_the_wire() {
    let _slot = kdf();
    let Some((_worker, path, mut state, _target, cloud_params)) = confirmation_fixture() else {
        return;
    };
    state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    confirmation_runtime().block_on(async {
        let cases = [
            ("engram.quota_set", json!({"quotaBytes": 2_000_000, "workerUrl": cloud_params["workerUrl"]})),
            ("engram.generation_retirement_backfill", json!({"deviceSeq": 9, "pubId": "33".repeat(16), "commitHash": "44".repeat(32), "evidence": "independent ledger", "confirm": "BACKFILL RETIRED GENERATION EVIDENCE"})),
            ("session.park_repair", json!({"sessionRef": "55".repeat(16), "abandon": true})),
        ];
        for (method, params) in cases {
            let (request, _outgoing, task) = confirmation_exchange(&state, method, params).await;
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["kind"], "operation", "{method}: {body}");
            assert_eq!(body["operation"], method, "{body}");
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
    });
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn confirmation_quota_lower_equal_and_unreadable_still_prompt() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _slot = kdf();
    let Some((worker, path, mut state, _target, _params)) = confirmation_fixture() else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    confirmation_runtime().block_on(async {
        for (quota, unreadable) in [(500_000, false), (1_000_000, false), (2_000_000, true)] {
            proxy.set_fault(Some(Box::new(move |request| {
                (unreadable && request.method == "GET" && request.path.ends_with("/state"))
                    .then_some(ProxyFault::Status(400))
            })));
            let params = json!({"quotaBytes": quota, "workerUrl": proxy.url()});
            let (request, _outgoing, task) =
                confirmation_exchange(&state, QUOTA_SET_OP, params).await;
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert!(
                body.get("kind").is_none(),
                "{quota}, unreadable={unreadable}: {body}"
            );
            assert!(body.get("operation").is_none(), "{body}");
            assert!(
                proxy
                    .take_requests()
                    .iter()
                    .any(|request| { request.method == "GET" && request.path.ends_with("/state") }),
                "quota direction must be checked before confirming {quota}"
            );
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
    });
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn confirmation_quota_raise_cannot_lower_after_a_concurrent_raise() {
    use engram_core::control::{record_from_bytes, LifecycleAct, RecordBody};
    use engram_worker_harness::proxy::RecordingProxy;

    let _slot = kdf();
    let Some((worker, path, mut state, target, _params)) = confirmation_fixture() else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let enrollment = state.enrollment().unwrap();
    target.ensure_worker_token(&enrollment).unwrap();
    state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    let params = json!({"quotaBytes": 2_000_000, "workerUrl": proxy.url()});
    let (request, response) = confirmation_runtime().block_on(async {
        let (request, mut outgoing, task) =
            confirmation_exchange(&state, QUOTA_SET_OP, params).await;
        tokio::task::block_in_place(|| {
            let signer = ed25519_dalek::SigningKey::from_bytes(&enrollment.device_seed);
            target
                .quota_adjust(enrollment.account_id, &signer, 3_000_000)
                .unwrap();
        });
        let reply = Frame::build(
            FrameType::Response,
            control_flags(),
            0,
            0,
            request.header.corr,
            serde_json::to_vec(&subc_protocol::session::OperatorConfirmReply::confirmed()).unwrap(),
        )
        .unwrap();
        assert!(state.operator.reply(&reply));
        let response = confirmation_frame(&mut outgoing).await;
        task.await.unwrap();
        (request, response)
    });

    let raised = target.get_state(&enrollment.account_id).unwrap();
    assert_eq!(
        raised["quota_bytes"], 3_000_000,
        "the raced request lowered the quota"
    );
    assert_eq!(response.header.ty, FrameType::Error, "{:?}", response.body);
    let error: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(error["code"], "gateway_refused", "{error}");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("already higher than requested; no quota was lowered"),
        "{error}"
    );
    let acts = proxy
        .take_requests()
        .into_iter()
        .filter(|request| request.method == "POST" && request.path.ends_with("/lifecycle"))
        .map(|request| {
            let body = request.json_body.unwrap();
            let record: Vec<u8> = serde_json::from_value(body["record"].clone()).unwrap();
            record_from_bytes(&record).unwrap().body
        })
        .collect::<Vec<_>>();
    assert!(
        matches!(
            acts.as_slice(),
            [RecordBody::Lifecycle(LifecycleAct::QuotaRaise {
                quota_bytes: 2_000_000
            })]
        ),
        "{acts:?}"
    );
    let confirmation: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(confirmation["kind"], "operation");
    assert_eq!(confirmation["operation"], QUOTA_SET_OP);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// A daemon that does not advertise `operator.confirm` refuses every gated
/// method with `operator_confirm_failed` and
/// `detail.daemonCode: unsupported_control_frame`, before the operation
/// runs, and leaves the store as it found it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_presence_refuses_every_gated_method_before_the_operation() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    let cases = gated_method_cases();
    let names = cases.iter().map(|(name, _, _)| *name).collect::<Vec<_>>();
    assert_eq!(
        names, GATED_METHOD_NAMES,
        "the table must cover every gated method"
    );
    for (method, params, needs_setup) in cases {
        let (code, daemon_code) = presence_refusal(&state, method, &params).await;
        if needs_setup {
            // Validation refuses it first, so nothing is entered either
            // way; the assertion only has to show that the gate was not
            // reported for a request this fixture cannot fully form.
            assert_ne!(code, "operator_confirm_failed", "{method}: {daemon_code}");
            continue;
        }
        assert_eq!(code, "operator_confirm_failed", "{method}: {daemon_code}");
        assert_eq!(daemon_code, "unsupported_control_frame", "{method}");
    }
    assert_eq!(state.status(&json!({}))["enrolled"], json!(true));
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[tokio::test]
async fn relative_restore_targets_are_refused_before_presence() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    let (code, daemon_code) =
        presence_refusal(&state, RESTORE_RUN_OP, &json!({"targetRoot":"relative"})).await;
    assert_eq!(code, "invalid_request", "{daemon_code}");
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// The desktop app sends nothing but the computer. A person is asked, and a no
/// removes nothing.
#[test]
fn a_removal_as_the_app_sends_it_is_asked_about_and_ends_with_a_no() {
    let _slot = kdf();
    let (data_home, mut state) = fleet_backup_test_fixture();
    state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    let request = json!({"devicePseudonym": "22".repeat(16)});
    let response = confirmation_runtime().block_on(async {
        let (question, mut outgoing, task) =
            confirmation_exchange(&state, REVOKE_OP, request).await;
        let body: Value = serde_json::from_slice(&question.body).unwrap();
        let summary = body["summary"].as_str().unwrap();
        assert!(summary.starts_with("remove computer 22222222"), "{body}");
        // Not even the CortexKit app may answer this one by itself.
        assert!(body.get("kind").is_none(), "{body}");
        let no = Frame::build(
            FrameType::Error,
            control_flags(),
            0,
            0,
            question.header.corr,
            serde_json::to_vec(&json!({"code": "operator_declined", "message": "no"})).unwrap(),
        )
        .unwrap();
        assert!(state.operator.reply(&no));
        let response = confirmation_frame(&mut outgoing).await;
        task.await.unwrap();
        response
    });
    assert_eq!(response.header.ty, FrameType::Error);
    let error: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(error["code"], "operator_declined", "{error}");
    let store = state.store.as_ref().unwrap();
    assert!(store.revoke_journal().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// No path removes a computer without the person's answer: neither the
/// operation without its question, nor a request that says it is confirmed.
#[test]
fn a_removal_without_the_answer_of_a_person_is_refused() {
    let _slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let device = "22".repeat(16);
    for request in [
        json!({"devicePseudonym": device}),
        json!({"confirm": true, "devicePseudonym": device}),
        json!({"confirm": true, "devicePseudonym": device, "declineRotation": true}),
    ] {
        let refusals = [
            dispatch_management_op(&state, REVOKE_OP, &request),
            state.revoke_prepared(&request, None),
        ];
        for refusal in refusals {
            assert_eq!(refusal.unwrap_err().0, "confirmation_required", "{request}");
        }
    }
    for confirm in [json!(false), json!(null), json!("true"), json!(1)] {
        let request = json!({"confirm": confirm, "devicePseudonym": device});
        let refusal = approval::prepare_call(&state, REVOKE_OP, &request).err();
        assert_eq!(refusal.unwrap().0, "confirmation_required", "{request}");
    }
    let store = state.store.as_ref().unwrap();
    assert!(store.revoke_journal().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}
