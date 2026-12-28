use crate::{management::*, test_support::*};
use serde_json::Value;

fn request(epoch: u32, body: Vec<u8>) -> Frame {
    Frame::build_with_version(1, FrameType::Request, control_flags(), 9, epoch, 43, body).unwrap()
}

fn call(epoch: u32, method: &str, params: Value) -> Frame {
    request(
        epoch,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
}

fn local_binding(state: &EngramState, epoch: u32) -> session_offsets_watch::Binding {
    bind_operator(state, 9, epoch);
    let mut routes = state.management_routes.lock().unwrap();
    let binding = routes.get_mut(&9).unwrap();
    binding.principal = Some(subc_protocol::Principal::Reserved {
        module_id: "notes".into(),
    });
    binding.local_module = true;
    binding.clone()
}

fn decode_error(reply: &Frame) -> Value {
    assert_eq!(reply.header.ty, FrameType::Error);
    assert_eq!(reply.header.corr, 43);
    serde_json::from_slice(&reply.body).unwrap()
}

fn invalid_cause() -> Value {
    json!([{"code":"invalid_request", "group":"input"}])
}

#[tokio::test]
async fn both_early_refusals_keep_captured_eligibility_after_close_and_rebind() {
    for development_member in [false, true] {
        let run = |admitted, replacement, expected| async move {
            let state = Arc::new(EngramState::default());
            let binding = match admitted {
                Some(true) => {
                    bind_operator(&state, 9, 3);
                    state.management_routes.lock().unwrap().get(&9).cloned()
                }
                Some(false) => Some(local_binding(&state, 3)),
                None => None,
            };
            let (tx, mut rx) = mpsc::channel(2);
            let goodbye =
                Frame::build(FrameType::Goodbye, control_flags(), 9, 3, 0, vec![]).unwrap();
            handle_frame(goodbye, &tx, &state).await.unwrap();
            if let Some((epoch, operator)) = replacement {
                if operator {
                    bind_operator(&state, 9, epoch);
                } else {
                    local_binding(&state, epoch);
                }
            }
            let call = if development_member {
                call(
                    3,
                    SESSION_READ_OP,
                    json!({"workerUrl":"https://not-used.example"}),
                )
            } else {
                request(3, b"!".to_vec())
            };
            // Exercise the refusal used in release builds without changing the
            // development override policy for the rest of the test suite.
            handle_management_request_with_policy(call, &tx, &state, binding, false)
                .await
                .unwrap();
            let reply = rx.recv().await.unwrap();
            assert_eq!(reply.header.epoch, 3);
            let mut error = decode_error(&reply);
            if expected {
                assert_eq!(error["detail"]["causes"], invalid_cause());
                error["detail"].as_object_mut().unwrap().remove("causes");
                if !development_member {
                    error.as_object_mut().unwrap().remove("detail");
                }
            }
            let expected = if development_member {
                json!({"code":"invalid_request",
                    "message":"workerUrl is not accepted: this build uses only the built-in cloud address",
                    "detail":{"field":"workerUrl"}})
            } else {
                json!({"code":"invalid_request",
                    "message":"management request body not decodable: expected value at line 1 column 1"})
            };
            assert_eq!(error, expected);
        };
        run(Some(true), None, true).await;
        run(Some(true), Some((4, false)), true).await;
        run(Some(false), None, false).await;
        run(Some(false), Some((4, true)), false).await;
        run(None, None, false).await;
        run(None, Some((4, true)), false).await;
        run(None, Some((3, true)), true).await;
    }
}

#[tokio::test]
async fn same_development_refusal_has_causes_only_for_eligible_management_requests() {
    use crate::backup_app::project_files;
    let state = Arc::new(EngramState::default());
    let (tx, mut rx) = mpsc::channel(1);
    bind_operator(&state, 9, 3);
    let operator = state.management_routes.lock().unwrap()[&9].clone();
    let local = local_binding(&state, 3);
    let mut paired = local.clone();
    paired.local_module = false;
    paired.scoped = true;
    paired.paired_desktop = true;
    for (method, binding, eligible) in [
        (SESSION_READ_OP, Some(operator.clone()), true),
        (BACKUP_OVERVIEW_OP, Some(paired), true),
        (backup_join::REQUEST, Some(operator.clone()), false),
        (backup_join::STATUS, Some(operator.clone()), false),
        (session_door::OFFSETS_WATCH, Some(operator), false),
        (project_files::SOURCES, Some(local), false),
        (BACKUP_OVERVIEW_OP, None, false),
    ] {
        state.management_routes.lock().unwrap().clear();
        let frame = call(3, method, json!({"workerUrl":"https://not-used.example"}));
        handle_management_request_with_policy(frame, &tx, &state, binding, false)
            .await
            .unwrap();
        let error = decode_error(&rx.recv().await.unwrap());
        let mut detail = json!({"field":"workerUrl"});
        if eligible {
            detail["causes"] = invalid_cause();
        }
        assert_eq!(error["code"], "invalid_request", "{method}");
        assert_eq!(error["detail"], detail, "{method}");
    }

    // A session route does not use the management handler even when the channel
    // also has an eligible management binding.
    bind_operator(&state, 9, 3);
    state.session_routes.lock().unwrap().insert(
        9,
        session_door::Binding {
            epoch: 3,
            principal: Some(subc_protocol::Principal::Reserved {
                module_id: "notes".into(),
            }),
            scoped: false,
        },
    );
    handle_frame(call(3, "session.offsets", json!({})), &tx, &state)
        .await
        .unwrap();
    let error = decode_error(&rx.recv().await.unwrap());
    assert_eq!(error["code"], "invalid_request");
    assert!(error["detail"].get("causes").is_none());
}

#[tokio::test]
async fn paired_management_admission_refusal_does_not_enrich_excluded_methods() {
    let state = Arc::new(EngramState::default());
    let mut paired = local_binding(&state, 3);
    paired.principal = Some(subc_protocol::Principal::Reserved {
        module_id: "callosum".into(),
    });
    paired.scoped = true;
    paired.local_module = false;
    paired.paired_desktop = true;
    state.management_routes.lock().unwrap().insert(9, paired);

    let (tx, mut rx) = mpsc::channel(1);
    for (epoch, method, eligible) in [
        (3, SESSION_READ_OP, true),
        (3, backup_join::REQUEST, false),
        (3, backup_join::STATUS, false),
        (4, SESSION_READ_OP, false),
    ] {
        handle_frame(call(epoch, method, json!({})), &tx, &state)
            .await
            .unwrap();
        let error = decode_error(&rx.recv().await.unwrap());
        let mut expected = json!({"code":"caller_forbidden",
            "message":"management operation requires an operator connection"});
        if eligible {
            expected["detail"] =
                json!({"causes":[{"code":"caller_forbidden","group":"permission"}]});
        }
        assert_eq!(error, expected, "{method} epoch {epoch}");
    }
}

#[tokio::test]
async fn restore_export_archive_and_watch_refusals_are_enriched_at_egress() {
    let _kdf = kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly":true})).unwrap();
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel(2);
    handle_frame(desktop_management_bind_frame(), &tx, &state)
        .await
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
    let job = json!({"jobId":"00000000000000000000000000000000"});
    for (method, params, code, group) in [
        (
            backup_app::jobs::RESTORE_STATUS,
            job.clone(),
            "unknown_job",
            "not_found",
        ),
        (
            backup_app::jobs::EXPORT_STATUS,
            job.clone(),
            "unknown_job",
            "not_found",
        ),
        (
            archive::ops::READ_OP,
            json!({"archiveId":"00000000000000000000000000000000","offset":0,"length":0}),
            "archive_not_found",
            "not_found",
        ),
    ] {
        handle_frame(call(3, method, params), &tx, &state)
            .await
            .unwrap();
        let error = decode_error(&rx.recv().await.unwrap());
        assert_eq!(error["code"], code, "{method}");
        assert_eq!(
            error["detail"]["causes"],
            json!([{"code":code,"group":group}]),
            "{method}"
        );
    }
    let watch = || {
        Frame::build(
            FrameType::Request,
            Flags(control_flags().0 | subc_protocol::FLAG_SUBSCRIPTION),
            9,
            3,
            43,
            serde_json::to_vec(&json!({"method":backup_app::jobs::WATCH,"params":job})).unwrap(),
        )
        .unwrap()
    };
    handle_frame(watch(), &tx, &state).await.unwrap();
    // Drop the table entry without closing the watch, to prove the error uses
    // the watch opener rather than looking the binding up when delivering it.
    state.management_routes.lock().unwrap().remove(&9);
    let error = decode_error(&rx.recv().await.unwrap());
    assert_eq!(
        error["detail"]["causes"],
        json!([{"code":"unknown_job","group":"not_found"}])
    );

    bind_operator(&state, 9, 3);
    handle_frame(watch(), &tx, &state).await.unwrap();
    // A real rebind cancels the subscription before the queued task starts.
    handle_frame(desktop_management_bind_frame_at(9, 4), &tx, &state)
        .await
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
    let ended = rx.recv().await.unwrap();
    assert_eq!(ended.header.ty, FrameType::StreamEnd);
    assert_eq!(ended.header.epoch, 3);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn error_frames_drop_only_additive_causes_at_the_size_limit() {
    use crate::management::app_causes::AppContext;
    let state = EngramState::default();
    bind_operator(&state, 9, 3);
    let header = request(3, vec![]).header;
    let app = AppContext::for_request(
        &header,
        Some(archive::ops::READ_OP),
        state.management_routes.lock().unwrap().get(&9),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    let empty = json!({"code":"invalid_request", "message":""});
    let with_causes =
        json!({"code":"invalid_request", "message":"", "detail":{"causes":invalid_cause()}});
    let original_overhead = serde_json::to_vec(&empty).unwrap().len();
    let enriched_overhead = serde_json::to_vec(&with_causes).unwrap().len();
    let cap = crate::reply::MAX_BODY_BYTES;
    for (length, enriched) in [
        (cap - enriched_overhead, true),
        (cap - enriched_overhead + 1, false),
        (cap - original_overhead, false),
        (cap - original_overhead + 1, false),
    ] {
        let mut original = empty.clone();
        original["message"] = "x".repeat(length).into();
        send_route_error_body(&tx, 1, 9, 3, 43, original.clone(), None)
            .await
            .unwrap();
        let legacy = rx.recv().await.unwrap();
        send_route_error_body(
            &tx,
            1,
            9,
            3,
            43,
            original.clone(),
            Some(app.classify("invalid_request")),
        )
        .await
        .unwrap();
        let reply = rx.recv().await.unwrap();
        assert_eq!(reply.header.ver, legacy.header.ver);
        assert_eq!(reply.header.ty, legacy.header.ty);
        assert_eq!(reply.header.flags, legacy.header.flags);
        assert_eq!(reply.header.channel, legacy.header.channel);
        assert_eq!(reply.header.epoch, legacy.header.epoch);
        assert_eq!(reply.header.corr, legacy.header.corr);
        if enriched {
            assert_eq!(reply.body.len(), cap);
            let mut observed = decode_error(&reply);
            assert_eq!(observed["detail"]["causes"], invalid_cause());
            observed.as_object_mut().unwrap().remove("detail");
            assert_eq!(observed, original);
        } else {
            assert_eq!(reply.body, legacy.body);
        }
    }
}

#[tokio::test]
async fn refusal_shaping_preserves_the_original_detail_and_unmapped_errors() {
    use crate::management::app_causes::AppContext;
    let state = EngramState::default();
    bind_operator(&state, 9, 3);
    let header = request(3, vec![]).header;
    let app = AppContext::for_request(
        &header,
        Some(archive::ops::READ_OP),
        state.management_routes.lock().unwrap().get(&9),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    for detail in [
        None,
        Some(Value::Null),
        Some(json!({})),
        Some(json!({"field": "size"})),
        Some(json!([3])),
        Some(json!("text")),
        Some(json!({"causes":null})),
        Some(json!({"causes":[{"module":"peer","code":"other","group":"input"}]})),
    ] {
        let mut original = json!({"code":"invalid_request","message":"bad archive request"});
        if let Some(detail) = &detail {
            original["detail"] = detail.clone();
        }
        send_route_error_body(
            &tx,
            1,
            9,
            3,
            43,
            original.clone(),
            Some(app.classify("invalid_request")),
        )
        .await
        .unwrap();
        let reply = rx.recv().await.unwrap();
        if detail.as_ref().is_none_or(|value| {
            value.is_null()
                || value
                    .as_object()
                    .is_some_and(|fields| !fields.contains_key("causes"))
        }) {
            let mut observed = decode_error(&reply);
            assert_eq!(observed["detail"]["causes"], invalid_cause());
            observed["detail"].as_object_mut().unwrap().remove("causes");
            match detail {
                None => {
                    observed.as_object_mut().unwrap().remove("detail");
                }
                Some(Value::Null) => observed["detail"] = Value::Null,
                _ => (),
            }
            assert_eq!(observed, original);
        } else {
            assert_eq!(reply.body, serde_json::to_vec(&original).unwrap());
        }
    }
    for (code, message, expected_code, group) in [
        (
            "archive_unreadable",
            "password".into(),
            "archive_unreadable",
            "other",
        ),
        (
            "cloud_unreachable",
            https::LocalFault::Clock.mark("signed-in cloud rejected the time"),
            "clock_wrong",
            "settings",
        ),
    ] {
        let original = route_error_body(code, &message).unwrap();
        send_route_error_body(&tx, 1, 9, 3, 43, original.clone(), None)
            .await
            .unwrap();
        let legacy = decode_error(&rx.recv().await.unwrap());
        send_route_error_body(&tx, 1, 9, 3, 43, original, Some(app.classify(code)))
            .await
            .unwrap();
        let mut observed = decode_error(&rx.recv().await.unwrap());
        assert_eq!(observed["code"], expected_code);
        assert_eq!(
            observed["detail"]["causes"],
            json!([{"code":expected_code,"group":group}])
        );
        if legacy.get("detail").is_some() {
            observed["detail"].as_object_mut().unwrap().remove("causes");
        } else {
            observed.as_object_mut().unwrap().remove("detail");
        }
        assert_eq!(observed, legacy);
    }

    let original = route_error_body("unavailable", "try later").unwrap();
    send_route_error_body(
        &tx,
        1,
        9,
        3,
        43,
        original.clone(),
        Some(app.classify("unavailable")),
    )
    .await
    .unwrap();
    assert_eq!(
        rx.recv().await.unwrap().body,
        serde_json::to_vec(&original).unwrap()
    );
}
