use crate::{management::*, test_support::*};
use serde_json::Value;

mod backup;
mod restore_damage;
mod tls;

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

// Model a reader that knows the old members but not the new cause list.
#[derive(Debug, Default, PartialEq, Eq, serde::Deserialize)]
struct LegacyDetail {
    field: Option<String>,
    reason: Option<String>,
}

#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
struct LegacyError {
    code: String,
    message: String,
    detail: Option<LegacyDetail>,
}

impl LegacyError {
    fn needs_corrected_input(&self) -> bool {
        matches!(
            self.code.as_str(),
            "invalid_request" | "restore_paths_unmatched"
        )
    }
}

fn assert_legacy_error(original: &Value, frame: &Frame) {
    let before: LegacyError = serde_json::from_value(original.clone()).unwrap();
    let after: LegacyError = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        before.needs_corrected_input(),
        after.needs_corrected_input()
    );
    assert_eq!((after.code, after.message), (before.code, before.message));
    if let Some(detail) = before.detail {
        assert_eq!(after.detail, Some(detail));
    } else {
        // For absent and null detail, the new object may hold just the causes.
        assert_eq!(after.detail.unwrap_or_default(), LegacyDetail::default());
    }
}

#[tokio::test]
async fn worker_text_cannot_supply_a_clock_cause_live_or_on_replay() {
    use crate::backup_app::request_keys::{Refusal, RequestKey, Scope};
    use crate::management::app_causes::AppContext;

    let _kdf = kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly":true})).unwrap();
    let state = Arc::new(state);
    bind_operator(&state, 9, 3);
    let method = backup_app::jobs::EXPORT_START;
    let params = json!({"requestKey":"stored-refusal"});
    let header = call(3, method, params.clone()).header;
    let app = AppContext::for_request(
        &header,
        Some(method),
        state.management_routes.lock().unwrap().get(&9),
    );
    assert!(app.is_some());
    let (tx, mut rx) = mpsc::channel(1);

    // The rejection is ordinary Worker data, not a result of the signed
    // sign-in clock check. Legacy naming still finds its marker in the text.
    let failure = crate::cloud_route_error(cloud::CloudError::Rejected(
        409,
        json!({"code":"clock_wrong", "detail":"diagnostic: [clock_wrong]"}).to_string(),
    ));
    assert_eq!(failure.0, "gateway_refused");
    crate::send_route_error(&tx, 1, 9, 3, 43, &failure.0, &failure.1)
        .await
        .unwrap();
    let legacy_raw = rx.recv().await.unwrap();
    assert_eq!(decode_error(&legacy_raw)["code"], "clock_wrong");
    crate::management::app_causes::refuse(&tx, &header, app, &failure.0, &failure.1)
        .await
        .unwrap();
    let raw = rx.recv().await.unwrap();

    let refusal = Refusal::from(failure);
    assert_eq!(refusal.code, "clock_wrong");
    backup_app::jobs::refuse(&tx, &header, refusal.clone(), None)
        .await
        .unwrap();
    let legacy_named = rx.recv().await.unwrap();
    backup_app::jobs::refuse(&tx, &header, refusal.clone(), app)
        .await
        .unwrap();
    let named = rx.recv().await.unwrap();

    // Older answers store only the code and detail, so replay cannot recover
    // proof that the clock was checked.
    let key = RequestKey::parse(method, &mut params.clone()).unwrap();
    let scope = Scope::read(&state).unwrap();
    assert_eq!(
        key.commit(&scope, |_, _| Ok(Err(refusal)))
            .unwrap_err()
            .code,
        "clock_wrong"
    );
    handle_frame(call(3, method, params), &tx, &state)
        .await
        .unwrap();
    let replayed = rx.recv().await.unwrap();
    for (name, actual, legacy) in [
        ("live raw", &raw, &legacy_raw),
        ("live named", &named, &legacy_named),
        ("keyed replay", &replayed, &legacy_named),
    ] {
        assert_eq!(decode_error(actual), decode_error(legacy), "{name}");
        assert_eq!(actual.body, legacy.body, "{name}");
    }
    drop(scope);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn worker_publication_code_does_not_pass_for_a_local_code() {
    publication_refusal_without_cause(
        json!({"code":"publish_cloud_not_configured"}),
        "publish_cloud_publish_terminal",
    )
    .await;
}

#[tokio::test]
async fn worker_diagnostic_cannot_supply_a_storage_ceiling_cause() {
    publication_refusal_without_cause(
        json!({"code":"other", "detail":"This error is unrelated to storage_ceiling_exceeded."}),
        "publish_storage_ceiling_exceeded",
    )
    .await;
}

async fn publication_refusal_without_cause(body: Value, legacy_code: &str) {
    use crate::management::app_causes::AppContext;
    use crate::publication::recovery::{
        classify_publish_recovery, publish_phase_error, PublishRecoveryAction,
    };

    let body = body.to_string();
    let refusal = cloud::classify_publish_refusal(409, body.clone());
    let PublishRecoveryAction::Terminal { code, detail } =
        classify_publish_recovery(&cloud::CloudError::PublishRefusal(refusal), 0)
    else {
        panic!("the Worker refusal must be terminal");
    };
    let (code, message) = publish_phase_error((code, detail));
    assert_eq!(code, legacy_code);
    assert!(message.contains(&body));

    let state = EngramState::default();
    bind_operator(&state, 9, 3);
    let header = call(3, BACKUP_PUBLISH_OP, json!({})).header;
    let app = AppContext::for_request(
        &header,
        Some(BACKUP_PUBLISH_OP),
        state.management_routes.lock().unwrap().get(&9),
    );
    assert!(app.is_some());
    let (tx, mut rx) = mpsc::channel(1);
    send_route_error(&tx, 1, 9, 3, 43, &code, &message)
        .await
        .unwrap();
    let legacy = rx.recv().await.unwrap();
    crate::management::app_causes::refuse(&tx, &header, app, &code, &message)
        .await
        .unwrap();
    let response = rx.recv().await.unwrap();
    assert_eq!(
        decode_error(&response),
        json!({"code":code,"message":message})
    );
    assert_eq!(response.body, legacy.body);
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
        (3, SESSION_ADMIT_OP, true),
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
            if method == SESSION_ADMIT_OP {
                expected["detail"]["causes"][0]["started"] = json!("no");
            }
        }
        assert_eq!(error, expected, "{method} epoch {epoch}");
    }
}

#[tokio::test]
async fn pre_execution_and_uncertain_errors_have_different_started() {
    let _kdf = kdf();
    let (path, mut state, ..) = backup_verification_fixture();
    state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel(2);
    handle_frame(desktop_management_bind_frame(), &tx, &state)
        .await
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);

    for (method, stage) in [
        (RESTORE_RUN_OP, None),
        (backup_app::delete_restore_points::OPERATION, None),
        (backup_app::jobs::RESTORE_START, None),
        (BACKUP_PUBLISH_OP, Some("no")),
    ] {
        handle_management_request_with_policy(
            call(
                3,
                method,
                json!({"workerUrl":"https://not-used.example", "dryRun":true}),
            ),
            &tx,
            &state,
            None,
            false,
        )
        .await
        .unwrap();
        let error = decode_error(&rx.recv().await.unwrap());
        let mut expected = invalid_cause();
        if let Some(stage) = stage {
            expected[0]["started"] = json!(stage);
        }
        assert_eq!(error["detail"]["causes"], expected, "{method}");
    }

    let archive_id = "00000000000000000000000000000000";
    handle_frame(
        call(3, archive::ops::DELETE_OP, json!({"archiveId":archive_id})),
        &tx,
        &state,
    )
    .await
    .unwrap();
    let prompt = rx.recv().await.unwrap();
    assert_eq!(prompt.header.ty, FrameType::Request);
    let refusal = Frame::build(
        FrameType::Error,
        control_flags(),
        0,
        0,
        prompt.header.corr,
        serde_json::to_vec(&ErrorBody::new("operator_declined", "Declined")).unwrap(),
    )
    .unwrap();
    assert!(state.operator.reply(&refusal));
    let error = decode_error(&rx.recv().await.unwrap());
    assert_eq!(error["code"], "operator_declined");
    assert_eq!(
        error["detail"]["causes"],
        json!([{"code":"operator_declined", "group":"permission", "started":"no"}])
    );

    handle_frame(call(3, BACKUP_PUBLISH_OP, json!({})), &tx, &state)
        .await
        .unwrap();
    let error = decode_error(&rx.recv().await.unwrap());
    assert_eq!(error["code"], "publish_cloud_not_configured");
    assert_eq!(
        error["detail"]["causes"],
        json!([{"code":"publish_cloud_not_configured", "group":"settings", "started":"unknown"}])
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn started_on_first_keyed_refusal_can_push_only_that_frame_over_the_limit() {
    use backup_app::{
        jobs,
        request_keys::{Refusal, RequestKey, Scope},
    };

    let (path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    bind_operator(&state, 9, 3);
    let (tx, mut rx) = mpsc::channel(1);
    let mut params = json!({"requestKey":"large-refusal"});
    let method = jobs::RESTORE_START;
    let frame = call(3, method, params.clone());
    let app = AppContext::for_request(
        &frame.header,
        Some(method),
        state.management_routes.lock().unwrap().get(&9),
    );
    assert!(app.is_some());
    let scope = Scope::read(&state).unwrap();
    let key = RequestKey::parse(method, &mut params).unwrap();

    let mut enriched = json!({"code":"invalid_request", "message":"Refused",
        "detail":{"message":"Refused", "padding":"", "causes":invalid_cause()}});
    let padding =
        "x".repeat(crate::reply::MAX_BODY_BYTES - serde_json::to_vec(&enriched).unwrap().len());
    enriched["detail"]["padding"] = json!(padding);
    let mut legacy = enriched.clone();
    legacy["detail"].as_object_mut().unwrap().remove("causes");
    let refusal = Refusal::with_detail("invalid_request", legacy["detail"].clone());
    let expected_stored = json!({"Err":{"code":"invalid_request", "detail":legacy["detail"]}});
    let first = key
        .commit(&scope, |_, _| Ok(Err(refusal.before())))
        .unwrap_err();
    jobs::refuse(&tx, &frame.header, first, app).await.unwrap();
    let first = rx.recv().await.unwrap();
    assert_eq!(first.body, serde_json::to_vec(&legacy).unwrap());

    let stored = scope
        .store
        .backup_request_answer(scope.account, method, "large-refusal", backup_app::now_ms())
        .unwrap()
        .unwrap();
    assert_eq!(stored.answer, serde_json::to_vec(&expected_stored).unwrap());
    handle_frame(frame, &tx, &state).await.unwrap();
    let replay = rx.recv().await.unwrap();
    assert_eq!(replay.body.len(), crate::reply::MAX_BODY_BYTES);
    assert_eq!(decode_error(&replay), enriched);
    drop(scope);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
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
    let mut recordings = serde_json::Map::new();
    for (sample, method, params, code, group, stage) in [
        (
            Some("restore-status-unknown"),
            backup_app::jobs::RESTORE_STATUS,
            job.clone(),
            "unknown_job",
            "not_found",
            None,
        ),
        (
            Some("export-status-unknown"),
            backup_app::jobs::EXPORT_STATUS,
            job.clone(),
            "unknown_job",
            "not_found",
            None,
        ),
        (
            Some("archive-read-missing"),
            archive::ops::READ_OP,
            json!({"archiveId":"00000000000000000000000000000000","offset":0,"length":0}),
            "archive_not_found",
            "not_found",
            None,
        ),
        (
            Some("restore-run-unmatched"),
            RESTORE_RUN_OP,
            json!({"paths":[]}),
            "restore_paths_unmatched",
            "not_found",
            Some("no"),
        ),
        (
            None,
            EXPORT_GENERATION_OP,
            json!({"generationSeq":1,"dir":path.join("export")}),
            "export_cloud_not_configured",
            "settings",
            Some("no"),
        ),
    ] {
        handle_frame(call(3, method, params.clone()), &tx, &state)
            .await
            .unwrap();
        let error = decode_error(&rx.recv().await.unwrap());
        assert_eq!(error["code"], code, "{method}");
        let mut cause = json!({"code":code,"group":group});
        if let Some(stage) = stage {
            cause["started"] = json!(stage);
        }
        assert_eq!(error["detail"]["causes"], json!([cause]), "{method}");
        if let Some(sample) = sample {
            recordings.insert(
                sample.into(),
                json!({"method":method,"params":params,"frame":"error","reply":error}),
            );
        }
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
    recordings.insert(
        "job-watch-unknown".into(),
        json!({"method":backup_app::jobs::WATCH,"params":job,"frame":"error","reply":error}),
    );
    assert_error_recordings(Value::Object(recordings));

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

fn assert_error_recordings(actual: Value) {
    if let Some(path) = std::env::var_os("ENGRAM_CAUSE_ERROR_RECORDING_OUTPUT") {
        use std::{fs::OpenOptions, io::Write};

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        serde_json::to_writer_pretty(&file, &actual).unwrap();
        file.write_all(b"\n").unwrap();
    } else {
        let expected = include_str!("../../../contract-samples/engram-causes-v1/errors.json");
        assert_eq!(actual, serde_json::from_str::<Value>(expected).unwrap());
    }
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
async fn full_refusal_cause_list_moves_an_engram_entry_from_the_end_without_loss() {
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
    let mut list = vec![json!({
        "module":"peer", "code":"invalid_request", "group":"input", "started":"yes"
    })];
    for i in 1..7 {
        list.push(json!({"module":"peer", "code":format!("other_{i}"), "group":"other"}));
    }
    let existing_engram = json!({
        "module":"engram", "code":"invalid_request", "group":"input", "started":"no",
        "values":{}, "extension":{"keep":true}
    });
    let mut promoted = existing_engram.clone();
    promoted.as_object_mut().unwrap().remove("started");
    for (last, first) in [
        (existing_engram, promoted),
        (
            json!({"module":"peer", "code":"last", "group":"other"}),
            invalid_cause()[0].clone(),
        ),
    ] {
        let mut existing = list.clone();
        existing.push(last);
        let original = json!({"code":"invalid_request", "message":"bad archive request",
            "detail":{"field":"size", "causes":existing}});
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
        let frame = rx.recv().await.unwrap();
        let mut actual = decode_error(&frame);
        let mut expected = vec![first];
        expected.extend(list.iter().cloned());
        assert_eq!(actual["detail"]["causes"], json!(expected));
        assert_legacy_error(&original, &frame);
        actual["detail"]["causes"] = json!(existing);
        assert_eq!(actual, original);
    }
}

#[tokio::test]
async fn promoted_engram_entry_uses_only_the_current_operation_stage() {
    use crate::management::started::Stage;

    let state = EngramState::default();
    bind_operator(&state, 9, 3);
    let header = request(3, vec![]).header;
    let app = AppContext::for_request(
        &header,
        Some(archive::ops::DELETE_OP),
        state.management_routes.lock().unwrap().get(&9),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    let attributed = json!({"module":"engram", "code":"invalid_request", "group":"input",
        "values":{}, "extension":{"keep":true}});
    let rest = [
        json!({"module":"peer", "code":"invalid_request", "group":"input", "started":"no"}),
        json!({"module":"engram", "code":"other", "group":"other", "started":"yes"}),
    ];
    for (incoming, proof, outgoing) in [
        (Some("no"), Some(Stage::Uncertain), Some("unknown")),
        (Some("no"), Some(Stage::Begun), Some("yes")),
        (Some("no"), None, None),
        (None, Some(Stage::Before), Some("no")),
    ] {
        let mut duplicate = attributed.clone();
        if let Some(incoming) = incoming {
            duplicate["started"] = json!(incoming);
        }
        let existing = json!([rest[0], duplicate, rest[1]]);
        let original = json!({"code":"invalid_request", "message":"bad archive request",
            "detail":{"field":"size", "causes":existing}});
        send_route_error_body(
            &tx,
            1,
            9,
            3,
            43,
            original.clone(),
            Some(app.with_stage(proof).classify("invalid_request")),
        )
        .await
        .unwrap();
        let mut actual = decode_error(&rx.recv().await.unwrap());
        let mut first = attributed.clone();
        if let Some(outgoing) = outgoing {
            first["started"] = json!(outgoing);
        }
        assert_eq!(
            actual["detail"]["causes"],
            json!([first, rest[0], rest[1]]),
            "{incoming:?} / {proof:?}"
        );
        actual["detail"]["causes"] = existing;
        assert_eq!(actual, original);
    }
}

#[tokio::test]
async fn replay_promotes_an_engram_entry_without_reusing_its_stage() {
    use backup_app::{
        jobs,
        request_keys::{Refusal, RequestKey, Scope},
    };

    let (path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    bind_operator(&state, 9, 3);
    let mut params = json!({"requestKey":"recorded-cause"});
    let method = jobs::RESTORE_START;
    let frame = call(3, method, params.clone());
    let scope = Scope::read(&state).unwrap();
    let key = RequestKey::parse(method, &mut params).unwrap();
    let mut promoted = json!({"module":"engram", "code":"invalid_request", "group":"input", "started":"no", "extension":42});
    let peer = json!({"module":"peer", "code":"invalid_request", "group":"input", "started":"yes"});
    let detail = json!({"message":"Refused", "causes":[peer, promoted]});
    let _recorded = key
        .commit(&scope, |_, _| {
            Ok(Err(Refusal::with_detail("invalid_request", detail.clone())))
        })
        .unwrap_err();

    let (tx, mut rx) = mpsc::channel(1);
    handle_frame(frame, &tx, &state).await.unwrap();
    let mut replay = decode_error(&rx.recv().await.unwrap());
    promoted.as_object_mut().unwrap().remove("started");
    assert_eq!(replay["detail"]["causes"], json!([promoted, peer]));
    replay["detail"]["causes"] = detail["causes"].clone();
    assert_eq!(
        replay,
        json!({"code":"invalid_request", "message":"Refused", "detail":detail})
    );
    assert_eq!(
        key.replay(&scope).unwrap().unwrap().unwrap_err().detail,
        detail
    );
    drop(scope);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn origin_attribution_requires_proof_for_the_same_refusal() {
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
    let foreign = json!({"code":"invalid_request", "group":"input", "started":"yes"});
    let original = json!({"code":"invalid_request", "message":"bad archive request",
        "detail":{"module":"not-the-producer", "causes":[foreign]}});
    for origin in [None, Some("peer"), Some("not/a/module")] {
        let mut context = app.classify("invalid_request");
        context.detail_origin = origin;
        send_route_error_body(&tx, 1, 9, 3, 43, original.clone(), Some(context))
            .await
            .unwrap();
        let reply = rx.recv().await.unwrap();
        if origin == Some("peer") {
            let mut actual = decode_error(&reply);
            let mut attributed = foreign.clone();
            attributed["module"] = json!("peer");
            assert_eq!(
                actual["detail"]["causes"],
                json!([invalid_cause()[0], attributed])
            );
            actual["detail"]["causes"] = original["detail"]["causes"].clone();
            assert_eq!(actual, original);
        } else {
            assert_eq!(reply.body, serde_json::to_vec(&original).unwrap());
        }
    }

    crate::management::app_causes::refuse(&tx, &header, Some(app), "invalid_request", "bad offset")
        .await
        .unwrap();
    let next = decode_error(&rx.recv().await.unwrap());
    assert_eq!(next["detail"]["causes"], invalid_cause());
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
        Some(json!({"causes":[]})),
        Some(json!({"causes":vec![json!({"module":"peer", "code":"other", "group":"input"}); 9]})),
        Some(
            json!({"causes":[{"module":"peer", "code":"other", "group":"input"},
            {"module":"peer", "code":"Not Valid", "group":"input"}]}),
        ),
        Some(json!({"causes":[
            {"module":"peer", "code":"first", "group":"input"},
            4,
            {"module":"engram", "code":"invalid_request", "group":"input"},
        ]})),
        Some(json!({"causes":[
            {"module":"peer", "code":"first", "group":"input"},
            {"module":"peer", "code":"missing_group"},
            {"module":"engram", "code":"invalid_request", "group":"input"},
        ]})),
        Some(json!({"causes":[{"module":"peer", "code":"other", "group":"input", "started":5}]})),
        Some(json!({"causes":[{"module":"peer", "code":"other", "group":"input", "values":true}]})),
        Some(json!({"causes":[{"module":"bad/module", "code":"other", "group":"input"}]})),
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
            assert_legacy_error(&original, &reply);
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
    let original = route_error_body("archive_unreadable", "password").unwrap();
    send_route_error_body(
        &tx,
        1,
        9,
        3,
        43,
        original.clone(),
        Some(app.classify("archive_unreadable")),
    )
    .await
    .unwrap();
    let frame = rx.recv().await.unwrap();
    let mut observed = decode_error(&frame);
    assert_eq!(
        observed["detail"]["causes"],
        json!([{"code":"archive_unreadable","group":"other"}])
    );
    assert_legacy_error(&original, &frame);
    observed["detail"].as_object_mut().unwrap().remove("causes");
    assert_eq!(observed, original);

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
