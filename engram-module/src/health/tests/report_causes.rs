use crate::*;
use serde_json::Value;
use subc_protocol::session::HealthAnswer;

const NOW_S: u64 = 1_780_000_000;
const ACCOUNT: [u8; 16] = [42; 16];
const WAITING: u64 = BACKPRESSURE_CAPTURE_LIMIT;
const STREAK_START: u64 = NOW_S - 100;

fn report_state() -> Arc<EngramState> {
    let state = Arc::new(EngramState::default());
    state.record_capture_failure_gate_evaluation(false);
    state.health_cache.write().unwrap().account_id = Some(ACCOUNT);
    state
}

fn cause_wire(causes: Vec<cortexkit_causes::Cause>) -> Value {
    json!(causes)
}

fn selected(state: &EngramState) -> (Value, Value) {
    let (problem, causes) =
        state.backup_health_problem_with_causes_at(ACCOUNT, true, NOW_S * 1000, None);
    check_overview(problem.clone(), &causes);
    (problem.unwrap_or(Value::Null), cause_wire(causes))
}

fn check_overview(problem: Option<Value>, causes: &[cortexkit_causes::Cause]) {
    let reply =
        crate::backup_app::overview_tests::render_health_problem(problem.clone(), causes.to_vec());
    if let Some(problem) = problem {
        assert_eq!(reply["code"], problem["code"]);
        assert_eq!(reply["sentence"], problem["sentence"]);
    }
    assert_eq!(
        reply.get("causes").cloned(),
        (!causes.is_empty()).then(|| json!(causes))
    );
}

async fn health_frame(state: &Arc<EngramState>) -> Frame {
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        0,
        0,
        43,
        serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap(),
    )
    .unwrap();
    let (sender, mut replies) = mpsc::channel(1);
    handle_control_request(request, &sender, state)
        .await
        .unwrap();
    let reply = replies.try_recv().unwrap();
    assert_eq!(reply.header.corr, 43);
    assert_eq!(reply.header.channel, 0);
    assert_eq!(reply.header.flags, control_flags());
    reply
}

#[test]
fn capture_gates_and_classified_outcomes_keep_their_order() {
    for (backpressure, failure_gate) in [(true, false), (false, true), (true, true)] {
        for outcome in [Some("keys_out_of_date"), Some("catalog_invalid"), None] {
            for below_another_problem in [false, true] {
                let state = report_state();
                state.record_capture_failure_gate_evaluation(failure_gate);
                {
                    let mut snap = state.health_cache.write().unwrap();
                    snap.account_gone = below_another_problem;
                    snap.capture_halted = backpressure;
                    snap.staged_unpublished = if backpressure { WAITING } else { 0 };
                    snap.capture_failure_count = CAPTURE_FAILURE_CEILING;
                    snap.capture_failure_streak_started_at = Some(STREAK_START);
                    snap.capture_outcome_code = outcome.map(str::to_owned);
                }

                let mut expected = Vec::new();
                if below_another_problem {
                    expected.push(json!({"code":"account_gone", "group":"not_found"}));
                }
                if backpressure {
                    expected.push(json!({"code":"capture_waiting_for_uploads", "group":"limit", "values":{"waiting":WAITING}}));
                }
                if failure_gate {
                    expected.push(json!({"code":"capture_repeated_failures", "group":"other", "values":{"failures":CAPTURE_FAILURE_CEILING, "first_failure":STREAK_START*1000}}));
                }
                if outcome == Some("keys_out_of_date") {
                    expected.push(json!({"code":"keys_out_of_date", "group":"sign_in"}));
                }
                let (problem, causes) = selected(&state);
                assert_eq!(
                    problem["code"],
                    if below_another_problem {
                        "account_gone"
                    } else {
                        outcome.unwrap_or("capture_halted")
                    }
                );
                assert_eq!(causes, json!(expected));
            }
        }
    }
}

#[tokio::test]
async fn degraded_health_wire_preserves_the_problem_and_deduplicates_causes() {
    let state = report_state();
    {
        let mut snap = state.health_cache.write().unwrap();
        snap.keys_out_of_date = true;
        snap.capture_halted = true;
        snap.staged_unpublished = WAITING;
        snap.capture_outcome_code = Some("keys_out_of_date".into());
        snap.descriptor_rejections = vec![("module".into(), "invalid descriptor".into())];
    }
    state
        .retired_cache_warnings
        .set(vec!["Keep /old/backup/cache aside".into()])
        .unwrap();
    let reply = health_frame(&state).await;
    assert_eq!(reply.header.ty, FrameType::Response);
    let parsed = serde_json::from_slice::<HealthAnswer>(&reply.body).unwrap();
    let mut wire: Value = serde_json::from_slice(&reply.body).unwrap();
    assert!(parsed.causes().is_some());
    assert_eq!(wire["status"], "degraded");
    assert_eq!(wire["metrics"]["backupProblem"]["code"], "keys_out_of_date");
    assert_eq!(
        wire.as_object_mut().unwrap().remove("causes"),
        Some(json!([
            {"code":"keys_out_of_date", "group":"sign_in"},
            {"code":"capture_waiting_for_uploads", "group":"limit", "values":{"waiting":WAITING}},
            {"code":"backup_list_rejected", "group":"input"},
            {"code":"backup_retired_cache_kept", "group":"other"},
        ]))
    );
    let legacy: ModuleControlResponse = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(wire, serde_json::to_value(legacy).unwrap());
    assert!(wire["detail"]
        .as_str()
        .unwrap()
        .contains("/old/backup/cache"));
}

#[tokio::test]
async fn an_unmapped_selected_problem_blocks_lower_causes_on_the_wire() {
    let state = report_state();
    {
        let mut snap = state.health_cache.write().unwrap();
        snap.capture_halted = true;
        snap.staged_unpublished = WAITING;
        snap.last_publish_failure = Some(health::PublishFailure {
            generation_seq: 10,
            code: "publish_storage_ceiling_exceeded".into(),
            at: NOW_S,
            used_bytes: None,
            quota_bytes: None,
            ready_at_ms: None,
        });
    }
    let (problem, causes) = selected(&state);
    assert_eq!(problem["code"], "publish_storage_ceiling_exceeded");
    assert_eq!(causes, json!([]));
    let reply = health_frame(&state).await;
    let wire: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(wire["status"], "degraded");
    assert_eq!(
        wire["metrics"]["backupProblem"]["code"],
        "publish_storage_ceiling_exceeded"
    );
    assert!(wire.get("causes").is_none());
}

#[tokio::test]
async fn ok_health_omits_causes_even_when_the_selected_problem_is_mapped() {
    let state = report_state();
    state.health_cache.write().unwrap().enrolled = true;
    let reply = health_frame(&state).await;
    let wire: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(wire["status"], "ok");
    assert_eq!(
        wire["metrics"]["backupProblem"]["code"],
        "publish_cloud_not_configured"
    );
    assert!(wire.get("causes").is_none());
    assert_eq!(
        cause_wire(state.current_health_report().causes),
        json!([
            {"code":"publish_cloud_not_configured", "group":"settings"}
        ])
    );
}

#[test]
fn metered_hold_follows_the_branch_that_can_explain_it() {
    use crate::test_support::*;

    let _kdf = kdf();
    let key = include_bytes!("../../enrollment/tests/recovery-derived-key-v1/success.json");
    let (path, state) = crate::enrollment::recovery_seal::with_test_reply(key, || {
        publish_staleness_fixture(None, 0)
    });
    mark_cloud_enrollment(&state);
    state.settings.test_cloud_url("http://offline.invalid");
    state.signals.record(
        1,
        signals::Sourced {
            value: signals::Power::Ac,
            source: None,
        },
        signals::Sourced {
            value: signals::Network::Metered,
            source: None,
        },
    );

    let metered = json!({"code":"network_metered", "group":"settings"});
    let gone = json!({"code":"account_gone", "group":"not_found"});
    let stale_at = NOW_S - 5 * 24 * 3600;
    let stale =
        json!({"code":"publish_stale", "group":"other", "values":{"last_upload":stale_at*1000}});
    let waiting = json!({"code":"capture_waiting_for_uploads", "group":"limit", "values":{"waiting":WAITING}});
    let repeated = json!({"code":"capture_repeated_failures", "group":"other", "values":{"failures":CAPTURE_FAILURE_CEILING}});
    for (gone_account, publish_loud, backpressure, failure_gate, code, causes) in [
        (false, false, false, false, None, json!([])),
        (
            false,
            false,
            true,
            false,
            Some("capture_halted"),
            json!([waiting, metered]),
        ),
        (
            false,
            true,
            false,
            false,
            Some("publish_stale"),
            json!([stale, metered]),
        ),
        (
            true,
            true,
            false,
            false,
            Some("account_gone"),
            json!([gone, stale, metered]),
        ),
        (
            true,
            false,
            false,
            false,
            Some("account_gone"),
            json!([gone, metered]),
        ),
        (
            true,
            true,
            true,
            false,
            Some("account_gone"),
            json!([gone, waiting, metered, stale]),
        ),
        (
            false,
            true,
            true,
            true,
            Some("capture_halted"),
            json!([waiting, repeated, stale, metered]),
        ),
    ] {
        state.record_capture_failure_gate_evaluation(failure_gate);
        *state.health_cache.write().unwrap() = health::HealthSnapshot {
            account_id: Some(ACCOUNT),
            enrolled: true,
            account_gone: gone_account,
            staged_unpublished: if backpressure { WAITING } else { 1 },
            capture_halted: backpressure,
            capture_failure_count: CAPTURE_FAILURE_CEILING,
            last_publish_unix: Some(if publish_loud { stale_at } else { NOW_S }),
            ..Default::default()
        };
        let (problem, actual) = selected(&state);
        assert_eq!(problem["code"].as_str(), code);
        assert_eq!(actual, causes, "selected problem: {problem}");
        if !gone_account && !failure_gate && code.is_some() {
            assert_eq!(problem["sentence"], backup_app::METERED_SENTENCE);
        }
    }

    for pause in [
        None,
        Some(engram_store::BackupPause {
            started_at_ms: 0,
            until_at_ms: None,
        }),
    ] {
        let (problem, causes) =
            state.backup_health_problem_with_causes_at([43; 16], true, NOW_S * 1000, pause);
        assert_eq!(
            problem.as_ref().and_then(|p| p["code"].as_str()),
            pause.map(|_| "paused")
        );
        assert_eq!(cause_wire(causes), json!([]));
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn refreshed_capture_cause_uses_the_durable_streak_start_after_reopening() {
    use crate::test_support::*;

    let (path, state) = ceremony_test_state();
    let record_failure = |state: &EngramState| {
        let store = state.store.as_ref().unwrap();
        store
            .record_capture_attempt_with_cost(
                Some("catalog_invalid"),
                None,
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
        store.capture_attempt().unwrap().unwrap()
    };
    let first = record_failure(&state).attempted_at;
    std::thread::sleep(std::time::Duration::from_secs(1));
    for _ in 1..CAPTURE_FAILURE_CEILING {
        assert!(record_failure(&state).attempted_at > first);
    }
    let check = |state: &EngramState| {
        state.record_capture_failure_gate_evaluation(true);
        state.refresh_startup_health_cache();
        let report = state.current_health_report();
        assert_eq!(report.metrics["backupProblem"]["code"], "catalog_invalid");
        check_overview(
            Some(report.metrics["backupProblem"].clone()),
            &report.causes,
        );
        assert_eq!(
            cause_wire(report.causes),
            json!([
                {"code":"capture_repeated_failures", "group":"other", "values":{"failures":CAPTURE_FAILURE_CEILING, "first_failure":first*1000}}
            ])
        );
    };
    check(&state);
    drop(state);
    let (_, state) = ceremony_test_state_at(path.clone());
    check(&state);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn scheduled_verification_causes_distinguish_failure_from_uncertainty() {
    use engram_store::ScheduledVerifyOutcome as Outcome;

    let state = report_state();
    for (outcome, code, group) in [
        (Outcome::Failed, "backup_verification_failed", "other"),
        (
            Outcome::Inconclusive,
            "backup_verification_inconclusive",
            "connection",
        ),
        (Outcome::Unknown, "backup_verification_unknown", "other"),
    ] {
        state.health_cache.write().unwrap().last_verify_run =
            Some(engram_store::ScheduledVerifyRow {
                attempted_at: NOW_S,
                outcome,
                generation: None,
                source: None,
                scope: None,
                objects_checked: None,
                encodings_json: None,
                failure_count: 0,
                failures_json: None,
                skip_reason: None,
            });
        let (problem, causes) = selected(&state);
        assert_eq!(problem["code"], "verify_failed");
        assert_eq!(causes, json!([{"code":code, "group":group}]));
    }
}

#[test]
fn composite_health_causes_keep_predicate_order_and_stop_at_eight() {
    use engram_store::{GenerationCaptureSkip as Skip, GenerationCaptureSkipCause as Kind};

    fn skip(cause: Kind) -> Skip {
        Skip {
            cause,
            entry_id: "notes/folder".into(),
            reason: "not captured".into(),
            repo_limit: None,
        }
    }

    const SWEEP_ACCOUNT: [u8; 16] = [76; 16];
    type Case = (&'static str, &'static str, fn(&mut EngramState));
    let cases: [Case; 11] = [
        ("backup_cleanup_halted", "other", |s| {
            s.health_cache.get_mut().unwrap().account_id = Some(SWEEP_ACCOUNT);
        }),
        ("backup_journal_large", "limit", |s| {
            s.health_cache.get_mut().unwrap().last_journal = Some(health::LastJournal {
                generation: 1,
                pub_id: [0; 16],
                sizes: Some(engram_core::staging::JournalSizes {
                    plaintext_bytes: engram_core::envelope::STAGING_JOURNAL_PLAINTEXT_CAP,
                    sealed_bytes: 0,
                }),
                error: None,
            });
        }),
        ("backup_list_rejected", "input", |s| {
            s.health_cache.get_mut().unwrap().descriptor_rejections =
                vec![("notes".into(), "rejected".into())];
        }),
        ("backup_source_missing", "not_found", |s| {
            s.health_cache.get_mut().unwrap().absent_sources =
                vec![health::AbsentPortableSourceMetric {
                    entry_id: "notes/folder".into(),
                    reason: "missing".into(),
                    ever_captured: true,
                }];
        }),
        ("backup_exclusion_refused", "settings", |s| {
            s.health_cache.get_mut().unwrap().refused_exclusions =
                vec![("notes/db".into(), "refused".into())];
        }),
        ("backup_project_over_limit", "limit", |s| {
            s.health_cache.get_mut().unwrap().over_limit.skips =
                vec![skip(Kind::RepoOverBackupLimit)];
        }),
        ("backup_project_skipped", "other", |s| {
            s.health_cache.get_mut().unwrap().repo_root_skips =
                vec![skip(Kind::RepoRootUnreadable)];
        }),
        ("backup_files_left_out", "other", |s| {
            s.health_cache.get_mut().unwrap().left_out =
                health::LeftOut::of(&[skip(Kind::FolderOverDiskSpace)]);
        }),
        ("backup_not_ready", "other", |s| {
            *s.readiness_refusal.write().unwrap() = Some("not ready".into());
        }),
        ("backup_retired_cache_kept", "other", |s| {
            s.retired_cache_warnings
                .set(vec!["Keep /old/backup/cache aside".into()])
                .unwrap();
        }),
        ("backup_list_write_failed", "disk", |s| {
            s.catalog_write_error = Some("catalog could not be written".into());
        }),
    ];
    cloud::observe_sweep_health(
        SWEEP_ACCOUNT,
        &json!({"sweep_halted":{"reason":"C1", "at_ms":"1"}}),
    )
    .unwrap();
    let check = |cases: &[Case]| {
        let mut state = EngramState::default();
        state.record_capture_failure_gate_evaluation(false);
        for (_, _, set) in cases {
            set(&mut state);
        }
        let report = state.current_health_report();
        assert_eq!(
            report.status,
            HealthStatus::Degraded,
            "{}: {}",
            cases[0].0,
            report.detail
        );
        assert_eq!(
            report.metrics["backupProblem"]["code"],
            "backup_health_degraded"
        );
        check_overview(
            Some(report.metrics["backupProblem"].clone()),
            &report.causes,
        );
        let expected = cases
            .iter()
            .take(8)
            .map(|(code, group, _)| json!({"code":code, "group":group}))
            .collect::<Vec<_>>();
        assert_eq!(cause_wire(report.causes), json!(expected));
    };
    for case in &cases {
        check(std::slice::from_ref(case));
    }
    check(&cases);
    check(&cases[7..]);
    cloud::observe_sweep_health(SWEEP_ACCOUNT, &json!({"sweep_halted":null})).unwrap();
}
