use super::overview::{OverviewInputs, OverviewReply};
use cortexkit_causes::Cause;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use subc_protocol::{Frame, FrameType};
use tokio::sync::mpsc;

fn with_causes(reply: OverviewReply) -> Value {
    reply.causes.enrich(&reply.value).unwrap_or(reply.value)
}

pub(crate) fn render_health_problem(problem: Option<Value>, causes: Vec<Cause>) -> Value {
    with_causes(
        OverviewInputs {
            health_problem: problem,
            health_causes: causes,
            ..OverviewInputs::default()
        }
        .render_overview(),
    )
}

#[test]
fn no_recovery_key_warning_stands_after_a_problem_that_is_there_already() {
    let mut reply = OverviewInputs {
        health_problem: Some(json!({"code":"keys_missing", "sentence":"Missing keys."})),
        health_causes: serde_json::from_value(json!([{"code":"keys_missing", "group":"sign_in"}]))
            .unwrap(),
        ..OverviewInputs::default()
    }
    .render_overview();
    reply.warn_about_recovery(
        crate::enrollment::recovery_renewal::RecoveryHealth::NoLocalKey,
        "recovery_key_none",
    );
    let reply = with_causes(reply);
    assert_eq!(reply["code"], "keys_missing");
    let sentence = reply["sentence"].as_str().unwrap();
    assert!(
        sentence.starts_with("Missing keys. This computer has no recovery key."),
        "{sentence}"
    );
    assert_eq!(
        reply["causes"],
        json!([
            {"code":"keys_missing", "group":"sign_in"},
            {"code":"recovery_key_none", "group":"not_found"},
        ])
    );
}

#[test]
fn overview_causes_follow_only_the_displayed_problem() {
    for (last_backup_at, state, expected) in [
        (
            None,
            "behind",
            Some(json!([{"code":"network_metered", "group":"settings"}])),
        ),
        (Some(1), "up_to_date", None),
    ] {
        let reply = with_causes(
            OverviewInputs {
                now_ms: 2,
                last_backup_at,
                metered_hold: true,
                ..OverviewInputs::default()
            }
            .render_overview(),
        );
        assert_eq!(reply["state"], state);
        assert_eq!(reply["code"], "network_metered");
        assert_eq!(reply.get("causes"), expected.as_ref());
    }
    for (inputs, code) in [
        (
            OverviewInputs {
                pause: Some(engram_store::BackupPause {
                    started_at_ms: 1,
                    until_at_ms: None,
                }),
                ..OverviewInputs::default()
            },
            Some("paused"),
        ),
        (
            OverviewInputs {
                wipe_ready_at_ms: Some(5000),
                ..OverviewInputs::default()
            },
            Some(engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE),
        ),
        (
            OverviewInputs {
                progress: Some(json!({"startedAt": 10})),
                health_problem: Some(json!({"code":"keys_missing", "sentence":"Missing keys."})),
                health_causes: serde_json::from_value(
                    json!([{"code":"keys_missing", "group":"sign_in"}]),
                )
                .unwrap(),
                ..OverviewInputs::default()
            },
            None,
        ),
    ] {
        let reply = with_causes(inputs.render_overview());
        assert_eq!(reply["code"].as_str(), code);
        assert!(reply.get("causes").is_none());
    }
    let credit = super::credit::Reading {
        status: serde_json::from_value(json!({
            "mode":"prepaid", "state":"out_of_credit", "sinceMs":1, "deleteAfterMs":1000
        }))
        .unwrap(),
        deleted: None,
    };
    let reply = with_causes(
        OverviewInputs {
            credit: Some(credit),
            health_problem: Some(json!({"code":"keys_missing", "sentence":"Missing keys."})),
            health_causes: serde_json::from_value(
                json!([{"code":"keys_missing", "group":"sign_in"}]),
            )
            .unwrap(),
            ..OverviewInputs::default()
        }
        .render_overview(),
    );
    assert_eq!(reply["code"], "out_of_credit");
    assert!(reply.get("causes").is_none());
}

#[test]
fn overview_recovery_only_leads_if_its_code_has_a_cause() {
    let existing = json!([
        {"code":"restore_recovery_pending", "group":"other"},
        {"code":"capture_waiting_for_uploads", "group":"limit", "values":{"waiting":4}}
    ]);
    for (code, expected) in [
        ("restore_recovery_pending", Some(existing.clone())),
        ("unmapped_recovery_problem", None),
    ] {
        let mut inputs = OverviewInputs {
            progress: Some(json!({"startedAt": 10})),
            health_problem: Some(json!({"code":"capture_halted", "sentence":"Waiting."})),
            health_causes: serde_json::from_value(json!([existing[1], existing[0]])).unwrap(),
            ..OverviewInputs::default()
        };
        inputs.use_recovery_problem(code, "Repair the interrupted restore.");
        let reply = with_causes(inputs.render_overview());
        assert_eq!(reply["state"], "failing");
        assert_eq!(reply["code"], code);
        assert_eq!(reply.get("causes"), expected.as_ref());
    }
}

/// Verify additions against recorded legacy codes, not against the renderer's
/// own mapping, before removing only the new members for equality checks.
pub(crate) fn undo_setup_overview_causes(actual: &mut Value, legacy: &Value) {
    let (actual, legacy) = match (legacy["method"].as_str(), legacy["frame"].as_str()) {
        (Some("backup.overview"), Some("response")) => {
            (&mut actual["reply"]["result"], &legacy["reply"]["result"])
        }
        (Some("backup.overview_watch"), Some("stream_data")) => {
            (&mut actual["reply"], &legacy["reply"])
        }
        _ => return,
    };
    let problem = match legacy["code"].as_str() {
        Some(code @ "account_gone") => Some((code, "not_found")),
        Some(code @ "keys_missing") => Some((code, "sign_in")),
        Some(code @ "publish_device_not_enrolled") => Some((code, "permission")),
        Some(code @ "publish_cloud_not_configured") => Some((code, "settings")),
        _ => None,
    };
    let setup = match legacy["setup"]["reason"].as_str() {
        Some(code @ "update_required") => Some((code, "update")),
        Some(code @ "cloud_unavailable") => Some((code, "connection")),
        _ => None,
    };
    undo_causes(actual, problem);
    if let Some(setup_object) = actual.get_mut("setup") {
        undo_causes(setup_object, setup);
    } else {
        assert!(setup.is_none(), "missing setup: {legacy}");
    }
}

pub(crate) fn undo_causes(actual: &mut Value, expected: Option<(&str, &str)>) {
    let observed = actual
        .as_object_mut()
        .and_then(|object| object.remove("causes"));
    assert_eq!(
        observed,
        expected.map(|(code, group)| json!([{"code":code,"group":group}])),
        "{actual}"
    );
}

const OVERVIEW: &str = crate::management::BACKUP_OVERVIEW_OP;
const WATCH: &str = super::watch::WATCH;

struct Route {
    state: Arc<crate::EngramState>,
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
}

impl Route {
    async fn new(state: crate::EngramState) -> Self {
        let state = Arc::new(state);
        let (tx, mut rx) = mpsc::channel(16);
        crate::handle_frame(
            crate::test_support::desktop_management_bind_frame(),
            &tx,
            &state,
        )
        .await
        .unwrap();
        assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
        Self { state, tx, rx }
    }

    async fn request(&mut self, method: &str, ty: FrameType, corr: u64) -> Value {
        let mut flags = crate::control_flags();
        if method == WATCH {
            flags.0 |= subc_protocol::FLAG_SUBSCRIPTION;
        }
        let frame = Frame::build(
            FrameType::Request,
            flags,
            9,
            3,
            corr,
            serde_json::to_vec(&json!({"method":method,"params":{}})).unwrap(),
        )
        .unwrap();
        crate::handle_frame(frame, &self.tx, &self.state)
            .await
            .unwrap();
        self.next(ty, corr).await
    }

    async fn next(&mut self, ty: FrameType, corr: u64) -> Value {
        let frame = tokio::time::timeout(Duration::from_secs(90), self.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            frame.header.ty,
            ty,
            "{:?}",
            String::from_utf8_lossy(&frame.body)
        );
        assert_eq!(frame.header.corr, corr);
        serde_json::from_slice(&frame.body).unwrap()
    }
}

fn cloud_fixture() -> (std::path::PathBuf, crate::EngramState, [u8; 16]) {
    cloud_fixture_with(|state| {
        state.keystore.as_ref().unwrap().enroll_for_test();
        crate::test_support::mark_cloud_enrollment(state);
    })
}

fn cloud_fixture_with(
    enroll: impl FnOnce(&crate::EngramState),
) -> (std::path::PathBuf, crate::EngramState, [u8; 16]) {
    let (path, state) = crate::test_support::ceremony_test_state();
    enroll(&state);
    // Refuse the background membership check explicitly. On Windows a closed
    // port can keep the database open through several TCP connection retries.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    state
        .settings
        .test_cloud_url(&format!("http://{}", listener.local_addr().unwrap()));
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut connection, _)) = listener.accept().await {
            let mut request = [0; 4096];
            if connection.read(&mut request).await.is_ok() {
                let refusal =
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = connection.write_all(refusal).await;
            }
        }
    });
    let account = state.enrollment().unwrap().account_id;
    {
        let mut snap = state.health_cache.write().unwrap();
        snap.account_id = Some(account);
        snap.enrolled = true;
        snap.last_publish_unix = Some(super::now_ms() / 1000);
    }
    (path, state, account)
}

#[tokio::test]
async fn no_recovery_key_warning_reaches_a_paired_overview_watch() {
    use crate::enrollment::recovery_seal::{vault_genesis, RecoverySealKey};
    use crate::keystore::CompletedRecoveryCheck;

    let (path, state, _) = cloud_fixture_with(|state| {
        let seal = RecoverySealKey {
            id: [1; 16],
            key: zeroize::Zeroizing::new([2; 32]),
        };
        let mut ks = vault_genesis([3; 16], Some(10_000_000), seal).unwrap();
        ks.cloud_account = true;
        state.keystore.as_ref().unwrap().install(&ks).unwrap();
    });
    state.record_capture_failure_gate_evaluation(false);
    let mut route = Route::new(state).await;
    let first = route.request(WATCH, FrameType::StreamData, 62).await;
    assert!(first.get("code").is_none());

    let state = Arc::clone(&route.state);
    let ks = state.enrollment().unwrap();
    let record = |at_ms, local_key_id| {
        state
            .keystore
            .as_ref()
            .unwrap()
            .record_completed_recovery_check(
                ks.account_id,
                ks.device_pseudonym,
                ks.keyset_id,
                CompletedRecoveryCheck {
                    at_ms,
                    local_key_id,
                },
            )
            .unwrap();
        state.backup_activity.notify();
    };
    record(1, None);
    let warned = route.next(FrameType::StreamData, 62).await;
    let expected = json!([{"code":"recovery_key_none", "group":"not_found"}]);
    assert_eq!(warned["code"], "recovery_key_none");
    assert_eq!(warned["causes"], expected);
    assert_eq!(warned["state"], first["state"]);
    assert!(first["nextBackupAt"].is_u64());
    assert!(warned["nextBackupAt"].is_u64());
    let overview = route.request(OVERVIEW, FrameType::Response, 61).await;
    assert_eq!(overview["result"]["causes"], expected);
    record(2, Some([1; 16]));
    let cleared = route.next(FrameType::StreamData, 62).await;
    assert!(cleared.get("code").is_none());
    assert!(cleared.get("causes").is_none());

    drop(state);
    crate::test_support::close_watched_route(Arc::clone(&route.state), route, &path).await;
}

#[tokio::test]
async fn wrong_recovery_lock_warns_in_paired_overview_and_watch() {
    use crate::enrollment::recovery_lock::{record_for_test, LockState};
    use crate::enrollment::recovery_seal::{vault_genesis, RecoverySealKey};

    let (path, state, _) = cloud_fixture_with(|state| {
        let seal = RecoverySealKey {
            id: [1; 16],
            key: zeroize::Zeroizing::new([2; 32]),
        };
        let mut ks = vault_genesis([3; 16], Some(10_000_000), seal).unwrap();
        ks.cloud_account = true;
        state.keystore.as_ref().unwrap().install(&ks).unwrap();
    });
    // A recent full capture gives both snapshots the same future due time.
    // If the capture were already due, each snapshot would instead say "now".
    let store = state.store.as_ref().unwrap();
    store
        .record_generation_full(
            store.reserve_generation().unwrap(),
            [1; 16],
            [1; 32],
            [1; 16],
            0,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            1,
            &[],
            None,
        )
        .unwrap();
    state.record_capture_failure_gate_evaluation(false);
    let mut route = Route::new(state).await;
    let first = route.request(WATCH, FrameType::StreamData, 62).await;
    let state = Arc::clone(&route.state);
    let record = |lock| {
        record_for_test(state.keystore.as_ref().unwrap(), lock, Vec::new());
        state.backup_activity.notify();
    };
    record(LockState::WrongEntry);
    let warned = route.next(FrameType::StreamData, 62).await;
    let expected = json!([{"code":"recovery_lock_wrong", "group":"other"}]);
    assert_eq!(warned["code"], "recovery_lock_wrong");
    assert_eq!(warned["causes"], expected);
    assert_eq!(warned["state"], first["state"]);
    assert!(first["nextBackupAt"].is_u64());
    assert_eq!(warned["nextBackupAt"], first["nextBackupAt"]);
    assert!(warned["sentence"]
        .as_str()
        .unwrap()
        .contains("Check the computers in your backup, and remove any that you don't know."));
    let overview = route.request(OVERVIEW, FrameType::Response, 61).await;
    assert_eq!(overview["result"]["causes"], expected);
    record(LockState::NeedsPerson);
    let cleared = route.next(FrameType::StreamData, 62).await;
    assert!(cleared.get("code").is_none());
    assert!(cleared.get("causes").is_none());

    drop(state);
    crate::test_support::close_watched_route(Arc::clone(&route.state), route, &path).await;
}

#[tokio::test]
async fn overview_causes_watch_ignores_cause_only_changes_then_sends_current_facts() {
    let _kdf = crate::test_support::kdf();
    let (path, state, _) = cloud_fixture();
    state.record_capture_failure_gate_evaluation(true);
    {
        let mut snap = state.health_cache.write().unwrap();
        snap.keys_out_of_date = true;
        snap.capture_failure_count = crate::CAPTURE_FAILURE_CEILING;
    }
    let expected = json!([
        {"code":"keys_out_of_date", "group":"sign_in"},
        {"code":"capture_repeated_failures", "group":"other", "values":{"failures":crate::CAPTURE_FAILURE_CEILING}},
    ]);
    let health = state.current_health_report();
    assert_ne!(health.status, crate::HealthStatus::Ok);
    assert_eq!(json!(health.causes), expected);
    let mut route = Route::new(state).await;
    let reply = route.request(OVERVIEW, FrameType::Response, 61).await;
    assert_eq!(reply["result"]["causes"], expected);
    let first = route.request(WATCH, FrameType::StreamData, 62).await;
    assert_eq!(first["causes"], expected);

    let configured = route.state.cloud_configured(&json!({}));
    assert!(configured);
    let mut previous = first;
    let mut previous_causes = previous.as_object_mut().unwrap().remove("causes").unwrap();
    // Both changes are below the displayed keys problem. Neither changes its sentence.
    for (with_disk_problem, failures) in [
        (false, crate::CAPTURE_FAILURE_CEILING + 1),
        (true, crate::CAPTURE_FAILURE_CEILING + 1),
    ] {
        {
            let mut snap = route.state.health_cache.write().unwrap();
            snap.capture_failure_count = failures;
            snap.capture_outcome_code = with_disk_problem.then(|| "not_enough_disk_space".into());
        }
        let current = route.state.overview(&json!({}), None, None).unwrap().1;
        assert_eq!(current.value, previous);
        let current_causes = json!(route.state.current_health_report().causes);
        assert_ne!(current_causes, previous_causes);
        previous_causes = current_causes;
        route.state.backup_activity.notify();
        assert!(
            tokio::time::timeout(Duration::from_millis(1200), route.rx.recv())
                .await
                .is_err()
        );
    }
    route.state.health_cache.write().unwrap().keys_out_of_date = false;
    route.state.backup_activity.notify();
    let next = route.next(FrameType::StreamData, 62).await;
    assert_eq!(next["code"], "not_enough_disk_space");
    assert_eq!(
        next["causes"],
        json!([
            {"code":"capture_repeated_failures", "group":"other", "values":{"failures":crate::CAPTURE_FAILURE_CEILING + 1}},
            {"code":"not_enough_disk_space", "group":"disk"},
        ])
    );
    crate::test_support::close_watched_route(Arc::clone(&route.state), route, &path).await;
}

#[tokio::test]
async fn the_watch_sends_when_a_left_out_folder_was_last_saved_and_every_change_of_it() {
    let _kdf = crate::test_support::kdf();
    let (path, state, _) = cloud_fixture();
    state.record_capture_failure_gate_evaluation(false);
    let project = std::path::Path::new(if cfg!(windows) {
        r"C:\w\shop"
    } else {
        "/w/shop"
    });
    let set = |state: &crate::EngramState, last_saved_at| {
        state.health_cache.write().unwrap().over_limit = crate::health::OverLimit {
            skips: vec![engram_store::GenerationCaptureSkip {
                entry_id: crate::repos::entry_id(project, "docs"),
                cause: engram_store::GenerationCaptureSkipCause::RepoOverBackupLimit,
                reason: "as an older build put it".into(),
                repo_limit: None,
            }],
            rest_was_saved: true,
            last_saved_at,
        };
    };
    set(&state, Some(1_800_000_000_123));
    let mut route = Route::new(state).await;
    let reply = route.request(OVERVIEW, FrameType::Response, 91).await;
    let shown = &reply["result"];
    assert_eq!(shown["code"], "backup_health_degraded");
    assert_eq!(
        shown["sentence"],
        "The folder docs in shop wasn't in the last backup, because there is more data here than \
         one backup can hold. Everything else was saved."
    );
    assert_eq!(shown["lastSavedAt"], 1_800_000_000_123_u64);
    let first = route.request(WATCH, FrameType::StreamData, 92).await;
    assert_eq!(first["lastSavedAt"], 1_800_000_000_123_u64);
    for (last_saved_at, sent) in [
        (Some(1_800_000_000_124), Some(json!(1_800_000_000_124_u64))),
        (None, None),
    ] {
        set(&route.state, last_saved_at);
        route.state.backup_activity.notify();
        let next = route.next(FrameType::StreamData, 92).await;
        assert_eq!(next["sentence"], first["sentence"]);
        assert_eq!(next.get("lastSavedAt"), sent.as_ref());
    }
    crate::test_support::close_watched_route(Arc::clone(&route.state), route, &path).await;
}

#[test]
fn a_folder_was_not_saved_by_backups_that_are_gone() {
    let problem = json!({
        "code": "backup_health_degraded", "sentence": "A folder is missing.", "lastSavedAt": 7,
    });
    let status = |state: &str| {
        serde_json::from_value(json!({
            "mode": "prepaid", "state": state, "sinceMs": 1, "deleteAfterMs": 1000,
        }))
        .unwrap()
    };
    for (state, deleted, shown) in [
        ("ok", None, Some(json!(7))),
        ("out_of_credit", None, Some(json!(7))),
        ("ok", Some(5), None),
        ("out_of_credit", Some(5), None),
    ] {
        let reply = OverviewInputs {
            credit: Some(super::credit::Reading {
                status: status(state),
                deleted,
            }),
            health_problem: Some(problem.clone()),
            ..OverviewInputs::default()
        }
        .render();
        assert!(
            reply["sentence"]
                .as_str()
                .unwrap()
                .contains("A folder is missing."),
            "{reply}"
        );
        assert_eq!(reply.get("lastSavedAt"), shown.as_ref(), "{reply}");
    }
}

#[tokio::test]
async fn overview_causes_on_early_replies_only_explain_the_shown_code() {
    let (path, state) = crate::test_support::ceremony_test_state();
    state.health_cache.write().unwrap().keys_out_of_date = true;
    let mut route = Route::new(state).await;
    route
        .state
        .unrecovered_restore_runs
        .store(1, std::sync::atomic::Ordering::Release);
    let recovery = route.request(OVERVIEW, FrameType::Response, 81).await;
    assert_eq!(recovery["result"]["code"], "restore_recovery_pending");
    assert_eq!(
        recovery["result"]["causes"],
        json!([{"code":"restore_recovery_pending", "group":"other"}])
    );

    route
        .state
        .unrecovered_restore_runs
        .store(0, std::sync::atomic::Ordering::Release);
    std::fs::write(path.join("keystore.json"), b"malformed").unwrap();
    let unreadable = route.request(OVERVIEW, FrameType::Response, 82).await;
    assert_eq!(unreadable["result"]["code"], "keystore_unreadable");
    assert_eq!(
        unreadable["result"]["causes"],
        json!([{"code":"keystore_unreadable", "group":"disk"}])
    );
    crate::test_support::close_watched_route(Arc::clone(&route.state), route, &path).await;
}

#[tokio::test]
async fn overview_causes_do_not_report_another_accounts_cached_problems() {
    let _kdf = crate::test_support::kdf();
    let (path, state, account) = cloud_fixture();
    {
        let mut snap = state.health_cache.write().unwrap();
        snap.account_id = Some([99; 16]);
        snap.keys_out_of_date = true;
        snap.capture_halted = true;
        snap.staged_unpublished = crate::BACKPRESSURE_CAPTURE_LIMIT;
    }
    let mut route = Route::new(state).await;
    let reply = route.request(OVERVIEW, FrameType::Response, 71).await;
    assert!(reply["result"].get("causes").is_none());
    assert!(reply["result"].get("code").is_none());
    let first = route.request(WATCH, FrameType::StreamData, 72).await;
    assert!(first.get("causes").is_none());
    assert!(first.get("code").is_none());
    route
        .state
        .store
        .as_ref()
        .unwrap()
        .with_backup_app_write(account, |tx| {
            tx.put_pause(engram_store::BackupPause {
                started_at_ms: 0,
                until_at_ms: None,
            })
        })
        .unwrap();
    route.state.backup_activity.notify();
    let paused = route.next(FrameType::StreamData, 72).await;
    assert_eq!(paused["code"], "paused");
    assert!(paused.get("causes").is_none());
    let reply = route.request(OVERVIEW, FrameType::Response, 73).await;
    assert_eq!(reply["result"]["code"], "paused");
    assert!(reply["result"].get("causes").is_none());
    crate::test_support::close_watched_route(Arc::clone(&route.state), route, &path).await;
}
