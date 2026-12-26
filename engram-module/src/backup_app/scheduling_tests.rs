use super::{pause, watch, with_test_clock, METERED_SENTENCE};
use crate::{capture::scheduler::capture_scheduler_tick, test_support::*, *};
use engram_core::scheduler::HOURLY_MS;
use engram_store::{BackupPause, BackupRun, BackupRunOutcome, BackupRunTrigger, GenerationTrigger};
use serde_json::{json, Value};
use std::{
    sync::{Condvar, Mutex},
    time::Duration,
};
use subc_protocol::{session::OperatorConfirmReply, FLAG_SUBSCRIPTION};

const DAY: u64 = 24 * HOURLY_MS;
const NOW: u64 = 1_772_780_100_000;

fn request(method: &str, corr: u64, params: Value) -> Frame {
    let flags = Flags(
        control_flags().0
            | if method == watch::WATCH {
                FLAG_SUBSCRIPTION
            } else {
                0
            },
    );
    Frame::build(
        FrameType::Request,
        flags,
        10,
        2,
        corr,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap()
}

async fn next(rx: &mut mpsc::Receiver<Frame>, ty: FrameType) -> (u64, Value) {
    let frame = tokio::time::timeout(Duration::from_secs(8), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(frame.header.ty, ty, "{value}");
    (
        frame.header.corr,
        if ty == FrameType::Response {
            value["result"].clone()
        } else {
            value
        },
    )
}

pub(super) async fn approve_action(
    state: &Arc<EngramState>,
    tx: &mpsc::Sender<Frame>,
    rx: &mut mpsc::Receiver<Frame>,
    method: &str,
    corr: u64,
    params: Value,
) -> Value {
    crate::test_support::bind_operator(state, 10, 2);
    let task = tokio::spawn({
        let (state, tx, frame) = (Arc::clone(state), tx.clone(), request(method, corr, params));
        async move { handle_frame(frame, &tx, &state).await.unwrap() }
    });
    let (control_corr, prompt) = next(rx, FrameType::Request).await;
    assert_eq!(prompt["op"], "operator.confirm");
    assert_eq!(prompt["kind"], "operation");
    assert_eq!(prompt["operation"], method);
    let reply = Frame::build(
        FrameType::Response,
        control_flags(),
        0,
        0,
        control_corr,
        serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
    )
    .unwrap();
    assert!(state.operator.reply(&reply));
    task.await.unwrap();
    let (response_corr, result) = next(rx, FrameType::Response).await;
    assert_eq!(response_corr, corr);
    result
}

#[tokio::test]
async fn pause_and_resume_are_routine_and_replaying_pause_does_not_reapply_it() {
    let _kdf = kdf();
    let (path, mut state, account) = enrolled_local_state();
    state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    crate::test_support::bind_operator(&state, 10, 2);
    let (tx, mut rx) = mpsc::channel(10);
    for method in [pause::PAUSE, pause::RESUME] {
        assert!(approval::ROUTINE_CONFIRM_OPERATIONS.contains(&method));
    }
    handle_frame(
        request(pause::PAUSE, 1, json!({"requestKey":"past","until":1})),
        &tx,
        &state,
    )
    .await
    .unwrap();
    assert_eq!(
        next(&mut rx, FrameType::Error).await.1["code"],
        "invalid_request"
    );

    let params = json!({"requestKey": "first-pause"});
    let first = approve_action(&state, &tx, &mut rx, pause::PAUSE, 2, params.clone()).await;
    assert_eq!(first, json!({"paused": {}}));
    let store = state.store.as_ref().unwrap();
    let started = store
        .backup_pause(account, NOW)
        .unwrap()
        .unwrap()
        .started_at_ms;
    assert_eq!(
        approve_action(
            &state,
            &tx,
            &mut rx,
            pause::PAUSE,
            3,
            json!({"requestKey":"extend"})
        )
        .await,
        first
    );
    assert_eq!(
        store
            .backup_pause(account, NOW)
            .unwrap()
            .unwrap()
            .started_at_ms,
        started
    );
    assert_eq!(
        approve_action(
            &state,
            &tx,
            &mut rx,
            pause::RESUME,
            4,
            json!({"requestKey":"resume"})
        )
        .await,
        json!({})
    );
    handle_frame(request(pause::PAUSE, 5, params), &tx, &state)
        .await
        .unwrap();
    assert_eq!(next(&mut rx, FrameType::Response).await.1, first);
    assert!(store.backup_pause(account, NOW).unwrap().is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn scheduler_keeps_a_timed_pause_with_a_future_start_and_clears_invalid_pauses() {
    let _kdf = kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let account = state.enrollment().unwrap().account_id;
    let state = Arc::new(state);
    let store = state.store.as_ref().unwrap();
    // Capture admission runs on its own thread and reads the real clock, so
    // seed relative to real now rather than the thread-local test clock.
    let now = super::now_ms();
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    let stored_rows = || {
        db.query_row(
            "SELECT count(*) FROM backup_pause WHERE account_id=?1",
            rusqlite::params![account],
            |row| row.get::<_, i64>(0).map(|count| count as u64),
        )
        .unwrap()
    };
    let put = |started_at_ms: u64, until_at_ms: Option<u64>| {
        if until_at_ms.is_some_and(|until| until <= started_at_ms) {
            // Seed rows the table's CHECK constraint rejects directly.
            db.execute(
                "DELETE FROM backup_pause WHERE account_id=?1",
                rusqlite::params![account],
            )
            .unwrap();
            db.execute(
                "INSERT INTO backup_pause(account_id, started_at_ms, until_at_ms) VALUES(?1, ?2, ?3)",
                rusqlite::params![
                    account,
                    started_at_ms as i64,
                    until_at_ms.map(|ms| ms as i64)
                ],
            )
            .unwrap();
        } else {
            store
                .with_backup_app_write(account, |write| {
                    write.clear_pause()?;
                    write.put_pause(BackupPause {
                        started_at_ms,
                        until_at_ms,
                    })
                })
                .unwrap();
        }
    };

    for (started_at_ms, until_at_ms) in [
        (now + 10 * 60_000, now + 2 * HOURLY_MS),
        (now + DAY, now + 30 * DAY),
    ] {
        put(started_at_ms, Some(until_at_ms));
        assert!(pause::scheduled_is_paused(&state, store, account, now).unwrap());
        assert_eq!(
            pause::admit_scheduled(store, account, now).unwrap_err().0,
            pause::PAUSED
        );
        assert_eq!(
            store.backup_pause(account, now).unwrap(),
            Some(BackupPause {
                started_at_ms,
                until_at_ms: Some(until_at_ms),
            })
        );
        assert_eq!(stored_rows(), 1, "valid pause must survive the scheduler");
    }

    // A full due scheduler tick makes no capture and leaves the pause row alone.
    put(now + 10 * 60_000, Some(now + 2 * HOURLY_MS));
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), {
        let descriptor = descriptor.clone();
        let source = source.clone();
        move |_| {
            json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            })
        }
    })
    .await;
    assert!(
        store.generation_with_trigger(1).unwrap().is_none(),
        "scheduler captured during a valid pause"
    );
    assert_eq!(stored_rows(), 1);

    for (started_at_ms, until_at_ms) in [
        (now + 2 * DAY, now + DAY),       // start after end
        (now + DAY, now + DAY),           // zero length
        (now + DAY, now + 30 * DAY + 1),  // end beyond 30 days of now
        (now + 60 * DAY, now + 90 * DAY), // far-future start and end
        (now - 2 * DAY, now + 29 * DAY),  // length over 30 days, end in window
        (now - 2 * DAY, now - DAY),       // already ended
    ] {
        put(started_at_ms, Some(until_at_ms));
        assert_eq!(stored_rows(), 1, "({started_at_ms}, {until_at_ms}) seeded");
        assert!(
            !pause::scheduled_is_paused(&state, store, account, now).unwrap(),
            "invalid timed pause ({started_at_ms}, {until_at_ms}) held the scheduler"
        );
        assert_eq!(
            stored_rows(),
            0,
            "scheduler left invalid timed pause ({started_at_ms}, {until_at_ms}) in the table"
        );
        assert!(pause::admit_scheduled(store, account, now).is_ok());
    }

    // With no valid pause left, the same scheduler tick captures again.
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), {
        let descriptor = descriptor.clone();
        let source = source.clone();
        move |_| {
            json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            })
        }
    })
    .await;
    assert!(store.generation_with_trigger(1).unwrap().is_some());

    // Indefinite pauses are never cleared by the scheduler, and a future start
    // is rebased to the first look as before.
    put(now + 30 * DAY, None);
    assert!(pause::scheduled_is_paused(&state, store, account, now).unwrap());
    assert_eq!(
        store.backup_pause(account, now).unwrap(),
        Some(BackupPause {
            started_at_ms: now,
            until_at_ms: None,
        })
    );
    assert!(pause::scheduled_is_paused(&state, store, account, now + 1).unwrap());
    assert_eq!(stored_rows(), 1);

    drop(db);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pause_health_ages_and_expiration_restores_the_schedule() {
    let _kdf = kdf();
    let (path, state) = publish_staleness_fixture(Some(4 * 24 * 3600), 0);
    let account = state.enrollment().unwrap().account_id;
    let store = state.store.as_ref().unwrap();
    let until = NOW + 8 * DAY;
    store
        .with_backup_app_write(account, |write| {
            write.put_pause(BackupPause {
                started_at_ms: NOW,
                until_at_ms: Some(until),
            })
        })
        .unwrap();
    with_test_clock(NOW, || state.refresh_health_cache());
    let (health, detail, _, _) =
        with_test_clock(NOW + 7 * DAY - 1, || state.health_report_with_summary());
    assert_eq!(health, HealthStatus::Ok, "{detail}");
    assert!(detail.contains("Backups are paused until"), "{detail}");
    assert!(state
        .backup_overview_inputs(account, true, NOW)
        .unwrap()
        .render()
        .get("nextBackupAt")
        .is_none());
    let (health, detail, _, _) =
        with_test_clock(NOW + 7 * DAY, || state.health_report_with_summary());
    assert_eq!(health, HealthStatus::Degraded);
    assert!(
        detail.contains("Backups have been paused for 7 days"),
        "{detail}"
    );
    assert!(pause::scheduled_is_paused(&state, store, account, until - 1).unwrap());
    assert!(!pause::scheduled_is_paused(&state, store, account, until).unwrap());
    assert!(
        store.backup_pause(account, NOW).unwrap().is_none(),
        "scheduler deleted the expired row"
    );
    // At a fresh publication time, the next scheduled capture is shown again.
    state.health_cache.write().unwrap().last_publish_unix = Some(until / 1000);
    let overview = state
        .backup_overview_inputs(account, true, until)
        .unwrap()
        .render();
    assert!(overview.get("paused").is_none(), "{overview}");
    assert!(overview["nextBackupAt"].is_u64(), "{overview}");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn history_ignores_not_due_samples_and_seeks_past_a_pruned_boundary() {
    let _kdf = kdf();
    let (path, state, account) = enrolled_local_state();
    let state = Arc::new(state);
    let mut inputs = due_capture_inputs();
    inputs.now_ms = NOW;
    inputs.last_full_capture_ms = NOW - 8 * HOURLY_MS;
    capture_scheduler_tick(Arc::clone(&state), &inputs, |_| {
        panic!("a capture was not due")
    })
    .await;
    assert_eq!(
        state.backup_history(&json!({})).unwrap(),
        json!({"items": []})
    );

    let store = state.store.as_ref().unwrap();
    store
        .with_backup_app_write(account, |write| {
            for generation in 1..=105 {
                write.record_run(&BackupRun {
                    started_at_ms: NOW,
                    ended_at_ms: NOW + 1,
                    trigger: BackupRunTrigger::Capture(GenerationTrigger::Manual),
                    outcome: BackupRunOutcome::Published,
                    generation: Some(generation),
                    bytes_uploaded: 10,
                    objects_uploaded: 1,
                    code: None,
                    reason: None,
                })?;
            }
            Ok(())
        })
        .unwrap();
    let all = state.backup_history(&json!({"limit":100})).unwrap();
    assert_eq!(all["items"].as_array().unwrap().len(), 100);
    assert_eq!(all["items"][99]["generation"], 6);
    assert!(all.get("nextCursor").is_none());

    let first = state.backup_history(&json!({"limit":1})).unwrap();
    assert_eq!(first["items"][0]["generation"], 105);
    let cursor = &first["nextCursor"];
    assert_eq!(
        state
            .backup_history(&json!({"limit":2,"cursor":cursor}))
            .unwrap_err()
            .0,
        "invalid_cursor"
    );
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .execute("DELETE FROM backup_run_history WHERE generation=105", [])
        .unwrap();
    let second = state
        .backup_history(&json!({"limit":1,"cursor":cursor}))
        .unwrap();
    assert_eq!(second["items"][0]["generation"], 104);
    let third = state
        .backup_history(&json!({"limit":1,"cursor":second["nextCursor"]}))
        .unwrap();
    assert_eq!(third["items"][0]["generation"], 103);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn paused_scheduler_and_overview_watch_follow_a_real_capture() {
    use engram_worker_harness::proxy::RecordingProxy;
    use std::collections::BTreeMap;
    use std::sync::mpsc as thread_channel;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0x6a; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    let account = state.enrollment().unwrap().account_id;
    let mut local = params.clone();
    local["stageOnly"] = json!(true);
    let staged = state.backup_run_management(&local).unwrap();
    assert_eq!(staged["published"], false);
    state
        .store
        .as_ref()
        .unwrap()
        .with_backup_app_write(account, |write| {
            write.put_pause(BackupPause {
                started_at_ms: NOW,
                until_at_ms: None,
            })
        })
        .unwrap();
    drop(state);

    let (_, mut state) = ceremony_test_state_at(path.clone());
    state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
    state.settings.test_cloud_url(&proxy.url());
    // The test pins the pause age for the health check but leaves publication's
    // credential and reservation clocks on real time.
    state.backup_usage(&json!({})).unwrap();
    state.refresh_health_cache();
    proxy.take_requests();
    let state = Arc::new(state);
    crate::test_support::bind_operator(&state, 10, 2);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (watch_tx, mut watch_rx) = mpsc::channel(16);
    let (action_tx, mut action_rx) = mpsc::channel(8);
    runtime.block_on(async {
        let mut inputs = due_capture_inputs();
        inputs.now_ms = NOW + 4 * DAY;
        inputs.last_full_capture_ms = NOW;
        inputs.network_metered = true;
        capture_scheduler_tick(Arc::clone(&state), &inputs, |_| local.clone()).await;
        assert!(!publication::drain_staged_backlog(Arc::clone(&state), params.clone()).await);
        assert_eq!(
            state.store.as_ref().unwrap().unpublished_count().unwrap(),
            1
        );
        assert_eq!(
            state.backup_history(&json!({})).unwrap()["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Re-pausing retains the original start, even after reopening the store.
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .backup_pause(account, NOW)
                .unwrap()
                .unwrap()
                .started_at_ms,
            NOW
        );
        approve_action(
            &state,
            &action_tx,
            &mut action_rx,
            pause::RESUME,
            11,
            json!({"requestKey":"restart-resume"}),
        )
        .await;
        approve_action(
            &state,
            &action_tx,
            &mut action_rx,
            pause::PAUSE,
            12,
            json!({"requestKey":"fresh-pause"}),
        )
        .await;
        assert!(
            proxy.take_requests().is_empty(),
            "a paused sample and the pause actions must not touch the cloud"
        );
        handle_frame(request(watch::WATCH, 20, json!({})), &watch_tx, &state)
            .await
            .unwrap();
        assert_eq!(
            next(&mut watch_rx, FrameType::StreamData).await.1["state"],
            "paused"
        );
    });
    // Opening the page signs in once in the background, to see whether this
    // computer is still in the backup. It may do nothing else while paused.
    let requests = proxy.take_requests();
    assert!(
        requests
            .iter()
            .all(|request| request.path.ends_with("/auth")),
        "an open page must only sign in: {:?}",
        requests
            .iter()
            .map(|request| &request.path)
            .collect::<Vec<_>>()
    );

    let (reading_tx, reading_rx) = thread_channel::sync_channel(0);
    let (release_reading, reading_release) = thread_channel::sync_channel(0);
    // Uploads run side by side, so every reply is held until the progress has
    // been read: one that got through would already count as uploaded.
    let (upload_tx, upload_rx) = thread_channel::channel();
    let uploads_released = Arc::new((Mutex::new(false), Condvar::new()));
    let hold = Arc::clone(&uploads_released);
    proxy.hold_responses(Box::new(move |request| {
        if request.method != "PUT" || !request.path.starts_with("/o/") {
            return None;
        }
        let (entered, hold) = (upload_tx.clone(), Arc::clone(&hold));
        Some(Box::new(move || {
            let _ = entered.send(());
            let (released, changed) = &*hold;
            let (_released, wait) = changed
                .wait_timeout_while(
                    released.lock().unwrap(),
                    Duration::from_secs(8),
                    |released| !*released,
                )
                .unwrap();
            assert!(!wait.timed_out(), "the uploads were never released");
        }))
    }));
    let capture = {
        let (state, params) = (Arc::clone(&state), params.clone());
        std::thread::spawn(move || {
            let mut gate = Some((reading_tx, reading_release));
            capture::run::capture_pass_test_hook::set(move |_, _, _| {
                if let Some((entered, release)) = gate.take() {
                    entered.send(()).unwrap();
                    release.recv_timeout(Duration::from_secs(8)).unwrap();
                }
            });
            let reply = state.backup_run_management(&params);
            capture::run::capture_pass_test_hook::clear();
            reply
        })
    };
    reading_rx.recv_timeout(Duration::from_secs(8)).unwrap();
    let status = state.status(&json!({}));
    assert_eq!(status["progress"]["phase"], "reading");
    assert_eq!(status["progress"]["entriesTotal"], 1);
    proxy.take_requests(); // Only the capture itself may have read the cloud.
    let started = runtime.block_on(async { next(&mut watch_rx, FrameType::StreamData).await.1 });
    assert_eq!(started["state"], "backing_up");
    assert_eq!(started["progress"]["phase"], "reading");
    assert_eq!(started["paused"], json!({}));
    assert!(
        proxy.take_requests().is_empty(),
        "capture start event performed cloud I/O"
    );
    release_reading.send(()).unwrap();

    upload_rx.recv_timeout(Duration::from_secs(8)).unwrap();
    let uploading = state.status(&json!({}))["progress"].clone();
    assert_eq!(uploading["phase"], "uploading");
    assert_eq!(uploading["bytesUploaded"], 0);
    assert_eq!(uploading["entriesDone"], 1);
    *uploads_released.0.lock().unwrap() = true;
    uploads_released.1.notify_all();
    let reply = capture.join().unwrap().unwrap();
    assert_eq!(reply["published"], true);
    count_generations_as_full(&state);
    assert_eq!(
        state.status(&json!({}))["progress"],
        json!({"phase":"idle"})
    );
    let objects: BTreeMap<_, _> = proxy
        .take_requests()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path.starts_with("/o/"))
        .map(|r| (r.path, r.request_body_bytes))
        .collect();
    let bytes = objects.values().sum::<u64>();
    assert_eq!(uploading["bytesToUpload"], bytes);
    assert_eq!(uploading["objectsToUpload"], objects.len());
    let history = state.backup_history(&json!({})).unwrap();
    assert_eq!(history["items"][0]["outcome"], "published");
    assert_eq!(history["items"][0]["bytesUploaded"], bytes);
    assert_eq!(history["items"][0]["objectsUploaded"], objects.len());
    assert!(state
        .scheduled_verify_tick(&params, backup_app::now_ms() / 1000, true)
        .is_none());

    runtime.block_on(async {
        loop {
            if next(&mut watch_rx, FrameType::StreamData).await.1["state"] == "paused" {
                break;
            }
        }
        approve_action(
            &state,
            &action_tx,
            &mut action_rx,
            pause::RESUME,
            13,
            json!({"requestKey":"manual-resume"}),
        )
        .await;
        assert_eq!(
            next(&mut watch_rx, FrameType::StreamData).await.1["state"],
            "up_to_date"
        );
        approve_action(
            &state,
            &action_tx,
            &mut action_rx,
            pause::PAUSE,
            14,
            json!({"requestKey":"watch-pause"}),
        )
        .await;
        let event = next(&mut watch_rx, FrameType::StreamData).await.1;
        assert_eq!(event["state"], "paused");
        assert_eq!(
            event["sentence"],
            "Backups are paused until you resume them."
        );
        handle_frame(
            Frame::build(FrameType::Cancel, control_flags(), 10, 2, 20, vec![]).unwrap(),
            &watch_tx,
            &state,
        )
        .await
        .unwrap();
        next(&mut watch_rx, FrameType::StreamEnd).await;
    });
    assert!(
        proxy.take_requests().is_empty(),
        "finish and pause events performed cloud I/O"
    );

    runtime.block_on(async {
        approve_action(
            &state,
            &action_tx,
            &mut action_rx,
            pause::RESUME,
            15,
            json!({"requestKey":"enable-retry"}),
        )
        .await;
    });
    let staged = state.backup_run_management(&local).unwrap();
    assert_eq!(staged["published"], false);
    assert!(runtime.block_on(publication::drain_staged_backlog(
        Arc::clone(&state),
        params.clone()
    )));
    params["descriptorPath"] = json!(path.join("missing-catalog.json"));
    let (code, _) = state.backup_run_management(&params).unwrap_err();
    let runs = state.backup_history(&json!({})).unwrap();
    let items = runs["items"].as_array().unwrap();
    assert_eq!(items[0]["outcome"], "failed");
    assert_eq!(items[0]["code"], code);
    assert!(items[0]["reason"]
        .as_str()
        .is_some_and(|reason| !reason.is_empty()));
    assert_eq!(items[1]["trigger"], "retry");
    assert_eq!(items[1]["outcome"], "published");
    assert_eq!(items[1]["generation"], staged["generation"]);
    assert_eq!(items[2]["outcome"], "staged");
    assert_eq!(items[2]["generation"], staged["generation"]);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn on_a_metered_network(state: &EngramState) {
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
}

#[test]
fn health_and_overview_name_the_metered_network_without_raising_severity() {
    let _kdf = kdf();
    let key = include_bytes!("../enrollment/tests/recovery-derived-key-v1/success.json");
    for (staged, hours, overview_state, code) in [
        // Only a conversation waits.
        (0, 1, "up_to_date", "network_metered"),
        (1, 1, "up_to_date", "network_metered"),
        (1, 37, "behind", "network_metered"),
        (BACKPRESSURE_CAPTURE_LIMIT, 1, "failing", "capture_halted"),
        (1, 5 * 24, "failing", "publish_stale"),
    ] {
        let (path, mut state) = crate::enrollment::recovery_seal::with_test_reply(key, || {
            publish_staleness_fixture(Some(hours * 3600), staged)
        });
        mark_cloud_enrollment(&state);
        state.settings.test_cloud_url("http://offline.invalid");
        state.refresh_health_cache();
        state
            .health_cache
            .write()
            .unwrap()
            .session_backup
            .uploads_waiting = staged == 0;
        let account = state.enrollment().unwrap().account_id;
        let overview = |state: &EngramState| {
            state
                .backup_overview_inputs(account, true, backup_app::now_ms())
                .unwrap()
                .render()
        };
        let plain = state.health_report_with_summary();
        assert!(!plain.1.contains("metered"), "{}", plain.1);
        assert_eq!(overview(&state)["state"], overview_state);

        on_a_metered_network(&state);
        let held = state.health_report_with_summary();
        assert_eq!(held.0, plain.0, "the network must not change the severity");
        assert!(
            held.1.starts_with(METERED_SENTENCE.trim_end_matches('.')),
            "{}",
            held.1
        );
        assert_eq!(held.3.as_deref(), Some(METERED_SENTENCE));
        assert!(METERED_SENTENCE.chars().count() <= 200);
        let reply = overview(&state);
        assert_eq!(reply["state"], overview_state);
        assert_eq!(reply["code"], code);
        assert_eq!(reply["sentence"], METERED_SENTENCE);

        state.settings = Arc::new(settings::Current::for_test(config::EngramConfig {
            metered_upload_optin: true,
            ..Default::default()
        }));
        state.settings.test_cloud_url("http://offline.invalid");
        let allowed = state.health_report_with_summary();
        assert_eq!((allowed.0, allowed.1), (plain.0, plain.1));
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn history_names_the_metered_network_for_scheduled_backups() {
    let _kdf = kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "mod-a", "mod-a/tree", 1);
    on_a_metered_network(&state);
    let state = Arc::new(state);
    let mut inputs = due_capture_inputs();
    assert_eq!(
        capture::backlog_skip_reason(&inputs),
        "Capture halted while backups await upload."
    );
    inputs.network_metered = true;
    assert_eq!(capture::backlog_skip_reason(&inputs), METERED_SENTENCE);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(capture_scheduler_tick(
            Arc::clone(&state),
            &inputs,
            |upload| {
                assert!(!upload);
                json!({"stageOnly": true})
            },
        ));
    let history = state.backup_history(&json!({})).unwrap();
    assert_eq!(history["items"][0]["trigger"], "scheduled");
    assert_eq!(history["items"][0]["outcome"], "staged");
    assert_eq!(history["items"][0]["reason"], METERED_SENTENCE);

    // A person who asked for a staged backup is not told about the network.
    state
        .backup_run_management(&json!({"stageOnly": true}))
        .unwrap();
    let history = state.backup_history(&json!({})).unwrap();
    assert_eq!(
        history["items"][0]["reason"],
        "The backup was saved locally; upload was deferred."
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// A computer that waits for credit or another network asks the cloud nothing,
/// and it looks at the network only if a backup waits for that.
#[tokio::test(start_paused = true)]
async fn a_computer_that_waits_makes_no_request_and_notices_the_end() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let _kdf = kdf();
    let hour = Duration::from_secs(3_600);
    let (url, requests) = health_double(vec![(200, "{}".into()); 8]);
    for staged in [0, 1] {
        let (path, state) =
            tokio::task::spawn_blocking(move || publish_staleness_fixture(Some(3_600), staged))
                .await
                .unwrap();
        mark_cloud_enrollment(&state);
        state.settings.test_cloud_url(&url);
        let account = state.enrollment().unwrap().account_id;
        let looks = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&looks);
        *state.signals.test_network.lock().unwrap() = Some(Box::new(move || {
            counted.fetch_add(1, Ordering::SeqCst);
            signals::Network::Unmetered
        }));
        let state = Arc::new(state);
        let waits = |state: &Arc<EngramState>| {
            let state = Arc::clone(state);
            async move {
                let look = capture::scheduler::held_backups_may_upload(&state);
                tokio::time::timeout(hour, look).await.is_err()
            }
        };

        // The latest look says metered, so the end of that isn't known yet.
        on_a_metered_network(&state);
        assert!(waits(&state).await, "the look is recent enough");
        assert_eq!(looks.load(Ordering::SeqCst), 0);

        let refusal = json!({"code":"credit_exhausted",
            "detail":{"sinceMs":1,"deleteAfterMs":2_000_000_000_000u64}});
        let refusal = super::credit::Exhausted::parse(402, &refusal.to_string()).unwrap();
        let credit = &state.backup_usage_cache.credit;
        let now = session_wait_now_ms();
        state.signals.last.lock().unwrap().take();
        credit.refused(account, now, refusal);
        assert!(waits(&state).await, "a minute hasn't passed");
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        assert_eq!(looks.load(Ordering::SeqCst), 0);

        // The minute is over.
        credit.refused(account, now - 60_000, refusal);
        let since = tokio::time::Instant::now();
        assert_eq!(waits(&state).await, staged == 0, "{staged} waiting");
        if staged > 0 {
            assert!(since.elapsed() <= Duration::from_secs(70));
        }
        credit.admitted(account);

        // The computer changes to another network after a while.
        on_a_metered_network(&state);
        let changing = Arc::clone(&state);
        let change = async move {
            tokio::time::sleep(Duration::from_secs(600)).await;
            changing.signals.age();
        };
        let since = tokio::time::Instant::now();
        let (waited, ()) = tokio::join!(waits(&state), change);
        assert_eq!(waited, staged == 0);
        assert_eq!(looks.load(Ordering::SeqCst), usize::from(staged > 0) * 2);
        if staged > 0 {
            assert!(since.elapsed() <= Duration::from_secs(610));
        }
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}
