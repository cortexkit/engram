use crate::test_support::*;
use crate::*;

#[test]
fn status_reads_each_distinct_generation_journal_once() {
    let _kdf_slot = kdf();
    let (path, state, _, latest) = staged_successor_after_published_head();
    let store = state.store.as_ref().unwrap();
    let published = store.newest_published_generation().unwrap().unwrap();
    assert_ne!(latest.device_seq, published.device_seq);
    let count_status_reads = |published_seq| {
        let before = TEST_JOURNAL_RESUME_COUNT.with(std::cell::Cell::get);
        let status = state.status(&json!({}));
        assert_eq!(
            status["pageDbFragmentation"]["generation"],
            latest.device_seq
        );
        assert_eq!(status["pageDbVersionAges"]["generation"], published_seq);
        TEST_JOURNAL_RESUME_COUNT.with(std::cell::Cell::get) - before
    };
    assert_eq!(count_status_reads(published.device_seq), 2);
    assert_eq!(
        count_status_reads(published.device_seq),
        0,
        "a repeated status needs neither journal again"
    );

    store
        .complete_publication(
            latest.device_seq,
            latest.staged_bytes,
            latest.entry_count,
            2,
            [0xA2; 16],
        )
        .unwrap();
    assert_eq!(
        count_status_reads(latest.device_seq),
        0,
        "publishing a generation does not change its journal"
    );
    *state.journal_summaries.0.lock().unwrap() = Vec::new();
    assert_eq!(
        count_status_reads(latest.device_seq),
        1,
        "when the two views describe the same generation they need only one read"
    );

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The same generation number staged again has another publication id, and a
/// journal can be replaced in place. Both must be read, as must one that failed.
#[test]
fn status_never_answers_for_a_restaged_generation_from_the_old_journal() {
    let _kdf_slot = kdf();
    let (path, state, row) = staged_local_publication();
    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(row.key_epoch).unwrap();
    let (original, _) = state.resume_generation_journal(&row, &ks).unwrap();
    let stage = |pub_id: [u8; 16], page_count: u32| {
        let dir = path.join("staging").join(hex16(&pub_id));
        std::fs::create_dir_all(&dir).unwrap();
        // The journal can only be committed beside the objects it names.
        for file in std::fs::read_dir(path.join("staging").join(hex16(&row.pub_id))).unwrap() {
            let file = file.unwrap();
            let copy = dir.join(file.file_name());
            if file.file_name() != "journal.bin" && !copy.exists() {
                std::fs::copy(file.path(), copy).unwrap();
            }
        }
        let mut journal = original.clone();
        journal.page_db.insert(
            "configs/database".into(),
            serde_json::from_value(json!({"page_count": page_count, "seq": 0, "is_base": true}))
                .unwrap(),
        );
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: row.key_epoch,
            dir,
        };
        let mut id = page_count as u8;
        let mut mint = || {
            id += 1;
            [id; 16]
        };
        staging.write_journal(&journal, &mut mint, &[]).unwrap();
    };
    let shown = || {
        let status = state.status(&json!({}));
        status["pageDbFragmentation"]["entries"][0]["pageCount"].clone()
    };
    stage(row.pub_id, 11);
    assert_eq!(shown(), 11);
    assert_eq!(shown(), 11);

    let restaged = [0x7c; 16];
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    db.execute(
        "UPDATE generations SET pub_id=?1 WHERE device_seq=?2",
        rusqlite::params![restaged, i64::try_from(row.device_seq).unwrap()],
    )
    .unwrap();
    // Nothing is staged under the new id yet. The failure must not stick.
    assert_eq!(shown(), serde_json::Value::Null);
    stage(restaged, 22);
    assert_eq!(shown(), 22);
    stage(restaged, 333);
    assert_eq!(shown(), 333);

    drop(db);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_newer_capture_with_corrected_time_stops_catchup() {
    let _kdf_slot = kdf();
    let (path, state, first) = staged_local_publication();
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute(
        "UPDATE generations SET created_at=unixepoch()+86400 WHERE device_seq=?1",
        [i64::try_from(first.device_seq).unwrap()],
    )
    .unwrap();
    let store = state.store.as_ref().unwrap();
    let scheduler_would_capture = || {
        let last = store.latest_full_capture_unix().unwrap() * 1000;
        let inputs = engram_core::scheduler::SchedulerInputs {
            now_ms: u64::try_from(unix_now_secs()).unwrap() * 1000,
            last_full_capture_ms: last,
            last_any_capture_ms: last,
            ..due_capture_inputs()
        };
        prepare_scheduler_capture(&state, &inputs, |_| json!({})).is_some()
    };
    assert!(
        scheduler_would_capture(),
        "a future row warrants one catch-up"
    );

    let reply = state
        .backup_run_management(&json!({
            "descriptorPath": path.join("capture-catalog.json"),
            "sourceRoot": path.join("capture-source"),
            "captureOnly": true,
        }))
        .unwrap();
    assert!(reply["generation"].as_u64().unwrap() > first.device_seq);
    count_generations_as_full(&state);
    assert!(
        !scheduler_would_capture(),
        "a completed catch-up must supersede the future-dated row"
    );
    assert_eq!(state.status(&json!({}))["staleness"], "fresh");

    drop(db);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn health_check_returns_store_backed_state() {
    let _kdf_slot = crate::test_support::kdf();
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let request = ModuleControlRequest::HealthCheck {};
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        0,
        0,
        42,
        serde_json::to_vec(&request).unwrap(),
    )
    .unwrap();

    let state = Arc::new(EngramState::default());
    let watch = state
        .session_door_metrics
        .begin_watch(Some("reserved:thalamus-harness"));
    state
        .session_door_metrics
        .refused(watch, "caller_forbidden");
    state.active_run.store(
        RunKind::Backup.metric_code(),
        std::sync::atomic::Ordering::Release,
    );
    handle_control_request(frame, &tx, &state).await.unwrap();

    let response = rx.try_recv().expect("a response frame was sent");
    assert_eq!(response.header.ty, FrameType::Response);
    assert_eq!(response.header.corr, 42);
    let body: ModuleControlResponse = serde_json::from_slice(&response.body).unwrap();
    let ModuleControlResponse::HealthCheck {
        status, metrics, ..
    } = body
    else {
        panic!("expected a HealthCheck response");
    };
    assert_eq!(status, HealthStatus::Degraded);
    let metrics = metrics.expect("metrics present");
    assert_eq!(metrics["enrolled"], json!(false));
    assert_eq!(metrics["captureHalted"], serde_json::Value::Null);
    assert_eq!(metrics["captureFailureGateState"], json!("not_evaluated"));
    assert_eq!(metrics["capturesRunning"], json!(1));
    assert_eq!(metrics["stagedUnpublished"], json!(0));
    assert_eq!(
        metrics["sessionDoor"],
        json!({
            "openOffsetsWatches": {},
            "calls": {"reserved:thalamus-harness": {"session.offsets_watch": {
                "last10Minutes": {"count": 1, "refusals": {"caller_forbidden": 1}},
                "total": {"count": 1, "refusals": {"caller_forbidden": 1}},
            }}},
        })
    );
    // The counters are a snapshot, so the probe reports how old they
    // are: a reader seeing a large age knows to ask backup.status
    // rather than reading the frozen numbers as current.
    assert!(
        metrics["snapshotAgeMs"].is_u64(),
        "health metrics must carry the snapshot age: {metrics}"
    );
}

#[tokio::test(start_paused = true)]
async fn health_check_returns_starting_up_summary() {
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        0,
        0,
        43,
        serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap(),
    )
    .unwrap();
    let state = Arc::new(EngramState::default());
    *state.health_cache.write().unwrap() = HealthSnapshot {
        enrolled: true,
        last_publish_unix: Some(session_wall_now_ms() / 1000),
        computed_at: Some(std::time::Instant::now()),
        ..Default::default()
    };
    state
        .session_progress_health
        .lock()
        .unwrap()
        .previous_lease_waits
        .insert([0x52; 16]);

    handle_control_request(frame, &tx, &state).await.unwrap();
    let response = rx.try_recv().expect("a response frame was sent");
    let body: ModuleControlResponse = serde_json::from_slice(&response.body).unwrap();
    let ModuleControlResponse::HealthCheck {
        status,
        detail,
        summary,
        ..
    } = body
    else {
        panic!("expected a HealthCheck response");
    };
    assert_eq!(status, HealthStatus::Ok);
    assert_eq!(summary.as_deref(), Some(STARTING_UP_HEALTH_SUMMARY));
    assert_eq!(
        detail.as_deref(),
        Some("1 session waiting for the previous lease to expire.")
    );
}

#[test]
fn orphan_set_warning_is_nonfatal_and_an_older_worker_clears_it() {
    let state = EngramState::default();
    let account = [0x4f; 16];
    *state.health_cache.write().unwrap() = HealthSnapshot {
        account_id: Some(account),
        computed_at: Some(std::time::Instant::now()),
        ..Default::default()
    };

    cloud::observe_sweep_health(
        account,
        &json!({"sweep_halted": null, "v3": {"sweep": {"orphan_set_warning": true}}}),
    )
    .unwrap();
    let (status, detail, _) = state.health_report();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    let warning = "The cloud's daily cleanup check is getting large; tell the engram maintainers.";
    assert!(detail.contains(warning), "{detail}");

    cloud::observe_sweep_health(
        account,
        &json!({"sweep_halted": null, "v3": {"sweep": {"phase": "idle"}}}),
    )
    .unwrap();
    let (status, detail, _) = state.health_report();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert!(!detail.contains(warning), "{detail}");
}

#[test]
fn health_settles_an_unevaluated_gate_from_the_failure_streak() {
    let _kdf_slot = crate::test_support::kdf();
    // The scheduler measures the gate only on a tick where a capture is
    // due, so under a daily cadence the gate sits unevaluated for most of
    // the day. Below the ceiling it cannot hold, and health must say ok.
    let (_path, state) = ceremony_test_state();
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(metrics["captureFailureGateState"], json!("not_evaluated"));
    assert_eq!(
        status,
        HealthStatus::Ok,
        "an unmeasured gate with no failure streak cannot hold: {detail}"
    );
    assert!(!detail.contains("Capture safety checks"), "{detail}");
    assert_eq!(metrics["captureFailureCeilingReached"], json!(false));

    // At the ceiling the gate CAN hold, and only the scheduler's
    // environment check can say whether it does: unknown stays unknown.
    let store = state.store.as_ref().expect("fixture store");
    for _ in 0..CAPTURE_FAILURE_CEILING {
        store
            .record_capture_attempt_with_cost(
                Some("catalog_invalid"),
                Some("fixture failure"),
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("record a failed attempt");
    }
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        CAPTURE_FAILURE_CEILING,
        "the fixture must reach the ceiling or the second half proves nothing"
    );
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert!(
        metrics["captureFailureCeilingReached"].is_null(),
        "{detail}"
    );
    assert_eq!(metrics["captureFailureCeilingReached"], json!(null));
}

#[test]
fn journal_half_cap_warning_degrades_health_above_threshold_only() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.record_capture_failure_gate_evaluation(false);
    state.refresh_health_cache();
    let threshold = engram_core::envelope::STAGING_JOURNAL_PLAINTEXT_CAP / 2;
    for plaintext_bytes in [threshold - 1, threshold, threshold + 1] {
        state.health_cache.write().unwrap().last_journal = Some(LastJournal {
            generation: 42,
            pub_id: [42; 16],
            sizes: Some(engram_core::staging::JournalSizes {
                plaintext_bytes,
                sealed_bytes: 1_000_000,
            }),
            error: None,
        });
        let (status, detail, metrics) = state.health_report();
        let warning = plaintext_bytes > threshold;
        assert_eq!(
            status,
            if warning {
                HealthStatus::Degraded
            } else {
                HealthStatus::Ok
            },
            "journal half-cap warning must degrade health: {detail}"
        );
        assert_eq!(
            metrics["lastJournal"]["plaintextBytes"],
            json!(plaintext_bytes)
        );
        assert_eq!(metrics["lastJournal"]["sealedBytes"], json!(1_000_000));
        assert_eq!(metrics["lastJournal"]["warning"], json!(warning));
        assert_eq!(
            metrics["journalWarningReason"],
            if warning {
                json!("journal_plaintext_above_half_cap")
            } else {
                json!(null)
            }
        );
        assert_eq!(
            detail.contains("journal is nearing its size limit"),
            warning
        );
    }
    // Windows refuses to delete the store database while `state` holds it
    // open, so there only the store's own files stay; every other file the
    // probe could read still disappears.
    remove_all_but_open_store(&path);
    // The probe still serves the cached measurement after files disappear.
    let (status, _, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(
        metrics["lastJournal"]["plaintextBytes"],
        json!(threshold + 1)
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn health_reports_degraded_only_when_the_backpressure_gate_halts_capture() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.record_capture_failure_gate_evaluation(false);
    let store = state.store.as_ref().expect("fixture store");
    let stage = |seq: u64| {
        store
            .record_generation_full(
                store.reserve_generation().expect("reserve a generation"),
                [seq as u8; 16],
                [seq as u8; 32],
                [seq as u8; 16],
                0,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .expect("stage a generation");
    };

    // Below the cap: behind, but the scheduler still captures.
    for seq in 1..BACKPRESSURE_CAPTURE_LIMIT {
        stage(seq);
    }
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(
        status,
        HealthStatus::Ok,
        "a drainable backlog is not degraded: {detail}"
    );
    assert_eq!(metrics["captureHalted"], json!(false));

    // At the cap the scheduler stops capturing, so health must say so.
    stage(BACKPRESSURE_CAPTURE_LIMIT);
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(
        status,
        HealthStatus::Degraded,
        "capture halted must not report ok: {detail}"
    );
    assert_eq!(metrics["captureHalted"], json!(true));
    assert!(
        detail.contains("Capture halted"),
        "the detail must name the halt in words, got {detail}"
    );

    // Any active run can defer a scheduler tick, not just Backup. Metrics
    // distinguish the holder from the Backup-only capturesRunning gauge. Pin every
    // variant's reverse map so a wrong name cannot misdirect diagnosis.
    for kind in [
        RunKind::Backup,
        RunKind::Publish,
        RunKind::Restore,
        RunKind::GarbageCollection,
        RunKind::BootRecovery,
        RunKind::Verify,
        RunKind::Lifecycle,
    ] {
        let name = RunKind::name_for_metric_code(kind.metric_code());
        assert_ne!(
            name, "unknown",
            "{kind:?} has a metric code the reverse map does not name"
        );
    }

    assert!(
        metrics["activeRunKind"].is_null(),
        "no run is active, so nothing defers the tick: {detail}"
    );
    state.active_run.store(
        RunKind::Publish.metric_code(),
        std::sync::atomic::Ordering::Release,
    );
    let (_, _, metrics) = state.health_report();
    assert!(
        metrics["activeRunKind"] == json!("publish"),
        "a publish holding the guard must be named in metrics: {metrics}"
    );
    assert_eq!(
        metrics["capturesRunning"],
        json!(0),
        "capturesRunning is Backup-only; activeRunKind must name a publish"
    );
    state
        .active_run
        .store(0, std::sync::atomic::Ordering::Release);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

const VAULT_RECOVERY_KEY: &[u8] =
    include_bytes!("../../enrollment/tests/recovery-derived-key-v1/success.json");

/// Captures can remain fresh while publication is stalled. Health names
/// both the capture halt and the old cloud copy, with the halt first;
/// metrics independently preserve publication state and exact ages.
#[test]
fn health_line_names_capture_halt_and_publish_staleness() {
    let _kdf_slot = crate::test_support::kdf();
    let five_days = 5 * 24 * 60 * 60;
    let (fallback_path, fallback) =
        publish_staleness_fixture(Some(five_days), BACKPRESSURE_CAPTURE_LIMIT);
    fallback.refresh_health_cache();
    let (_, detail, metrics) = fallback.health_report();
    assert!(
        detail.starts_with("Create your recovery key; Capture halted"),
        "{detail}"
    );
    assert_eq!(metrics["publishStaleness"], json!("stale"));
    drop(fallback);
    std::fs::remove_dir_all(fallback_path).unwrap();

    let (path, state) =
        crate::enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
            publish_staleness_fixture(Some(five_days), BACKPRESSURE_CAPTURE_LIMIT)
        });
    state.refresh_health_cache();

    let (status, detail, metrics) = state.health_report();
    assert_eq!(
        status,
        HealthStatus::Degraded,
        "five days without anything reaching the cloud is not ok: {detail}"
    );
    assert_eq!(metrics["publishing"]["state"], json!("idle"));
    assert!(detail.starts_with("Capture halted"), "{detail}");
    assert!(
        detail.contains("Cloud backup is stale (last backed up 5 days ago)"),
        "{detail}"
    );
    assert_eq!(metrics["captureBackpressureHalted"], json!(true));
    assert_eq!(metrics["publishStaleness"], json!("stale"));
    assert!(
        metrics["publishAgeSeconds"].as_u64().unwrap_or(0) >= five_days - 60,
        "the publish age must be machine-readable too: {metrics}"
    );

    // backup.status reports the same divergence: capture reads fresh
    // while the publish side carries the five-day age.
    let status_json = state.status(&json!({}));
    assert_eq!(
        status_json["staleness"],
        json!("fresh"),
        "captures ARE fresh — that is why this outage hid for five days"
    );
    assert!(
        status_json["publishStaleness"]
            .as_str()
            .unwrap_or_default()
            .starts_with("STALE"),
        "the publish side must be loud: {status_json}"
    );
    assert!(
        status_json["publishAgeSeconds"].as_u64().unwrap_or(0) >= five_days - 60,
        "the surface must report the publish age: {status_json}"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// Never-published is honest absence: null timestamps and a `NEVER`
/// verdict, never a huge age (which would misstate a fresh install as a
/// five-day outage) and never fresh (which would hide a module that has
/// never reached the cloud).
#[test]
fn publish_staleness_never_published_reads_as_absence_not_age() {
    let _kdf_slot = crate::test_support::kdf();
    let (fallback_path, fallback) = publish_staleness_fixture(None, 1);
    fallback.refresh_health_cache();
    let (_, detail, metrics) = fallback.health_report();
    assert_eq!(detail, "Create your recovery key.");
    assert_eq!(metrics["publishStaleness"], json!("never_published"));
    drop(fallback);
    std::fs::remove_dir_all(fallback_path).unwrap();

    let (path, state) =
        crate::enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
            publish_staleness_fixture(None, 1)
        });
    state.refresh_health_cache();

    let (status, detail, metrics) = state.health_report();
    assert!(
        detail == "No cloud backup has completed yet.",
        "never-published must say so in words, got {detail}"
    );
    assert_eq!(metrics["lastPublishUnix"], serde_json::Value::Null);
    assert_eq!(metrics["publishAgeSeconds"], serde_json::Value::Null);
    assert_eq!(metrics["publishStaleness"], json!("never_published"));
    assert_eq!(
        status,
        HealthStatus::Ok,
        "a fresh install stages its first generation minutes before the \
             first publish can land; absence alone is informational, not degraded: {detail}"
    );

    let status_json = state.status(&json!({}));
    assert_eq!(status_json["publishStaleness"], json!("never_published"));
    assert_eq!(status_json["lastPublishUnix"], serde_json::Value::Null);
    assert_eq!(status_json["publishAgeSeconds"], serde_json::Value::Null);
    assert_eq!(
        status_json["staleness"],
        json!("fresh"),
        "the capture side just staged a generation"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// Both sides healthy: a publish just landed and the newest capture is
/// current, so the surface must raise nothing.
#[test]
fn publish_and_capture_fresh_raise_no_publish_alarm() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = publish_staleness_fixture(Some(0), 0);
    state.refresh_health_cache();

    let (status, detail, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Ok, "nothing is wrong: {detail}");
    assert!(
        metrics["publishStaleness"] == json!("fresh"),
        "a healthy publish lane stays quiet, got {detail}"
    );
    assert_eq!(metrics["publishStaleness"], json!("fresh"));
    assert!(metrics["publishAgeSeconds"].as_u64().unwrap_or(u64::MAX) <= 60);

    let status_json = state.status(&json!({}));
    assert_eq!(status_json["publishStaleness"], json!("fresh"));
    assert_eq!(status_json["staleness"], json!("fresh"));

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// Nothing else is wrong with this computer, so only the lost account can keep
/// it from being shown as healthy.
#[test]
fn a_healthy_computer_is_no_longer_healthy_once_its_account_is_gone() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = publish_staleness_fixture(Some(0), 0);
    state.refresh_health_cache();
    let (status, detail, _) = state.health_report();
    assert_eq!(status, HealthStatus::Ok, "{detail}");

    let file = state.keystore.as_ref().unwrap();
    file.mark_cloud_purged().unwrap();
    state.refresh_health_cache();
    let (status, detail, _) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert!(
        detail.starts_with(backup_app::ACCOUNT_GONE_SENTENCE),
        "{detail}"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn daily_capture_and_publish_remain_healthy_at_23_hours() {
    let _kdf_slot = crate::test_support::kdf();
    let age_secs = 23 * 60 * 60;
    let (path, state) = publish_staleness_fixture(Some(age_secs), 0);
    let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
    connection
        .execute(
            "UPDATE generations SET created_at = unixepoch() - ?1",
            [i64::try_from(age_secs).unwrap()],
        )
        .unwrap();
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Ok, "healthy daily account: {detail}");
    assert!(metrics["publishStaleness"] == json!("fresh"));
    assert_eq!(metrics["publishStaleness"], json!("fresh"));
    let status_json = state.status(&json!({}));
    assert_eq!(status_json["publishStaleness"], json!("fresh"));
    assert_eq!(status_json["staleness"], json!("fresh"));
    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The inverse divergence: a publish just landed (an old staged
/// generation drained) while no fresh capture exists. The publish
/// measure must stay fresh AND must not mask the capture staleness the
/// existing surface already reports.
#[test]
fn fresh_publish_does_not_mask_stalled_captures() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = publish_staleness_fixture(Some(0), 0);
    // Backdate the only generation's CAPTURE to five days ago; its
    // publish time stays now.
    let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
    connection
        .execute(
            "UPDATE generations SET created_at = unixepoch() - 5 * 86400",
            [],
        )
        .expect("backdate the capture time");
    drop(connection);
    state.refresh_health_cache();

    let (_, detail, metrics) = state.health_report();
    assert!(
        metrics["publishStaleness"] == json!("fresh"),
        "a publish that just landed is not stale, got {detail}"
    );
    assert_eq!(metrics["publishStaleness"], json!("fresh"));

    let status_json = state.status(&json!({}));
    assert_eq!(status_json["publishStaleness"], json!("fresh"));
    assert_eq!(
        status_json["staleness"],
        // A literal, deliberately NOT the label helper: a test that calls the
        // same function it checks cannot notice the text drifting from the
        // threshold. The number here must match HARD_BOUND_MS by hand.
        json!("STALE: no backup within 3 days"),
        "capture staleness must survive the fresh publish signal"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The health snapshot's reported age grows with real time and resets
/// when the cache is recomputed, so a stale gauge announces itself
/// instead of looking current. Non-vacuous: it fails if the age is
/// hard-coded or the refresh stops restamping.
#[test]
fn health_snapshot_age_tracks_staleness_and_resets_on_refresh() {
    let _kdf_slot = crate::test_support::kdf();
    let state = EngramState::default();
    state.refresh_health_cache();
    std::thread::sleep(std::time::Duration::from_millis(30));
    let (_, _, aged) = state.health_report();
    let aged_ms = aged["snapshotAgeMs"].as_u64().expect("age reported");
    assert!(
        aged_ms >= 25,
        "a snapshot left to sit must report its age, got {aged_ms}ms"
    );
    state.refresh_health_cache();
    let (_, _, fresh) = state.health_report();
    let fresh_ms = fresh["snapshotAgeMs"].as_u64().expect("age reported");
    assert!(
        fresh_ms < aged_ms,
        "recomputing the cache must restamp it: {fresh_ms}ms is not below {aged_ms}ms"
    );
}

/// An unreadable store must leave the previous snapshot standing, age
/// and all. The alternative -- defaults with a fresh timestamp -- reads
/// as "never published, nothing staged, nothing halted, computed just
/// now", every field of which is also true of a healthy new account.
/// Non-vacuous: restoring `.ok().unwrap_or_default()` restamps the
/// snapshot and the age assertion fails by name.
#[test]
fn health_refresh_keeps_the_previous_snapshot_when_the_store_is_unreadable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.refresh_health_cache();
    std::thread::sleep(std::time::Duration::from_millis(30));

    // Poison the store underneath the open connection: the next SELECT
    // on generations fails with "no such table". A second raw handle is
    // the only way to do that without reaching into the store's fence.
    let raw = rusqlite::Connection::open(path.join("store.db")).unwrap();
    raw.execute_batch("DROP TABLE generations;").unwrap();
    // Precondition arm: the poison actually reaches the read this test
    // is about, or the assertion below passes on a healthy store.
    assert!(
        state.store.as_ref().unwrap().generation_stats().is_err(),
        "poison must make generation_stats fail, or this test proves nothing"
    );

    state.refresh_health_cache();
    let (_, _, after) = state.health_report();
    let age_ms = after["snapshotAgeMs"].as_u64().expect("age reported");
    assert!(
        age_ms >= 25,
        "an unreadable store must not restamp the snapshot; age reset to {age_ms}ms"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(start_paused = true)]
async fn continuous_store_refresh_failures_degrade_health_until_success() {
    let (path, state) = ceremony_test_state();
    state.refresh_health_cache();
    assert_eq!(state.health_report().0, HealthStatus::Ok);
    let raw = rusqlite::Connection::open(path.join("store.db")).unwrap();
    raw.execute_batch("ALTER TABLE generations RENAME TO unavailable_generations")
        .unwrap();

    state.refresh_health_cache();
    tokio::time::advance(std::time::Duration::from_secs(5 * 60)).await;
    state.refresh_health_cache();
    assert_eq!(state.health_report().0, HealthStatus::Ok);

    tokio::time::advance(std::time::Duration::from_secs(5 * 60)).await;
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert!(
        detail.contains("The backup store could not be read"),
        "{detail}"
    );
    assert!(metrics["storeRefreshError"]
        .as_str()
        .unwrap()
        .contains("generation stats unreadable"));

    raw.execute_batch("ALTER TABLE unavailable_generations RENAME TO generations")
        .unwrap();
    state.refresh_health_cache();
    let (status, _, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Ok);
    // Errors and runs that don't exist are left out. Only what is known about
    // the last backup, upload and check is sent as null while there is none.
    let nulls = metrics
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, value)| value.is_null())
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        nulls,
        [
            "lastJournal",
            "lastPublishUnix",
            "lastPublished",
            "lastVerify",
            "publishAgeSeconds"
        ]
    );
    assert!(metrics.get("storeRefreshError").is_none());

    drop(raw);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn an_old_health_snapshot_during_capture_is_not_a_refresh_failure() {
    let state = EngramState::default();
    state.refresh_health_cache();
    state.health_cache.write().unwrap().computed_at =
        Some(std::time::Instant::now() - std::time::Duration::from_secs(60 * 60));
    state.active_run.store(
        RunKind::Backup.metric_code(),
        std::sync::atomic::Ordering::Release,
    );

    let (status, detail, metrics) = state.health_report();
    assert!(metrics["snapshotAgeMs"].as_u64().unwrap() >= 60 * 60 * 1000);
    assert_eq!(status, HealthStatus::Ok);
    assert!(
        !detail.contains("The backup store could not be read"),
        "{detail}"
    );
}

/// The total batch count is not stored in SQLite, so a restarted
/// publisher reports a null denominator in metrics rather than inventing
/// one. The summary can still name the generation being uploaded.
#[test]
fn health_line_reports_an_interrupted_publish_from_the_durable_rows() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({ "localOnly": true })).unwrap();
    let expires_at = test_now_unix_ms() + 12 * 60 * 60 * 1000;
    let (generation, pub_id) = interrupted_publish_fixture(&state, expires_at, 2, 1);

    state.refresh_health_cache();
    let (_, detail, metrics) = state.health_report();
    assert!(
        detail.contains(&format!("uploading generation {generation}")),
        "{detail}"
    );
    let expires_in = metrics["publishing"]["reservationExpiresInSeconds"]
        .as_u64()
        .expect("countdown reported");
    assert!(
        (43_000..=43_200).contains(&expires_in),
        "a fresh 12h reservation counts down from 12h, not less: {expires_in}"
    );
    assert_eq!(
        metrics["publishing"]["reservationExpiresAtUnixMs"],
        json!(expires_at)
    );
    // Cross-check the report against the durable rows themselves.
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.publication_claim_batches(pub_id).unwrap().len(), 2);
    assert_eq!(
        store
            .publication_uploaded_claim_batches(pub_id)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(metrics["publishing"]["state"], json!("in_flight"));
    assert_eq!(metrics["publishing"]["generation"], json!(generation));
    assert_eq!(metrics["publishing"]["claimedBatches"], json!(2));
    assert_eq!(metrics["publishing"]["uploadedBatches"], json!(1));
    assert_eq!(
        metrics["publishing"]["totalBatches"],
        serde_json::Value::Null,
        "a refresh-derived report has no batch denominator: {metrics}"
    );
    assert_eq!(
        metrics["publishing"]["reservationExpiresAtUnixMs"],
        json!(expires_at)
    );
    assert!(!detail.contains('='), "{detail}");

    // backup.status derives from the same rows and must agree.
    let status = state.status(&json!({}));
    assert_eq!(
        status["publishing"]["state"],
        json!("in_flight"),
        "{status}"
    );
    assert_eq!(status["publishing"]["generation"], json!(generation));
    assert_eq!(status["publishing"]["claimedBatches"], json!(2));
    assert_eq!(status["publishing"]["uploadedBatches"], json!(1));
    assert_eq!(
        status["publishing"]["reservationExpiresAtUnixMs"],
        json!(expires_at)
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// With two generations staged, the live reservation belongs to
/// whichever generation a publish is working on — a resumed or drained
/// older one — not necessarily the newest. Deriving from the newest
/// staged row would report idle while the older generation's uploads
/// are running: the false all-clear this field exists to prevent.
/// Non-vacuous: selecting the newest staged generation instead of the
/// reservation holder leaves the newest without a reservation and the
/// gen=1 assertions fail by name.
#[test]
fn in_flight_follows_the_live_reservation_not_the_newest_staged_generation() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({ "localOnly": true })).unwrap();
    let expires_at = test_now_unix_ms() + 12 * 60 * 60 * 1000;
    // Generation 1: interrupted mid-publish, reservation live.
    let (older, _pub_id) = interrupted_publish_fixture(&state, expires_at, 1, 0);
    // Generation 2: staged later, never attempted, no reservation.
    let store = state.store.as_ref().unwrap();
    let newer = store
        .record_generation_full(
            store.reserve_generation().unwrap(),
            [0x81; 16],
            [0x82; 32],
            [0x83; 16],
            0,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            4096,
            &[],
            None,
        )
        .unwrap();
    assert!(newer > older, "the fixture stages the generations in order");

    state.refresh_health_cache();
    let (_, detail, metrics) = state.health_report();
    assert!(
        metrics["publishing"]["generation"] == json!(older),
        "IN_FLIGHT must name the generation holding the live reservation: {detail}"
    );
    assert!(
        metrics["publishing"]["generation"] != json!(newer),
        "the newest staged generation holds no reservation: {detail}"
    );
    assert_eq!(metrics["publishing"]["generation"], json!(older));
    assert_eq!(metrics["publishing"]["claimedBatches"], json!(1));
    let status = state.status(&json!({}));
    assert_eq!(
        status["publishing"]["state"],
        json!("in_flight"),
        "{status}"
    );
    assert_eq!(
        status["publishing"]["generation"],
        json!(older),
        "status must follow the reservation holder too: {status}"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// Completing publication clears the durable reservation and batch rows.
/// Health metrics must explicitly report idle afterward; missing counts
/// remain null rather than pretending an upload has made zero progress.
#[test]
fn publish_idle_is_stated_explicitly_after_a_publish_completes() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({ "localOnly": true })).unwrap();
    let expires_at = test_now_unix_ms() + 12 * 60 * 60 * 1000;
    let (generation, _pub_id) = interrupted_publish_fixture(&state, expires_at, 2, 1);
    state.refresh_health_cache();
    let (_, detail, metrics) = state.health_report();
    assert!(
        metrics["publishing"]["state"] == json!("in_flight"),
        "precondition: the interrupted publish must read in flight first: {detail}"
    );

    // publish_generation's success path: published marker, claim batches
    // and reservation cleared, attempt row consumed.
    let store = state.store.as_ref().unwrap();
    store
        .complete_publication(generation, 4096, 2, 1, [9; 16])
        .unwrap();

    state.refresh_health_cache();

    let (_, detail, metrics) = state.health_report();
    assert!(
        metrics["publishing"]["state"] == json!("idle"),
        "idle must be stated in as many words: {detail}"
    );
    assert!(
        metrics["publishing"]["state"] != json!("in_flight"),
        "a completed publish must not linger as in flight: {detail}"
    );
    assert_eq!(metrics["publishing"]["state"], json!("idle"));
    assert_eq!(
        metrics["publishing"]["claimedBatches"],
        serde_json::Value::Null,
        "idle carries no counts — null, not zero: {metrics}"
    );
    let status = state.status(&json!({}));
    assert_eq!(status["publishing"]["state"], json!("idle"), "{status}");
    assert_eq!(
        status["publishing"]["reservationExpiresAtUnixMs"],
        serde_json::Value::Null
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// A reservation past its expiry cannot be replayed — the publish path
/// rotates or recaptures it — so the health line must not keep claiming
/// IN_FLIGHT for it. This expiry check is the bound on a stale IN_FLIGHT
/// after a crash: no timer, just the durable expiry read at every
/// refresh.
#[test]
fn a_lapsed_reservation_does_not_read_as_an_in_flight_publish() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({ "localOnly": true })).unwrap();
    interrupted_publish_fixture(&state, 1, 2, 1);
    state.refresh_health_cache();
    let (_, detail, metrics) = state.health_report();
    assert!(
        metrics["publishing"]["state"] == json!("idle"),
        "a lapsed reservation is not a running publish: {detail}"
    );
    assert!(
        metrics["publishing"]["state"] != json!("in_flight"),
        "a stale IN_FLIGHT is the failure this bounds: {detail}"
    );
    assert_eq!(metrics["publishing"]["state"], json!("idle"));
    let status = state.status(&json!({}));
    assert_eq!(status["publishing"]["state"], json!("idle"), "{status}");

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_successful_healthy_fleet_reports_a_null_descriptor_rejection() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);

    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("healthy fleet capture");
    let status = state.status(&json!({}));
    let status_object = status.as_object().unwrap();
    assert_eq!(
        status_object
            .get("descriptorRejection")
            .expect("descriptorRejection must remain present when it is null"),
        &serde_json::Value::Null
    );
    assert!(
        !status_object.contains_key("captureRefusal"),
        "no capture path refuses on descriptors any more"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn module_without_descriptor_is_skipped_without_refusing_healthy_fleet() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    std::fs::create_dir_all(data_home.join("bare")).unwrap();

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(result["entries"], json!(1));
    assert!(result["fleet"].as_array().unwrap().iter().any(|module| {
        module["module"] == json!("bare") && module["status"] == json!("not_enrolled")
    }));
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap()
            .len(),
        1
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn scheduled_cloud_verify_runs_once_per_interval_and_reports_a_failure_on_health() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();
    let state = &fixture.state;
    let now = 1_900_000_000u64;

    let first = state
        .scheduled_verify_tick(&json!({}), now, true)
        .expect("a published generation with no prior check is due");
    assert_eq!(
        first.outcome,
        engram_store::ScheduledVerifyOutcome::Ok,
        "{first:?}"
    );
    assert_eq!(first.generation, Some(fixture.row.device_seq));
    assert_eq!(first.source.as_deref(), Some("cloud"));
    assert!(first.scope.as_deref().unwrap().starts_with("SAMPLED:"));
    assert!(first.scope.as_deref().unwrap().contains(" checked ("));
    assert!(first.encodings_json.is_some());
    let status = state.status(&json!({}));
    assert_eq!(status["lastVerify"]["outcome"], json!("ok"), "{status}");
    let counts = &status["lastVerify"]["encodings"];
    assert_eq!(
        counts["raw"].as_u64().unwrap_or(0) + counts["zstd"].as_u64().unwrap_or(0),
        first.objects_checked.unwrap(),
        "{status}"
    );
    assert_eq!(
        status["lastVerify"]["generation"],
        json!(fixture.row.device_seq)
    );
    let (_, detail, metrics) = state.health_report();
    assert!(
        metrics["lastVerify"]["outcome"] == json!("ok"),
        "a passing check adds nothing: {detail}"
    );
    assert_eq!(metrics["lastVerify"]["outcome"], json!("ok"));

    // Not again before the interval: no attempt, no cloud read.
    let reads = fixture.cloud.reads();
    assert!(state
        .scheduled_verify_tick(&json!({}), now + SCHEDULED_VERIFY_INTERVAL_SECS - 1, true)
        .is_none());
    assert_eq!(fixture.cloud.reads(), reads);

    // A day later the cloud copy of a slab is corrupt: the check fails,
    // is recorded, and health reports the failure separately from publish recency.
    let slab = fixture.a_page_slab();
    corrupt_object_file(&fixture.cloud.dir.join(hex16(&slab)));
    // A sample of eight per entry can miss one slab among many, so check
    // that this fixture's page-db entry is small enough to be read whole.
    assert!(
        fixture.planned_objects("mixed/pages").len() as u64 <= SCHEDULED_VERIFY_SAMPLE_PER_ENTRY
    );
    let failed = state
        .scheduled_verify_tick(&json!({}), now + SCHEDULED_VERIFY_INTERVAL_SECS, true)
        .expect("due again after the interval");
    assert_eq!(
        failed.outcome,
        engram_store::ScheduledVerifyOutcome::Failed,
        "{failed:?}"
    );
    assert_eq!(failed.failure_count, 1);
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded, "{detail}");
    assert!(
        metrics["lastVerify"]["generation"] == json!(fixture.row.device_seq)
            && metrics["lastVerify"]["failureCount"] == json!(1),
        "{detail}"
    );
    assert!(
        metrics["lastVerify"]["outcome"] == json!("failed"),
        "verification failures remain separate from publication recency: {metrics}"
    );
    assert_eq!(metrics["lastVerify"]["outcome"], json!("failed"));
    let status = state.status(&json!({}));
    assert_eq!(status["lastVerify"]["outcome"], json!("failed"));
    assert_eq!(status["lastVerify"]["failureCount"], json!(1));
    assert_eq!(
        status["lastVerify"]["failures"][0]["entry"],
        json!("mixed/pages"),
        "{status}"
    );
    assert_eq!(
        status["lastVerify"]["failures"][0]["object"],
        json!(hex16(&slab))
    );
}
