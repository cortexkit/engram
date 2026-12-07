use crate::test_support::*;
use crate::*;

#[tokio::test]
async fn scheduled_capture_records_generation_trigger() {
    let _kdf_slot = kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let state = Arc::new(state);
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), |_| {
        json!({
            "descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true,
        })
    })
    .await;
    let (_, trigger) = state
        .store
        .as_ref()
        .unwrap()
        .generation_with_trigger(1)
        .unwrap()
        .expect("scheduled capture staged its first generation");
    assert_eq!(trigger, Some(engram_store::GenerationTrigger::Scheduled));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn capture_attempts_latch_and_classify_by_outcome() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let store = state.store.as_ref().expect("fixture store");

    // A routine outcome. Its TIMESTAMP is the live-producer proof, so it is
    // recorded rather than skipped for being uninteresting.
    store
        .record_capture_attempt_with_cost(
            Some("nothing_to_capture"),
            Some("no new data"),
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("latch a routine attempt");
    let row = store.capture_attempt().unwrap().expect("a row must exist");
    assert_eq!(row.outcome_code.as_deref(), Some("nothing_to_capture"));
    assert_eq!(
        capture_outcome_class("nothing_to_capture"),
        "routine",
        "an idle loop must not raise a capture alarm"
    );
    assert_eq!(
        row.consecutive_failures, 0,
        "an idle attempt is not a failure, so it adds no strike to the streak"
    );

    // Two real failures: a dedup map whose slabs cannot be resolved halts
    // capture, and each one adds a strike.
    for _ in 0..2 {
        store
            .record_capture_attempt_with_cost(
                Some("dedup_map_unreadable"),
                Some("slabs unresolvable"),
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("latch a halt");
    }
    let row = store.capture_attempt().unwrap().expect("a row must exist");
    assert_eq!(
        capture_outcome_class(row.outcome_code.as_deref().unwrap()),
        "halted",
        "the refusal that stopped this box for eleven hours must read as halted"
    );
    assert_eq!(row.consecutive_failures, 2, "the streak accumulates");

    // Success resets the streak: it measures a run, not a lifetime.
    store
        .record_capture_attempt_with_cost(
            None,
            None,
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("latch a success");
    let row = store.capture_attempt().unwrap().expect("a row must exist");
    assert!(row.outcome_code.is_none(), "success records no code");
    assert_eq!(
        row.consecutive_failures, 0,
        "a counter that only ever increases is a deadline, not a threshold"
    );

    // An unknown code must fail toward alarm.
    assert_eq!(
        capture_outcome_class("a_code_added_after_this_test_was_written"),
        "halted",
        "an unclassified refusal must read as halted, never as routine"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn standing_capture_cost_preserves_absence_zero_and_between_attempt_rate() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let store = state.store.as_ref().unwrap();

    store
        .record_capture_attempt_with_cost(
            Some("capture_failed"),
            Some("not metered"),
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .unwrap();
    let unmeasured = state.status(&json!({}));
    assert_eq!(
        unmeasured["captureAttempt"]["standingCost"]["bytesReadPerAttempt"],
        serde_json::Value::Null
    );
    assert_eq!(
        unmeasured["captureAttempt"]["standingCost"]["bytesWrittenPerAttempt"],
        serde_json::Value::Null
    );

    store
        .record_capture_attempt_with_cost(
            None,
            None,
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .unwrap();
    store
        .record_capture_attempt_with_cost(
            Some("capture_failed"),
            Some("metered zero"),
            Some(engram_store::CaptureAttemptCost {
                bytes_read: 0,
                bytes_written: 0,
            }),
            Some([1; 32]),
            engram_store::CaptureCaller::Scheduler,
        )
        .unwrap();
    let measured_zero = state.status(&json!({}));
    assert_eq!(
        measured_zero["captureAttempt"]["standingCost"]["bytesReadPerAttempt"],
        json!(0)
    );
    assert_eq!(
        measured_zero["captureAttempt"]["standingCost"]["bytesWrittenPerAttempt"],
        json!(0)
    );

    store
        .record_capture_attempt_with_cost(
            None,
            None,
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .unwrap();
    for detail in ["first", "second"] {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some(detail),
                Some(engram_store::CaptureAttemptCost {
                    bytes_read: 100,
                    bytes_written: 300,
                }),
                Some([2; 32]),
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
        if detail == "first" {
            std::thread::sleep(std::time::Duration::from_millis(1_100));
        }
    }
    let between_attempts = state.status(&json!({}));
    let standing = between_attempts["captureAttempt"]["standingCost"].clone();
    assert_eq!(standing["state"], "retrying");
    assert_eq!(standing["attemptsSinceSuccess"], 2);
    assert_eq!(standing["bytesReadPerAttempt"], 100);
    assert_eq!(standing["bytesWrittenPerAttempt"], 300);
    assert!(standing["cadenceSeconds"]
        .as_u64()
        .is_some_and(|value| value >= 1));
    assert!(standing["bytesReadPerHour"]
        .as_u64()
        .is_some_and(|value| value > 0));
    assert!(standing["bytesWrittenPerHour"]
        .as_u64()
        .is_some_and(|value| value > 0));

    std::thread::sleep(std::time::Duration::from_millis(30));
    let still_between = state.status(&json!({}));
    assert_eq!(
        still_between["captureAttempt"]["standingCost"], standing,
        "the loop's standing rate must not disappear or fall to zero between attempts"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn scheduler_failure_ceiling_stops_capture_until_environment_recovers() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, valid_descriptor) = backup_test_fixture();
    let missing_descriptor = path.join("temporarily-missing-catalog.json");
    let valid_descriptor_bytes = std::fs::read(&valid_descriptor).unwrap();
    let state = Arc::new(state);

    for _ in 0..CAPTURE_FAILURE_CEILING {
        let descriptor = missing_descriptor.clone();
        let source = source.clone();
        capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
            json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            })
        })
        .await;
    }
    let capture_acquisitions = || {
        state
            .run_acquisitions
            .lock()
            .unwrap()
            .iter()
            .filter(|kind| **kind == RunKind::Backup)
            .count()
    };
    assert_eq!(capture_acquisitions(), CAPTURE_FAILURE_CEILING as usize);
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        CAPTURE_FAILURE_CEILING
    );

    let descriptor = missing_descriptor.clone();
    let source_for_halted_tick = source.clone();
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
        json!({
            "descriptorPath": descriptor,
            "sourceRoot": source_for_halted_tick,
            "captureOnly": true,
        })
    })
    .await;
    assert_eq!(
        capture_acquisitions(),
        CAPTURE_FAILURE_CEILING as usize,
        "an exhausted scheduler circuit must perform no further capture work"
    );
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .generation_stats()
            .unwrap()
            .staged,
        0,
        "the halted tick must not stage a generation"
    );

    // Recovery is event-driven, not timer-driven: the descriptor becoming
    // available changes the durable environment witness and admits one probe.
    std::fs::write(&missing_descriptor, valid_descriptor_bytes).unwrap();
    let descriptor = missing_descriptor.clone();
    let source_for_recovery = source.clone();
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
        json!({
            "descriptorPath": descriptor,
            "sourceRoot": source_for_recovery,
            "captureOnly": true,
        })
    })
    .await;
    assert_eq!(
        capture_acquisitions(),
        CAPTURE_FAILURE_CEILING as usize + 1,
        "a changed environment must admit an automatic recovery capture"
    );
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .generation_stats()
            .unwrap()
            .staged,
        1
    );
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        0,
        "the successful recovery probe resets the streak"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// A freshly enrolled machine where no module has written a backup catalog
/// yet: every tick ends `nothing_to_capture`. Those ticks used to count as
/// failures, so the third one closed the capture gate and health read
/// HALTED on a machine with nothing wrong. They must leave the streak at
/// zero, the gate open, and health Ok with the idle state named, while a
/// module holding databases without a catalog still shows as unprotected.
#[tokio::test]
async fn idle_capture_ticks_leave_the_gate_open_and_health_routine() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let module_dir = data_home.join("notes");
    std::fs::create_dir_all(&module_dir).unwrap();
    std::fs::write(module_dir.join("notes.db"), b"a store with no catalog").unwrap();
    let state = Arc::new(state);

    let ticks = CAPTURE_FAILURE_CEILING as usize + 2;
    for _ in 0..ticks {
        fleet_scheduler_tick(&state).await;
    }
    assert_eq!(
        backup_acquisitions(&state),
        ticks,
        "every idle tick must still run: the gate must not stop the loop"
    );
    let row = state
        .store
        .as_ref()
        .unwrap()
        .capture_attempt()
        .unwrap()
        .expect("idle ticks are latched");
    assert_eq!(
        row.outcome_code.as_deref(),
        Some(engram_store::NOTHING_TO_CAPTURE_CODE),
        "precondition: the fixture must be idle, not failing: {:?}",
        row.detail
    );
    assert_eq!(
        row.consecutive_failures, 0,
        "nothing_to_capture must not count toward the capture failure streak"
    );

    let prepared = prepare_scheduler_capture(
        &state,
        &due_capture_inputs(),
        |_| json!({ "captureOnly": true }),
    )
    .expect("a due capture must be evaluated");
    assert_eq!(
        prepared.gate.halted(),
        Some(false),
        "idle ticks must leave the capture gate open"
    );
    drop(prepared);

    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(
        health,
        HealthStatus::Ok,
        "an idle machine is healthy: {detail}"
    );
    assert!(
        metrics["captureHalted"] == json!(false),
        "idle must not read as halted: {detail}"
    );
    assert!(
        metrics["captureIdle"] == json!(true),
        "health must say why nothing is captured: {detail}"
    );
    assert_eq!(metrics["captureHalted"], json!(false));
    assert_eq!(metrics["captureIdle"], json!(true));

    let status = state.status(&json!({}));
    assert_eq!(
        status["unprotectedModules"],
        json!([{ "module": "notes", "stores": 1 }]),
        "a module holding a database with no catalog is still unprotected data"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// The row an older binary leaves on such a machine: it counted every idle
/// tick as a failure, so the latch reads `nothing_to_capture` with a streak
/// past the ceiling and the environment it was recorded under. After the
/// upgrade that row alone must not keep the gate closed, or the machine
/// stays halted until somebody intervenes.
#[test]
fn a_legacy_idle_row_past_the_ceiling_leaves_the_gate_open() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let params = json!({ "captureOnly": true });
    let environment = capture_environment_token(&state, &params);
    let store = state.store.as_ref().unwrap();
    store
        .record_capture_attempt_with_cost(
            Some("capture_failed"),
            Some("seed"),
            None,
            Some(environment),
            engram_store::CaptureCaller::Scheduler,
        )
        .unwrap();
    let database = rusqlite::Connection::open(data_home.join("engram/store.db")).unwrap();
    database
        .execute(
            "UPDATE capture_attempt_latch SET consecutive_failures = 7 WHERE id = 1",
            [],
        )
        .unwrap();
    assert_eq!(
        capture_failure_gate_holds(&state, environment),
        Some(true),
        "control: seven real failures in this environment do close the gate"
    );

    // Exactly what the older binary wrote: only the outcome differs from
    // the control above.
    database
        .execute(
            "UPDATE capture_attempt_latch
                    SET outcome_code = 'nothing_to_capture',
                        detail = 'no enrolled module descriptors or declared repo paths found'
                  WHERE id = 1",
            [],
        )
        .unwrap();
    drop(database);
    let row = store.capture_attempt().unwrap().unwrap();
    assert_eq!(
        row.outcome_code.as_deref(),
        Some(engram_store::NOTHING_TO_CAPTURE_CODE)
    );
    assert_eq!(row.consecutive_failures, 7);
    assert_eq!(row.attempt_environment, Some(environment));

    assert_eq!(
        capture_failure_gate_holds(&state, environment),
        Some(false),
        "a latched nothing_to_capture row must not keep the capture gate closed"
    );
    let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
        .expect("a due capture must be evaluated");
    assert_eq!(prepared.gate.halted(), Some(false));
    drop(prepared);
    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Ok, "{detail}");
    assert!(metrics["captureHalted"] == json!(false), "{detail}");
    assert_eq!(metrics["captureFailureCeilingReached"], json!(false));

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// The recovery a machine needs with nobody at it: after any number of
/// idle ticks, the first tick after a module writes its catalog captures.
#[tokio::test]
async fn idle_ticks_then_a_new_module_catalog_capture_on_the_next_tick() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    let idle_ticks = CAPTURE_FAILURE_CEILING as usize + 1;
    for _ in 0..idle_ticks {
        fleet_scheduler_tick(&state).await;
    }
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .outcome_code
            .as_deref(),
        Some(engram_store::NOTHING_TO_CAPTURE_CODE),
        "precondition: the ticks so far found nothing to capture"
    );
    assert_eq!(store.generation_stats().unwrap().staged, 0);

    let module_dir = data_home.join("demo");
    std::fs::create_dir_all(module_dir.join("tree")).unwrap();
    std::fs::write(module_dir.join("tree/data.bin"), b"module data").unwrap();
    write_fleet_descriptor(
        &data_home,
        "demo",
        r#"{"schema_version":1,"module_id":"demo","entries":[
                {"entry_id":"demo/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
    );
    fleet_scheduler_tick(&state).await;

    assert_eq!(
        backup_acquisitions(&state),
        idle_ticks + 1,
        "the tick after the catalog appears must run a capture"
    );
    assert_eq!(
        store.generation_stats().unwrap().staged,
        1,
        "the new catalog must be captured without an operator"
    );
    let row = store.capture_attempt().unwrap().unwrap();
    assert!(row.outcome_code.is_none(), "a success: {:?}", row.detail);
    assert_eq!(row.consecutive_failures, 0);

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// The defect, end to end: investigating a halted capture used to DISARM the
/// ceiling that halted it. The environment witness was carried in a request
/// parameter only the scheduler set, so a hand-driven `backup.run` latched
/// NULL on the single shared row; the gate's `is_some_and` then answered
/// false and full-cost captures resumed into the same broken environment.
/// A capture that fails at seal has already read the whole fleet and written
/// gigabytes, which is what the ceiling is buying back: the failure loop it
/// was built for ran 122 times and cost ~504 GB read and ~1.54 TB written.
#[test]
fn a_hand_driven_capture_failure_keeps_the_ceiling_armed() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, _descriptor) = backup_test_fixture();
    // The standing fault: a descriptor that is not on the box. It refuses
    // every capture at the same point and it is already in place when the
    // streak starts, so every attempt below runs in one unchanging
    // environment -- the only case where the ceiling is meant to stay armed.
    let params = json!({
        "descriptorPath": path.join("undeployed-capture-catalog.json"),
        "sourceRoot": source,
        "captureOnly": true,
    });
    let environment = arm_capture_ceiling(&state, &params);
    let store = state.store.as_ref().expect("fixture store");

    // The operator runs backup.run by hand to see what is wrong.
    let failure = state
        .backup_run_management(&params)
        .expect_err("the fault must fail the hand-driven capture too");
    assert_eq!(
        failure.0, "capture_failed",
        "unexpected refusal: {failure:?}"
    );

    let latched = store
        .capture_attempt()
        .unwrap()
        .expect("the hand-driven attempt must latch");
    assert_eq!(latched.caller, engram_store::CaptureCaller::Management);
    assert_eq!(
        latched.consecutive_failures,
        CAPTURE_FAILURE_CEILING + 1,
        "a hand-driven failure continues the streak it joined"
    );
    assert_eq!(
        latched.attempt_environment,
        Some(environment),
        "the attempt must record the environment it actually ran in; a NULL \
             witness here is the defect, and it reads as 'no environment' rather \
             than as the environment that is failing"
    );
    assert!(
        capture_failure_gate_holds(&state, environment) == Some(true),
        "an operator's diagnostic run must not release full-cost captures back \
             into the environment that is failing them"
    );
    let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
        .expect("a due capture must still be evaluated");
    assert_eq!(
        prepared.gate.halted(),
        Some(true),
        "the scheduler's own verdict must agree with the gate: still halted"
    );

    drop(prepared);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_returning_page_db_wal_reopens_the_capture_gate() {
    let _kdf_slot = kdf();
    let (path, state) = fleet_backup_test_fixture();
    let source = path.join("pagedb/store.db");
    let wal = source.with_file_name("store.db-wal");
    drop(write_fleet_sparse_page_db_module(&path, "pagedb", 2, 2));
    assert!(!wal.exists(), "closing the only writer removes the WAL");
    assert!(matches!(
        engram_core::capture_db::page_db_geometry(&source),
        Err(engram_core::capture_db::DbCaptureError::PageSweep(detail))
            if detail.contains("-wal companion is absent")
    ));

    let params = json!({"captureOnly": true});
    arm_capture_ceiling(&state, &params);
    let writer = rusqlite::Connection::open(&source).unwrap();
    writer
        .execute("INSERT INTO t VALUES (3, X'01')", [])
        .unwrap();
    assert!(wal.exists());

    let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
        .expect("a due fleet capture must evaluate its gate");
    assert_eq!(
        prepared.gate.halted(),
        Some(false),
        "the WAL returned without replacing the declared source"
    );
    writer
        .execute("INSERT INTO t VALUES (4, X'02')", [])
        .unwrap();
    assert_eq!(
        capture_environment_token(&state, &params),
        prepared.environment,
        "growing a present WAL is not another change in availability"
    );

    drop(writer);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_page_db_wal_disappearing_keeps_the_capture_gate_shut() {
    let _kdf_slot = kdf();
    let (path, state) = fleet_backup_test_fixture();
    let source = path.join("pagedb/store.db");
    let wal = source.with_file_name("store.db-wal");
    drop(write_fleet_sparse_page_db_module(&path, "pagedb", 2, 2));
    let writer = rusqlite::Connection::open(&source).unwrap();
    writer
        .execute("INSERT INTO t VALUES (3, X'01')", [])
        .unwrap();
    assert!(
        wal.exists(),
        "precondition: the owning app holds the WAL open"
    );

    // The streak latches while the WAL is present.
    let params = json!({"captureOnly": true});
    let latched = arm_capture_ceiling(&state, &params);

    // The app closes the database and SQLite removes the WAL. That repairs
    // nothing, so a full-cost capture must not be released again.
    drop(writer);
    assert!(!wal.exists(), "closing the only writer removes the WAL");
    assert_ne!(
        capture_environment_token(&state, &params),
        latched,
        "precondition: the exact token records the WAL's absence"
    );
    let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
        .expect("a due fleet capture must evaluate its gate");
    assert_eq!(
        prepared.gate.halted(),
        Some(true),
        "a WAL that disappeared since the failure must not re-arm the gate"
    );

    // The app opens the database again: the environment is back to the one
    // that failed, so the gate stays shut.
    let writer = rusqlite::Connection::open(&source).unwrap();
    writer
        .execute("INSERT INTO t VALUES (4, X'02')", [])
        .unwrap();
    assert!(wal.exists());
    let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
        .expect("a due fleet capture must evaluate its gate");
    assert_eq!(prepared.gate.halted(), Some(true));
    assert_eq!(prepared.environment, latched);

    drop(writer);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn the_capture_environment_token_hashes_its_pieces_as_one_stream() {
    // Tokens latched by earlier builds came from one streaming hasher with a
    // byte per PageDb WAL. The recorded pieces must hash to the same bytes.
    let stream = |first_wal: u8, second_wal: u8| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"version/data/store.db");
        hasher.update(&[first_wal]);
        hasher.update(b"/data/other.db");
        hasher.update(&[second_wal]);
        hasher.update(b"tail");
        *hasher.finalize().as_bytes()
    };
    let mut environment = CaptureEnvironment::default();
    environment.update(b"version");
    environment.update(b"/data/store.db");
    environment.wal(true);
    environment.update(b"/data/other.db");
    environment.wal(false);
    environment.update(b"tail");
    assert_eq!(environment.token(), stream(1, 0));
    assert!(environment.matches_latched(stream(1, 0)));
    // Latched with both WALs present: the second one has gone since.
    assert!(environment.matches_latched(stream(1, 1)));
    // Latched with the first WAL absent: it has appeared since, which re-arms.
    assert!(!environment.matches_latched(stream(0, 0)));
    assert!(!environment.matches_latched(stream(0, 1)));
}

#[cfg(windows)]
#[test]
fn replacing_a_windows_capture_source_at_the_same_path_rearms_the_gate() {
    let _kdf_slot = crate::test_support::kdf();
    let (_cleanup, state, source, descriptor) = {
        let (path, state, source, descriptor) = backup_test_fixture();
        (
            crate::session::TestDirectory(path),
            state,
            source,
            descriptor,
        )
    };
    let root = source.join("tree");
    std::fs::remove_dir_all(&root).unwrap();
    std::fs::write(&root, b"original").unwrap();
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let original = arm_capture_ceiling(&state, &params);
    assert_eq!(capture_failure_gate_holds(&state, original), Some(true));

    // Editing an existing file is not a new identity, even when its size changes.
    std::fs::write(&root, b"different bytes in the original file").unwrap();
    assert_eq!(capture_environment_token(&state, &params), original);

    let replacement = root.with_extension("replacement");
    std::fs::write(&replacement, b"a new file").unwrap();
    cortexkit_lease::durable_replace(&replacement, &root).unwrap();
    let due = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone()).unwrap();
    assert_eq!(due.gate.halted(), Some(false));
}

/// A repaired capture contract opens the gate, even when the latched row
/// was written by a hand-driven attempt.
#[test]
fn editing_the_capture_contract_clears_the_armed_ceiling() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, fixture_descriptor) = backup_test_fixture();
    let deployed_descriptor = std::fs::read(&fixture_descriptor).unwrap();
    let descriptor = path.join("undeployed-capture-catalog.json");
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let environment = arm_capture_ceiling(&state, &params);

    state
        .backup_run_management(&params)
        .expect_err("the fault must fail the hand-driven capture too");
    assert!(
        capture_failure_gate_holds(&state, environment) == Some(true),
        "precondition: the hand-driven failure leaves the ceiling armed"
    );

    // The operator repairs the capture contract. Nothing about the streak
    // changes -- the row still reads past the ceiling -- but the evidence it
    // carries is about an environment that is gone.
    std::fs::write(&descriptor, deployed_descriptor).unwrap();
    let repaired = capture_environment_token(&state, &params);
    assert_ne!(
        repaired, environment,
        "precondition: a descriptor edit must move the witness"
    );
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        CAPTURE_FAILURE_CEILING + 1,
        "the streak is untouched: only the environment moved"
    );
    assert!(
        capture_failure_gate_holds(&state, repaired) == Some(false),
        "a changed capture contract must admit a probe; a ceiling with no way \
             back blocks every backup on the box"
    );
    let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
        .expect("a due capture must be evaluated");
    assert_eq!(
        prepared.gate.halted(),
        Some(false),
        "the scheduler must resume on its own once the environment changes"
    );

    drop(prepared);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The boundary the measured witness creates, stated here so a reader meets
/// it in a test rather than in an incident: with ONE latch row, a streak
/// built entirely by hand arms the ceiling too. The evidence is the same --
/// three failures in this environment -- and it governs only the unattended
/// lane. A management run never consults the gate, so the operator who armed
/// it is never locked out, and a success clears it like any other.
#[test]
fn a_hand_driven_streak_arms_the_ceiling_only_for_the_unattended_lane() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, fixture_descriptor) = backup_test_fixture();
    let deployed_descriptor = std::fs::read(&fixture_descriptor).unwrap();
    let descriptor = path.join("undeployed-capture-catalog.json");
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let store = state.store.as_ref().expect("fixture store");
    for _ in 0..CAPTURE_FAILURE_CEILING {
        state
            .backup_run_management(&params)
            .expect_err("an undeployed descriptor must fail the capture");
    }
    let latched = store.capture_attempt().unwrap().expect("latched attempt");
    assert_eq!(latched.caller, engram_store::CaptureCaller::Management);
    assert_eq!(latched.consecutive_failures, CAPTURE_FAILURE_CEILING);

    // The unattended loop defers: the environment is failing, and who
    // observed it failing does not change what a full-cost capture costs.
    let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
        .expect("a due capture must be evaluated");
    assert_eq!(
        prepared.gate.halted(),
        Some(true),
        "three failures in one environment are the same evidence whoever drove them"
    );

    // The operator is not locked out by their own streak: this run is
    // admitted -- it latches a further failure -- rather than refused.
    state
        .backup_run_management(&params)
        .expect_err("an undeployed descriptor must fail the capture");
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        CAPTURE_FAILURE_CEILING + 1,
        "the ceiling governs the scheduler's cadence, never a run somebody asked for"
    );

    // And it is not sticky: the first capture that works clears it.
    std::fs::write(&descriptor, deployed_descriptor).unwrap();
    state
        .backup_run_management(&params)
        .expect("the repaired descriptor must capture");
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        0,
        "a success clears the streak a hand-driven investigation built"
    );

    drop(prepared);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The environment is MEASURED by each entry point, never carried on the
/// wire. A caller-supplied fingerprint would let any management tool copying
/// a params blob state an arbitrary one, and the retired
/// `__schedulerCaptureEnvironment` parameter was also the reason management
/// attempts recorded no environment at all. A management run that supplies
/// that parameter must still record the environment it measured.
#[test]
fn a_supplied_capture_environment_parameter_is_ignored() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, _descriptor) = backup_test_fixture();
    // A failing capture: failures are what latch an attempt environment.
    let params = json!({
        "descriptorPath": path.join("undeployed-capture-catalog.json"),
        "sourceRoot": source,
        "captureOnly": true,
    });
    let supplied = [0x5A_u8; 32];
    let mut with_supplied = params.clone();
    let supplied_hex: String = supplied.iter().map(|byte| format!("{byte:02x}")).collect();
    with_supplied["__schedulerCaptureEnvironment"] = json!(supplied_hex);
    let measured = capture_environment_token(&state, &params);
    assert_ne!(
        measured, supplied,
        "the probe value must differ from the measurement"
    );

    state
        .backup_run_management(&with_supplied)
        .expect_err("an undeployed descriptor must fail the capture");
    let latched = state
        .store
        .as_ref()
        .unwrap()
        .capture_attempt()
        .unwrap()
        .expect("the management attempt must latch");
    assert_eq!(
        latched.attempt_environment,
        Some(measured),
        "the attempt must record the environment the run measured"
    );
    assert_ne!(
        latched.attempt_environment,
        Some(supplied),
        "a caller-supplied environment must never reach the attempt row"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// Deriving the environment walks the fleet. The scheduler evaluates the
/// gate against one derivation and the attempt must record THAT value, so a
/// tick pays for exactly one walk. Both derivations would return the same
/// bytes, so only a count can tell one walk from two.
#[tokio::test]
async fn a_scheduler_tick_derives_the_capture_environment_once() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, _descriptor) = backup_test_fixture();
    // A failing capture, because the witness is written for failures -- the
    // streak is what it qualifies -- and because a failure is the case the
    // whole ceiling is about.
    let params = json!({
        "descriptorPath": path.join("undeployed-capture-catalog.json"),
        "sourceRoot": source,
        "captureOnly": true,
    });
    let state = Arc::new(state);
    let derivations = || {
        state
            .capture_environment_derivations
            .load(std::sync::atomic::Ordering::Relaxed)
    };

    let before = derivations();
    let tick_params = params.clone();
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
        tick_params
    })
    .await;
    assert_eq!(
        derivations() - before,
        1,
        "one due capture must derive the environment once: the gate evaluation \
             and the attempt share a single walk"
    );

    let latched = state
        .store
        .as_ref()
        .unwrap()
        .capture_attempt()
        .unwrap()
        .expect("the tick must latch its attempt");
    // The count is only evidence if the tick reached the attempt: a tick
    // that skipped the capture would derive once for the gate and stop.
    assert_eq!(latched.caller, engram_store::CaptureCaller::Scheduler);
    assert_eq!(
        latched.consecutive_failures, 1,
        "the tick must have run the capture, not skipped it"
    );
    assert_eq!(
        latched.attempt_environment,
        Some(capture_environment_token(&state, &params)),
        "the row must carry the environment the gate was judged against"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn scheduler_persists_skips_after_discarding_the_capture_reply() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/export","class":"portable","mechanism":"owner-export","export_contract":{"op":"configs.export","version":1}}
            ]}"#,
        )
        .unwrap();
    let state = Arc::new(state);
    let scheduler_source = source.clone();
    let scheduler_descriptor = descriptor.clone();
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
        json!({
            "descriptorPath": scheduler_descriptor,
            "sourceRoot": scheduler_source,
            "captureOnly": true,
        })
    })
    .await;

    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .expect("the autonomous capture must stage a generation");
    let expected = vec![engram_store::GenerationCaptureSkip {
            repo_limit: None,
            entry_id: "configs/export".into(),
            cause: engram_store::GenerationCaptureSkipCause::UnimplementedMechanism,
            reason: "owner-export capture is unimplemented: nothing invokes the owning module's export op, so a declared owner-export entry is never captured".into(),
        }];
    assert_eq!(
        generation.capture_skips,
        Some(expected.clone()),
        "the scheduler discards backup.run's reply, so this assertion must read the generation row"
    );
    let status_state = Arc::clone(&state);
    let status = tokio::task::spawn_blocking(move || status_state.status(&json!({})))
        .await
        .unwrap();
    assert_eq!(status["lastGeneration"]["skippedEntries"], json!(1));
    assert_eq!(
        status["lastGeneration"]["skips"],
        json!([{
            "entryId": "configs/export",
            "cause": "unimplemented_mechanism",
            "reason": expected[0].reason,
        }])
    );
    drop(state);
    let (_, reopened) = ceremony_test_state_at(path.clone());
    assert_eq!(
        reopened
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .unwrap()
            .capture_skips,
        Some(expected),
        "the autonomous omission must remain readable after the capture and store close"
    );

    drop(reopened);
    let _ = std::fs::remove_dir_all(path);
}

/// A RUNNING capture must be distinguishable from a stalled one.
///
/// The latch writes on return, so during a capture and its upload -- the
/// longest interval there is -- it necessarily still holds the previous
/// attempt. On the day this mattered the row read `dedup_map_unreadable`
/// with a streak of 27 while a successful capture was uploading, and no
/// surface could separate the two. The phase is what separates them.
#[test]
fn a_running_capture_is_distinguishable_from_a_stalled_one() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let store = state.store.as_ref().expect("fixture store");

    // Put the latch in the exact state that misled: a halt, with a streak.
    store
        .record_capture_attempt_with_cost(
            Some("dedup_map_unreadable"),
            Some("slabs unresolvable"),
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("latch a halt");
    let stalled = store.capture_attempt().unwrap().expect("row");
    assert!(
        stalled.phase.is_none(),
        "CONTROL: with nothing running the phase must be absent, or every \
             later assertion here passes for the wrong reason"
    );

    // Now a run starts. The outcome fields still describe the PREVIOUS
    // attempt -- that is correct and is exactly what misleads without a phase.
    store
        .record_capture_phase("publishing")
        .expect("record a phase");
    let running = store.capture_attempt().unwrap().expect("row");
    assert_eq!(
        running.outcome_code.as_deref(),
        Some("dedup_map_unreadable"),
        "the outcome is deliberately unchanged: a phase write is not an attempt"
    );
    assert_eq!(
        running.phase.as_deref(),
        Some("publishing"),
        "THE DISCRIMINATOR: a stale refusal beside a live phase is a RUNNING \
             capture, not a continuing failure"
    );
    assert!(
        running.phase_at.is_some(),
        "a phase with no timestamp cannot answer 'since when', which is the \
             question that separates progress from a wedge"
    );
    assert_eq!(
        running.consecutive_failures, stalled.consecutive_failures,
        "a phase transition must not touch the streak: counting it as an \
             attempt would reset a real failure streak mid-run"
    );

    // The terminal write clears the phase. A finished run is in no phase,
    // and leaving the last one set reports a completed capture as
    // perpetually publishing.
    store
        .record_capture_attempt_with_cost(
            None,
            None,
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("latch a success");
    let done = store.capture_attempt().unwrap().expect("row");
    assert!(
        done.phase.is_none() && done.phase_at.is_none(),
        "the outcome write must clear the phase"
    );
    assert_eq!(done.consecutive_failures, 0, "success resets the streak");

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn capture_failure_after_guard_acquisition_is_latched() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, _) = backup_test_fixture();
    let store = state.store.as_ref().expect("fixture store");
    store
        .record_capture_attempt_with_cost(
            Some("nothing_to_capture"),
            Some("seeded failure"),
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("seed the failure streak");
    let before = store.capture_attempt().unwrap().expect("seeded latch row");
    let missing_descriptor = path.join("missing-capture-catalog.json");

    let failure = state
        .backup_run_management(&json!({
            "descriptorPath": missing_descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .expect_err("an unreadable descriptor must fail inside backup_run_inner");
    assert_eq!(failure.0, "capture_failed");

    let latched = store.capture_attempt().unwrap().expect("failure latch row");
    assert_eq!(latched.outcome_code.as_deref(), Some("capture_failed"));
    assert!(
        latched
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("reading descriptor")),
        "the latch must preserve the inner failure's diagnosis"
    );
    assert_eq!(
        latched.consecutive_failures,
        before.consecutive_failures + 1,
        "a capture failure after guard acquisition must advance the streak"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn successful_capture_clears_phase_and_resets_failure_streak() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let store = state.store.as_ref().expect("fixture store");
    store
        .record_capture_attempt_with_cost(
            Some("dedup_map_unreadable"),
            Some("slabs unresolvable"),
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("seed the failure streak");
    store
        .record_capture_phase("capturing")
        .expect("seed a live capture phase");

    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .expect("the fixture capture must succeed");

    let latched = store.capture_attempt().unwrap().expect("success latch row");
    assert!(
        latched.outcome_code.is_none(),
        "success records no error code"
    );
    assert!(latched.detail.is_none(), "success records no error detail");
    assert_eq!(latched.consecutive_failures, 0, "success resets the streak");
    assert!(
        latched.phase.is_none() && latched.phase_at.is_none(),
        "a terminal success must clear the running phase"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The latch keeps one row, so the only readable attribution is the one on
/// the row. Both entry points run for real here and the assertions read the
/// persisted row, never a reply: the scheduler throws its reply away, and an
/// operator staring at a streak has nothing but this row either.
#[tokio::test]
async fn scheduler_and_management_captures_are_attributed_to_different_callers() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let state = Arc::new(state);

    let scheduler_source = source.clone();
    let scheduler_descriptor = descriptor.clone();
    capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
        json!({
            "descriptorPath": scheduler_descriptor,
            "sourceRoot": scheduler_source,
            "captureOnly": true,
        })
    })
    .await;
    let after_scheduler = state
        .store
        .as_ref()
        .unwrap()
        .capture_attempt()
        .unwrap()
        .expect("the scheduler tick must latch its attempt");
    assert_eq!(
        after_scheduler.caller,
        engram_store::CaptureCaller::Scheduler,
        "a capture the loop started on its own cadence is the one the ceiling governs"
    );

    // New data so the second run is a fresh capture rather than a repeat of
    // the first one's outcome.
    std::fs::write(source.join("tree/second.bin"), vec![0x27; 64_000]).unwrap();
    let management_state = Arc::clone(&state);
    let management_params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    tokio::task::spawn_blocking(move || {
        management_state
            .backup_run_management(&management_params)
            .expect("the management capture must succeed")
    })
    .await
    .unwrap();
    let after_management = state
        .store
        .as_ref()
        .unwrap()
        .capture_attempt()
        .unwrap()
        .expect("the management run must latch its attempt");
    assert_eq!(
        after_management.caller,
        engram_store::CaptureCaller::Management,
        "a capture asked for through the management surface bypasses the ceiling, \
             and the row has to say so for a streak past the ceiling to be explainable"
    );
    assert_ne!(
        after_scheduler.caller, after_management.caller,
        "the two entry points must not collapse into one attribution"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn warm_capture_reuses_worker_auth_and_control_history_real_worker() {
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xf3; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    params.as_object_mut().unwrap().remove("accountJwt");
    let capture = || {
        state
            .backup_run(
                &params,
                engram_store::CaptureCaller::Scheduler,
                capture_environment_token(&state, &params),
            )
            .unwrap();
        assert_eq!(
            state.store.as_ref().unwrap().unpublished_count().unwrap(),
            0
        );
        proxy.take_requests()
    };
    let first = capture();
    let source = std::path::Path::new(params["sourceRoot"].as_str().unwrap());
    std::fs::write(source.join("tree/data.bin"), vec![0x6B_u8; 96_000]).unwrap();
    let warm = capture();
    let counts = |requests: &[engram_worker_harness::proxy::ProxiedRequest]| {
        let count = |method, suffix| {
            requests
                .iter()
                .filter(|r| r.method == method && r.path.ends_with(suffix))
                .count()
        };
        [
            count("POST", "/auth"),
            count("GET", "/chain?from=0"),
            count("GET", "/state"),
            count("POST", "/publish"),
            requests
                .iter()
                .filter(|r| r.method == "PUT" && r.path.starts_with("/o/"))
                .count(),
        ]
    };
    assert_eq!(
        counts(&warm),
        [2, 2, 3, 5, 3],
        "auth, history, state, publish, PUT"
    );
    assert_eq!(
        counts(&first),
        [1, 2, 2, 5, 3],
        "first capture should not mint for a missing base"
    );
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .generation_stats()
            .unwrap()
            .last_published,
        Some(2)
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn exhausted_upload_is_transient_does_not_halt_and_next_tick_retries() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xf2; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "PUT" && request.path.starts_with("/o/"))
            .then_some(ProxyFault::InternalError)
    })));
    params["workerUrl"] = json!(proxy.url());
    let environment = capture_environment_token(&state, &params);
    let store = state.store.as_ref().unwrap();
    // Two recorded capture failures leave the capture failure gate one
    // failure below its three-failure ceiling. This capture succeeds locally,
    // so a storage outage must not become the third failure that halts it.
    for _ in 0..2 {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("prior failure"),
                None,
                Some(environment),
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    let error = state
        .backup_run(&params, engram_store::CaptureCaller::Scheduler, environment)
        .expect_err("persistent storage errors must exhaust the upload budget");
    assert_eq!(error.0, engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE);
    let row = store.capture_attempt().unwrap().unwrap();
    assert_eq!(
        row.outcome_code.as_deref(),
        Some(engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE)
    );
    assert_eq!(
        row.consecutive_failures, 0,
        "transient uploads must not count toward capture HALT"
    );
    assert!(row.phase.is_none());
    assert_eq!(capture_outcome_class(&error.0), "transient");
    assert_eq!(capture_failure_gate_holds(&state, environment), Some(false));
    let generation = store.generation(None).unwrap().unwrap();
    let reservation = store
        .publication_reservation(generation.pub_id)
        .unwrap()
        .unwrap();
    let first = proxy.take_requests();
    let mut puts = std::collections::BTreeMap::<&str, usize>::new();
    for request in &first {
        if request.method == "PUT" && request.path.starts_with("/o/") {
            assert_eq!(request.fault, Some(ProxyFault::InternalError));
            *puts.entry(&request.path).or_default() += 1;
        }
    }
    assert!(!puts.is_empty());
    assert!(puts.values().all(|count| *count == 6), "{puts:?}");
    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(drain_staged_backlog(Arc::clone(&state), params.clone()));
    let retry = proxy.take_requests();
    assert!(
        retry
            .iter()
            .any(|r| r.method == "PUT" && puts.contains_key(r.path.as_str())),
        "the next tick must retry the same staged upload"
    );
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.unpublished_count().unwrap(), 1);
    assert_eq!(
        store.publication_reservation(generation.pub_id).unwrap(),
        Some(reservation)
    );
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        0
    );
    proxy.set_fault(None);
    runtime.block_on(drain_staged_backlog(Arc::clone(&state), params));
    assert_eq!(
        store.unpublished_count().unwrap(),
        0,
        "the original generation must resume and publish"
    );
    drop(proxy);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
