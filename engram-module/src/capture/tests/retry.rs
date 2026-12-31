//! Backups come back by themselves after a fault that nothing on the computer
//! shows, and a full disk is told apart from a failure.

use crate::test_support::*;
use crate::*;
use std::path::Path;

const GIB: u64 = 1024 * 1024 * 1024;

fn tick(runtime: &tokio::runtime::Runtime, state: &Arc<EngramState>, params: serde_json::Value) {
    runtime.block_on(capture_scheduler_tick(
        Arc::clone(state),
        &due_capture_inputs(),
        move |_| params,
    ));
}

fn backups(state: &EngramState) -> u64 {
    state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .map_or(0, |row| row.device_seq)
}

fn attempt(state: &EngramState) -> engram_store::CaptureAttemptRow {
    state
        .store
        .as_ref()
        .unwrap()
        .capture_attempt()
        .unwrap()
        .unwrap()
}

fn move_last_attempt_back(data_home: &Path, seconds: u64) {
    rusqlite::Connection::open(data_home.join("engram/store.db"))
        .unwrap()
        .execute(
            "UPDATE capture_attempt_latch SET attempted_at = unixepoch() - ?1",
            [seconds as i64],
        )
        .unwrap();
}

fn history(state: &EngramState) -> Vec<serde_json::Value> {
    state.backup_history(&json!({})).unwrap()["items"]
        .as_array()
        .unwrap()
        .clone()
}

/// Nothing the gate compares shows that a disk has room again or that a
/// permission was repaired, so only another try can find out.
#[test]
fn a_halted_backup_is_tried_again_once_a_day() {
    const HOUR: u64 = 60 * 60;
    let _kdf_slot = kdf();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    let staging = data_home.join("engram/staging");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::write(&staging, b"").unwrap();
    let params = json!({"captureOnly": true});
    for _ in 0..5 {
        tick(&runtime, &state, params.clone());
    }
    assert_eq!(attempt(&state).consecutive_failures, 3, "halted");

    // The try after a day fails as well, and backups are halted again.
    move_last_attempt_back(&data_home, 25 * HOUR);
    for _ in 0..3 {
        tick(&runtime, &state, params.clone());
    }
    assert_eq!(attempt(&state).consecutive_failures, 4, "one try a day");

    std::fs::remove_file(&staging).unwrap();
    move_last_attempt_back(&data_home, 23 * HOUR);
    tick(&runtime, &state, params.clone());
    assert_eq!(backups(&state), 0, "not before a day has passed");
    move_last_attempt_back(&data_home, 25 * HOUR);
    tick(&runtime, &state, params);
    assert_eq!(backups(&state), 1, "the fault is gone, so the try works");
    assert_eq!(attempt(&state).consecutive_failures, 0);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn a_full_disk_is_named_and_the_backup_starts_once_there_is_room() {
    const SENTENCE: &str =
        "Not enough free disk space for the next backup: it needs about 1.1 GB, \
         and 0.3 GB is free.";
    let _kdf_slot = kdf();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    let full = json!({"captureOnly": true, "testFreeDiskBytes": 300_000_000u64});
    for _ in 0..4 {
        tick(&runtime, &state, full.clone());
    }
    let refused = attempt(&state);
    assert_eq!(
        refused.outcome_code.as_deref(),
        Some("not_enough_disk_space")
    );
    assert_eq!(refused.consecutive_failures, 0, "it is no failure");
    assert_eq!(
        std::fs::read_dir(data_home.join("engram/staging")).map_or(0, |dir| dir.count()),
        0,
        "nothing was written"
    );
    let (health, detail, _) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded, "{detail}");
    assert!(detail.contains(SENTENCE.trim_end_matches('.')), "{detail}");
    let rows = history(&state);
    assert_eq!(rows.len(), 1, "four looks are one row: {rows:?}");
    assert_eq!(rows[0]["outcome"], "skipped");
    assert_eq!(rows[0]["code"], "not_enough_disk_space");

    // Somebody who asks for a backup gets the numbers.
    assert_eq!(
        state.backup_run_management(&full).unwrap_err(),
        ("not_enough_disk_space".into(), SENTENCE.into())
    );
    assert_eq!(history(&state)[0]["reason"], SENTENCE);

    tick(&runtime, &state, json!({"captureOnly": true}));
    assert_eq!(backups(&state), 1);
    let (_, detail, _) = state.health_report();
    assert!(!detail.contains("disk space"), "{detail}");
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// A first backup needs room for everything; the ones after it only for what
/// changed, however large the first one was.
#[test]
fn the_size_of_the_first_backup_does_not_hold_back_the_second() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    std::fs::write(data_home.join("alpha/tree/large"), vec![0x5a; 3_000_000]).unwrap();
    let with_room = |free: u64| {
        state.backup_run_management(&json!({"captureOnly": true, "testFreeDiskBytes": free}))
    };
    assert_eq!(
        with_room(GIB + 2_900_000).unwrap_err().0,
        "not_enough_disk_space"
    );
    with_room(GIB + 3_100_000).unwrap();
    with_room(GIB).unwrap();
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn the_first_page_database_backup_needs_room_for_the_spool_and_slabs() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    drop(write_fleet_sparse_page_db_module(
        &data_home, "spending", 60, 60,
    ));
    let database_bytes = std::fs::metadata(data_home.join("spending/store.db"))
        .unwrap()
        .len();
    assert!(database_bytes > 0);
    let with_room = |free: u64| {
        state.backup_run_management(&json!({"captureOnly": true, "testFreeDiskBytes": free}))
    };
    assert_eq!(
        with_room(GIB + database_bytes + database_bytes / 2)
            .expect_err("one and a half copies do not leave room for staging")
            .0,
        "not_enough_disk_space"
    );
    assert_eq!(backups(&state), 0);
    with_room(GIB + 2 * database_bytes).unwrap();

    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}
