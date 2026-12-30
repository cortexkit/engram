//! One module whose data can't be read must not end everybody's backup.

use crate::test_support::*;
use crate::*;
use engram_core::staging::{entry_closure, StagedItem};
use std::path::Path;

fn tick(runtime: &tokio::runtime::Runtime, state: &Arc<EngramState>) {
    runtime.block_on(fleet_scheduler_tick(state));
}

fn newest(state: &EngramState) -> engram_store::GenerationRow {
    state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap()
}

fn journal(
    state: &EngramState,
    row: &engram_store::GenerationRow,
) -> engram_core::staging::Journal {
    run_journal(state, &json!({"generation": row.device_seq}))
}

fn object_ids(items: &[StagedItem]) -> std::collections::BTreeSet<[u8; 16]> {
    entry_closure(items)
        .map(|reference| reference.object_id)
        .collect()
}

#[test]
fn module_tree_that_vanishes_during_capture_keeps_its_last_copy() {
    use engram_core::staging::between_filetree_passes;

    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let params = json!({"captureOnly": true});
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    write_fleet_module(&data_home, "beta", "beta/tree", 0x22);
    let before = run_journal(&state, &state.backup_run_management(&params).unwrap());

    std::fs::write(data_home.join("alpha/tree/new.txt"), b"new data").unwrap();
    let root = data_home.join("beta/tree");
    std::fs::write(root.join("data.bin"), b"not fully captured").unwrap();
    let vanished = root.with_file_name("moved-tree");
    between_filetree_passes::set(move |entry| {
        if entry == "beta/tree" {
            std::fs::rename(&root, &vanished).unwrap();
        }
    });
    let result = state.backup_run_management(&params);
    between_filetree_passes::clear();

    let after = run_journal(&state, &result.unwrap());
    assert!(data_home.join("beta/moved-tree/data.bin").exists());
    assert!(after.entries["alpha/tree"]
        .iter()
        .any(|item| item.path == "new.txt"));
    assert_eq!(
        after.entries["beta/tree"].len(),
        1,
        "the earlier file still exists"
    );
    assert_eq!(
        object_ids(&after.entries["beta/tree"]),
        object_ids(&before.entries["beta/tree"])
    );
    assert!(newest(&state).capture_skips.unwrap().iter().any(|skip| {
        skip.entry_id == "beta/tree" && skip.reason.contains("last good copy carried unchanged")
    }));

    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

fn attempt(state: &EngramState) -> (Option<String>, u64) {
    let attempt = state
        .store
        .as_ref()
        .unwrap()
        .capture_attempt()
        .unwrap()
        .unwrap();
    (attempt.outcome_code, attempt.consecutive_failures)
}

/// A database copied with SQLite's backup API, with two pages overwritten.
pub(super) fn damage(database: &Path) {
    use std::io::{Seek, SeekFrom, Write};
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(database)
        .unwrap();
    file.seek(SeekFrom::Start(4096 * 3)).unwrap();
    file.write_all(&[0xff; 4096 * 2]).unwrap();
}

pub(super) fn write_whole_db_module(data_home: &Path, module: &str) {
    let dir = data_home.join(module);
    std::fs::create_dir_all(&dir).unwrap();
    let db = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);")
        .unwrap();
    for id in 0..200i64 {
        db.execute("INSERT INTO t VALUES (?1, ?2)", (id, vec![id as u8; 900]))
            .unwrap();
    }
    drop(db);
    std::fs::write(
        dir.join("engram-catalog.json"),
        format!(
            r#"{{"schema_version":1,"module_id":"{module}","entries":[{{"entry_id":"{module}/store","class":"portable","mechanism":"whole-db","path":"store.db","writer_interaction":"backup-api-live"}}]}}"#
        ),
    )
    .unwrap();
}

/// Back up two modules, break the second one, and let the scheduler run. The
/// first module's new data must be in the next backup, the second one's last
/// copy must stand in for it, and nobody may read it as a complete backup.
fn the_others_are_still_backed_up(
    broken: &str,
    write: impl FnOnce(&Path) -> Box<dyn FnOnce() -> Box<dyn std::any::Any>>,
) {
    let _kdf_slot = kdf();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    let break_it = write(&data_home);
    tick(&runtime, &state);
    let before = newest(&state);
    let good = journal(&state, &before);
    let entry = format!("{broken}/store");
    assert!(
        good.entries.contains_key(&entry),
        "{:?}",
        good.entries.keys()
    );

    let kept_broken = break_it();
    std::fs::write(data_home.join("alpha/tree/new.txt"), b"written later").unwrap();
    tick(&runtime, &state);

    let after = newest(&state);
    assert!(
        after.device_seq > before.device_seq,
        "{broken} stopped the backup of everything: {:?}",
        attempt(&state)
    );
    assert!(after.full_backup, "it counts for the nightly schedule");
    assert_eq!(attempt(&state), (None, 0), "it is no failure for the gate");
    let captured = journal(&state, &after);
    assert!(captured.entries["alpha/tree"]
        .iter()
        .any(|item| item.path == "new.txt"));
    assert_eq!(
        object_ids(&captured.entries[&entry]),
        object_ids(&good.entries[&entry]),
        "the last good copy stands in, piece by piece"
    );
    assert!(entry_closure(&captured.entries[&entry]).all(|piece| !piece.staged_locally));

    let skip = after
        .capture_skips
        .as_ref()
        .unwrap()
        .iter()
        .find(|skip| skip.entry_id == entry)
        .expect("the ledger names the entry");
    assert_eq!(skip.cause.as_str(), "portable_source_unreadable");
    assert!(
        skip.reason.contains(&format!(
            "carried unchanged from generation {}",
            before.device_seq
        )),
        "{}",
        skip.reason
    );
    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded, "{detail}");
    assert!(
        detail.contains(&format!(
            "Left out of the backup: the data of {broken} couldn't be read; its last copy is kept"
        )),
        "{detail}"
    );
    let status = state.status(&json!({}));
    for sources in [
        &metrics["unreadablePortableSources"],
        &status["unreadablePortableSources"],
    ] {
        assert_eq!(sources[0]["entryId"], json!(entry));
        assert_eq!(sources[0]["everCaptured"], json!(true));
    }

    drop(kept_broken);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// A database whose log is gone although it wasn't closed: SQLite removes both
/// files or none.
pub(super) fn lose_the_log(database: &Path) {
    assert!(
        !database.with_file_name("store.db-wal").exists(),
        "SQLite removes the log when the module closes its database"
    );
    std::fs::write(database.with_file_name("store.db-shm"), b"").unwrap();
}

#[test]
fn a_database_without_its_log_does_not_stop_the_others() {
    the_others_are_still_backed_up("spending", |data_home| {
        let database = data_home.join("spending/store.db");
        let connection = write_fleet_sparse_page_db_module(data_home, "spending", 20, 20);
        Box::new(move || {
            drop(connection);
            lose_the_log(&database);
            Box::new(())
        })
    });
}

/// What was read may be half old and half new, so none of it is used.
#[test]
fn a_module_that_starts_during_the_backup_does_not_stop_the_others() {
    the_others_are_still_backed_up("spending", |data_home| {
        let database = data_home.join("spending/store.db");
        drop(write_fleet_sparse_page_db_module(
            data_home, "spending", 20, 20,
        ));
        Box::new(move || {
            let module = Arc::new(std::sync::Mutex::new(None));
            let (started, path) = (Arc::clone(&module), database.clone());
            engram_core::capture_db::while_reading::once(&database, move || {
                let connection = rusqlite::Connection::open(path).unwrap();
                connection
                    .execute("INSERT INTO t VALUES (100, X'01')", [])
                    .unwrap();
                *started.lock().unwrap() = Some(connection);
            });
            Box::new(module)
        })
    });
}

/// Somebody who switches a module off expects its data to be safe, and that
/// nothing complains for as long as it is off.
#[test]
fn a_switched_off_module_is_backed_up_without_a_word() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xe2; 16]) else {
        return;
    };
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    write_whole_db_module(&data_home, "approvals");
    let pages = write_fleet_sparse_page_db_module(&data_home, "spending", 20, 20);
    let whole = rusqlite::Connection::open(data_home.join("approvals/store.db")).unwrap();
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    for connection in [pages, whole] {
        connection
            .execute("INSERT INTO t VALUES (1000, 'the last write')", [])
            .unwrap();
    }

    let run = state.backup_run_management(&params).unwrap();
    assert_eq!(run["published"], true);
    assert_eq!(run["skipped"], json!([]));
    state.refresh_health_cache();
    let (_, detail, _) = state.health_report();
    assert!(!detail.contains("Left out"), "{detail}");
    for module in ["approvals", "spending"] {
        let mut files: Vec<_> = std::fs::read_dir(data_home.join(module))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort();
        assert_eq!(files, ["engram-catalog.json", "store.db"]);

        let mut restore = params.clone();
        restore["generation"] = run["generation"].clone();
        restore["paths"] = json!([format!("{module}/store")]);
        let target = data_home.join(format!("restored-{module}"));
        restore["targetRoot"] = json!(target);
        state.restore_run(&restore).unwrap();
        let database = target.join(format!("{module}_store/store.db"));
        let last: String = rusqlite::Connection::open(&database)
            .unwrap()
            .query_row("SELECT v FROM t WHERE id = 1000", [], |row| row.get(0))
            .unwrap();
        assert_eq!(last, "the last write", "{module}");
    }
    drop(worker);
}

#[test]
fn a_damaged_database_does_not_stop_the_others() {
    the_others_are_still_backed_up("approvals", |data_home| {
        write_whole_db_module(data_home, "approvals");
        let database = data_home.join("approvals/store.db");
        Box::new(move || {
            damage(&database);
            Box::new(())
        })
    });
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_of_a_module_does_not_stop_the_others() {
    the_others_are_still_backed_up("notes", |data_home| {
        write_fleet_module_entries(data_home, "notes", &[("notes/store", "tree", 0x22)]);
        let file = data_home.join("notes/tree/data.bin");
        Box::new(move || Box::new(UnreadablePathGuard::new(&file)))
    });
}

#[test]
fn a_module_that_was_never_backed_up_is_named_as_such() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    drop(write_fleet_sparse_page_db_module(
        &data_home, "spending", 20, 20,
    ));
    lose_the_log(&data_home.join("spending/store.db"));
    let run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("alpha is backed up");
    assert_eq!(
        run_journal(&state, &run).entries.keys().collect::<Vec<_>>(),
        ["alpha/tree"]
    );
    let status = state.status(&json!({}));
    let source = &status["unreadablePortableSources"][0];
    assert_eq!(source["entryId"], json!("spending/store"));
    assert_eq!(source["everCaptured"], json!(false));
    let (health, detail, _) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded, "{detail}");
    assert!(
        detail.contains("the data of spending couldn't be read and has never been backed up yet"),
        "{detail}"
    );

    // Once the module opened it again, it is backed up and the sentence goes away.
    let connection = rusqlite::Connection::open(data_home.join("spending/store.db")).unwrap();
    connection
        .execute("INSERT INTO t VALUES (100, X'01')", [])
        .unwrap();
    let run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert!(run_journal(&state, &run)
        .entries
        .contains_key("spending/store"));
    assert_eq!(
        state.status(&json!({}))["unreadablePortableSources"],
        json!([])
    );
    drop(connection);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// The person's own settings folder may hold a file of another account. The
/// rest of the folder is still worth a backup.
#[cfg(unix)]
#[test]
fn one_unreadable_settings_file_costs_only_that_file() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    let settings = config::config_home().unwrap().join("cortexkit");
    std::fs::create_dir_all(settings.join("locked")).unwrap();
    std::fs::write(settings.join("alpha.jsonc"), b"{}").unwrap();
    std::fs::write(settings.join("secret.jsonc"), b"{}").unwrap();
    std::fs::write(settings.join("locked/inner.jsonc"), b"{}").unwrap();
    let file = UnreadablePathGuard::new(&settings.join("secret.jsonc"));
    let folder = UnreadablePathGuard::new(&settings.join("locked"));

    let run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("an unreadable settings file must not stop the backup");
    let captured = run_journal(&state, &run);
    assert!(captured.entries.contains_key("alpha/tree"));
    assert_eq!(
        captured.entries["engram/settings"]
            .iter()
            .map(|item| item.path.as_str())
            .collect::<Vec<_>>(),
        ["alpha.jsonc"]
    );
    let skip = run["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["cause"] == "file_unreadable")
        .expect("the reply names the files");
    assert_eq!(skip["entry"], "engram/settings");
    let reason = skip["reason"].as_str().unwrap();
    assert!(
        reason.contains("'locked'") && reason.contains("'secret.jsonc'"),
        "{reason}"
    );
    let (_, detail, metrics) = state.health_report();
    assert!(detail.contains("'secret.jsonc'"), "{detail}");
    assert_eq!(
        metrics["unreadableFiles"][0]["entryId"],
        json!("engram/settings")
    );

    drop((file, folder));
    std::fs::remove_dir_all(settings).unwrap();
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// The line between the two kinds of fault: what stops engram from writing its
/// own copy still fails the run, whatever the modules' data looks like.
#[test]
fn a_fault_on_our_side_still_fails_the_backup() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    drop(write_fleet_sparse_page_db_module(
        &data_home, "spending", 20, 20,
    ));
    lose_the_log(&data_home.join("spending/store.db"));
    let staging = data_home.join("engram/staging");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::write(&staging, b"").unwrap();
    let error = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap_err();
    assert_eq!(error.0, "capture_failed", "{error:?}");
    assert!(error.1.contains("creating staging directory"), "{error:?}");
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// If the earlier copy can't be looked up, a new backup would be the first one
/// without this module, and the person would restore from it one day.
#[test]
fn an_unreadable_earlier_backup_ends_the_run_instead_of_dropping_the_module() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    write_whole_db_module(&data_home, "approvals");
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let before = newest(&state);
    let database = data_home.join("approvals/store.db");
    damage(&database);
    let staged = data_home
        .join("engram/staging")
        .join(hex16(&before.pub_id))
        .join("journal.bin");
    assert!(staged.exists());
    std::fs::write(&staged, b"not a journal").unwrap();

    let error = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap_err();
    assert_eq!(error.0, "carry_forward_unavailable", "{error:?}");
    assert_eq!(newest(&state).device_seq, before.device_seq);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// A run that names one module asked for exactly that one, so there is nothing
/// to set aside.
#[test]
fn a_run_for_one_module_still_refuses_its_unreadable_data() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    drop(write_fleet_sparse_page_db_module(
        &data_home, "spending", 20, 20,
    ));
    lose_the_log(&data_home.join("spending/store.db"));
    let error = state
        .backup_run_management(&json!({
            "descriptorPath": data_home.join("spending/engram-catalog.json"),
            "sourceRoot": data_home.join("spending"),
            "captureOnly": true,
        }))
        .unwrap_err();
    assert_eq!(error.0, "capture_failed", "{error:?}");
    assert!(error.1.contains("spending"), "{error:?}");
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// The overview is what the desktop app shows first.
#[test]
fn the_overview_says_what_an_uploaded_backup_lacks() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xe1; 16]) else {
        return;
    };
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    let connection = write_fleet_sparse_page_db_module(&data_home, "spending", 20, 20);
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    drop(connection);
    lose_the_log(&data_home.join("spending/store.db"));
    std::fs::write(data_home.join("alpha/tree/new.txt"), b"written later").unwrap();
    let run = state
        .backup_run_management(&params)
        .expect("the unreadable module must not stop the upload");
    assert_eq!(run["published"], true);
    *state.capture_failure_gate.write().unwrap() = CaptureFailureGateEvaluation::evaluated(false);
    state.refresh_health_cache();
    let overview = state.backup_overview(&json!({})).unwrap();
    assert_eq!(overview["state"], "failing", "{overview}");
    assert!(
        overview["sentence"]
            .as_str()
            .unwrap()
            .contains("the data of spending couldn't be read; its last copy is kept"),
        "{overview}"
    );

    // The carried copy is a real one: the newest backup restores it.
    let mut restore = params.clone();
    restore["generation"] = run["generation"].clone();
    restore["paths"] = json!(["spending/store"]);
    restore["targetRoot"] = json!(data_home.join("restored"));
    state.restore_run(&restore).unwrap();
    drop(worker);
}
