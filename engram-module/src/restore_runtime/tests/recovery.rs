use crate::restore_runtime::RESTORE_AFTER_ENTRY_COMMIT;
use crate::test_support::*;
use crate::*;

#[test]
fn boot_reclaims_sibling_scratch_after_process_dies_during_first_write() {
    const CHILD_FIXTURE: &str = "ENGRAM_TEST_INTERRUPTED_PREPARATION_FIXTURE";
    const EXIT_WHILE_WRITING: i32 = 85;
    if let Some(marker) = std::env::var_os(CHILD_FIXTURE) {
        let _kdf_slot = kdf();
        let (home, state, generation, root, live) = restore_safety_fixture(false);
        std::fs::write(marker, serde_json::to_vec(&(&home, &root, &live)).unwrap()).unwrap();
        std::fs::write(live.join("data.bin"), b"original").unwrap();
        engram_core::restore::preparation_test_support::after_next_write(|| {
            // End the process before the restore can clean up its scratch directory.
            std::process::exit(EXIT_WHILE_WRITING);
        });
        let result = state.restore_run(&json!({
            "generation": generation, "targetRoot": root,
            "overwrite": true,
        }));
        panic!("the first preparation write did not interrupt the restore: {result:?}");
    }

    let marker = short_test_dir("restore-crash");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "restore_runtime::tests::recovery::boot_reclaims_sibling_scratch_after_process_dies_during_first_write"])
        .env(CHILD_FIXTURE, &marker)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(EXIT_WHILE_WRITING),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let (home, root, live): (PathBuf, PathBuf, PathBuf) =
        serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    std::fs::remove_file(marker).unwrap();
    let scratch = journal_failure_scratch(&root);
    let partial = scratch.join("tmp/configs_tree/data.bin");
    assert!(std::fs::metadata(partial).unwrap().len() > 0);

    let _kdf_slot = kdf();
    let (_, state) = ceremony_test_state_at(home.clone());
    boot_recovery(&state).unwrap();
    assert!(
        !scratch.exists(),
        "interrupted first entry left its scratch behind"
    );
    assert_eq!(std::fs::read(live.join("data.bin")).unwrap(), b"original");
    let store = state.store.as_ref().unwrap();
    let runs = store.restore_run_summaries().unwrap();
    assert_eq!(runs.len(), 1);
    let (rows, _) = store.restore_rows_shared(runs[0].restore_id).unwrap();
    assert_eq!(rows[0].state, "rolled_back");
    assert!(
        rows[0].detail_blob.is_none(),
        "partial data must not acquire verification evidence"
    );
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn late_log_rollback_preserves_database_writes_and_parked_original() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("checkout");
    repos::tests::init_repo(&root, "data.db\n");
    let live = root.join("data.db");
    let log = root.join("data.db-wal");
    std::fs::write(&live, b"backup").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    std::fs::write(&live, b"original").unwrap();
    let entry = repos::file_entry_id(&root, "data.db");
    let (database, late_log) = (live.clone(), log.clone());
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_, _| {
            assert_eq!(std::fs::read(&database).unwrap(), b"backup");
            std::fs::write(&database, b"new database writes").unwrap();
            std::fs::write(&late_log, b"new log").unwrap();
            Ok(())
        }));
    });
    let request =
        json!({"generation": captured["generation"], "paths": [entry], "overwrite": true});
    let result = state.restore_run(&request);
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());

    assert_eq!(std::fs::read(&live).unwrap(), b"new database writes");
    assert_eq!(std::fs::read(&log).unwrap(), b"new log");
    let (code, detail) = result.unwrap_err();
    assert_eq!(code, "restore_failed", "{detail}");
    assert!(detail.contains("AmbiguousRollback"), "{detail}");
    let scratch = journal_failure_scratch(&root);
    let key = engram_core::restore::restore_entry_key(&entry).unwrap();
    let parked = scratch.join("undo").join(key);
    assert_eq!(std::fs::read(&parked).unwrap(), b"original");

    drop(state);
    let (_, state) = ceremony_test_state_at(home.join("engram"));
    boot_recovery(&state).unwrap();
    let refusal = state.check_restore_recovery_paths([&live]).unwrap_err();
    assert_eq!(refusal.0, "restore_recovery_pending", "{refusal:?}");
    assert_eq!(std::fs::read(&live).unwrap(), b"new database writes");
    assert_eq!(std::fs::read(&parked).unwrap(), b"original");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn boot_accepts_a_manually_restored_empty_original_directory() {
    let _kdf_slot = kdf();
    let (home, state, generation, root, live) = restore_safety_fixture(false);
    std::fs::remove_file(live.join("data.bin")).unwrap();
    let request = json!({"generation": generation, "targetRoot": root, "overwrite": true});
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_, _| {
            std::panic::panic_any("interrupted after swap")
        }));
    });
    let stopped =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| state.restore_run(&request)));
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
    assert_eq!(
        stopped.unwrap_err().downcast_ref::<&str>(),
        Some(&"interrupted after swap")
    );
    drop(state);

    let (_, state) = ceremony_test_state_at(home.clone());
    boot_recovery(&state).unwrap();
    let refusal = state.restore_run(&request).unwrap_err();
    assert_eq!(refusal.0, "restore_recovery_pending", "{refusal:?}");
    drop(state);

    let scratch = journal_failure_scratch(&root);
    let undo = scratch.join("undo/configs_tree");
    let saved_original = root.join("saved-original");
    std::fs::rename(&live, root.join("saved-replacement")).unwrap();
    std::fs::rename(undo, &saved_original).unwrap();
    std::fs::remove_dir_all(scratch).unwrap();

    let (_, state) = ceremony_test_state_at(home.clone());
    boot_recovery(&state).unwrap();
    let refusal = state.restore_run(&request).unwrap_err();
    assert_eq!(refusal.0, "restore_recovery_pending", "{refusal:?}");
    drop(state);

    std::fs::rename(saved_original, &live).unwrap();
    let (_, state) = ceremony_test_state_at(home.clone());
    boot_recovery(&state).unwrap();
    assert_eq!(live.read_dir().unwrap().count(), 0);
    assert_eq!(
        latest_restore_state(&rusqlite::Connection::open(home.join("store.db")).unwrap()),
        "rolled_back"
    );
    state.restore_run(&request).unwrap();
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn live_entry_id_shapes_complete_an_ordinary_multi_entry_restore() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let entries = [
        ("broca", "broca/session-wals", 0x11),
        ("broca", "broca/run-index", 0x22),
        ("magic-context", "magic-context/context-db", 0x33),
        ("magic-context", "magic-context/module-store", 0x44),
    ];
    for module_id in ["broca", "magic-context"] {
        let declarations = entries
            .iter()
            .filter(|(owner, _, _)| *owner == module_id)
            .map(|(_, entry_id, byte)| (*entry_id, entry_id.split_once('/').unwrap().1, *byte))
            .collect::<Vec<_>>();
        write_fleet_module_entries(&data_home, module_id, &declarations);
    }
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap();
    // This test is about entry ID shapes, not path length: a short target
    // root keeps the longest derived scratch path well under Windows'
    // MAX_PATH. `windows_restore_under_a_path_longer_than_max_path_succeeds`
    // owns the long-path case.
    let target_root = short_test_dir("ids");
    let result = state
        .restore_run(&json!({
            "generation": generation.device_seq,
            "targetRoot": target_root,
            "captureOnly": true,
        }))
        .unwrap();

    let mut restored = result["restored"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect::<Vec<_>>();
    restored.sort_unstable();
    let mut expected = entries.map(|(_, entry_id, _)| entry_id).to_vec();
    expected.sort_unstable();
    assert_eq!(restored, expected);
    for (_, entry_id, byte) in entries {
        let key = engram_core::restore::restore_entry_key(entry_id).unwrap();
        assert_eq!(
            std::fs::read(target_root.join(key).join("data.bin")).unwrap(),
            vec![byte; 96_000],
            "entry {entry_id} must restore through its derived key"
        );
    }

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
    let _ = std::fs::remove_dir_all(target_root);
}

/// Each entry is installed against its own part of the plan. With another
/// entry's part, its replaced and deleted files would look like files that
/// appeared after the user agreed, and the restore would refuse or keep them.
#[test]
fn overwriting_several_entries_checks_each_against_its_own_plan() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let entries = [("many/a", 0x11), ("many/b", 0x22), ("many/c", 0x33)];
    let declarations =
        entries.map(|(entry_id, byte)| (entry_id, entry_id.split_once('/').unwrap().1, byte));
    write_fleet_module_entries(&data_home, "many", &declarations);
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap();
    let target_root = short_test_dir("own-plan");
    let live = |entry_id: &str| {
        target_root.join(engram_core::restore::restore_entry_key(entry_id).unwrap())
    };
    // Entries with one, two and three changes, so that a shifted part of the
    // plan can't fit another entry.
    for (extra, (entry_id, _)) in entries.iter().enumerate() {
        std::fs::create_dir_all(live(entry_id)).unwrap();
        std::fs::write(live(entry_id).join("data.bin"), entry_id.as_bytes()).unwrap();
        for n in 0..extra {
            std::fs::write(live(entry_id).join(format!("extra{n}")), b"live only").unwrap();
        }
    }

    let result = state
        .restore_run(&json!({
            "generation": generation.device_seq,
            "targetRoot": target_root,
            "overwrite": true,
            "keepBackup": false,
            "captureOnly": true,
        }))
        .unwrap();

    assert_eq!(result["retainedUnconsentedData"], json!([]));
    for (entry_id, byte) in entries {
        assert_single_file(&live(entry_id), "data.bin", &vec![byte; 96_000]);
    }
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
    let _ = std::fs::remove_dir_all(target_root);
}

// Windows-only: MAX_PATH applies to Win32 calls made without the \\?\
// prefix; Unix path limits are far beyond this depth.
#[cfg(windows)]
#[test]
fn windows_restore_under_a_path_longer_than_max_path_succeeds() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "deep", "deep/entry", 0x5d);
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap()
        .device_seq;
    let mut target_root = data_home.join("long-target");
    while target_root.as_os_str().len() < 240 {
        target_root.push("abcdefghijklmnopqrstuvwxyz0123456789");
    }
    std::fs::create_dir_all(&target_root).unwrap();
    let installed = target_root.join("deep_entry").join("data.bin");
    assert!(installed.as_os_str().len() > 260);

    state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "captureOnly": true,
        }))
        .expect("a restore under a long path must succeed");
    assert_eq!(std::fs::read(&installed).unwrap(), vec![0x5d; 96_000]);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[tokio::test]
async fn target_in_use_route_error_names_the_target_in_detail_path() {
    let (writer, mut outgoing) = mpsc::channel::<Frame>(2);
    let path = std::path::Path::new("restore-target").join("configs_tree");
    let (code, message) = target_in_use_refusal(
        &path,
        "Entries already committed by this restore stay committed: a/one.",
    );
    send_route_error(&writer, PROTOCOL_VERSION, 7, 3, 90, &code, &message)
        .await
        .unwrap();
    let frame = outgoing.recv().await.unwrap();
    let error: serde_json::Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error["code"], "target_in_use");
    assert_eq!(error["detail"]["path"], path.display().to_string());
    let text = error["message"].as_str().unwrap();
    assert!(
        text.contains(&path.display().to_string()) && text.contains("a/one"),
        "{text}"
    );
}

#[test]
fn restore_run_maps_target_in_use_and_lists_entries_already_committed() {
    let path = std::path::Path::new("restore-target").join("b_two");
    let (code, message) = restore_install_refusal(
        "b/two",
        engram_core::restore::RestoreError::TargetInUse {
            path: path.clone(),
            source: std::io::Error::other("held open"),
        },
        &["a/one".to_string()],
    );
    assert_eq!(code, "target_in_use");
    let body: serde_json::Value = serde_json::from_str(&message).unwrap();
    assert_eq!(body["path"], path.display().to_string());
    let text = body["message"].as_str().unwrap();
    assert!(text.contains("a/one") && text.contains("b/two"), "{text}");
    let (code, message) = restore_install_refusal(
        "b/two",
        engram_core::restore::RestoreError::TargetInUse {
            path,
            source: std::io::Error::other("held open"),
        },
        &[],
    );
    assert_eq!(code, "target_in_use");
    assert!(message.contains("No entry of this restore was committed"));
    let (code, _) = restore_install_refusal(
        "b/two",
        engram_core::restore::RestoreError::ValidationFailed("other".into()),
        &[],
    );
    assert_eq!(code, "restore_failed");
}

/// A person who only reads that an entry was refused would think that nothing changed.
#[test]
fn every_refusal_of_an_install_names_the_entries_that_are_already_in_place() {
    use engram_core::restore::RestoreError;
    let io = || std::io::Error::other("no disk");
    let path = std::path::PathBuf::from("restore-target");
    let errors = || {
        [
            RestoreError::TargetInUse {
                path: path.clone(),
                source: io(),
            },
            RestoreError::UnsupportedReparsePoint {
                path: path.clone(),
                tag: 1,
            },
            RestoreError::PreparedContentChanged {
                entry_id: "b/two".into(),
                path: path.clone(),
            },
            RestoreError::PreparedExpectationMissing {
                entry_id: "b/two".into(),
            },
            RestoreError::JournalWrite(io()),
            RestoreError::PostSwapJournalFailure {
                write: Box::new(RestoreError::JournalWrite(io())),
                rollback: Box::new(RestoreError::Io(io())),
            },
            RestoreError::PlanChanged {
                entry_id: "b/two".into(),
                consequences: Vec::new(),
            },
            RestoreError::ValidationFailed("other".into()),
        ]
    };
    for error in errors() {
        let (_, message) = restore_install_refusal("b/two", error, &["a/one".to_string()]);
        assert!(
            message.contains("already committed by this restore stay committed: a/one"),
            "{message}"
        );
        assert!(!message.contains("before installation"), "{message}");
    }
    for error in errors() {
        let (_, message) = restore_install_refusal("b/two", error, &[]);
        assert!(!message.contains("already committed"), "{message}");
    }
}

// Windows-only: a handle opened without FILE_SHARE_DELETE blocks renaming
// its directory only on Windows; other platforms have no sharing modes.
#[cfg(windows)]
#[test]
fn windows_held_target_refuses_target_in_use_after_earlier_entries_commit() {
    use cortexkit_lease::test_support::read_acl;
    use std::os::windows::fs::OpenOptionsExt;
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let entries = [
        ("a", "a/one", 0x11u8),
        ("b", "b/two", 0x22),
        ("c", "c/three", 0x33),
    ];
    for (module_id, entry_id, byte) in entries {
        write_fleet_module(&data_home, module_id, entry_id, byte);
    }
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap()
        .device_seq;
    let target_root = data_home.join("restore-target");
    let key = |entry_id: &str| engram_core::restore::restore_entry_key(entry_id).unwrap();
    let target = |entry_id: &str| target_root.join(key(entry_id));
    for (_, entry_id, _) in entries {
        std::fs::create_dir_all(target(entry_id)).unwrap();
        std::fs::write(
            target(entry_id).join("data.bin"),
            format!("live {entry_id}"),
        )
        .unwrap();
        // An original readable by Users must keep exactly that DACL
        // when it is retained as the pre-restore copy.
        private_windows::windowstests::grant_users_read(&target(entry_id).join("data.bin"));
    }
    let original_acls =
        entries.map(|(_, entry_id, _)| read_acl(&target(entry_id).join("data.bin")));

    // Hold the second entry's file open without FILE_SHARE_DELETE once
    // the first entry has committed.
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
    let held = std::rc::Rc::new(std::cell::RefCell::new(None::<std::fs::File>));
    let (hook_seen, hook_held) = (seen.clone(), held.clone());
    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |entry_id: &str, live: &Path| {
            hook_seen.borrow_mut().push(entry_id.to_string());
            if hook_seen.borrow().len() == 2 {
                *hook_held.borrow_mut() = Some(
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(0x1 | 0x2)
                        .open(live.join("data.bin"))
                        .unwrap(),
                );
            }
        }));
    });
    let error = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "overwrite": true,
            "captureOnly": true,
        }))
        .expect_err("a held entry target must refuse the install");
    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| *hook.borrow_mut() = None);
    let order = seen.borrow().clone();
    assert_eq!(order.len(), 2, "the third entry never starts: {order:?}");
    let (first, second) = (order[0].as_str(), order[1].as_str());
    let third = entries
        .iter()
        .map(|(_, entry_id, _)| *entry_id)
        .find(|entry_id| !order.iter().any(|seen| seen == entry_id))
        .unwrap();

    assert_eq!(error.0, "target_in_use", "{}", error.1);
    let body: serde_json::Value = serde_json::from_str(&error.1).unwrap();
    assert_eq!(body["path"], target(second).display().to_string());
    assert!(
        body["message"].as_str().unwrap().contains(first),
        "the committed entry is listed: {body}"
    );
    let snapshot = |entry_id: &str| {
        entries
            .iter()
            .find(|(_, id, _)| *id == entry_id)
            .map(|(_, _, byte)| vec![*byte; 96_000])
            .unwrap()
    };
    assert_eq!(
        std::fs::read(target(first).join("data.bin")).unwrap(),
        snapshot(first),
        "the earlier entry stays committed"
    );
    for entry_id in [second, third] {
        assert_eq!(
            std::fs::read(target(entry_id).join("data.bin")).unwrap(),
            format!("live {entry_id}").into_bytes(),
            "{entry_id} is unchanged"
        );
    }
    let leftovers = std::fs::read_dir(&target_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            [second, third]
                .iter()
                .any(|entry_id| name.starts_with(&format!(".{}.engram-restore-", key(entry_id))))
        })
        .collect::<Vec<_>>();
    assert!(
        leftovers.is_empty(),
        "prepared temp trees must be removed before the reply: {leftovers:?}"
    );

    // The committed entry's retained original keeps its own DACL, and
    // startup repair does not rewrite it.
    let data_dir = state.keystore.as_ref().unwrap().data_dir();
    let store_backups = std::fs::read_dir(data_dir.join("restore-backups"))
        .into_iter()
        .flatten()
        .map(|run| run.unwrap().path());
    // A copy on another volume stays in the target-local scratch fallback.
    let scratch_backups = std::fs::read_dir(&target_root)
        .unwrap()
        .map(|entry| entry.unwrap().path().join("restore-backups"));
    let retained = store_backups
        .chain(scratch_backups)
        .map(|dir| dir.join(key(first)).join("data.bin"))
        .find(|path| path.exists())
        .expect("the first entry's original is retained");
    assert_eq!(
        std::fs::read(&retained).unwrap(),
        format!("live {first}").into_bytes()
    );
    let first_index = entries.iter().position(|(_, id, _)| *id == first).unwrap();
    assert_eq!(read_acl(&retained), original_acls[first_index]);
    let repair = private_data::repair_inventory(&data_dir, &[]).unwrap();
    assert!(repair.unrepairable.is_empty(), "{:?}", repair.unrepairable);
    assert_eq!(read_acl(&retained), original_acls[first_index]);
    // The installed replacement inherits from its destination instead of
    // keeping the private staging DACL.
    assert!(!read_acl(&target(first).join("data.bin")).protected);

    drop(held.borrow_mut().take());
    let result = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "overwrite": true,
            "captureOnly": true,
            "paths": [second, third],
        }))
        .unwrap();
    let mut restored = result["restored"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    restored.sort();
    let mut expected = vec![second.to_string(), third.to_string()];
    expected.sort();
    assert_eq!(restored, expected);
    for entry_id in [second, third] {
        assert_eq!(
            std::fs::read(target(entry_id).join("data.bin")).unwrap(),
            snapshot(entry_id)
        );
    }
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[cfg(unix)]
#[test]
fn unreadable_existing_target_refuses_restore_and_preserves_original_bytes() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
    let target = live_entry.join("data.bin");
    let original = b"the user's only original";
    std::fs::write(&target, original).unwrap();
    let mut unreadable = UnreadablePathGuard::new(&target);

    let error = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "keepBackup": false,
            "captureOnly": true,
        }))
        .expect_err("an unreadable live target must stop restore before installation");
    unreadable.restore();

    assert_unreadable_target_error(&error, &target);
    assert_eq!(
        std::fs::read(&target).unwrap(),
        original,
        "planning refusal must preserve the user's original bytes"
    );
    assert_restore_work_root_empty(&path);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn unreadable_existing_target_makes_dry_run_fail_with_path_and_reason() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
    let target = live_entry.join("data.bin");
    let original = b"the user's dry-run original";
    std::fs::write(&target, original).unwrap();
    let mut unreadable = UnreadablePathGuard::new(&target);

    let error = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "dryRun": true,
            "captureOnly": true,
        }))
        .expect_err("a dry run cannot report a plan for an unreadable live target");
    unreadable.restore();

    assert_unreadable_target_error(&error, &target);
    assert_eq!(std::fs::read(&target).unwrap(), original);
    assert_restore_work_root_empty(&path);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn unreadable_live_tree_refuses_restore_and_preserves_live_only_bytes() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = empty_restore_safety_fixture();
    let live_only = live_entry.join("extra");
    let mut unreadable = UnreadablePathGuard::new(&target_root);

    let error = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "keepBackup": false,
            "captureOnly": true,
        }))
        .expect_err("unknown live-tree metadata must stop restore before installation");
    unreadable.restore();

    assert_unreadable_target_error(&error, &live_entry);
    assert_eq!(
        std::fs::read(&live_only).unwrap(),
        b"newer live data",
        "planning refusal must preserve the live-only bytes"
    );
    assert_restore_work_root_empty(&path);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn unreadable_live_tree_makes_dry_run_fail_with_path_and_reason() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = empty_restore_safety_fixture();
    let live_only = live_entry.join("extra");
    let mut unreadable = UnreadablePathGuard::new(&target_root);

    let error = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "dryRun": true,
            "captureOnly": true,
        }))
        .expect_err("a dry run cannot report a plan for unknown live-tree metadata");
    unreadable.restore();

    assert_unreadable_target_error(&error, &live_entry);
    assert_eq!(std::fs::read(&live_only).unwrap(), b"newer live data");
    assert_restore_work_root_empty(&path);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn absent_live_tree_restores_without_overwrite_or_delete_plan() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
    std::fs::remove_dir_all(&target_root).unwrap();

    let result = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "captureOnly": true,
        }))
        .unwrap();

    assert_eq!(
        result["plan"],
        json!([{
            "entry": "configs/tree",
            "path": "data.bin",
            "action": "add",
            "bytes": 96_000,
        }]),
        "an absent live tree plans the restored file as an addition"
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        vec![0x5a; 96_000],
        "the ordinary first restore must install without overwrite consent"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn preinstall_overwrite_refusal_preserves_conflicts_and_removes_work_tree() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(true);
    std::fs::write(live_entry.join("data.bin"), b"newer backed-up path").unwrap();

    let error = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "captureOnly": true,
        }))
        .unwrap_err();

    assert_eq!(error.0, "would_overwrite");
    assert!(
        error
            .1
            .contains("1 existing file(s) will be replaced: configs/tree:data.bin"),
        "replacement consequence missing from conflict list: {}",
        error.1
    );
    assert!(
        error
            .1
            .contains("1 live-only file(s) will be deleted: configs/tree:extra"),
        "deletion consequence missing from conflict list: {}",
        error.1
    );
    assert_eq!(
        std::fs::read(live_entry.join("extra")).unwrap(),
        b"newer live data",
        "a refused restore must leave the live-only file intact"
    );
    assert_restore_work_root_empty(&path);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn preinstall_dry_run_preserves_report_and_removes_work_tree() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(true);

    let result = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "dryRun": true,
            "captureOnly": true,
        }))
        .unwrap();
    let deletion = result["plan"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["path"] == json!("extra"))
        .expect("the live-only path must appear in the dry-run plan");

    assert_eq!(deletion["entry"], json!("configs/tree"));
    assert_eq!(deletion["action"], json!("delete"));
    assert_eq!(deletion["bytes"], json!(15));
    assert_eq!(
        result["report"],
        json!([]),
        "the prepared generation still produces its complete dry-run report"
    );
    assert_eq!(
        std::fs::read(live_entry.join("extra")).unwrap(),
        b"newer live data",
        "a dry run reports the deletion without applying it"
    );
    assert_restore_work_root_empty(&path);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn explicit_overwrite_without_backup_permanently_deletes_live_only_file() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(true);

    let result = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "overwrite": true,
            "keepBackup": false,
            "captureOnly": true,
        }))
        .unwrap();

    assert!(result["plan"]
        .as_array()
        .unwrap()
        .iter()
        .any(|change| { change["path"] == json!("extra") && change["action"] == json!("delete") }));
    assert!(
        !live_entry.join("extra").exists(),
        "explicit overwrite consent authorizes the planned deletion"
    );
    assert!(result["preRestoreBackup"].is_null());

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn restore_journal_failure_with_changed_live_preserves_all_trees_and_refuses_work() {
    let _kdf_slot = crate::test_support::kdf();
    for temp_present in [false, true] {
        assert_changed_live_is_preserved(temp_present);
    }
}

fn assert_changed_live_is_preserved(temp_present: bool) {
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
    let original = b"the only pre-restore copy";
    std::fs::write(live_entry.join("data.bin"), original).unwrap();
    let conn = rusqlite::Connection::open(path.join("store.db")).unwrap();
    conn.execute_batch(
            "CREATE TRIGGER fail_post_install_record BEFORE INSERT ON restore_journal
             WHEN NEW.state = 'validated_offline' BEGIN SELECT RAISE(FAIL, 'journal unavailable'); END;"
        ).unwrap();
    let changed_live = live_entry.clone();
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_, scratch| {
            std::fs::write(changed_live.join("data.bin"), b"new owner data").unwrap();
            if temp_present {
                let temp = scratch.join("tmp/configs_tree");
                std::fs::create_dir(&temp).unwrap();
                std::fs::write(temp.join("kept"), b"unexpected temp data").unwrap();
            }
            Ok(())
        }));
    });

    let result = state.restore_run(&json!({
        "generation": generation,
        "targetRoot": target_root,
        "overwrite": true,
        "captureOnly": true,
    }));
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| *hook.borrow_mut() = None);

    let error = result.unwrap_err();
    assert_eq!(error.0, "restore_journal_failed");
    assert!(error.1.contains("install configs/tree"), "{}", error.1);
    let scratch = journal_failure_scratch(&target_root);
    assert_single_file(&live_entry, "data.bin", b"new owner data");
    assert_single_file(&scratch.join("undo/configs_tree"), "data.bin", original);
    let tmp = scratch.join("tmp/configs_tree");
    if temp_present {
        assert_single_file(&tmp, "kept", b"unexpected temp data");
    } else {
        assert!(
            matches!(std::fs::symlink_metadata(&tmp), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
    }
    let (code, _) = state
        .recovery_request_refusal()
        .expect("must refuse work without a restart");
    assert_eq!(code, "restore_recovery_pending");
    assert_eq!(
        state
            .restore_recovery_failures_json()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(latest_restore_state(&conn), "installed");

    let store = state.store.as_ref().unwrap();
    let restore_id = store.restore_recovery_candidates().unwrap()[0];
    let staging = seed_restore_unit_staging(&path, store, restore_id, None);
    drop(conn);
    drop(state);

    let (_, state) = ceremony_test_state_at(path.clone());
    boot_recovery(&state).unwrap();
    assert_single_file(&live_entry, "data.bin", b"new owner data");
    assert_single_file(&scratch.join("undo/configs_tree"), "data.bin", original);
    if temp_present {
        assert_single_file(&tmp, "kept", b"unexpected temp data");
    } else {
        assert!(!tmp.exists());
    }
    assert_single_file(&staging, "plaintext", b"participant data");
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// A writer that changes live after the final revalidation makes the parked
/// preimage disagree with consent, so the install rolls back. Rollback has
/// then proven live is the original, and the decrypted prepared tree must not
/// stay beside the target until the next daemon start.
#[test]
fn rolled_back_install_removes_the_prepared_plaintext_tree() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
    RESTORE_AT_CLEANUP_HANDOFF.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_: &str, live: &Path| {
            std::fs::write(live.join("late.txt"), b"late owner write").unwrap();
        }));
    });
    let error = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "captureOnly": true,
        }))
        .unwrap_err();
    RESTORE_AT_CLEANUP_HANDOFF.with(|hook| *hook.borrow_mut() = None);

    assert_eq!(error.0, "restore_plan_changed", "{}", error.1);
    assert_eq!(
        std::fs::read(live_entry.join("late.txt")).unwrap(),
        b"late owner write"
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        vec![0x5a; 96_000]
    );
    let scratch = journal_failure_scratch(&target_root);
    let mut pending = vec![scratch.clone()];
    while let Some(dir) = pending.pop() {
        for child in std::fs::read_dir(&dir).unwrap() {
            let child = child.unwrap();
            let kind = child.file_type().unwrap();
            assert!(
                kind.is_dir(),
                "rolled-back restore left {} in its scratch",
                child.path().display()
            );
            pending.push(child.path());
        }
    }
    assert!(!scratch.join("tmp/configs_tree").exists());
    assert!(state.recovery_request_refusal().is_none());

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

fn assert_single_file(root: &Path, name: &str, bytes: &[u8]) {
    let entries = std::fs::read_dir(root)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1, "{}", root.display());
    assert!(entries[0].file_type().unwrap().is_file());
    assert_eq!(entries[0].file_name(), name);
    assert!(
        std::fs::read(entries[0].path()).unwrap() == bytes,
        "contents changed at {}",
        entries[0].path().display()
    );
}

fn journal_failure_scratch(target_root: &Path) -> PathBuf {
    let mut work_dirs = std::fs::read_dir(target_root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(".engram-restore-")
        })
        .collect::<Vec<_>>();
    assert_eq!(work_dirs.len(), 1);
    work_dirs.pop().unwrap()
}

fn latest_restore_state(conn: &rusqlite::Connection) -> String {
    conn.query_row("SELECT state FROM restore_journal", [], |row| row.get(0))
        .unwrap()
}

#[test]
fn restore_journal_write_failures_have_their_own_code_and_preserve_originals() {
    let _kdf_slot = crate::test_support::kdf();
    for failed_state in ["prepared", "installing"] {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
        std::fs::write(live_entry.join("data.bin"), b"original").unwrap();
        let conn = rusqlite::Connection::open(path.join("store.db")).unwrap();
        conn.execute_batch(&format!(
                "CREATE TRIGGER fail_restore_record BEFORE INSERT ON restore_journal
                 WHEN NEW.state = '{failed_state}' BEGIN SELECT RAISE(FAIL, 'journal unavailable'); END;"
            )).unwrap();
        let error = state
            .restore_run(&json!({
                "generation": generation, "targetRoot": target_root,
                "overwrite": true, "keepBackup": false, "captureOnly": true,
            }))
            .unwrap_err();
        assert_eq!(
            error.0, "restore_journal_failed",
            "{failed_state}: {error:?}"
        );
        assert_single_file(&live_entry, "data.bin", b"original");
        assert!(state.recovery_request_refusal().is_none());
        drop(conn);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn restore_post_swap_journal_failures_park_prepared_and_restore_preimage() {
    let _kdf_slot = crate::test_support::kdf();
    for failed_write in ["installed", "validated_offline", "committed", "author"] {
        for absent in [false, true] {
            let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
            if absent {
                std::fs::rename(&live_entry, path.join("fixture-original")).unwrap();
            } else {
                std::fs::write(live_entry.join("data.bin"), b"original").unwrap();
            }
            let conn = rusqlite::Connection::open(path.join("store.db")).unwrap();
            if failed_write == "author" {
                // A failed author insert must never leave the entry committed, even
                // briefly before filesystem rollback writes its own journal state.
                conn.execute_batch(
                    "CREATE TRIGGER fail_restore_author BEFORE INSERT ON restored_module_authors
                     BEGIN SELECT RAISE(FAIL, 'author unavailable'); END;
                     CREATE TRIGGER reject_late_rollback BEFORE UPDATE ON restore_journal
                     WHEN OLD.state = 'committed' AND NEW.state = 'rolled_back'
                     BEGIN SELECT RAISE(FAIL, 'failed author insert left a committed row'); END;",
                )
                .unwrap();
            } else {
                conn.execute_batch(&format!(
                "CREATE TRIGGER fail_restore_record BEFORE INSERT ON restore_journal
                 WHEN NEW.state = '{failed_write}' BEGIN SELECT RAISE(FAIL, 'journal unavailable'); END;"
                )).unwrap();
            }
            let error = state
                .restore_run(&json!({
                    "generation": generation, "targetRoot": target_root,
                    "overwrite": true, "keepBackup": false, "captureOnly": true,
                }))
                .unwrap_err();
            assert_eq!(
                error.0, "restore_journal_failed",
                "{failed_write}: {error:?}"
            );
            assert_eq!(
                latest_restore_state(&conn),
                "rolled_back",
                "failed write: {failed_write}"
            );
            assert!(state
                .store
                .as_ref()
                .unwrap()
                .restored_authors("configs")
                .unwrap()
                .is_empty());
            let scratch = journal_failure_scratch(&target_root);
            assert_single_file(
                &scratch.join("tmp/configs_tree"),
                "data.bin",
                &vec![0x5a; 96_000],
            );
            assert!(!scratch.join("undo/configs_tree").exists());
            assert!(!scratch.join("absence/configs_tree").exists());
            if absent {
                assert!(
                    matches!(std::fs::symlink_metadata(&live_entry), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
                );
            } else {
                assert_single_file(&live_entry, "data.bin", b"original");
            }
            assert!(state.recovery_request_refusal().is_none());
            drop(conn);
            drop(state);
            std::fs::remove_dir_all(path).unwrap();
        }
    }
}

#[test]
fn restore_failed_rolled_back_write_keeps_both_trees_and_refuses_work() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
    std::fs::write(live_entry.join("data.bin"), b"original").unwrap();
    let conn = rusqlite::Connection::open(path.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_restore_record BEFORE INSERT ON restore_journal
         WHEN NEW.state IN ('committed', 'rolled_back') BEGIN SELECT RAISE(FAIL, 'journal unavailable'); END;"
    ).unwrap();
    let error = state
        .restore_run(&json!({
            "generation": generation, "targetRoot": target_root,
            "overwrite": true, "keepBackup": false, "captureOnly": true,
        }))
        .unwrap_err();
    assert_eq!(error.0, "restore_journal_failed");
    assert_eq!(latest_restore_state(&conn), "validated_offline");
    let scratch = journal_failure_scratch(&target_root);
    assert_single_file(&live_entry, "data.bin", b"original");
    assert_single_file(
        &scratch.join("tmp/configs_tree"),
        "data.bin",
        &vec![0x5a; 96_000],
    );
    assert!(!scratch.join("undo/configs_tree").exists());
    assert_eq!(
        state.recovery_request_refusal().unwrap().0,
        "restore_recovery_pending"
    );
    drop(conn);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn committed_retry_survives_restart_after_failed_in_run_rollback() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live) = restore_safety_fixture(false);
    let original = b"original before the failed restore";
    std::fs::write(live.join("data.bin"), original).unwrap();
    let request = json!({
        "generation": generation,
        "targetRoot": target_root,
        "overwrite": true,
        "captureOnly": true,
    });
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_, scratch| {
            std::fs::rename(
                scratch.join("undo/configs_tree"),
                scratch.join("hidden-undo"),
            )
            .unwrap();
            Err("offline validation rejected the replacement".into())
        }));
    });
    let failed = state.restore_run(&request);
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| *hook.borrow_mut() = None);
    let (code, detail) = failed.unwrap_err();
    assert_eq!(code, "restore_failed", "{detail}");
    assert!(detail.contains("UndoUnavailable"), "{detail}");
    assert_eq!(
        latest_restore_state(&rusqlite::Connection::open(path.join("store.db")).unwrap()),
        "installed"
    );

    let scratch = journal_failure_scratch(&target_root);
    std::fs::rename(
        scratch.join("hidden-undo"),
        scratch.join("undo/configs_tree"),
    )
    .unwrap();

    // Retry the same generation, whose bytes the older run's journal would
    // recognize as its own installed tree. If the retry is gated, let boot
    // recover the older run before trying it again.
    let retry = state.restore_run(&request);
    drop(state);
    let blocked = retry.is_err();
    let result = match retry {
        Ok(result) => result,
        Err((code, detail)) => {
            assert_eq!(code, "restore_recovery_pending", "{detail}");
            let (_, state) = ceremony_test_state_at(path.clone());
            boot_recovery(&state).unwrap();
            assert_single_file(&live, "data.bin", original);
            state.restore_run(&request).unwrap()
        }
    };
    assert_eq!(result["restored"], json!(["configs/tree"]));
    let replacement = vec![0x5a; 96_000];
    assert_single_file(&live, "data.bin", &replacement);

    let (_, state) = ceremony_test_state_at(path.clone());
    boot_recovery(&state).unwrap();
    assert_single_file(&live, "data.bin", &replacement);
    assert!(blocked, "the retry must wait for recovery of the older run");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn real_restore_preserves_work_directory_and_pre_restore_backup() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);

    let result = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "captureOnly": true,
        }))
        .unwrap();

    assert_eq!(result["restored"], json!(["configs/tree"]));
    assert!(result.get("cleanupPending").is_none());
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        vec![0x5a; 96_000]
    );
    let backup_dir = std::path::PathBuf::from(
        result["preRestoreBackup"]
            .as_str()
            .expect("default restore retains the pre-restore backup"),
    );
    assert_eq!(
        std::fs::read(backup_dir.join("configs_tree/data.bin")).unwrap(),
        vec![0x5a; 96_000],
        "the retained undo tree keeps the pre-restore bytes"
    );
    let work_dir = path
        .join("restore")
        .join(backup_dir.file_name().expect("backup path has restore id"));
    assert!(
        !work_dir.exists(),
        "a committed run removes its emptied work directory once the undo tree is retired"
    );
    assert!(
        target_root.is_dir(),
        "scratch cleanup never removes the target parent"
    );
    assert!(
        !std::fs::read_dir(&target_root).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".engram-restore-")),
        "a same-device backup leaves no target-local scratch behind"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn restore_small_committed_entry_reports_cleanup_pending_until_recovery() {
    let _kdf_slot = crate::test_support::kdf();
    for undo_already_removed in [false, true] {
        assert_committed_cleanup_recovers(undo_already_removed);
    }
}

fn assert_committed_cleanup_recovers(undo_already_removed: bool) {
    let (home, state, generation, target_root, live_entry) = restore_safety_fixture(false);
    std::fs::remove_dir_all(&live_entry).unwrap();
    let marker = std::rc::Rc::new(std::cell::RefCell::new(PathBuf::new()));
    let recorded = marker.clone();
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |entry, scratch| {
            let key = engram_core::restore::restore_entry_key(entry).unwrap();
            let blocker = scratch.join("undo").join(key).join("must-not-delete");
            std::fs::write(&blocker, b"block retirement of the parked absence").unwrap();
            *recorded.borrow_mut() = blocker;
            Ok(())
        }));
    });
    let result = state.restore_run(&json!({"generation": generation, "targetRoot": target_root}));
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| *hook.borrow_mut() = None);
    let result = result.unwrap();
    assert_eq!(result["restored"], json!(["configs/tree"]));
    assert_eq!(result["cleanupPending"], json!(["configs/tree"]));
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        vec![0x5a; 96_000]
    );
    let blocker = marker.borrow();
    assert!(blocker.is_file());
    let undo = blocker.parent().unwrap();
    let absence_marker = undo
        .parent()
        .unwrap()
        .with_file_name("absence")
        .join("configs_tree");
    assert!(absence_marker.is_file());
    std::fs::remove_file(&*blocker).unwrap();
    if undo_already_removed {
        // A crash can occur after removing undo but before clearing the marker.
        std::fs::remove_dir(undo).unwrap();
    }
    state.recover_pending_restore_runs().unwrap();
    assert!(!undo.exists());
    assert!(!absence_marker.exists());
    assert!(live_entry.join("data.bin").is_file());
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn restore_journal_plan_bytes_are_linear_in_entry_count() {
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use engram_core::restore::{PlannedAction, PlannedChange, RestoreJournal, RestoreState};

    let mut measurements = Vec::new();
    for count in [256, 4096] {
        let path = ceremony_test_dir();
        std::fs::create_dir_all(&path).unwrap();
        let db_path = path.join("store.db");
        let store = engram_store::EngramStore::open(&StorageDescriptor {
            module_id: "engram-journal-bytes-test".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db_path.to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE journal_bytes(bytes INTEGER NOT NULL, plans INTEGER NOT NULL);
                 INSERT INTO journal_bytes VALUES(0, 0);
                 CREATE TRIGGER count_journal_insert AFTER INSERT ON restore_journal BEGIN
                   UPDATE journal_bytes SET bytes = bytes + COALESCE(length(NEW.detail_blob),0),
                     plans = plans + (NEW.detail_blob IS NOT NULL);
                 END;
                 CREATE TRIGGER count_journal_update AFTER UPDATE ON restore_journal BEGIN
                   UPDATE journal_bytes SET bytes = bytes + COALESCE(length(NEW.detail_blob),0),
                     plans = plans + (NEW.detail_blob IS NOT NULL);
                 END;",
        )
        .unwrap();
        let has_run_table: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='restore_run_details')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        if has_run_table {
            conn.execute_batch(
                    "CREATE TRIGGER count_plan_insert AFTER INSERT ON restore_run_details BEGIN
                       UPDATE journal_bytes SET bytes = bytes + length(NEW.detail_blob), plans = plans + 1;
                     END;
                     CREATE TRIGGER count_plan_update AFTER UPDATE ON restore_run_details BEGIN
                       UPDATE journal_bytes SET bytes = bytes + length(NEW.detail_blob), plans = plans + 1;
                     END;",
                )
                .unwrap();
        }
        let mut detail = RestoreJournalDetail {
            paths: None,
            target_root: path.join("target"),
            keep_backup: true,
            consented_plan: Vec::new(),
            scratch_dirs: Default::default(),
            targets: Default::default(),
            preparations: Default::default(),
            damaged: Default::default(),
        };
        let ids: Vec<_> = (0..count)
            .map(|index| format!("resume/t{index:05}"))
            .collect();
        for entry_id in &ids {
            let target = detail
                .target_root
                .join(engram_core::restore::restore_entry_key(entry_id).unwrap());
            detail.scratch_dirs.insert(
                entry_id.clone(),
                engram_core::restore::target_scratch_dir(&target, &hex16(&[42; 16])).unwrap(),
            );
            detail.targets.insert(entry_id.clone(), target.clone());
            detail.consented_plan.push(PlannedChange {
                entry_id: entry_id.clone(),
                path: "data.txt".into(),
                bytes: 1000,
                action: PlannedAction::Add,
                target_fingerprint: None,
            });
        }
        let plan_bytes = serde_json::to_vec(&detail).unwrap().len() as u64;
        let mut journal = StoreJournal {
            job: None,
            origin: None,
            store: &store,
            restore_id: [42; 16],
            detail,
        };
        for state in [
            RestoreState::Prepared,
            RestoreState::Installing,
            RestoreState::Installed,
            RestoreState::ValidatedOffline,
            RestoreState::Committed,
        ] {
            for entry_id in &ids {
                journal.record(entry_id, state).unwrap();
            }
        }
        let (bytes, plans): (i64, i64) = conn
            .query_row("SELECT bytes, plans FROM journal_bytes", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        eprintln!("restore journal: entries={count} plan_bytes={plan_bytes} written_blob_bytes={bytes} plan_writes={plans}");
        measurements.push((count, plan_bytes, bytes, plans));
        drop(conn);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
    for (count, plan_bytes, bytes, plans) in measurements {
        assert_eq!(
            plans, 1,
            "entries={count}: persist the run plan exactly once"
        );
        assert!(
            u64::try_from(bytes).unwrap() <= plan_bytes + u64::try_from(count).unwrap() * 1024,
            "entries={count}: {bytes} blob bytes"
        );
    }
}

#[test]
fn restore_journal_preparation_evidence_survives_reopen_and_progress() {
    use engram_core::restore::{PreparedEntry, PreparedNode, RestoreJournal, RestoreState};
    let id = [0x44; 16];
    let (path, descriptor, _) = startup_restore_fixture(id, "prepared", false, true);
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    let detail = RestoreRunRows::load(&store, id)
        .unwrap()
        .recovery_detail()
        .unwrap();
    assert!(
        detail.preparations.is_empty(),
        "legacy metadata has no preparation field"
    );
    store.delete_restore_run(id).unwrap();
    let expected = PreparedEntry {
        nodes: std::collections::BTreeMap::from([(
            "data.bin".into(),
            PreparedNode {
                digest: *blake3::hash(b"verified bytes").as_bytes(),
                bytes: 14,
                symlink: false,
            },
        )]),
        original_absent: false,
        ..Default::default()
    };
    let mut journal = StoreJournal {
        job: None,
        origin: None,
        store: &store,
        restore_id: id,
        detail,
    };
    journal
        .record_preparation("configs/tree", RestoreState::Prepared, expected.clone())
        .unwrap();
    journal
        .record_preparation(
            "other/tree",
            RestoreState::Prepared,
            PreparedEntry::default(),
        )
        .unwrap();
    journal
        .record("configs/tree", RestoreState::Installing)
        .unwrap();
    drop(journal);
    drop(store);
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    let detail = RestoreRunRows::load(&store, id)
        .unwrap()
        .recovery_detail()
        .unwrap();
    assert_eq!(detail.preparations["configs/tree"], expected);
    assert_eq!(detail.preparations["other/tree"], PreparedEntry::default());
    assert_eq!(
        restore_install_refusal(
            "configs/tree",
            engram_core::restore::RestoreError::PreparedExpectationMissing {
                entry_id: "configs/tree".into()
            },
            &[]
        )
        .0,
        "restore_prepared_expectation_missing"
    );
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn restore_recovery_before_park_leaves_zero_unrecovered_runs() {
    use engram_core::restore::{
        PlannedAction, PlannedChange, PreparedEntry, PreparedNode, RestoreJournal, RestoreState,
    };
    let _kdf_slot = crate::test_support::kdf();
    let id = [0x46; 16];
    let (path, descriptor, live) = startup_restore_fixture(id, "prepared", false, true);
    std::fs::write(live.join("data.bin"), b"original data").unwrap();
    let before = std::fs::read(live.join("data.bin")).unwrap();
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    let mut detail = RestoreRunRows::load(&store, id)
        .unwrap()
        .recovery_detail()
        .unwrap();
    detail.consented_plan = vec![PlannedChange {
        entry_id: "configs/tree".into(),
        path: "data.bin".into(),
        action: PlannedAction::Replace,
        bytes: 11,
        target_fingerprint: Some(*blake3::hash(b"file\0original data").as_bytes()),
    }];
    store.delete_restore_run(id).unwrap();
    let mut journal = StoreJournal {
        job: None,
        origin: None,
        store: &store,
        restore_id: id,
        detail,
    };
    journal
        .record_preparation(
            "configs/tree",
            RestoreState::Installing,
            PreparedEntry {
                nodes: std::collections::BTreeMap::from([(
                    "data.bin".into(),
                    PreparedNode {
                        digest: *blake3::hash(b"replacement").as_bytes(),
                        bytes: 11,
                        symlink: false,
                    },
                )]),
                original_absent: false,
                ..Default::default()
            },
        )
        .unwrap();
    drop(journal);
    drop(store);
    assert!(!path
        .join("restore")
        .join(hex16(&id))
        .join("undo/configs_tree")
        .exists());

    let state = startup_restore_state(&path, &descriptor);
    let recovered = state.recover_pending_restore_runs().unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].rolled_back, vec!["configs/tree"]);
    assert_eq!(std::fs::read(live.join("data.bin")).unwrap(), before);
    assert_eq!(
        state.store.as_ref().unwrap().restore_rows(id).unwrap()[0].state,
        "rolled_back"
    );
    assert_eq!(state.status(&json!({}))["unrecoveredRestoreRuns"], 0);
    assert!(state.restore_recovery_refusal().is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn seed_shared_startup_restore(
    store: &engram_store::EngramStore,
    restore_id: [u8; 16],
    entry_id: &str,
    mut detail: RestoreJournalDetail,
    phase: &str,
) {
    use engram_core::restore::{RestoreJournal, RestoreState};
    let (plan, preparation) = startup_restore_proofs(entry_id);
    detail.consented_plan = plan;
    store.delete_restore_run(restore_id).unwrap();
    let mut journal = StoreJournal {
        job: None,
        origin: None,
        store,
        restore_id,
        detail,
    };
    journal
        .record_preparation(entry_id, RestoreState::Prepared, preparation)
        .unwrap();
    let state = match phase {
        "prepared" => RestoreState::Prepared,
        "installing" => RestoreState::Installing,
        "installed" => RestoreState::Installed,
        "validated_offline" => RestoreState::ValidatedOffline,
        "committed" => RestoreState::Committed,
        "rolled_back" => RestoreState::RolledBack,
        _ => panic!("unknown phase {phase}"),
    };
    journal.record(entry_id, state).unwrap();
}

fn upgrade_startup_fixture_to_shared(
    descriptor: &cortexkit_store_types::StorageDescriptor,
    restore_id: [u8; 16],
) {
    let store = engram_store::EngramStore::open(descriptor).unwrap();
    let row = store.restore_rows(restore_id).unwrap().remove(0);
    let detail = serde_json::from_slice(row.detail_blob.as_ref().unwrap()).unwrap();
    seed_shared_startup_restore(&store, restore_id, &row.entry_id, detail, &row.state);
}

#[test]
fn ambiguous_restore_health_names_paths_and_manual_repair_allows_startup() {
    let _kdf_slot = crate::test_support::kdf();
    let id = [0x49; 16];
    let (path, descriptor, live) = startup_restore_fixture(id, "installed", true, true);
    upgrade_startup_fixture_to_shared(&descriptor, id);
    let work = path.join("restore").join(hex16(&id));
    let undo = work.join("undo").join("configs_tree");
    let temp = work.join("tmp").join("configs_tree");
    std::fs::create_dir_all(&temp).unwrap();
    std::fs::write(temp.join("kept"), b"temporary content").unwrap();
    std::fs::write(live.join("data.bin"), b"owner wrote here").unwrap();

    let state = startup_restore_state(&path, &descriptor);
    state.recover_pending_restore_runs().unwrap();
    let (health, detail, _) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded);
    for name in [
        "configs/tree",
        &live.to_string_lossy(),
        &undo.to_string_lossy(),
        &temp.to_string_lossy(),
    ] {
        assert!(detail.contains(name), "health should name {name}: {detail}");
    }
    // The apps show this one as a stop: every backup of the folder is refused.
    let account = [7; 16];
    state.health_cache.write().unwrap().account_id = Some(account);
    let problem = state.backup_health_problem_at(account, true, session_wall_now_ms(), None);
    assert_eq!(problem.unwrap()["code"], "restore_recovery_pending");
    assert_eq!(state.status(&json!({}))["unrecoveredRestoreRuns"], 0);
    assert!(boot_recovery_allows_work(&state, Ok(())).unwrap());
    drop(state);

    std::fs::rename(&live, path.join("saved-live")).unwrap();
    std::fs::rename(&undo, &live).unwrap();
    std::fs::rename(&temp, path.join("saved-temp")).unwrap();
    let state = startup_restore_state(&path, &descriptor);
    state.recover_pending_restore_runs().unwrap();
    assert!(boot_recovery_allows_work(&state, Ok(())).unwrap());
    assert_eq!(
        state.store.as_ref().unwrap().restore_rows(id).unwrap()[0].state,
        "rolled_back"
    );
    assert_eq!(
        std::fs::read(live.join("data.bin")).unwrap(),
        b"pre-restore data"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The files of an interrupted restore stay on this computer when its backup
/// setup goes away, so the record that names them has to stay, too.
#[test]
fn an_ambiguous_restore_stays_guarded_after_the_enrollment_is_gone() {
    let _kdf_slot = crate::test_support::kdf();
    for replacing in [false, true] {
        let id = [0x4a; 16];
        let (path, descriptor, live) = startup_restore_fixture(id, "installed", true, true);
        upgrade_startup_fixture_to_shared(&descriptor, id);
        let undo = path
            .join("restore")
            .join(hex16(&id))
            .join("undo")
            .join("configs_tree");
        std::fs::write(live.join("data.bin"), b"owner wrote here").unwrap();
        {
            let store = engram_store::EngramStore::open(&descriptor).unwrap();
            if replacing {
                store.clear_for_replacement(None, false).unwrap();
            } else {
                store.clear_for_unenroll().unwrap();
            }
        }

        let state = startup_restore_state(&path, &descriptor);
        state.recover_pending_restore_runs().unwrap();
        let refusal = state.check_restore_recovery_paths([&live]).unwrap_err();
        assert_eq!(refusal.0, "restore_recovery_pending");
        assert!(refusal.1.contains("configs_tree"), "{}", refusal.1);
        state
            .check_restore_recovery_paths([path.join("unrelated")])
            .unwrap();
        assert_eq!(
            std::fs::read(live.join("data.bin")).unwrap(),
            b"owner wrote here"
        );
        assert_eq!(
            std::fs::read(undo.join("data.bin")).unwrap(),
            b"pre-restore data"
        );
        drop(state);

        // The repair that a person makes still ends it.
        std::fs::rename(&live, path.join("saved-live")).unwrap();
        std::fs::rename(&undo, &live).unwrap();
        let state = startup_restore_state(&path, &descriptor);
        state.recover_pending_restore_runs().unwrap();
        state.check_restore_recovery_paths([&live]).unwrap();
        assert_eq!(
            state.store.as_ref().unwrap().restore_rows(id).unwrap()[0].state,
            "rolled_back"
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

fn seed_restore_unit_staging(
    home: &Path,
    store: &engram_store::EngramStore,
    run_id: [u8; 16],
    state: Option<&str>,
) -> PathBuf {
    if let Some(state) = state {
        store
            .create_restore_unit_run(&engram_store::RestoreUnitRow {
                run_id,
                kind: "session".into(),
                unit_id: "s-1".into(),
                generation: 1,
                command_id: run_id,
                participant_plan_digest: None,
                state: state.into(),
                owner_outcomes_json: br#"[{"module":"configs","status":"refused"}]"#.to_vec(),
                created_at: unix_now_secs(),
            })
            .unwrap();
    }
    let staging = home.join("staging/restore-unit").join(hex16(&run_id));
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("plaintext"), b"participant data").unwrap();
    staging
}

fn seed_unresolved_live(
    state: &EngramState,
    run_id: [u8; 16],
    entry_id: &str,
    live: &Path,
    phase: &str,
) {
    seed_shared_startup_restore(
        state.store.as_ref().unwrap(),
        run_id,
        entry_id,
        RestoreJournalDetail {
            paths: None,
            target_root: PathBuf::new(),
            keep_backup: true,
            consented_plan: Vec::new(),
            scratch_dirs: Default::default(),
            targets: [(entry_id.into(), live.to_path_buf())].into(),
            preparations: Default::default(),
            damaged: Default::default(),
        },
        phase,
    );
}

fn assert_scoped_recovery_refusal(
    error: (String, String),
    path: &Path,
    run_id: [u8; 16],
    entry_id: &str,
    live: &Path,
) {
    assert_eq!(error.0, "restore_recovery_pending", "{}", error.1);
    let detail = serde_json::from_str::<serde_json::Value>(&error.1).unwrap();
    assert_scoped_recovery_detail(&detail, path, run_id, entry_id, live);
}

fn assert_scoped_recovery_detail(
    detail: &serde_json::Value,
    path: &Path,
    run_id: [u8; 16],
    entry_id: &str,
    live: &Path,
) {
    let work = path.join("restore").join(hex16(&run_id));
    let key = engram_core::restore::restore_entry_key(entry_id).unwrap();
    assert_eq!(detail["entryId"], entry_id);
    assert_eq!(detail["live"], json!(live));
    assert_eq!(detail["undo"], json!(work.join("undo").join(&key)));
    assert_eq!(detail["tempRoot"], json!(work.join("tmp").join(key)));
}

#[tokio::test]
async fn restore_run_refuses_overlapping_install_targets_including_selection_all() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target, _) = restore_safety_fixture(false);
    let state = Arc::new(state);
    let live = target.join("configs_tree/configs_tree");
    std::fs::create_dir_all(&live).unwrap();
    std::fs::write(live.join("data.bin"), b"unresolved newer data").unwrap();
    let id = [0x54; 16];
    for (root, phase) in [
        (target.as_path(), "installing"),
        (live.parent().unwrap(), "installed"),
        (live.as_path(), "validated_offline"),
    ] {
        seed_unresolved_live(&state, id, "configs/tree", &live, phase);
        state.recover_pending_restore_runs().unwrap();
        let mut params = json!({"generation": generation, "targetRoot": root, "dryRun": true});
        if phase != "installing" {
            params["paths"] = json!(["configs/tree"]);
        }
        let (tx, mut rx) = mpsc::channel(EGRESS_BUFFER);
        let request = Frame::build(
            FrameType::Request,
            control_flags(),
            7,
            1,
            51,
            serde_json::to_vec(&json!({"method":RESTORE_RUN_OP,"params":params})).unwrap(),
        )
        .unwrap();
        crate::test_support::bind_operator(&state, 7, 1);
        handle_management_request(request, &tx, &state)
            .await
            .unwrap();
        let reply = rx.recv().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(reply.header.ty, FrameType::Error, "{body}");
        assert_eq!(body["code"], "restore_recovery_pending", "{body}");
        assert_scoped_recovery_detail(&body["detail"], &path, id, "configs/tree", &live);
    }
    assert!(state.restore_run(&json!({
        "generation": generation, "targetRoot": target.join("configs_tree-other"), "dryRun": true,
    })).is_ok(), "a disjoint restore stays available");
    assert_single_file(&live, "data.bin", b"unresolved newer data");
    std::fs::write(live.join("data.bin"), b"pre-restore data").unwrap();
    state.recover_pending_restore_runs().unwrap();
    assert!(
        state
            .restore_run(&json!({
                "generation": generation, "targetRoot": live.parent().unwrap(), "dryRun": true,
            }))
            .is_ok(),
        "boot re-evaluates the repaired entry and lifts the path refusal"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn capture_refuses_an_unresolved_source_but_keeps_other_captures_available() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let live = source.join("tree/data.bin");
    let id = [0x55; 16];
    seed_unresolved_live(&state, id, "configs/tree", &live, "installed");
    state.recover_pending_restore_runs().unwrap();

    let capture = |root: &Path| {
        state.backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": root, "captureOnly": true,
        }))
    };
    assert_scoped_recovery_refusal(
        capture(&source).unwrap_err(),
        &path,
        id,
        "configs/tree",
        &live,
    );
    let sibling = path.join("safe-source");
    std::fs::create_dir_all(sibling.join("tree")).unwrap();
    std::fs::write(sibling.join("tree/data.bin"), b"unrelated").unwrap();
    capture(&sibling).unwrap();
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn global_recovery_refusal_wins_over_a_named_unresolved_path() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target, live) = restore_safety_fixture(false);
    let ambiguous = [0x56; 16];
    let runtime = [0x57; 16];
    let errored = [0x58; 16];
    seed_unresolved_live(
        &state,
        ambiguous,
        "configs/tree",
        &live,
        "validated_offline",
    );
    state.recover_pending_restore_runs().unwrap();

    let restore = || {
        state.restore_run(&json!({
            "generation": generation, "targetRoot": target, "dryRun": true,
        }))
    };
    assert_scoped_recovery_refusal(
        restore().unwrap_err(),
        &path,
        ambiguous,
        "configs/tree",
        &live,
    );

    state.mark_restore_run_unrecovered(hex16(&runtime), "failed rollback after the swap");
    let error = restore().unwrap_err();
    assert_eq!(error, state.restore_recovery_refusal().unwrap());
    assert!(error.1.contains(&hex16(&runtime)));

    state
        .store
        .as_ref()
        .unwrap()
        .put_restore_state(&engram_store::RestoreRow {
            restore_id: errored,
            entry_id: "other/tree".into(),
            state: "installed".into(),
            detail_blob: Some(b"invalid".to_vec()),
        })
        .unwrap();
    assert!(state.recover_pending_restore_runs().is_err());
    let error = restore().unwrap_err();
    assert_eq!(error, state.restore_recovery_refusal().unwrap());
    assert!(error.1.contains(&hex16(&errored)));
    assert!(!error.1.contains(&hex16(&ambiguous)));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn participant_door_reports_unrecovered_restore_before_dispatch() {
    let mut state = EngramState::default();
    state.session_routes.get_mut().unwrap().insert(
        3,
        session_door::Binding {
            epoch: 1,
            principal: Some(subc_protocol::Principal::Reserved {
                module_id: "broca".into(),
            }),
            scoped: false,
        },
    );
    let restore_id = hex16(&[0x57; 16]);
    state.mark_restore_run_unrecovered(restore_id.clone(), "failed rollback after the swap");
    let state = std::sync::Arc::new(state);
    let (writer, mut replies) = tokio::sync::mpsc::channel(1);
    let request = subc_protocol::Frame::build(
        subc_protocol::FrameType::Request,
        crate::control_flags(),
        3,
        1,
        1,
        serde_json::to_vec(
            &json!({"method":"session.offsets","params":{"sessionRef":hex16(&[1; 16])}}),
        )
        .unwrap(),
    )
    .unwrap();
    crate::handle_frame(request, &writer, &state).await.unwrap();
    let reply = replies.recv().await.unwrap();
    assert_eq!(reply.header.ty, subc_protocol::FrameType::Error);
    let error = serde_json::from_slice::<subc_protocol::ErrorBody>(&reply.body).unwrap();
    assert_eq!(error.code, "restore_recovery_pending");
    assert!(error.message.contains(&restore_id), "{}", error.message);
}

#[test]
fn boot_sweeps_resolved_and_abandoned_restore_unit_staging() {
    let _kdf_slot = crate::test_support::kdf();
    let ambiguous = [0x50; 16];
    let resolved = [0x51; 16];
    let (path, descriptor, live) = startup_restore_fixture(ambiguous, "installed", true, true);
    upgrade_startup_fixture_to_shared(&descriptor, ambiguous);
    std::fs::write(live.join("data.bin"), b"owner wrote here").unwrap();
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    for (entry_id, state) in [("configs/tree", "prepared"), ("other/tree", "rolled_back")] {
        store
            .put_restore_state(&engram_store::RestoreRow {
                restore_id: resolved,
                entry_id: entry_id.into(),
                state: state.into(),
                detail_blob: None,
            })
            .unwrap();
    }
    let kept = seed_restore_unit_staging(&path, &store, ambiguous, Some("completed"));
    let swept = seed_restore_unit_staging(&path, &store, resolved, Some("completed"));
    let invoking = seed_restore_unit_staging(&path, &store, [0x52; 16], Some("invoking"));
    let orphan = seed_restore_unit_staging(&path, &store, [0x53; 16], None);
    let materializing = seed_restore_unit_staging(&path, &store, [0x54; 16], Some("materializing"));
    let persisted = seed_restore_unit_staging(&path, &store, [0x55; 16], Some("persisted"));
    drop(store);

    let state = startup_restore_state(&path, &descriptor);
    let boot = boot_recovery(&state);
    assert!(
        !swept.exists(),
        "the failed, resolved run's staging must be removed"
    );
    assert!(!orphan.exists(), "unindexed unit staging must be removed");
    boot.unwrap();
    assert_single_file(&kept, "plaintext", b"participant data");
    assert!(!invoking.exists(), "no owner is invoking after a restart");
    assert!(
        !materializing.exists(),
        "no staging is materializing after a restart"
    );
    assert_single_file(&persisted, "plaintext", b"participant data");
    assert_single_file(&live, "data.bin", b"owner wrote here");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn restore_recovery_continues_after_bad_run() {
    let _kdf_slot = crate::test_support::kdf();
    let bad = [0x01; 16];
    let good = [0x02; 16];
    let (path, descriptor, live) = startup_restore_fixture(good, "installed", true, true);
    upgrade_startup_fixture_to_shared(&descriptor, good);
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    store
        .put_restore_state(&engram_store::RestoreRow {
            restore_id: bad,
            entry_id: "configs/tree".into(),
            state: "installed".into(),
            detail_blob: Some(b"invalid".to_vec()),
        })
        .unwrap();
    assert_eq!(
        store.restore_recovery_candidates().unwrap(),
        vec![bad, good]
    );
    drop(store);
    let state = startup_restore_state(&path, &descriptor);
    let _ = state.recover_pending_restore_runs();
    assert_eq!(state.status(&json!({}))["unrecoveredRestoreRuns"], 1);
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.restore_rows(good).unwrap()[0].state, "rolled_back");
    assert_eq!(store.restore_rows(bad).unwrap()[0].state, "installed");
    assert_eq!(
        std::fs::read(live.join("data.bin")).unwrap(),
        b"pre-restore data"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn restore_recovery_pending_serves_health_and_status_but_no_work() {
    use backup_app::jobs;
    use engram_store::{BackupJob, BackupJobKind};

    let _kdf_slot = crate::test_support::kdf();
    let id = [0x45; 16];
    let (path, descriptor, _) = startup_restore_fixture(id, "installed", true, false);
    let state = Arc::new(startup_restore_state(&path, &descriptor));
    state.enroll(&json!({"localOnly": true})).unwrap();
    let account = state.enrollment().unwrap().account_id;
    let store = state.store.as_ref().unwrap();
    let now = backup_app::now_ms();
    let restore_job = [0x51; 16];
    let export_job = [0x52; 16];
    for (job_id, kind) in [
        (restore_job, BackupJobKind::Restore),
        (export_job, BackupJobKind::Export),
    ] {
        let job = BackupJob {
            job_id,
            kind,
            started_at_ms: now,
            status: serde_json::to_vec(&json!({
                "phase":"done", "startedAt":now, "bytesDone":0, "objectsDone":0
            }))
            .unwrap(),
        };
        store
            .with_backup_app_write(account, |write| write.insert_job(&job, now))
            .unwrap();
    }
    let cached_at = now - 60 * 60 * 1000;
    let reading = backup_app::UsageReading::from_state(
        &json!({"used_bytes": 42, "quota_bytes": 100}),
        cached_at,
    )
    .unwrap();
    state.usage_observer().unwrap().observe(account, reading);
    let cloud = ChainOnlyServer::start(vec![]);
    let error = state
        .recover_pending_restore_runs()
        .err()
        .expect("recovery must refuse this run");
    assert!(
        !boot_recovery_allows_work(&state, Err(error)).unwrap(),
        "neither scheduler may start"
    );
    assert!(
        !boot_recovery_allows_work(&state, Ok(())).unwrap(),
        "the recorded recovery error must still block schedulers"
    );
    let (tx, mut rx) = mpsc::channel(EGRESS_BUFFER);
    let health = Frame::build(
        FrameType::Request,
        control_flags(),
        0,
        0,
        50,
        serde_json::to_vec(&ModuleControlRequest::HealthCheck {}).unwrap(),
    )
    .unwrap();
    handle_frame(health, &tx, &state).await.unwrap();
    let reply = rx.recv().await.unwrap();
    let ModuleControlResponse::HealthCheck {
        status,
        detail,
        metrics,
        ..
    } = serde_json::from_slice(&reply.body).unwrap()
    else {
        panic!("health reply")
    };
    assert_eq!(status, HealthStatus::Degraded);
    assert!(detail.unwrap().contains(&hex16(&id)));
    let metrics = metrics.unwrap();
    assert_eq!(metrics["unrecoveredRestoreRuns"], 1);
    assert_eq!(
        metrics["restoreRecoveryFailures"][0]["restoreId"],
        hex16(&id)
    );
    let (channel, epoch) = (7, 1);
    let bind = crate::test_support::desktop_management_bind_frame_at(channel, epoch);
    handle_frame(bind, &tx, &state).await.unwrap();
    let ack = rx.recv().await.unwrap();
    assert_eq!(ack.header.ty, FrameType::Response);
    assert!(matches!(
        serde_json::from_slice::<ModuleControlResponse>(&ack.body).unwrap(),
        ModuleControlResponse::RouteBindAck {}
    ));
    for method in MANAGEMENT_OPS {
        let flags = if matches!(
            *method,
            jobs::WATCH | backup_app::watch::WATCH | session_door::OFFSETS_WATCH
        ) {
            subc_protocol::Flags(control_flags().0 | subc_protocol::FLAG_SUBSCRIPTION)
        } else {
            control_flags()
        };
        let job_id = if matches!(*method, jobs::EXPORT_STATUS | jobs::EXPORT_CANCEL) {
            export_job
        } else {
            restore_job
        };
        let request = Frame::build(
            FrameType::Request,
            flags,
            channel,
            epoch,
            51,
            serde_json::to_vec(&json!({"method":method,"params":{
                "workerUrl": cloud.url,
                "jobId": hex16(&job_id),
            }}))
            .unwrap(),
        )
        .unwrap();
        handle_management_request(request, &tx, &state)
            .await
            .unwrap();
        let reply = rx.recv().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        match *method {
            BACKUP_STATUS_OP => {
                assert_eq!(reply.header.ty, FrameType::Response);
                assert_eq!(body["result"]["unrecoveredRestoreRuns"], 1);
                assert!(body["result"]["cloudStateError"]
                    .as_str()
                    .unwrap()
                    .contains(&hex16(&id)));
            }
            BACKUP_OVERVIEW_OP => {
                assert_eq!(reply.header.ty, FrameType::Response);
                let overview = &body["result"];
                assert_eq!(overview["state"], "failing");
                assert_eq!(overview["code"], "restore_recovery_pending");
                assert!(overview["sentence"].as_str().unwrap().contains(&hex16(&id)));
                assert_eq!(overview["usedBytes"], 42);
                assert_eq!(overview["limitBytes"], 100);
            }
            BACKUP_COMPUTERS_OP => {
                assert_eq!(reply.header.ty, FrameType::Response);
                assert_eq!(body["result"]["items"][0]["thisComputer"], true);
            }
            backup_app::history::HISTORY => {
                assert_eq!(reply.header.ty, FrameType::Response);
                assert_eq!(body["result"]["items"], json!([]));
            }
            jobs::RESTORE_STATUS | jobs::EXPORT_STATUS => {
                assert_eq!(reply.header.ty, FrameType::Response, "{method}");
                assert_eq!(body["result"]["phase"], "done", "{method}");
            }
            jobs::WATCH => {
                assert_eq!(reply.header.ty, FrameType::StreamData);
                assert_eq!(body["phase"], "done");
                assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::StreamEnd);
            }
            // Only another computer may call these two, and this caller isn't one.
            // The join's own tests check what that computer gets.
            crate::backup_join::REQUEST | crate::backup_join::STATUS => {
                assert_eq!(body["code"], "caller_forbidden", "{method}");
            }
            _ => {
                assert_eq!(reply.header.ty, FrameType::Error, "{method}");
                assert_eq!(body["code"], "restore_recovery_pending", "{method}");
                assert!(body["message"].as_str().unwrap().contains(&hex16(&id)));
            }
        }
    }
    {
        let requests = cloud.requests.lock().unwrap();
        assert!(
            requests.is_empty(),
            "cloud requests during recovery: {requests:?}"
        );
    }
    {
        state.session_routes.lock().unwrap().insert(
            8,
            session_door::Binding {
                epoch: 1,
                principal: None,
                scoped: false,
            },
        );
        let request = Frame::build(
            FrameType::Request,
            control_flags(),
            8,
            1,
            52,
            b"{}".to_vec(),
        )
        .unwrap();
        handle_frame(request, &tx, &state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(body["code"], "restore_recovery_pending");
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn legacy_and_shared_restore_plans_recover_every_crash_state() {
    let _kdf_slot = crate::test_support::kdf();
    for shared in [false, true] {
        for (index, phase) in [
            "prepared",
            "installing",
            "installed",
            "validated_offline",
            "committed",
        ]
        .into_iter()
        .enumerate()
        {
            let restore_id = [0xA0 + index as u8; 16];
            let (path, descriptor, live) =
                startup_restore_fixture(restore_id, phase, phase != "prepared", true);
            if phase == "installing" {
                let temp = path
                    .join("restore")
                    .join(hex16(&restore_id))
                    .join("tmp/configs_tree");
                std::fs::create_dir_all(temp.parent().unwrap()).unwrap();
                std::fs::rename(&live, temp).unwrap();
            }
            let conn = rusqlite::Connection::open(path.join("store.db")).unwrap();
            // Use the same preimage proof in the legacy row and shared formats.
            let blob: Vec<u8> = conn
                .query_row(
                    "SELECT detail_blob FROM restore_journal WHERE restore_id=?1",
                    [restore_id],
                    |row| row.get(0),
                )
                .unwrap();
            if shared {
                let preparation =
                    serde_json::to_vec(&startup_restore_proofs("configs/tree").1).unwrap();
                conn.execute(
                        "INSERT INTO restore_run_details(restore_id,detail_blob,plan_recorded) VALUES(?1,?2,1)",
                        rusqlite::params![restore_id,blob],
                    ).unwrap();
                conn.execute(
                    "UPDATE restore_journal SET detail_blob=?2 WHERE restore_id=?1",
                    rusqlite::params![restore_id, preparation],
                )
                .unwrap();
            } else {
                conn.execute(
                    "UPDATE restore_journal SET detail_blob=?2 WHERE restore_id=?1",
                    rusqlite::params![restore_id, blob],
                )
                .unwrap();
            }
            drop(conn);
            let state = startup_restore_state(&path, &descriptor);
            state.recover_pending_restore_runs().unwrap();
            // Old rows can prove the original but not that live is prepared.
            let ambiguous = !shared && matches!(phase, "installed" | "validated_offline");
            let expected: &[u8] = if ambiguous || matches!(phase, "prepared" | "committed") {
                b"restored data"
            } else {
                b"pre-restore data"
            };
            assert_eq!(
                std::fs::read(live.join("data.bin")).unwrap(),
                expected,
                "shared={shared} phase={phase}"
            );
            let rows = state
                .store
                .as_ref()
                .unwrap()
                .restore_rows(restore_id)
                .unwrap();
            assert_eq!(
                rows[0].state,
                match phase {
                    "prepared" => "prepared",
                    "committed" => "committed",
                    _ if ambiguous => phase,
                    _ => "rolled_back",
                }
            );
            if ambiguous {
                let undo = path
                    .join("restore")
                    .join(hex16(&restore_id))
                    .join("undo/configs_tree/data.bin");
                assert_eq!(std::fs::read(undo).unwrap(), b"pre-restore data");
            }
            drop(state);
            std::fs::remove_dir_all(path).unwrap();
        }
    }
}

#[test]
fn target_sibling_journal_recovers_every_crash_state_and_expires_backups() {
    let _kdf_slot = crate::test_support::kdf();
    for (index, phase) in [
        "prepared",
        "installing",
        "installed",
        "validated_offline",
        "committed",
    ]
    .into_iter()
    .enumerate()
    {
        let restore_id = [0xD0 + index as u8; 16];
        let parked = phase != "prepared";
        let (path, descriptor, live) = startup_restore_fixture(restore_id, phase, parked, true);
        let scratch = engram_core::restore::target_scratch_dir(&live, &hex16(&restore_id)).unwrap();
        let legacy = path.join("restore").join(hex16(&restore_id));
        if parked {
            std::fs::rename(&legacy, &scratch).unwrap();
            if phase == "installing" {
                let temp = scratch.join("tmp/configs_tree");
                std::fs::create_dir_all(temp.parent().unwrap()).unwrap();
                std::fs::rename(&live, temp).unwrap();
            }
        } else {
            std::fs::create_dir_all(scratch.join("tmp/configs_tree")).unwrap();
            std::fs::write(scratch.join("tmp/configs_tree/plaintext"), b"prepared").unwrap();
        }
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        let row = store.restore_rows(restore_id).unwrap().remove(0);
        let mut detail: RestoreJournalDetail =
            serde_json::from_slice(row.detail_blob.as_ref().unwrap()).unwrap();
        detail
            .scratch_dirs
            .insert(row.entry_id.clone(), scratch.clone());
        seed_shared_startup_restore(&store, restore_id, &row.entry_id, detail, phase);
        drop(store);
        let state = startup_restore_state(&path, &descriptor);
        state.recover_pending_restore_runs().unwrap();
        state.reclaim_prepared_restore_entry_temp_dirs();
        state.resolve_abandoned_prepared_restore_runs();
        let rows = state
            .store
            .as_ref()
            .unwrap()
            .restore_rows(restore_id)
            .unwrap();
        assert_eq!(
            rows[0].state,
            if phase == "committed" {
                "committed"
            } else {
                "rolled_back"
            },
            "{phase}"
        );
        if phase == "committed" {
            let backup = path.join("restore-backups").join(hex16(&restore_id));
            let copy = backup.join("configs_tree/data.bin");
            assert_eq!(std::fs::read(&copy).unwrap(), b"pre-restore data");
            assert_eq!(
                std::fs::read(live.join("data.bin")).unwrap(),
                b"restored data"
            );
            assert_eq!(
                state.pre_restore_copies_status(&state.restore_run_statuses())[0]["path"],
                backup.to_string_lossy().as_ref()
            );
            state.sweep_restore_retention(unix_now_secs());
            assert!(copy.exists());
            sweep_expired_copies(
                &state,
                unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1,
            );
            assert!(!scratch.exists());
            assert!(state
                .store
                .as_ref()
                .unwrap()
                .restore_rows(restore_id)
                .unwrap()
                .is_empty());
        } else if parked {
            assert_eq!(
                std::fs::read(live.join("data.bin")).unwrap(),
                b"pre-restore data",
                "{phase}"
            );
        } else {
            assert!(!scratch.join("tmp/configs_tree").exists());
            assert_eq!(
                std::fs::read(live.join("data.bin")).unwrap(),
                b"restored data"
            );
        }
    }
}

#[test]
fn target_sibling_retained_copy_expires_only_after_seven_days() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xD9; 16];
    let (path, descriptor, live) = startup_restore_fixture(restore_id, "committed", false, true);
    let scratch = engram_core::restore::target_scratch_dir(&live, &hex16(&restore_id)).unwrap();
    let copy = scratch.join("restore-backups/configs_tree/data.bin");
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::write(&copy, b"external pre-restore copy").unwrap();
    let state = startup_restore_state(&path, &descriptor);
    let store = state.store.as_ref().unwrap();
    let mut row = store.restore_rows(restore_id).unwrap().remove(0);
    let mut detail: RestoreJournalDetail =
        serde_json::from_slice(row.detail_blob.as_ref().unwrap()).unwrap();
    detail
        .scratch_dirs
        .insert(row.entry_id.clone(), scratch.clone());
    row.detail_blob = Some(serde_json::to_vec(&detail).unwrap());
    store.put_restore_state(&row).unwrap();
    assert_eq!(
        state.pre_restore_copies_status(&state.restore_run_statuses())[0]["path"],
        scratch.join("restore-backups").to_string_lossy().as_ref()
    );
    state.sweep_restore_retention(unix_now_secs());
    assert!(copy.exists());
    assert!(!store.restore_rows(restore_id).unwrap().is_empty());
    let sweep = sweep_expired_copies(
        &state,
        unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1,
    );
    assert_eq!(
        sweep.removed_pre_restore_copies,
        vec![scratch.join("restore-backups")]
    );
    assert!(!scratch.exists());
    assert!(store.restore_rows(restore_id).unwrap().is_empty());
}

/// Kept originals of `count` entries, each beside its own target, in one
/// committed run that recorded `keepBackup: true`.
fn committed_run_with_sibling_copies(
    path: &std::path::Path,
    store: &engram_store::EngramStore,
    restore_id: [u8; 16],
    count: usize,
) -> std::collections::BTreeSet<PathBuf> {
    use engram_core::restore::{PreparedEntry, RestoreJournal, RestoreState};
    let mut detail = RestoreJournalDetail {
        paths: None,
        target_root: path.join("restore-target"),
        keep_backup: true,
        consented_plan: Vec::new(),
        scratch_dirs: Default::default(),
        targets: Default::default(),
        preparations: Default::default(),
        damaged: Default::default(),
    };
    let ids: Vec<_> = (0..count).map(|n| format!("configs/tree{n}")).collect();
    let mut copies = std::collections::BTreeSet::new();
    for id in &ids {
        let key = engram_core::restore::restore_entry_key(id).unwrap();
        let target = path.join("restore-target").join(&key);
        let scratch =
            engram_core::restore::target_scratch_dir(&target, &hex16(&restore_id)).unwrap();
        let copy = scratch.join("restore-backups");
        std::fs::create_dir_all(copy.join(&key)).unwrap();
        std::fs::write(copy.join(&key).join("data.bin"), b"original").unwrap();
        detail.targets.insert(id.clone(), target);
        detail.scratch_dirs.insert(id.clone(), scratch);
        copies.insert(copy);
    }
    assert_eq!(copies.len(), count);
    let mut journal = StoreJournal {
        job: None,
        origin: None,
        store,
        restore_id,
        detail,
    };
    for id in &ids {
        journal
            .record_preparation(id, RestoreState::Prepared, PreparedEntry::default())
            .unwrap();
        journal.record(id, RestoreState::Committed).unwrap();
    }
    copies
}

#[test]
fn restore_housekeeping_reuses_finished_locations_but_rereads_states() {
    use rusqlite::trace::TraceEvent;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _kdf_slot = crate::test_support::kdf();
    for count in [1, 12] {
        let id = [0xDA; 16];
        let (path, descriptor, _) = startup_restore_fixture([0xDB; 16], "committed", false, true);
        let state = startup_restore_state(&path, &descriptor);
        let store = state.store.as_ref().unwrap();
        store.delete_restore_run([0xDB; 16]).unwrap();
        let copies = committed_run_with_sibling_copies(&path, store, id, count);

        let reads = |run: &mut dyn FnMut()| {
            let details = Arc::new(AtomicUsize::new(0));
            let states = Arc::new(AtomicUsize::new(0));
            let observed = Arc::clone(&details);
            let observed_states = Arc::clone(&states);
            store
                .with_test_sql_trace(
                    move |event| {
                        if let TraceEvent::Stmt(_, sql) = event {
                            if sql.contains("SELECT detail_blob FROM restore_run_details") {
                                observed.fetch_add(1, Ordering::Relaxed);
                            }
                            if sql.contains("SELECT entry_id, state") {
                                observed_states.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    },
                    run,
                )
                .unwrap();
            (
                details.load(Ordering::Relaxed),
                states.load(Ordering::Relaxed),
            )
        };

        let mut status = json!(null);
        let status_reads = reads(&mut || {
            let runs = state.restore_run_statuses();
            status = state.pre_restore_copies_status(&runs);
            assert_eq!(state.unconsented_restore_copies_status(&runs), json!([]));
        });
        assert_eq!(status_reads, (1, 1), "{count} copies on the first pass");
        assert_eq!(
            reads(&mut || {
                state.restore_run_statuses().unwrap();
            }),
            (0, 1),
            "{count} copies on the next status pass"
        );
        let status = status.as_array().unwrap();
        assert_eq!(status.len(), count);
        for copy in status {
            assert_eq!(copy["runState"], "committed");
            assert!(copy["expiresUnix"].is_number());
            assert!(copy["retentionError"].is_null());
        }

        let expired = unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1;
        let mut sweep = RestoreRetentionSweep::default();
        for look in [expired, expired + EXPIRED_COPY_SECOND_LOOK_SECS] {
            assert!(sweep.removed_pre_restore_copies.is_empty());
            let sweep_reads = reads(&mut || sweep = state.sweep_restore_retention(look));
            assert_eq!(sweep_reads, (0, 1), "{count} copies on the retention pass");
        }
        assert_eq!(
            std::collections::BTreeSet::from_iter(sweep.removed_pre_restore_copies),
            copies
        );
        assert_eq!(sweep.pruned_runs, [id]);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn expired_originals_are_not_forgotten_when_their_drive_is_missing() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = [0xDB; 16];
    let id = [0xD9; 16];
    let (path, descriptor, _) = startup_restore_fixture(fixture, "committed", false, true);
    let state = startup_restore_state(&path, &descriptor);
    let store = state.store.as_ref().unwrap();
    store.delete_restore_run(fixture).unwrap();
    let copies = committed_run_with_sibling_copies(&path, store, id, 1);
    let copy = copies.first().unwrap();
    let parent = copy.parent().unwrap().parent().unwrap();
    let unplugged = path.join("unplugged");
    std::fs::rename(parent, &unplugged).unwrap();

    let expired = restore_run_last_updated(&state, id) + PRE_RESTORE_COPY_RETENTION_SECS;
    let sweep = sweep_expired_copies(&state, expired);
    assert!(sweep.pruned_runs.is_empty());
    std::fs::rename(&unplugged, parent).unwrap();
    assert!(copy.is_dir());
    let sweep = state.sweep_restore_retention(expired + 2 * EXPIRED_COPY_SECOND_LOOK_SECS);
    assert_eq!(sweep.removed_pre_restore_copies, vec![copy.clone()]);
    assert_eq!(sweep.pruned_runs, [id]);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// Runs of older versions record the consent in every row. One row that says no
/// keeps the originals of the whole run.
#[test]
fn legacy_copy_is_kept_when_one_entry_did_not_agree_to_its_removal() {
    let _kdf_slot = crate::test_support::kdf();
    let id = [0xDC; 16];
    let (path, descriptor, _) = startup_restore_fixture(id, "committed", false, true);
    add_startup_restore_row(&descriptor, id, "other/tree", "committed");
    let copy = plant_pre_restore_copy(&path, id);
    let state = startup_restore_state(&path, &descriptor);
    let store = state.store.as_ref().unwrap();
    let mut row = store.restore_rows(id).unwrap().pop().unwrap();
    assert_eq!(row.entry_id, "other/tree");
    let mut detail: RestoreJournalDetail =
        serde_json::from_slice(row.detail_blob.as_ref().unwrap()).unwrap();
    detail.keep_backup = false;
    row.detail_blob = Some(serde_json::to_vec(&detail).unwrap());
    store.put_restore_state(&row).unwrap();

    let status = state.pre_restore_copies_status(&state.restore_run_statuses());
    assert!(status[0]["expiresUnix"].is_null());
    assert!(status[0]["retentionError"].is_null());
    let sweep = sweep_expired_copies(
        &state,
        unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1,
    );
    assert!(sweep.removed_pre_restore_copies.is_empty());
    assert_single_file(&copy.join("configs_tree"), "data.bin", b"pre-restore data");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn unjournaled_restore_work_with_parked_data_is_not_reclaimed() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xBE; 16];
    let (path, descriptor, _) = startup_restore_fixture(restore_id, "installing", true, true);
    let state = startup_restore_state(&path, &descriptor);
    state
        .store
        .as_ref()
        .unwrap()
        .delete_restore_run(restore_id)
        .unwrap();
    let undo = path
        .join("restore")
        .join(hex16(&restore_id))
        .join("undo/configs_tree/data.bin");
    assert!(state.reclaim_preinstall_restore_work_dirs().is_empty());
    assert_eq!(std::fs::read(&undo).unwrap(), b"pre-restore data");
}

#[test]
fn store_journal_read_failure_is_not_an_empty_success() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::restore::RestoreJournal;
    let restore_id = [0xBF; 16];
    let (path, descriptor, _) = startup_restore_fixture(restore_id, "prepared", false, true);
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    let detail = serde_json::from_slice(
        &store.restore_rows(restore_id).unwrap()[0]
            .detail_blob
            .clone()
            .unwrap(),
    )
    .unwrap();
    let journal = StoreJournal {
        job: None,
        origin: None,
        store: &store,
        restore_id,
        detail,
    };
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .execute_batch("DROP TABLE restore_journal")
        .unwrap();
    assert!(journal.try_states().is_err());
}

#[test]
fn mixed_committed_and_prepared_run_resolves_after_temp_reclaim() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xC1; 16];
    let (path, descriptor, _) = startup_restore_fixture(restore_id, "committed", false, true);
    add_startup_restore_row(&descriptor, restore_id, "other/tree", "prepared");
    let temp = path
        .join("restore")
        .join(hex16(&restore_id))
        .join("tmp/other_tree/file");
    std::fs::create_dir_all(temp.parent().unwrap()).unwrap();
    std::fs::write(&temp, b"prepared").unwrap();
    let state = startup_restore_state(&path, &descriptor);
    assert_eq!(state.reclaim_prepared_restore_entry_temp_dirs().len(), 1);
    assert_eq!(
        state.resolve_abandoned_prepared_restore_runs(),
        vec![restore_id]
    );
    let rows = state
        .store
        .as_ref()
        .unwrap()
        .restore_rows(restore_id)
        .unwrap();
    assert_eq!(
        rows.iter()
            .find(|row| row.entry_id == "configs/tree")
            .unwrap()
            .state,
        "committed"
    );
    assert_eq!(
        rows.iter()
            .find(|row| row.entry_id == "other/tree")
            .unwrap()
            .state,
        "rolled_back"
    );
    assert_eq!(
        state
            .sweep_restore_retention(unix_now_secs())
            .removed_work_dirs
            .len(),
        1
    );
}

#[test]
fn legacy_unconsented_restore_copy_is_never_swept() {
    let _kdf_slot = crate::test_support::kdf();
    assert_legacy_safety_copy_never_expires(false);
}

#[test]
fn legacy_restore_copy_with_unreadable_consent_is_never_swept() {
    let _kdf_slot = crate::test_support::kdf();
    assert_legacy_safety_copy_never_expires(true);
}

#[test]
fn recorded_keep_backup_copy_expires_after_retention() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xC4; 16];
    let (path, descriptor, _) = startup_restore_fixture(restore_id, "committed", false, true);
    let state = startup_restore_state(&path, &descriptor);
    let backup = path.join("restore-backups").join(hex16(&restore_id));
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::write(backup.join("original"), b"consented copy").unwrap();
    assert!(
        state.pre_restore_copies_status(&state.restore_run_statuses())[0]["expiresUnix"]
            .is_number()
    );
    assert_eq!(
        sweep_expired_copies(
            &state,
            unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1
        )
        .removed_pre_restore_copies,
        vec![backup.clone()]
    );
    assert!(!backup.exists());
}

#[test]
fn unconsented_restore_copies_are_visible_with_size_creation_and_no_expiry() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xC5; 16];
    let (path, descriptor, _) = startup_restore_fixture(restore_id, "committed", false, true);
    let state = startup_restore_state(&path, &descriptor);
    let backup = path.join("restore-unconsented").join(hex16(&restore_id));
    std::fs::create_dir_all(backup.join("entry")).unwrap();
    std::fs::write(backup.join("entry/private"), b"secret").unwrap();
    let status = state.unconsented_restore_copies_status(&state.restore_run_statuses());
    assert_eq!(status[0]["restoreId"], hex16(&restore_id));
    assert_eq!(status[0]["path"], backup.to_string_lossy().as_ref());
    assert_eq!(status[0]["sizeBytes"], 6);
    assert!(status[0]["createdUnix"].is_number() || status[0]["createdError"].is_string());
    assert!(status[0]["expiresUnix"].is_null());
    sweep_expired_copies(
        &state,
        unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1,
    );
    assert_eq!(
        std::fs::read(backup.join("entry/private")).unwrap(),
        b"secret"
    );
}

#[tokio::test]
async fn startup_recovers_workspace_targets_without_current_workspace_config() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xC9; 16];
    let (path, descriptor, legacy_live) =
        startup_restore_fixture(restore_id, "installed", true, true);
    let live = path.join("Projects/repo/.cortexkit/internal-docs");
    std::fs::create_dir_all(live.parent().unwrap()).unwrap();
    std::fs::rename(&legacy_live, &live).unwrap();
    let id = "workspace/Projects/repo/internal-docs";
    let key = "workspace_Projects_repo_internal-docs";
    let scratch = engram_core::restore::target_scratch_dir(&live, &hex16(&restore_id)).unwrap();
    std::fs::create_dir_all(scratch.join("undo")).unwrap();
    std::fs::rename(
        path.join("restore")
            .join(hex16(&restore_id))
            .join("undo/configs_tree"),
        scratch.join("undo").join(key),
    )
    .unwrap();
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    let detail = RestoreJournalDetail {
        paths: None,
        target_root: path.join("wrong-legacy-destination"),
        keep_backup: true,
        consented_plan: Vec::new(),
        scratch_dirs: std::collections::BTreeMap::from([(id.into(), scratch.clone())]),
        targets: std::collections::BTreeMap::from([(id.into(), live.clone())]),
        preparations: Default::default(),
        damaged: Default::default(),
    };
    seed_shared_startup_restore(&store, restore_id, id, detail, "installed");
    drop(store);
    drive_production_startup(&descriptor).await;
    assert_eq!(
        std::fs::read(live.join("data.bin")).unwrap(),
        b"pre-restore data",
        "boot recovery must roll back the journaled workspace target"
    );
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    assert_eq!(
        store.restore_rows(restore_id).unwrap()[0].state,
        "rolled_back"
    );
    assert!(!path.join("wrong-legacy-destination").exists());
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[tokio::test]
async fn production_startup_tightens_existing_data_containers() {
    let _kdf_slot = crate::test_support::kdf();
    use std::os::unix::fs::PermissionsExt;
    let (path, descriptor, _) = startup_restore_fixture([0x83; 16], "committed", false, true);
    let directories = [
        path.join("staging/generation"),
        path.join("restore-backups/run"),
    ];
    for dir in &directories {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            dir.parent().unwrap(),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    let original = directories[1].join("original");
    std::fs::write(&original, b"original").unwrap();
    std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o644)).unwrap();
    drive_production_startup(&descriptor).await;
    for dir in &directories {
        assert_eq!(
            std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(dir.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
    assert_eq!(
        std::fs::metadata(original).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(private_data::tighten_directories(&path).unwrap().is_empty());
    std::fs::remove_dir_all(path).unwrap();
}

#[tokio::test]
async fn startup_removes_prepared_but_preserves_unjournaled_restore_work_trees() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA0; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "prepared", false, true);
    let prepared_work = path.join("restore").join(hex16(&restore_id));
    let prepared_file = prepared_work.join("tmp/configs_tree/data.bin");
    std::fs::create_dir_all(prepared_file.parent().unwrap()).unwrap();
    std::fs::write(&prepared_file, b"decrypted prepared data").unwrap();
    let unjournaled_work = path.join("restore").join(hex16(&[0xA4; 16]));
    std::fs::create_dir_all(unjournaled_work.join("tmp/configs_tree")).unwrap();
    std::fs::write(
        unjournaled_work.join("tmp/configs_tree/partial"),
        b"decrypted partial data",
    )
    .unwrap();
    let live_before = std::fs::read(live_entry.join("data.bin")).unwrap();

    drive_production_startup(&descriptor).await;

    assert!(
        !prepared_work.exists() && unjournaled_work.exists(),
        "only positive journal evidence authorizes removing a whole work tree"
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        live_before,
        "reclaiming pre-install scratch must not modify the live target"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_reclaims_prepared_sibling_and_retains_ambiguous_installing_trees() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA5; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "installing", true, true);
    let prepared_entry = "secrets/second";
    add_startup_restore_row(&descriptor, restore_id, prepared_entry, "prepared");
    let work_dir = path.join("restore").join(hex16(&restore_id));
    let prepared_temp_root = work_dir.join("tmp/secrets_second");
    let prepared_temp = prepared_temp_root.join("data.bin");
    std::fs::create_dir_all(&prepared_temp_root).unwrap();
    std::fs::write(&prepared_temp, b"decrypted second entry").unwrap();
    let installing_undo = work_dir.join("undo/configs_tree");
    assert_eq!(
        std::fs::read(installing_undo.join("data.bin")).unwrap(),
        b"pre-restore data"
    );

    production_startup_result(&descriptor).await.unwrap();
    assert!(
        !prepared_temp_root.exists(),
        "startup may reclaim an independent Prepared sibling while retaining ambiguous trees"
    );
    assert!(
        !live_entry.parent().unwrap().join("secrets_second").exists(),
        "reclaim must not install the Prepared sibling"
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "Installing does not prove whether this live tree came from the swap or an owner"
    );
    assert_eq!(
        std::fs::read(installing_undo.join("data.bin")).unwrap(),
        b"pre-restore data",
        "ambiguous recovery must retain the parked original beside the live tree"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_reclaims_prepared_sibling_when_committed_entry_skips_recovery() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA6; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "committed", false, true);
    let prepared_entry = "secrets/second";
    add_startup_restore_row(&descriptor, restore_id, prepared_entry, "prepared");
    let work_dir = path.join("restore").join(hex16(&restore_id));
    let prepared_temp_root = work_dir.join("tmp/secrets_second");
    let prepared_temp = prepared_temp_root.join("data.bin");
    std::fs::create_dir_all(&prepared_temp_root).unwrap();
    std::fs::write(&prepared_temp, b"decrypted second entry").unwrap();
    let retained_backup = path
        .join("restore-backups")
        .join(hex16(&restore_id))
        .join("configs_tree/data.bin");
    std::fs::create_dir_all(retained_backup.parent().unwrap()).unwrap();
    std::fs::write(&retained_backup, b"retired pre-restore data").unwrap();

    drive_production_startup(&descriptor).await;

    assert!(
        !prepared_temp_root.exists(),
        "startup must reclaim the Prepared temp tree even when recovery skips the run"
    );
    assert!(
            !work_dir.exists(),
            "after resolving the abandoned Prepared sibling, the empty finished work directory can be removed"
        );
    assert_eq!(
        std::fs::read(&retained_backup).unwrap(),
        b"retired pre-restore data",
        "the committed sibling's retained backup must remain untouched"
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "the committed sibling must remain live"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn prepared_entry_reclaim_preserves_mid_install_work_and_undo() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA7; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "installing", true, true);
    let work_dir = path.join("restore").join(hex16(&restore_id));
    std::fs::remove_dir_all(&live_entry).unwrap();
    let installing_temp = work_dir.join("tmp/configs_tree/data.bin");
    std::fs::create_dir_all(installing_temp.parent().unwrap()).unwrap();
    std::fs::write(&installing_temp, b"prepared replacement").unwrap();
    let installing_undo = work_dir.join("undo/configs_tree/data.bin");
    let state = startup_restore_state(&path, &descriptor);

    assert!(state.reclaim_preinstall_restore_work_dirs().is_empty());
    assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
    assert!(work_dir.is_dir(), "mid-install work must remain reachable");
    assert_eq!(
        std::fs::read(&installing_temp).unwrap(),
        b"prepared replacement",
        "Installing is not safe to reclaim even while its temp tree exists"
    );
    assert_eq!(
        std::fs::read(&installing_undo).unwrap(),
        b"pre-restore data",
        "the parked original may be the user's only pre-restore copy"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_skips_committed_legacy_invalid_run_with_no_undo_root() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAA; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "rolled_back", false, false);
    add_startup_restore_row(&descriptor, restore_id, "legacy\\entry", "committed");
    let work_dir = path.join("restore").join(hex16(&restore_id));
    let witness = work_dir.join("recovery-witness");
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::write(&witness, b"must remain untouched").unwrap();
    let live_before = std::fs::read(live_entry.join("data.bin")).unwrap();

    production_startup_result(&descriptor).await.unwrap();

    assert!(
        !work_dir.join("undo").exists(),
        "the fixture must keep the undo root absent"
    );
    assert_eq!(std::fs::read(&witness).unwrap(), b"must remain untouched");
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        live_before,
        "a committed run with no undo must not touch the live tree"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restore_startup_quarantines_active_run_with_legacy_invalid_entry_id() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAB; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "rolled_back", false, true);
    add_startup_restore_row(&descriptor, restore_id, "legacy\\entry", "installing");
    let work_dir = path.join("restore").join(hex16(&restore_id));
    let witness = work_dir.join("recovery-witness");
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::write(&witness, b"must remain quarantined").unwrap();

    let state = startup_restore_state(&path, &descriptor);
    let error = state
        .recover_pending_restore_runs()
        .err()
        .expect("recovery must refuse this run");

    assert!(error.to_string().contains("unsafe or aliasing entry IDs"));
    assert!(!boot_recovery_allows_work(&state, Err(error)).unwrap());
    drop(state);
    production_startup_result(&descriptor).await.unwrap();
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "an invalid active row must halt before rollback"
    );
    assert_eq!(std::fs::read(&witness).unwrap(), b"must remain quarantined");
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restore_startup_quarantines_committed_invalid_run_with_nonempty_undo_root() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAC; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "rolled_back", false, true);
    add_startup_restore_row(&descriptor, restore_id, "legacy\\entry", "committed");
    let undo_witness = path
        .join("restore")
        .join(hex16(&restore_id))
        .join("undo/legacy-witness/data.bin");
    std::fs::create_dir_all(undo_witness.parent().unwrap()).unwrap();
    std::fs::write(&undo_witness, b"parked data").unwrap();

    let state = startup_restore_state(&path, &descriptor);
    let error = state
        .recover_pending_restore_runs()
        .err()
        .expect("recovery must refuse this run");

    assert!(error.to_string().contains("unsafe or aliasing entry IDs"));
    assert!(!boot_recovery_allows_work(&state, Err(error)).unwrap());
    drop(state);
    production_startup_result(&descriptor).await.unwrap();
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "an invalid committed row with undo must halt before cleanup"
    );
    assert_eq!(std::fs::read(&undo_witness).unwrap(), b"parked data");
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restore_startup_quarantines_committed_run_when_undo_root_cannot_be_enumerated() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAD; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "committed", false, true);
    let undo_root = path.join("restore").join(hex16(&restore_id)).join("undo");
    std::fs::create_dir_all(undo_root.parent().unwrap()).unwrap();
    std::fs::write(&undo_root, b"not a directory").unwrap();

    let state = startup_restore_state(&path, &descriptor);
    let error = state
        .recover_pending_restore_runs()
        .err()
        .expect("recovery must refuse this run");

    assert!(error
        .to_string()
        .contains("inspect restore run adadadadadadadadadadadadadadadad undo root"));
    assert!(!boot_recovery_allows_work(&state, Err(error)).unwrap());
    drop(state);
    production_startup_result(&descriptor).await.unwrap();
    assert_eq!(std::fs::read(&undo_root).unwrap(), b"not a directory");
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "an uninspectable undo root must fail closed before cleanup"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_refuses_hostile_journal_rows_before_reclaim_or_recovery() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA8; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "installing", true, true);
    add_startup_restore_row(&descriptor, restore_id, "..", "prepared");
    let work_dir = path.join("restore").join(hex16(&restore_id));
    let undo = work_dir.join("undo/configs_tree/data.bin");
    let scratch = work_dir.join("tmp/hostile-row-witness");
    std::fs::create_dir_all(scratch.parent().unwrap()).unwrap();
    std::fs::write(&scratch, b"must remain quarantined").unwrap();
    let state = startup_restore_state(&path, &descriptor);

    assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
    let error = match state.recover_pending_restore_runs() {
        Err(error) => error,
        Ok(_) => panic!("unsafe journal rows must refuse recovery"),
    };

    assert!(error.to_string().contains("unsafe or aliasing entry IDs"));
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "invalid legacy rows must block rather than start rollback"
    );
    assert_eq!(std::fs::read(&undo).unwrap(), b"pre-restore data");
    assert_eq!(std::fs::read(&scratch).unwrap(), b"must remain quarantined");

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_refuses_aliasing_journal_rows_before_reclaim_or_recovery() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA9; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "installing", true, true);
    add_startup_restore_row(&descriptor, restore_id, "configs_tree", "prepared");
    let work_dir = path.join("restore").join(hex16(&restore_id));
    let undo = work_dir.join("undo/configs_tree/data.bin");
    let shared_temp = work_dir.join("tmp/configs_tree/data.bin");
    std::fs::create_dir_all(shared_temp.parent().unwrap()).unwrap();
    std::fs::write(&shared_temp, b"ambiguous prepared data").unwrap();
    let state = startup_restore_state(&path, &descriptor);

    assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
    let error = match state.recover_pending_restore_runs() {
        Err(error) => error,
        Ok(_) => panic!("unsafe journal rows must refuse recovery"),
    };

    assert!(error.to_string().contains("EntryKeyCollision"));
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "an aliasing legacy run must not partially recover"
    );
    assert_eq!(std::fs::read(&undo).unwrap(), b"pre-restore data");
    assert_eq!(
        std::fs::read(&shared_temp).unwrap(),
        b"ambiguous prepared data"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_refuses_case_folded_journal_rows_before_reclaim_or_recovery() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAA; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "installing", true, true);
    add_startup_restore_row(&descriptor, restore_id, "Case/Entry", "prepared");
    add_startup_restore_row(&descriptor, restore_id, "case/entry", "prepared");
    let work_dir = path.join("restore").join(hex16(&restore_id));
    let undo = work_dir.join("undo/configs_tree/data.bin");
    let prepared_witness = work_dir.join("tmp/Case_Entry/data.bin");
    std::fs::create_dir_all(prepared_witness.parent().unwrap()).unwrap();
    std::fs::write(&prepared_witness, b"must remain quarantined").unwrap();
    let state = startup_restore_state(&path, &descriptor);

    assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
    let error = match state.recover_pending_restore_runs() {
        Err(error) => error,
        Ok(_) => panic!("case-folded journal rows must refuse recovery"),
    };

    let message = error.to_string();
    assert!(message.contains("EntryKeyCollision"), "{message}");
    assert!(
        message.contains("Case/Entry") && message.contains("case/entry"),
        "the folded-key refusal must name both journal rows: {message}"
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "validation must run before rollback mutates the live tree"
    );
    assert_eq!(std::fs::read(&undo).unwrap(), b"pre-restore data");
    assert_eq!(
        std::fs::read(&prepared_witness).unwrap(),
        b"must remain quarantined",
        "validation must run before Prepared temp reclamation"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_rolls_back_installed_restore_to_pre_restore_bytes() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA1; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "installed", true, true);
    upgrade_startup_fixture_to_shared(&descriptor, restore_id);

    drive_production_startup(&descriptor).await;

    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"pre-restore data",
        "startup must put the parked pre-restore bytes back in the live tree"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_reclaims_finished_restore_scratch_after_undo_park() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA9; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "installing", true, true);
    upgrade_startup_fixture_to_shared(&descriptor, restore_id);
    let work = path.join("restore").join(hex16(&restore_id));
    let temp = work.join("tmp/configs_tree");
    std::fs::create_dir_all(temp.parent().unwrap()).unwrap();
    std::fs::rename(&live_entry, &temp).unwrap();

    drive_production_startup(&descriptor).await;

    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"pre-restore data"
    );
    assert!(!work.exists(), "finished restore scratch should be removed");
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_reclaims_finished_restore_scratch_without_touching_ambiguous_copies() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAA; 16];
    let (path, descriptor, live) = startup_restore_fixture(restore_id, "installed", true, true);
    upgrade_startup_fixture_to_shared(&descriptor, restore_id);
    engram_store::EngramStore::open(&descriptor)
        .unwrap()
        .put_restore_state(&engram_store::RestoreRow {
            restore_id,
            entry_id: "other/tree".into(),
            state: "installing".into(),
            detail_blob: None,
        })
        .unwrap();
    let work = path.join("restore").join(hex16(&restore_id));
    let temp = work.join("tmp/configs_tree");
    let undo = work.join("undo/configs_tree");
    std::fs::create_dir_all(temp.parent().unwrap()).unwrap();
    std::fs::rename(&live, &temp).unwrap();
    std::fs::rename(undo, &live).unwrap();
    let other_live = live.with_file_name("other_tree");
    let other_undo = work.join("undo").join("other_tree");
    let other_temp = work.join("tmp").join("other_tree");
    let other_discarded = work
        .join("discarded")
        .join("other_tree")
        .join("0")
        .join("temp");
    let copies: [(&Path, &[u8]); 4] = [
        (&other_live, b"owner data"),
        (&other_undo, b"parked data"),
        (&other_temp, b"temporary data"),
        (&other_discarded, b"displaced data"),
    ];
    for (root, bytes) in copies {
        std::fs::create_dir_all(root).unwrap();
        std::fs::write(root.join("data.bin"), bytes).unwrap();
    }

    let state = startup_restore_state(&path, &descriptor);
    state.recover_pending_restore_runs().unwrap();

    for (root, bytes) in copies {
        assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), bytes);
    }
    assert_eq!(
        std::fs::read(live.join("data.bin")).unwrap(),
        b"pre-restore data"
    );
    assert!(
        !work.join("discarded/configs_tree").exists(),
        "the proven sibling's discarded plaintext should be removed"
    );
    let (health, detail, _) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded);
    for root in [other_live, other_undo, other_temp, other_discarded] {
        assert!(
            detail.contains(root.to_str().unwrap()),
            "health should name {}: {detail}",
            root.display()
        );
    }
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_retires_verified_rolled_back_temp_after_live_changes() {
    assert_rolled_back_temp_after_live_changes(b"restored data", false, true);
}

#[test]
fn startup_keeps_unverified_rolled_back_temp_after_live_changes() {
    assert_rolled_back_temp_after_live_changes(b"altered bytes", false, false);
}

#[test]
fn startup_keeps_verified_rolled_back_temp_with_undo_after_live_changes() {
    assert_rolled_back_temp_after_live_changes(b"restored data", true, false);
}

fn assert_rolled_back_temp_after_live_changes(temp_bytes: &[u8], undo_present: bool, retire: bool) {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAC; 16];
    let (path, descriptor, live) =
        startup_restore_fixture(restore_id, "rolled_back", undo_present, true);
    upgrade_startup_fixture_to_shared(&descriptor, restore_id);
    let work = path.join("restore").join(hex16(&restore_id));
    let temp = work.join("tmp/configs_tree");
    std::fs::create_dir_all(&temp).unwrap();
    std::fs::write(temp.join("data.bin"), temp_bytes).unwrap();
    std::fs::write(live.join("data.bin"), b"owner changed live after rollback").unwrap();

    let state = startup_restore_state(&path, &descriptor);
    boot_recovery(&state).unwrap();

    assert_single_file(&live, "data.bin", b"owner changed live after rollback");
    let undo = work.join("undo/configs_tree");
    if undo_present {
        assert_single_file(&undo, "data.bin", b"pre-restore data");
    } else {
        assert!(!undo.exists());
    }
    let target_gate = state.check_restore_recovery_paths([&live]);
    if retire {
        assert!(!temp.exists(), "boot should retire the proven staging tree");
        assert!(!work.exists(), "no restore scratch should remain");
        target_gate.unwrap();
    } else {
        assert_single_file(&temp, "data.bin", temp_bytes);
        assert_eq!(target_gate.unwrap_err().0, "restore_recovery_pending");
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn startup_reports_unknown_discarded_staging_after_rollback() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xAB; 16];
    let (path, descriptor, live) = startup_restore_fixture(restore_id, "installed", true, true);
    upgrade_startup_fixture_to_shared(&descriptor, restore_id);
    let work = path.join("restore").join(hex16(&restore_id));
    let temp = work.join("tmp/configs_tree");
    std::fs::create_dir_all(&temp).unwrap();
    std::fs::write(temp.join("other"), b"unverified staging").unwrap();
    let retained = work
        .join("discarded")
        .join("configs_tree")
        .join("0")
        .join("temp");

    for _ in 0..2 {
        let state = startup_restore_state(&path, &descriptor);
        state.recover_pending_restore_runs().unwrap();

        assert_eq!(
            std::fs::read(live.join("data.bin")).unwrap(),
            b"pre-restore data"
        );
        assert_eq!(
            std::fs::read(retained.join("other")).unwrap(),
            b"unverified staging"
        );
        assert!(!temp.exists());
        assert!(!work.join("discarded/configs_tree/1").exists());
        let (health, detail, _) = state.health_report();
        assert_eq!(health, HealthStatus::Degraded);
        assert!(detail.contains(retained.to_str().unwrap()), "{detail}");
        assert!(state
            .sweep_restore_retention(unix_now_secs())
            .removed_work_dirs
            .is_empty());
    }
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_keeps_committed_restore_bytes_live() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA2; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "committed", true, true);

    drive_production_startup(&descriptor).await;

    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "startup must never roll back a restore whose commit record is durable"
    );
    assert_eq!(
        std::fs::read(
            path.join("restore-backups")
                .join(hex16(&restore_id))
                .join("configs_tree")
                .join("data.bin")
        )
        .unwrap(),
        b"pre-restore data",
        "startup must finish retiring the committed run's undo tree"
    );
    assert!(
        !path.join("restore").join(hex16(&restore_id)).exists(),
        "once the undo tree is retired, the committed run's work directory is removed"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_reports_committed_retirement_failure_and_retries_without_blocking() {
    let _kdf_slot = crate::test_support::kdf();
    let id = [0xCC; 16];
    let (path, descriptor, live) = startup_restore_fixture(id, "committed", true, true);
    let undo = path
        .join("restore")
        .join(hex16(&id))
        .join("undo/configs_tree");
    let backups = path.join("restore-backups");
    std::fs::create_dir(&backups).unwrap();
    let run_backup = backups.join(hex16(&id));
    // A file at the run's backup path prevents the retirement rename.
    std::fs::write(&run_backup, b"obstruction").unwrap();
    let state = startup_restore_state(&path, &descriptor);
    let status_before = state.health_report().0;
    let boot = boot_recovery(&state);
    assert!(boot_recovery_allows_work(&state, boot).unwrap());
    assert!(state.restore_recovery_refusal().is_none());
    assert_single_file(&undo, "data.bin", b"pre-restore data");
    assert_single_file(&live, "data.bin", b"restored data");
    let (status, _, metrics) = state.health_report();
    assert_eq!(status, status_before);
    assert_eq!(metrics["restoreCleanupPending"][0]["restoreId"], hex16(&id));
    assert_eq!(
        metrics["restoreCleanupPending"][0]["entryId"],
        "configs/tree"
    );
    drop(state);

    std::fs::remove_file(&run_backup).unwrap();
    let restarted = startup_restore_state(&path, &descriptor);
    boot_recovery(&restarted).unwrap();
    assert_eq!(
        restarted.health_report().2["restoreCleanupPending"],
        json!([])
    );
    assert!(!undo.exists());
    assert_single_file(
        &run_backup.join("configs_tree"),
        "data.bin",
        b"pre-restore data",
    );
    drop(restarted);
    std::fs::remove_dir_all(path).unwrap();
}

#[cfg(unix)]
#[test]
fn startup_retires_readonly_original_and_restored_trees() {
    use engram_core::restore::{RestoreJournal, RestoreState};
    use std::os::unix::fs::PermissionsExt;

    let _kdf_slot = crate::test_support::kdf();
    for (index, phase) in ["committed", "installed"].into_iter().enumerate() {
        let id = [0xC8 + index as u8; 16];
        let (path, descriptor, live) = startup_restore_fixture(id, phase, true, true);
        let work = path.join("restore").join(hex16(&id));
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        let row = store.restore_rows(id).unwrap().remove(0);
        let mut detail: RestoreJournalDetail =
            serde_json::from_slice(row.detail_blob.as_ref().unwrap()).unwrap();
        detail.keep_backup = false;
        let (_, mut preparation) = startup_restore_proofs(&row.entry_id);
        let (retiring, journal_state) = if phase == "committed" {
            (work.join("undo/configs_tree"), RestoreState::Committed)
        } else {
            let nested = live.join("readonly");
            std::fs::create_dir(&nested).unwrap();
            std::fs::rename(live.join("data.bin"), nested.join("data.bin")).unwrap();
            let node = preparation.nodes.remove("data.bin").unwrap();
            preparation.nodes.insert("readonly/data.bin".into(), node);
            (nested, RestoreState::Installed)
        };
        store.delete_restore_run(id).unwrap();
        let mut journal = StoreJournal {
            job: None,
            origin: None,
            store: &store,
            restore_id: id,
            detail,
        };
        journal
            .record_preparation(&row.entry_id, RestoreState::Prepared, preparation)
            .unwrap();
        journal.record(&row.entry_id, journal_state).unwrap();
        drop(store);
        std::fs::set_permissions(retiring, std::fs::Permissions::from_mode(0o555)).unwrap();

        let state = startup_restore_state(&path, &descriptor);
        let boot = boot_recovery(&state);
        assert!(boot_recovery_allows_work(&state, boot).unwrap(), "{phase}");
        assert!(
            !work.exists(),
            "{phase}: only proven disposable data should be retired"
        );
        let live_bytes: &[u8] = if phase == "committed" {
            b"restored data"
        } else {
            b"pre-restore data"
        };
        assert_single_file(&live, "data.bin", live_bytes);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn startup_retries_expired_readonly_copy_without_chmodding_outside_link_target() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let _kdf_slot = crate::test_support::kdf();
    let id = [0xCD; 16];
    let (path, descriptor, _) = startup_restore_fixture(id, "committed", false, true);
    let copy = path.join("restore-backups").join(hex16(&id));
    let outside = path.join("outside");
    for dir in [&copy, &outside] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("data"), b"must not touch outside").unwrap();
    }
    symlink(&outside, copy.join("link")).unwrap();
    for dir in [&copy, &outside] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }

    let state = startup_restore_state(&path, &descriptor);
    let sweep = sweep_expired_copies(
        &state,
        unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1,
    );
    assert_eq!(sweep.removed_pre_restore_copies, [copy]);
    assert_eq!(
        std::fs::symlink_metadata(&outside)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_single_file(&outside, "data", b"must not touch outside");
    drop(state);
    std::fs::set_permissions(outside, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn startup_finishes_partial_committed_undo_retirement_but_keeps_unverified_undo() {
    let _kdf_slot = crate::test_support::kdf();
    for in_retirement_slot in [true, false] {
        let id = [0xCE + u8::from(in_retirement_slot); 16];
        let (path, descriptor, live) = startup_restore_fixture(id, "committed", true, true);
        let work = path.join("restore").join(hex16(&id));
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        let mut detail = RestoreRunRows::load(&store, id)
            .unwrap()
            .recovery_detail()
            .unwrap();
        detail.keep_backup = false;
        seed_shared_startup_restore(&store, id, "configs/tree", detail, "committed");
        drop(store);
        let undo = work.join("undo/configs_tree");
        let retiring = work.join("undo-retiring/configs_tree");
        // An interrupted delete leaves a partial tree that cannot verify as the
        // original preimage. Only the retirement name proves deletion was authorized.
        std::fs::remove_file(undo.join("data.bin")).unwrap();
        if in_retirement_slot {
            std::fs::create_dir(retiring.parent().unwrap()).unwrap();
            std::fs::rename(&undo, &retiring).unwrap();
        }
        let restarted = startup_restore_state(&path, &descriptor);
        boot_recovery(&restarted).unwrap();
        assert_single_file(&live, "data.bin", b"restored data");
        if in_retirement_slot {
            assert!(!work.exists(), "boot should finish the proven retirement");
        } else {
            assert!(path
                .join("restore-unconsented")
                .join(hex16(&id))
                .join("configs_tree")
                .is_dir());
        }
        drop(restarted);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn pre_restore_copy_survives_until_expiry_and_is_removed_after_it() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xB0; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "committed", false, true);
    let copy = plant_pre_restore_copy(&path, restore_id);
    let state = startup_restore_state(&path, &descriptor);
    let committed = restore_run_last_updated(&state, restore_id);
    let expiry = committed + PRE_RESTORE_COPY_RETENTION_SECS;

    let status = state.pre_restore_copies_status(&state.restore_run_statuses());
    assert_eq!(status[0]["restoreId"], json!(hex16(&restore_id)));
    assert_eq!(status[0]["runState"], json!("committed"));
    assert_eq!(status[0]["committedUnix"], json!(committed));
    assert_eq!(status[0]["expiresUnix"], json!(expiry));

    let sweep = state.sweep_restore_retention(expiry - 1);
    assert!(sweep.removed_pre_restore_copies.is_empty() && sweep.pruned_runs.is_empty());
    assert!(
        copy.join("configs_tree/data.bin").exists(),
        "kept until expiry"
    );

    let sweep = sweep_expired_copies(&state, expiry);
    assert_eq!(sweep.removed_pre_restore_copies, vec![copy.clone()]);
    assert!(!copy.exists(), "removed once expired");
    assert!(path.join("restore-backups").is_dir());
    assert_eq!(sweep.pruned_runs, vec![restore_id]);
    assert_eq!(
        state.pre_restore_copies_status(&state.restore_run_statuses()),
        json!([])
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data",
        "retention never touches the live target"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The clock is ahead for one look and right again for the next. Later the copy
/// really expires, and a second look on another day removes it.
#[test]
fn pre_restore_copy_survives_a_clock_that_is_wrong_for_one_look() {
    let _kdf_slot = crate::test_support::kdf();
    const DAY: i64 = 24 * 60 * 60;
    let restore_id = [0xBA; 16];
    let (path, descriptor, _) = startup_restore_fixture(restore_id, "committed", false, true);
    let copy = plant_pre_restore_copy(&path, restore_id);
    let state = startup_restore_state(&path, &descriptor);
    let expiry = restore_run_last_updated(&state, restore_id) + PRE_RESTORE_COPY_RETENTION_SECS;
    for (look, why) in [
        (expiry + DAY, "a wrong clock"),
        (expiry - DAY, "the right one"),
        (expiry + 3 * DAY, "wrong again: the first look is forgotten"),
    ] {
        let sweep = state.sweep_restore_retention(look);
        assert!(sweep.removed_pre_restore_copies.is_empty(), "{why}");
        assert!(sweep.pruned_runs.is_empty(), "{why}");
        assert!(copy.join("configs_tree/data.bin").exists(), "{why}");
    }
    // The first look with the right clock finds a note from the future.
    for look in [expiry + 1, expiry + DAY] {
        let sweep = state.sweep_restore_retention(look);
        assert!(sweep.removed_pre_restore_copies.is_empty());
    }
    let sweep = state.sweep_restore_retention(expiry + 1 + DAY);
    assert_eq!(sweep.removed_pre_restore_copies, vec![copy]);
    assert_eq!(sweep.pruned_runs, vec![restore_id]);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn pre_restore_copy_of_uncommitted_run_is_never_removed() {
    let _kdf_slot = crate::test_support::kdf();
    let far_future = unix_now_secs() + 100 * PRE_RESTORE_COPY_RETENTION_SECS;
    for (byte, states) in [
        (0xB1, &["rolled_back"][..]),
        (0xB2, &["committed", "rolled_back"][..]),
        (0xB3, &["committed", "installing"][..]),
        (0xB4, &["prepared"][..]),
    ] {
        let restore_id = [byte; 16];
        let (path, descriptor, _live_entry) =
            startup_restore_fixture(restore_id, states[0], false, true);
        if let Some(second) = states.get(1) {
            add_startup_restore_row(&descriptor, restore_id, "secrets/second", second);
        }
        let copy = plant_pre_restore_copy(&path, restore_id);
        let state = startup_restore_state(&path, &descriptor);

        let status = state.pre_restore_copies_status(&state.restore_run_statuses());
        assert_eq!(status[0]["expiresUnix"], json!(null), "{states:?}");
        assert_ne!(status[0]["runState"], json!("committed"), "{states:?}");

        let sweep = sweep_expired_copies(&state, far_future);
        assert!(sweep.removed_pre_restore_copies.is_empty(), "{states:?}");
        assert!(copy.join("configs_tree/data.bin").exists(), "{states:?}");
        assert!(
            sweep.pruned_runs.is_empty(),
            "rows tying a remaining copy to its run are kept: {states:?}"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn journal_pruning_keeps_recent_and_unresolved_runs() {
    let _kdf_slot = crate::test_support::kdf();
    let old_committed = [0xC0; 16];
    let (path, descriptor, _live_entry) =
        startup_restore_fixture(old_committed, "committed", false, true);
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    for (restore_id, state) in [
        ([0xC1; 16], "prepared"),
        ([0xC2; 16], "installing"),
        ([0xC3; 16], "validated_offline"),
        ([0xC4; 16], "rolled_back"),
    ] {
        store
            .put_restore_state(&engram_store::RestoreRow {
                restore_id,
                entry_id: "configs/tree".into(),
                state: state.into(),
                detail_blob: None,
            })
            .unwrap();
    }
    drop(store);
    let state = startup_restore_state(&path, &descriptor);
    let written = restore_run_last_updated(&state, old_committed);

    let recent = state.sweep_restore_retention(written);
    assert!(
        recent.pruned_runs.is_empty(),
        "recent finished runs are kept"
    );

    // Margin for the other rows being written a second or two later.
    let later = written + PRE_RESTORE_COPY_RETENTION_SECS + 60;
    let old = state.sweep_restore_retention(later);
    assert_eq!(old.pruned_runs, vec![old_committed, [0xC4; 16]]);
    let remaining: Vec<_> = state
        .store
        .as_ref()
        .unwrap()
        .restore_run_summaries()
        .unwrap()
        .into_iter()
        .map(|summary| summary.restore_id)
        .collect();
    assert_eq!(
        remaining,
        vec![[0xC1; 16], [0xC2; 16], [0xC3; 16]],
        "unresolved runs are never pruned"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn finished_run_with_unexpected_work_content_is_left_with_its_rows() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xC5; 16];
    let (path, descriptor, _live_entry) =
        startup_restore_fixture(restore_id, "committed", true, true);
    let state = startup_restore_state(&path, &descriptor);
    let written = restore_run_last_updated(&state, restore_id);
    let sweep = state.sweep_restore_retention(written + PRE_RESTORE_COPY_RETENTION_SECS);
    assert!(sweep.removed_work_dirs.is_empty());
    assert_eq!(sweep.refused.len(), 1, "{:?}", sweep.refused);
    assert!(sweep.pruned_runs.is_empty());
    assert_eq!(
        std::fs::read(
            path.join("restore")
                .join(hex16(&restore_id))
                .join("undo/configs_tree/data.bin")
        )
        .unwrap(),
        b"pre-restore data"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_resolves_prepared_run_with_nothing_on_disk() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xC6; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "prepared", false, true);
    add_startup_restore_row(&descriptor, restore_id, "secrets/second", "prepared");
    assert!(!path.join("restore").join(hex16(&restore_id)).exists());

    drive_production_startup(&descriptor).await;

    // The started module still holds the store lease, so read the journal
    // through a plain connection.
    let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
    let states: Vec<String> = connection
        .prepare("SELECT state FROM restore_journal WHERE restore_id = ?1 ORDER BY entry_id")
        .unwrap()
        .query_map([restore_id.to_vec()], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        states,
        vec!["rolled_back", "rolled_back"],
        "a Prepared run with nothing on disk is resolved at startup"
    );
    assert_eq!(
        std::fs::read(live_entry.join("data.bin")).unwrap(),
        b"restored data"
    );
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn prepared_run_with_work_directory_is_not_resolved() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xC7; 16];
    let (path, descriptor, _live_entry) =
        startup_restore_fixture(restore_id, "prepared", false, true);
    let temp = path
        .join("restore")
        .join(hex16(&restore_id))
        .join("tmp/configs_tree");
    std::fs::create_dir_all(&temp).unwrap();
    std::fs::write(temp.join("prepared"), b"still materialized").unwrap();
    let state = startup_restore_state(&path, &descriptor);
    assert!(state.resolve_abandoned_prepared_restore_runs().is_empty());
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .restore_rows(restore_id)
            .unwrap()[0]
            .state,
        "prepared"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn startup_without_pending_restore_runs_leaves_completed_data_untouched() {
    let _kdf_slot = crate::test_support::kdf();
    let restore_id = [0xA3; 16];
    let (path, descriptor, live_entry) =
        startup_restore_fixture(restore_id, "committed", false, false);
    let before = std::fs::read(live_entry.join("data.bin")).unwrap();

    drive_production_startup(&descriptor).await;

    assert_eq!(std::fs::read(live_entry.join("data.bin")).unwrap(), before);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn restored_authors_survive_a_restart_at_the_journal_commit() {
    struct Interrupted;
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, target_root, live) = restore_safety_fixture(true);
    let own = state.enrollment().unwrap().device_pseudonym;
    let run = |extra: &str, value: bool| {
        state.restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "captureOnly": true,
            extra: value,
        }))
    };
    run("dryRun", true).unwrap();
    assert_eq!(run("overwrite", false).unwrap_err().0, "would_overwrite");
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .restored_authors("configs")
        .unwrap()
        .is_empty());

    // The refused overwrite can leave a prepared row for its own run.
    let active_journal_state = |db: &rusqlite::Connection| {
        db.query_row(
            "SELECT state FROM restore_journal WHERE state != 'prepared'",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
    };
    let database = path.join("store.db");
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_, _| {
            let db = rusqlite::Connection::open(&database).unwrap();
            assert_eq!(active_journal_state(&db), "installed");
            let count = db
                .query_row("SELECT count(*) FROM restored_module_authors", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap();
            assert_eq!(count, 0, "the swap is not yet committed");
            Ok(())
        }));
    });
    RESTORE_AFTER_ENTRY_COMMIT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| std::panic::panic_any(Interrupted)));
    });
    let interrupted =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run("overwrite", true)));
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| *hook.borrow_mut() = None);
    RESTORE_AFTER_ENTRY_COMMIT.with(|hook| *hook.borrow_mut() = None);
    assert!(interrupted.unwrap_err().is::<Interrupted>());
    drop(state);

    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    assert_eq!(active_journal_state(&db), "committed");
    drop(db);
    let (_, state) = ceremony_test_state_at(path.clone());
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .restored_authors("configs")
            .unwrap(),
        [own].into(),
        "the author must already be durable at the committed journal transition"
    );
    boot_recovery(&state).unwrap();
    assert_single_file(&live, "data.bin", &vec![0x5a; 96_000]);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
