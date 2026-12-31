use crate::test_support::*;
use crate::*;

#[cfg(windows)]
#[path = "private_target_windows.rs"]
mod private_target_windows;

#[cfg(any(unix, windows))]
mod private_target {
    use super::*;
    #[cfg(unix)]
    use crate::restore_runtime::BEFORE_PRIVATE_TARGET_PUBLISH;
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

    pub(super) fn setup() -> (PathBuf, EngramState, u64) {
        let (home, state) = fleet_backup_test_fixture();
        write_fleet_module_entries(
            &home,
            "claustrum",
            &[
                ("claustrum/store", "store", 0x11),
                ("claustrum/trust", "trust", 0x22),
            ],
        );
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
        (home, state, generation.device_seq)
    }

    #[cfg(unix)]
    fn target(home: &Path, name: &str, mode: u32) -> PathBuf {
        let path = home.join(name);
        fs::DirBuilder::new().mode(mode).create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    pub(super) fn request(generation: u64, root: impl serde::Serialize) -> serde_json::Value {
        json!({"generation": generation, "targetRoot": root, "privateTarget": true, "paths": ["claustrum/store"]})
    }

    pub(super) fn empty(path: &Path) -> bool {
        fs::read_dir(path).unwrap().next().is_none()
    }

    pub(super) fn scratch_empty(state: &EngramState) -> bool {
        let restore = state.keystore.as_ref().unwrap().data_dir().join("restore");
        !restore.exists() || empty(&restore)
    }

    #[cfg(unix)]
    #[test]
    fn refuses_unsafe_roots_without_writing() {
        let _kdf_slot = kdf();
        let (home, state, generation) = setup();
        let public = target(&home, "public", 0o755);
        let special = target(&home, "special-bits", 0o2700);
        let missing = home.join("missing");
        let full = target(&home, "full", 0o700);
        fs::write(full.join("unrelated"), b"already here").unwrap();
        let intended = target(&home, "intended", 0o700);
        let link = home.join("alias");
        symlink(&intended, &link).unwrap();
        let file = home.join("file");
        fs::write(&file, b"not a directory").unwrap();
        for root in [
            &public,
            &special,
            &missing,
            &full,
            &file,
            &link,
            &link.join("."),
            &link.join(""),
        ] {
            let refusal = state.restore_run(&request(generation, root)).unwrap_err();
            assert_eq!(refusal.0, "restore_target_unsafe", "{root:?}: {refusal:?}");
        }
        let refusal = state
            .restore_run(&request(generation, serde_json::Value::Null))
            .unwrap_err();
        assert_eq!(refusal.0, "restore_target_unsafe");
        assert!(empty(&public));
        assert!(empty(&special));
        assert!(!missing.exists());
        assert!(empty(&intended));
        assert!(link.is_symlink());
        assert_eq!(fs::read(&file).unwrap(), b"not a directory");
        assert_eq!(fs::read(full.join("unrelated")).unwrap(), b"already here");
        assert_eq!(fs::read_dir(&full).unwrap().count(), 1);
        assert!(scratch_empty(&state));
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn returns_selected_vault_entries_with_private_modes_and_no_scratch() {
        let _kdf_slot = kdf();
        let (home, state, generation) = setup();
        let root = target(&home, "only-store", 0o700);
        let authors = || {
            let store = state.store.as_ref().unwrap();
            store.restored_authors("claustrum").unwrap()
        };
        let mut preview = request(generation, &root);
        preview["dryRun"] = json!(true);
        state.restore_run(&preview).unwrap();
        assert!(authors().is_empty(), "a preview restores nothing");
        let result = state.restore_run(&request(generation, &root)).unwrap();
        assert_eq!(
            authors(),
            [state.enrollment().unwrap().device_pseudonym].into()
        );
        assert_eq!(result["generation"], generation);
        assert_eq!(result["restored"], json!(["claustrum/store"]));
        assert_eq!(result["restored"], result["paths"]);
        assert_eq!(result["plan"][0]["action"], "add");
        assert!(result["preRestoreBackup"].is_null());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        let entry = root.join("claustrum_store");
        let file = entry.join("data.bin");
        assert_eq!(fs::read(&file).unwrap(), vec![0x11; 96_000]);
        assert_eq!(
            fs::metadata(entry).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        assert!(scratch_empty(&state));
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn publishes_to_the_opened_directory_not_its_replacement_path() {
        let _kdf_slot = kdf();
        let (home, state, generation) = setup();
        let root = target(&home, "target", 0o700);
        let moved = home.join("moved-target");
        let decoy = target(&home, "decoy", 0o700);
        let (root_at_publish, moved_at_publish, decoy_at_publish) =
            (root.clone(), moved.clone(), decoy.clone());
        BEFORE_PRIVATE_TARGET_PUBLISH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                fs::rename(&root_at_publish, &moved_at_publish).unwrap();
                symlink(&decoy_at_publish, &root_at_publish).unwrap();
            }))
        });
        let result = state.restore_run(&request(generation, &root)).unwrap();
        assert_eq!(result["restored"], json!(["claustrum/store"]));
        assert_eq!(
            fs::read(moved.join("claustrum_store/data.bin")).unwrap(),
            vec![0x11; 96_000]
        );
        assert!(root.is_symlink());
        assert!(empty(&decoy));
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rechecks_opened_root_mode_and_contents_before_writing() {
        let _kdf_slot = kdf();
        let (home, state, generation) = setup();
        let added = target(&home, "initially-empty", 0o700);
        let widened = target(&home, "initially-private", 0o700);
        for (root, add_file) in [(&added, true), (&widened, false)] {
            let at_publish = root.to_path_buf();
            BEFORE_PRIVATE_TARGET_PUBLISH.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    if add_file {
                        fs::write(at_publish.join("concurrent"), b"keep me").unwrap();
                    } else {
                        fs::set_permissions(at_publish, fs::Permissions::from_mode(0o755)).unwrap();
                    }
                }))
            });
            let refusal = state.restore_run(&request(generation, root)).unwrap_err();
            assert_eq!(refusal.0, "restore_target_unsafe", "{refusal:?}");
            assert!(scratch_empty(&state));
            let authors = state.store.as_ref().unwrap().restored_authors("claustrum");
            assert!(authors.unwrap().is_empty(), "nothing was restored");
        }
        assert_eq!(fs::read(added.join("concurrent")).unwrap(), b"keep me");
        assert_eq!(fs::read_dir(&added).unwrap().count(), 1);
        assert!(empty(&widened));
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_if_the_opened_directory_is_removed_before_publication() {
        let _kdf_slot = kdf();
        let (home, state, generation) = setup();
        let root = target(&home, "removed-target", 0o700);
        let at_publish = root.clone();
        BEFORE_PRIVATE_TARGET_PUBLISH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || fs::remove_dir(at_publish).unwrap()));
        });
        let refusal = state.restore_run(&request(generation, &root)).unwrap_err();
        assert_eq!(refusal.0, "restore_target_unsafe", "{refusal:?}");
        assert!(!root.exists());
        assert!(scratch_empty(&state));
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn previews_and_restores_a_private_child_selector() {
        let _kdf_slot = kdf();
        let (home, state, generation) = setup();
        let root = target(&home, "child", 0o700);
        let mut params = request(generation, &root);
        params["paths"] = json!(["claustrum/store/data.bin"]);
        params["dryRun"] = json!(true);
        let preview = state.restore_run(&params).unwrap();
        assert_eq!(preview["dryRun"], true);
        assert_eq!(preview["plan"][0]["path"], "data.bin");
        assert!(empty(&root));
        assert!(scratch_empty(&state));

        params["dryRun"] = json!(false);
        let result = state.restore_run(&params).unwrap();
        assert_eq!(result["restored"], params["paths"]);
        assert_eq!(
            fs::read(root.join("claustrum_store/data.bin")).unwrap(),
            vec![0x11; 96_000]
        );
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn startup_reclaims_private_scratch_but_not_unindexed_ordinary_restore() {
        let (home, state) = fleet_backup_test_fixture();
        let restore = state.keystore.as_ref().unwrap().data_dir().join("restore");
        let private = restore.join("private-target-00112233445566778899001122334455");
        let ordinary = restore.join("00112233445566778899001122334455");
        for dir in [&ordinary, &private] {
            fs::create_dir_all(dir.join("tmp")).unwrap();
            fs::write(dir.join("tmp/plaintext"), b"secret staging bytes").unwrap();
        }
        assert_eq!(
            state.reclaim_preinstall_restore_work_dirs(),
            std::slice::from_ref(&private)
        );
        assert!(!private.exists());
        assert_eq!(
            fs::read(ordinary.join("tmp/plaintext")).unwrap(),
            b"secret staging bytes"
        );
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }
}

#[test]
fn restore_small_relative_target_root_is_refused() {
    let _kdf_slot = crate::test_support::kdf();
    let (home, state, generation, _, _) = restore_safety_fixture(false);
    let request = json!({"generation": generation, "targetRoot": "relative", "dryRun": true});
    let (code, detail) = state.restore_run(&request).unwrap_err();
    assert_eq!(code, "invalid_request", "{detail}");
    assert!(detail.contains("targetRoot"), "{detail}");
    assert!(detail.contains("absolute"), "{detail}");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn fleet_refuses_restore_derived_entry_key_collision_before_staging_or_generation() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "probe", "probe/a/b", 0x11);
    write_fleet_module(&data_home, "probe_a", "probe_a/b", 0x22);

    let error = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap_err();

    assert_eq!(error.0, "capture_failed");
    assert!(error.1.contains("probe/a/b"));
    assert!(error.1.contains("probe_a/b"));
    assert!(error.1.contains("probe_a_b"));
    assert!(error.1.contains("probe"));
    assert!(error.1.contains("probe_a"));
    let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
    assert!(
        !staging_root.exists(),
        "the complete entry-ID set must be refused before staging is created"
    );
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap()
            .is_empty(),
        "a restore-key collision must not record a generation"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn restore_paths_fail_closed_for_unmatched_and_empty_requests() {
    let _kdf_slot = crate::test_support::kdf();
    let entries = vec![restore_test_entry("wal/one.wal", [1; 16])];
    let unmatched = vec!["wal/missing.wal".to_string()];
    let error = select_restore_entries(entries.clone(), Some(&unmatched), None).unwrap_err();
    assert_eq!(error.0, "restore_paths_unmatched");
    assert!(error.1.contains("wal/missing.wal"));

    let empty = Vec::new();
    let error = select_restore_entries(entries, Some(&empty), None).unwrap_err();
    assert_eq!(error.0, "restore_paths_unmatched");
    assert!(error.1.contains("[]"));
}

#[test]
fn restore_paths_are_echoed_only_when_requested() {
    let _kdf_slot = crate::test_support::kdf();
    let requested = vec!["wal/one.wal".to_string()];
    let result = echo_restore_paths(json!({ "restored": ["wal/one.wal"] }), Some(&requested));
    assert_eq!(result["paths"], json!(requested));
    assert!(echo_restore_paths(json!({}), None).get("paths").is_none());
}

#[test]
fn restore_paths_select_exact_entries_and_pin_refs() {
    let _kdf_slot = crate::test_support::kdf();
    let entries = vec![
        restore_test_entry("wal/one.wal", [1; 16]),
        restore_test_entry("wal/two.wal", [2; 16]),
    ];
    let requested = vec!["wal/one.wal".to_string()];
    let selected = select_restore_entries(entries, Some(&requested), None).unwrap();
    assert_eq!(
        selected
            .iter()
            .map(|entry| entry.entry_id.as_str())
            .collect::<Vec<_>>(),
        vec!["wal/one.wal"]
    );

    let selected_object_ids = selected
        .iter()
        .flat_map(|entry| &entry.items)
        .flat_map(|item| &item.data)
        .map(|data| match data {
            engram_core::commit::DataRef::Whole { obj } => obj.object_id,
            engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        selected_object_ids,
        std::collections::BTreeSet::from([[1; 16]])
    );
}

#[test]
fn mixed_epoch_deduplicated_generation_restores_and_verifies_after_rotation() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = staged_local_publication();
    let mut keystore = state.enrollment().unwrap();
    let epoch_zero = keystore.bmk_for_epoch(0).unwrap();
    let epoch_one = [0x92; 32];
    keystore.bmks.push((1, epoch_one));
    let keystore = Arc::new(keystore);

    let staging_root = path.join("mixed-epoch-staging");
    let current = staging_root.join("current");
    let sibling = staging_root.join("sibling");
    std::fs::create_dir_all(&current).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    let old_id = [0xA1; 16];
    let new_id = [0xA2; 16];
    let seal = |key: &[u8; 32], epoch, object_id, nonce, plaintext: &[u8]| {
        engram_core::envelope::seal(
            key,
            &engram_core::envelope::ObjectContext {
                account_id: keystore.account_id,
                keyset_id: keystore.keyset_id,
                object_id,
                object_type: engram_core::envelope::ObjectType::Chunk,
                key_epoch: epoch,
                encoding: engram_core::envelope::Encoding::Raw,
            },
            nonce,
            plaintext,
        )
        .unwrap()
    };
    std::fs::write(
        sibling.join(hex16(&old_id)),
        seal(&epoch_zero, 0, old_id, &[0xB1; 24], b"reused-old"),
    )
    .unwrap();
    std::fs::write(
        current.join(hex16(&new_id)),
        seal(&epoch_one, 1, new_id, &[0xB2; 24], b"new-epoch"),
    )
    .unwrap();

    let source = StagingSource {
        job_reads: None,
        repeated: None,
        staging_dir: current,
        staging_root: staging_root.into(),
        cloud: None,
        cloud_holds_objects: false,
        restore_pin: None,
        keystore: Arc::clone(&keystore),
        missing_cloud_objects: Default::default(),
    };
    for (object_id, expected) in [
        (old_id, b"reused-old".as_slice()),
        (new_id, b"new-epoch".as_slice()),
    ] {
        let wire = source.find(&object_id).unwrap().unwrap();
        let header = engram_core::envelope::parse_header(&wire).unwrap();
        let context = engram_core::envelope::ObjectContext {
            account_id: keystore.account_id,
            keyset_id: keystore.keyset_id,
            object_id,
            object_type: header.object_type,
            key_epoch: header.key_epoch,
            encoding: header.encoding,
        };
        let plaintext = engram_core::envelope::open(
            &keystore.bmk_for_epoch(header.key_epoch).unwrap(),
            &context,
            &wire,
        )
        .unwrap();
        assert_eq!(plaintext, expected);
    }

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_staged_generation_restores_offline_while_the_cloud_is_unreachable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, _) = backup_verification_fixture();
    let target_root = path.join("offline-restore-target");
    let result = state
        .restore_run(&json!({
            "generation": generation,
            "targetRoot": target_root,
            "workerUrl": UNREACHABLE_WORKER_URL,
        }))
        .expect("a fully staged generation restores without the cloud");
    assert_eq!(result["restored"], json!(["configs/tree"]), "{result}");
    assert_eq!(
        std::fs::read(
            target_root
                .join(engram_core::restore::restore_entry_key("configs/tree").unwrap())
                .join("data.bin")
        )
        .unwrap(),
        vec![0x5a; 96_000]
    );
    let _ = std::fs::remove_dir_all(path);
}

/// Capture a one-file entry and restore it into a chosen folder, returning the
/// restored file.
fn restored_single_file(
    home: &Path,
    state: &EngramState,
    source: &Path,
    mechanism: &str,
) -> (u64, PathBuf, PathBuf) {
    let descriptor = home.join("single-file-catalog.json");
    std::fs::write(
        &descriptor,
        json!({"schema_version":1,"module_id":"single","entries":[
            {"entry_id":"single/data","class":"portable","mechanism":mechanism,"path":source.file_name().unwrap().to_str().unwrap()}
        ]})
        .to_string(),
    )
    .unwrap();
    let run = state
        .backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": source.parent().unwrap(), "captureOnly": true,
        }))
        .unwrap();
    let generation = run["generation"].as_u64().unwrap();
    let root = home.join("restored");
    state
        .restore_run(&json!({"generation": generation, "targetRoot": root}))
        .unwrap();
    let folder = root.join("single_data");
    let file = std::fs::read_dir(&folder)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    (generation, root, file)
}

#[test]
fn restores_long_file_names_individually_without_scratch_collisions() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let tree = home.join("long-names");
    std::fs::create_dir(&tree).unwrap();
    let prefix = format!("{}é{}", "a".repeat(188), "b".repeat(49));
    let files = [format!("{prefix}x"), format!("{prefix}y")];
    for (name, bytes) in files.iter().zip([b"first!", b"second"]) {
        std::fs::write(tree.join(name), bytes).unwrap();
    }
    let (generation, root, _) = restored_single_file(&home, &state, &tree, "filetree");
    let folder = root.join("single_data");
    for name in &files {
        std::fs::write(folder.join(name), b"changed").unwrap();
    }
    state
        .restore_run(&json!({
            "generation": generation, "targetRoot": root, "overwrite": true,
            "paths": files.iter().map(|name| format!("single/data/{name}")).collect::<Vec<_>>(),
        }))
        .unwrap();
    assert_eq!(std::fs::read(folder.join(&files[0])).unwrap(), b"first!");
    assert_eq!(std::fs::read(folder.join(&files[1])).unwrap(), b"second");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// SQLite replays whatever write-ahead log it finds beside a database file, so
/// putting a database back must not leave the old log there. Only a restore of
/// the whole entry takes it away, and the caller has to ask for that.
#[test]
fn restoring_a_database_beside_an_old_log_takes_its_whole_entry() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let source = home.join("sqlite-source");
    std::fs::create_dir_all(&source).unwrap();
    let live = rusqlite::Connection::open(source.join("state.db")).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode=WAL; CREATE TABLE t(v INTEGER); INSERT INTO t VALUES(1);",
    )
    .unwrap();
    let (generation, root, file) =
        restored_single_file(&home, &state, &source.join("state.db"), "whole-db");
    let beside = |suffix: &str| {
        let mut name = file.file_name().unwrap().to_owned();
        name.push(suffix);
        file.with_file_name(name)
    };
    let read = || -> i64 {
        rusqlite::Connection::open(&file)
            .unwrap()
            .query_row("SELECT v FROM t", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(read(), 1);

    // Someone used the restored copy, and that program was killed: its last
    // change is only in the log beside the database.
    let kept = home.join("kept");
    std::fs::create_dir_all(&kept).unwrap();
    let used = rusqlite::Connection::open(&file).unwrap();
    used.execute_batch("PRAGMA wal_autocheckpoint=0; UPDATE t SET v=999;")
        .unwrap();
    std::fs::copy(&file, kept.join("db")).unwrap();
    std::fs::copy(beside("-wal"), kept.join("wal")).unwrap();
    drop(used);
    std::fs::copy(kept.join("db"), &file).unwrap();
    std::fs::copy(kept.join("wal"), beside("-wal")).unwrap();
    let note = file.with_file_name("note.txt");
    std::fs::write(&note, b"added since").unwrap();

    let selector = format!(
        "single/data/{}",
        file.file_name().unwrap().to_str().unwrap()
    );
    let mut request = json!({"generation": generation, "targetRoot": root, "paths": [selector]});
    for overwrite in [false, true] {
        request["overwrite"] = json!(overwrite);
        let refusal = state.restore_run(&request).unwrap_err();
        assert_eq!(refusal.0, "restore_whole_entry_required", "{refusal:?}");
        assert!(refusal.1.contains("single/data"), "{refusal:?}");
        assert_eq!(std::fs::read(&note).unwrap(), b"added since");
        assert!(beside("-wal").exists());
    }

    request["paths"] = json!(["single/data"]);
    request["overwrite"] = json!(false);
    let refusal = state.restore_run(&request).unwrap_err();
    assert_eq!(refusal.0, "would_overwrite", "{refusal:?}");
    assert!(refusal.1.contains("note.txt"), "{refusal:?}");
    assert_eq!(std::fs::read(&note).unwrap(), b"added since");
    assert!(beside("-wal").exists());

    request["overwrite"] = json!(true);
    state.restore_run(&request).unwrap();
    assert!(!beside("-wal").exists(), "the old log must not be replayed");
    assert_eq!(read(), 1, "the database must read as it was backed up");
    drop(state);
    drop(live);
    std::fs::remove_dir_all(home).unwrap();
}

/// `/home` is a link on some Linux systems, and `/var` on macOS.
#[cfg(unix)]
#[test]
fn a_file_goes_into_a_folder_behind_a_link_but_never_through_one_inside_it() {
    use std::os::unix::fs::symlink;
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let source = home.join("plain-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/notes"), b"backed up").unwrap();
    let (generation, root, file) =
        restored_single_file(&home, &state, &source.join("tree"), "filetree");
    let link = home.join("link");
    symlink(&home, &link).unwrap();
    let restore = || {
        std::fs::write(&file, b"changed").unwrap();
        state.restore_run(&json!({
            "generation": generation, "targetRoot": link.join(root.file_name().unwrap()),
            "paths": ["single/data/notes"], "overwrite": true,
        }))
    };
    restore().unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"backed up");

    let folder = file.parent().unwrap();
    let elsewhere = home.join("elsewhere");
    std::fs::rename(folder, &elsewhere).unwrap();
    symlink(&elsewhere, folder).unwrap();
    let refusal = restore().unwrap_err();
    assert!(refusal.1.contains("repo_symlink_refused"), "{refusal:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"changed");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// The path of a file can also be the ID of another entry. The entry that comes
/// with the path decides which of the two is restored.
#[test]
fn a_file_and_an_entry_of_the_same_name_are_restored_apart() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let source = home.join("same-name-source");
    for (folder, file, bytes) in [
        ("docs", "index", "a file"),
        ("indexes", "page", "another entry"),
    ] {
        std::fs::create_dir_all(source.join(folder)).unwrap();
        std::fs::write(source.join(folder).join(file), bytes).unwrap();
    }
    let descriptor = home.join("same-name-catalog.json");
    let entry = |id: &str, path: &str| json!({"entry_id":id,"class":"portable","mechanism":"filetree","path":path});
    let catalog = json!({"schema_version":1,"module_id":"single","entries":[
        entry("single/docs", "docs"), entry("single/docs/index", "indexes"),
    ]});
    std::fs::write(&descriptor, catalog.to_string()).unwrap();
    let run = state
        .backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true,
        }))
        .unwrap();
    for (entry, restored, bytes, other) in [
        (
            "single/docs",
            "single_docs/index",
            "a file",
            "single_docs_index",
        ),
        (
            "single/docs/index",
            "single_docs_index/page",
            "another entry",
            "single_docs",
        ),
    ] {
        let root = home.join(entry.replace('/', "-"));
        state
            .restore_run(&json!({
                "generation": run["generation"], "targetRoot": root, "entry": entry,
                "paths": ["single/docs/index"],
            }))
            .unwrap();
        assert_eq!(std::fs::read_to_string(root.join(restored)).unwrap(), bytes);
        assert!(!root.join(other).exists(), "{entry}");
    }
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// A database can be one of many files in a folder, and an old log beside it is
/// replayed there just the same.
#[test]
fn a_file_out_of_a_folder_is_not_put_beside_an_old_log() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let source = home.join("folder-source");
    std::fs::create_dir_all(source.join("tree/deep")).unwrap();
    for name in [
        "other",
        "deep/state",
        "deep/state-wal",
        "deep/state-journal",
    ] {
        std::fs::write(source.join("tree").join(name), b"backed up").unwrap();
    }
    let (generation, root, _) =
        restored_single_file(&home, &state, &source.join("tree"), "filetree");
    let folder = root.join("single_data");
    let read = |name: &str| std::fs::read(folder.join(name)).unwrap();
    let restore = |names: &[&str]| {
        let paths: Vec<_> = names
            .iter()
            .map(|name| format!("single/data/{name}"))
            .collect();
        state.restore_run(&json!({
            "generation": generation, "targetRoot": root, "paths": paths, "overwrite": true,
        }))
    };
    for name in ["other", "deep/state", "deep/state-wal"] {
        std::fs::write(folder.join(name), b"changed").unwrap();
    }
    for (log, gone) in [("-wal", "-journal"), ("-journal", "-wal")] {
        std::fs::write(folder.join(format!("deep/state{log}")), b"old log").unwrap();
        std::fs::remove_file(folder.join(format!("deep/state{gone}"))).unwrap();
        let refusal = restore(&["other", "deep/state"]).unwrap_err();
        assert_eq!(refusal.0, "restore_whole_entry_required", "{refusal:?}");
        assert!(refusal.1.contains("single/data"), "{refusal:?}");
        assert_eq!(read("deep/state"), b"changed");
        assert_eq!(read("other"), b"changed", "nothing was written");
    }

    // The log that comes back with the file belongs to it.
    restore(&["deep/state", "deep/state-journal"]).unwrap();
    assert_eq!(read("deep/state"), b"backed up");
    assert_eq!(read("deep/state-journal"), b"backed up");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn original_restore_refuses_whole_entries_with_overlapping_nested_project_targets() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let outer = repos::tests::unlinked_dir(&home).join("outer");
    repos::tests::init_repo(&outer, "project/\n");
    let inner = outer.join("project");
    repos::tests::init_repo(&inner, "note.txt\n");
    let note = inner.join("note.txt");
    std::fs::write(&note, "backed up").unwrap();
    register_test_roots(&state, vec![outer.clone(), inner.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    std::fs::write(&note, "live edit").unwrap();
    let paths = [
        repos::entry_id(&outer, "project"),
        repos::file_entry_id(&inner, "note.txt"),
    ];

    for dry_run in [false, true] {
        let refusal = state
            .restore_run(&json!({
                "generation": captured["generation"], "paths": paths,
                "overwrite": true, "dryRun": dry_run,
            }))
            .expect_err("the targets overlap");
        assert_eq!(
            refusal,
            ("invalid_request".into(), "restore targets overlap".into())
        );
        assert_eq!(std::fs::read(&note).unwrap(), b"live edit");
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .restore_run_summaries()
            .unwrap()
            .is_empty());
    }
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn backup_after_an_original_file_restore_omits_retained_sibling_copies_but_keeps_lookalikes() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("project");
    repos::tests::init_repo(&root, "docs/\n");
    let docs = root.join("docs");
    std::fs::create_dir(&docs).unwrap();
    let note = docs.join("note.txt");
    std::fs::write(&note, "backed up").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let capture = || {
        state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap()
    };
    let entry = repos::entry_id(&root, "docs");
    let first = capture();
    std::fs::write(&note, "original before restore").unwrap();
    let restored = state
        .restore_run(&json!({
            "generation": first["generation"], "paths": [format!("{entry}/note.txt")],
            "overwrite": true,
        }))
        .unwrap();
    let kept = PathBuf::from(restored["preRestoreBackup"].as_str().unwrap());
    let journal = state
        .store
        .as_ref()
        .unwrap()
        .restore_run_summaries()
        .unwrap();
    assert_eq!(journal.len(), 1);
    let scratch =
        engram_core::restore::target_scratch_dir(&note, &hex16(&journal[0].restore_id)).unwrap();
    let local_copy = scratch.join("restore-backups");
    if local_copy != kept {
        // Put the actual undo bytes where a restore on another volume keeps them,
        // without requiring a second volume on every test machine.
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::rename(kept, &local_copy).unwrap();
    }
    let original = std::fs::read_dir(&local_copy)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert_eq!(
        std::fs::read(&original).unwrap(),
        b"original before restore"
    );

    let similar_dir = ".note.txt.engram-restore-11111111111111111111111111111111";
    let similar_file = ".note.txt.engram-restore-22222222222222222222222222222222";
    std::fs::create_dir(docs.join(similar_dir)).unwrap();
    std::fs::write(docs.join(similar_dir).join("personal.txt"), "not scratch").unwrap();
    std::fs::write(docs.join(similar_file), "also not scratch").unwrap();
    let second = capture();
    let staged = run_journal(&state, &second);
    let mut files: Vec<_> = staged.entries[&entry]
        .iter()
        .map(|item| item.path.clone())
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            format!("{similar_dir}/personal.txt"),
            similar_file.into(),
            "note.txt".into()
        ]
    );
    assert_eq!(std::fs::read(original).unwrap(), b"original before restore");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// A folder of an unfinished restore can end up in a project's own list, by
/// name or because somebody listed what lay there.
#[test]
fn a_listed_path_inside_a_kept_restore_copy_is_not_backed_up() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("project");
    repos::tests::init_repo(&root, "note.txt\n");
    let note = root.join("note.txt");
    std::fs::write(&note, "backed up").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let capture = || {
        state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap()
    };
    let first = capture();
    std::fs::write(&note, "original before restore").unwrap();
    state
        .restore_run(&json!({
            "generation": first["generation"],
            "paths": [repos::file_entry_id(&root, "note.txt")],
            "overwrite": true,
        }))
        .unwrap();
    let journal = state
        .store
        .as_ref()
        .unwrap()
        .restore_run_summaries()
        .unwrap();
    let scratch =
        engram_core::restore::target_scratch_dir(&note, &hex16(&journal[0].restore_id)).unwrap();
    std::fs::create_dir_all(scratch.join("kept")).unwrap();
    std::fs::write(scratch.join("kept").join("old.txt"), "a copy").unwrap();
    let name = scratch.file_name().unwrap().to_str().unwrap();
    std::fs::write(root.join(".engram"), format!("note.txt\n{name}/kept/\n")).unwrap();

    let staged = run_journal(&state, &capture());
    let from_project: Vec<_> = staged
        .entries
        .keys()
        .filter(|id| id.starts_with("repo/"))
        .collect();
    assert_eq!(from_project, [&repos::file_entry_id(&root, "note.txt")]);
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// A project can list a single file. A restore replaces only that file, so
/// nothing would move the log of an old database away from beside it.
#[test]
fn a_file_that_a_project_lists_is_not_put_beside_an_old_log() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("checkout");
    repos::tests::init_repo(&root, "data.db\nother.db\nother.db-wal\n");
    let put = |name: &str, bytes: &str| std::fs::write(root.join(name), bytes).unwrap();
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
    let files = ["data.db", "other.db", "other.db-wal"];
    for name in files {
        put(name, "backed up");
    }
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let id = |name: &str| repos::file_entry_id(&root, name);
    let restore = |paths: &[String]| {
        state.restore_run(&json!({
            "generation": captured["generation"], "paths": paths, "overwrite": true,
        }))
    };
    let refused = |result: Result<serde_json::Value, (String, String)>, log: &Path| {
        let (code, message) = result.unwrap_err();
        assert_eq!(code, "restore_database_log_present", "{message}");
        assert!(message.contains(&log.display().to_string()), "{message}");
        message
    };

    let data = id("data.db");
    for suffix in ["-wal", "-journal"] {
        let log = root.join(format!("data.db{suffix}"));
        std::fs::write(&log, b"old log").unwrap();
        for name in files {
            put(name, "changed");
        }
        // The file, its entry, and everything in the backup.
        refused(restore(&[format!("{data}/data.db")]), &log);
        refused(restore(std::slice::from_ref(&data)), &log);
        for dry_run in [true, false] {
            let everything = json!({
                "generation": captured["generation"], "overwrite": true, "dryRun": dry_run,
            });
            refused(state.restore_run(&everything), &log);
        }
        assert!(files.iter().all(|name| read(name) == "changed"));
        std::fs::remove_file(&log).unwrap();
    }
    restore(std::slice::from_ref(&data)).unwrap();
    assert_eq!(read("data.db"), "backed up");

    // The log that comes back with the file belongs to it.
    restore(&[id("other.db"), id("other.db-wal")]).unwrap();
    assert_eq!(read("other.db"), "backed up");
    assert_eq!(read("other.db-wal"), "backed up");

    // Another folder gets the file under the name of its entry.
    let elsewhere = home.join("elsewhere");
    let there = || {
        state.restore_run(&json!({
            "generation": captured["generation"], "paths": [data], "overwrite": true,
            "targetRoot": elsewhere,
        }))
    };
    there().unwrap();
    let key = engram_core::restore::restore_entry_key(&data).unwrap();
    let log = elsewhere.join(format!("{key}-wal"));
    std::fs::write(&log, b"old log").unwrap();
    refused(there(), &log);

    // A program opens the second database while the first file is put back.
    for name in files {
        put(name, "changed");
    }
    let log = root.join("other.db-journal");
    let (first, late) = (data.clone(), log.clone());
    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |entry: &str, _: &Path| {
            if entry == first {
                std::fs::write(&late, b"new log").unwrap();
            }
        }))
    });
    let result = restore(&files.map(id));
    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| hook.borrow_mut().take());
    let message = refused(result, &log);
    assert!(message.contains(&data), "what is back already: {message}");
    assert_eq!(read("data.db"), "backed up");
    assert_eq!(read("other.db"), "changed");
    assert_eq!(std::fs::read(&log).unwrap(), b"new log");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// While its program runs, a database can change only in its log. Whether the log can
/// be replaced must be known before the database is, or the backup's database would
/// lie beside the log of the old one.
#[test]
fn a_database_and_its_log_are_replaced_together_or_not_at_all() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("checkout");
    // In the order of their names, one file comes between the database and its log.
    let files = ["a.txt", "data.db", "data.db-more", "data.db-wal"];
    repos::tests::init_repo(&root, &files.join("\n"));
    let put_all = |bytes: &str| {
        for name in files {
            std::fs::write(root.join(name), bytes).unwrap();
        }
    };
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
    put_all("backed up");
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let id = |name: &str| repos::file_entry_id(&root, name);
    let restore = |names: &[&str]| {
        let paths: Vec<_> = names.iter().map(|name| id(name)).collect();
        state.restore_run(&json!({
            "generation": captured["generation"], "paths": paths, "overwrite": true,
        }))
    };

    // The program writes to its log right before the database would be replaced.
    for names in [&files[1..], &files[..]] {
        put_all("changed");
        let (database, log) = (id("data.db"), root.join("data.db-wal"));
        RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |entry: &str, _: &Path| {
                if entry == database {
                    std::fs::write(&log, b"written meanwhile").unwrap();
                }
            }))
        });
        let result = restore(names);
        RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| hook.borrow_mut().take());
        let (code, message) = result.unwrap_err();
        assert_eq!(code, "restore_plan_changed", "{message}");
        assert_eq!(read("data.db"), "changed");
        assert_eq!(read("data.db-wal"), "written meanwhile");
        let is_first = names[0] == "data.db";
        assert_eq!(message.contains("before installation"), is_first);
        assert_eq!(message.contains(&id("a.txt")), !is_first, "{message}");
        assert_eq!(
            read("a.txt"),
            if is_first { "changed" } else { "backed up" }
        );
    }

    put_all("changed");
    let installed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let order = std::rc::Rc::clone(&installed);
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |entry: &str, _: &Path| {
            order.borrow_mut().push(entry.to_owned());
            Ok(())
        }))
    });
    let result = restore(&files);
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
    result.unwrap();
    assert!(files.iter().all(|name| read(name) == "backed up"));
    let expected = ["a.txt", "data.db", "data.db-wal", "data.db-more"].map(id);
    assert_eq!(*installed.borrow(), expected);
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// A module may take over the conversations of the computer that made the backup
/// only if it got that computer's data.
#[test]
fn only_a_restore_that_succeeded_says_whose_data_a_module_has() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let restore = |fails: bool| {
        RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_: &str, _: &Path| {
                if fails {
                    return Err("injected: the restore fails".into());
                }
                Ok(())
            }))
        });
        let result = state.restore_run(&json!({
            "generation": captured["generation"], "paths": ["mod-a/tree"],
            "targetRoot": home.join("restored"),
        }));
        RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
        result
    };
    let authors = || {
        state
            .store
            .as_ref()
            .unwrap()
            .restored_authors("mod-a")
            .unwrap()
    };
    restore(true).unwrap_err();
    assert!(authors().is_empty());
    restore(false).unwrap();
    let own = state.enrollment().unwrap().device_pseudonym;
    assert_eq!(authors(), [own].into());
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn restored_authors_follow_only_the_committed_entries_in_a_partial_restore() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
    write_fleet_module(&home, "mod-b", "mod-b/tree", 2);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let target = home.join("restored");
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|id, _| {
            if id == "mod-b/tree" {
                return Err("injected: the second replacement failed validation".into());
            }
            Ok(())
        }));
    });
    let result = state.restore_run(&json!({
        "generation": captured["generation"], "paths": ["mod-a/tree", "mod-b/tree"],
        "targetRoot": target,
    }));
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());

    let (code, message) = result.unwrap_err();
    assert_eq!(code, "restore_failed", "{message}");
    assert!(message.contains("stay committed: mod-a/tree"), "{message}");
    assert_eq!(
        std::fs::read(target.join("mod-a_tree/data.bin")).unwrap(),
        vec![1; 96_000]
    );
    assert!(!target.join("mod-b_tree").exists());
    let store = state.store.as_ref().unwrap();
    let own = state.enrollment().unwrap().device_pseudonym;
    assert_eq!(store.restored_authors("mod-a").unwrap(), [own].into());
    assert!(store.restored_authors("mod-b").unwrap().is_empty());
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_selected_module_file_records_its_original_module_only_after_commit() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let target = home.join("restored");
    let params = json!({
        "generation": captured["generation"], "paths": ["mod-a/tree/data.bin"],
        "targetRoot": target,
    });
    let store = state.store.as_ref().unwrap();
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_, _| {
            Err("injected: replacement failed validation".into())
        }));
    });
    let failed = state.restore_run(&params);
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
    assert_eq!(failed.unwrap_err().0, "restore_failed");
    assert!(store.restored_authors("mod-a").unwrap().is_empty());

    let restored = state.restore_run(&params).unwrap();
    assert_eq!(restored["restored"], json!(["mod-a/tree/data.bin"]));
    assert_eq!(
        std::fs::read(target.join("mod-a_tree/data.bin")).unwrap(),
        vec![1; 96_000]
    );
    let own = state.enrollment().unwrap().device_pseudonym;
    assert_eq!(store.restored_authors("mod-a").unwrap(), [own].into());
    assert!(store.restored_authors("repo").unwrap().is_empty());
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// Replacing a large database takes a while. A log that is written or appears then
/// must not end up beside the database of the backup.
#[test]
fn a_database_is_put_back_if_its_log_changes_during_the_swap() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("checkout");
    std::fs::create_dir_all(&root).unwrap();
    let probe = root.join("CaseProbe");
    std::fs::write(&probe, b"case probe").unwrap();
    let log_name = if root.join("caseprobe").try_exists().unwrap() {
        "data.db-WAL"
    } else {
        "data.db-wal"
    };
    std::fs::remove_file(probe).unwrap();
    let files = ["a.txt", "data.db", log_name];
    repos::tests::init_repo(&root, &files.join("\n"));
    let put_all = |bytes: &str| {
        for name in files {
            std::fs::write(root.join(name), bytes).unwrap();
        }
    };
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
    put_all("backed up");
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let id = |name: &str| repos::file_entry_id(&root, name);
    let restore = || {
        state.restore_run(&json!({
            "generation": captured["generation"], "paths": files.map(id), "overwrite": true,
        }))
    };
    let kept_originals = || {
        let runs = std::fs::read_dir(home.join("engram/restore-backups")).unwrap();
        runs.map(|run| std::fs::read_dir(run.unwrap().path()).unwrap().count())
            .sum::<usize>()
    };

    let mut kept = 0;
    for (late, reported, code, initially_missing) in [
        ("data.db-wal", log_name, "restore_plan_changed", false),
        ("data.db-wal", log_name, "restore_plan_changed", true),
        (
            "data.db-journal",
            "data.db-journal",
            "restore_database_log_present",
            true,
        ),
    ] {
        put_all("changed");
        if initially_missing && reported == log_name {
            std::fs::remove_file(root.join(log_name)).unwrap();
        }
        let (database, live, log) = (id("data.db"), root.join("data.db"), root.join(late));
        RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |entry: &str, _: &Path| {
                if entry == database {
                    assert_eq!(std::fs::read(&live).unwrap(), b"backed up");
                    std::fs::write(&log, b"written meanwhile").unwrap();
                }
                Ok(())
            }))
        });
        let result = restore();
        RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
        let (found, message) = result.unwrap_err();
        assert_eq!(found, code, "{message}");
        for part in [
            root.join(reported).display().to_string(),
            "data.db had just been replaced and is back as it was. Neither the database".into(),
            format!("stay committed: {}.", id("a.txt")),
        ] {
            assert!(message.contains(&part), "{part}: {message}");
        }
        assert!(!message.contains("before installation"), "{message}");
        assert_eq!(read("data.db"), "changed");
        assert_eq!(read(late), "written meanwhile");
        assert_eq!(read("a.txt"), "backed up");
        // The original is at its place, so there is no copy of it.
        kept += 1;
        assert_eq!(kept_originals(), kept, "only that of a.txt");
        let left_over = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .find(|name| name.starts_with(".data.db"));
        assert_eq!(left_over, None);

        // Nothing has to be repaired before the next restore.
        if late == "data.db-journal" {
            std::fs::remove_file(root.join(late)).unwrap();
        }
        restore().unwrap();
        assert!(files.iter().all(|name| read(name) == "backed up"));
        kept += files.len();
        assert_eq!(kept_originals(), kept);
    }

    drop(state);
    let state = ceremony_test_state_at(home.join("engram")).1;
    boot_recovery(&state).unwrap();
    state.check_global_restore_recovery().unwrap();
    assert!(files.iter().all(|name| read(name) == "backed up"));
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_database_is_put_back_if_a_log_appears_outside_its_install_group() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("checkout");
    let (database, selected_log) = ("Ledger.db", "ledger.db-WAL");
    repos::tests::init_repo(&root, &format!("{database}\n{selected_log}\n"));
    let live = root.join(database);
    let selected = root.join(selected_log);
    let late = root.join("Ledger.db-wal");
    for file in [&live, &selected] {
        std::fs::write(file, b"backed up").unwrap();
    }
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    std::fs::write(&live, b"original database").unwrap();
    std::fs::remove_file(&selected).unwrap();

    let database = repos::file_entry_id(&root, database);
    let (during, swapped, log) = (database.clone(), live.clone(), late.clone());
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |entry: &str, _: &Path| {
            if entry == during {
                assert_eq!(std::fs::read(&swapped).unwrap(), b"backed up");
                std::fs::write(&log, b"new log").unwrap();
            }
            Ok(())
        }))
    });
    let result = state.restore_run(&json!({
        "generation": captured["generation"],
        "paths": [database, repos::file_entry_id(&root, selected_log)],
        "overwrite": true,
    }));
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
    let (code, message) = result.unwrap_err();
    assert_eq!(code, "restore_database_log_present", "{message}");
    assert_eq!(std::fs::read(&live).unwrap(), b"original database");
    assert_eq!(std::fs::read(&late).unwrap(), b"new log");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// The log of a backup would be replayed over the database that is here now, and
/// that database isn't among the originals that a restore keeps.
#[test]
fn a_log_is_not_put_beside_a_database_that_stays() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("checkout");
    repos::tests::init_repo(&root, "data.db\ndata.db-wal\nnotes-journal\ntree/\n");
    std::fs::create_dir_all(root.join("tree")).unwrap();
    let files = [
        "data.db",
        "data.db-wal",
        "notes-journal",
        "tree/x.db",
        "tree/x.db-journal",
    ];
    let put_all = |bytes: &str| {
        for name in files {
            std::fs::write(root.join(name), bytes).unwrap();
        }
    };
    let read = |name: &str| std::fs::read_to_string(root.join(name)).unwrap();
    put_all("backed up");
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let listed = |name: &str| repos::file_entry_id(&root, name);
    let in_folder = |name: &str| format!("{}/{name}", repos::entry_id(&root, "tree"));
    let restore = |paths: &[String]| {
        state.restore_run(&json!({
            "generation": captured["generation"], "paths": paths, "overwrite": true,
        }))
    };

    // A folder beside the log is no database.
    std::fs::create_dir(root.join("notes")).unwrap();
    put_all("changed");
    for (database, log, code) in [
        (
            listed("data.db"),
            listed("data.db-wal"),
            "restore_database_log_present",
        ),
        (
            in_folder("x.db"),
            in_folder("x.db-journal"),
            "restore_whole_entry_required",
        ),
    ] {
        let refusal = restore(&[listed("notes-journal"), log.clone()]).unwrap_err();
        assert_eq!(refusal.0, code, "{refusal:?}");
        assert!(
            refusal.1.contains("Restore the database together with"),
            "{refusal:?}"
        );
        assert!(files.iter().all(|name| read(name) == "changed"));
        restore(&[database, log]).unwrap();
        put_all("changed");
    }
    restore(&[listed("notes-journal")]).unwrap();
    assert_eq!(read("notes-journal"), "backed up");

    // Without a database there is nothing that the log could change.
    std::fs::remove_file(root.join("tree/x.db")).unwrap();
    restore(&[in_folder("x.db-journal")]).unwrap();
    assert_eq!(read("tree/x.db-journal"), "backed up");
    assert!(!root.join("tree/x.db").exists());
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

fn assert_v010_file_journal(state: &EngramState, live: &Path) -> PathBuf {
    let store = state.store.as_ref().unwrap();
    let summary = store
        .restore_run_summaries()
        .unwrap()
        .into_iter()
        .find(|run| run.states.contains("installed"))
        .expect("the interrupted swap is still installed");
    let rows = RestoreRunRows::load(store, summary.restore_id).unwrap();
    let [row] = &rows[..] else {
        panic!("expected one installed entry")
    };
    let parts: Vec<_> = row.entry_id.split('/').collect();
    let ["repo", _, "file", hex] = &parts[..] else {
        panic!("not a v0.1.0 file entry: {}", row.entry_id);
    };
    assert!(hex.len().is_multiple_of(2));
    let leaf = String::from_utf8(
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect(),
    )
    .unwrap();
    // The released verifier recognizes a file only if include-list parsing
    // returns the decoded name unchanged.
    assert!(
        matches!(engram_core::repo_backup::parse(&leaf).as_deref(), Ok([item]) if item.path == leaf),
        "v0.1.0 would treat {leaf:?} as a directory",
    );
    let detail = rows.recovery_detail().unwrap();
    assert_eq!(detail.target(&row.entry_id).unwrap(), live);
    assert_eq!(
        detail.preparations[&row.entry_id]
            .nodes
            .keys()
            .collect::<Vec<_>>(),
        [&leaf]
    );
    assert_eq!(detail.consented_plan.len(), 1);
    assert_eq!(detail.consented_plan[0].entry_id, row.entry_id);
    assert_eq!(detail.consented_plan[0].path, leaf);
    let key = engram_core::restore::restore_entry_key(&row.entry_id).unwrap();
    detail.scratch_dirs[&row.entry_id].join("undo").join(key)
}

/// Web projects are full of names like this one. A project's `.engram` list refuses it
/// as a pattern, but the folder that holds the file can be listed.
#[test]
fn a_file_with_the_name_of_a_pattern_is_restored_and_undone_as_a_file() {
    const NAME: &str = "[id].tsx";
    let _kdf_slot = kdf();
    let (home, mut state) = fleet_backup_test_fixture();
    let source = home.join("pattern-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree").join(NAME), b"backed up").unwrap();
    let (generation, folder, out_of_a_folder) =
        restored_single_file(&home, &state, &source.join("tree"), "filetree");
    let from_folder = json!({
        "generation": generation, "targetRoot": folder, "overwrite": true,
        "paths": [format!("single/data/{NAME}")],
    });

    let root = repos::tests::unlinked_dir(&home).join("checkout");
    repos::tests::init_repo(&root, "app/\n");
    let out_of_a_project = root.join("app").join(NAME);
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(&out_of_a_project, b"backed up").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let from_project = json!({
        "generation": captured["generation"], "overwrite": true,
        "paths": [format!("{}/{NAME}", repos::entry_id(&root, "app"))],
    });

    for (request, live) in [
        (from_folder, out_of_a_folder),
        (from_project, out_of_a_project),
    ] {
        for present in [true, false] {
            // The file as it was before the restore, and a check for that.
            let put_back = || {
                std::fs::remove_file(&live).unwrap();
                if present {
                    std::fs::write(&live, b"mine").unwrap();
                }
            };
            let assert_undone = |how: &str| {
                assert_eq!(live.exists(), present, "{how}: {}", live.display());
                if present {
                    assert_eq!(std::fs::read(&live).unwrap(), b"mine", "{how}");
                }
            };

            put_back();
            let result = state.restore_run(&request).unwrap();
            assert_eq!(result["restored"], request["paths"]);
            assert_eq!(result["plan"][0]["path"], NAME);
            assert_eq!(std::fs::read(&live).unwrap(), b"backed up");
            if present {
                let copies = PathBuf::from(result["preRestoreBackup"].as_str().unwrap());
                let copy = std::fs::read_dir(copies).unwrap().next().unwrap().unwrap();
                assert_eq!(std::fs::read(copy.path()).unwrap(), b"mine");
            }

            put_back();
            RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|_, _| Err("the new file is refused".into())))
            });
            let refusal = state.restore_run(&request).unwrap_err();
            assert_eq!(refusal.0, "restore_failed", "{refusal:?}");
            assert_undone("refused after the swap");

            RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(|_, _| panic!("the program stops")))
            });
            let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                state.restore_run(&request)
            }));
            RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
            assert!(stopped.is_err());
            assert_eq!(std::fs::read(&live).unwrap(), b"backed up");
            let undo = assert_v010_file_journal(&state, &live);
            if present {
                // Equal length, different contents: recovery must verify the digest.
                std::fs::write(&live, b"user edit").unwrap();
                drop(state);
                state = ceremony_test_state_at(home.join("engram")).1;
                boot_recovery(&state).unwrap();
                let refusal = state.check_restore_recovery_paths([&live]).unwrap_err();
                assert_eq!(refusal.0, "restore_recovery_pending");
                assert_eq!(std::fs::read(&live).unwrap(), b"user edit");
                assert_eq!(std::fs::read(&undo).unwrap(), b"mine");
                std::fs::write(&live, b"backed up").unwrap();
            }
            drop(state);
            state = ceremony_test_state_at(home.join("engram")).1;
            register_test_roots(&state, vec![root.clone()]);
            boot_recovery(&state).unwrap();
            assert_undone("stopped after the swap");
            state.check_restore_recovery_paths([&live]).unwrap();

            state.restore_run(&request).unwrap();
            assert_eq!(std::fs::read(&live).unwrap(), b"backed up");
        }
    }
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_file_with_the_name_of_a_pattern_keeps_its_name_in_restore_consequences() {
    const NAME: &str = "[id].tsx";
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let source = home.join("pattern-source");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join(NAME), b"backed up").unwrap();
    let (generation, root, file) = restored_single_file(&home, &state, &source, "filetree");
    let request = json!({
        "generation": generation, "targetRoot": root, "overwrite": true,
        "paths": [format!("single/data/{NAME}")], "keepBackup": false,
    });
    std::fs::write(&file, b"mine").unwrap();

    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|_, live| {
            std::fs::write(live, b"changed during restore").unwrap();
        }));
    });
    let result = state.restore_run(&request);
    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| hook.borrow_mut().take());
    let (code, message) = result.unwrap_err();
    assert_eq!(code, "restore_plan_changed", "{message}");
    assert!(message.contains(&format!("{NAME}:Replace")), "{message}");
    assert_eq!(std::fs::read(&file).unwrap(), b"changed during restore");

    RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|id, scratch| {
            let key = engram_core::restore::restore_entry_key(id).unwrap();
            std::fs::write(scratch.join("undo").join(key), b"changed after swap").unwrap();
            Ok(())
        }));
    });
    let result = state.restore_run(&request);
    RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
    let result = result.unwrap();
    let retained = &result["retainedUnconsentedData"][0];
    assert_eq!(retained["unconsentedPaths"], json!([NAME]));
    assert_eq!(
        std::fs::read(retained["path"].as_str().unwrap()).unwrap(),
        b"changed after swap"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"backed up");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn restoring_an_ordinary_file_by_its_path_only_writes_that_file() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let source = home.join("plain-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/notes"), b"backed up").unwrap();
    let (generation, root, file) =
        restored_single_file(&home, &state, &source.join("tree"), "filetree");
    std::fs::write(&file, b"changed").unwrap();
    let sibling = file.with_file_name("sibling");
    std::fs::write(&sibling, b"added since").unwrap();
    state
        .restore_run(&json!({
            "generation": generation, "targetRoot": root, "paths": ["single/data/notes"], "overwrite": true,
        }))
        .unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"backed up");
    assert_eq!(std::fs::read(&sibling).unwrap(), b"added since");

    // The name of a neighbour alone must not turn this into a replacement of
    // the whole folder, also if the caller allows files to be replaced.
    std::fs::write(&file, b"changed").unwrap();
    let journal = file.with_file_name("notes-journal");
    std::fs::write(&journal, b"a diary").unwrap();
    let refusal = state
        .restore_run(&json!({
            "generation": generation, "targetRoot": root, "paths": ["single/data/notes"], "overwrite": true,
        }))
        .unwrap_err();
    assert_eq!(refusal.0, "restore_whole_entry_required", "{refusal:?}");
    assert_eq!(std::fs::read(&file).unwrap(), b"changed");
    assert_eq!(std::fs::read(&sibling).unwrap(), b"added since");
    assert_eq!(std::fs::read(&journal).unwrap(), b"a diary");
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}
