use crate::test_support::*;
use crate::*;

#[test]
fn restore_reports_a_legacy_empty_repo_file_without_touching_its_target() {
    use engram_core::commit::{Entry, Item, ItemKind};

    let _kdf = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let project = repos::tests::unlinked_dir(&data_home).join("shop");
    std::fs::create_dir_all(&project).unwrap();
    let large = project.join("large.bin");
    std::fs::write(&large, b"already here").unwrap();
    register_test_roots(&state, vec![project.clone()]);
    let missing = repos::file_entry_id(&project, "large.bin");
    let entries = [
        Entry {
            entry_id: missing.clone(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![],
        },
        Entry {
            entry_id: repos::file_entry_id(&project, "note.txt"),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![Item {
                path: "note.txt".into(),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: 0,
                digest: *blake3::hash(b"").as_bytes(),
                data: vec![],
                symlink_target: String::new(),
            }],
        },
    ];
    let generation = stage_historical_manifest(&state, &entries).device_seq;
    for dry_run in [true, false] {
        let reply = state
            .restore_run(&json!({"generation": generation, "dryRun": dry_run}))
            .expect("an old oversized-file entry must not block other files");
        assert!(
            reply["report"].as_array().unwrap().iter().any(|message| {
                message
                    .as_str()
                    .is_some_and(|text| text.contains("large.bin") && text.contains("too large"))
            }),
            "{reply}"
        );
        assert_eq!(std::fs::read(&large).unwrap(), b"already here");
        assert_eq!(project.join("note.txt").is_file(), !dry_run);
    }
    let (code, message) = state
        .restore_run(&json!({"generation": generation, "entry": missing}))
        .unwrap_err();
    assert_eq!(code, "not_found", "{message}");
    assert!(
        message.contains("large.bin") && message.contains("holds no copy"),
        "{message}"
    );
    assert_eq!(std::fs::read(&large).unwrap(), b"already here");

    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn restore_refuses_colliding_normalized_keys_before_work_or_journal() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let generation = stage_historical_colliding_manifest(&state);
    let data_dir = state.keystore.as_ref().unwrap().data_dir();
    let target_root = data_home.join("restore-target");
    assert_eq!(restore_journal_row_count(&data_dir), 0);
    assert!(!data_dir.join("restore").exists());

    let error = state
        .restore_run(&json!({
            "generation": generation.device_seq,
            "targetRoot": target_root,
            "captureOnly": true,
        }))
        .unwrap_err();

    assert_eq!(error.0, "restore_failed", "{}", error.1);
    assert!(error.1.contains("EntryKeyCollision"));
    assert!(error.1.contains("a/b") && error.1.contains("a_b"));
    assert!(
        !target_root.exists(),
        "an unrepresentable generation must not create a live target"
    );
    assert!(
        !data_dir.join("restore").exists(),
        "validation must precede restore work-directory creation"
    );
    assert!(
        !data_dir.join("restore-backups").exists(),
        "validation must precede retained-backup creation"
    );
    assert_eq!(
        restore_journal_row_count(&data_dir),
        0,
        "validation must precede every restore journal write"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}
