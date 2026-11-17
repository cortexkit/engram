use crate::test_support::*;
use crate::*;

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
