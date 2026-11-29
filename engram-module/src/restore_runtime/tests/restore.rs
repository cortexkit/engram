use crate::test_support::*;
use crate::*;

#[test]
fn restore_small_relative_target_root_is_refused_by_both_operations() {
    let _kdf_slot = crate::test_support::kdf();
    let (home, state, generation, _, _) = restore_safety_fixture(false);
    let request = json!({"generation": generation, "targetRoot": "relative", "kind": "not-configured", "id": "test", "dryRun": true});
    for result in [state.restore_run(&request), state.restore_unit(&request)] {
        let (code, detail) = result.unwrap_err();
        assert_eq!(code, "invalid_request", "{detail}");
        assert!(detail.contains("targetRoot"), "{detail}");
        assert!(detail.contains("absolute"), "{detail}");
    }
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
fn historical_restore_uses_generation_epoch_after_key_rotation() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = staged_local_publication();
    let mut keystore = state.enrollment().unwrap();
    let historical_key = keystore.bmk_for_epoch(0).unwrap();
    keystore.bmks.push((1, [0x91; 32]));

    let mut historical = generation;
    historical.key_epoch = 0;
    assert_eq!(
        EngramState::restore_generation_key(&keystore, &historical).unwrap(),
        (0, historical_key)
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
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
        staging_dir: current,
        staging_root: staging_root.into(),
        cloud: None,
        restore_pin: None,
        keystore: Arc::clone(&keystore),
        missing_cloud_objects: Default::default(),
    };
    for (object_id, expected) in [
        (old_id, b"reused-old".as_slice()),
        (new_id, b"new-epoch".as_slice()),
    ] {
        let wire = source
            .find(&object_id, &hex16(&object_id))
            .unwrap()
            .unwrap();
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
