use crate::test_support::*;
use crate::*;

#[test]
fn manual_capture_records_generation_trigger() {
    let _kdf_slot = kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let reply = state
        .backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true,
        }))
        .unwrap();
    let (_, trigger) = state
        .store
        .as_ref()
        .unwrap()
        .generation_with_trigger(reply["generation"].as_u64().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(trigger, Some(engram_store::GenerationTrigger::Manual));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// A device with no published head must capture against an EMPTY reusable
/// set. The only way its stored map can hold rows is that earlier captures
/// warmed it and their publishes never landed, so every row names an object
/// the cloud holds as Pending or DeletePending. Reusing one is refused
/// (`object_being_deleted`); the self-heal evicts the single id the worker
/// named, deletes the staged generation and recaptures -- and the next
/// capture reuses the next poisoned row. That loop spent 43.7 GB of quota in
/// ten minutes on the live account, paying a full fleet capture per bad id.
///
/// The assertion is on the PERSISTED map after capture rather than on the
/// capture's outcome, because a poisoned row that survives is invisible in a
/// captureOnly run and only fires later, at publish, against the cloud.
#[test]
fn a_device_with_no_published_head_captures_against_an_empty_reusable_set() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::envelope::{ObjectContext, ObjectType};

    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(
        &data_home,
        "magic-context",
        "magic-context/context-db",
        0x33,
    );
    let ks = state.enrollment().expect("fixture enrollment");
    let store = state.store.as_ref().expect("fixture store");

    // A row naming an object that was never published: exactly what a failed
    // publish leaves behind.
    const POISON: [u8; 16] = [0xAB; 16];
    let mut map = engram_core::dedup::DedupMap::default();
    map.rows.insert(
        "00".repeat(32),
        engram_core::dedup::MapRow {
            object_id: POISON,
            encoding_id: 1,
            key_epoch: 0,
            raw_len: 4096,
            slice: None,
            wire_len: Some(8192),
            wire_b3: Some([10; 32]),
        },
    );
    let ctx = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: [5u8; 16],
        object_type: ObjectType::DedupMap,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    persist_dedup_map(
        store,
        &ks,
        [5u8; 16],
        &ctx,
        &[0u8; 24],
        Some(serde_json::to_vec(&map).expect("serialize")),
    )
    .expect("seed the poisoned map");
    assert!(
        load_dedup_map(store, &ks)
            .expect("the seeded map must load")
            .rows
            .values()
            .any(|row| row.object_id == POISON),
        "precondition: the poisoned row must be in the map before capture, or \
             this test passes without exercising the reset"
    );
    assert!(
        store
            .newest_published_generation()
            .expect("store readable")
            .is_none(),
        "precondition: the fixture must have no published head"
    );

    // The fixture enrolls local-only because a cloud enrollment needs a
    // credential. Recording the quota is what enrolling against a cloud
    // durably does, and it is the field the rule reads. `Keystore` is
    // deliberately not `Clone` (it zeroizes on drop), so this edits the
    // custodian file rather than round-tripping the secret through memory.
    let keystore_path = data_home.join("engram").join("keystore.json");
    let mut custodian: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&keystore_path).expect("keystore file"))
            .expect("keystore json");
    custodian["cloud_quota_bytes"] = json!(96u64 * 1024 * 1024 * 1024);
    std::fs::write(
        &keystore_path,
        serde_json::to_vec(&custodian).expect("serialize"),
    )
    .expect("record a cloud enrollment");
    drop(ks);
    let ks = state.enrollment().expect("reload the cloud enrollment");
    assert!(
        ks.cloud_quota_bytes.is_some(),
        "precondition: the fixture must be a CLOUD enrollment, or this test \
             exercises the local-only rule instead"
    );
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("capture must succeed");

    let after = load_dedup_map(store, &ks).expect("the map must be readable after capture");
    assert!(
        !after.rows.values().any(|row| row.object_id == POISON),
        "a device with no published head reused an object that was never \
             published: {} rows survived the capture",
        after.rows.len()
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_status_reports_zero_problem_counts_for_a_healthy_fleet() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);

    let status = state.status(&json!({}));
    let status_object = status.as_object().unwrap();
    assert_eq!(status_object.get("uncapturableEntries").unwrap(), &json!(0));
    assert_eq!(status_object.get("invalidDescriptors").unwrap(), &json!(0));
    let alpha = status["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == "alpha")
        .unwrap();
    assert_eq!(alpha["entries"], json!(1));
    assert_eq!(alpha["capturable"], json!(1));

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_status_marks_fleet_counts_unmeasured_without_a_discovery_root() {
    let _kdf_slot = crate::test_support::kdf();
    let status = EngramState::default().status(&json!({}));
    let status_object = status.as_object().unwrap();
    assert_eq!(
        status_object.get("uncapturableEntries").unwrap(),
        &serde_json::Value::Null
    );
    assert_eq!(
        status_object.get("invalidDescriptors").unwrap(),
        &serde_json::Value::Null
    );
}

#[test]
fn duplicate_portable_entry_id_fails_before_staging() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    std::fs::create_dir_all(source.join("other-tree")).unwrap();
    std::fs::write(source.join("other-tree/data.bin"), vec![0x6b; 96_000]).unwrap();
    std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/shared","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/shared","class":"portable","mechanism":"filetree","path":"other-tree"}
            ]}"#,
        )
        .unwrap();

    let error = state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap_err();
    assert_eq!(error.0, "capture_failed");
    assert!(error.1.contains("PortableEntryIdCollision"));
    assert!(error.1.contains("configs/shared"));
    assert!(error.1.contains("configs_shared"));
    assert!(
        !path.join("staging").exists(),
        "catalog validation must fail before staging is created"
    );
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .list_unpublished_generations()
        .unwrap()
        .is_empty());

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn malformed_descriptor_in_two_module_fleet_captures_the_valid_module() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_descriptor(&data_home, "beta", "{");

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a malformed descriptor no longer stops the fleet");
    assert_rejected_module_not_captured(&state, &result, &["beta"], "descriptor rejected");

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A module's list breaks while a backup runs, and the cloud then refuses that
/// backup. The run captures again and meets the rejected list only there, so
/// that attempt has to put it on record.
#[test]
fn a_descriptor_that_breaks_before_the_recapture_is_recorded_once() {
    let Some(modules) = modules_rejected_after_a_recapture([0xb6; 16], None) else {
        return;
    };
    assert_eq!(modules, ["beta"]);
}

/// The same, but the first attempt met another rejected list already. The
/// backup that comes out carries both modules forward, so both are named.
#[test]
fn a_recapture_names_the_modules_that_it_met_itself() {
    let Some(modules) = modules_rejected_after_a_recapture([0xb7; 16], Some("gamma")) else {
        return;
    };
    assert_eq!(modules, ["beta", "gamma"]);
}

/// The modules that are on record as rejected after a run that captured twice.
/// The list of `broken_before` is broken for both attempts, and that of "beta"
/// only for the second one. Returns None without a Worker runtime.
fn modules_rejected_after_a_recapture(
    account: [u8; 16],
    broken_before: Option<&str>,
) -> Option<Vec<String>> {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_worker, home, state, mut params) = fleet_worker_fixture(account)?;
    register_test_roots(&state, vec![]);
    write_fleet_module(&home, "alpha", "alpha/state", 0x11);
    write_fleet_module(&home, "beta", "beta/state", 0x22);
    if let Some(module) = broken_before {
        write_fleet_module(&home, module, &format!("{module}/state"), 0x44);
    }
    let first = state.backup_run_management(&params).unwrap();
    assert_eq!(first["published"], true, "{first}");
    let store = state.store.as_ref().unwrap();
    assert!(store.descriptor_rejection_status().unwrap().is_none());

    // Beta stays the same, so the backup reuses its uploaded data. The cloud
    // refuses that once, because the upload doesn't name where it comes from.
    write_fleet_module(&home, "alpha", "alpha/state", 0x33);
    params["testPublishWithoutSources"] = json!(true);
    if let Some(module) = broken_before {
        write_fleet_descriptor(&home, module, "{");
    }
    let broken_home = home.clone();
    let mut broken = false;
    capture::run::capture_pass_test_hook::set(move |_, _, _| {
        if !std::mem::replace(&mut broken, true) {
            write_fleet_descriptor(&broken_home, "beta", "{");
        }
    });
    let result = state.backup_run_management(&params);
    capture::run::capture_pass_test_hook::clear();
    let result = result.expect("the valid module is still backed up");

    assert_eq!(result["published"], true, "{result}");
    assert_eq!(
        result["generation"].as_u64(),
        first["generation"].as_u64().map(|seq| seq + 2),
        "the run captured twice: {result}"
    );
    let rejection = store.descriptor_rejection_status().unwrap().unwrap();
    assert_eq!(rejection.count, 1);
    assert!(rejection.active());
    assert_eq!(rejection.rejected_generation, result["generation"].as_u64());
    let modules = rejection
        .modules
        .into_iter()
        .map(|module| module.module_id)
        .collect();

    drop(state);
    let _ = std::fs::remove_dir_all(home);
    Some(modules)
}

#[cfg(unix)]
#[test]
fn unreadable_descriptor_metadata_is_invalid_and_not_captured() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_module(&data_home, "beta", "beta/state", 0x22);
    let beta_dir = data_home.join("beta");
    let mut unreadable = UnreadablePathGuard::new(&beta_dir);

    let discovery = fleet::discover(&data_home);
    assert_eq!(discovery.error, None);
    assert!(
        discovery.modules.iter().any(|module| matches!(
            module,
            fleet::ModuleCatalog::Invalid { module_id, error }
                if module_id == "beta" && error.contains("descriptor metadata")
        )),
        "permission uncertainty must be invalid, not not-enrolled: {:?}",
        discovery.modules
    );

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("an unreadable descriptor no longer stops the fleet");
    assert_rejected_module_not_captured(&state, &result, &["beta"], "descriptor metadata");

    unreadable.restore();
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A refused table exclusion leaves the entry's last good copy standing
/// in for it, so its new writes are not backed up: health degrades and
/// names the entry and the refusal until a generation captures it again.
#[test]
fn a_refused_table_exclusion_degrades_health_by_name_until_captured_again() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let beta = write_fleet_excluding_page_db_module(&data_home, "beta");
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("healthy capture");
    state.refresh_health_cache();
    let (_, detail, metrics) = state.health_report();
    assert!(metrics["refusedTableExclusions"] == json!([]), "{detail}");
    assert_eq!(metrics["refusedTableExclusions"], json!([]));

    beta.execute_batch(
        "CREATE TABLE pinned(id INTEGER PRIMARY KEY, log_id INTEGER REFERENCES log(id));",
    )
    .unwrap();
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a refused exclusion does not stop the fleet");
    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(
        health,
        HealthStatus::Degraded,
        "a refused exclusion must degrade health: {detail}"
    );
    assert!(
            metrics["refusedTableExclusions"][0]["reason"].as_str().unwrap().contains(
                "page-db entry not captured: exclude_tables [log] cannot be emptied in this snapshot: table \"pinned\" has a foreign key into excluded table \"log\""
            ),
            "health must name the refused exclusion: {detail}"
        );
    assert_eq!(
        metrics["refusedTableExclusions"][0]["entryId"],
        json!("beta/store")
    );
    let status = state.status(&json!({}));
    assert_eq!(
        status["refusedTableExclusions"][0]["entryId"],
        json!("beta/store"),
        "{status}"
    );

    beta.execute_batch("DROP TABLE pinned;").unwrap();
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("the fixed entry captures again");
    state.refresh_health_cache();
    let (_, detail, metrics) = state.health_report();
    assert!(metrics["refusedTableExclusions"] == json!([]), "{detail}");
    assert_eq!(metrics["refusedTableExclusions"], json!([]));
    assert_eq!(
        state.status(&json!({}))["refusedTableExclusions"],
        json!([])
    );

    drop(beta);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn fleet_entry_names_are_scoped_to_their_declaring_modules() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/shared/state", 0x11);
    write_fleet_module(&data_home, "beta", "beta/shared/state", 0x22);

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(result["entries"], json!(2));
    let generations = state
        .store
        .as_ref()
        .unwrap()
        .list_unpublished_generations()
        .unwrap();
    assert_eq!(generations.len(), 1);
    assert_eq!(generations[0].entry_count, 2);

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn fleet_refuses_case_folded_entry_id_collision_before_recording_generation() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    // Distinct directory names keep the fixture valid on case-insensitive
    // hosts, while the derived restore keys still differ only by case.
    write_fleet_module(&data_home, "Case", "Case/_Entry", 0x11);
    write_fleet_module(&data_home, "case_", "case_/Entry", 0x22);

    let error = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap_err();

    assert_eq!(error.0, "capture_failed");
    assert!(error.1.contains("Case/_Entry"));
    assert!(error.1.contains("case_/Entry"));
    assert!(error.1.contains("Case"));
    assert!(error.1.contains("case_"));
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap()
            .is_empty(),
        "a path-colliding fleet must not record a generation"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn fleet_refuses_canonically_equivalent_entry_id_collision() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    // The underscore distinguishes directories even on normalization-
    // insensitive hosts but leaves canonically equivalent restore keys.
    write_fleet_module(&data_home, "caf\u{e9}", "caf\u{e9}/_entry", 0x11);
    write_fleet_module(&data_home, "cafe\u{301}_", "cafe\u{301}_/entry", 0x22);

    let error = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap_err();

    assert_eq!(error.0, "capture_failed");
    assert!(error.1.contains("caf\u{e9}/_entry"));
    assert!(error.1.contains("cafe\u{301}_/entry"));
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap()
            .is_empty(),
        "a canonically equivalent fleet must not record a generation"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn distinct_fleet_entry_ids_capture_every_module() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_module(&data_home, "beta", "beta/state", 0x22);

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(result["entries"], json!(2));
    let generations = state
        .store
        .as_ref()
        .unwrap()
        .list_unpublished_generations()
        .unwrap();
    assert_eq!(generations.len(), 1);
    assert_eq!(generations[0].entry_count, 2);
    let staging_dir = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&generations[0].pub_id));
    assert!(
        staging_dir.is_dir(),
        "a successfully recorded generation must disarm provisional cleanup"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [staging_dir.parent().unwrap(), staging_dir.as_path()] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        for file in std::fs::read_dir(&staging_dir).unwrap() {
            let path = file.unwrap().path();
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                path.display()
            );
        }
    }

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn declared_live_fleet_entry_ids_capture_every_module() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module_entries(
        &data_home,
        "broca",
        &[
            ("broca/session-wals", "session-wals", 0x11),
            ("broca/run-index", "run-index", 0x22),
            ("broca/leases", "leases", 0x33),
            ("broca/request-dumps", "request-dumps", 0x44),
        ],
    );
    write_fleet_module_entries(
        &data_home,
        "magic-context",
        &[
            ("magic-context/context-db", "context-db", 0x55),
            ("magic-context/module-store", "module-store", 0x66),
            ("magic-context/embedding-models", "embedding-models", 0x77),
            ("magic-context/rpc", "rpc", 0x88),
        ],
    );

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(result["entries"], json!(8));
    let generations = state
        .store
        .as_ref()
        .unwrap()
        .list_unpublished_generations()
        .unwrap();
    assert_eq!(generations.len(), 1);
    assert_eq!(generations[0].entry_count, 8);

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_verify_with_references_and_zero_sample_is_inconclusive_not_successful() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, total_chunks) = backup_verification_fixture();

    let zero_sample = state
        .backup_verify(&json!({
            "generation": generation,
            "sample": 0,
            "captureOnly": true,
        }))
        .unwrap();
    let full = state
        .backup_verify(&json!({
            "generation": generation,
            "captureOnly": true,
        }))
        .unwrap();

    assert_eq!(zero_sample["ok"], json!(false));
    assert_eq!(zero_sample["manifestVerified"], json!(true));
    assert_eq!(zero_sample["chunksChecked"], json!(0));
    assert_eq!(zero_sample["chunksSkipped"], json!(total_chunks));
    assert_eq!(zero_sample["failures"], json!([]));
    assert!(zero_sample["scope"]
        .as_str()
        .unwrap()
        .starts_with("INCONCLUSIVE:"));

    assert_eq!(full["ok"], json!(true));
    assert_eq!(full["chunksChecked"], json!(total_chunks));
    assert_eq!(full["chunksSkipped"], json!(0));
    assert_eq!(full["failures"], json!([]));
    assert!(full["scope"].as_str().unwrap().starts_with("FULL:"));
    assert_ne!(zero_sample["scope"], full["scope"]);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn backup_verify_positive_sample_stays_successful() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, total_chunks) = backup_verification_fixture();

    let sampled = state
        .backup_verify(&json!({
            "generation": generation,
            "sample": 1,
            "captureOnly": true,
        }))
        .unwrap();

    assert_eq!(sampled["ok"], json!(true));
    assert!(sampled["chunksChecked"].as_u64().unwrap() > 0);
    assert_eq!(
        sampled["chunksChecked"].as_u64().unwrap() + sampled["chunksSkipped"].as_u64().unwrap(),
        total_chunks
    );
    assert_eq!(sampled["failures"], json!([]));
    assert!(sampled["scope"].as_str().unwrap().starts_with("SAMPLED:"));

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn backup_verify_checks_page_db_whole_db_and_filetree_entries_and_names_a_corrupt_slab() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();

    // All three mechanisms verify. The page-db entry's single whole
    // reference is its page-map tip: read as a chunk it fails to open, which
    // is how every page-db entry used to fail.
    let full = fixture.verify(json!({}));
    assert_eq!(full["ok"], json!(true), "{full}");
    assert_eq!(full["failures"], json!([]));
    assert!(
        full["scope"].as_str().unwrap().starts_with("FULL:"),
        "{full}"
    );
    assert!(full["mapObjectsChecked"].as_u64().unwrap() > 0, "{full}");
    for entry in full["entries"].as_array().unwrap() {
        assert!(entry["checked"].as_u64().unwrap() > 0, "{full}");
        assert_eq!(entry["checked"], entry["objects"], "{full}");
    }
    assert_eq!(full["source"], json!("local"));

    // One flipped byte in one staged slab: the verify fails and names the
    // entry and the object.
    let slab = fixture.a_page_slab();
    let staged_slab = staging_dir_of(&fixture.state, &fixture.row).join(hex16(&slab));
    let original = corrupt_object_file(&staged_slab);
    let corrupt = fixture.verify(json!({}));
    assert_eq!(corrupt["ok"], json!(false), "{corrupt}");
    assert_eq!(failure_entries(&corrupt), vec!["mixed/pages"], "{corrupt}");
    assert_eq!(corrupt["failures"][0]["object"], json!(hex16(&slab)));
    assert!(
        corrupt["failures"][0]["problem"]
            .as_str()
            .unwrap()
            .contains("failed authenticated decryption"),
        "{corrupt}"
    );
    std::fs::write(&staged_slab, original).unwrap();

    // The same byte flipped in the cloud copy only. A cloud-source verify
    // reads nothing from staging, so it must see the corruption; the
    // default source reads the intact staged copy and passes.
    corrupt_object_file(&fixture.cloud.dir.join(hex16(&slab)));
    let cloud = fixture.verify(json!({ "source": "cloud" }));
    assert_eq!(cloud["ok"], json!(false), "{cloud}");
    assert_eq!(cloud["source"], json!("cloud"));
    assert_eq!(cloud["reads"]["local"], json!(0), "{cloud}");
    assert_eq!(failure_entries(&cloud), vec!["mixed/pages"], "{cloud}");
    assert_eq!(cloud["failures"][0]["object"], json!(hex16(&slab)));
    let local = fixture.verify(json!({}));
    assert_eq!(local["ok"], json!(true), "{local}");
    assert_eq!(local["reads"]["cloud"], json!(0), "{local}");
}

#[test]
fn backup_verify_from_the_cloud_opens_a_patch_mixing_raw_and_zstd_slabs() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::envelope::{Encoding, ObjectType};
    let (data_home, state) = fleet_backup_test_fixture();
    let (connection, params) = page_db_fixture(&data_home);
    // Every slab in production heads was sealed Raw before slabs were
    // compressed; the head here is written the same way.
    let (_, head) = engram_core::capture_db::with_slab_encoding(Encoding::Raw, || {
        capture_and_mark_published(&state, &params)
    });
    touch_a_few_pages(&connection, 0xC7);
    let (run, patch) = capture_and_mark_published(&state, &params);
    assert_eq!(run["pageDb"][0]["capture"], json!("patch"), "{run}");

    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(patch.key_epoch).unwrap();
    let journal = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: patch.key_epoch,
        dir: staging_dir_of(&state, &patch),
    }
    .resume()
    .unwrap();
    let slab_encodings: std::collections::BTreeSet<u8> = journal.entries["page-test/db"][0]
        .closure_only
        .iter()
        .filter(|reference| reference.object_type == ObjectType::Slab)
        .map(|reference| reference.encoding_id)
        .collect();
    assert_eq!(
        slab_encodings,
        std::collections::BTreeSet::from([Encoding::Raw as u8, Encoding::Zstd as u8]),
        "the patch reuses the head's Raw slabs and adds Zstd ones"
    );

    // The cloud holds both generations' objects, as two publishes leave it;
    // local staging is moved aside so nothing can be served from it.
    let cloud_dir = data_home.join("cloud-objects");
    std::fs::create_dir_all(&cloud_dir).unwrap();
    for generation in [&head, &patch] {
        for object in std::fs::read_dir(staging_dir_of(&state, generation)).unwrap() {
            let object = object.unwrap();
            if object.file_type().unwrap().is_file() {
                std::fs::copy(object.path(), cloud_dir.join(object.file_name())).unwrap();
            }
        }
    }
    let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
    std::fs::rename(&staging_root, data_home.join("staging-aside")).unwrap();
    let cloud = Arc::new(DirectoryCloud {
        dir: cloud_dir,
        reads: Default::default(),
    });
    *state.verify_cloud_override.lock().unwrap() =
        Some(Arc::clone(&cloud) as Arc<dyn CloudObjectReader>);

    let report = state
        .backup_verify(&json!({ "generation": patch.device_seq, "source": "cloud" }))
        .unwrap();
    assert_eq!(report["ok"], json!(true), "{report}");
    assert_eq!(report["failures"], json!([]), "{report}");
    assert_eq!(report["reads"]["local"], json!(0), "{report}");
    let entry = &report["entries"][0];
    assert!(entry["checked"].as_u64().unwrap() > 0, "{report}");
    assert_eq!(entry["checked"], entry["objects"], "{report}");
    let raw = entry["encodings"]["raw"].as_u64().unwrap_or(0);
    let zstd = entry["encodings"]["zstd"].as_u64().unwrap_or(0);
    assert!(raw > 0 && zstd > 0, "{report}");
    assert_eq!(raw + zstd, entry["checked"].as_u64().unwrap(), "{report}");
    assert_eq!(report["encodings"], entry["encodings"], "{report}");

    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_verify_cloud_source_reads_the_cloud_even_with_staging_moved_aside() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();
    let staging = staging_dir_of(&fixture.state, &fixture.row);
    let aside = fixture.data_home.join("staging-aside");
    std::fs::rename(&staging, &aside).unwrap();

    let cloud = fixture.verify(json!({ "source": "cloud" }));
    assert_eq!(cloud["ok"], json!(true), "{cloud}");
    assert_eq!(cloud["reads"]["local"], json!(0));
    assert_eq!(
        cloud["reads"]["cloud"].as_u64().unwrap(),
        fixture.cloud.reads(),
        "every read, the manifest included, came from the cloud"
    );

    let refused = fixture
        .state
        .backup_verify(&json!({ "generation": fixture.row.device_seq, "source": "disk" }))
        .unwrap_err();
    assert_eq!(refused.0, "invalid_params");
}

#[test]
fn backup_verify_sample_one_fetches_one_data_object_per_entry() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();
    let tree_objects = fixture.planned_objects("mixed/tree").len();
    assert!(
        tree_objects >= MIXED_TREE_FILES,
        "each file is its own chunk: {tree_objects}"
    );

    let before = fixture.cloud.reads();
    let sampled = fixture.verify(json!({ "sample": 1, "source": "cloud" }));
    let fetched = fixture.cloud.reads() - before;
    assert_eq!(sampled["ok"], json!(true), "{sampled}");
    assert!(sampled["scope"].as_str().unwrap().starts_with("SAMPLED:"));
    for entry in sampled["entries"].as_array().unwrap() {
        assert_eq!(entry["checked"], json!(1), "{sampled}");
    }
    let tree = sampled["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["entry"] == "mixed/tree")
        .unwrap();
    assert_eq!(tree["objects"], json!(tree_objects));
    // One manifest, every index piece, one data object for each of the
    // three entries, and the page-db entry's page map, which is always
    // read in full.
    let map_objects = sampled["mapObjectsChecked"].as_u64().unwrap();
    let piece_count = pieced_root_rows(&fixture.state, &fixture.row).len() as u64;
    assert_eq!(fetched, 1 + piece_count + 3 + map_objects, "{sampled}");
    assert_eq!(
        sampled["chunksSkipped"].as_u64().unwrap(),
        sampled["objectsReferenced"].as_u64().unwrap() - 3
    );
}

#[test]
fn unknown_capture_gate_is_reported_and_preserves_due_capture_priority() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let _environment = capture_environment_token(&state, &params);
    let store = state.store.as_ref().unwrap();
    for attempt in 0..CAPTURE_FAILURE_CEILING {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some(&format!("unevaluated failure {attempt}")),
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    state.refresh_health_cache();

    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded);
    assert!(
        metrics["captureFailureCeilingReached"].is_null(),
        "unknown gate detail: {detail}"
    );
    assert_eq!(metrics["captureHalted"], serde_json::Value::Null);
    assert_eq!(
        metrics["captureFailureCeilingReached"],
        serde_json::Value::Null
    );
    assert_eq!(metrics["captureFailureGateAgeMs"], serde_json::Value::Null);
    assert_eq!(
        state.status(&json!({}))["captureAttempt"]["standingCost"]["state"],
        json!("not_evaluated")
    );

    let mut inputs = due_capture_inputs();
    inputs.network_metered = false;
    let prepared = prepare_scheduler_capture(&state, &inputs, |_| params.clone())
        .expect("an unknown gate must not consume a due capture tick");
    assert_ne!(prepared.gate.halted(), Some(true));

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_preserves_obsolete_plan_as_a_recapture_signal() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, ks, generation) = staged_successor_after_published_head();
    let descriptor = ceremony_test_storage_descriptor(&path);
    let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
    make_staged_generation_stale(&path, &state, &ks, &generation);
    drop(state);

    drive_production_startup_blocking(&descriptor);

    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    assert!(
        store
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_some(),
        "startup must preserve the obsolete row until publication admission recaptures it"
    );
    assert!(
        staging_dir.exists(),
        "startup must keep the immutable plan needed to identify its obsolete base"
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn obsolete_backlog_recaptures_even_when_the_current_head_is_recent() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, params)) = upload_retry_fixture([0xf3; 16]) else {
        return;
    };
    state.backup_run_management(&params).unwrap();
    let mut stage = params.clone();
    stage["captureOnly"] = json!(true);
    let staged = state.backup_run_management(&stage).unwrap();
    let seq = staged["generation"].as_u64().unwrap();
    let local = rusqlite::Connection::open(path.join("store.db")).unwrap();
    // A failed cleanup must not erase the need to replace this old plan.
    local.execute_batch(&format!("CREATE TRIGGER interrupt_cleanup BEFORE DELETE ON generations WHEN OLD.device_seq={seq} BEGIN SELECT RAISE(ABORT,'interrupted cleanup'); END")).unwrap();
    std::fs::write(path.join("upload-source/tree/data.bin"), vec![0x6b; 96_000]).unwrap();
    state.backup_run_management(&params).unwrap();
    local
        .execute_batch("DROP TRIGGER interrupt_cleanup")
        .unwrap();
    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(
        runtime.block_on(drain_staged_backlog(Arc::clone(&state), params)),
        "obsolete backlog must recapture without waiting for the daily schedule"
    );
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.unpublished_count().unwrap(), 0);
    assert_eq!(
        store
            .newest_published_generation()
            .unwrap()
            .unwrap()
            .device_seq,
        seq + 2
    );
    let attempt = store.capture_attempt().unwrap().unwrap();
    assert_eq!(attempt.caller, engram_store::CaptureCaller::Scheduler);
    assert_eq!(attempt.consecutive_failures, 0);
    assert_eq!(
        state
            .consecutive_stale_dedup_self_heals
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    drop(local);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn recapture_after_sweep_signs_fresh_reserved_sequence_and_surviving_parent() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let capture = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    state.backup_run_management(&capture).unwrap();
    let store = state.store.as_ref().unwrap();
    let published = store.unpublished_generation(None).unwrap().unwrap();
    store
        .complete_publication(
            published.device_seq,
            published.staged_bytes,
            published.entry_count,
            1,
            [0xC1; 16],
        )
        .unwrap();
    state.backup_run_management(&capture).unwrap();
    let swept = store.unpublished_generation(None).unwrap().unwrap();
    let swept_commit = staged_manifest_commit(&state, &swept);
    let keystore = state.enrollment().unwrap();
    make_staged_generation_stale(&path, &state, &keystore, &swept);
    state.sweep_stale_generations(store, state.keystore.as_ref().unwrap());
    state.backup_run_management(&capture).unwrap();
    let recaptured = store.unpublished_generation(None).unwrap().unwrap();
    let commit = staged_manifest_commit(&state, &recaptured);
    assert_ne!(
        commit.header.writer_device_seq,
        swept_commit.header.writer_device_seq
    );
    assert_eq!(commit.header.parents[0].commit_hash, published.commit_hash);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn boot_preserves_complete_plans_until_publication_admission() {
    let _kdf_slot = crate::test_support::kdf();
    startup_preserves_obsolete_plan_as_a_recapture_signal();
    let (path, state, source, descriptor) = backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap();
    let descriptor = ceremony_test_storage_descriptor(&path);
    drop(state);
    drive_production_startup_blocking(&descriptor);
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    assert!(store
        .generation(Some(generation.device_seq))
        .unwrap()
        .is_some());
    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn matching_capture_environment_halts_reporters_and_releases_the_gc_walk() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let environment = capture_environment_token(&state, &params);
    let store = state.store.as_ref().unwrap();
    for attempt in 0..(CAPTURE_FAILURE_CEILING + 4) {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some(&format!("matching failure {attempt}")),
                None,
                Some(environment),
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    assert!(capture_failure_gate_holds(&state, environment) == Some(true));

    let inputs = due_capture_inputs();
    let prepared = prepare_scheduler_capture(&state, &inputs, move |_| params)
        .expect("the due capture must be prepared");
    assert_eq!(prepared.gate.halted(), Some(true));
    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded);
    assert!(detail.contains("Capture halted"), "halt detail: {detail}");
    assert_eq!(metrics["captureHalted"], json!(true));
    assert_eq!(
        state.status(&json!({}))["captureAttempt"]["standingCost"]["state"],
        json!("halted")
    );

    drop(prepared);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn historical_null_capture_environment_reports_open_and_preserves_capture_priority() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let store = state.store.as_ref().unwrap();
    for attempt in 0..168 {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some(&format!("historical failure {attempt}")),
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    let row = store.capture_attempt().unwrap().unwrap();
    assert_eq!(row.consecutive_failures, 168);
    assert_eq!(
        row.attempt_environment, None,
        "precondition: the historical latch must have no environment witness"
    );

    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let environment = capture_environment_token(&state, &params);
    assert!(
        capture_failure_gate_holds(&state, environment) == Some(false),
        "a missing historical environment cannot satisfy the real gate"
    );
    let mut inputs = due_capture_inputs();
    inputs.network_metered = false;
    let prepared = prepare_scheduler_capture(&state, &inputs, move |_| params)
        .expect("the due capture must be prepared");
    assert_eq!(prepared.gate.halted(), Some(false));

    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Ok, "open gate detail: {detail}");
    assert_eq!(metrics["captureHalted"], json!(false));
    assert_eq!(metrics["captureFailureCeilingReached"], json!(false));
    assert_eq!(metrics["captureFailureGateState"], json!("open"));
    assert!(
        metrics["captureFailureGateAgeMs"].is_u64(),
        "an evaluated verdict must carry its staleness qualification"
    );
    assert!(
        !detail.contains("Capture halted"),
        "the report must agree with the gate: {detail}"
    );
    let status = state.status(&json!({}));
    assert_eq!(
        status["captureAttempt"]["standingCost"]["state"],
        json!("retrying"),
        "backup.status must not turn a high streak with a mismatched environment into a halt"
    );
    assert!(
        status["captureAttempt"]["standingCost"]["failureGateAgeMs"].is_u64(),
        "backup.status must qualify its cached verdict with the evaluation age"
    );

    drop(prepared);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
