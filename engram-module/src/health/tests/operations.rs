use crate::test_support::*;
use crate::*;

/// A rejected descriptor no longer stops the fleet: the valid module is
/// captured, the generation lands, and the rejection is recorded durably,
/// positioned at that generation so it reads active (not resolved) and
/// survives a store reopen with its diagnosis. Health degrades naming the
/// module.
#[test]
fn an_active_descriptor_rejection_survives_a_store_reopen_with_its_diagnosis() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_descriptor(&data_home, "beta", "{");

    let mut generation = None;
    for expected_count in 1..=2 {
        let run = state
            .backup_run_management(&json!({"captureOnly": true}))
            .expect("a rejected descriptor must not stop the fleet capture");
        assert_eq!(run["entries"], json!(1), "alpha is captured: {run}");
        let beta = run["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == "beta")
            .unwrap();
        assert_eq!(beta["status"], json!("invalid"));
        assert_eq!(
            beta["carriedEntries"],
            json!([]),
            "beta never had a good generation"
        );
        generation = run["generation"].as_u64();
        assert_eq!(
            state.status(&json!({}))["descriptorRejection"]["count"],
            json!(expected_count)
        );
    }
    let before_reopen = state
        .status(&json!({}))
        .as_object()
        .unwrap()
        .get("descriptorRejection")
        .expect("descriptorRejection status field")
        .clone();
    assert_eq!(before_reopen["state"], json!("active"));
    assert_eq!(before_reopen["lastRejectedGeneration"], json!(generation));
    assert_eq!(before_reopen["newestGeneration"], json!(generation));
    assert!(before_reopen["lastRejectedUnix"].as_i64().unwrap() > 0);
    assert_eq!(before_reopen["modules"][0]["module"], json!("beta"));
    assert!(before_reopen["modules"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("descriptor rejected"));
    let skips = state.status(&json!({}))["lastGeneration"]["skips"].clone();
    assert!(
        skips
            .as_array()
            .unwrap()
            .iter()
            .any(|skip| skip["entryId"] == "beta" && skip["cause"] == "descriptor_rejected"),
        "the generation names the module it did not capture: {skips}"
    );

    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded, "{detail}");
    assert!(
        metrics["descriptorRejections"][0]["module"] == json!("beta"),
        "{detail}"
    );
    assert_eq!(metrics["descriptorRejections"][0]["module"], json!("beta"));

    drop(state);
    let (_, reopened) = ceremony_test_state_at(data_home.join("engram"));
    assert_eq!(
        reopened
            .status(&json!({}))
            .as_object()
            .unwrap()
            .get("descriptorRejection")
            .expect("reopened descriptorRejection status field"),
        &before_reopen
    );

    drop(reopened);
    let _ = std::fs::remove_dir_all(data_home);
}

/// Fixing the descriptor resolves the rejection on the next capture, and
/// the record stays readable. Also proves the carried entries are declared
/// for publication with the objects they held, so cloud reclamation, which
/// deletes only objects no retained entry supports, keeps them live.
#[test]
fn a_clean_generation_resolves_but_does_not_clear_the_descriptor_rejection() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_module(&data_home, "beta", "beta/state", 0x22);
    let first = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("initial healthy capture");
    let before = first["generation"].as_u64().unwrap();
    assert_eq!(
        state.status(&json!({}))["descriptorRejection"],
        serde_json::Value::Null
    );
    write_fleet_descriptor(&data_home, "beta", "{");

    let carried_run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a malformed beta descriptor must not stop the fleet");
    let carried = carried_run["generation"].as_u64().unwrap();
    assert!(carried > before);
    let active = &state.status(&json!({}))["descriptorRejection"];
    assert_eq!(active["state"], json!("active"));
    assert_eq!(active["lastRejectedGeneration"], json!(carried));
    assert_eq!(active["newestGeneration"], json!(carried));

    // The carried entry is the base generation's entry, object for object,
    // and the publication declares every one of those objects with a
    // support edge from that entry.
    let base_journal = run_journal(&state, &first);
    let carried_journal = run_journal(&state, &carried_run);
    let base_items = &base_journal.entries["beta/state"];
    let carried_items = &carried_journal.entries["beta/state"];
    let object_ids = |items: &[engram_core::staging::StagedItem]| {
        engram_core::staging::entry_closure(items)
            .map(|reference| reference.object_id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(object_ids(carried_items), object_ids(base_items));
    assert!(!object_ids(base_items).is_empty());
    assert!(engram_core::staging::entry_closure(carried_items)
        .all(|reference| !reference.staged_locally));
    let ks = state.enrollment().unwrap();
    let pseudonym = engram_core::account::entry_pseudonym(
        &engram_core::account::derive_entry_pseudonym_key(&ks.bmk_for_epoch(0).unwrap()),
        "beta/state",
    );
    let declaration = &carried_journal.publication.as_ref().unwrap().declaration;
    let declared_entry = declaration
        .entries
        .iter()
        .find(|entry| entry.entry_pseudonym == pseudonym)
        .expect("the carried entry is declared");
    assert_eq!(
        declared_entry.disposition,
        engram_core::client_ops::PublicationDisposition::Captured
    );
    let supported = declaration
        .support
        .iter()
        .filter(|edge| edge.entry_pseudonym == pseudonym)
        .map(|edge| edge.object_id)
        .collect::<std::collections::BTreeSet<_>>();
    // The carried entry's support is its payload objects plus the index
    // pieces holding its items: payload reused from the base journal,
    // pieces sealed fresh with no published base to reuse from.
    let store = state.store.as_ref().unwrap();
    let carried_row = store
        .generation(Some(carried_run["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    let carried_root = pieced_root_for_row(&state, &carried_row);
    let carried_entry = carried_root
        .entries
        .iter()
        .find(|entry| entry.entry_id == "beta/state")
        .expect("carried root must describe beta/state");
    let mut expected = object_ids(base_items);
    for span in &carried_entry.spans {
        expected.insert(carried_root.pieces[span.piece as usize].object_id);
    }
    assert_eq!(supported, expected);
    let claimed = declaration
        .closure
        .iter()
        .map(|claim| claim.object_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(supported.is_subset(&claimed));
    // The carried payload is reused by reference (pin); with no published
    // head to reuse index pieces from, the carried entry's pieces are
    // sealed fresh and uploaded. This is the legitimate pieced change:
    // closure and support now include pieces.
    let plan = carried_journal.publication.as_ref().unwrap();
    let pinned: std::collections::BTreeSet<[u8; 16]> = plan.pin_ids.iter().copied().collect();
    let uploads: std::collections::BTreeSet<[u8; 16]> = plan.upload_ids.iter().copied().collect();
    let payload_ids = object_ids(base_items);
    assert!(
        payload_ids
            .iter()
            .all(|object_id| pinned.contains(object_id)),
        "carried payload objects are reused by reference, never uploaded again"
    );
    let piece_ids: std::collections::BTreeSet<[u8; 16]> = carried_entry
        .spans
        .iter()
        .map(|span| carried_root.pieces[span.piece as usize].object_id)
        .collect();
    assert!(!piece_ids.is_empty());
    assert!(
        piece_ids
            .iter()
            .all(|object_id| uploads.contains(object_id)),
        "carried pieces are sealed fresh with no published base to reuse from"
    );
    assert_eq!(supported, payload_ids.union(&piece_ids).copied().collect());

    write_fleet_module(&data_home, "beta", "beta/state", 0x22);
    let after = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("fixed fleet capture")["generation"]
        .as_u64()
        .unwrap();
    assert!(after > carried);
    let status = state.status(&json!({}));
    let resolved = status
        .as_object()
        .unwrap()
        .get("descriptorRejection")
        .expect("resolved descriptorRejection remains present");
    assert_eq!(resolved["state"], json!("resolved"));
    assert_eq!(resolved["count"], json!(1));
    assert_eq!(resolved["lastRejectedGeneration"], json!(carried));
    assert_eq!(resolved["newestGeneration"], json!(after));
    assert_eq!(resolved["modules"][0]["module"], json!("beta"));
    assert!(resolved["modules"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("descriptor rejected"));
    state.refresh_health_cache();
    assert!(state.health_report().2["descriptorRejections"]
        .as_array()
        .unwrap()
        .is_empty());

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// One module's missing folder (often one it has not created yet) no
/// longer stops the fleet. With no earlier generation the entry is simply
/// absent from this one, and the ledger, status and health say why.
#[test]
fn missing_fleet_source_with_no_earlier_copy_is_skipped_and_reported() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_module(&data_home, "beta", "beta/state", 0x22);
    std::fs::remove_dir_all(data_home.join("beta/tree")).unwrap();

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a missing portable source no longer stops the fleet");
    assert_eq!(result["entries"], json!(1), "only alpha: {result}");
    let journal = run_journal(&state, &result);
    assert_eq!(journal.entries.keys().collect::<Vec<_>>(), ["alpha/state"]);
    let status = state.status(&json!({}));
    let absent = status["absentPortableSources"].as_array().unwrap();
    assert_eq!(absent.len(), 1, "{status}");
    assert_eq!(absent[0]["entryId"], json!("beta/state"));
    assert_eq!(absent[0]["everCaptured"], json!(false));
    let reason = absent[0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("portable source of module beta is absent")
            && reason.contains("no earlier generation holds a copy"),
        "{reason}"
    );
    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Ok, "{detail}");
    assert!(
        !detail.contains("Portable backup sources are missing"),
        "{detail}"
    );
    assert_eq!(
        metrics["absentPortableSources"][0]["entryId"],
        json!("beta/state")
    );
    assert_eq!(
        metrics["absentPortableSources"][0]["everCaptured"],
        json!(false)
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A source that goes missing after a good capture keeps its last good
/// copy: the next generation carries the entry's objects unchanged, and
/// the record clears once the source is back and captured again.
#[test]
fn missing_fleet_source_carries_its_last_good_copy_forward() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_module(&data_home, "beta", "beta/state", 0x22);
    let first = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("healthy capture");
    std::fs::remove_dir_all(data_home.join("beta/tree")).unwrap();

    let second = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a missing portable source no longer stops the fleet");
    assert_eq!(
        second["entries"],
        json!(2),
        "alpha plus carried beta: {second}"
    );
    let base = run_journal(&state, &first);
    let carried = run_journal(&state, &second);
    let object_ids = |items: &[engram_core::staging::StagedItem]| {
        engram_core::staging::entry_closure(items)
            .map(|reference| reference.object_id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        object_ids(&carried.entries["beta/state"]),
        object_ids(&base.entries["beta/state"])
    );
    assert!(
        engram_core::staging::entry_closure(&carried.entries["beta/state"])
            .all(|reference| !reference.staged_locally)
    );
    let status = state.status(&json!({}));
    let reason = status["absentPortableSources"][0]["reason"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        reason.contains(&format!(
            "carried unchanged from generation {}",
            first["generation"]
        )),
        "{reason}"
    );
    assert_eq!(
        status["absentPortableSources"][0]["everCaptured"],
        json!(true)
    );
    assert_eq!(
        status["descriptorRejection"],
        serde_json::Value::Null,
        "a valid descriptor with a missing folder is not a rejected descriptor"
    );
    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded, "{detail}");
    assert!(
        detail.contains("Portable backup sources are missing"),
        "{detail}"
    );
    assert_eq!(
        metrics["absentPortableSources"][0]["everCaptured"],
        json!(true)
    );

    write_fleet_module(&data_home, "beta", "beta/state", 0x22);
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("restored source captures again");
    assert_eq!(state.status(&json!({}))["absentPortableSources"], json!([]));
    state.refresh_health_cache();
    assert!(state.health_report().2["absentPortableSources"]
        .as_array()
        .unwrap()
        .is_empty());

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}
