use crate::test_support::*;
use crate::*;

#[test]
fn stage_stays_cloud_backed_while_a_fresh_capture_is_unpublished() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);

    // Case 1: a device with no published generation is not cloud backed.
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("first capture");
    assert_eq!(
        state.status(&json!({}))["stage"]["backup"],
        json!("enrolled_local_only"),
        "a device that has never published is not cloud backed"
    );

    // Mark the captured generation published, simulating a landed publish.
    let store = state.store.as_ref().expect("store");
    let first = store
        .generation(None)
        .expect("read generation")
        .expect("a captured generation");
    store
        .complete_publication(first.device_seq, 0, 0, 1, [0u8; 16])
        .expect("mark published");
    assert_eq!(
        state.status(&json!({}))["stage"]["backup"],
        json!("cloud_backed"),
        "a published generation makes the device cloud backed"
    );

    // Regression case: a newer capture stays unpublished for the whole of its
    // upload, which on an hourly cadence with multi-hour uploads is most of
    // the time. Reading the NEWEST generation here reported a cloud-backed
    // account as never having reached the cloud.
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("second capture");
    let newest = store
        .generation(None)
        .expect("read generation")
        .expect("a captured generation");
    assert!(
        newest.device_seq > first.device_seq && !newest.published,
        "the fixture must produce a NEWER UNPUBLISHED generation, or this arm \
             tests nothing; saw seq {} published {}",
        newest.device_seq,
        newest.published
    );
    assert_eq!(
        state.status(&json!({}))["stage"]["backup"],
        json!("cloud_backed"),
        "an in-flight capture must not make a cloud-backed device report as \
             local-only"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn startup_preserves_valid_generation_and_it_remains_publishable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, ks, generation) = staged_successor_after_published_head();
    let descriptor = ceremony_test_storage_descriptor(&path);
    drop(state);

    drive_production_startup_blocking(&descriptor);

    let (_, restarted) = ceremony_test_state_at(path.clone());
    assert!(
        restarted
            .store
            .as_ref()
            .unwrap()
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_some(),
        "a generation chained to the current published head must survive startup"
    );
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let staging = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: generation.key_epoch,
        dir: path.join("staging").join(hex16(&generation.pub_id)),
    };
    let journal = staging
        .resume()
        .expect("surviving generation remains resumable");
    assert!(
        journal.publication.is_some(),
        "surviving generation remains publishable"
    );

    drop(restarted);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn startup_sweeps_nothing_for_never_published_account() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, catalog_descriptor) = backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": catalog_descriptor,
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
    assert!(
        store
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_some(),
        "startup must sweep nothing until the account has a published head"
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn outage_captures_sign_consecutive_sequences_without_unpublished_parents() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let capture = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });

    state.backup_run_management(&capture).unwrap();
    state.backup_run_management(&capture).unwrap();
    let generations = state
        .store
        .as_ref()
        .unwrap()
        .list_unpublished_generations()
        .unwrap();
    assert_eq!(generations.len(), 2);
    let first_commit = staged_manifest_commit(&state, &generations[0]);
    let second_commit = staged_manifest_commit(&state, &generations[1]);

    assert_eq!(
        first_commit.header.writer_device_seq,
        generations[0].device_seq
    );
    assert_eq!(
        second_commit.header.writer_device_seq,
        generations[1].device_seq
    );
    assert_eq!(
        generations[1].device_seq,
        generations[0].device_seq + 1,
        "ordinary captures must reserve consecutive identities"
    );
    assert!(first_commit.header.parents.is_empty());
    assert!(
        second_commit.header.parents.is_empty(),
        "a staged predecessor is not a cloud parent"
    );
    let store = state.store.as_ref().unwrap();
    store
        .complete_publication(generations[0].device_seq, 0, 0, 1, [1; 16])
        .unwrap();
    state.sweep_stale_generations(store, state.keystore.as_ref().unwrap());
    assert!(store
        .generation(Some(generations[1].device_seq))
        .unwrap()
        .is_none());
    assert!(
        store
            .generation(Some(generations[0].device_seq))
            .unwrap()
            .unwrap()
            .published
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn status_lists_published_manifest_entries_with_counts_and_bytes() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module_entries(
        &data_home,
        "visual",
        &[
            ("visual/zeta", "zeta", 0x22),
            ("visual/empty", "empty", 0x33),
            ("visual/alpha", "alpha", 0x11),
        ],
    );
    std::fs::write(data_home.join("visual/empty/data.bin"), []).unwrap();
    let generation = publish_status_generation(&state, &json!({"captureOnly": true}));

    let status = state.status(&json!({}));
    let entries = status["lastGeneration"]
        .get("entries")
        .and_then(serde_json::Value::as_array)
        .expect("published manifest coverage must be an array");
    assert_eq!(
        status["lastGeneration"]["generation"],
        json!(generation.device_seq)
    );
    assert_eq!(status["lastGeneration"]["entryCount"], json!(entries.len()));
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["entryId"], "visual/alpha");
    assert_eq!(entries[0]["objects"], 1);
    assert_eq!(entries[0]["bytes"], 96_000);
    // Each entry counts only its own payload; the single shared piece for
    // the visual group is counted once on its own line.
    assert_eq!(entries[0]["newObjects"], 1);
    let alpha_new_bytes = entries[0]["newBytes"].as_u64().unwrap();
    assert!(alpha_new_bytes > 0);

    assert_eq!(entries[1]["entryId"], "visual/empty");
    assert_eq!(entries[1]["objects"], 0);
    assert_eq!(entries[1]["bytes"], 0);
    // The empty file has no new payload, so it counts nothing.
    assert_eq!(entries[1]["newObjects"], 0);
    assert_eq!(entries[1]["newBytes"], 0);

    assert_eq!(entries[2]["entryId"], "visual/zeta");
    assert_eq!(entries[2]["objects"], 1);
    assert_eq!(entries[2]["bytes"], 96_000);
    assert_eq!(entries[2]["newObjects"], 1);
    let zeta_new_bytes = entries[2]["newBytes"].as_u64().unwrap();
    assert!(zeta_new_bytes > 0);

    let piece_new = generation
        .entry_new
        .as_ref()
        .and_then(|entry_new| entry_new.get("(index pieces)"))
        .expect("piece accounting line");
    assert_eq!(piece_new.new_objects, 1);
    let piece_wire = piece_new.new_bytes;
    assert!(piece_wire > 0);
    assert_eq!(status["lastGeneration"]["newObjects"], json!(3));
    assert_eq!(
        status["lastGeneration"]["newBytes"],
        json!(alpha_new_bytes + zeta_new_bytes + piece_wire)
    );
    assert!(entries.iter().all(|entry| entry.get("mechanism").is_none()),
            "the current manifest format does not carry capture mechanisms, so status must not guess them");

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn status_published_entries_exclude_planned_capture_skips() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let module_dir = data_home.join("configs");
    std::fs::create_dir_all(module_dir.join("tree")).unwrap();
    std::fs::write(module_dir.join("tree/data.bin"), vec![0x5a; 96_000]).unwrap();
    write_fleet_descriptor(
        &data_home,
        "configs",
        r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/export","class":"portable","mechanism":"owner-export","export_contract":{"op":"configs.export","version":1}}
            ]}"#,
    );
    publish_status_generation(&state, &json!({"captureOnly": true}));

    let status = state.status(&json!({}));
    let planned = status["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == json!("configs"))
        .unwrap()["plannedEntries"]
        .as_array()
        .unwrap();
    assert!(
        planned
            .iter()
            .any(|entry| entry["entryId"] == json!("configs/export")),
        "control: the skipped entry must be present in the catalog plan"
    );
    let entries = status["lastGeneration"]["entries"].as_array().unwrap();
    assert_eq!(status["lastGeneration"]["entryCount"], json!(entries.len()));
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry["entryId"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["configs/tree"],
        "only entries sealed into the published manifest are covered"
    );
    assert_eq!(status["lastGeneration"]["skippedEntries"], json!(1));

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn status_reports_null_entries_when_published_manifest_is_unreadable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let generation = publish_status_generation(
        &state,
        &json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }),
    );
    std::fs::remove_dir_all(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id)),
    )
    .unwrap();
    let status = state.status(&json!({}));
    let last = status["lastGeneration"]
        .as_object()
        .expect("a published generation must remain reportable");
    let entries = last
        .get("entries")
        .expect("the unreadable arm must retain the entries key");
    assert!(
        entries.is_null(),
        "unreadable coverage is unknown, not empty"
    );
    assert!(
        last.get("entriesError")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|error| !error.is_empty()),
        "the unreadable arm must explain why coverage is unknown"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn publish_retries_internal_error_in_one_run_without_capture_failure() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xf1; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let mut attempts = std::collections::BTreeMap::<String, usize>::new();
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method == "PUT" && request.path.starts_with("/o/") {
            let count = attempts.entry(request.path.clone()).or_default();
            *count += 1;
            if *count <= 3 {
                return Some(ProxyFault::InternalError);
            }
        }
        None
    })));
    params["workerUrl"] = json!(proxy.url());
    let environment = capture_environment_token(&state, &params);
    let response = state
        .backup_run(&params, engram_store::CaptureCaller::Scheduler, environment)
        .expect("transient storage errors must recover in the same publish");
    assert_eq!(response["published"], true);
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.unpublished_count().unwrap(), 0);
    let row = store.capture_attempt().unwrap().unwrap();
    assert_eq!(row.consecutive_failures, 0);
    assert!(row.outcome_code.is_none());
    let requests = proxy.take_requests();
    let puts: Vec<_> = requests
        .iter()
        .filter(|r| r.method == "PUT" && r.path.starts_with("/o/"))
        .collect();
    assert!(!puts.is_empty(), "the fault must reach real object uploads");
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for put in &puts {
        *counts.entry(&put.path).or_default() += 1;
    }
    assert!(counts.values().all(|count| *count == 4), "{counts:?}");
    let runs = state.backup_history(&json!({"limit":1})).unwrap();
    assert_eq!(runs["items"][0]["objectsUploaded"], counts.len());
    assert_eq!(
        runs["items"][0]["bytesUploaded"],
        puts.iter()
            .filter(|put| put.fault.is_none())
            .map(|put| put.request_body_bytes)
            .sum::<u64>()
    );
    assert_eq!(
        puts.iter()
            .filter(|r| r.fault == Some(ProxyFault::InternalError))
            .count(),
        3 * counts.len()
    );
    assert_eq!(capture_failure_gate_holds(&state, environment), Some(false));
    drop(proxy);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn publish_sweeps_stale_sibling_generation() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, keystore, generation) = staged_successor_after_published_head();
    make_staged_generation_stale(&path, &state, &keystore, &generation);
    state.sweep_stale_generations(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
    );
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(generation.device_seq))
        .unwrap()
        .is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The production shape: an earlier attempt reserved this publication id and
/// the worker still holds claims under it, but this device's claim-batch
/// rows are gone. Rotating would mint an id that cannot re-adopt those
/// claims and would wedge the generation until the worker expires them, so
/// the lapsed reservation has to be recovered by re-capture instead.
#[test]
fn a_publication_id_already_announced_to_the_worker_never_rotates() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let pub_id = [0xB8; 16];
    store
        .put_publication_reservation(&engram_store::PublicationReservationRow {
            pub_id,
            bytes: 14_006_479_119,
            expires_at: 1,
        })
        .unwrap();
    // Genuinely empty, not merely unread: the guard this replaces read this
    // table, found nothing, and concluded that nothing had been claimed.
    assert!(store.publication_claim_batches(pub_id).unwrap().is_empty());

    let reservation_predates_attempt = store.publication_reservation(pub_id).unwrap().is_some();
    assert!(reservation_predates_attempt);
    assert_eq!(
        lapsed_reservation_recovery(store, pub_id, reservation_predates_attempt).unwrap(),
        LapsedReservationRecovery::RecaptureGeneration {
            code: "reservation_expired_after_reserve",
            condemned_object_ids: Vec::new(),
        }
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// A publication id this attempt reserved itself and never claimed under is
/// unknown to the worker, so rotating to a fresh id is safe and still the
/// cheap way out of an expiry that beat the first claim.
#[test]
fn a_publication_with_no_cloud_trace_still_rotates() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let pub_id = [0x5A; 16];
    assert!(store.publication_reservation(pub_id).unwrap().is_none());
    assert!(store.publication_claim_batches(pub_id).unwrap().is_empty());
    assert_eq!(
        lapsed_reservation_recovery(store, pub_id, false).unwrap(),
        LapsedReservationRecovery::RotatePublicationId
    );

    // Claims recorded under an id this attempt minted still name the ids to
    // condemn, which is the one case the old guard did see.
    store
        .put_publication_claim_batch(&durable_upload_claim_batch(pub_id, [0xC3; 16]))
        .unwrap();
    assert_eq!(
        lapsed_reservation_recovery(store, pub_id, false).unwrap(),
        LapsedReservationRecovery::RecaptureGeneration {
            code: "reservation_expired_after_upload",
            condemned_object_ids: vec![[0xC3; 16]],
        }
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn scheduler_publish_grant_is_scoped_to_the_scheduler_caller() {
    let _kdf_slot = crate::test_support::kdf();
    let state = EngramState::default();
    let guard = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    let refusal = match RunGuard::acquire(&state, RunKind::Restore) {
        Ok(_) => panic!("a second caller must not inherit the scheduler guard"),
        Err(refusal) => refusal,
    };
    assert_eq!(refusal.0, "busy");
    assert_eq!(
        refusal.1, "another engram run is already active: backup",
        "a busy refusal must name the run that holds the guard"
    );
    drop(guard);
    assert!(RunGuard::acquire(&state, RunKind::Restore).is_ok());
}

#[test]
fn stale_dedup_self_heal_is_bounded_and_resets_on_successful_publish() {
    let _kdf_slot = crate::test_support::kdf();
    let counter = std::sync::atomic::AtomicU32::new(0);
    for expected in 1..=MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
        assert_eq!(next_stale_dedup_self_heal(&counter), Ok(expected));
    }
    assert_eq!(
        next_stale_dedup_self_heal(&counter),
        Err(MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS + 1)
    );
    counter.store(0, std::sync::atomic::Ordering::Release);
    assert_eq!(next_stale_dedup_self_heal(&counter), Ok(1));
}

#[test]
fn stale_publish_replan_mints_a_fresh_id_for_the_same_bytes() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    // Too large to pack, so the file is chunked and the durable map holds
    // whole rows for this test to evict.
    std::fs::write(source.join("tree/data.bin"), vec![0x5a; 1_200_000]).unwrap();
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    state.backup_run_management(&params).unwrap();
    let store = state.store.as_ref().unwrap();
    let keystore = state.enrollment().unwrap();
    let before = load_dedup_map(store, &keystore).unwrap();
    let (digest, row) = before.rows.iter().next().unwrap();
    let digest = digest.clone();
    let old_object_id = row.object_id;
    store
        .put_publication_replan_exclusions(&[old_object_id])
        .unwrap();
    evict_dedup_object_ids(store, &keystore, &[old_object_id]).unwrap();

    state.backup_run_management(&params).unwrap();
    let after = load_dedup_map(store, &keystore).unwrap();
    let new_object_id = after.rows.get(&digest).unwrap().object_id;
    assert_ne!(new_object_id, old_object_id);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn terminal_reservation_deletes_staged_generation_and_fresh_capture_replans_once() {
    let _kdf_slot = crate::test_support::kdf();
    stale_publish_replan_mints_a_fresh_id_for_the_same_bytes();
    stale_dedup_self_heal_is_bounded_and_resets_on_successful_publish();
}

/// A cloud device with no published head has no reuse source, so the one
/// id the worker names stands for every row in the map: recovery evicts
/// them all at once rather than one re-capture per row.
#[test]
fn stale_reuse_without_a_published_head_evicts_every_dedup_row_on_a_cloud_device() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = stale_publish_recovery_fixture();
    let store = state.store.as_ref().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let account_id = state.enrollment().unwrap().account_id;
    kf.mark_cloud_account(account_id).unwrap();
    let keystore = state.enrollment().unwrap();
    assert!(keystore.is_cloud_enrollment() && keystore.cloud_quota_bytes.is_none());
    assert!(store.newest_published_generation().unwrap().is_none());
    let before = load_dedup_map(store, &keystore).expect("capture persisted dedup map");
    assert!(!before.rows.is_empty());
    // The worker names the first stale id it meets; here that id is not
    // even in the map, so evicting only the named id would remove nothing.
    let refused = (0u8..=u8::MAX)
        .map(|byte| [byte; 16])
        .find(|candidate| !before.rows.values().any(|row| row.object_id == *candidate))
        .unwrap();

    let detail = recover_stale_publish_plan(
        store,
        kf,
        &keystore,
        &generation,
        "reuse_not_in_source",
        &[refused],
    )
    .expect("a stale reuse is repairable");

    assert!(
        detail.contains(&format!(
            "evicted {} matching dedup-map entries",
            before.rows.len()
        )),
        "{detail}"
    );
    let after = load_dedup_map(store, &keystore).expect("repaired map reloads");
    assert!(after.rows.is_empty(), "every row was stale");

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// A stale reuse no longer belongs to the reserved source generation. Evict
/// its id, record an exclusion and retire the immutable staged plan so a
/// recapture seals the same bytes under a fresh identity.
#[test]
fn a_reuse_missing_from_its_source_replans_like_a_stale_dedup_id() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = stale_publish_recovery_fixture();
    let store = state.store.as_ref().unwrap();
    let keystore = state.enrollment().unwrap();
    let before = load_dedup_map(store, &keystore).expect("capture persisted dedup map");
    let reused = before.rows.values().next().unwrap().object_id;
    let mut refusal =
        cloud::classify_publish_refusal(409, r#"{"code":"reuse_not_in_source"}"#.into());
    refusal.candidate_object_ids = vec![reused];
    let PublishRecoveryAction::ReplanObjectIds { code, object_ids } =
        classify_publish_recovery(&cloud::CloudError::PublishRefusal(refusal), 0)
    else {
        panic!("a reuse missing from its source is recoverable by re-planning")
    };
    assert_eq!(code, "reuse_not_in_source");
    assert_eq!(object_ids, vec![reused]);

    let detail = recover_stale_publish_plan(
        store,
        state.keystore.as_ref().unwrap(),
        &keystore,
        &generation,
        &code,
        &object_ids,
    )
    .expect("the re-plan succeeds");
    assert!(detail.contains("reuse_not_in_source"), "{detail}");
    assert!(detail.contains("evicted"), "{detail}");
    assert!(store.unpublished_generation(None).unwrap().is_none());
    assert_eq!(store.publication_replan_exclusions().unwrap(), vec![reused]);
    let after = load_dedup_map(store, &keystore).expect("repaired map reloads");
    assert!(!after.rows.values().any(|row| row.object_id == reused));

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn backup_publish_reports_missing_staging_with_recapture_guidance() {
    let _kdf_slot = crate::test_support::kdf();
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
    std::fs::remove_dir_all(path.join("staging").join(hex16(&generation.pub_id))).unwrap();
    let (code, detail) = state.backup_publish(&json!({})).unwrap_err();
    assert_eq!(code, "staging_missing");
    assert!(detail.contains("re-run backup.run"));
    let (_, _, metrics) = state.health_report();
    assert_eq!(metrics["lastPublishFailure"]["code"], "staging_missing");
    assert!(metrics["lastPublishFailure"]["at"].as_u64().unwrap() > 0);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The list of this computer can be older than the cloud's, after an undone
/// update for example. So a backup without its files goes only once the cloud
/// has said that it doesn't have it.
#[test]
fn a_backup_without_files_is_kept_until_the_cloud_answers() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, other_path, other, _)) = upload_retry_fixture([0xb1; 16]) else {
        return;
    };
    // This computer's own account doesn't exist in the cloud yet.
    let (path, state, source, descriptor) = backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let store = state.store.as_ref().unwrap();
    let generation = store.unpublished_generation(None).unwrap().unwrap();
    std::fs::remove_dir_all(path.join("staging").join(hex16(&generation.pub_id))).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let params = json!({"workerUrl": proxy.url(), "accountJwt": "unused"});

    proxy.set_fault(Some(Box::new(|request| {
        (request.path != "/health").then_some(ProxyFault::Status(403))
    })));
    let (code, detail) = state.backup_publish(&params).unwrap_err();
    assert_ne!(code, STAGED_GENERATION_RETIRED, "{detail}");
    assert!(proxy.take_requests().iter().any(|r| r.path != "/health"));
    assert_eq!(store.unpublished_count().unwrap(), 1, "{code}: {detail}");

    proxy.set_fault(None);
    let (code, detail) = state.backup_publish(&params).unwrap_err();
    assert_eq!(code, STAGED_GENERATION_RETIRED, "{detail}");
    assert_eq!(store.unpublished_count().unwrap(), 0);

    drop((state, other, worker));
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(other_path).unwrap();
}

#[test]
fn backlog_drains_past_missing_staging_and_unblocks_capture() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, params)) = upload_retry_fixture([0xaf; 16]) else {
        return;
    };
    let mut stage = params.clone();
    stage["captureOnly"] = json!(true);
    let store = state.store.as_ref().unwrap();
    for _ in 0..3 {
        state.backup_run_management(&stage).unwrap();
    }
    let rows = store.list_unpublished_generations().unwrap();
    assert_eq!(rows.len(), 3);
    let missing = &rows[2];
    std::fs::remove_dir_all(path.join("staging").join(hex16(&missing.pub_id))).unwrap();

    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(runtime.block_on(drain_staged_backlog(Arc::clone(&state), params.clone())));
    let store = state.store.as_ref().unwrap();
    assert!(store
        .generation(Some(missing.device_seq))
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .newest_published_generation()
            .unwrap()
            .unwrap()
            .device_seq,
        rows[1].device_seq
    );
    assert_eq!(store.unpublished_count().unwrap(), 0);
    let (_, _, health) = state.health_report();
    assert_eq!(health["captureBackpressureHalted"], json!(false));
    assert_eq!(
        health["lastStagedRetirement"]["generation"],
        json!(missing.device_seq)
    );
    assert_eq!(health["lastPublishFailure"], serde_json::Value::Null);

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn missing_staging_does_not_retire_a_generation_that_landed() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, params)) = upload_retry_fixture([0xb0; 16]) else {
        return;
    };
    let mut stage = params.clone();
    stage["captureOnly"] = json!(true);
    state.backup_run_management(&stage).unwrap();
    let store = state.store.as_ref().unwrap();
    let generation = store.unpublished_generation(None).unwrap().unwrap();
    let local = rusqlite::Connection::open(path.join("store.db")).unwrap();
    local.execute_batch("CREATE TRIGGER interrupt_publish BEFORE UPDATE OF published ON generations BEGIN SELECT RAISE(ABORT,'interrupted after cloud commit'); END").unwrap();
    state
        .backup_publish(&params)
        .expect_err("the ledger must not mark the generation published yet");
    assert!(store
        .publication_attempt(generation.device_seq)
        .unwrap()
        .is_some());
    local
        .execute_batch("DROP TRIGGER interrupt_publish")
        .unwrap();
    std::fs::remove_dir_all(path.join("staging").join(hex16(&generation.pub_id))).unwrap();

    let landed = state
        .backup_publish(&params)
        .expect("cloud readback adopts the landed generation");
    assert_eq!(landed["generation"], json!(generation.device_seq));
    assert!(
        store
            .generation(Some(generation.device_seq))
            .unwrap()
            .unwrap()
            .published
    );
    assert!(state.health_report().2["lastStagedRetirement"].is_null());

    drop(local);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn backlog_keeps_staging_when_journal_read_fails() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let stage = json!({"captureOnly": true, "descriptorPath": descriptor, "sourceRoot": source});
    state.backup_run_management(&stage).unwrap();
    state.backup_run_management(&stage).unwrap();
    let store = state.store.as_ref().unwrap();
    let newest = store.unpublished_generation(None).unwrap().unwrap();
    let journal = path
        .join("staging")
        .join(hex16(&newest.pub_id))
        .join("journal.bin");
    let moved = journal.with_extension("saved");
    std::fs::rename(&journal, &moved).unwrap();
    // Reading a directory as a journal fails without making its staging absent.
    std::fs::create_dir(&journal).unwrap();

    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(!runtime.block_on(drain_staged_backlog(Arc::clone(&state), json!({}))));
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.unpublished_count().unwrap(), 2);
    assert!(moved.is_file());

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn damaged_publication_backlog(
    marker: [u8; 16],
    damage: impl FnOnce(&EngramState, &engram_store::GenerationRow, &Path, [u8; 16]),
) {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture(marker) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    state.backup_run_management(&params).unwrap();
    let mut stage = params.clone();
    stage["captureOnly"] = json!(true);
    let store = state.store.as_ref().unwrap();
    for tick in 0..3 {
        if tick == 2 {
            let source = Path::new(stage["sourceRoot"].as_str().unwrap()).join("tree");
            std::fs::write(source.join("data.bin"), vec![0x31; 96_000]).unwrap();
            std::fs::write(source.join("new.bin"), vec![0x48; 96_000]).unwrap();
        }
        state.backup_run_management(&stage).unwrap();
    }
    let rows = store.list_unpublished_generations().unwrap();
    let damaged = &rows[2];
    let mut interrupt = params.clone();
    interrupt["testStopAfterFirstUpload"] = json!(true);
    assert!(state.backup_publish(&interrupt).is_err());
    let attempt = store
        .publication_attempt(damaged.device_seq)
        .unwrap()
        .unwrap();
    assert!(!store
        .publication_upload_receipts(attempt.pub_id)
        .unwrap()
        .is_empty());
    let dir = staging_dir_of(&state, damaged);
    damage(&state, damaged, &dir, attempt.pub_id);

    proxy.set_fault(Some(Box::new(|r| {
        r.path
            .split('?')
            .next()
            .unwrap()
            .ends_with("/state")
            .then_some(ProxyFault::InternalError)
    })));
    assert!(state.backup_publish(&params).is_err());
    assert!(dir.is_dir());
    assert_eq!(
        store.unpublished_count().unwrap(),
        3,
        "unknown head never authorizes retirement"
    );
    proxy.set_fault(None);

    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(runtime.block_on(drain_staged_backlog(Arc::clone(&state), params)));
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store
            .newest_published_generation()
            .unwrap()
            .unwrap()
            .device_seq,
        rows[1].device_seq
    );
    assert!(store
        .generation(Some(damaged.device_seq))
        .unwrap()
        .is_none());
    assert!(!dir.exists());
    assert_eq!(store.unpublished_count().unwrap(), 0);
    assert_eq!(state.health_report().2["captureBackpressureHalted"], false);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn damaged_publication_retires_bad_journal_after_head_check() {
    damaged_publication_backlog([0xb4; 16], |_, _, dir, _| {
        corrupt_object_file(&dir.join("journal.bin"));
    });
}

#[test]
fn damaged_publication_retires_missing_root_after_head_check() {
    damaged_publication_backlog([0xb5; 16], |_, row, dir, _| {
        std::fs::remove_file(dir.join(hex16(&row.manifest_object_id))).unwrap();
    });
}

#[test]
fn damaged_publication_retires_missing_journal_after_head_check() {
    damaged_publication_backlog([0xb7; 16], |_, _, dir, _| {
        std::fs::remove_file(dir.join("journal.bin")).unwrap();
    });
}

#[test]
fn damaged_publication_retires_missing_unconfirmed_piece_after_head_check() {
    damaged_publication_backlog([0xb8; 16], |state, row, dir, attempt| {
        let piece = super::unconfirmed_piece(
            state.store.as_ref().unwrap(),
            row.manifest_object_id,
            attempt,
        );
        std::fs::remove_file(dir.join(hex16(&piece))).unwrap();
    });
}

#[test]
fn damaged_publication_adopts_landed_head_without_local_bytes() {
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xb6; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    let mut stage = params.clone();
    stage["captureOnly"] = json!(true);
    state.backup_run_management(&stage).unwrap();
    let store = state.store.as_ref().unwrap();
    let generation = store.unpublished_generation(None).unwrap().unwrap();
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute_batch("CREATE TRIGGER interrupt_publish BEFORE UPDATE OF published ON generations BEGIN SELECT RAISE(ABORT,'interrupted after cloud commit'); END").unwrap();
    assert!(state.backup_publish(&params).is_err());
    db.execute_batch("DROP TRIGGER interrupt_publish").unwrap();
    let dir = staging_dir_of(&state, &generation);
    corrupt_object_file(&dir.join("journal.bin"));
    std::fs::remove_file(dir.join(hex16(&generation.manifest_object_id))).unwrap();
    proxy.take_requests();

    let landed = state.backup_publish(&params).unwrap();
    assert_eq!(landed["generation"], json!(generation.device_seq));
    assert!(
        store
            .generation(Some(generation.device_seq))
            .unwrap()
            .unwrap()
            .published
    );
    let requests = proxy.take_requests();
    assert!(requests
        .iter()
        .any(|r| r.path.split('?').next().unwrap().ends_with("/state")));
    assert!(!requests
        .iter()
        .any(|r| r.method == "PUT" || r.path.ends_with("/publish")));
    assert!(state.health_report().2["lastStagedRetirement"].is_null());
    drop(db);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn published_head_read_failure_preserves_staged_row_and_directory() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, ks, generation) = staged_successor_after_published_head();
    let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let staging = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: generation.key_epoch,
        dir: staging_dir.clone(),
    };
    let journal = staging.resume().unwrap();
    assert!(
        journal
            .publication
            .as_ref()
            .and_then(|plan| plan.expected_head.as_ref())
            .is_some(),
        "the fixture must become stale if a published head is mistaken for absence"
    );
    assert!(
        EngramState::generation_is_stale(Some(&journal), None),
        "the false-absence input must reach the destructive predicate"
    );

    let mut fault = PublishedHeadReadFault::new(&path.join("store.db"));
    let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
    let unreadable_head: rusqlite::Result<Option<i64>> = connection.query_row(
        "SELECT MAX(device_seq) FROM generations WHERE published = 1",
        [],
        |row| row.get(0),
    );
    assert!(
        unreadable_head.is_err(),
        "the populated store must expose the planted published-head read failure"
    );
    drop(connection);
    state.sweep_stale_generations(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
    );
    fault.restore();

    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_some(),
        "an unknown published head must not authorize durable row deletion"
    );
    assert!(
        staging_dir.is_dir(),
        "an unknown published head must not authorize staging directory deletion"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
