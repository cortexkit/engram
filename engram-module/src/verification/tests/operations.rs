use crate::test_support::*;
use crate::*;

#[test]
fn backup_verify_refuses_a_malformed_generation_instead_of_checking_the_latest() {
    let _kdf_slot = kdf();
    let (path, state, generation, _) = backup_verification_fixture();
    for selector in [json!("1"), json!(-1), json!(1.5), json!(0), json!(u64::MAX)] {
        let refusal = state
            .backup_verify(&json!({"generation": selector}))
            .expect_err("a supplied invalid generation must not select a backup");
        assert_eq!(
            refusal,
            (
                "invalid_request".into(),
                "generation must be a positive generation number".into()
            ),
            "{selector}"
        );
    }
    for params in [
        json!({}),
        json!({"generation": null}),
        json!({"generation": generation}),
    ] {
        let report = state.backup_verify(&params).unwrap();
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["generation"], generation, "{report}");
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn scheduled_verify_cloud_read_errors_are_inconclusive_but_missing_or_corrupt_objects_fail() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();
    let state = &fixture.state;
    let map = staged_page_map_tip(state, &fixture.row, "mixed/pages").object_id;

    struct FaultCloud {
        directory: Arc<DirectoryCloud>,
        object_id: [u8; 16],
        fault: u16,
    }
    impl CloudObjectReader for FaultCloud {
        fn read_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
            if *id != self.object_id {
                return self.directory.read_object(id);
            }
            match self.fault {
                0 => Err(cloud::CloudError::Http("connection lost after retries".into()).into()),
                200 => Ok(Some(b"not an authenticated page map".to_vec())),
                404 => Ok(None),
                status => Err(cloud::CloudError::Rejected(status, "internal_error".into()).into()),
            }
        }
    }

    for (index, fault) in [500, 503, 0, 404, 200, 401, 403, 408, 429]
        .into_iter()
        .enumerate()
    {
        *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(FaultCloud {
            directory: Arc::clone(&fixture.cloud),
            object_id: map,
            fault,
        }));
        let now = 1_900_000_000 + index as u64 * SCHEDULED_VERIFY_INTERVAL_SECS;
        let row = state.scheduled_verify_tick(&json!({}), now, true).unwrap();
        let unavailable = matches!(fault, 500 | 503 | 0 | 401 | 403 | 408 | 429);
        assert_eq!(
            row.outcome,
            if unavailable {
                engram_store::ScheduledVerifyOutcome::Inconclusive
            } else {
                engram_store::ScheduledVerifyOutcome::Failed
            },
            "fault {fault}: {row:?}"
        );
        assert_eq!(row.failure_count, 1, "{row:?}");
        let failures: serde_json::Value =
            serde_json::from_slice(row.failures_json.as_ref().unwrap()).unwrap();
        assert_eq!(failures[0]["object"], hex16(&map));
        assert_eq!(
            failures[0]["kind"],
            if unavailable {
                "cloud_read_error"
            } else {
                "integrity"
            }
        );
        let (health, detail, metrics) = state.health_report();
        assert_eq!(health, HealthStatus::Degraded, "{detail}");
        if unavailable {
            assert!(
                row.scope.as_deref().unwrap().contains("cloud_read_error"),
                "{row:?}"
            );
            assert!(failures[0]["problem"]
                .as_str()
                .unwrap()
                .starts_with("cloud read failed:"));
            assert!(!failures[0]["problem"]
                .as_str()
                .unwrap()
                .contains("chain_broken"));
            assert!(
                detail.contains("Daily backup check could not read the cloud"),
                "{detail}"
            );
            assert!(detail.contains("ago)"), "{detail}");
            assert!(!detail.to_lowercase().contains("failed"), "{detail}");
            assert_eq!(metrics["lastVerify"]["outcome"], "inconclusive");
        } else {
            assert!(detail.contains("Backup verification failed"), "{detail}");
        }
        // Only damage makes the next backup upload something again.
        let store = state.store.as_ref().unwrap();
        let again = store.publication_replan_exclusions().unwrap();
        assert_eq!(again, if index < 3 { vec![] } else { vec![map] });
    }

    // The manifest is fetched before per-entry failures can be collected.
    // Its read errors must retain the same unavailable-versus-damage verdict.
    for fault in [500, 401, 403, 408, 429, 404, 200] {
        *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(FaultCloud {
            directory: Arc::clone(&fixture.cloud),
            object_id: fixture.row.manifest_object_id,
            fault,
        }));
        let row =
            state.run_scheduled_verify(&json!({}), fixture.row.device_seq, 1_900_000_000, true);
        assert_eq!(
            row.outcome,
            if matches!(fault, 500 | 401 | 403 | 408 | 429) {
                engram_store::ScheduledVerifyOutcome::Inconclusive
            } else {
                engram_store::ScheduledVerifyOutcome::Failed
            },
            "manifest fault {fault}: {row:?}"
        );
    }

    // An unavailable map must not hide independent damage in another entry.
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(FaultCloud {
        directory: Arc::clone(&fixture.cloud),
        object_id: map,
        fault: 500,
    }));
    let chunk = fixture.planned_objects("mixed/whole")[0].object_id();
    corrupt_object_file(&fixture.cloud.dir.join(hex16(&chunk)));
    let row = state.run_scheduled_verify(&json!({}), fixture.row.device_seq, 1_900_000_000, true);
    assert_eq!(
        row.outcome,
        engram_store::ScheduledVerifyOutcome::Failed,
        "{row:?}"
    );
    assert_eq!(row.failure_count, 2, "{row:?}");
}

#[test]
fn staged_slab_io_failure_is_inconclusive_not_integrity_damage() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();
    let slab = fixture.a_page_slab();
    let path = staging_dir_of(&fixture.state, &fixture.row).join(hex16(&slab));
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();

    let report = fixture.verify(json!({}));
    assert_eq!(report["ok"], false);
    assert_eq!(report["failures"][0]["object"], hex16(&slab));
    assert_eq!(report["failures"][0]["kind"], "local_read_error");
    assert!(report["scope"]
        .as_str()
        .unwrap()
        .starts_with("INCONCLUSIVE"));
    assert_eq!(fixture.verify(json!({"source":"cloud"}))["ok"], true);
}

#[test]
fn backup_verify_names_the_missing_page_map_predecessor_and_reports_incomplete_coverage() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let (database, params) = page_db_fixture(&home);
    let (_, base) = capture_and_mark_published(&state, &params);
    let base_map = staged_page_map_tip(&state, &base, "page-test/db").object_id;
    touch_a_few_pages(&database, 0xC7);
    let (run, patch) = capture_and_mark_published(&state, &params);
    assert_eq!(run["pageDb"][0]["capture"], "patch", "{run}");
    let tip = staged_page_map_tip(&state, &patch, "page-test/db").object_id;
    assert_ne!(tip, base_map);

    let verify = || {
        state
            .backup_verify(&json!({"generation": patch.device_seq}))
            .unwrap()
    };
    let healthy = verify();
    assert_eq!(healthy["ok"], true, "{healthy}");
    assert!(healthy["chunksChecked"].as_u64().unwrap() > 0);
    assert!(healthy["scope"].as_str().unwrap().starts_with("FULL:"));
    std::fs::remove_file(staging_dir_of(&state, &base).join(hex16(&base_map))).unwrap();
    // A published object missing from staging alone is not proof of damage.
    let cloud_dir = home.join("cloud-objects");
    std::fs::create_dir(&cloud_dir).unwrap();
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(DirectoryCloud {
        dir: cloud_dir,
        reads: Default::default(),
    }));

    let failed = verify();
    assert_eq!(failed["ok"], false, "{failed}");
    assert_eq!(failed["chunksChecked"], 0, "{failed}");
    assert_eq!(failed["failures"].as_array().unwrap().len(), 1, "{failed}");
    assert_eq!(failed["failures"][0]["kind"], "integrity", "{failed}");
    assert_eq!(
        failed["failures"][0]["object"],
        hex16(&base_map),
        "{failed}"
    );
    assert!(
        failed["scope"].as_str().unwrap().starts_with("INCOMPLETE:"),
        "{failed}"
    );
    drop((database, state));
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_scheduled_verify_with_no_cloud_is_skipped_with_a_reason() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();
    *fixture.state.verify_cloud_override.lock().unwrap() = None;
    let skipped = fixture
        .state
        .scheduled_verify_tick(&json!({ "captureOnly": true }), 1_900_000_000, true)
        .expect("due");
    assert_eq!(
        skipped.outcome,
        engram_store::ScheduledVerifyOutcome::Skipped
    );
    assert!(
        skipped
            .skip_reason
            .as_deref()
            .unwrap()
            .starts_with("cloud_unavailable"),
        "{skipped:?}"
    );
}

#[test]
fn a_local_verify_of_a_staged_generation_runs_while_the_cloud_is_unreachable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, total_chunks) = backup_verification_fixture();
    let report = state
        .backup_verify(&json!({
            "generation": generation,
            "workerUrl": UNREACHABLE_WORKER_URL,
        }))
        .expect("a fully staged generation verifies without the cloud");
    assert_eq!(report["ok"], json!(true), "{report}");
    assert_eq!(report["chunksChecked"], json!(total_chunks), "{report}");
    assert_eq!(
        report["manifestAuthorization"],
        json!("current_roster_cloud_unreachable"),
        "{report}"
    );
    // A cloud-source verify exists to exercise the cloud, so there the
    // outage is still the answer.
    let refused = state
        .backup_verify(&json!({
            "generation": generation,
            "source": "cloud",
            "workerUrl": UNREACHABLE_WORKER_URL,
        }))
        .unwrap_err();
    assert_eq!(refused.0, "cloud_unreachable", "{refused:?}");
    let _ = std::fs::remove_dir_all(path);
}
