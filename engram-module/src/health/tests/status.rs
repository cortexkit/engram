use crate::test_support::*;
use crate::*;

#[test]
fn bounded_saturation_history_preserves_status_output() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = three_published_generations();
    let mut rows = state
        .store
        .as_ref()
        .unwrap()
        .published_history(usize::MAX)
        .map(|history| history.recent)
        .unwrap();
    for (index, row) in rows.iter_mut().enumerate() {
        row.created_at = (index as u64 + 1) * 100;
        row.staged_bytes = 100;
        row.uploaded_bytes = Some(92);
    }
    let mut old = rows[0].clone();
    old.created_at = 0;
    rows.insert(0, old);
    let ks = state.enrollment().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    for (old_duplicate, recent_duplicate) in [(false, false), (true, false), (false, true)] {
        let mut samples = rows.clone();
        if old_duplicate {
            samples[0].created_at = samples[1].created_at;
        }
        if recent_duplicate {
            samples[3].created_at = samples[2].created_at;
        }
        let history = engram_store::PublishedHistory {
            recent: samples[1..].to_vec(),
            sample_count: samples.len(),
            intervals_valid: !old_duplicate && !recent_duplicate,
        };
        let full = saturation_status(&samples, false, Some(kf), Some(&ks));
        assert_eq!(
            full["sampleCount"], 4,
            "the latest manifest must be exercised"
        );
        assert_eq!(
            full["state"],
            if recent_duplicate {
                "unknown"
            } else {
                "healthy"
            }
        );
        assert_eq!(
            saturation_history_status(Some(&history), false, Some(kf), Some(&ks)),
            full
        );
    }
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn fresh_capture_phase_renders_running_then_completed_outcome() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _source, _descriptor) = backup_test_fixture();
    let store = state.store.as_ref().unwrap();
    store.record_capture_phase("staging").unwrap();
    let status = state.status(&json!({}));
    assert_eq!(status["captureAttempt"]["class"], "running");
    assert_eq!(status["captureAttempt"]["phase"], "staging");
    store
        .record_capture_attempt_with_cost(
            None,
            None,
            None,
            None,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let status = state.status(&json!({}));
    assert_eq!(status["captureAttempt"]["class"], "ok");
    assert!(status["captureAttempt"]["phase"].is_null());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn saturation_status_renders_insufficient_data_as_unknown_not_zero() {
    let _kdf_slot = crate::test_support::kdf();
    let rows = [engram_store::GenerationRow {
        device_seq: 1,
        pub_id: [1; 16],
        commit_hash: [2; 32],
        manifest_object_id: [3; 16],
        key_epoch: 0,
        chunk_policy: engram_store::ChunkPolicy::ContentDefined,
        entry_count: 1,
        staged_bytes: 100,
        uploaded_bytes: None,
        uploaded_objects: None,
        capture_skips: None,
        generation_closure_objects: None,
        generation_closure_entries: None,
        reused_objects: None,
        created_at: 1,
        published: true,
        new_objects: None,
        new_bytes: None,
        entry_new: None,
        full_backup: true,
    }];
    assert_eq!(
        saturation_status(&rows, false, None, None),
        json!({
            "state": "unknown",
            "saturationRatio": null,
            "uploadedObjects": null,
            "manifestObjects": null,
            "uploadedBytes": null,
            "stagedBytes": null,
            "intervalSeconds": null,
            "intervalTrend": "unknown",
            "sampleCount": 0,
        })
    );
}

#[test]
fn saturation_classification_reports_saturated_and_gated_states() {
    let _kdf_slot = crate::test_support::kdf();
    let samples = [
        engram_core::saturation::GenerationMeasurement {
            captured_at: 0,
            uploaded_objects: Some(28),
            manifest_objects: Some(100),
            ..Default::default()
        },
        engram_core::saturation::GenerationMeasurement {
            captured_at: 100,
            uploaded_objects: Some(41),
            manifest_objects: Some(100),
            ..Default::default()
        },
        engram_core::saturation::GenerationMeasurement {
            captured_at: 300,
            uploaded_objects: Some(92),
            manifest_objects: Some(100),
            ..Default::default()
        },
    ];
    assert_eq!(
        engram_core::saturation::classify(&samples, false).state,
        engram_core::saturation::SaturationState::Saturated
    );
    assert_eq!(
        engram_core::saturation::classify(&samples, true).state,
        engram_core::saturation::SaturationState::Gated
    );
}

#[test]
fn saturation_status_does_not_fallback_when_latest_manifest_is_swept() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = three_published_generations();
    let mut rows = state
        .store
        .as_ref()
        .unwrap()
        .published_history(usize::MAX)
        .map(|history| history.recent)
        .unwrap();
    for (index, row) in rows.iter_mut().enumerate() {
        row.created_at = (index as u64) * 100;
        row.staged_bytes = 100;
        row.uploaded_bytes = Some(92);
    }
    let latest = rows.last().unwrap();
    std::fs::remove_dir_all(path.join("staging").join(hex16(&latest.pub_id))).unwrap();
    let ks = state.enrollment().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let report = saturation_status(&rows, false, Some(kf), Some(&ks));
    assert_eq!(report["state"], "unknown");
    assert_eq!(report["saturationRatio"], serde_json::Value::Null);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn saturation_status_uses_swept_history_when_latest_manifest_is_readable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = three_published_generations();
    let mut rows = state
        .store
        .as_ref()
        .unwrap()
        .published_history(usize::MAX)
        .map(|history| history.recent)
        .unwrap();
    let row_count = rows.len();
    for (index, row) in rows.iter_mut().enumerate() {
        row.created_at = (index as u64) * 100;
        row.staged_bytes = 100;
        row.uploaded_bytes = Some(92);
        assert!(
            index == row_count - 1 || !path.join("staging").join(hex16(&row.pub_id)).exists(),
            "older published staging must be swept"
        );
    }
    let ks = state.enrollment().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    assert!(
        manifest_object_count(rows.last().unwrap(), kf, &ks).is_some(),
        "latest staging must contain a readable manifest"
    );
    let report = saturation_status(&rows, false, Some(kf), Some(&ks));
    assert!(
        report["state"] == "healthy" || report["state"] == "saturated",
        "readable latest plus swept history must remain classifiable: {report}"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn generation_closure_status_projects_legacy_rows_without_a_recorded_total() {
    let _kdf_slot = crate::test_support::kdf();
    let entries = std::collections::BTreeMap::from([
        ("alpha".to_string(), 30_000),
        ("beta".to_string(), 20_000),
        ("gamma".to_string(), 10_000),
        ("delta".to_string(), 3_000),
        ("epsilon".to_string(), 2_000),
        ("zeta".to_string(), 537),
    ]);
    let gate = engram_core::reference_budget::generation_closure_over_cap(&entries);
    let projected_used = gate
        .as_ref()
        .map(|value| value.used)
        .unwrap_or_else(|error| error.used);
    let row = budget_row(1, 0, None, Some(entries));
    let rendered = generation_closure_status(&[row], None);

    assert_eq!(rendered["used"], projected_used);
    assert_eq!(
        gate.is_err(),
        rendered["used"].as_u64().unwrap() > rendered["limit"].as_u64().unwrap(),
        "the admission verdict and rendered projection must not disagree"
    );
    assert_eq!(
        rendered["limit"],
        engram_core::client_ops::PUBLICATION_EFFECTIVE_OBJECT_LIMIT as u64
    );
    assert_eq!(rendered["topConsumers"].as_array().unwrap().len(), 5);
}

#[test]
fn generation_closure_status_uses_the_recorded_distinct_total() {
    let _kdf_slot = crate::test_support::kdf();
    let limit = engram_core::reference_budget::GENERATION_CLOSURE_LIMIT;
    let entries = std::collections::BTreeMap::from([
        ("alpha".to_string(), limit - 2),
        ("beta".to_string(), 3),
    ]);
    // Two objects support both entries. The root supports neither, so the
    // distinct closure is (limit - 2) + 3 - 2 + 1, exactly at the cap.
    let row = budget_row(1, 0, Some(limit), Some(entries));
    let rendered = generation_closure_status(&[row], None);
    assert_eq!(rendered["used"], limit);
    assert_eq!(rendered["limit"], limit);
    assert_eq!(rendered["topConsumers"][0]["objects"], limit - 2);
    assert_eq!(rendered["topConsumers"][1]["objects"], 3);
}

/// The declaration travels in pages, so no request body bounds the
/// closure and the limit is the declaration's object cap itself. The
/// capture gate must admit a closure at the cap and refuse one past it,
/// and `backup.status.generationClosure` must report the same limit, so
/// the status never shows headroom the gate will not grant.
#[test]
fn generation_closure_gate_and_status_use_the_declaration_object_cap() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::client_ops::{PUBLICATION_EFFECTIVE_OBJECT_LIMIT, PUBLICATION_OBJECT_CAP};
    const {
        assert!(
            PUBLICATION_EFFECTIVE_OBJECT_LIMIT == PUBLICATION_OBJECT_CAP,
            "paged declarations leave the object cap as the only limit"
        )
    };
    let at_cap = std::collections::BTreeMap::from([
        ("alpha".to_string(), PUBLICATION_OBJECT_CAP as u64 - 1_000),
        ("beta".to_string(), 1_000),
    ]);
    engram_core::staging::generation_closure_over_cap(&at_cap)
        .expect("a closure at the object cap must be admitted by the gate");
    let between = PUBLICATION_OBJECT_CAP as u64 + 1;
    let entries = std::collections::BTreeMap::from([
        ("alpha".to_string(), between - 1_000),
        ("beta".to_string(), 1_000),
    ]);
    let refusal = engram_core::staging::generation_closure_over_cap(&entries)
        .expect_err("a closure past the object cap must be refused by the gate");
    assert_eq!(refusal.used, between);
    assert_eq!(refusal.limit, PUBLICATION_EFFECTIVE_OBJECT_LIMIT as u64);

    let rendered =
        generation_closure_status(&[budget_row(1, 0, Some(between), Some(entries))], None);
    assert_eq!(rendered["limit"], PUBLICATION_EFFECTIVE_OBJECT_LIMIT as u64);
    assert_eq!(rendered["used"], between);

    // The horizon counts down to the same limit: a closure growing by
    // 1,000 objects a day from 50,000 has (limit - 51,000) / 1,000 days left.
    let rows = [
        budget_row(
            1,
            0,
            Some(50_000),
            Some(std::collections::BTreeMap::from([(
                "growing".to_string(),
                50_000,
            )])),
        ),
        budget_row(
            2,
            86_400,
            Some(51_000),
            Some(std::collections::BTreeMap::from([(
                "growing".to_string(),
                51_000,
            )])),
        ),
    ];
    let rendered = generation_closure_status(&rows, None);
    let days = rendered["horizon"]["countingDown"]["days"]
        .as_f64()
        .expect("a growing closure counts down");
    let expected = (PUBLICATION_EFFECTIVE_OBJECT_LIMIT as f64 - 51_000.0) / 1_000.0;
    assert!(
        (days - expected).abs() < 1e-6,
        "horizon {days} days must count down to the effective limit ({expected} days)"
    );
}

#[test]
fn generation_closure_status_includes_the_unpublished_latest_row() {
    let _kdf_slot = crate::test_support::kdf();
    let published = budget_row(
        1,
        0,
        Some(100),
        Some(std::collections::BTreeMap::from([(
            "entry".to_string(),
            100,
        )])),
    );
    let mut unpublished = budget_row(
        2,
        86_400,
        Some(999),
        Some(std::collections::BTreeMap::from([(
            "entry".to_string(),
            999,
        )])),
    );
    unpublished.published = false;
    let rendered = generation_closure_status(&[published], Some(&unpublished));
    assert_eq!(rendered["used"], 999);
}

#[test]
fn generation_closure_status_does_not_duplicate_the_published_latest_row() {
    let _kdf_slot = crate::test_support::kdf();
    let first_entries = std::collections::BTreeMap::from([("growing".to_string(), 100)]);
    let second_entries = std::collections::BTreeMap::from([("growing".to_string(), 200)]);
    let rows = [
        budget_row(1, 0, Some(100), Some(first_entries)),
        budget_row(2, 86_400, Some(200), Some(second_entries)),
    ];
    assert_eq!(
        generation_closure_status(&rows, None),
        generation_closure_status(&rows, rows.last()),
        "the latest published row already appears in published history"
    );
}

#[test]
fn generation_closure_horizon_unknown_preserves_no_false_zero_rules() {
    let _kdf_slot = crate::test_support::kdf();
    let legacy = budget_row(1, 0, None, None);
    let rendered = generation_closure_status(&[legacy], None);
    assert_eq!(rendered["used"], serde_json::Value::Null);
    assert_eq!(rendered["horizon"], "unknown");
    assert_ne!(
        rendered["used"], 0,
        "unmeasured occupancy is not measured zero"
    );

    let entries = std::collections::BTreeMap::from([("only".to_string(), 681)]);
    let single = budget_row(2, 86_400, Some(681), Some(entries));
    let rendered = generation_closure_status(&[single], None);
    assert_eq!(rendered["used"], 681);
    assert_eq!(rendered["horizon"], "unknown");
    assert_ne!(rendered["horizon"], "unlimited");
}

#[test]
fn generation_closure_horizon_not_growing_is_exact() {
    let _kdf_slot = crate::test_support::kdf();
    let entries = std::collections::BTreeMap::from([("flat".to_string(), 500)]);
    let rows = [
        budget_row(1, 0, Some(500), Some(entries.clone())),
        budget_row(2, 86_400, Some(500), Some(entries)),
    ];
    let rendered = generation_closure_status(&rows, None);
    assert_eq!(rendered["horizon"], "notGrowing");
    assert_eq!(rendered["used"], 500);
}

#[test]
fn generation_closure_horizon_counting_down_contains_days() {
    let _kdf_slot = crate::test_support::kdf();
    let rows = [
        budget_row(
            1,
            0,
            Some(1_000),
            Some(std::collections::BTreeMap::from([(
                "growing".to_string(),
                1_000,
            )])),
        ),
        budget_row(
            2,
            86_400,
            Some(2_000),
            Some(std::collections::BTreeMap::from([(
                "growing".to_string(),
                2_000,
            )])),
        ),
    ];
    let rendered = generation_closure_status(&rows, None);
    let days = rendered["horizon"]["countingDown"]["days"]
        .as_f64()
        .expect("countingDown carries a numeric days field");
    assert!(days > 0.0);
    assert_eq!(rendered["used"], 2_000);
}

/// backup.status answers honestly; backup.run refuses with the
/// typed not_enrolled error (never a fake success).
#[tokio::test]
async fn status_honest_and_mutates_refuse() {
    let _kdf_slot = crate::test_support::kdf();
    let state = Arc::new(EngramState::default());
    crate::test_support::bind_operator(&state, 3, 0);
    let (tx, mut rx) = mpsc::channel::<Frame>(4);

    let req = |method: &str, corr: u64| {
        Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            3,
            0,
            corr,
            serde_json::to_vec(&json!({ "method": method })).unwrap(),
        )
        .unwrap()
    };

    handle_management_request(req(BACKUP_STATUS_OP, 1), &tx, &state)
        .await
        .unwrap();
    let response = rx.try_recv().unwrap();
    assert_eq!(response.header.ty, FrameType::Response);
    let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["result"]["enrolled"], json!(false));
    assert_eq!(body["result"]["stage"]["backup"], json!("not_enrolled"));

    handle_management_request(req(BACKUP_RUN_OP, 2), &tx, &state)
        .await
        .unwrap();
    let err = rx.try_recv().unwrap();
    assert_eq!(err.header.ty, FrameType::Error);
    let body: ErrorBody = serde_json::from_slice(&err.body).unwrap();
    assert_eq!(body.code, "not_enrolled");

    handle_management_request(req("bogus.op", 3), &tx, &state)
        .await
        .unwrap();
    let err = rx.try_recv().unwrap();
    assert_eq!(err.header.ty, FrameType::Error);
    let body: ErrorBody = serde_json::from_slice(&err.body).unwrap();
    assert_eq!(body.code, "unknown_method");
}

#[test]
fn status_derives_rechunk_marker_until_fixed_policy_publishes() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let store = state.store.as_ref().unwrap();
    let record = |fill: u8, policy| {
        store
            .record_generation_full(
                store.reserve_generation().unwrap(),
                [fill; 16],
                [fill; 32],
                [fill.wrapping_add(1); 16],
                0,
                policy,
                1,
                0,
                &[],
                None,
            )
            .unwrap()
    };

    let first = record(1, engram_store::ChunkPolicy::ContentDefined);
    store.complete_publication(first, 0, 0, 1, [1; 16]).unwrap();
    let same_policy = record(2, engram_store::ChunkPolicy::ContentDefined);
    let same_status = state.status(&json!({}));
    assert!(
        same_status["lastGeneration"].get("rechunkReason").is_none(),
        "matching policies must not report a rechunk marker"
    );
    store
        .complete_publication(same_policy, 0, 0, 2, [2; 16])
        .unwrap();

    let transition = record(3, engram_store::ChunkPolicy::Fixed256K);
    let pending_status = state.status(&json!({}));
    let reason = pending_status["lastGeneration"]["rechunkReason"]
        .as_str()
        .expect("a pending policy change must explain itself");
    assert_eq!(
            reason,
            "chunk boundary policy changed (cdc -> fixed-256k); one full re-upload is expected, then dedup resumes"
        );

    store
        .complete_publication(transition, 0, 0, 3, [3; 16])
        .unwrap();
    let published_status = state.status(&json!({}));
    assert!(
        published_status["lastGeneration"]
            .get("rechunkReason")
            .is_none(),
        "publishing the new policy must clear the derived marker"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn iso_utc_from_ms_matches_the_workers_iso_strings() {
    let _kdf_slot = crate::test_support::kdf();
    assert_eq!(iso_utc_from_ms(0), "1970-01-01T00:00:00Z");
    assert_eq!(iso_utc_from_ms(951_782_400_000), "2000-02-29T00:00:00Z");
    assert_eq!(iso_utc_from_ms(1_700_000_000_999), "2023-11-14T22:13:20Z");
    // Strings the Worker formatted itself for instants it also sent as
    // milliseconds: an independent check of the module's formatter.
    let state = captured_state("populated");
    let usage = &state["usage"];
    assert_eq!(
        iso_utc_from_ms(usage["metered_since"].as_u64().unwrap()),
        usage["metered_since_iso"].as_str().unwrap()
    );
    assert_eq!(
        iso_utc_from_ms(usage["emitted_watermark"].as_u64().unwrap()),
        usage["emitted_watermark_hour"].as_str().unwrap()
    );
}

#[test]
fn gc_status_renders_every_reclamation_field_of_a_captured_state() {
    let state = captured_state("populated");
    let gc = gc_status_from_state("acct".into(), &state, 0);
    assert_eq!(keys(&gc), GC_KEYS.into_iter().collect());
    assert_eq!(gc["error"], serde_json::Value::Null, "{gc}");
    assert_eq!(gc["configured"], true);
    assert_eq!(gc["account"], "acct");
    assert_eq!(gc["retentionKeepGenerations"], 1);
    assert_eq!(gc["retentionKeepDays"], 30);
    assert_eq!(gc["pendingDeletion"], 4);
    assert_eq!(
        gc["objectStates"]["Claimed"],
        json!({"objects":2,"bytes":123})
    );
    assert_eq!(
        gc["objectStates"]["Live"],
        json!({"objects":10,"bytes":87532})
    );
    assert_eq!(
        gc["objectStates"]["DeletePending"],
        json!({"objects":4,"bytes":789})
    );
    assert_eq!(
        gc["objectStates"]["Deleted"],
        json!({"objects":null,"bytes":null})
    );
    assert_eq!(
        gc["refundedPendingDeletion"],
        json!({"objects":3,"bytes":456})
    );
    assert_eq!(
        gc["reclamationTasks"],
        json!({"epoch":17,"phase":"scan","lastCompletedAtMs":null})
    );
    let usage = &state["usage"];
    let metering = &gc["metering"];
    assert_eq!(metering["meteredSinceMs"], usage["metered_since"]);
    assert_eq!(metering["meteredSince"], usage["metered_since_iso"]);
    assert_eq!(metering["meteredSinceSource"], "first_request");
    assert_eq!(metering["watermarkMs"], usage["emitted_watermark"]);
    assert_eq!(metering["watermarkHour"], usage["emitted_watermark_hour"]);
    assert!(metering["watermarkHour"]
        .as_str()
        .unwrap()
        .ends_with(":00:00Z"));
    assert_eq!(metering["pendingFacts"], 0);
    assert_eq!(metering["flaggedFacts"], 1);
    assert_eq!(metering["drainDeadlineMs"], usage["drain_deadline"]);
    assert_eq!(
        metering["drainDeadline"],
        iso_utc_from_ms(usage["drain_deadline"].as_u64().unwrap())
    );
    for (rendered, raw) in [
        ("ledgerMeteredSince", "ledger_metered_since"),
        ("ledgerWatermark", "ledger_watermark"),
    ] {
        let ack = &metering[rendered];
        let expected = &usage[raw];
        assert!(expected["outcome"].is_string(), "{raw} outcome captured");
        assert_eq!(ack["outcome"], expected["outcome"]);
        assert_eq!(ack["stored"], expected["stored"]);
        assert_eq!(ack["atMs"], expected["at"]);
        assert_eq!(ack["at"], iso_utc_from_ms(expected["at"].as_u64().unwrap()));
        assert_eq!(ack["incident"], true);
    }
    assert_eq!(metering["ledgerMeteredSince"]["outcome"], "refused");
}

#[test]
fn product_status_preserves_current_totals_coverage_and_unknowns() {
    let _kdf_slot = crate::test_support::kdf();
    let mut state = captured_state("populated");
    state["usage"]["product"]["uploaded_bytes"] = json!({
        "current_hour": "2026-01-01T01:00:00Z", "quantity": "123",
        "metered_since": 1767225600000u64, "metered_since_iso": "2026-01-01T00:00:00Z",
        "ledger_metered_since": {"outcome":"refused", "stored":null,"at":1767225600010u64,"incident":true}
    });
    let rendered = render_gc_state(&state, 0).unwrap();
    assert_eq!(rendered["metering"]["product"], state["usage"]["product"]);
    assert_eq!(
        rendered["metering"]["product"]["restored_bytes"]["quantity"],
        serde_json::Value::Null
    );
    state["usage"].as_object_mut().unwrap().remove("product");
    assert_eq!(
        render_gc_state(&state, 0).unwrap()["metering"]["product"],
        serde_json::Value::Null
    );
}

#[test]
fn gc_status_exposes_held_ledger_refusal() {
    let _kdf_slot = crate::test_support::kdf();
    let mut state = captured_state("populated");
    assert_eq!(
        gc_status_from_state("acct".into(), &state, 0)["metering"]["ledgerRefused"],
        serde_json::Value::Null
    );
    state["usage"]["ledger_refused"] =
        json!({"code":"account_not_active","since":1000,"lastChecked":2000});
    assert_eq!(
        gc_status_from_state("acct".into(), &state, 0)["metering"]["ledgerRefused"],
        state["usage"]["ledger_refused"]
    );
}

#[test]
fn gc_status_reports_optional_signin_codes() {
    let mut state = captured_state("populated");
    let now = 500_000;
    let render_at =
        |state: &serde_json::Value, now| gc_status_from_state("acct".into(), state, now);
    let legacy = render_at(&state, now);
    assert_eq!(legacy.get("signinCodes"), Some(&serde_json::Value::Null));
    assert_eq!(legacy["pendingDeletion"], 4);
    assert_eq!(legacy["error"], serde_json::Value::Null);

    state["signin_codes"] = json!({"oldest_seen_at": 150000, "expiry_window_ms": 300000});
    let mut populated = legacy.clone();
    populated["signinCodes"] = json!({"oldestSeenAt": 150000, "expiryCutoff": 200000});
    assert_eq!(render_at(&state, now), populated);
    assert_eq!(
        render_at(&state, now + 1)["signinCodes"]["expiryCutoff"],
        200001
    );
    assert_eq!(render_at(&state, 1)["signinCodes"]["expiryCutoff"], 0);

    for unavailable in [serde_json::Value::Null, json!({"oldest_seen_at": 150000})] {
        state["signin_codes"] = unavailable;
        assert_eq!(render_at(&state, now), legacy);
    }
}

#[test]
fn gc_status_shows_an_unset_retention_policy_as_absent_not_zero() {
    let _kdf_slot = crate::test_support::kdf();
    let state = captured_state("unset_policy");
    // How the Worker spells "no policy": 0 generations and a null age.
    assert_eq!(state["retention_keep_generations"], json!(0));
    assert_eq!(state["retention_keep_days"], serde_json::Value::Null);
    let gc = gc_status_from_state("acct".into(), &state, 0);
    assert_eq!(gc["error"], serde_json::Value::Null, "{gc}");
    assert_eq!(gc["retentionKeepGenerations"], serde_json::Value::Null);
    assert_eq!(gc["retentionKeepDays"], serde_json::Value::Null);
    // Nothing emitted or acknowledged yet, no pin sweep armed: absent too.
    let metering = &gc["metering"];
    assert_eq!(metering["watermarkMs"], serde_json::Value::Null);
    assert_eq!(metering["watermarkHour"], serde_json::Value::Null);
    assert_eq!(
        metering["ledgerWatermark"]["outcome"],
        serde_json::Value::Null
    );
    assert_eq!(metering["ledgerWatermark"]["atMs"], serde_json::Value::Null);
    assert_eq!(metering["ledgerWatermark"]["at"], serde_json::Value::Null);
    assert_eq!(gc["reclamationTasks"]["phase"], "idle");
    assert_eq!(gc["reclamationTasks"]["epoch"], 0);
}

#[test]
fn gc_status_reports_no_numbers_when_the_state_read_fails() {
    let _kdf_slot = crate::test_support::kdf();
    // Every key the populated rendering carries must be present and null
    // in the failure rendering, so a field added to one and not the other
    // fails here.
    let populated = gc_status_from_state("acct".into(), &captured_state("populated"), 0);
    let assert_no_numbers = |gc: &serde_json::Value, expected_error: &str| {
        assert_eq!(keys(gc), keys(&populated));
        assert_eq!(gc["configured"], json!(true));
        assert_eq!(gc["account"], json!("acct"));
        let error = gc["error"].as_str().expect("an error field");
        assert!(error.contains(expected_error), "{error}");
        for key in keys(&populated) {
            if !["configured", "error", "account"].contains(&key) {
                assert_eq!(gc[key], serde_json::Value::Null, "{key} after a failure");
            }
        }
    };
    // The read itself failed: the status path passes the transport error.
    assert_no_numbers(
        &gc_status_unknown(
            true,
            Some("acct".into()),
            Some("Rejected(500, \"x\")".into()),
        ),
        "Rejected(500",
    );
    // The read answered but a field the section needs is missing or of
    // the wrong type, at the top level or nested.
    for (pointer, replacement, expected) in [
        ("/usage", None, "/state omitted usage"),
        ("/v3", Some(serde_json::Value::Null), "malformed v3"),
        (
            "/v3/registers/abandoned_kept_bytes",
            Some(json!(4139)),
            "malformed v3",
        ),
        ("/v3/sweep/epoch", Some(json!("01")), "malformed v3"),
        (
            "/usage/ledger_watermark/incident",
            None,
            "ledger_watermark.incident",
        ),
        (
            "/retention_keep_days",
            Some(json!("30")),
            "retention_keep_days",
        ),
    ] {
        let mut state = captured_state("populated");
        let (parent, name) = pointer.rsplit_once('/').unwrap();
        let parent = state.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        match replacement {
            Some(value) => {
                parent.insert(name.into(), value);
            }
            None => {
                parent.remove(name);
            }
        }
        assert_no_numbers(&gc_status_from_state("acct".into(), &state, 0), expected);
    }
}

#[test]
fn backup_status_reports_the_caller_beside_the_failure_streak() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, _) = backup_test_fixture();
    let store = state.store.as_ref().expect("fixture store");
    store
        .record_capture_attempt_with_cost(
            Some("capture_failed"),
            Some("seeded loop failure"),
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("seed a scheduler-driven failure");

    let scheduler_view = state.status(&json!({}));
    assert_eq!(scheduler_view["captureAttempt"]["caller"], "scheduler");
    assert_eq!(scheduler_view["captureAttempt"]["consecutiveFailures"], 1);

    // A hand-driven run continues the same streak. Reported together, the two
    // fields say the latest failure was operator traffic; reported alone, the
    // streak says only that it grew.
    let missing_descriptor = path.join("missing-capture-catalog.json");
    state
        .backup_run_management(&json!({
            "descriptorPath": missing_descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .expect_err("an unreadable descriptor must fail");

    let management_view = state.status(&json!({}));
    assert_eq!(management_view["captureAttempt"]["caller"], "management");
    assert_eq!(management_view["captureAttempt"]["consecutiveFailures"], 2);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// `backup.status.signals` is null until the scheduler has sampled once.
#[test]
fn backup_status_reports_no_signals_before_the_first_sample() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    let status = state.status(&json!({}));
    assert_eq!(
        status["signals"],
        serde_json::Value::Null,
        "a status read before the first scheduler tick must report null: {status}"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// After a sample, `backup.status.signals` reports that sample's time,
/// value and source. The cases are the provider table's rows plus a failed
/// Linux probe, injected through the same recording call the scheduler
/// tick uses, so the assertion never depends on the host.
#[test]
fn backup_status_reports_the_last_sampled_signal_pair() {
    use signals::{Network, Power, Sourced};

    let cases: [(&str, Sourced<Power>, Sourced<Network>, serde_json::Value); 4] = [
        // macOS: pmset for power, no network-cost provider.
        (
            "macos",
            Sourced {
                value: Power::Battery,
                source: Some("pmset"),
            },
            Sourced {
                value: Network::Unknown,
                source: None,
            },
            json!({
                "power": {"value": "battery", "source": "pmset"},
                "networkCost": {"value": "unknown", "source": "none"},
            }),
        ),
        // Linux: the power-supply class and NetworkManager.
        (
            "linux",
            Sourced {
                value: Power::Ac,
                source: Some("power_supply_class"),
            },
            Sourced {
                value: Network::Metered,
                source: Some("networkmanager"),
            },
            json!({
                "power": {"value": "ac", "source": "power_supply_class"},
                "networkCost": {"value": "metered", "source": "networkmanager"},
            }),
        ),
        // Windows: GetSystemPowerStatus, and no network-cost provider.
        (
            "windows",
            Sourced {
                value: Power::Ac,
                source: Some("GetSystemPowerStatus"),
            },
            Sourced {
                value: Network::Unknown,
                source: None,
            },
            json!({
                "power": {"value": "ac", "source": "GetSystemPowerStatus"},
                "networkCost": {"value": "unknown", "source": "none"},
            }),
        ),
        // A failing Linux probe still names the provider it attempted.
        (
            "linux probe failure",
            Sourced {
                value: Power::Unknown,
                source: Some("power_supply_class"),
            },
            Sourced {
                value: Network::Unknown,
                source: Some("networkmanager"),
            },
            json!({
                "power": {"value": "unknown", "source": "power_supply_class"},
                "networkCost": {"value": "unknown", "source": "networkmanager"},
            }),
        ),
    ];

    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    for (name, power, network_cost, expected) in cases {
        state.signals.record(1_800_000_000, power, network_cost);
        let status = state.status(&json!({}));
        assert_eq!(
            status["signals"]["sampledAt"],
            json!(1_800_000_000u64),
            "{name}"
        );
        assert_eq!(status["signals"]["power"], expected["power"], "{name}");
        assert_eq!(
            status["signals"]["networkCost"], expected["networkCost"],
            "{name}"
        );
    }
    // The newest sample replaces the previous one rather than accumulating.
    state.signals.record(
        1_800_000_300,
        Sourced {
            value: Power::Battery,
            source: Some("power_supply_class"),
        },
        Sourced {
            value: Network::Unmetered,
            source: Some("networkmanager"),
        },
    );
    let status = state.status(&json!({}));
    assert_eq!(status["signals"]["sampledAt"], json!(1_800_000_300u64));
    assert_eq!(status["signals"]["power"]["value"], json!("battery"));
    assert_eq!(
        status["signals"]["networkCost"]["value"],
        json!("unmetered")
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn status_reports_new_objects_and_bytes_for_filetree_packed_and_pagedb_entries() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let module_dir = data_home.join("demo");
    std::fs::create_dir_all(&module_dir).unwrap();

    // 1. Filetree entry with large file (>64KB so it gets chunked)
    std::fs::create_dir_all(module_dir.join("large")).unwrap();
    std::fs::write(module_dir.join("large/data.bin"), vec![0x11; 96_000]).unwrap();

    // 2. Packed small-file entry (<64KB so it gets packed)
    std::fs::create_dir_all(module_dir.join("small")).unwrap();
    std::fs::write(module_dir.join("small/f1.txt"), vec![0x22; 200]).unwrap();
    std::fs::write(module_dir.join("small/f2.txt"), vec![0x33; 300]).unwrap();

    // 3. PageDb entry (SQLite database in WAL mode)
    let db_path = module_dir.join("store.db");
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute_batch(
            "PRAGMA journal_mode=WAL;\nCREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);\nINSERT INTO t (v) VALUES ('hello');",
        )
        .unwrap();

    write_fleet_descriptor(
        &data_home,
        "demo",
        r#"{"schema_version":1,"module_id":"demo","entries":[
                {"entry_id":"demo/large","class":"portable","mechanism":"filetree","path":"large"},
                {"entry_id":"demo/small","class":"portable","mechanism":"filetree","path":"small"},
                {"entry_id":"demo/db","class":"portable","mechanism":"page-db","path":"store.db","writer_interaction":"read-transaction-live"}
            ]}"#,
    );

    // Generation 1: fresh capture of all three entries. Each entry counts
    // only its own payload; the one shared index piece for the demo group
    // is counted once on its own line.
    let gen1 = publish_status_generation(&state, &json!({"captureOnly": true}));
    let status1 = state.status(&json!({}));
    let entries1 = status1["lastGeneration"]["entries"].as_array().unwrap();
    assert_eq!(entries1.len(), 3);
    let mut gen1_new_objects_sum = 0u64;
    let mut gen1_new_bytes_sum = 0u64;
    for entry in entries1 {
        let objs = entry["newObjects"].as_u64().unwrap();
        let bytes = entry["newBytes"].as_u64().unwrap();
        assert!(
            objs > 0,
            "gen 1 entry {} must have newObjects > 0",
            entry["entryId"]
        );
        assert!(
            bytes > 0,
            "gen 1 entry {} must have newBytes > 0",
            entry["entryId"]
        );
        gen1_new_objects_sum += objs;
        gen1_new_bytes_sum += bytes;
    }
    let gen1_pieces = pieced_root_rows(&state, &gen1);
    assert_eq!(gen1_pieces.len(), 1);
    let gen1_piece_wire = gen1_pieces[0].wire_len;
    let gen1_entry_new = gen1.entry_new.as_ref().expect("gen 1 entry_new");
    assert_eq!(
        gen1_entry_new
            .get("(index pieces)")
            .map(|piece| piece.new_objects),
        Some(1)
    );
    assert_eq!(
        gen1_entry_new
            .get("(index pieces)")
            .map(|piece| piece.new_bytes),
        Some(gen1_piece_wire)
    );
    assert_eq!(
        status1["lastGeneration"]["newObjects"],
        json!(gen1_new_objects_sum + gen1_pieces.len() as u64)
    );
    assert_eq!(
        status1["lastGeneration"]["newBytes"],
        json!(gen1_new_bytes_sum + gen1_piece_wire)
    );
    assert_eq!(
        status1["lastGeneration"]["newObjects"].as_u64().unwrap(),
        gen1_new_objects_sum + gen1_entry_new.get("(index pieces)").unwrap().new_objects,
        "total newObjects equals payload objects plus new pieces"
    );

    // Generation 2:
    // - demo/small and demo/db are UNCHANGED
    // - demo/large is CHANGED
    std::fs::write(module_dir.join("large/data.bin"), vec![0x99; 96_000]).unwrap();
    let gen2 = publish_status_generation(&state, &json!({"captureOnly": true}));
    let status2 = state.status(&json!({}));
    let entries2 = status2["lastGeneration"]["entries"].as_array().unwrap();
    assert_eq!(entries2.len(), 3);

    let small_entry = entries2
        .iter()
        .find(|e| e["entryId"] == "demo/small")
        .unwrap();
    let db_entry = entries2.iter().find(|e| e["entryId"] == "demo/db").unwrap();
    let large_entry = entries2
        .iter()
        .find(|e| e["entryId"] == "demo/large")
        .unwrap();

    // Unchanged entries count no new payload and no piece: the shared
    // piece for the demo group is counted once on its own line.
    let gen2_pieces = pieced_root_rows(&state, &gen2);
    assert_eq!(gen2_pieces.len(), 1);
    let gen2_piece_wire = gen2_pieces[0].wire_len;
    assert_eq!(
        small_entry["newObjects"],
        json!(0),
        "unchanged packed small-file entry counts no new payload"
    );
    assert_eq!(
        small_entry["newBytes"],
        json!(0),
        "unchanged packed small-file entry counts no new payload"
    );
    assert_eq!(
        db_entry["newObjects"],
        json!(0),
        "unchanged PageDb entry counts no new payload"
    );
    assert_eq!(
        db_entry["newBytes"],
        json!(0),
        "unchanged PageDb entry counts no new payload"
    );
    let gen2_entry_new = gen2.entry_new.as_ref().expect("gen 2 entry_new");
    assert_eq!(
        gen2_entry_new
            .get("(index pieces)")
            .map(|piece| piece.new_objects),
        Some(1),
        "fresh shared piece counted once on its own line"
    );
    assert_eq!(
        gen2_entry_new
            .get("(index pieces)")
            .map(|piece| piece.new_bytes),
        Some(gen2_piece_wire),
        "fresh shared piece wire counted once on its own line"
    );

    // The changed entry must report newObjects > 0 and newBytes > 0
    let large_new_objs = large_entry["newObjects"].as_u64().unwrap();
    let large_new_bytes = large_entry["newBytes"].as_u64().unwrap();
    assert!(
        large_new_objs > 0,
        "changed large entry must have newObjects > 0"
    );
    assert!(
        large_new_bytes > 0,
        "changed large entry must have newBytes > 0"
    );

    // Totals equal the per-entry payload sums plus the one shared piece.
    let small_new_objs = small_entry["newObjects"].as_u64().unwrap();
    let small_new_bytes = small_entry["newBytes"].as_u64().unwrap();
    let db_new_objs = db_entry["newObjects"].as_u64().unwrap();
    let db_new_bytes = db_entry["newBytes"].as_u64().unwrap();
    assert_eq!(
        status2["lastGeneration"]["newObjects"],
        json!(large_new_objs + small_new_objs + db_new_objs + 1)
    );
    assert_eq!(
        status2["lastGeneration"]["newBytes"],
        json!(large_new_bytes + small_new_bytes + db_new_bytes + gen2_piece_wire)
    );
    assert_eq!(
        status2["lastGeneration"]["newObjects"].as_u64().unwrap(),
        large_new_objs
            + small_new_objs
            + db_new_objs
            + gen2_entry_new.get("(index pieces)").unwrap().new_objects,
        "total newObjects equals payload objects plus new pieces"
    );

    // Wire size check: the sealed object's file on disk matches newBytes
    let staging_gen2 = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&gen2.pub_id));
    let manifest_id_hex = hex16(&gen2.manifest_object_id);
    let mut total_wire_on_disk = 0u64;
    for file in std::fs::read_dir(&staging_gen2).unwrap() {
        let file = file.unwrap();
        let name = file.file_name().to_string_lossy().to_string();
        // Manifest and journal/journal.id are staging metadata, not payload objects
        if name != manifest_id_hex && name != "journal.bin" && name != "journal.id" {
            total_wire_on_disk += file.metadata().unwrap().len();
        }
    }
    // The generation total counts every staged payload object plus the
    // shared piece, which is exactly the files on disk.
    assert_eq!(
        status2["lastGeneration"]["newBytes"].as_u64().unwrap(),
        total_wire_on_disk,
        "total newBytes must match the sealed objects' wire sizes"
    );

    // Generation 3:
    // - demo/large is UNCHANGED
    // - demo/small and demo/db are CHANGED
    std::fs::write(module_dir.join("small/f1.txt"), vec![0x44; 250]).unwrap();
    conn.execute("INSERT INTO t (v) VALUES ('world')", [])
        .unwrap();

    let _gen3 = publish_status_generation(&state, &json!({"captureOnly": true}));
    let status3 = state.status(&json!({}));
    let entries3 = status3["lastGeneration"]["entries"].as_array().unwrap();

    let large_entry3 = entries3
        .iter()
        .find(|e| e["entryId"] == "demo/large")
        .unwrap();
    let small_entry3 = entries3
        .iter()
        .find(|e| e["entryId"] == "demo/small")
        .unwrap();
    let db_entry3 = entries3.iter().find(|e| e["entryId"] == "demo/db").unwrap();

    // The demo group still shares one fresh piece in generation 3, counted
    // once on its own line while the unchanged large entry counts none.
    let gen3_row = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(
            status3["lastGeneration"]["generation"].as_u64().unwrap(),
        ))
        .unwrap()
        .unwrap();
    let gen3_pieces = pieced_root_rows(&state, &gen3_row);
    assert_eq!(gen3_pieces.len(), 1);
    let gen3_piece_wire = gen3_pieces[0].wire_len;
    assert_eq!(
        large_entry3["newObjects"],
        json!(0),
        "unchanged large filetree entry counts no new payload"
    );
    assert_eq!(
        large_entry3["newBytes"],
        json!(0),
        "unchanged large filetree entry counts no new payload"
    );
    let gen3_entry_new = gen3_row.entry_new.as_ref().expect("gen 3 entry_new");
    assert_eq!(
        gen3_entry_new
            .get("(index pieces)")
            .map(|piece| piece.new_objects),
        Some(1)
    );
    assert_eq!(
        gen3_entry_new
            .get("(index pieces)")
            .map(|piece| piece.new_bytes),
        Some(gen3_piece_wire)
    );

    let small_objs = small_entry3["newObjects"].as_u64().unwrap();
    let small_bytes = small_entry3["newBytes"].as_u64().unwrap();
    assert!(small_objs > 0);
    assert!(small_bytes > 0);

    let db_objs = db_entry3["newObjects"].as_u64().unwrap();
    let db_bytes = db_entry3["newBytes"].as_u64().unwrap();
    assert!(db_objs > 0);
    assert!(db_bytes > 0);

    let large_objs3 = large_entry3["newObjects"].as_u64().unwrap();
    let large_bytes3 = large_entry3["newBytes"].as_u64().unwrap();
    assert_eq!(
        status3["lastGeneration"]["newObjects"],
        json!(large_objs3 + small_objs + db_objs + 1)
    );
    assert_eq!(
        status3["lastGeneration"]["newBytes"],
        json!(large_bytes3 + small_bytes + db_bytes + gen3_piece_wire)
    );

    drop(conn);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn status_renders_null_not_zero_for_pre_migration_generation() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let generation = stage_historical_colliding_manifest(&state);
    let store = state.store.as_ref().unwrap();
    store
        .complete_publication(
            generation.device_seq,
            generation.staged_bytes,
            generation.entry_count,
            1,
            [0xB1; 16],
        )
        .unwrap();

    let status = state.status(&json!({}));
    assert_eq!(
        status["lastGeneration"]["newObjects"],
        serde_json::Value::Null,
        "pre-migration generation must render newObjects as null, not zero"
    );
    assert_eq!(
        status["lastGeneration"]["newBytes"],
        serde_json::Value::Null,
        "pre-migration generation must render newBytes as null, not zero"
    );
    let entries = status["lastGeneration"]["entries"]
        .as_array()
        .expect("entries must be present");
    assert!(!entries.is_empty());
    for entry in entries {
        assert_eq!(
            entry["newObjects"],
            serde_json::Value::Null,
            "pre-migration entry must render newObjects as null, not zero"
        );
        assert_eq!(
            entry["newBytes"],
            serde_json::Value::Null,
            "pre-migration entry must render newBytes as null, not zero"
        );
    }

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn pre_change_generation_reports_skip_measurement_unknown() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
    connection
        .execute(
            "INSERT INTO generations
                 (pub_id, commit_hash, manifest_object_id, key_epoch, entry_count,
                  staged_bytes, published, created_at)
                 VALUES (?1, ?2, ?3, 0, 1, 1, 0, 7)",
            rusqlite::params![[0x71u8; 16], [0x72u8; 32], [0x73u8; 16]],
        )
        .unwrap();
    drop(connection);

    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap();
    assert_eq!(generation.capture_skips, None);
    let status = state.status(&json!({}));
    assert_eq!(
        status["lastGeneration"]["skippedEntries"],
        serde_json::Value::Null
    );
    assert_eq!(status["lastGeneration"]["skips"], serde_json::Value::Null);

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The skip covers exactly one rejection kind. A descriptor that cannot be
/// parsed names no module, so it is never treated as a skippable copy, even
/// sitting in a directory that looks like a copy of an enrolled module: it
/// is a rejected module, reported as one.
#[test]
fn unparseable_descriptor_beside_its_module_is_rejected_not_skipped() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "claustrum", "claustrum/state", 0x11);
    write_fleet_descriptor(&data_home, "claustrum-premigration-20260919-185240", "{");

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a rejected descriptor no longer stops the fleet");
    let copy = result["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == "claustrum-premigration-20260919-185240")
        .unwrap();
    assert_eq!(
        copy["status"],
        json!("invalid"),
        "not skipped_copy: {result}"
    );
    assert!(copy["error"]
        .as_str()
        .unwrap()
        .contains("descriptor rejected"));
    let journal = run_journal(&state, &result);
    assert_eq!(
        journal.entries.keys().collect::<Vec<_>>(),
        ["claustrum/state"]
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A page-db entry whose exclude_tables the snapshot cannot honour (a kept
/// table gained a foreign key into the excluded one) is skipped alone, with
/// a named cause and reason, while the rest of the fleet is captured; its
/// last good copy is carried forward object for object.
#[test]
fn a_refused_table_exclusion_skips_only_its_entry_and_carries_its_last_good_copy() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    let beta = write_fleet_excluding_page_db_module(&data_home, "beta");

    let first = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("healthy capture");
    assert_eq!(first["entries"], json!(2), "{first}");
    let page_db = &first["pageDb"][0];
    assert_eq!(page_db["entry"], json!("beta/store"), "{first}");
    assert_eq!(page_db["excludeTables"]["tables"], json!(["log"]));
    assert_eq!(page_db["excludeTables"]["trees"], json!(["log", "log_at"]));
    let observed = &state.status(&json!({}))["pageDbFragmentation"]["entries"][0];
    assert_eq!(observed["excludeTables"]["trees"], json!(["log", "log_at"]));

    beta.execute_batch(
        "CREATE TABLE pinned(id INTEGER PRIMARY KEY, log_id INTEGER REFERENCES log(id));",
    )
    .unwrap();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x33);
    let second = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a refused exclusion does not stop the fleet");
    assert_eq!(
        second["entries"],
        json!(2),
        "alpha plus carried beta: {second}"
    );
    assert_eq!(
        second["pageDb"],
        json!([]),
        "beta was not captured: {second}"
    );
    let base = run_journal(&state, &first);
    let carried = run_journal(&state, &second);
    let object_ids = |items: &[engram_core::staging::StagedItem]| {
        engram_core::staging::entry_closure(items)
            .map(|reference| reference.object_id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        object_ids(&carried.entries["beta/store"]),
        object_ids(&base.entries["beta/store"])
    );
    assert_ne!(
        object_ids(&carried.entries["alpha/state"]),
        object_ids(&base.entries["alpha/state"]),
        "alpha's new bytes were captured"
    );
    let times = |run: &serde_json::Value| read_times(&state, run["generation"].as_u64());
    let (before, after) = (times(&first), times(&second));
    assert_eq!(after["beta/store"], before["beta/store"]);
    assert!(after["alpha/state"] > before["alpha/state"]);
    let skips = state.status(&json!({}))["lastGeneration"]["skips"].clone();
    let skips = skips.as_array().unwrap();
    assert_eq!(skips.len(), 1, "{skips:?}");
    assert_eq!(skips[0]["entryId"], json!("beta/store"));
    assert_eq!(skips[0]["cause"], json!("page_db_exclusion_refused"));
    let reason = skips[0]["reason"].as_str().unwrap();
    assert!(
        reason.contains(
            "exclude_tables [log] cannot be emptied in this snapshot: table \"pinned\" has a \
                 foreign key into excluded table \"log\""
        ) && reason.contains(&format!(
            "last good copy carried unchanged from generation {}",
            first["generation"]
        )),
        "{reason}"
    );

    drop(beta);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn status_omits_retired_region_addressing_measurement() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    publish_status_generation(
        &state,
        &json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }),
    );

    let status = state.status(&json!({}));
    let last_generation = status["lastGeneration"]
        .as_object()
        .expect("a captured generation must render as an object");
    assert!(
        !last_generation.contains_key("regionAddressedReferences"),
        "retired accounting must be absent, not null or zero: {status}"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn reuse_not_in_source_replans_the_refused_id_and_is_named_in_status() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let refused = [0x45u8; 16];
    let error = cloud::CloudError::PublishRefusal(cloud::PublishRefusal {
        kind: cloud::PublishRefusalKind::StaleObjectId,
        status: 409,
        code: "reuse_not_in_source".into(),
        detail: format!("conflict: reuse_not_in_source:{}", hex16(&refused)),
        candidate_object_ids: vec![refused],
    });
    let PublishRecoveryAction::ReplanObjectIds { code, object_ids } =
        classify_publish_recovery(&error, 0)
    else {
        panic!("an upload that is not live names the object to re-plan, so it is recoverable")
    };
    assert_eq!(code, "reuse_not_in_source");
    assert_eq!(object_ids, vec![refused]);
    // The re-plan reports itself as stale_dedup_plan. It retired the plan
    // and evicted the stale rows, so the next capture repairs it: it earns
    // no strike and does not clear the strikes real failures earned, or
    // the capture failure gate would block the very re-capture that
    // recovery asks for.
    let store = state.store.as_ref().unwrap();
    for attempt in 0..2 {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some(&format!("real failure {attempt}")),
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    for _ in 0..CAPTURE_FAILURE_CEILING {
        store
            .record_capture_attempt_with_cost(
                Some("stale_dedup_plan"),
                Some(&format!("re-planning {}", hex16(&refused))),
                None,
                None,
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    let latched = store.capture_attempt().unwrap().unwrap();
    assert_eq!(
        latched.consecutive_failures, 2,
        "stale_dedup_plan neither adds a strike nor clears the real ones"
    );
    assert!(!failure_streak_can_close_capture_gate(
        latched.outcome_code.as_deref(),
        CAPTURE_FAILURE_CEILING,
    ));
    let status = state.status(&json!({}));
    assert_eq!(status["captureAttempt"]["code"], "stale_dedup_plan");
    assert_eq!(status["captureAttempt"]["class"], "transient");

    // An upload that ran out of time isn't a failure either, but says so.
    store
        .record_capture_attempt_with_cost(
            Some(engram_store::RESERVATION_ENDED_CODE),
            None,
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .unwrap();
    let latched = store.capture_attempt().unwrap().unwrap();
    assert_eq!(latched.consecutive_failures, 2);
    let status = state.status(&json!({}));
    assert_eq!(status["captureAttempt"]["class"], "transient");
    assert_eq!(
        crate::health::backup_run_failure_sentence(engram_store::RESERVATION_ENDED_CODE, 0, true),
        "Cloud backup starting over: the last upload wasn't finished in time"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
