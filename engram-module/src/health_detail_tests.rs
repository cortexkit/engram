use super::*;

const NOW: u64 = 2_000_000_000;

fn summary(backup: &HealthSnapshot) -> String {
    health_detail(&HealthDetailSnapshot {
        backup,
        now_unix: NOW,
        readiness_refused: false,
        catalog_write_failed: false,
        capture_failure_halted: Some(false),
    })
}

fn backed_up(age: u64) -> HealthSnapshot {
    HealthSnapshot {
        enrolled: true,
        last_publish_unix: Some(NOW - age),
        ..Default::default()
    }
}

fn absent_source(ever_captured: bool) -> AbsentPortableSourceMetric {
    AbsentPortableSourceMetric {
        entry_id: "alpha/data".into(),
        reason: "source_absent".into(),
        ever_captured,
    }
}

fn uploading() -> PublishHealth {
    PublishHealth {
        in_flight: true,
        generation: Some(45),
        claimed_batches: 13,
        uploaded_batches: 12,
        total_batches: Some(235),
        ..Default::default()
    }
}

#[test]
fn ok_idle() {
    assert_eq!(summary(&backed_up(3 * 3600)), "Backed up 3 hours ago.");
    assert_eq!(summary(&backed_up(60)), "Backed up 1 minute ago.");
    assert_eq!(summary(&backed_up(0)), "Backed up less than a minute ago.");
}

#[test]
fn ok_uploading() {
    let mut backup = backed_up(3 * 3600);
    backup.publish = uploading();
    backup.publish.total_batches = None;
    assert_eq!(
        summary(&backup),
        "Backed up 3 hours ago; uploading generation 45."
    );
}

#[test]
fn behind_uploading_with_batches() {
    let mut backup = backed_up(2 * 86400);
    backup.publish = uploading();
    assert_eq!(
        summary(&backup),
        "Cloud backup 2 days behind; uploading generation 45 (12 of 235 batches)."
    );
}

#[test]
fn stale() {
    assert_eq!(
        summary(&backed_up(5 * 86400)),
        "Cloud backup is stale (last backed up 5 days ago)."
    );
}

#[test]
fn never_published() {
    let backup = HealthSnapshot {
        enrolled: true,
        ..Default::default()
    };
    assert_eq!(summary(&backup), "No cloud backup has completed yet.");
}

#[test]
fn not_enrolled() {
    assert_eq!(
        summary(&HealthSnapshot::default()),
        "Not set up for cloud backup."
    );
    assert_eq!(
        health_detail(&HealthDetailSnapshot {
            backup: &HealthSnapshot::default(),
            now_unix: NOW,
            readiness_refused: false,
            catalog_write_failed: false,
            capture_failure_halted: None,
        }),
        "Not set up for cloud backup."
    );
}

#[test]
fn keystore_unreadable() {
    let backup = HealthSnapshot {
        keystore_error: Some("keystore_unreadable: private path".into()),
        ..Default::default()
    };
    assert_eq!(summary(&backup), "The backup keystore could not be read.");
}

#[test]
fn descriptor_rejection() {
    let mut backup = backed_up(0);
    backup.descriptor_rejections = vec![("magic-context".into(), "descriptor_invalid".into())];
    assert_eq!(
        summary(&backup),
        "magic-context's backup list was rejected."
    );
}

#[test]
fn multiple_conditions_are_prioritized_and_counted() {
    let mut backup = backed_up(5 * 86400);
    backup.keystore_error = Some("keystore_unreadable".into());
    backup.capture_halted = true;
    backup.staged_unpublished = 8;
    backup.descriptor_rejections = vec![("magic-context".into(), "descriptor_invalid".into())];
    backup.absent_sources = vec![absent_source(true)];
    backup.refused_exclusions = vec![("beta/db".into(), "exclusion_refused".into())];
    backup
        .session_history_errors
        .insert([1; 16], "unrepairable".into());
    assert_eq!(
        health_detail(&HealthDetailSnapshot {
            backup: &backup,
            now_unix: NOW,
            readiness_refused: true,
            catalog_write_failed: true,
            capture_failure_halted: Some(true),
        }),
        "Readiness was refused; The backup keystore could not be read, and 7 more."
    );
}

#[test]
fn long_summary_shows_one_condition_and_counts_the_rest() {
    let mut backup = backed_up(5 * 86400);
    backup.descriptor_rejections = vec![("long-module-name".repeat(20), "invalid".into())];
    backup.absent_sources = vec![absent_source(true)];
    let detail = health_detail(&HealthDetailSnapshot {
        backup: &backup,
        now_unix: NOW,
        readiness_refused: false,
        catalog_write_failed: false,
        capture_failure_halted: Some(false),
    });
    assert!(detail.chars().count() <= 160, "{detail}");
    assert!(detail.ends_with("and 2 more."), "{detail}");
    assert!(detail.starts_with("Cloud backup is stale"), "{detail}");
}

#[test]
fn capture_halt_reasons_are_plain_words() {
    let mut backup = backed_up(0);
    backup.capture_halted = true;
    backup.staged_unpublished = 8;
    assert_eq!(
        summary(&backup),
        "Capture halted while 8 backups await upload."
    );
    backup.capture_halted = false;
    backup.capture_failure_count = 3;
    assert_eq!(
        health_detail(&HealthDetailSnapshot {
            backup: &backup,
            now_unix: NOW,
            readiness_refused: false,
            catalog_write_failed: false,
            capture_failure_halted: Some(true),
        }),
        "Capture halted after 3 consecutive capture failures."
    );
}

#[test]
fn other_blockers_use_plain_words() {
    let mut backup = backed_up(0);
    backup.absent_sources = vec![absent_source(false)];
    assert_eq!(summary(&backup), "Backed up less than a minute ago.");
    backup.absent_sources = vec![absent_source(true)];
    assert_eq!(summary(&backup), "Portable backup sources are missing.");
    backup.absent_sources.clear();
    backup.refused_exclusions = vec![("beta/db".into(), "exclusion_refused".into())];
    assert_eq!(summary(&backup), "Table exclusions were refused.");
    backup.refused_exclusions.clear();
    backup
        .session_history_errors
        .insert([1; 16], "unrepairable".into());
    assert_eq!(summary(&backup), "Session backup is blocked.");
}

#[test]
fn verify_failure_survives_a_later_skipped_check() {
    let mut backup = backed_up(0);
    let failed = engram_store::ScheduledVerifyRow {
        attempted_at: NOW,
        outcome: engram_store::ScheduledVerifyOutcome::Failed,
        generation: Some(44),
        source: Some("cloud".into()),
        scope: None,
        objects_checked: Some(3),
        encodings_json: None,
        failure_count: 1,
        failures_json: None,
        skip_reason: None,
    };
    backup.last_verify_run = Some(failed.clone());
    backup.last_verify = Some(engram_store::ScheduledVerifyRow {
        outcome: engram_store::ScheduledVerifyOutcome::Skipped,
        skip_reason: Some("busy".into()),
        ..failed
    });
    assert_eq!(summary(&backup), "Backup verification failed.");
}

#[test]
fn catalog_failure_is_plain_words() {
    assert_eq!(
        health_detail(&HealthDetailSnapshot {
            backup: &backed_up(0),
            now_unix: NOW,
            readiness_refused: false,
            catalog_write_failed: true,
            capture_failure_halted: Some(false),
        }),
        "The backup catalog could not be written."
    );
}

#[test]
fn metrics_preserve_values_removed_from_detail() {
    let state = EngramState::default();
    state.active_run.store(
        RunKind::Publish.metric_code(),
        std::sync::atomic::Ordering::Release,
    );
    *state.health_cache.write().unwrap() = HealthSnapshot {
        staged: 7,
        staged_unpublished: 4,
        last_published: Some(43),
        cloud_configured: true,
        enrolled: true,
        absent_sources: vec![absent_source(false)],
        last_publish_unix: Some(NOW - 3 * 3600),
        computed_at: Some(std::time::Instant::now()),
        ..Default::default()
    };
    let (_, _, metrics) = state.health_report();
    assert_eq!(metrics["staged"], json!(7));
    assert_eq!(
        metrics["absentPortableSources"][0]["entryId"],
        json!("alpha/data")
    );
    assert_eq!(
        metrics["absentPortableSources"][0]["everCaptured"],
        json!(false)
    );
    assert_eq!(metrics["stagedUnpublished"], json!(4));
    assert_eq!(metrics["lastPublished"], json!(43));
    assert_eq!(metrics["cloudConfigured"], json!(true));
    assert_eq!(
        metrics["activeRunCode"],
        json!(RunKind::Publish.metric_code())
    );
    assert_eq!(metrics["activeRunKind"], json!("publish"));
    assert_eq!(
        metrics["captureBackpressureLimit"],
        json!(BACKPRESSURE_CAPTURE_LIMIT)
    );
    assert_eq!(
        metrics["captureFailureCeiling"],
        json!(CAPTURE_FAILURE_CEILING)
    );
}

fn storage_failure() -> PublishFailure {
    PublishFailure {
        code: "publish_storage_ceiling_exceeded".into(),
        at: NOW,
        used_bytes: Some(102_700_000_000),
        quota_bytes: Some(103_100_000_000),
    }
}

#[test]
fn storage_ceiling_pauses_a_held_reservation_instead_of_claiming_upload_progress() {
    let mut backup = backed_up(3 * 86400);
    backup.publish = uploading();
    backup.publish.claimed_batches = 0;
    backup.publish.uploaded_batches = 0;
    backup.last_publish_failure = Some(storage_failure());
    assert_eq!(
        summary(&backup),
        "Cloud backup paused: account storage limit reached (102.7 of 103.1 GB); 3 days behind."
    );
    let state = EngramState::default();
    *state.health_cache.write().unwrap() = backup;
    state.record_capture_failure_gate_evaluation(false);
    let (status, detail, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert!(!detail.contains("uploading"), "{detail}");
    assert_eq!(metrics["publishing"]["state"], "in_flight");
    assert_eq!(
        metrics["lastPublishFailure"],
        json!({
            "code": "publish_storage_ceiling_exceeded",
            "at": NOW,
            "usedBytes": 102_700_000_000u64,
            "quotaBytes": 103_100_000_000u64,
        })
    );
}

#[test]
fn refresh_preserves_failure_until_later_publish_progress() {
    let state = EngramState::default();
    let mut backup = backed_up(3600);
    backup.publish = uploading();
    backup.last_publish_failure = Some(storage_failure());
    *state.health_cache.write().unwrap() = backup.clone();
    install_health_refresh(&state.health_cache, backup.publish, backed_up(3600));
    assert!(state
        .health_cache
        .read()
        .unwrap()
        .last_publish_failure
        .is_some());
    state.record_publish_progress(cloud::PublishProgress::Reserved {
        generation: 45,
        expires_at_ms: NOW * 1000,
        total_batches: 235,
    });
    let refreshed = state.health_cache.read().unwrap();
    assert!(refreshed.last_publish_failure.is_none());
    assert_eq!(
        summary(&refreshed),
        "Backed up 1 hour ago; uploading generation 45 (0 of 235 batches)."
    );
}

#[test]
fn unknown_publish_failures_do_not_expose_internal_codes() {
    let mut backup = backed_up(3600);
    backup.publish = uploading();
    backup.last_publish_failure = Some(PublishFailure {
        code: "publish_new_internal_code".into(),
        at: NOW,
        used_bytes: None,
        quota_bytes: None,
    });
    assert_eq!(
        summary(&backup),
        "Cloud backup failing: the latest attempt did not complete."
    );
}
