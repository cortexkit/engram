use super::*;

const NOW: u64 = 2_000_000_000;

fn publish_failure_store() -> (
    crate::session::TestDirectory,
    cortexkit_store_types::StorageDescriptor,
    engram_store::EngramStore,
) {
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = format!(
        "health-publish-failure-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let dir = crate::session::TestDirectory(std::env::temp_dir().join(format!("engram-{id}")));
    std::fs::create_dir_all(&dir.0).unwrap();
    let descriptor = StorageDescriptor {
        module_id: id,
        storage_namespace: "engram".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.0.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    (dir, descriptor, store)
}

fn state_with_store(store: engram_store::EngramStore) -> EngramState {
    EngramState {
        store: Some(store),
        ..Default::default()
    }
}

fn unpublished_generation_with_reservation(store: &engram_store::EngramStore) -> u64 {
    let pub_id = [0x31; 16];
    let seq = store
        .record_generation_full(
            store.reserve_generation().unwrap(),
            pub_id,
            [0x32; 32],
            [0x33; 16],
            0,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            1,
            &[],
            None,
        )
        .unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    store
        .put_publication_reservation(&engram_store::PublicationReservationRow {
            pub_id,
            bytes: 1,
            expires_at: now_ms + 60_000,
        })
        .unwrap();
    store
        .put_publication_attempt(&engram_store::PublicationAttemptRow {
            generation_seq: seq,
            pub_id,
            attempt: 1,
        })
        .unwrap();
    seq
}

fn refused_publish() -> Result<Option<serde_json::Value>, (String, String)> {
    Err((
        "publish_storage_ceiling_exceeded".into(),
        "account quota reached".into(),
    ))
}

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

fn assert_plain_health_summary(summary: &Option<String>) -> &str {
    let text = summary
        .as_deref()
        .expect("every health report has a summary");
    assert!(
        text.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS,
        "summary exceeds subc's limit: {text}"
    );
    assert!(
        !text.chars().any(char::is_control),
        "summary contains a control or line break: {text:?}"
    );
    assert!(
        !text
            .chars()
            .any(|character| matches!(character, '{' | '}' | '[' | ']' | '`')),
        "summary contains wire-forbidden punctuation: {text}"
    );
    assert!(text.ends_with('.'), "summary is not a sentence: {text}");
    assert!(
        !text[..text.len() - 1].contains(". "),
        "summary contains more than one sentence: {text}"
    );
    text
}

fn recovering_after_restart() -> EngramState {
    let state = EngramState::default();
    let mut backup = backed_up(0);
    backup.last_publish_unix = Some(session_wall_now_ms() / 1000);
    backup.computed_at = Some(std::time::Instant::now());
    *state.health_cache.write().unwrap() = backup;
    state
        .session_progress_health
        .lock()
        .unwrap()
        .previous_lease_waits
        .insert([0x51; 16]);
    state
}

#[test]
fn repo_over_backup_limit_health_sentence_and_metrics() {
    let mut budget = repo_budget::RepoBudget::default();
    let checkout = std::env::current_dir().unwrap().join("broca");
    let id = repos::entry_id(&checkout, ".cortexkit/internal-docs");
    budget.skipped.insert(id, (73_253, true));
    let mut snap = backed_up(60);
    snap.over_limit.skips = budget.skips(&Default::default(), 65_484, |_| None);
    let sentence = "The folder .cortexkit/internal-docs in broca wasn't in the last backup, because there is more data here than one backup can hold";
    assert_eq!(summary(&snap), format!("{sentence}."));
    snap.over_limit.rest_was_saved = true;
    assert_eq!(
        summary(&snap),
        format!("{sentence}. Everything else was saved.")
    );
    // The live report uses the real clock; keep publication fresh so this
    // fixture isolates the repository omission rather than publish staleness.
    snap.last_publish_unix = Some(session_wall_now_ms() / 1000);
    snap.computed_at = Some(std::time::Instant::now());
    let state = EngramState::default();
    state.record_capture_failure_gate_evaluation(false);
    *state.health_cache.write().unwrap() = snap;
    let (health, detail, metrics, summary) = state.health_report_with_summary();
    assert_eq!(health, HealthStatus::Degraded);
    assert!(!detail.contains("repo_over_backup_limit"));
    assert_eq!(
        assert_plain_health_summary(&summary),
        REPO_LIMIT_HEALTH_SUMMARY
    );
    assert_eq!(
        summary.as_deref().unwrap(),
        "A project folder wasn't backed up, because there is more data here than one backup can hold; the rest of the backup is fine."
    );
    assert_eq!(metrics["repoBackupSkips"][0]["projectedObjects"], 73_253);
    assert_eq!(metrics["repoBackupSkips"][0]["limit"], 65_484);
    assert_eq!(metrics["repoBackupSkips"][0]["carried"], false);
}

#[test]
fn left_out_folders_files_and_projects_are_named_without_numbers() {
    let project = std::env::current_dir().unwrap().join("broca");
    let why = "wasn't in the last backup, because there is more data here than one backup can hold";
    let shown = |entries: &[String], rest_was_saved| {
        let mut budget = repo_budget::RepoBudget::default();
        for id in entries {
            budget.skipped.insert(id.clone(), (3_950, false));
        }
        let mut snap = backed_up(60);
        snap.over_limit.skips = budget.skips(&Default::default(), 65_536, |_| None);
        snap.over_limit.rest_was_saved = rest_was_saved;
        summary(&snap)
    };
    for (id, what) in [
        (
            repos::entry_id(&project, "docs/plans"),
            "The folder docs/plans in broca",
        ),
        (
            repos::file_entry_id(&project, "docs/plan.md"),
            "The file docs/plan.md in broca",
        ),
        (repos::entry_id(&project, "."), "The project broca"),
    ] {
        let id = [id];
        assert_eq!(
            shown(&id, true),
            format!("{what} {why}. Everything else was saved.")
        );
        assert_eq!(shown(&id, false), format!("{what} {why}."));
    }
    // However long the path is, the sentence says why the folder was left out.
    let deep = "a-folder-with-a-long-name/".repeat(9) + "docs";
    assert_eq!(
        shown(&[repos::entry_id(&project, &deep)], true),
        format!("The folder {deep} in broca {why}. Everything else was saved.")
    );
    let three = ["a", "b", "c"].map(|name| repos::entry_id(&project, name));
    assert_eq!(
        shown(&three, false),
        format!("The folder a in broca {why}, and 2 more.")
    );
}

#[test]
fn repo_root_unreadable_health_sentence_and_metrics() {
    let checkout = std::path::PathBuf::from("/example/Downloads");
    let id = repos::entry_id(&checkout, "");
    let reason = format!(
        "The project folder {} wasn't backed up because git rev-parse did not finish within 10 seconds",
        checkout.display()
    );
    let mut snap = backed_up(60);
    snap.repo_root_skips = vec![engram_store::GenerationCaptureSkip {
        entry_id: id.clone(),
        cause: engram_store::GenerationCaptureSkipCause::RepoRootUnreadable,
        reason: reason.clone(),
        repo_limit: None,
    }];
    assert_eq!(summary(&snap), format!("{reason}."));
    snap.last_publish_unix = Some(session_wall_now_ms() / 1000);
    snap.computed_at = Some(std::time::Instant::now());
    let state = EngramState::default();
    state.record_capture_failure_gate_evaluation(false);
    *state.health_cache.write().unwrap() = snap;
    let (health, detail, metrics, summary) = state.health_report_with_summary();
    assert_eq!(health, HealthStatus::Degraded);
    assert!(detail.contains(&reason));
    assert_eq!(
        assert_plain_health_summary(&summary),
        REPO_ROOT_UNREADABLE_HEALTH_SUMMARY
    );
    assert_eq!(metrics["repoBackupSkips"][0]["entryId"], json!(id));
    assert_eq!(
        metrics["repoBackupSkips"][0]["cause"],
        "repo_root_unreadable"
    );
    assert_eq!(metrics["repoBackupSkips"][0]["reason"], json!(reason));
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
        "The backup list of Context and Memory Manager was rejected."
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
fn degraded_capture_failure_has_a_plain_health_summary() {
    let state = EngramState::default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut backup = backed_up(0);
    backup.last_publish_unix = Some(now - 60);
    backup.computed_at = Some(std::time::Instant::now());
    backup.capture_failure_count = 3;
    backup.capture_outcome_code = Some("capture_failed".into());
    *state.health_cache.write().unwrap() = backup;
    state.record_capture_failure_gate_evaluation(true);

    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert_eq!(
        assert_plain_health_summary(&summary),
        "Capture halted after 3 consecutive capture failures."
    );
}

#[test]
fn a_copied_computer_is_named_as_the_reason_that_backups_stopped() {
    let state = EngramState::default();
    let mut backup = backed_up(0);
    backup.account_id = Some([7; 16]);
    backup.capture_failure_count = 3;
    backup.capture_outcome_code = Some("cloud_equivocation_detected".into());
    *state.health_cache.write().unwrap() = backup;
    state.record_capture_failure_gate_evaluation(true);
    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded);
    let whole = COPIED_COMPUTER_SENTENCE.trim_end_matches('.');
    assert!(detail.contains(whole), "{detail}");
    assert!(!detail.contains("Capture halted"), "{detail}");
    let summary = summary.unwrap();
    assert!(summary.starts_with(whole), "{summary}");
    // What the overview shows, already after the first refusal: no later backup
    // from here can work, either.
    for failures in [3, 1] {
        state.health_cache.write().unwrap().capture_failure_count = failures;
        state.record_capture_failure_gate_evaluation(failures == 3);
        assert_eq!(
            state.backup_health_problem_at([7; 16], true, NOW * 1000, None),
            Some(json!({
                "code": "cloud_equivocation_detected",
                "sentence": COPIED_COMPUTER_SENTENCE
            })),
            "after {failures}"
        );
    }

    // The same refusal can come from an upload, and it is kept in the history.
    for (code, publishing) in [
        ("cloud_equivocation_detected", false),
        ("publish_cloud_equivocation_detected", true),
    ] {
        assert_eq!(
            crate::health::backup_run_failure_sentence(code, 0, publishing),
            COPIED_COMPUTER_SENTENCE
        );
    }
}

#[test]
fn health_summary_formatting_is_bounded_and_never_cuts_a_word() {
    let shortened = health_summary_sentence(&"ordinary words ".repeat(30));
    assert!(shortened.ends_with(" words."), "{shortened}");
    assert_eq!(
        health_summary_sentence("First line.\nSecond {line} [id] `code`."),
        "First line; Second line id code."
    );
    assert_eq!(
        health_summary_sentence(&"x".repeat(250)),
        "Backup needs attention."
    );
    let multiple = render_health_summary(vec![
        "Capture halted after 3 consecutive capture failures.".into(),
        "Cloud backup is stale.".into(),
    ]);
    assert!(multiple.contains("and 1 other problem"), "{multiple}");
    let long_with_another = render_health_summary(vec![
        "ordinary words ".repeat(30),
        "Cloud backup is stale.".into(),
    ]);
    assert!(
        !long_with_another.contains("other problem"),
        "the count is included only when the whole sentence fits: {long_with_another}"
    );
    for summary in [shortened, multiple, long_with_another] {
        assert_plain_health_summary(&Some(summary));
    }
}

/// The scheduler caches its gate verdict and re-evaluates it only when a
/// capture is due. A manual backup that succeeds resets the streak in the
/// refreshed snapshot, and health must follow the snapshot rather than the
/// stale cached "halted" verdict.
#[test]
fn a_reset_streak_clears_a_cached_halt_from_health() {
    let state = EngramState::default();
    state.record_capture_failure_gate_evaluation(true);
    // health_report reads the real clock, so the publish time must be real too.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut backup = backed_up(0);
    backup.last_publish_unix = Some(now - 60);
    backup.capture_failure_count = 0;
    backup.capture_outcome_code = Some("ok".into());
    backup.computed_at = Some(std::time::Instant::now());
    *state.health_cache.write().unwrap() = backup;
    let (status, detail, _) = state.health_report();
    assert!(!detail.contains("Capture halted"), "{detail}");
    assert_eq!(status, HealthStatus::Ok, "{detail}");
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

#[tokio::test(start_paused = true)]
async fn normal_recovery_starting_up_reads_ok_and_keeps_phase_detail() {
    let state = recovering_after_restart();

    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(summary.as_deref(), Some(STARTING_UP_HEALTH_SUMMARY));
    assert_eq!(
        detail,
        "1 session waiting for the previous lease to expire."
    );
}

#[tokio::test(start_paused = true)]
async fn normal_recovery_starting_up_expires_after_ten_minutes() {
    let state = recovering_after_restart();
    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(summary.as_deref(), Some(STARTING_UP_HEALTH_SUMMARY));

    tokio::time::advance(STARTING_UP_HEALTH_WINDOW + std::time::Duration::from_secs(1)).await;

    let (status, later_detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded, "{later_detail}");
    assert_eq!(
        assert_plain_health_summary(&summary),
        "Session backup is waiting for the previous lease to expire."
    );
    assert_eq!(later_detail, detail);
}

#[tokio::test(start_paused = true)]
async fn scheduled_lease_recovery_retry_does_not_read_as_renewal_failure() {
    let state = recovering_after_restart();
    let id = [0x51; 16];
    tokio::time::advance(STARTING_UP_HEALTH_WINDOW + std::time::Duration::from_secs(1)).await;
    state
        .health_cache
        .write()
        .unwrap()
        .session_backup
        .blocked
        .insert(id, SessionBackupBlocker::RenewalOverdue);
    state.log_session_recovery_retry(id, "lease row changed before persist");

    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(detail, "1 session retrying lease recovery.");
    assert_eq!(assert_plain_health_summary(&summary), detail);
}

#[tokio::test(start_paused = true)]
async fn scheduled_lease_recovery_retry_degrades_after_ten_minutes_of_cas_misses() {
    use std::time::Duration;

    let state = recovering_after_restart();
    let id = [0x51; 16];
    state.log_session_recovery_retry(id, "lease row changed before persist");
    tokio::time::advance(Duration::from_secs(599)).await;
    state.log_session_recovery_retry(id, "lease row changed before persist");
    let (status, detail, _, _) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(detail, "1 session retrying lease recovery.");

    tokio::time::advance(Duration::from_secs(1)).await;
    let (status, detail, metrics, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert_eq!(metrics["sessionBackupBlocked"], true);
    assert_eq!(detail, "1 session with a lease renewal error.");
    assert_eq!(
        assert_plain_health_summary(&summary),
        "A session lease renewal failed."
    );
}

#[test]
fn normal_recovery_starting_up_with_upload_error_stays_degraded() {
    let state = recovering_after_restart();
    // The wait takes detail precedence for this session, but its upload error
    // must still prevent the recovery-only starting-up state.
    state
        .session_progress_health
        .lock()
        .unwrap()
        .upload_errors
        .insert([0x51; 16], None);

    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert_eq!(
        assert_plain_health_summary(&summary),
        SESSION_UPLOAD_HEALTH_SUMMARY
    );
}

#[test]
fn normal_recovery_starting_up_with_publish_failure_stays_degraded() {
    let state = recovering_after_restart();
    state.health_cache.write().unwrap().last_publish_failure = Some(storage_failure());

    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert!(
        assert_plain_health_summary(&summary).contains("the storage limit is full"),
        "{summary:?}"
    );
    assert!(
        detail.contains("waiting for the previous lease to expire"),
        "{detail}"
    );
    assert!(detail.contains("the storage limit is full"), "{detail}");
}

#[test]
fn steady_state_has_no_starting_up_summary() {
    let state = recovering_after_restart();
    state
        .session_progress_health
        .lock()
        .unwrap()
        .previous_lease_waits
        .clear();

    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(summary.as_deref(), Some(detail.as_str()));
    assert_plain_health_summary(&summary);
    assert_eq!(detail, "Backed up less than a minute ago.");
}

#[test]
fn session_backup_wait_degrades_health_with_a_plain_sentence() {
    let state = EngramState::default();
    let mut backup = backed_up(0);
    backup.last_publish_unix = Some(session_wall_now_ms() / 1000);
    backup.computed_at = Some(std::time::Instant::now());
    backup.session_backup.lease_read_failed = true;
    *state.health_cache.write().unwrap() = backup;
    let (status, detail, _) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(detail, "Session lease status could not be read.");
    state
        .health_cache
        .write()
        .unwrap()
        .session_backup
        .lease_read_failed = false;
    assert_eq!(state.health_report().0, HealthStatus::Ok);

    state.log_session_renewal_skip([1; 16], "temporary claim failure");
    let logged = state.session_progress_health.lock().unwrap().skip_logged_at[&[1; 16]];
    state.log_session_renewal_skip([1; 16], "claim refresh remains stopped");
    let progress = state.session_progress_health.lock().unwrap();
    assert_eq!(progress.skip_logged_at[&[1; 16]], logged);
    drop(progress);
    let (status, detail, _) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(detail, "1 session with a lease renewal error.");
}

#[test]
fn session_upload_detail_names_untracked_takeover_recovery() {
    use crate::state::SessionPhase;
    use engram_store::{LeasePubOk, LeaseRow, LeaseState};

    let (path, state) = crate::test_support::ceremony_test_state();
    let _dir = crate::session::TestDirectory(path);
    let store = state.store.as_ref().unwrap();
    let uploading = state.track_session_phase([1; 16], SessionPhase::Uploading);
    state.refresh_health_cache();
    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(summary.as_deref(), Some(detail.as_str()));
    assert_plain_health_summary(&summary);
    assert_eq!(detail, "1 session uploading.");

    for session in [[2; 16], [3; 16]] {
        store
            .put_lease_state(&LeaseRow {
                session_ref: session,
                state: LeaseState::TakeoverVerify,
                classification_term: Some(1),
                classification_token_hash: None,
                classification_cloud_durable: None,
                last_token_hash: None,
                acquire_id: None,
                ack_through_seq: 0,
                pub_ok: LeasePubOk::Ok,
                renewal_deadline_unix_ms: None,
            })
            .unwrap();
        store.append_session_wal(session, b"pending bytes").unwrap();
    }
    state.refresh_health_cache();
    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(summary.as_deref(), Some(STARTING_UP_HEALTH_SUMMARY));
    assert_eq!(
        detail,
        "1 session uploading. 2 sessions finishing recovery."
    );

    let verifying = state.track_session_phase([2; 16], SessionPhase::Verifying);
    let (status, detail, _, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert_eq!(summary.as_deref(), Some(STARTING_UP_HEALTH_SUMMARY));
    assert_eq!(
        detail,
        "1 session verifying history. 1 session uploading. 1 session finishing recovery."
    );
    drop((uploading, verifying));
}

#[test]
fn session_upload_detail_names_untracked_progress_errors() {
    use crate::state::SessionPhase;

    let state = EngramState::default();
    state.refresh_health_cache();
    let _uploading = state.track_session_phase([1; 16], SessionPhase::Uploading);
    state.log_session_renewal_skip([2; 16], "temporary claim failure");
    state
        .session_progress_health
        .lock()
        .unwrap()
        .upload_errors
        .insert([3; 16], None);

    let (status, detail, metrics, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert_eq!(metrics["sessionBackupBlocked"], true);
    assert!(
        assert_plain_health_summary(&summary).contains("upload failed"),
        "{summary:?}"
    );
    assert_eq!(
        detail,
        "1 session uploading. 1 session with a lease renewal error. 1 session with an upload error."
    );

    let _retrying_upload = state.track_session_phase([3; 16], SessionPhase::Uploading);
    assert_eq!(
        state.health_report().1,
        detail,
        "an active retry hasn't cleared the upload error"
    );
}

#[test]
fn a_parked_session_says_that_its_new_messages_are_not_saved() {
    use engram_store::{LeasePubOk, LeaseRow, LeaseState};

    let (path, state) = crate::test_support::ceremony_test_state();
    let _dir = crate::session::TestDirectory(path);
    let park = |session| {
        state
            .store
            .as_ref()
            .unwrap()
            .put_lease_state(&LeaseRow {
                session_ref: session,
                state: LeaseState::Parked,
                classification_term: Some(1),
                classification_token_hash: None,
                classification_cloud_durable: None,
                last_token_hash: None,
                acquire_id: None,
                ack_through_seq: 0,
                pub_ok: LeasePubOk::Ok,
                renewal_deadline_unix_ms: None,
            })
            .unwrap();
        state.log_session_renewal_skip(session, "verification failed");
        state.session_lane_for(session).note_parked([1; 32]);
        state.refresh_health_cache();
        let (status, detail, _, summary) = state.health_report_with_summary();
        assert_eq!(status, HealthStatus::Degraded, "{detail}");
        (detail, assert_plain_health_summary(&summary).to_owned())
    };
    let (detail, summary) = park([1; 16]);
    assert_eq!(detail, "1 session with a failed history check; new messages there aren't saved for moves and backup.");
    assert_eq!(
        summary,
        "New messages in 1 conversation aren't saved for moves and backup."
    );
    assert_eq!(
        park([2; 16]).1,
        "New messages in 2 conversations aren't saved for moves and backup."
    );
}

#[test]
fn session_health_compacts_overflowing_phases_without_hiding_any() {
    use SessionBackupPhase::*;

    let mut backup = backed_up(0);
    backup.session_phases = std::collections::BTreeMap::from([
        (WaitingForPreviousLease, 1),
        (VerifyingHistory, 2),
        (Uploading, 3),
        (FinishingRecovery, 4),
        (RenewalOverdue, 5),
        (RenewalError, 6),
        (UploadError, 7),
        (Parked, 8),
    ]);
    let detail = summary(&backup);
    assert_eq!(detail, "Sessions: 1 lease wait; 2 verifying history; 3 uploading; 4 recovering; 5 renewal overdue; 6 renewal error; 7 upload error; 8 failed check.");
    assert!(detail.chars().count() <= 160);
}

#[test]
fn session_backup_health_ignores_foreign_holders_but_not_local_backlog() {
    use engram_store::{LeaseLossCause, LeasePubOk, LeaseRow, LeaseState};
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.process_started_at =
        tokio::time::Instant::now() - STARTING_UP_HEALTH_WINDOW - std::time::Duration::from_secs(1);
    let store = state.store.as_ref().unwrap();
    let add_backlog = |session| {
        store
            .put_lease_state(&LeaseRow {
                session_ref: session,
                state: LeaseState::LocalOnly,
                classification_term: Some(1),
                classification_token_hash: None,
                classification_cloud_durable: None,
                last_token_hash: None,
                acquire_id: None,
                ack_through_seq: 0,
                pub_ok: LeasePubOk::Ok,
                renewal_deadline_unix_ms: None,
            })
            .unwrap();
        store
            .put_lease_loss_cause(session, Some(LeaseLossCause::Expired))
            .unwrap();
        store
            .append_session_wal(session, b"pending local bytes")
            .unwrap();
    };
    let refresh = || {
        let mut backup = backed_up(0);
        backup.last_publish_unix = Some(session_wall_now_ms() / 1000);
        backup.computed_at = Some(std::time::Instant::now());
        backup.session_backup = state.session_backup_status();
        *state.health_cache.write().unwrap() = backup;
        state.health_report()
    };
    let moved = [0x51; 16];
    add_backlog(moved);
    assert_eq!(refresh().0, HealthStatus::Degraded);

    state.log_session_recovery_failure(moved, "container bound to another device");
    state.note_session_held_elsewhere(moved);
    let (status, detail, _) = refresh();
    assert_eq!(status, HealthStatus::Ok, "{detail}");
    assert!(!detail.contains("finishing recovery"), "{detail}");

    // A durable loss classification must have the same effect after restart.
    store
        .put_lease_loss_cause(moved, Some(LeaseLossCause::ForeignHolder))
        .unwrap();
    state
        .session_progress_health
        .lock()
        .unwrap()
        .held_elsewhere
        .clear();
    assert_eq!(refresh().0, HealthStatus::Ok);

    add_backlog([0x52; 16]);
    let (status, detail, _) = refresh();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert_eq!(detail, "1 session finishing recovery.");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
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
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = crate::test_support::ceremony_test_state();
    let _home = crate::session::TestDirectory(path);
    crate::test_support::enroll_local_only(&state);
    crate::test_support::mark_cloud_enrollment(&state);
    state.settings.test_cloud_url("https://worker.example");
    state.active_run.store(
        RunKind::Publish.metric_code(),
        std::sync::atomic::Ordering::Release,
    );
    *state.health_cache.write().unwrap() = HealthSnapshot {
        staged: 7,
        staged_unpublished: 4,
        last_published: Some(43),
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
        generation_seq: 45,
        code: "publish_storage_ceiling_exceeded".into(),
        at: NOW,
        used_bytes: Some(121_200_990_911),
        quota_bytes: Some(128_849_018_880),
        ready_at_ms: None,
    }
}

#[test]
fn storage_ceiling_pauses_a_held_reservation_instead_of_claiming_upload_progress() {
    let mut backup = backed_up(3 * 86400);
    backup.publish = uploading();
    backup.publish.claimed_batches = 0;
    backup.publish.uploaded_batches = 0;
    backup.last_publish_failure = Some(storage_failure());
    let detail_with_lag = summary(&backup);
    let state = EngramState::default();
    *state.health_cache.write().unwrap() = backup;
    state.record_capture_failure_gate_evaluation(false);
    let (status, detail, metrics, summary) = state.health_report_with_summary();
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert_eq!(
        assert_plain_health_summary(&summary),
        "Cloud backup is waiting: the storage limit is full (121.2 of 128.8 GB used)."
    );
    assert_eq!(
        detail_with_lag,
        "Cloud backup is waiting: the storage limit is full (121.2 of 128.8 GB used); 3 days behind."
    );
    assert!(!detail.contains("uploading"), "{detail}");
    assert_eq!(metrics["publishing"]["state"], "in_flight");
    assert_eq!(
        metrics["lastPublishFailure"],
        json!({
            "code": "publish_storage_ceiling_exceeded",
            "at": NOW,
            "usedBytes": 121_200_990_911u64,
            "quotaBytes": 128_849_018_880u64,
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
    let mut refreshed = backed_up(3600);
    refreshed.last_publish_failure = backup.last_publish_failure.clone();
    install_health_refresh(
        &state.health_cache,
        backup.publish,
        backup.last_publish_failure.clone(),
        refreshed,
    );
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
fn persisted_publish_failure_survives_restart_and_suppresses_uploading() {
    let (_dir, descriptor, store) = publish_failure_store();
    let generation = unpublished_generation_with_reservation(&store);
    let before_restart = state_with_store(store);
    before_restart.record_publish_outcome(
        generation,
        &refused_publish(),
        Some((102_700_000_000, 103_100_000_000)),
    );
    drop(before_restart);

    let reopened = engram_store::EngramStore::open(&descriptor).unwrap();
    let after_restart = state_with_store(reopened);
    after_restart.refresh_health_cache();

    let (status, detail, metrics) = after_restart.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(
        detail,
        "Cloud backup is waiting: the storage limit is full (102.7 of 103.1 GB used)."
    );
    assert!(!detail.contains("uploading"));
    assert_eq!(metrics["publishing"]["state"], "in_flight");
    assert_eq!(
        metrics["lastPublishFailure"]["code"],
        "publish_storage_ceiling_exceeded"
    );
    assert!(metrics["lastPublishFailure"]["at"].as_u64().is_some());
    assert_eq!(
        metrics["lastPublishFailure"]["usedBytes"],
        json!(102_700_000_000u64)
    );
    assert_eq!(
        metrics["lastPublishFailure"]["quotaBytes"],
        json!(103_100_000_000u64)
    );
}

#[test]
fn successful_publish_clears_failure_across_restart() {
    let (_dir, descriptor, store) = publish_failure_store();
    let generation = unpublished_generation_with_reservation(&store);
    let state = state_with_store(store);
    state.record_publish_outcome(generation, &refused_publish(), Some((456, 789)));
    state
        .store
        .as_ref()
        .unwrap()
        .complete_publication(generation, 1, 1, 2, [0x44; 16])
        .unwrap();
    state.record_publish_outcome(generation, &Ok(Some(json!({}))), None);
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .last_publish_failure()
            .unwrap(),
        None
    );
    drop(state);

    let reopened = engram_store::EngramStore::open(&descriptor).unwrap();
    assert_eq!(reopened.last_publish_failure().unwrap(), None);
    let restarted = state_with_store(reopened);
    restarted.refresh_health_cache();
    assert!(restarted
        .health_cache
        .read()
        .unwrap()
        .last_publish_failure
        .is_none());
}

#[test]
fn publish_progress_events_clear_failure_durably_for_the_current_generation() {
    let (_dir, descriptor, store) = publish_failure_store();
    let generation = unpublished_generation_with_reservation(&store);
    let state = state_with_store(store);

    state.record_publish_outcome(generation, &refused_publish(), None);
    state.record_publish_progress(cloud::PublishProgress::Reserved {
        generation,
        expires_at_ms: NOW * 1000,
        total_batches: 3,
    });
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .last_publish_failure()
            .unwrap(),
        None
    );

    state.record_publish_outcome(generation, &refused_publish(), None);
    state.record_publish_progress(cloud::PublishProgress::Claimed {
        generation: generation + 1,
        claimed: 1,
    });
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .last_publish_failure()
        .unwrap()
        .is_some());
    state.record_publish_progress(cloud::PublishProgress::Claimed {
        generation,
        claimed: 1,
    });
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .last_publish_failure()
            .unwrap(),
        None
    );

    state.record_publish_outcome(generation, &refused_publish(), None);
    state.record_publish_progress(cloud::PublishProgress::Uploaded {
        generation,
        uploaded: 1,
    });
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .last_publish_failure()
            .unwrap(),
        None
    );
    drop(state);

    let reopened = engram_store::EngramStore::open(&descriptor).unwrap();
    assert_eq!(reopened.last_publish_failure().unwrap(), None);
}

#[test]
fn startup_discards_failure_for_a_published_generation() {
    let (_dir, descriptor, store) = publish_failure_store();
    let generation = unpublished_generation_with_reservation(&store);
    let state = state_with_store(store);
    state.record_publish_outcome(generation, &refused_publish(), None);
    state
        .store
        .as_ref()
        .unwrap()
        .complete_publication(generation, 1, 1, 2, [0x44; 16])
        .unwrap();
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .last_publish_failure()
        .unwrap()
        .is_some());
    drop(state);

    let reopened = engram_store::EngramStore::open(&descriptor).unwrap();
    let restarted = state_with_store(reopened);
    restarted.refresh_health_cache();
    assert!(restarted
        .health_cache
        .read()
        .unwrap()
        .last_publish_failure
        .is_none());
    assert_eq!(
        restarted
            .store
            .as_ref()
            .unwrap()
            .last_publish_failure()
            .unwrap(),
        None
    );
}

#[test]
fn unknown_publish_failures_do_not_expose_internal_codes() {
    let mut backup = backed_up(3600);
    backup.publish = uploading();
    backup.last_publish_failure = Some(PublishFailure {
        generation_seq: 45,
        code: "publish_new_internal_code".into(),
        at: NOW,
        used_bytes: None,
        quota_bytes: None,
        ready_at_ms: None,
    });
    assert_eq!(
        summary(&backup),
        "Cloud backup failing: the latest attempt did not complete."
    );
}

#[test]
fn the_time_until_something_happens_is_never_too_short() {
    const MINUTE: u64 = 60_000;
    const HOUR: u64 = 60 * MINUTE;
    for (left_ms, shown) in [
        (0, "1 minute"),
        (MINUTE, "1 minute"),
        (MINUTE + 1, "2 minutes"),
        (59 * MINUTE + 1, "1 hour"),
        (3 * HOUR, "3 hours"),
        (3 * HOUR + 1, "4 hours"),
        (23 * HOUR + 1, "1 day"),
        (24 * HOUR + 1, "2 days"),
        (47 * HOUR, "2 days"),
    ] {
        assert_eq!(crate::health::time_left_short(left_ms), shown, "{left_ms}");
    }
}

#[test]
fn draining_backup_wipe_names_when_backups_resume() {
    let mut backup = backed_up(3600);
    backup.last_publish_failure = Some(PublishFailure {
        generation_seq: 45,
        code: engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE.into(),
        at: NOW,
        used_bytes: None,
        quota_bytes: None,
        ready_at_ms: Some((NOW + 3 * 3600) * 1000),
    });
    assert_eq!(
        summary(&backup),
        "Cloud backup paused: a backup wipe is finishing; backups resume in 3 hours."
    );
    assert_eq!(
        crate::cloud::backup_wipe_ready_at_ms(
            r#"conflict: {"code":"backup_wipe_draining","ready_at_ms":1700000000123}"#
        ),
        Some(1_700_000_000_123)
    );
    assert_eq!(
        crate::cloud::classify_publish_refusal(
            409,
            r#"{"code":"backup_wipe_draining","ready_at_ms":5}"#.into()
        )
        .kind,
        crate::cloud::PublishRefusalKind::BackupWipeDraining
    );
    assert_eq!(
        capture_outcome_class(engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE),
        "transient"
    );
}

/// A publish that waits for an unfinished backup wipe, locally recorded or
/// reported by the cloud, is a waiting state with its own sentence and no
/// capture strike, not an unclassified publish refusal.
#[test]
fn pending_backup_wipe_is_a_waiting_state() {
    let mut backup = backed_up(3600);
    backup.last_publish_failure = Some(PublishFailure {
        generation_seq: 45,
        code: engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE.into(),
        at: NOW,
        used_bytes: None,
        quota_bytes: None,
        ready_at_ms: None,
    });
    assert_eq!(
        summary(&backup),
        "Cloud backup paused: a backup wipe didn't finish. Start the wipe again to complete it."
    );
    for code in ["backup_wipe_required", "backup_wipe_in_progress"] {
        let refusal =
            crate::cloud::classify_publish_refusal(409, format!(r#"{{"code":"{code}"}}"#));
        assert_eq!(
            refusal.kind,
            crate::cloud::PublishRefusalKind::BackupWipePending,
            "{code}"
        );
        assert_eq!(refusal.code, "backup_wipe_pending", "{code}");
    }
    assert_eq!(
        capture_outcome_class(engram_store::BACKUP_WIPE_PENDING_PUBLISH_CODE),
        "transient"
    );
}

/// Nothing retries while backups are paused, so no sentence may promise it.
#[test]
fn no_failed_upload_claims_to_be_retried_during_a_pause() {
    for code in [
        "stale_dedup_plan",
        "stale_publication_base",
        "publish_staging_incompatible",
        "keys_out_of_date",
        engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE,
        "publish_reservation_expired",
        "publish_reservation_refresh_failed",
    ] {
        let usual = crate::health::backup_run_failure_sentence(code, NOW, true);
        assert!(usual.contains("retrying"), "{code}: {usual}");
        let paused = crate::health::paused_failure_sentence(code).unwrap();
        assert!(!paused.contains("retrying"), "{code}: {paused}");
    }
}

#[test]
fn a_failed_session_upload_names_the_proxy_that_was_the_reason() {
    use crate::https::LocalFault;

    let state = EngramState::default();
    state.refresh_health_cache();
    let failed = |id, fault| {
        state
            .session_progress_health
            .lock()
            .unwrap()
            .upload_errors
            .insert([id; 16], fault)
    };
    let shown = || {
        let (status, _, _, summary) = state.health_report_with_summary();
        assert_eq!(status, HealthStatus::Degraded);
        assert_plain_health_summary(&summary).to_owned()
    };
    failed(1, None);
    assert_eq!(shown(), SESSION_UPLOAD_HEALTH_SUMMARY);
    failed(2, Some(LocalFault::SignIn));
    assert_eq!(shown(), LocalFault::SignIn.message());
    // Another computer has that conversation now, so its failure doesn't count.
    state
        .session_progress_health
        .lock()
        .unwrap()
        .held_elsewhere
        .insert([2; 16]);
    assert_eq!(shown(), SESSION_UPLOAD_HEALTH_SUMMARY);
}

#[test]
fn a_session_upload_behind_a_proxy_ends_in_its_sentence() {
    use crate::https::test_proxy::{refusing_proxy, run_child, server};
    let (server, proxy) = (server(), refusing_proxy("403 Forbidden"));
    run_child(
        "health_detail_tests::uploads_a_session_behind_a_proxy",
        server.address,
        &[("HTTPS_PROXY", &proxy.proxy_url("http")), ("HOME", "/tmp")],
    );
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn uploads_a_session_behind_a_proxy() {
    use crate::https::{test_proxy::server_url, LocalFault};
    use engram_store::{LeasePubOk, LeaseRow, LeaseState};

    let (path, state) = crate::test_support::ceremony_test_state();
    let _dir = crate::session::TestDirectory(path);
    crate::test_support::enroll_local_only(&state);
    crate::test_support::mark_cloud_enrollment(&state);
    state.settings.test_cloud_url(&server_url());
    let ks = state.enrollment().unwrap();
    let session = [7; 16];
    let store = state.store.as_ref().unwrap();
    store
        .put_lease_state(&LeaseRow {
            session_ref: session,
            state: LeaseState::Active,
            classification_term: Some(1),
            classification_token_hash: None,
            classification_cloud_durable: None,
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 0,
            pub_ok: LeasePubOk::Ok,
            renewal_deadline_unix_ms: None,
        })
        .unwrap();
    store.append_session_wal(session, b"pending bytes").unwrap();
    let target = state
        .cloud_target_for_publish(&serde_json::json!({}))
        .unwrap()
        .unwrap();
    // The sign-in fails as well. The target keeps what it signs in with, so its
    // next request tries again, like one whose sign-in ran out.
    assert!(target.ensure_worker_token(&ks).is_err());
    let refused = state
        .drive_session_writer(&target, &ks, session, false)
        .err()
        .expect("the proxy keeps the upload from the cloud");
    state.refresh_health_cache();
    // The other problem is that this computer has no backup yet.
    let (_, _, _, summary) = state.health_report_with_summary();
    let proxy = LocalFault::Refused.message().trim_end_matches('.');
    assert_eq!(
        summary,
        Some(format!("{proxy}; and 1 other problem.")),
        "{refused:?}"
    );
}
