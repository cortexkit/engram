use super::usage::{forecast, Forecast};
use super::*;
use crate::health::{HealthSnapshot, PublishFailure};
use crate::https::LocalFault;
use crate::management::{dispatch_management_op, BACKUP_OVERVIEW_OP, BACKUP_USAGE_OP};
use crate::test_support::{
    ceremony_test_state, kdf, publish_staleness_fixture, upload_retry_fixture,
};
use crate::{RunGuard, RunKind};
use engram_store::{BackupPause, BackupUsageSample};

const DAY: u64 = 86_400_000;
const HOUR: u64 = 3_600_000;
const NOW: u64 = 2_208_988_800_000;

fn sample(days: u64, used_bytes: u64) -> BackupUsageSample {
    BackupUsageSample {
        read_at_ms: NOW + days * DAY + HOUR,
        used_bytes,
    }
}

fn estimate(rows: &[BackupUsageSample], limit: u64) -> Option<Forecast> {
    let last = rows.last().unwrap();
    let reading = UsageReading::from_state(
        &json!({"used_bytes": last.used_bytes, "quota_bytes": limit}),
        last.read_at_ms,
    )
    .unwrap();
    forecast(rows, reading)
}

#[test]
fn usage_forecast_uses_utc_day_span_and_rounds_up_the_full_date() {
    let rows = [sample(0, 100), sample(1, 160), sample(4, 160)];
    assert_eq!(
        estimate(&rows, 1000),
        Some(Forecast {
            bytes_per_day: 15,
            full_by: Some(NOW + 60 * DAY + HOUR),
        })
    );
    assert_eq!(
        estimate(&rows, 1001).unwrap().full_by,
        Some(NOW + 61 * DAY + HOUR)
    );
}

#[test]
fn usage_forecast_handles_one_sample_flat_full_and_falling_use() {
    assert_eq!(estimate(&[sample(0, 100)], 1_000), None);
    assert_eq!(
        estimate(&[sample(0, 100), sample(1, 100)], 1_000),
        Some(Forecast {
            bytes_per_day: 0,
            full_by: None
        })
    );
    assert_eq!(
        estimate(&[sample(0, 100), sample(1, 100)], 100),
        Some(Forecast {
            bytes_per_day: 0,
            full_by: Some(NOW + DAY + HOUR)
        })
    );
    assert_eq!(
        estimate(&[sample(0, 100), sample(6, 105), sample(8, 100)], 1_000),
        Some(Forecast {
            bytes_per_day: -3,
            full_by: None
        })
    );
}

#[test]
fn usage_matches_the_real_worker_and_overview_reuses_the_read() {
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf = kdf();
    let Some((worker, path, state, params)) = upload_retry_fixture([0x92; 16]) else {
        return;
    };
    let captured = state.backup_run_management(&params).unwrap();
    assert_eq!(captured["published"], true);
    let ks = state.enrollment().unwrap();
    let raw = crate::cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    raw.ensure_worker_token(&ks).unwrap();
    let expected = raw.get_state(&ks.account_id).unwrap();
    assert!(expected["used_bytes"].as_u64().unwrap() > 0);

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let params = json!({"workerUrl": proxy.url()});
    let usage = || dispatch_management_op(&state, BACKUP_USAGE_OP, &params).unwrap();
    let first = with_test_clock(NOW, usage);
    assert_eq!(first["usedBytes"], expected["used_bytes"]);
    assert_eq!(first["limitBytes"], expected["quota_bytes"]);
    let registers = &expected["v3"]["registers"];
    for (reply, register) in [
        ("liveBytes", "live_bytes"),
        ("deletingBytes", "deleting_bytes"),
        ("claimedBytes", "pending_claim_bytes"),
        ("abandonedKeptBytes", "abandoned_kept_bytes"),
        ("recoveryCopyBytes", "wrapper_bytes"),
    ] {
        assert_eq!(
            first[reply].as_u64().unwrap(),
            registers[register]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        );
    }
    assert_eq!(first["forecastUnavailable"], "too_few_samples");
    assert!(first.get("forecast").is_none());
    let requests = proxy.take_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "POST");
    assert!(requests[0].path.ends_with("/auth"));
    assert_eq!(requests[1].method, "GET");
    assert!(requests[1].path.ends_with("/state"));

    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store
            .backup_usage_samples(ks.account_id, NOW)
            .unwrap()
            .last()
            .unwrap()
            .read_at_ms,
        NOW
    );
    store
        .with_backup_app_write(ks.account_id, |write| {
            write.record_usage_sample(BackupUsageSample {
                read_at_ms: NOW - DAY,
                used_bytes: 0,
            })
        })
        .unwrap();
    let later = with_test_clock(NOW + HOUR, usage);
    assert!(later["forecast"]["fullBy"].is_u64(), "{later}");
    proxy.take_requests();
    let overview = with_test_clock(NOW + HOUR + 60_000, || {
        dispatch_management_op(&state, BACKUP_OVERVIEW_OP, &params).unwrap()
    });
    assert_eq!(overview["usedBytes"], later["usedBytes"]);
    assert_eq!(overview["limitBytes"], later["limitBytes"]);
    assert_eq!(overview["fullBy"], later["forecast"]["fullBy"]);
    assert!(
        proxy.take_requests().is_empty(),
        "a fresh overview must not mint or read the Worker"
    );

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn overview_fixture(last_backup_at: Option<u64>) -> (std::path::PathBuf, EngramState, [u8; 16]) {
    let (path, state) = publish_staleness_fixture(last_backup_at.map(|_| 0), 0);
    let account = state.enrollment().unwrap().account_id;
    if let Some(at) = last_backup_at {
        rusqlite::Connection::open(path.join("store.db")).unwrap().execute(
            "UPDATE generations SET published_at = ?1, created_at = ?1, capture_skips_json = NULL",
            [i64::try_from(at / 1000).unwrap()],
        ).unwrap();
    }
    *state.health_cache.write().unwrap() = HealthSnapshot {
        account_id: Some(account),
        enrolled: true,
        last_publish_unix: last_backup_at.map(|at| at / 1000),
        computed_at: Some(std::time::Instant::now()),
        ..Default::default()
    };
    state.usage_observer().unwrap().scoped().unwrap().observe(
        account,
        UsageReading::from_state(&json!({"used_bytes": 100, "quota_bytes": 1000}), NOW).unwrap(),
    );
    (path, state, account)
}

#[test]
fn a_slow_cloud_does_not_hold_up_the_overview_and_its_answer_reaches_the_watches() {
    use crate::test_support::{mock_read_request, mock_respond};
    use std::time::{Duration, Instant};
    let _kdf = kdf();
    let (path, state, _) = overview_fixture(Some(NOW - HOUR));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let params = json!({
        "workerUrl": format!("http://{}", listener.local_addr().unwrap()),
    });
    let (answer, may_answer) = std::sync::mpsc::channel::<()>();
    // The middle part of the token says when it expires.
    let replies = [
        json!({"token": "head.eyJleHAiOjk5OTk5OTk5OTl9.signature"}),
        json!({"used_bytes": 300, "quota_bytes": 1000}),
    ];
    let cloud = std::thread::spawn(move || {
        let mut paths = Vec::new();
        for reply in replies {
            let (mut stream, _) = listener.accept().unwrap();
            paths.push(mock_read_request(&mut stream).1);
            if paths.len() == 1 {
                may_answer.recv().unwrap();
            }
            mock_respond(
                &mut stream,
                "application/json",
                reply.to_string().as_bytes(),
            );
        }
        paths
    });
    let look = || {
        let wait = Some(Duration::from_millis(50));
        with_test_clock(NOW + HOUR, || state.overview(&params, wait, None))
            .unwrap()
            .1
            .value
    };

    let watch = state.backup_activity.subscribe();
    for _ in 0..3 {
        let shown = look();
        assert_eq!(shown["state"], "up_to_date");
        assert_eq!(shown["usedBytes"], 100, "what was known before");
    }
    assert!(!watch.has_changed().unwrap());
    answer.send(()).unwrap();
    let paths = cloud.join().unwrap();
    // A second read would have signed in before the first one asked for the usage.
    assert!(paths[0].ends_with("/auth"), "{paths:?}");
    assert!(paths[1].ends_with("/state"), "{paths:?}");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !watch.has_changed().unwrap() {
        assert!(Instant::now() < deadline, "the watches heard nothing");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(look()["usedBytes"], 300);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_new_usage_reading_counts_after_the_clock_was_put_back() {
    let _kdf = kdf();
    // The reading of this fixture was made at `NOW`.
    let (path, state, account) = overview_fixture(None);
    let observer = state.usage_observer().unwrap().scoped().unwrap();
    let observe = |now, read_at_ms, used_bytes: u64| {
        let state_reply = json!({"used_bytes": used_bytes, "quota_bytes": 1000});
        let reading = UsageReading::from_state(&state_reply, read_at_ms).unwrap();
        with_test_clock(now, || observer.observe(account, reading));
        let cached = state.backup_usage_cache.latest(account).unwrap();
        cached.used_bytes
    };
    // An answer that arrives late doesn't replace a newer one.
    assert_eq!(observe(NOW + HOUR, NOW - HOUR, 200), 100);
    // It is a day before `NOW` again, so the fixture's reading can't be newer.
    // The watch of an open page asks for a new one, and only once.
    let asks = |now| state.backup_usage_cache.begin_watch_refresh(account, now);
    assert!(!asks(NOW));
    assert!(asks(NOW - DAY));
    assert!(!asks(NOW - DAY));
    assert_eq!(observe(NOW - DAY, NOW - DAY, 300), 300);
    // The clock is put back again: now the watch's last question is from the
    // future, too.
    assert!(asks(NOW - 2 * DAY));
    drop(observer);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn read_overview(state: &EngramState) -> Value {
    with_test_clock(NOW, || {
        dispatch_management_op(
            state,
            BACKUP_OVERVIEW_OP,
            &json!({"workerUrl": "http://unused"}),
        )
    })
    .unwrap()
}

fn credit_date() -> u64 {
    use chrono::TimeZone;
    chrono::Local
        .with_ymd_and_hms(2040, 1, 15, 12, 0, 0)
        .unwrap()
        .timestamp_millis() as u64
}

#[test]
fn credit_pause_health_stays_ok_and_one_retry_serves_both_upload_lanes() {
    let _kdf = kdf();
    let (path, state, account) = overview_fixture(Some(NOW - 60 * DAY));
    state.settings.test_cloud_url("http://unused");
    crate::test_support::mark_cloud_enrollment(&state);
    let at = credit_date();
    let wire = json!({"code":"credit_exhausted","detail":{"sinceMs":at-DAY,"deleteAfterMs":at}})
        .to_string();
    let detail = credit::Exhausted::parse(402, &wire).unwrap();
    let retry = &state.backup_usage_cache.credit;
    let start = crate::session_wait_now_ms();
    retry.refused(account, start, detail);
    state.health_cache.write().unwrap().capture_halted = true;

    let expected = "Cloud backup is paused: add credit to your CortexKit account. Your backups are deleted on 2040-01-15 unless credit is added.";
    let (health, sentence, metrics) = state.health_report();
    assert_eq!(health, crate::HealthStatus::Ok, "{sentence}");
    assert!(metrics.get("backupProblem").is_none());
    assert_eq!(sentence, expected);
    let overview = read_overview(&state);
    assert_eq!(overview["state"], "out_of_credit");
    assert_eq!(overview["sentence"], expected);
    assert_eq!(overview["credit"]["deleteAfterMs"], at);
    assert!(overview.get("nextBackupAt").is_none());

    assert!(retry.waiting(account, start + 59_000));
    assert_eq!(retry.admit(account, start + 59_000), Err(detail));
    assert_eq!(retry.admit(account, start + 60_000), Ok(()));
    assert_eq!(retry.admit(account, start + 60_000), Err(detail));
    assert_eq!(retry.admit([0xff; 16], start + 60_000), Ok(()));
    retry.observe(
        account,
        &json!({"credit":{"mode":"prepaid","state":"ok","sinceMs":null,"deleteAfterMs":null}}),
    );
    assert!(!retry.waiting(account, start + 61_000));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn the_deletion_date_comes_before_every_other_problem() {
    let _kdf = kdf();
    let at = credit_date();
    let other = "The backup keystore could not be read.";
    let shown = |status: Value, deleted: Option<u64>| {
        super::overview::OverviewInputs {
            now_ms: NOW,
            health_problem: Some(json!({"code":"keystore_unreadable","sentence":other})),
            credit: Some(credit::Reading {
                status: credit::Status::read(&json!({ "credit": status })).unwrap(),
                deleted,
            }),
            ..Default::default()
        }
        .render()
    };
    let mut status =
        json!({"mode":"prepaid","state":"out_of_credit","sinceMs":at-DAY,"deleteAfterMs":at});
    let reply = shown(status.clone(), None);
    assert_eq!(reply["state"], "out_of_credit");
    assert_eq!(reply["code"], "out_of_credit");
    assert_eq!(
        reply["sentence"],
        format!("Cloud backup is paused: add credit to your CortexKit account. Your backups are deleted on 2040-01-15 unless credit is added. {other}")
    );
    // Without backups that could be lost, the other problem comes first.
    let gone = shown(status.clone(), Some(at));
    status["neverFunded"] = json!(true);
    for reply in [gone, shown(status, None)] {
        assert_eq!(reply["state"], "failing");
        assert_eq!(reply["sentence"], other);
    }
}

#[test]
fn credit_deletion_health_notice_survives_topup_until_publish() {
    let _kdf = kdf();
    let (path, state, account) = overview_fixture(None);
    state.settings.test_cloud_url("http://unused");
    crate::test_support::mark_cloud_enrollment(&state);
    let at = credit_date();
    let credit = &state.backup_usage_cache.credit;
    let mut status = json!({"credit":{"mode":"prepaid","state":"ok","sinceMs":null,"deleteAfterMs":null,"deletedForCreditAtMs":at},"v3":null,"calling_device_head":null});
    credit.observe(account, &status);
    let notice = "Your cloud backups were deleted on 2040-01-15 because your account ran out of credit. Add credit to start backing up again.";
    assert!(
        !state.health_report().1.contains(notice),
        "wipe not yet ready"
    );
    status["v3"] = json!({});
    credit.observe(account, &status);
    let (health, sentence, metrics) = state.health_report();
    assert_eq!(health, crate::HealthStatus::Ok, "{sentence}");
    assert!(metrics.get("backupProblem").is_none());
    assert_eq!(sentence, notice);
    assert_eq!(read_overview(&state)["credit"]["deletedForCreditAtMs"], at);
    credit.published(account);
    assert!(!state.health_report().1.contains(notice));
    credit.observe(account, &status);
    assert!(
        !state.health_report().1.contains(notice),
        "a delayed status cannot resurrect a cleared deletion notice"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn credit_never_funded_is_not_described_as_running_out() {
    let _kdf = kdf();
    let (path, state, account) = overview_fixture(None);
    state.settings.test_cloud_url("http://unused");
    let at = credit_date();
    let refusal = json!({"code":"credit_exhausted","detail":{"sinceMs":at-DAY,"deleteAfterMs":at,"neverFunded":true}});
    let detail = credit::Exhausted::parse(402, &refusal.to_string()).unwrap();
    assert_eq!(
        detail.enable_sentence(),
        "Your CortexKit account has no credit yet. Add credit to turn on cloud backup."
    );
    assert_eq!(
        serde_json::from_str::<Value>(&detail.body()).unwrap(),
        refusal
    );

    let sentence = "Your CortexKit account has no credit yet. Add credit to start backing up.";
    state
        .backup_usage_cache
        .credit
        .refused(account, crate::session_wait_now_ms(), detail);
    assert_eq!(state.health_report().1, sentence);
    assert_eq!(read_overview(&state)["sentence"], sentence);

    // An overview refresh can learn the same distinction before an upload.
    state.backup_usage_cache.credit.observe(account, &json!({"credit":{"mode":"prepaid","state":"out_of_credit","sinceMs":at-DAY,"deleteAfterMs":at,"neverFunded":true}}));
    let overview = read_overview(&state);
    assert_eq!(overview["credit"]["neverFunded"], true);
    assert_eq!(overview["sentence"], sentence);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

fn pause(state: &EngramState, account: [u8; 16]) {
    state
        .store
        .as_ref()
        .unwrap()
        .with_backup_app_write(account, |write| {
            write.put_pause(BackupPause {
                started_at_ms: NOW - HOUR,
                until_at_ms: None,
            })
        })
        .unwrap();
}

#[test]
fn overview_reports_backing_up_even_when_paused_and_failing() {
    let _kdf = kdf();
    let (path, state, account) = overview_fixture(None);
    pause(&state, account);
    state.health_cache.write().unwrap().keys_out_of_date = true;
    let guard = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    let activity = with_test_clock(NOW, || state.backup_activity.start(account, true));
    let reply = read_overview(&state);
    assert_eq!(reply["state"], "backing_up");
    assert_eq!(
        reply["progress"],
        json!({"phase": "reading", "startedAt": NOW})
    );
    assert_eq!(reply["paused"], json!({}));
    assert!(reply.get("nextBackupAt").is_none());
    drop(activity);
    drop(guard);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn overview_reports_failing_with_healths_code_and_sentence() {
    let _kdf = kdf();
    let (path, state, account) = overview_fixture(None);
    pause(&state, account);
    state.health_cache.write().unwrap().last_publish_failure = Some(PublishFailure {
        generation_seq: 1,
        code: "publish_cloud_unreachable".into(),
        at: NOW / 1000,
        used_bytes: None,
        quota_bytes: None,
        ready_at_ms: None,
    });
    let health = state
        .backup_health_problem_at(account, true, NOW, None)
        .unwrap();
    let reply = read_overview(&state);
    assert_eq!(reply["state"], "failing");
    assert_eq!(reply["code"], "publish_cloud_unreachable");
    assert_eq!(reply["code"], health["code"]);
    assert_eq!(reply["sentence"], health["sentence"]);
    assert!(reply.get("nextBackupAt").is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The codes are what a lost connection has at the start of an upload and in the middle.
#[test]
fn overview_health_and_history_name_the_proxy_that_stopped_an_upload() {
    let _kdf = kdf();
    let (path, state, account) = overview_fixture(None);
    let store = state.store.as_ref().unwrap();
    for fault in [
        LocalFault::Unreachable,
        LocalFault::Refused,
        LocalFault::SignIn,
    ] {
        for code in ["cloud_health_failed", "publish_upload_transient"] {
            let failure = (code.to_owned(), fault.mark("no tunnel"));
            state.record_publish_outcome(1, &Err(failure.clone()), None);
            let reply = read_overview(&state);
            assert_eq!(reply["state"], "failing");
            assert_eq!(reply["code"], fault.code());
            assert_eq!(
                reply["sentence"].as_str().unwrap().trim_end_matches('.'),
                fault.message().trim_end_matches('.')
            );
            let (_, detail, _) = state.health_report();
            assert!(detail.contains(fault.message().trim_end_matches('.')));

            let activity = state.backup_activity.start(account, false);
            history::completed(
                &activity,
                store,
                account,
                engram_store::BackupRunTrigger::Retry,
                &json!({}),
                &Err(crate::publication::recovery::publish_phase_error(failure)),
                false,
            );
            let rows = store.backup_run_history(account, None, 1).unwrap();
            assert_eq!(rows[0].run.code.as_deref(), Some(fault.code()));
            assert_eq!(rows[0].run.reason.as_deref(), Some(fault.message()));
        }
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn overview_reports_paused_before_behind() {
    let _kdf = kdf();
    let (path, state, account) = overview_fixture(None);
    pause(&state, account);
    let reply = read_overview(&state);
    assert_eq!(reply["state"], "paused");
    assert_eq!(reply["code"], "paused");
    assert_eq!(
        reply["sentence"],
        "Backups are paused until you resume them."
    );
    assert_eq!(reply["paused"], json!({}));
    assert!(reply.get("nextBackupAt").is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn overview_reports_behind_for_missing_or_old_publications() {
    let _kdf = kdf();
    for last_backup_at in [None, Some(NOW - 37 * HOUR)] {
        let (path, state, _) = overview_fixture(last_backup_at);
        let reply = read_overview(&state);
        assert_eq!(reply["state"], "behind");
        assert_eq!(
            reply.get("lastBackupAt").and_then(Value::as_u64),
            last_backup_at
        );
        assert_eq!(reply["nextBackupAt"], NOW);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn overview_reports_up_to_date_and_predicts_next_daily_capture() {
    let _kdf = kdf();
    let (path, state, _) = overview_fixture(Some(NOW - HOUR));
    let reply = read_overview(&state);
    assert_eq!(reply["state"], "up_to_date");
    assert_eq!(reply["lastBackupAt"], NOW - HOUR);
    assert_eq!(reply["nextBackupAt"], NOW + 23 * HOUR);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn overview_explains_no_cloud_without_degrading_local_health() {
    let _kdf = kdf();
    let (path, state) = publish_staleness_fixture(None, 0);
    state.refresh_health_cache();
    let (status, _, metrics) = state.health_report();
    assert!(matches!(status, crate::HealthStatus::Ok));
    let reply = state.backup_overview(&json!({})).unwrap();
    assert_eq!(reply["state"], "failing");
    assert_eq!(reply["code"], "publish_cloud_not_configured");
    assert_eq!(reply["code"], metrics["backupProblem"]["code"]);
    assert_eq!(
        reply["sentence"],
        "This computer isn't set up for cloud backup."
    );
    assert!(reply.get("usedBytes").is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn overview_reports_setup_off_until_a_local_only_enrollment_hides_it() {
    let _kdf = kdf();
    let vault = include_bytes!("../enrollment/tests/recovery-derived-key-v1/success.json");
    let no_key = include_bytes!("../enrollment/tests/recovery-derived-key-v1/no_recovery_key.json");
    for (vault_reply, format) in [(no_key.as_slice(), 1), (vault.as_slice(), 2)] {
        let (path, state) = ceremony_test_state();
        let unset = json!({"set": false, "id": null});
        assert_eq!(state.status(&json!({}))["recoveryKey"], unset);
        assert_eq!(
            state.backup_overview(&json!({})).unwrap(),
            json!({
                "state": "off",
                "sentence": "Backup is off on this computer.",
                "setup": {"state": "off"},
            })
        );
        crate::enrollment::recovery_seal::with_test_reply(vault_reply, || {
            state.enroll(&json!({"localOnly": true})).unwrap();
        });
        let ks = state.enrollment().unwrap();
        let frame = engram_core::wrapper::parse_wrapper_frame(&ks.wrapper_wire).unwrap();
        assert_eq!(frame.format, format);
        for reply in [
            state.status(&json!({})),
            state.backup_overview(&json!({})).unwrap(),
        ] {
            assert_eq!(reply["recoveryKey"], unset);
            assert!(reply.get("recoveryCode").is_none());
            assert!(reply.get("setup").is_none());
        }

        std::fs::write(path.join("keystore.json"), b"malformed").unwrap();
        assert!(state.status(&json!({})).get("recoveryKey").is_none());
        assert!(state
            .backup_overview(&json!({}))
            .unwrap()
            .get("recoveryKey")
            .is_none());
        assert_eq!(state.backup_usage(&json!({})).unwrap(), json!({}));
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn legacy_backup_status_keeps_nulls_and_unix_seconds() {
    let _kdf = kdf();
    let (path, state, _) = overview_fixture(Some(NOW - HOUR));
    let legacy = state.status(&json!({}));
    assert_eq!(legacy.get("enrolled"), Some(&json!(true)));
    assert_eq!(legacy.get("lastVerify"), Some(&Value::Null));
    assert_eq!(
        legacy["lastGeneration"].get("skippedEntries"),
        Some(&Value::Null)
    );
    assert_eq!(
        legacy["lastGeneration"]["capturedUnix"],
        (NOW - HOUR) / 1000
    );
    assert_eq!(legacy["lastPublishUnix"], (NOW - HOUR) / 1000);
    let kf = state.keystore.as_ref().unwrap();
    std::fs::write(kf.data_dir().join("keystore.json"), b"malformed").unwrap();
    assert_eq!(state.status(&json!({})).get("enrolled"), Some(&Value::Null));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
