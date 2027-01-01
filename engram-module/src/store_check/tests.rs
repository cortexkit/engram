use super::*;
use crate::{RunGuard, RunKind};
use serde_json::json;

const NOW: u64 = 21 * DAY_SECS + 60;

fn daily() -> DailyCheck {
    DailyCheck::new(Duration::ZERO)
}

struct Fixture {
    dir: crate::session::TestDirectory,
    descriptor: cortexkit_store_types::StorageDescriptor,
}

impl Fixture {
    fn new() -> Self {
        use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

        let dir = crate::session::TestDirectory(crate::test_support::ceremony_test_dir());
        let descriptor = StorageDescriptor {
            module_id: "engram".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.0.join("store.db").to_str().unwrap().into(),
            },
        };
        Self { dir, descriptor }
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.0.join("store.db")
    }

    fn state(&self) -> Arc<EngramState> {
        let mut state = crate::test_support::startup_restore_state(&self.dir.0, &self.descriptor);
        state.store_path = Some(self.path().to_str().unwrap().into());
        Arc::new(state)
    }

    fn check_marker(&self) -> Option<u64> {
        read_marker(&self.dir.0)
    }
}

#[tokio::test]
async fn unused_page_damage_is_latched_but_health_overview_and_other_calls_still_answer() {
    use std::io::{Seek, SeekFrom};

    let fixture = Fixture::new();
    drop(fixture.state());
    let conn = Connection::open(fixture.path()).unwrap();
    let root_page: u32 = conn
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'session_original_wal_records'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let page_size: u32 = conn
        .pragma_query_value(None, "page_size", |row| row.get(0))
        .unwrap();
    drop(conn);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(fixture.path())
        .unwrap();
    file.seek(SeekFrom::Start(
        u64::from(root_page - 1) * u64::from(page_size),
    ))
    .unwrap();
    file.write_all(&[0xff]).unwrap(); // Not a legal SQLite b-tree page type.
    drop(file);

    let mut daily = daily();
    let state = fixture.state();
    assert!(state.store_health_report().is_none());
    assert_eq!(
        state.session_status(&json!({})).unwrap()["sessions"],
        json!([])
    );
    assert!(!state.store.as_ref().unwrap().damage_seen());

    daily.tick(&state, NOW).await;
    let report = state
        .store_health_report()
        .expect("the untouched page should be checked");
    assert_eq!(report.status, crate::HealthStatus::Failing);
    assert_eq!(report.metrics["backupProblem"]["code"], "store_damaged");
    assert_eq!(report.metrics["storeReady"], true);
    let findings = crate::doctor::check_store_for_test(&fixture.dir.0);
    let repair = findings
        .iter()
        .find(|f| f.id().as_str() == "store.corrupt")
        .unwrap();
    assert_eq!(repair.fix().class(), cortexkit_doctor::FixClass::Risky);
    assert!(repair.fix().needs_stop());
    assert_eq!(
        crate::doctor::repair::apply_for_test(&fixture.dir.0),
        cortexkit_doctor::module::FixOutcome::refused(
            cortexkit_doctor::module::FixRefusal::ModuleRunning
        )
    );
    assert_eq!(
        state.backup_overview(&json!({})).unwrap()["code"],
        "store_damaged"
    );
    assert!(state.absent_store_door_refusal().is_none());
    assert_eq!(
        state.session_status(&json!({})).unwrap()["sessions"],
        json!([])
    );
    assert!(!state.store.as_ref().unwrap().damage_seen());
    assert!(
        fixture.check_marker().is_none(),
        "damage is not a passed check"
    );
    let touched = Arc::new(AtomicBool::new(false));
    let called = Arc::clone(&touched);
    daily
        .tick_with(&state, NOW + 1, LARGE_DATABASE_BYTES, move |_, _, _, _| {
            called.store(true, Ordering::Relaxed);
            Outcome::Ok
        })
        .await;
    assert!(
        !touched.load(Ordering::Relaxed),
        "the same daemon scanned again today"
    );

    drop(state);
    let restarted = fixture.state();
    assert!(restarted.store_health_report().is_none());
    DailyCheck::new(Duration::ZERO)
        .tick(&restarted, NOW + 1)
        .await;
    assert_eq!(
        restarted.store_health_report().unwrap().metrics["backupProblem"]["code"],
        "store_damaged"
    );
}

#[tokio::test]
async fn a_damage_note_overrides_the_pass_marker_until_a_new_check_passes() {
    let fixture = Fixture::new();
    let state = fixture.state();
    write_marker(&fixture.dir.0, NOW / DAY_SECS).unwrap();
    crate::doctor::repair::notice_damage(&fixture.dir.0);
    daily()
        .tick_with(&state, NOW, 1, |_, checked_this_week, _, _| {
            assert!(!checked_this_week, "a large database must be checked too");
            Outcome::Ok
        })
        .await;
    assert!(!crate::doctor::repair::has_damage_note(&fixture.dir.0));
}

#[tokio::test]
async fn capture_upload_and_restore_each_defer_to_a_later_tick() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let mut daily = daily();
    for kind in [RunKind::Backup, RunKind::Publish, RunKind::Restore] {
        let _guard = RunGuard::acquire(&state, kind).unwrap();
        let _upload = (kind == RunKind::Publish).then(|| state.begin_upload());
        daily.tick(&state, NOW).await;
        assert!(fixture.check_marker().is_none(), "ran during {kind:?}");
        assert_eq!(daily.finished_day, None);
        assert_eq!(daily.yields, 0);
    }
    daily.tick(&state, NOW + 1).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
}

fn start_backup_during_scan(
    state: &Arc<EngramState>,
    started: Arc<AtomicBool>,
) -> impl FnOnce(&Path, bool, u64, ScanControl) -> Outcome + Send + 'static {
    let state = Arc::clone(state);
    move |path, checked_this_week, limit, control| {
        let mut run = None;
        scan_with_progress(path, checked_this_week, limit, control, move || {
            // Ask for the slot from SQLite's progress callback, not before
            // the scan starts. Keep it until SQLite finishes or interrupts.
            if run.is_none() {
                run = RunGuard::acquire(&state, RunKind::Backup).ok();
                started.store(run.is_some(), Ordering::Relaxed);
            }
        })
    }
}

#[tokio::test]
async fn a_backup_gets_the_slot_at_once_and_the_running_scan_defers() {
    let fixture = Fixture::new();
    let state = fixture.state();
    populate_scan_table(&fixture.path());
    let mut daily = daily();
    let started = Arc::new(AtomicBool::new(false));
    daily
        .tick_with(
            &state,
            NOW,
            LARGE_DATABASE_BYTES,
            start_backup_during_scan(&state, Arc::clone(&started)),
        )
        .await;
    assert!(
        started.load(Ordering::Relaxed),
        "the scan held the run slot"
    );
    assert!(fixture.check_marker().is_none());
    assert_eq!(daily.finished_day, None);
    assert_eq!(daily.yields, 1);
    daily.tick(&state, NOW + 1).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
}

#[tokio::test]
async fn the_fourth_attempt_finishes_beside_a_run_and_the_budget_resets_next_day() {
    let fixture = Fixture::new();
    let state = fixture.state();
    populate_scan_table(&fixture.path());
    let mut daily = daily();
    for yields in 1..=3 {
        let started = Arc::new(AtomicBool::new(false));
        daily
            .tick_with(
                &state,
                NOW,
                LARGE_DATABASE_BYTES,
                start_backup_during_scan(&state, Arc::clone(&started)),
            )
            .await;
        assert!(started.load(Ordering::Relaxed));
        assert_eq!(daily.yields, yields);
        assert!(fixture.check_marker().is_none());
    }

    let active = RunGuard::acquire(&state, RunKind::Restore).unwrap();
    daily.tick(&state, NOW).await;
    assert!(
        fixture.check_marker().is_none(),
        "even the fourth attempt starts only when idle"
    );
    drop(active);

    let started = Arc::new(AtomicBool::new(false));
    daily
        .tick_with(
            &state,
            NOW,
            LARGE_DATABASE_BYTES,
            start_backup_during_scan(&state, Arc::clone(&started)),
        )
        .await;
    assert!(started.load(Ordering::Relaxed));
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));

    let started = Arc::new(AtomicBool::new(false));
    daily
        .tick_with(
            &state,
            NOW + DAY_SECS,
            LARGE_DATABASE_BYTES,
            start_backup_during_scan(&state, Arc::clone(&started)),
        )
        .await;
    assert!(started.load(Ordering::Relaxed));
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
    assert_eq!(daily.yields, 1);
}

#[tokio::test]
async fn a_passed_check_is_not_repeated_after_restart_on_the_same_day() {
    let fixture = Fixture::new();
    let state = fixture.state();
    daily().tick(&state, NOW).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(fixture.dir.0.join(MARKER))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    drop(state);
    let restarted = fixture.state();
    let touched = Arc::new(AtomicBool::new(false));
    let called = Arc::clone(&touched);
    daily()
        .tick_with(
            &restarted,
            NOW + 1,
            LARGE_DATABASE_BYTES,
            move |_, _, _, _| {
                called.store(true, Ordering::Relaxed);
                Outcome::Ok
            },
        )
        .await;
    assert!(!touched.load(Ordering::Relaxed));
    daily().tick(&restarted, NOW + DAY_SECS).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS + 1));
}

#[tokio::test]
async fn large_store_scans_when_the_last_pass_is_seven_days_old_or_missing() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let limit = fs::metadata(fixture.path()).unwrap().len() - 1;
    daily().tick_with(&state, NOW, limit, scan).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
    drop(state);
    let restarted = fixture.state();
    let mut daily = daily();
    for offset in 1..7 {
        let now = NOW + offset * DAY_SECS;
        daily.tick_with(&restarted, now, limit, scan).await;
        assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
    }
    daily
        .tick_with(&restarted, NOW + 7 * DAY_SECS, limit, scan)
        .await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS + 7));
}

#[tokio::test]
async fn a_disk_read_error_does_not_report_damage_or_mark_the_day_as_passed() {
    let fixture = Fixture::new();
    let state = fixture.state();
    let io_error = |path: &Path, _: bool, _: u64, _: ScanControl| {
        classify_sqlite_error(
            path,
            Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR_READ),
                None,
            ),
        )
    };
    let mut daily = daily();
    daily
        .tick_with(&state, NOW, LARGE_DATABASE_BYTES, io_error)
        .await;
    assert_eq!(
        daily.finished_day,
        Some(NOW / DAY_SECS),
        "read error should be reported once"
    );
    assert!(state.store_health_report().is_none());
    assert!(fixture.check_marker().is_none());
    drop(state);

    DailyCheck::new(Duration::ZERO)
        .tick(&fixture.state(), NOW + 1)
        .await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
}

#[tokio::test(start_paused = true)]
async fn first_check_waits_for_uptime_even_without_enrollment_or_a_cloud_backup() {
    let fixture = Fixture::new();
    let state = fixture.state();
    assert!(state.enrollment().is_none());
    let mut daily = DailyCheck::new(Duration::from_secs(30));
    tokio::time::advance(Duration::from_secs(29)).await;
    daily.tick(&state, NOW).await;
    assert!(fixture.check_marker().is_none());
    tokio::time::advance(Duration::from_secs(1)).await;
    daily.tick(&state, NOW + 1).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
}

#[tokio::test]
async fn malformed_and_future_markers_do_not_count_as_a_pass() {
    let fixture = Fixture::new();
    let state = fixture.state();
    fs::write(fixture.dir.0.join(MARKER), "{").unwrap();
    daily().tick(&state, NOW).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
    write_marker(&fixture.dir.0, NOW / DAY_SECS + 1).unwrap();
    daily().tick(&state, NOW).await;
    assert_eq!(fixture.check_marker(), Some(NOW / DAY_SECS));
}

#[test]
fn missing_and_busy_databases_defer_instead_of_reporting_damage() {
    let fixture = Fixture::new();
    let path = fixture.path();
    let scan = || {
        scan(
            &path,
            false,
            LARGE_DATABASE_BYTES,
            ScanControl {
                stop: Arc::new(AtomicBool::new(false)),
                yield_to: None,
            },
        )
    };
    assert!(matches!(scan(), Outcome::Deferred));
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TABLE records (id INTEGER PRIMARY KEY); BEGIN EXCLUSIVE;")
        .unwrap();
    assert!(matches!(scan(), Outcome::Deferred));
    conn.execute_batch("ROLLBACK;").unwrap();
    assert!(matches!(scan(), Outcome::Ok));
}

#[test]
fn dropping_the_daemon_runtime_does_not_wait_for_the_scan_thread() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (release, blocked) = std::sync::mpsc::channel();
    let (exited, done) = std::sync::mpsc::channel();
    runtime.block_on(async {
        let (entered, started) = tokio::sync::oneshot::channel();
        tokio::spawn(on_thread(move |stop| {
            entered.send(()).unwrap();
            let released = blocked.recv_timeout(Duration::from_secs(5)).is_ok();
            exited
                .send((released, stop.load(Ordering::Relaxed)))
                .unwrap();
            false
        }));
        started.await.unwrap();
    });
    drop(runtime);
    release
        .send(())
        .expect("runtime shutdown waited for the blocked scan");
    assert_eq!(
        done.recv_timeout(Duration::from_secs(5)).unwrap(),
        (true, true)
    );
}

fn populate_scan_table(path: &Path) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE records (id INTEGER PRIMARY KEY, payload BLOB);
         WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n < 8000)
         INSERT INTO records SELECT n, randomblob(128) FROM seq;",
    )
    .unwrap();
}

#[test]
fn cancelled_scan_interrupts_sqlite() {
    let fixture = Fixture::new();
    populate_scan_table(&fixture.path());
    assert!(matches!(
        scan(
            &fixture.path(),
            false,
            LARGE_DATABASE_BYTES,
            ScanControl {
                stop: Arc::new(AtomicBool::new(true)),
                yield_to: None
            },
        ),
        Outcome::Deferred
    ));
}

#[tokio::test]
#[ignore = "build-server measurement of a 350 MB database"]
async fn measure_quick_check_on_350_mb_store() {
    let fixture = Fixture::new();
    let store = engram_store::EngramStore::open(&fixture.descriptor).unwrap();
    let path = fixture.path();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n < 84500)
         INSERT INTO session_original_wal_records (session_ref, seq, bytes)
         SELECT X'01010101010101010101010101010101', n, randomblob(4000) FROM seq;
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .unwrap();
    drop(conn);
    let bytes = fs::metadata(&path).unwrap().len();
    assert!((330_000_000..370_000_000).contains(&bytes), "{bytes} bytes");
    #[cfg(target_os = "linux")]
    {
        let advice = std::process::Command::new("python3").args([
            "-c", "import os, sys\nwith open(sys.argv[1], 'rb') as db:\n    os.posix_fadvise(db.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)",
        ]).arg(&path).status().unwrap();
        assert!(advice.success());
    }
    let ok = on_thread(move |stop| {
        let start = Instant::now();
        let outcome = scan(
            &path,
            true,
            LARGE_DATABASE_BYTES,
            ScanControl {
                stop,
                yield_to: None,
            },
        );
        println!(
            "store.db: {bytes} bytes; quick_check: {:?}",
            start.elapsed()
        );
        matches!(outcome, Outcome::Ok)
    })
    .await;
    assert_eq!(ok, Some(true));
    drop(store);
}
