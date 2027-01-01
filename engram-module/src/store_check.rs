//! The scheduled read-only check of the daemon's own SQLite database.

use std::{
    fs, io,
    io::Write as _,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use rusqlite::{Connection, Error, ErrorCode, OpenFlags};

use crate::EngramState;

const DAY_SECS: u64 = 24 * 60 * 60;
const STARTUP_DELAY: Duration = Duration::from_secs(10 * 60);
const TICK_INTERVAL: Duration = Duration::from_secs(5 * 60);
const LARGE_DATABASE_BYTES: u64 = 1_000_000_000;
const MARKER: &str = "store-quick-check.json";
const TEMPORARY: &str = "store-quick-check.json.tmp";

enum Outcome {
    Ok,
    Damaged(String),
    ReadError(String),
    Deferred,
    Yielded,
}

enum Attempt {
    Finished,
    Deferred,
    Yielded,
}

struct DailyCheck {
    startup_delay: Duration,
    finished_day: Option<u64>,
    yielded_day: u64,
    yields: u8,
}

pub(crate) async fn run(state: Arc<EngramState>) {
    let mut check = DailyCheck::new(STARTUP_DELAY);
    let mut ticks = tokio::time::interval(TICK_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        check
            .tick(&state, crate::unix_now_secs().max(0) as u64)
            .await;
    }
}

impl DailyCheck {
    fn new(startup_delay: Duration) -> Self {
        Self {
            startup_delay,
            finished_day: None,
            yielded_day: 0,
            yields: 0,
        }
    }

    async fn tick(&mut self, state: &Arc<EngramState>, now: u64) {
        self.tick_with(state, now, LARGE_DATABASE_BYTES, scan).await;
    }

    async fn tick_with(
        &mut self,
        state: &Arc<EngramState>,
        now: u64,
        large_bytes: u64,
        scan: impl FnOnce(&Path, bool, u64, ScanControl) -> Outcome + Send + 'static,
    ) {
        let day = now / DAY_SECS;
        if self.finished_day == Some(day)
            || state.process_started_at.elapsed() < self.startup_delay
            || state.store.is_none()
            || run_is_active(&state.active_run)
        {
            return;
        }
        let Some(path) = state
            .store_path
            .as_deref()
            .map(Path::new)
            .map(Path::to_path_buf)
        else {
            return;
        };
        if self.yielded_day != day {
            self.yielded_day = day;
            self.yields = 0;
        }
        // After three interruptions, letting a run start must not keep this
        // database from ever getting a complete check.
        let yield_to_runs = self.yields < 3;
        let active_run = Arc::clone(&state.active_run);
        let state = Arc::downgrade(state);
        let attempt = on_thread(move |stop| {
            if stop.load(Ordering::Relaxed) {
                return Attempt::Deferred;
            }
            let Some(dir) = path.parent() else {
                return Attempt::Deferred;
            };
            // A previous pass doesn't describe a database that has since been
            // reported damaged. Check it at the next startup check, even if it
            // is large and was checked earlier in the week.
            let last_pass_age = (!crate::doctor::repair::has_damage_note(dir))
                .then(|| read_marker(dir).and_then(|last| day.checked_sub(last)))
                .flatten();
            if last_pass_age == Some(0) {
                return Attempt::Finished;
            }
            if run_is_active(&active_run) {
                return Attempt::Deferred;
            }
            let started_at = crate::unix_now_secs();
            let started = Instant::now();
            let outcome = scan(
                &path,
                last_pass_age.is_some_and(|age| age < 7),
                large_bytes,
                ScanControl { stop: Arc::clone(&stop), yield_to: yield_to_runs.then_some(active_run) },
            );
            if stop.load(Ordering::Relaxed) {
                return Attempt::Deferred;
            }
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let finished_at = crate::unix_now_secs();
            match outcome {
                Outcome::Ok => {
                    crate::doctor::repair::clear_damage_note(dir);
                    match write_marker(dir, day) {
                    Ok(()) => tracing::info!(elapsed_ms, "the local database passed its daily check"),
                    Err(error) => tracing::warn!(started_at, finished_at, elapsed_ms, error = %error,
                        "the local database passed its daily check but the result could not be saved"),
                    }
                }
                Outcome::Damaged(error) => {
                    crate::doctor::repair::notice_damage(dir);
                    if let Some(live) = state.upgrade() {
                        if let Some(store) = &live.store {
                            store.note_damage();
                        }
                        live.store_check_damage.store(true, Ordering::Release);
                    }
                    tracing::warn!(code = crate::startup::storage::DAMAGED,
                        started_at, finished_at, elapsed_ms, error = %error,
                        "the daily check found damage in the local database");
                }
                Outcome::ReadError(error) => tracing::warn!(
                    started_at, finished_at, elapsed_ms, error = %error,
                    "the daily check could not read the local database from disk"),
                Outcome::Deferred => return Attempt::Deferred,
                Outcome::Yielded => return Attempt::Yielded,
            }
            Attempt::Finished
        })
        .await;
        match attempt {
            Some(Attempt::Finished) => self.finished_day = Some(day),
            Some(Attempt::Yielded) => self.yields = self.yields.saturating_add(1),
            Some(Attempt::Deferred) | None => {}
        }
    }
}

pub(crate) fn quick_check_passes(path: Option<&str>) -> bool {
    path.is_some_and(|path| {
        matches!(
            scan(
                Path::new(path),
                false,
                LARGE_DATABASE_BYTES,
                ScanControl {
                    stop: Arc::default(),
                    yield_to: None,
                }
            ),
            Outcome::Ok
        )
    })
}

async fn on_thread<T: Send + 'static>(
    check: impl FnOnce(Arc<AtomicBool>) -> T + Send + 'static,
) -> Option<T> {
    struct StopOnDrop(Arc<AtomicBool>);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let stop = StopOnDrop(Arc::new(AtomicBool::new(false)));
    let flag = Arc::clone(&stop.0);
    let (send, receive) = tokio::sync::oneshot::channel();
    // Tokio waits for its blocking pool at shutdown. A separate thread lets
    // SQLite release the snapshot without making daemon shutdown wait for I/O.
    if let Err(error) = std::thread::Builder::new()
        .name("engram-store-check".into())
        .spawn(move || {
            crate::thread_protection::protect_current_thread("store check");
            crate::backup_thread::lower();
            let _ = send.send(check(flag));
        })
    {
        tracing::warn!(error = %error, "could not start the daily check of the local database");
        return None;
    }
    receive.await.ok()
}

fn run_is_active(active_run: &AtomicU8) -> bool {
    active_run.load(Ordering::Acquire) != 0
}

#[derive(Clone)]
struct ScanControl {
    stop: Arc<AtomicBool>,
    yield_to: Option<Arc<AtomicU8>>,
}

fn scan(path: &Path, checked_this_week: bool, large_bytes: u64, control: ScanControl) -> Outcome {
    scan_with_progress(path, checked_this_week, large_bytes, control, || {})
}

fn scan_with_progress(
    path: &Path,
    checked_this_week: bool,
    large_bytes: u64,
    control: ScanControl,
    mut on_progress: impl FnMut() + Send + 'static,
) -> Outcome {
    match fs::metadata(path) {
        Ok(meta) if checked_this_week && meta.len() > large_bytes => return Outcome::Deferred,
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Outcome::Deferred,
        Err(error) => return Outcome::ReadError(error.to_string()),
    }
    let result = (|| {
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::ZERO)?;
        conn.pragma_update(None, "cache_size", -2048)?;
        conn.pragma_update(None, "mmap_size", 0)?;
        let progress = control.clone();
        conn.progress_handler(
            1_000,
            Some(move || {
                on_progress();
                progress.stop.load(Ordering::Relaxed)
                    || progress.yield_to.as_deref().is_some_and(run_is_active)
            }),
        )?;
        // A store can grow in the WAL before its main file grows on disk.
        if checked_this_week {
            let size: u32 = conn.pragma_query_value(None, "page_size", |row| row.get(0))?;
            let pages: u32 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
            if u64::from(size) * u64::from(pages) > large_bytes {
                return Ok(Outcome::Deferred);
            }
        }
        let response: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        Ok(if response == "ok" {
            Outcome::Ok
        } else {
            Outcome::Damaged(response)
        })
    })();
    result.unwrap_or_else(|error: Error| {
        if error.sqlite_error_code() == Some(ErrorCode::OperationInterrupted)
            && control.yield_to.is_some()
            && !control.stop.load(Ordering::Relaxed)
        {
            Outcome::Yielded
        } else {
            classify_sqlite_error(path, error)
        }
    })
}

fn classify_sqlite_error(path: &Path, error: Error) -> Outcome {
    match error.sqlite_error_code() {
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
            Outcome::Damaged(error.to_string())
        }
        Some(
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked | ErrorCode::OperationInterrupted,
        ) => Outcome::Deferred,
        // The file may have gone away after the initial metadata read.
        Some(ErrorCode::CannotOpen) if matches!(path.try_exists(), Ok(false)) => Outcome::Deferred,
        _ => Outcome::ReadError(error.to_string()),
    }
}

fn read_marker(dir: &Path) -> Option<u64> {
    let body = fs::read(dir.join(MARKER)).ok()?;
    serde_json::from_slice(&body).ok()
}

fn write_marker(dir: &Path, day: u64) -> io::Result<()> {
    let temporary = dir.join(TEMPORARY);
    // The scheduler awaits each scan before starting another. A crash can
    // leave a temporary file, but only the final name counts as a pass.
    remove_if_present(&temporary)?;
    let body = serde_json::to_vec(&day)?;
    engram_core::durability::replace(&temporary, &dir.join(MARKER), |file| file.write_all(&body))
}

pub(crate) fn forget(dir: &Path) -> Result<(), (String, String)> {
    let delete = || {
        remove_if_present(&dir.join(TEMPORARY))?;
        if remove_if_present(&dir.join(MARKER))? {
            engram_core::durability::directory_barrier(dir)?;
        }
        Ok::<_, io::Error>(())
    };
    delete().map_err(|error| {
        (
            "local_cleanup_failed".into(),
            format!("removing the note of the local database check: {error}"),
        )
    })
}

fn remove_if_present(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
