//! Whether the disk has room for a full backup, asked before it writes anything.
//!
//! A backup is written to this computer first and leaves it once it has been
//! uploaded. Filling the disk would hurt every program on the computer, the
//! modules' own databases included, so a backup that can't fit isn't started.

use crate::*;
use engram_core::catalog::CapturePlan;

/// Stays free for everything else on the computer while a backup waits here to
/// upload, which can take days: the modules' databases and their logs grow, and
/// the system needs room to swap. It also covers an estimate that is somewhat
/// low. It isn't larger because a daily backup is often only a few megabytes,
/// and a small, nearly full laptop should still get it.
const RESERVE: u64 = 1024 * 1024 * 1024;

/// How long the size of the last backup counts as an estimate of the next one.
/// One unusually large backup must not hold back all the small ones after it:
/// no newer backup could then correct the estimate. A backup is due after a day,
/// so this holds one back for a day at most.
const ESTIMATE_LASTS_SECS: u64 = 48 * 60 * 60;

/// The history merges equal skips into one row, so this carries no numbers:
/// free space changes with every look at it.
pub(crate) const SKIP_REASON: &str = "There wasn't enough free disk space for this backup.";

pub(super) struct Shortfall {
    pub(super) free: u64,
    pub(super) needed: u64,
}

fn gigabytes(bytes: u64, round: fn(f64) -> f64) -> f64 {
    round(bytes as f64 / 100_000_000.0) / 10.0
}

/// Round the need up and the free space down, so the sentence never shows two
/// equal numbers.
pub(crate) fn sentence(needed: u64, free: u64) -> String {
    format!(
        "Not enough free disk space for the next backup: it needs about {:.1} GB, and {:.1} GB is \
         free.",
        gigabytes(needed, f64::ceil),
        gigabytes(free, f64::floor)
    )
}

fn free_space(data_dir: &Path, params: &serde_json::Value) -> std::io::Result<u64> {
    // Debug builds only, so a test can have a nearly full disk.
    match params["testFreeDiskBytes"].as_u64() {
        Some(free) if cfg!(debug_assertions) => Ok(free),
        _ => fs4::available_space(data_dir),
    }
}

/// Fresh objects of an optional folder may use only what is free now, after all
/// other entries and any previous objects of this folder have staged.
pub(super) fn filled_room(staging_dir: &Path, params: &serde_json::Value) -> u64 {
    let free = free_space(staging_dir, params).unwrap_or_default();
    // The test reading doesn't fall when staging writes to the real disk.
    let written = if cfg!(debug_assertions) && params["testFreeDiskBytes"].is_u64() {
        std::fs::read_dir(staging_dir)
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.ok()?.metadata().ok())
            .filter(|metadata| metadata.is_file())
            .map(|metadata| metadata.len())
            .fold(0, u64::saturating_add)
    } else {
        0
    };
    free.saturating_sub(written).saturating_sub(RESERVE)
}

/// How many bytes the backup is expected to write: nothing it writes is known
/// yet, so this leans on the last backup, or on all sources for the first one.
fn expected_bytes(
    recent: &[engram_store::FullBackupSize],
    now_unix: u64,
    all_sources: impl FnOnce() -> u64,
) -> u64 {
    match recent {
        // Compression makes the first backup smaller than this. How much
        // smaller isn't known, and a disk filled by a wrong guess is worse
        // than being asked to free some space once.
        [] => all_sources(),
        // The first backup holds everything, so its size says nothing about
        // the next one, which holds only what changed.
        [_] => 0,
        // A clock that was set back gives no age; then only the reserve counts.
        [last, ..] => match now_unix.checked_sub(last.captured_unix) {
            Some(age) if age < ESTIMATE_LASTS_SECS => last.new_bytes,
            _ => 0,
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn check(
    store: &engram_store::EngramStore,
    capture_set: &[(String, CapturePlan, std::path::PathBuf)],
    config_home: Option<&Path>,
    workspaces: &[std::path::PathBuf],
    filled: &std::collections::BTreeSet<&str>,
    data_dir: &Path,
    params: &serde_json::Value,
) -> Result<Option<Shortfall>, (String, String)> {
    let free = match free_space(data_dir, params) {
        Ok(free) => free,
        Err(error) => {
            tracing::warn!(
                error = %error,
                "could not read the free disk space; the backup is made anyway"
            );
            return Ok(None);
        }
    };
    let roots = |source_root| {
        engram_core::staging::CaptureRoots::new(source_root, config_home)
            .with_workspaces(workspaces)
    };
    let recent = store
        .recent_full_backup_sizes(2, filled)
        .map_err(store_error)?;
    let expected = expected_bytes(&recent, backup_app::now_ms() / 1000, || {
        capture_set
            .iter()
            .map(|(_, plan, source_root)| roots(source_root).source_bytes(plan))
            .fold(0, u64::saturating_add)
    });
    // The full SQLite copy or initial page spool stays while the sealed data
    // is written, then goes before the next one is made.
    let largest_copy = capture_set
        .iter()
        .map(|(_, plan, source_root)| {
            roots(source_root).largest_snapshot_bytes(plan, recent.is_empty())
        })
        .max()
        .unwrap_or(0);
    let needed = expected
        .saturating_add(largest_copy)
        .saturating_add(RESERVE);
    Ok((free < needed).then_some(Shortfall { free, needed }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 24 * 60 * 60;

    fn backup(captured_unix: u64, new_bytes: u64) -> engram_store::FullBackupSize {
        engram_store::FullBackupSize {
            captured_unix,
            new_bytes,
        }
    }

    #[test]
    fn an_estimate_never_holds_backups_back_for_good() {
        let now = 1_800_000_000;
        let expected = |recent: &[_]| expected_bytes(recent, now, || 7);
        assert_eq!(expected(&[]), 7, "the first backup reads everything");
        assert_eq!(expected(&[backup(now - DAY, 900)]), 0, "the first one");
        let last = |age| [backup(now - age, 900), backup(now - 9 * DAY, 5)];
        assert_eq!(expected(&last(DAY)), 900);
        assert_eq!(expected(&last(2 * DAY)), 0, "too old to hold one back");
        let ahead = [backup(now + DAY, 900), backup(now, 5)];
        assert_eq!(expected(&ahead), 0, "the clock was set back");
    }

    #[test]
    fn the_sentence_shows_a_need_above_what_is_free() {
        assert_eq!(
            sentence(RESERVE + 1, RESERVE),
            "Not enough free disk space for the next backup: it needs about 1.1 GB, and 1.0 GB is \
             free."
        );
    }
}
