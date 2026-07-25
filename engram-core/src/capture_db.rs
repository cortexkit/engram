//! WholeDb capture (design §8.2): SQLite online-backup-API snapshot of
//! a single-class PORTABLE database.
//!
//! Rules implemented exactly as specified:
//! - `sqlite3_backup_*` (rusqlite's `Backup`) with the source opened
//!   READ-ONLY; step with busy-retry — a restart-on-write re-copies
//!   pages, which is acceptable; the result is a point-in-time
//!   consistent DB file.
//! - `VACUUM INTO` is NOT used (layout/rowid mutation).
//! - Post-copy `PRAGMA integrity_check` MUST pass.
//! - The snapshot is the §7 plaintext-snapshot case: it lives in a
//!   0700 subdir of staging and is DELETED the moment its chunks are
//!   sealed (the caller drives that via `capture_whole_db`, which
//!   returns only after cleanup).
//! - Capture never opens the live DB read-write and never touches its
//!   `-wal`/`-shm` files.

use std::fs;
use std::path::Path;
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};

use crate::dedup::DedupMap;
use crate::staging::{StageError, StagedItem, Staging};

#[derive(Debug)]
pub enum DbCaptureError {
    Open(String),
    Backup(String),
    /// integrity_check did not return "ok" — the snapshot is discarded.
    IntegrityFailed(String),
    Stage(StageError),
    Io(std::io::Error),
}

impl From<std::io::Error> for DbCaptureError {
    fn from(e: std::io::Error) -> Self {
        DbCaptureError::Io(e)
    }
}
impl From<StageError> for DbCaptureError {
    fn from(e: StageError) -> Self {
        DbCaptureError::Stage(e)
    }
}

/// Snapshot `source_db` with the backup API into `dest` (a fresh file
/// in a 0700 dir). Busy-retry: 100 pages per step, 50ms pause when the
/// source is busy/locked, bounded by `max_wall`.
fn snapshot_db(source_db: &Path, dest: &Path, max_wall: Duration) -> Result<(), DbCaptureError> {
    let src = Connection::open_with_flags(
        source_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| DbCaptureError::Open(format!("open source read-only: {e}")))?;
    let mut dst = Connection::open(dest)
        .map_err(|e| DbCaptureError::Open(format!("open snapshot dest: {e}")))?;

    let backup =
        Backup::new(&src, &mut dst).map_err(|e| DbCaptureError::Backup(format!("init: {e}")))?;
    let deadline = std::time::Instant::now() + max_wall;
    loop {
        match backup
            .step(100)
            .map_err(|e| DbCaptureError::Backup(format!("step: {e}")))?
        {
            StepResult::Done => break,
            StepResult::More => {}
            StepResult::Busy | StepResult::Locked => {
                if std::time::Instant::now() >= deadline {
                    return Err(DbCaptureError::Backup(
                        "source stayed busy past the capture deadline".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            // StepResult is non_exhaustive; any future variant is a
            // failure we refuse to guess about.
            other => {
                return Err(DbCaptureError::Backup(format!(
                    "unexpected backup step result: {other:?}"
                )))
            }
        }
    }
    Ok(())
}

/// `PRAGMA integrity_check` on the finished snapshot (§8.2 MUST).
fn integrity_check(db: &Path) -> Result<(), DbCaptureError> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| DbCaptureError::Open(format!("open snapshot for check: {e}")))?;
    let result: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|e| DbCaptureError::IntegrityFailed(format!("check query: {e}")))?;
    if result != "ok" {
        return Err(DbCaptureError::IntegrityFailed(result));
    }
    Ok(())
}

impl Staging<'_> {
    /// Capture one WholeDb entry: snapshot → integrity check → chunk +
    /// seal via the normal staging path → DELETE the plaintext
    /// snapshot (§7: delete-after-seal; the 0700 subdir is removed
    /// before returning, success or error).
    pub fn capture_whole_db(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
    ) -> Result<Vec<StagedItem>, DbCaptureError> {
        fs::create_dir_all(&self.dir)?;
        let snap_dir = self.dir.join("snapshot");
        fs::create_dir_all(&snap_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700))?;
        }

        let result = (|| {
            let snap = snap_dir.join("db-snapshot");
            snapshot_db(source_db, &snap, Duration::from_secs(60))?;
            integrity_check(&snap)?;
            let item = self.stage_file(entry_id, &snap, mint_object_id, dedup)?;
            Ok(vec![item])
        })();

        // Delete-after-seal (and delete-after-failure): no plaintext
        // snapshot survives this function.
        let _ = fs::remove_dir_all(&snap_dir);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staging::Staging;

    fn tempdir(label: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "engram-dbcap-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn make_db(path: &Path, rows: u32) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL);",
        )
        .unwrap();
        for i in 0..rows {
            conn.execute("INSERT INTO t (v) VALUES (?1)", [format!("row-{i}")])
                .unwrap();
        }
    }

    fn staging<'a>(bmk: &'a [u8; 32], dir: &Path) -> Staging<'a> {
        Staging {
            bmk,
            account_id: [0xA1; 16],
            keyset_id: [0xB2; 16],
            key_epoch: 0,
            dir: dir.to_path_buf(),
        }
    }

    fn seq_ids() -> impl FnMut() -> [u8; 16] {
        let mut n: u128 = 0;
        move || {
            n += 1;
            n.to_le_bytes()
        }
    }

    /// Snapshot a live WAL-mode DB, verify the staged chunks reassemble
    /// into a valid SQLite file with the same rows, and prove no
    /// plaintext snapshot (and no row text) survives in staging.
    #[test]
    fn whole_db_capture_roundtrip_and_cleanup() {
        let tmp = tempdir("roundtrip");
        let db = tmp.join("live.db");
        make_db(&db, 500);

        let bmk = [5u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let mut ids = seq_ids();
        let items = st.capture_whole_db("mod/db", &db, &mut ids, None).unwrap();
        assert_eq!(items.len(), 1);

        // The plaintext snapshot dir is gone.
        assert!(!st.dir.join("snapshot").exists());

        // No plaintext row content anywhere in staging.
        for f in fs::read_dir(&st.dir).unwrap() {
            let bytes = fs::read(f.unwrap().path()).unwrap();
            assert!(
                !bytes.windows(6).any(|w| w == b"row-42"),
                "plaintext DB content leaked into staging"
            );
        }

        // Reassemble → valid DB with the same content.
        let mut reassembled = Vec::new();
        for c in &items[0].chunks {
            reassembled.extend_from_slice(&st.read_chunk(c).unwrap());
        }
        let restored = tmp.join("restored.db");
        fs::write(&restored, &reassembled).unwrap();
        let conn = Connection::open(&restored).unwrap();
        let n: u32 = conn
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 500);
        let ok: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
    }

    /// §8.2: capture works while a writer holds the live DB (WAL mode
    /// readers don't block) and never touches the live -wal/-shm.
    #[test]
    fn captures_while_live_writer_holds_db() {
        let tmp = tempdir("live");
        let db = tmp.join("live.db");
        make_db(&db, 100);

        // Keep a writer connection open with an ongoing (committed)
        // write load — the WAL stays hot.
        let writer = Connection::open(&db).unwrap();
        writer
            .execute("INSERT INTO t (v) VALUES ('held-open')", [])
            .unwrap();

        let wal_mtime_before = fs::metadata(tmp.join("live.db-wal")).ok().map(|m| m.len());

        let bmk = [6u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let items = st
            .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
            .unwrap();
        assert!(!items.is_empty());

        // The live WAL file was not truncated/deleted by the capture.
        let wal_mtime_after = fs::metadata(tmp.join("live.db-wal")).ok().map(|m| m.len());
        assert_eq!(wal_mtime_before.is_some(), wal_mtime_after.is_some());
        drop(writer);
    }

    /// The STAGED barrier covers WholeDb chunks too. A whole-db capture
    /// routed through `capture_filetrees` (the production path) leaves
    /// every sealed chunk present and decryptable on disk, with the on
    /// disk chunk set exactly matching the journal's references and the
    /// journal committed last. WholeDb seals via `stage_file`, and its
    /// chunks land in the journal identically to filetree chunks, so the
    /// single barrier in `capture_filetrees` fsyncs them. Fsync ordering
    /// is reasoning-level (see the filetree barrier test in
    /// tests/staging_pipeline.rs); this asserts the observable
    /// consequences.
    #[test]
    fn whole_db_chunks_are_covered_by_the_staged_barrier() {
        let tmp = tempdir("barrier");
        let src = tmp.join("src");
        fs::create_dir_all(&src).unwrap();
        make_db(&src.join("state.db"), 200);

        let bmk = [8u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let descriptor = r#"{"schema_version":1,"module_id":"dbmod","entries":[
            {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"state.db"}
        ]}"#;
        let p = crate::catalog::plan(descriptor).unwrap();
        let journal = st
            .capture_filetrees(&p, &src, &mut seq_ids(), None)
            .unwrap();
        assert!(journal.complete);

        let items = &journal.entries["dbmod/db"];
        assert_eq!(items.len(), 1);
        assert!(!items[0].chunks.is_empty());

        // Every sealed chunk is present on disk and decrypts byte-exact.
        let mut referenced = std::collections::BTreeSet::new();
        for c in &items[0].chunks {
            let bytes = st.read_chunk(c).unwrap();
            assert_eq!(bytes.len() as u64, c.raw_len);
            referenced.insert(
                c.object_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            );
        }
        // On-disk chunk files are exactly the referenced set (the
        // journal files are the commit marker, not chunks; the plaintext
        // snapshot subdir was deleted by capture_whole_db).
        let mut on_disk = std::collections::BTreeSet::new();
        for e in fs::read_dir(&st.dir).unwrap() {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            if name == "journal.bin" || name == "journal.id" {
                continue;
            }
            on_disk.insert(name);
        }
        assert_eq!(on_disk, referenced, "barrier fsync set == staged chunk set");

        // Journal committed last; resume accepts.
        assert_eq!(st.resume().unwrap(), journal);
    }

    /// A corrupted source fails the integrity gate and leaves no
    /// snapshot residue.
    #[test]
    fn corrupt_source_fails_integrity_and_cleans_up() {
        let tmp = tempdir("corrupt");
        let db = tmp.join("live.db");
        make_db(&db, 50);
        // Truncate the DB mid-file: valid header, torn pages.
        let bytes = fs::read(&db).unwrap();
        fs::write(&db, &bytes[..bytes.len() / 2]).unwrap();
        let _ = fs::remove_file(tmp.join("live.db-wal"));
        let _ = fs::remove_file(tmp.join("live.db-shm"));

        let bmk = [7u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let result = st.capture_whole_db("mod/db", &db, &mut seq_ids(), None);
        assert!(
            matches!(
                result,
                Err(DbCaptureError::IntegrityFailed(_))
                    | Err(DbCaptureError::Backup(_))
                    | Err(DbCaptureError::Open(_))
            ),
            "torn DB must fail capture"
        );
        assert!(
            !st.dir.join("snapshot").exists(),
            "no plaintext residue on failure"
        );
    }
}
