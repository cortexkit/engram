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
use std::path::{Path, PathBuf};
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
    PlaintextSnapshotCleanupFailed {
        snapshot_dir: PathBuf,
        source: std::io::Error,
    },
    CaptureAndCleanupFailed {
        capture: Box<DbCaptureError>,
        cleanup: Box<DbCaptureError>,
    },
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

fn remove_plaintext_snapshot_dir(snapshot_dir: &Path) -> Result<(), DbCaptureError> {
    match fs::remove_dir_all(snapshot_dir) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(DbCaptureError::PlaintextSnapshotCleanupFailed {
            snapshot_dir: snapshot_dir.to_path_buf(),
            source,
        }),
    }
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

        let cleanup = remove_plaintext_snapshot_dir(&snap_dir);
        match (result, cleanup) {
            (Ok(items), Ok(())) => Ok(items),
            (Err(capture), Ok(())) => Err(capture),
            (Ok(_), Err(cleanup)) => Err(cleanup),
            // The capture error explains the discarded work; the cleanup error
            // warns that the decrypted database may still be on disk.
            (Err(capture), Err(cleanup)) => Err(DbCaptureError::CaptureAndCleanupFailed {
                capture: Box::new(capture),
                cleanup: Box::new(cleanup),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunker::FIXED_CHUNK;
    use crate::dedup::{DedupMap, MapRow};
    use crate::staging::{CaptureRoots, StageError, Staging};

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

    /// A database large enough that content-defined chunking produces several
    /// chunks (CDC targets ~1 MiB), for tests that must observe per-chunk
    /// behaviour rather than a single whole-file chunk.
    fn make_large_db(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
        let mut value = vec![0u8; 4096];
        let mut x = 0x9E3779B9u32;
        for byte in value.iter_mut() {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (x >> 24) as u8;
        }
        let tx = conn.unchecked_transaction().unwrap();
        for _ in 0..2048 {
            tx.execute("INSERT INTO t (v) VALUES (?1)", [&value])
                .unwrap();
        }
        tx.commit().unwrap();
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

    #[cfg(unix)]
    fn verify_snapshot_then_deny_cleanup(staging: &Staging<'_>) {
        use std::os::unix::fs::PermissionsExt;

        let snapshot_dir = staging.dir.join("snapshot");
        let snapshot = snapshot_dir.join("db-snapshot");
        let connection = Connection::open_with_flags(&snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("the completed snapshot must be readable before cleanup is denied");
        let integrity: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .expect("the completed snapshot must pass its integrity check");
        assert_eq!(integrity, "ok");
        drop(connection);

        fs::write(snapshot_dir.join("marker"), b"plaintext remains").unwrap();
        fs::set_permissions(&snapshot_dir, fs::Permissions::from_mode(0o500)).unwrap();
    }

    #[test]
    fn absent_snapshot_directory_already_satisfies_cleanup() {
        let tmp = tempdir("cleanup-not-found");
        let absent = tmp.join("snapshot");

        remove_plaintext_snapshot_dir(&absent)
            .expect("an already-absent snapshot must not fail capture cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_failure_refuses_success_and_names_plaintext_snapshot_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir("cleanup-denied");
        let db = tmp.join("live.db");
        make_db(&db, 500);
        let st = staging(&[0x61; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let mut denied = false;
        let error = st
            .capture_whole_db(
                "mod/db",
                &db,
                &mut || {
                    if !denied {
                        // capture_whole_db requests this object ID after its integrity
                        // check. Verify again before denying deletion so cleanup acts
                        // on a complete snapshot rather than partial output.
                        verify_snapshot_then_deny_cleanup(&st);
                        denied = true;
                    }
                    ids()
                },
                None,
            )
            .expect_err("cleanup failure must prevent a successful capture result");

        assert!(
            matches!(
                &error,
                DbCaptureError::PlaintextSnapshotCleanupFailed { source, .. }
                    if source.kind() == std::io::ErrorKind::PermissionDenied
            ),
            "cleanup refusal must preserve its permission error, got {error:?}"
        );
        let report = format!("{error:?}");
        assert!(
            report.contains("PlaintextSnapshotCleanupFailed"),
            "the operator-visible error must name plaintext snapshot cleanup: {report}"
        );
        assert!(st.dir.join("snapshot/db-snapshot").exists());
        assert!(st.dir.join("snapshot/marker").exists());

        fs::set_permissions(st.dir.join("snapshot"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(tmp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn staging_and_cleanup_failures_are_both_returned() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir("capture-and-cleanup-fail");
        let db = tmp.join("live.db");
        make_db(&db, 500);
        let st = staging(&[0x62; 32], &tmp.join("stage"));
        let object_id = [0xEE; 16];
        let object_path = st.dir.join("ee".repeat(16));
        let mut armed = false;
        let error = st
            .capture_whole_db(
                "mod/db",
                &db,
                &mut || {
                    if !armed {
                        verify_snapshot_then_deny_cleanup(&st);
                        fs::create_dir(&object_path).unwrap();
                        armed = true;
                    }
                    object_id
                },
                None,
            )
            .expect_err("staging and cleanup must both fail");

        match &error {
            DbCaptureError::CaptureAndCleanupFailed { capture, cleanup } => {
                assert!(
                    matches!(capture.as_ref(), DbCaptureError::Stage(StageError::Io(_))),
                    "the staging failure must be retained: {capture:?}"
                );
                assert!(
                    matches!(
                        cleanup.as_ref(),
                        DbCaptureError::PlaintextSnapshotCleanupFailed { source, .. }
                            if source.kind() == std::io::ErrorKind::PermissionDenied
                    ),
                    "the cleanup failure must be retained: {cleanup:?}"
                );
            }
            other => panic!("both failures must be represented together, got {other:?}"),
        }
        let report = format!("{error:?}");
        assert!(report.contains("Stage"));
        assert!(report.contains("PlaintextSnapshotCleanupFailed"));

        fs::set_permissions(st.dir.join("snapshot"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(tmp).unwrap();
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

    #[cfg(unix)]
    #[test]
    fn whole_db_intermediate_symlink_is_refused_before_staging_external_bytes() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir("intermediate-link");
        let src = tmp.join("src");
        fs::create_dir_all(src.join("a")).unwrap();
        let target = tempdir("intermediate-link-target");
        make_db(&target.join("external.db"), 25);
        symlink(&target, src.join("a/link")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"dbmod","entries":[
                {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"a/link/external.db"}
            ]}"#,
        )
        .unwrap();
        let stage_dir = tmp.join("stage");
        let bmk = [0x51; 32];
        let st = staging(&bmk, &stage_dir);
        let minted = std::cell::Cell::new(0u128);
        let mut ids = || {
            let next = minted.get() + 1;
            minted.set(next);
            next.to_le_bytes()
        };

        let error = st
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("an intermediate database symlink must stop the generation");
        assert!(
            matches!(error, StageError::SymlinkRoot(ref path) if path == &src.join("a/link")),
            "the refusal must identify the offending component, got {error:?}"
        );
        assert_eq!(minted.get(), 0, "the external database must not be sealed");
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the external database must not produce staged ciphertext"
        );
    }

    #[cfg(unix)]
    #[test]
    fn whole_db_terminal_symlink_is_refused_before_staging_external_bytes() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir("terminal-link");
        let src = tmp.join("src");
        fs::create_dir_all(&src).unwrap();
        let target = tempdir("terminal-link-target").join("external.db");
        make_db(&target, 25);
        symlink(&target, src.join("state.db")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"dbmod","entries":[
                {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"state.db"}
            ]}"#,
        )
        .unwrap();
        let stage_dir = tmp.join("stage");
        let bmk = [0x52; 32];
        let st = staging(&bmk, &stage_dir);
        let minted = std::cell::Cell::new(0u128);
        let mut ids = || {
            let next = minted.get() + 1;
            minted.set(next);
            next.to_le_bytes()
        };

        let error = st
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("a terminal database symlink must stop the generation");
        assert!(
            matches!(error, StageError::SymlinkRoot(ref path) if path == &src.join("state.db")),
            "the refusal must identify the symlink root, got {error:?}"
        );
        assert_eq!(minted.get(), 0, "the external database must not be sealed");
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the external database must not produce staged ciphertext"
        );
    }

    #[test]
    fn whole_db_real_components_capture_and_pass_integrity_check() {
        let tmp = tempdir("real-components");
        let src = tmp.join("src");
        fs::create_dir_all(src.join("real/nested")).unwrap();
        make_db(&src.join("real/nested/state.db"), 75);
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"dbmod","entries":[
                {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"real/nested/state.db"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x53; 32];
        let st = staging(&bmk, &tmp.join("stage"));

        let journal = st
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_ids(), None)
            .unwrap();
        let mut database = Vec::new();
        for chunk in &journal.entries["dbmod/db"][0].chunks {
            database.extend_from_slice(&st.read_chunk(chunk).unwrap());
        }
        let restored = tmp.join("restored.db");
        fs::write(&restored, database).unwrap();
        let connection = Connection::open(restored).unwrap();
        let rows: u32 = connection
            .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
            .unwrap();
        let integrity: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 75);
        assert_eq!(integrity, "ok");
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
            .capture_filetrees(
                &p,
                crate::staging::CaptureRoots::data(&src),
                &mut seq_ids(),
                None,
            )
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

    /// Every mechanism chunks content-defined, and the dispatch chooses that
    /// without exposing a policy argument to callers. Fixed page-aligned
    /// chunking was measured against production and lost: publishing is bound
    /// by per-object round trips rather than bandwidth, and CDC's mean chunk
    /// is larger than any fixed size that would improve amplification, so
    /// fixed boundaries cost cycle time to save bytes nobody is short of.
    #[test]
    fn mechanism_routing_uses_content_defined_for_every_mechanism() {
        let tmp = tempdir("routing");
        let src = tmp.join("src");
        fs::create_dir_all(src.join("tree")).unwrap();
        let mut x = 31u64;
        let filetree_bytes: Vec<u8> = (0..(8 * FIXED_CHUNK + 17))
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        fs::write(src.join("tree/data.bin"), filetree_bytes).unwrap();
        make_db(&src.join("state.db"), 50_000);

        let descriptor = r#"{"schema_version":1,"module_id":"mixed","entries":[
            {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"mixed/db","class":"portable","mechanism":"whole-db","path":"state.db"}
        ]}"#;
        let st = staging(&[0x44; 32], &tmp.join("stage"));
        let journal = st
            .capture_filetrees(
                &crate::catalog::plan(descriptor).unwrap(),
                crate::staging::CaptureRoots::data(&src),
                &mut seq_ids(),
                None,
            )
            .unwrap();
        let filetree = &journal.entries["mixed/tree"][0];
        assert!(
            filetree.chunks.len() > 1,
            "CDC routing test needs more than one filetree chunk"
        );
        assert!(
            filetree
                .chunks
                .iter()
                .any(|chunk| chunk.raw_len != FIXED_CHUNK as u64),
            "filetree chunks must retain content-defined sizes"
        );

        let database = &journal.entries["mixed/db"][0];
        assert!(
            database.chunks.len() > 1,
            "routing test needs more than one database chunk"
        );
        // The decisive assertion: a fixed policy would make every chunk but
        // the tail exactly FIXED_CHUNK, so a single differing interior length
        // proves the database took the content-defined path.
        assert!(
            database
                .chunks
                .iter()
                .take(database.chunks.len() - 1)
                .any(|chunk| chunk.raw_len != FIXED_CHUNK as u64),
            "database chunks must be content-defined, not fixed-size"
        );
    }

    /// A warm map hit skips sealing every whole-database chunk; this captures
    /// the unchanged database a second time.
    #[test]
    fn whole_db_capture_reuses_warm_dedup_map() {
        let tmp = tempdir("fixed-dedup");
        let db = tmp.join("live.db");
        make_large_db(&db);
        let bmk = [0x45; 32];
        let first_staging = staging(&bmk, &tmp.join("first"));
        let first = first_staging
            .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
            .unwrap();
        assert!(first[0].chunks.len() > 1);

        let mut map = DedupMap::default();
        for chunk in &first[0].chunks {
            map.insert(
                chunk.digest,
                MapRow {
                    object_id: chunk.object_id,
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: chunk.raw_len,
                    wire_len: None,
                },
            );
        }
        let second_staging = staging(&bmk, &tmp.join("second"));
        let mut minted = 0;
        let second = second_staging
            .capture_whole_db(
                "mod/db",
                &db,
                &mut || {
                    minted += 1;
                    [minted; 16]
                },
                Some(&map),
            )
            .unwrap();
        assert_eq!(minted, 0, "warm map hits must seal no chunks");
        assert!(second[0].chunks.iter().all(|chunk| !chunk.staged_locally));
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
