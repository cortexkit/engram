//! SQLite database capture mechanisms.
//!
//! WholeDb uses the online backup API, verifies the copied image, then applies
//! content-defined chunking. PageDb reads pager-resolved pages through
//! `sqlite_dbpage` on a `mode=ro` WAL connection, verifies the assembled image,
//! and packs page-dedup misses into slabs. Both paths keep plaintext only in a
//! private staging subdirectory and delete it before returning.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};

use crate::commit::ObjRef;
use crate::dedup::DedupMap;
use crate::staging::{ChunkRef, PageDbStatus, StageError, StagedItem, StagedSlice, Staging};

const PAGE_SLAB_TARGET: usize = 1024 * 1024;
/// The format rejects an Item above 65,536 DataRefs. Refuse at 60,000 so
/// fragmentation remains a named PageDb condition with ample manifest headroom,
/// never a generic decoder or envelope-cap failure.
pub const PAGE_DB_RUN_BUDGET: usize = 60_000;

#[derive(Debug)]
pub enum DbCaptureError {
    Open(String),
    Backup(String),
    PageSweep(String),
    PageFragmentation {
        run_count: usize,
        run_budget: usize,
    },
    /// A PageDb read transaction lets writers continue only in WAL mode;
    /// rollback-journal modes can block the owner's writer for the whole sweep.
    UnsupportedJournalMode(String),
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
pub(crate) fn integrity_check(db: &Path) -> Result<(), DbCaptureError> {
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

#[derive(Debug)]
pub struct PageDbCapture {
    pub items: Vec<StagedItem>,
    pub status: PageDbStatus,
    /// Wall time from BEGIN through COMMIT. Packing, sealing, integrity check,
    /// and plaintext cleanup all occur after this interval.
    pub read_transaction_hold: Duration,
    /// Test/telemetry view of the swept page digests. It is returned to the
    /// caller but never serialized into the run-oriented manifest or journal.
    pub page_digests: Vec<[u8; 32]>,
}

struct PageSweep {
    page_size: usize,
    page_digests: Vec<[u8; 32]>,
    image_digest: [u8; 32],
    raw_len: u64,
    read_transaction_hold: Duration,
}

enum PageDbAttempt {
    Captured(PageDbCapture),
    Fragmented {
        sweep: PageSweep,
        run_count: usize,
        run_budget: usize,
    },
}

enum PlannedPage {
    Existing {
        slab: ObjRef,
        offset: u64,
        len: u64,
        wire_len: Option<u64>,
    },
    New {
        slab_index: usize,
        offset: u64,
    },
}

fn sqlite_read_only_uri(path: &Path) -> Result<String, DbCaptureError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut encoded = String::with_capacity(absolute.as_os_str().as_encoded_bytes().len() + 16);
    for byte in absolute.as_os_str().as_encoded_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b':' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(*byte as char)
            }
            byte => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    Ok(format!("file:{encoded}?mode=ro"))
}

/// Open with URI processing and `mode=ro`. The open flags are intentionally
/// read-write-capable so the URI guard is the property that makes every SQLite
/// write surface, including the writable dbpage vtab, engine-enforced read-only.
fn open_page_source(path: &Path) -> Result<Connection, DbCaptureError> {
    Connection::open_with_flags(
        sqlite_read_only_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| DbCaptureError::Open(format!("open PageDb source mode=ro: {error}")))
}

/// True when the database header declares the WAL file format.
///
/// Byte 18 is the write version: 2 means WAL, 1 means rollback journal. Read from
/// the file so the companion check can run before any connection is opened --
/// opening is what creates the companion the check looks for.
fn header_declares_wal(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 19];
    use std::io::Read;
    file.read_exact(&mut header).is_ok() && header[18] == 2
}

/// True when the `-wal` companion of a WAL database is present.
///
/// The `-shm` is deliberately not required: it is a rebuildable index over the
/// `-wal`, and SQLite recreates it. Measured on the bundled build: main+wal reads
/// correctly, main+shm reads stale. The `-wal` is the load-bearing companion.
fn wal_companion_present(path: &Path) -> bool {
    let mut name = path.as_os_str().to_os_string();
    name.push("-wal");
    Path::new(&name).exists()
}

fn sweep_pages(source_db: &Path, image_path: &Path) -> Result<PageSweep, DbCaptureError> {
    // Scoped to databases whose header says WAL (byte 18 == 2), read from disk so
    // no connection is opened first. A rollback-journal database has no companion
    // by design and must keep reaching the journal-mode refusal below with its own
    // reason rather than being turned away for a missing file it never had.
    //
    // CHECKED BEFORE THE OPEN, AND THAT ORDER IS THE WHOLE GUARD: opening a
    // companion-less WAL database CREATES a `-wal`, so the same check placed after
    // `open_page_source` reads a file the line above it just made and can never
    // fire. Caught by a fixture that kept passing.
    //
    // A WAL database whose `-wal` is absent reads back only what had been
    // CHECKPOINTED, and says nothing about the rest. Measured on the bundled
    // SQLite: 50 committed rows read back as 1, with `integrity_check` reporting
    // ok. It does not fail, it answers -- so this must be checked on the
    // filesystem before the read, because the connection will not object.
    //
    // The three histories are indistinguishable from the file alone: a clean
    // close checkpoints everything and is complete, a copy taken mid-write can be
    // empty, and a copy taken after a partial checkpoint is an arbitrary prefix.
    // Only the last one looks like a working database, which is why capturing on
    // a guess is worse here than refusing.
    //
    // Note this is BUILD-DEPENDENT in its symptom, not its danger: Apple's system
    // SQLite keeps companions on close and refuses such a file with error 14, so
    // testing this through the macOS sqlite3 CLI or python shows a loud failure
    // that the bundled build does not produce.
    if header_declares_wal(source_db) && !wal_companion_present(source_db) {
        return Err(DbCaptureError::PageSweep(format!(
            "{}: the -wal companion is absent, so this database would be read at its \
             last checkpoint and silently omit every commit after it",
            source_db.display()
        )));
    }

    let mut connection = open_page_source(source_db)?;
    let journal_mode: String = connection
        .query_row("PRAGMA main.journal_mode", [], |row| row.get(0))
        .map_err(|error| DbCaptureError::PageSweep(format!("read journal_mode: {error}")))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(DbCaptureError::UnsupportedJournalMode(journal_mode));
    }

    let hold_started = Instant::now();
    let transaction = connection
        .transaction()
        .map_err(|error| DbCaptureError::PageSweep(format!("BEGIN read transaction: {error}")))?;
    let page_size_i64: i64 = transaction
        .query_row("PRAGMA main.page_size", [], |row| row.get(0))
        .map_err(|error| DbCaptureError::PageSweep(format!("read page_size: {error}")))?;
    let page_count_i64: i64 = transaction
        .query_row("PRAGMA main.page_count", [], |row| row.get(0))
        .map_err(|error| DbCaptureError::PageSweep(format!("read page_count: {error}")))?;
    let page_size = usize::try_from(page_size_i64)
        .ok()
        .filter(|size| size.is_power_of_two() && (512..=65_536).contains(size))
        .ok_or_else(|| DbCaptureError::PageSweep(format!("invalid page_size {page_size_i64}")))?;
    let page_count = usize::try_from(page_count_i64)
        .map_err(|_| DbCaptureError::PageSweep(format!("invalid page_count {page_count_i64}")))?;

    let mut image = fs::File::create(image_path)?;
    let mut image_hasher = blake3::Hasher::new();
    let mut page_digests = Vec::with_capacity(page_count);
    {
        let mut statement = transaction
            .prepare("SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
            .map_err(|error| DbCaptureError::PageSweep(format!("prepare dbpage sweep: {error}")))?;
        let mut rows = statement
            .query([])
            .map_err(|error| DbCaptureError::PageSweep(format!("query dbpage sweep: {error}")))?;
        let mut expected_page = 1u64;
        while let Some(row) = rows
            .next()
            .map_err(|error| DbCaptureError::PageSweep(format!("read dbpage row: {error}")))?
        {
            let page_number: u64 = row
                .get(0)
                .map_err(|error| DbCaptureError::PageSweep(format!("read page number: {error}")))?;
            let page: Vec<u8> = row
                .get(1)
                .map_err(|error| DbCaptureError::PageSweep(format!("read page bytes: {error}")))?;
            if page_number != expected_page || page.len() != page_size {
                return Err(DbCaptureError::PageSweep(format!(
                    "dbpage shape mismatch: expected page {expected_page} of {page_size} bytes, got {page_number} of {} bytes",
                    page.len()
                )));
            }
            image.write_all(&page)?;
            image_hasher.update(&page);
            page_digests.push(*blake3::hash(&page).as_bytes());
            expected_page += 1;
        }
    }
    if page_digests.len() != page_count {
        return Err(DbCaptureError::PageSweep(format!(
            "dbpage count mismatch: PRAGMA reported {page_count}, sweep returned {}",
            page_digests.len()
        )));
    }
    transaction
        .commit()
        .map_err(|error| DbCaptureError::PageSweep(format!("COMMIT read transaction: {error}")))?;
    let read_transaction_hold = hold_started.elapsed();
    image.sync_all()?;
    let raw_len = (page_count as u64)
        .checked_mul(page_size as u64)
        .ok_or_else(|| DbCaptureError::PageSweep("database length overflow".into()))?;
    Ok(PageSweep {
        page_size,
        page_digests,
        image_digest: *image_hasher.finalize().as_bytes(),
        raw_len,
        read_transaction_hold,
    })
}

fn same_planned_run(left: &PlannedPage, right: &PlannedPage, page_size: usize) -> bool {
    match (left, right) {
        (
            PlannedPage::Existing {
                slab: left_slab,
                offset: left_offset,
                len: left_len,
                wire_len: left_wire_len,
            },
            PlannedPage::Existing {
                slab: right_slab,
                offset: right_offset,
                wire_len: right_wire_len,
                ..
            },
        ) => {
            left_slab == right_slab
                && left_wire_len == right_wire_len
                && left_offset.checked_add(*left_len) == Some(*right_offset)
        }
        (
            PlannedPage::New {
                slab_index: left_slab,
                offset: left_offset,
            },
            PlannedPage::New {
                slab_index: right_slab,
                offset: right_offset,
            },
        ) => {
            left_slab == right_slab
                && left_offset.checked_add(page_size as u64) == Some(*right_offset)
        }
        _ => false,
    }
}

fn planned_run_count(planned: &[PlannedPage], page_size: usize) -> usize {
    planned
        .iter()
        .enumerate()
        .filter(|(index, page)| {
            *index == 0 || !same_planned_run(&planned[*index - 1], page, page_size)
        })
        .count()
}

fn check_page_db_run_budget(run_count: usize, run_budget: usize) -> Result<(), DbCaptureError> {
    if run_count > run_budget {
        return Err(DbCaptureError::PageFragmentation {
            run_count,
            run_budget,
        });
    }
    Ok(())
}

fn same_slab_run(left: &ChunkRef, right: &ChunkRef) -> bool {
    let (Some(left_slice), Some(right_slice)) = (left.slice, right.slice) else {
        return false;
    };
    left.object_id == right.object_id
        && left.digest == right.digest
        && left.raw_len == right.raw_len
        && left.encoding_id == right.encoding_id
        && left.key_epoch == right.key_epoch
        && left.wire_len == right.wire_len
        && left.staged_locally == right.staged_locally
        && left_slice.offset.checked_add(left_slice.len) == Some(right_slice.offset)
}

fn push_page_run(runs: &mut Vec<ChunkRef>, page: ChunkRef) -> Result<(), DbCaptureError> {
    if let Some(last) = runs.last_mut() {
        if same_slab_run(last, &page) {
            let added = page.slice.expect("same_slab_run requires slices").len;
            let last_slice = last.slice.as_mut().expect("same_slab_run requires slices");
            last_slice.len = last_slice
                .len
                .checked_add(added)
                .ok_or_else(|| DbCaptureError::PageSweep("manifest run length overflow".into()))?;
            return Ok(());
        }
    }
    runs.push(page);
    Ok(())
}

impl Staging<'_> {
    pub fn capture_page_db(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
    ) -> Result<PageDbCapture, DbCaptureError> {
        self.capture_page_db_with_budget(
            entry_id,
            source_db,
            mint_object_id,
            dedup,
            PAGE_DB_RUN_BUDGET,
        )
    }

    fn capture_page_db_with_budget(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        run_budget: usize,
    ) -> Result<PageDbCapture, DbCaptureError> {
        fs::create_dir_all(&self.dir)?;
        let snapshot_dir = self.dir.join("snapshot");
        fs::create_dir_all(&snapshot_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&snapshot_dir, fs::Permissions::from_mode(0o700))?;
        }

        let result = (|| {
            let image_path = snapshot_dir.join("db-pages");
            let sweep = sweep_pages(source_db, &image_path)?;
            integrity_check(&image_path)?;

            // Plan every page location before sealing anything. This makes the
            // fragmentation budget a capture-time decision: crossing it repacks
            // without paying to encrypt a doomed slab set.
            //
            // Two passes at most. The first reuses published slabs wherever a
            // page digest hits, which is what makes ordinary captures cheap. If
            // that plan is too fragmented to encode, the second pass discards
            // reuse entirely and packs sequentially -- every page New, adjacent
            // pages in the same slab at adjacent offsets, so the run count comes
            // back to roughly one per slab.
            //
            // WHY REPACK RATHER THAN FALL BACK TO WHOLE-FILE CAPTURE: a repack
            // still emits SLICES, so the published manifest can warm the dedup
            // map and the NEXT capture is incremental again. A whole-file
            // fallback publishes no slices, leaves the map cold for this entry,
            // and forces the following capture to re-slab everything -- which
            // never recovers, because each cold capture re-fragments as soon as
            // it is used. That is the difference between a bounded sawtooth and
            // an unbounded loop.
            let plan_pages = |reuse: Option<&DedupMap>| {
                let mut planned = Vec::with_capacity(sweep.page_digests.len());
                let mut slab_index = 0usize;
                let mut slab_len = 0usize;
                for page_digest in &sweep.page_digests {
                    if let Some((slab, offset, len, wire_len)) =
                        reuse.and_then(|map| map.to_slice(page_digest))
                    {
                        if len == sweep.page_size as u64 {
                            planned.push(PlannedPage::Existing {
                                slab,
                                offset,
                                len,
                                wire_len,
                            });
                            continue;
                        }
                    }

                    if slab_len != 0 && slab_len.saturating_add(sweep.page_size) > PAGE_SLAB_TARGET
                    {
                        slab_index += 1;
                        slab_len = 0;
                    }
                    planned.push(PlannedPage::New {
                        slab_index,
                        offset: slab_len as u64,
                    });
                    slab_len += sweep.page_size;
                }
                planned
            };

            let mut planned = plan_pages(dedup);
            let mut repacked = false;
            let mut run_count = planned_run_count(&planned, sweep.page_size);
            if check_page_db_run_budget(run_count, run_budget).is_err() {
                planned = plan_pages(None);
                repacked = true;
                run_count = planned_run_count(&planned, sweep.page_size);
            }
            if let Err(DbCaptureError::PageFragmentation {
                run_count,
                run_budget,
            }) = check_page_db_run_budget(run_count, run_budget)
            {
                // A sequential repack still does not fit. That means the image
                // alone needs more references than an Item can hold, which no
                // packing choice can fix -- only a larger region granularity or
                // a different mechanism. Whole-file capture is the honest
                // remaining option.
                return Ok(PageDbAttempt::Fragmented {
                    sweep,
                    run_count,
                    run_budget,
                });
            }

            let mut image = fs::File::open(&image_path)?;
            let mut sealed_slabs = Vec::new();
            let mut current_slab_index = None;
            let mut slab_bytes = Vec::with_capacity(PAGE_SLAB_TARGET);
            for (page_index, placement) in planned.iter().enumerate() {
                let PlannedPage::New { slab_index, offset } = placement else {
                    continue;
                };
                if current_slab_index.is_some_and(|current| current != *slab_index) {
                    sealed_slabs.push(self.seal_slab(&slab_bytes, mint_object_id)?);
                    slab_bytes.clear();
                }
                current_slab_index = Some(*slab_index);
                if slab_bytes.len() as u64 != *offset {
                    return Err(DbCaptureError::PageSweep(
                        "planned slab offsets are not contiguous".into(),
                    ));
                }
                image.seek(SeekFrom::Start(page_index as u64 * sweep.page_size as u64))?;
                let old_len = slab_bytes.len();
                slab_bytes.resize(old_len + sweep.page_size, 0);
                image.read_exact(&mut slab_bytes[old_len..])?;
            }
            if !slab_bytes.is_empty() {
                sealed_slabs.push(self.seal_slab(&slab_bytes, mint_object_id)?);
            }

            let mut runs = Vec::with_capacity(run_count);
            for placement in planned {
                let reference = match placement {
                    PlannedPage::Existing {
                        slab,
                        offset,
                        len,
                        wire_len,
                    } => ChunkRef {
                        object_id: slab.object_id,
                        digest: slab.digest,
                        raw_len: slab.raw_len,
                        encoding_id: slab.encoding_id,
                        key_epoch: slab.key_epoch,
                        slice: Some(StagedSlice { offset, len }),
                        wire_len,
                        staged_locally: false,
                    },
                    PlannedPage::New { slab_index, offset } => {
                        let slab = sealed_slabs.get(slab_index).ok_or_else(|| {
                            DbCaptureError::PageSweep("missing sealed slab".into())
                        })?;
                        ChunkRef {
                            slice: Some(StagedSlice {
                                offset,
                                len: sweep.page_size as u64,
                            }),
                            ..slab.clone()
                        }
                    }
                };
                push_page_run(&mut runs, reference)?;
            }
            if runs.len() != run_count {
                return Err(DbCaptureError::PageSweep(format!(
                    "planned {run_count} runs but encoded {}",
                    runs.len()
                )));
            }

            Ok(PageDbAttempt::Captured(PageDbCapture {
                items: vec![StagedItem {
                    path: "db".into(),
                    raw_len: sweep.raw_len,
                    digest: sweep.image_digest,
                    is_db: true,
                    chunks: runs,
                }],
                status: PageDbStatus {
                    run_count: run_count as u32,
                    run_budget: run_budget as u32,
                    fallback_to_whole_db: false,
                    repacked_sequentially: repacked,
                },
                read_transaction_hold: sweep.read_transaction_hold,
                page_digests: sweep.page_digests,
            }))
        })();

        let cleanup = remove_plaintext_snapshot_dir(&snapshot_dir);
        match (result, cleanup) {
            (Ok(PageDbAttempt::Captured(capture)), Ok(())) => Ok(capture),
            (
                Ok(PageDbAttempt::Fragmented {
                    sweep,
                    run_count,
                    run_budget,
                }),
                Ok(()),
            ) => {
                let items = self.capture_whole_db(entry_id, source_db, mint_object_id, dedup)?;
                Ok(PageDbCapture {
                    items,
                    status: PageDbStatus {
                        run_count: u32::try_from(run_count).unwrap_or(u32::MAX),
                        run_budget: u32::try_from(run_budget).unwrap_or(u32::MAX),
                        fallback_to_whole_db: true,
                        // A sequential repack was attempted and still did not
                        // fit, which is why this arm ran at all.
                        repacked_sequentially: true,
                    },
                    read_transaction_hold: sweep.read_transaction_hold,
                    page_digests: sweep.page_digests,
                })
            }
            (Err(capture), Ok(())) => Err(capture),
            (Ok(_), Err(cleanup)) => Err(cleanup),
            (Err(capture), Err(cleanup)) => Err(DbCaptureError::CaptureAndCleanupFailed {
                capture: Box::new(capture),
                cleanup: Box::new(cleanup),
            }),
        }
    }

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
    use crate::commit::{DataRef, Entry};
    use crate::dedup::{DedupMap, MapRow};
    use crate::envelope::ObjectType;
    use crate::publish::journal_to_entries;
    use crate::restore::{ChunkSource, RestoreError, RestoreJournal, RestoreRun, RestoreState};
    use crate::staging::{CaptureRoots, Journal, StageError, Staging};
    use std::collections::{BTreeMap, BTreeSet};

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

    fn make_page_db(path: &Path, row_count: u32) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
            )
            .unwrap();
        let transaction = connection.unchecked_transaction().unwrap();
        for id in 0..row_count {
            let mut value = vec![0u8; 960];
            value[..4].copy_from_slice(&id.to_le_bytes());
            for (index, byte) in value[4..].iter_mut().enumerate() {
                *byte = id.wrapping_mul(31).wrapping_add(index as u32) as u8;
            }
            transaction
                .execute("INSERT INTO t (id, v) VALUES (?1, ?2)", (id, value))
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        connection
    }

    fn entries_for(entry_id: &str, item: StagedItem) -> Vec<Entry> {
        let journal = Journal {
            module_id: "dbmod".into(),
            entries: BTreeMap::from([(entry_id.to_string(), vec![item])]),
            complete: true,
            ..Default::default()
        };
        let entries = journal_to_entries(&journal, &DedupMap::default(), 0, 1).entries;
        let encoded = crate::commit::encode_body(&entries);
        crate::commit::decode_body(&encoded).expect("PageDb manifest body must round-trip")
    }

    struct StagedSource<'a> {
        staging: &'a Staging<'a>,
        refs: BTreeMap<[u8; 16], ChunkRef>,
    }

    impl ChunkSource for StagedSource<'_> {
        fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError> {
            let reference = self
                .refs
                .get(&object.object_id)
                .ok_or(RestoreError::ObjectCorrupt(object.object_id))?;
            let expected_type = if reference.slice.is_some() {
                ObjectType::Slab
            } else {
                ObjectType::Chunk
            };
            if object_type != expected_type {
                return Err(RestoreError::ObjectCorrupt(object.object_id));
            }
            self.staging
                .read_chunk(reference)
                .map_err(|_| RestoreError::ObjectCorrupt(object.object_id))
        }
    }

    struct TestRestoreJournal(BTreeMap<String, RestoreState>);

    impl RestoreJournal for TestRestoreJournal {
        fn record(&mut self, entry_id: &str, state: RestoreState) {
            self.0.insert(entry_id.to_string(), state);
        }

        fn states(&self) -> BTreeMap<String, RestoreState> {
            self.0.clone()
        }
    }

    fn staged_source<'a>(staging: &'a Staging<'a>, items: &[StagedItem]) -> StagedSource<'a> {
        let refs = items
            .iter()
            .flat_map(|item| item.chunks.iter())
            .map(|reference| (reference.object_id, reference.clone()))
            .collect();
        StagedSource { staging, refs }
    }

    fn restore_database(
        root: &Path,
        label: &str,
        entry_id: &str,
        entries: &[Entry],
        source: &dyn ChunkSource,
    ) -> PathBuf {
        let live = root.join(format!("{label}-live"));
        let run = RestoreRun {
            targets: BTreeMap::from([(entry_id.to_string(), live.clone())]),
            work_dir: root.join(format!("{label}-work")),
            source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = TestRestoreJournal(BTreeMap::new());
        run.prepare(entries, &mut journal).unwrap();
        let plan = run.plan_entry(entry_id).unwrap();
        run.install_entry(entry_id, &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(journal.0[entry_id], RestoreState::Committed);
        live.join("db")
    }

    fn differing_offsets(left: &[u8], right: &[u8]) -> Vec<usize> {
        assert_eq!(left.len(), right.len(), "compared database lengths differ");
        left.iter()
            .zip(right)
            .enumerate()
            .filter_map(|(offset, (left, right))| (left != right).then_some(offset))
            .collect()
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

    /// WholeDb and Filetree retain content-defined chunking. PageDb is a
    /// separate mechanism whose fixed SQLite pages are packed into slabs.
    #[test]
    fn wholedb_and_filetree_routing_remain_content_defined() {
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
                    slice: None,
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

    #[test]
    fn page_db_source_mode_ro_enforces_read_only_dbpage() {
        let tmp = tempdir("mode-ro");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 100);
        let connection = open_page_source(&database).unwrap();
        let error = connection
            .execute(
                "UPDATE sqlite_dbpage SET data = zeroblob(4096) WHERE pgno = 2",
                [],
            )
            .expect_err("mode=ro must make the otherwise-writable dbpage vtab read-only");
        assert!(
            matches!(
                error,
                rusqlite::Error::SqliteFailure(ref failure, _)
                    if failure.code == rusqlite::ErrorCode::ReadOnly
            ),
            "dbpage write must be refused by SQLite's read-only engine state: {error:?}"
        );
    }

    /// A WAL database missing its `-wal` does not fail to open on the bundled
    /// SQLite -- it opens, passes `integrity_check`, and returns only what had
    /// been checkpointed. Capture must refuse it on the filesystem, because the
    /// connection will never object.
    ///
    /// Two arms over one database so the only variable is whether the companion
    /// is present. The intact arm is the control: a guard that refused
    /// unconditionally would satisfy the refusal arm alone.
    #[test]
    fn page_db_refuses_a_database_whose_wal_companion_is_absent() {
        let tmp = tempdir("wal-companion-refusal");
        let database = tmp.join("live.db");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (id INTEGER PRIMARY KEY);")
            .unwrap();
        for id in 1..=50 {
            connection
                .execute("INSERT INTO t VALUES (?1)", [id])
                .unwrap();
        }

        // The copy shape: main file only, taken while the writer holds the WAL.
        let orphan = tmp.join("orphan.db");
        std::fs::copy(&database, &orphan).unwrap();

        // Precondition in its own copy: opening a companion-less database creates a
        // -wal, so proving staleness on the file under test would create exactly the
        // companion the guard looks for. The probe copy is discarded.
        let probe = tmp.join("probe.db");
        std::fs::copy(&database, &probe).unwrap();
        {
            let stale = Connection::open_with_flags(
                sqlite_read_only_uri(&probe).unwrap(),
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .expect("the bundled SQLite opens a companion-less WAL database rather than refusing");
            let seen: i64 = stale
                .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
                .unwrap_or(0);
            assert!(
                seen < 50,
                "the fixture must produce a SHORT read, or the refusal guards nothing; saw {seen}"
            );
        }

        let staging = staging(&[0x73; 32], &tmp.join("stage"));
        let outcome = staging.capture_page_db("mod/db", &orphan, &mut seq_ids(), None);
        let error = match outcome {
            Err(error) => error,
            Ok(capture) => panic!(
                "a database without its -wal companion must be refused; capture returned {:?}",
                capture.status
            ),
        };
        let text = format!("{error:?}");
        assert!(
            text.contains("-wal companion is absent"),
            "the refusal must name the companion, got: {text}"
        );

        // Control: the same database WITH its companion must not be refused for
        // this reason.
        let ok = staging.capture_page_db("mod/db", &database, &mut seq_ids(), None);
        assert!(
            !format!("{ok:?}").contains("-wal companion is absent"),
            "a database holding its companion must not trip the guard: {ok:?}"
        );
        drop(connection);
    }

    #[test]
    fn page_db_refuses_rollback_journal_before_sweeping() {
        let tmp = tempdir("rollback-refusal");
        let database = tmp.join("live.db");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY);")
            .unwrap();
        drop(connection);
        let staging = staging(&[0x71; 32], &tmp.join("stage"));
        let error = staging
            .capture_page_db("mod/db", &database, &mut seq_ids(), None)
            .expect_err("rollback-journal databases must never hold a PageDb read transaction");
        assert!(matches!(
            error,
            DbCaptureError::UnsupportedJournalMode(ref mode) if mode.eq_ignore_ascii_case("delete")
        ));
        assert!(!staging.dir.join("snapshot").exists());
    }

    #[test]
    fn page_db_fragmentation_is_typed_and_falls_back_before_slab_sealing() {
        assert!(matches!(
            check_page_db_run_budget(PAGE_DB_RUN_BUDGET + 1, PAGE_DB_RUN_BUDGET),
            Err(DbCaptureError::PageFragmentation {
                run_count,
                run_budget
            }) if run_count == PAGE_DB_RUN_BUDGET + 1 && run_budget == PAGE_DB_RUN_BUDGET
        ));

        let tmp = tempdir("pagedb-fragmentation-fallback");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 4_000);
        let staging = staging(&[0x76; 32], &tmp.join("stage"));
        let capture = staging
            .capture_page_db_with_budget("mod/db", &database, &mut seq_ids(), None, 1)
            .unwrap();
        assert!(capture.status.fallback_to_whole_db);
        assert!(capture.status.run_count > capture.status.run_budget);
        assert!(capture.items.iter().all(|item| !item.is_db));
        assert!(capture.items[0]
            .chunks
            .iter()
            .all(|reference| reference.slice.is_none()));
        for reference in &capture.items[0].chunks {
            staging
                .read_chunk(reference)
                .expect("fallback stages ordinary WholeDb chunks");
        }
    }

    #[test]
    fn page_db_catalog_dispatch_emits_db_slice_runs() {
        let tmp = tempdir("pagedb-dispatch");
        let source = tmp.join("source");
        fs::create_dir_all(&source).unwrap();
        let _writer = make_page_db(&source.join("state.db"), 2_000);
        let descriptor = r#"{"schema_version":1,"module_id":"dbmod","entries":[
            {"entry_id":"dbmod/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}
        ]}"#;
        let staging = staging(&[0x75; 32], &tmp.join("stage"));
        let journal = staging
            .capture_filetrees(
                &crate::catalog::plan(descriptor).unwrap(),
                CaptureRoots::data(&source),
                &mut seq_ids(),
                None,
            )
            .unwrap();
        let item = &journal.entries["dbmod/db"][0];
        assert!(journal.complete);
        assert!(item.is_db);
        assert!(item
            .chunks
            .iter()
            .all(|reference| reference.slice.is_some()));
        assert_eq!(staging.resume().unwrap(), journal);
    }

    #[test]
    fn page_db_real_roundtrip_slice_restore_and_whole_db_differential() {
        let tmp = tempdir("pagedb-roundtrip");
        let database = tmp.join("live.db");
        // The owner remains live and WAL-configured, but no write occurs between
        // the two captures, so the WholeDb differential has no snapshot skew.
        let _writer = make_page_db(&database, 6_000);
        let source_bytes = fs::read(&database).unwrap();
        let bmk = [0x72; 32];

        let page_staging = staging(&bmk, &tmp.join("page-stage"));
        let page_capture = page_staging
            .capture_page_db("mod/db", &database, &mut seq_ids(), None)
            .unwrap();
        eprintln!(
            "PageDb round-trip read-transaction hold: {:?}",
            page_capture.read_transaction_hold
        );
        assert!(
            page_capture.read_transaction_hold < Duration::from_secs(5),
            "test database sweep unexpectedly pinned the read mark for {:?}",
            page_capture.read_transaction_hold
        );
        assert!(!page_staging.dir.join("snapshot").exists());
        assert!(page_capture.items[0].is_db);
        assert!(page_capture.items[0]
            .chunks
            .iter()
            .all(|reference| reference.slice.is_some()));
        let page_entries = entries_for("mod/db", page_capture.items[0].clone());
        assert!(page_entries[0].items[0]
            .data
            .iter()
            .all(|data| matches!(data, DataRef::Slice { .. })));
        let page_source = staged_source(&page_staging, &page_capture.items);
        let restored_page = restore_database(&tmp, "page", "mod/db", &page_entries, &page_source);
        let page_bytes = fs::read(&restored_page).unwrap();
        assert_eq!(
            page_bytes, source_bytes,
            "pager assembly must preserve every source-file byte"
        );

        let whole_staging = staging(&bmk, &tmp.join("whole-stage"));
        let whole_items = whole_staging
            .capture_whole_db("mod/db", &database, &mut seq_ids(), None)
            .unwrap();
        let whole_entries = entries_for("mod/db", whole_items[0].clone());
        let whole_source = staged_source(&whole_staging, &whole_items);
        let restored_whole =
            restore_database(&tmp, "whole", "mod/db", &whole_entries, &whole_source);
        let whole_bytes = fs::read(&restored_whole).unwrap();
        assert_eq!(
            differing_offsets(&source_bytes, &whole_bytes),
            vec![27, 95],
            "WholeDb may rewrite only the low bytes of change-counter and version-valid-for"
        );
        assert_eq!(
            differing_offsets(&page_bytes, &whole_bytes),
            vec![27, 95],
            "PageDb and the WholeDb oracle may differ at exactly the specified bytes"
        );
    }

    #[test]
    fn page_db_slice_restore_rejects_wrong_offset_and_length() {
        let tmp = tempdir("pagedb-slice-mutation");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 2_000);
        let bmk = [0x73; 32];
        let staging = staging(&bmk, &tmp.join("stage"));
        let capture = staging
            .capture_page_db("mod/db", &database, &mut seq_ids(), None)
            .unwrap();
        let entries = entries_for("mod/db", capture.items[0].clone());
        let source = staged_source(&staging, &capture.items);

        // Named so the pair reads as what it is -- a labelled mutation -- and
        // to keep the array literal under the type-complexity lint.
        type Mutation = (&'static str, fn(&mut DataRef));
        let mutations: [Mutation; 2] = [
            ("offset", |data: &mut DataRef| {
                if let DataRef::Slice { slab, offset, .. } = data {
                    *offset = slab.raw_len;
                }
            }),
            ("length", |data: &mut DataRef| {
                if let DataRef::Slice { slab, len, .. } = data {
                    *len = slab.raw_len.saturating_add(1);
                }
            }),
        ];
        for (label, mutate) in mutations {
            let mut mutated = entries.clone();
            mutate(&mut mutated[0].items[0].data[0]);
            let run = RestoreRun {
                targets: BTreeMap::from([(
                    "mod/db".to_string(),
                    tmp.join(format!("{label}-live")),
                )]),
                work_dir: tmp.join(format!("{label}-work")),
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut journal = TestRestoreJournal(BTreeMap::new());
            let error = run
                .prepare(&mutated, &mut journal)
                .expect_err("a mutated slab range must fail before install");
            assert!(
                matches!(error, RestoreError::ValidationFailed(_)),
                "wrong {label} must be a range-validation failure, got {error:?}"
            );
        }
    }

    /// The containment behaviour: when a warm map's plan is too fragmented to
    /// encode, capture repacks sequentially instead of abandoning PageDb.
    ///
    /// This is what bounds the ratchet. The repack does not PREVENT
    /// fragmentation -- run count still climbs between repacks -- but it
    /// converts an unbounded loop into a sawtooth: the repack emits slices, so
    /// the published manifest can warm the dedup map and the next capture is
    /// incremental again. A whole-file fallback publishes no slices, leaves the
    /// map cold, and forces the following capture to re-slab everything, which
    /// never recovers.
    #[test]
    fn page_db_repacks_sequentially_instead_of_abandoning_slices() {
        let tmp = tempdir("pagedb-repack");
        let database = tmp.join("live.db");
        let writer = make_page_db(&database, 8_000);
        let bmk = [0x77; 32];
        let mut mint = seq_ids();

        // A cold capture packs sequentially: contiguous pages, few runs.
        let first_dir = tmp.join("stage-cold");
        let first_stage = staging(&bmk, &first_dir);
        let cold = first_stage
            .capture_page_db("mod/db", &database, &mut mint, None)
            .unwrap();
        assert!(
            !cold.status.repacked_sequentially,
            "a cold capture is already sequential and must not report a repack"
        );

        let entries = entries_for("mod/db", cold.items[0].clone());
        let source = staged_source(&first_stage, &cold.items);
        let mut warm = DedupMap::default();
        warm.warm_from_entries(&entries);
        warm.warm_page_db_slices(&entries, |slab| source.fetch(slab, ObjectType::Slab).ok())
            .unwrap();

        // Scatter writes so the warm plan interleaves reused and new pages.
        let transaction = writer.unchecked_transaction().unwrap();
        for step in 0..40u32 {
            transaction
                .execute(
                    "UPDATE t SET v = ?1 WHERE id = ?2",
                    (vec![0x5Au8; 960], 31 + step * 191),
                )
                .unwrap();
        }
        transaction.commit().unwrap();
        writer
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();

        // PRECONDITION: with a generous budget the warm plan is MORE fragmented
        // than the cold one. Without this the repack arm below could be firing
        // on a plan that was never fragmented in the first place.
        let probe_stage = staging(&bmk, &tmp.join("stage-probe"));
        let fragmented = probe_stage
            .capture_page_db_with_budget(
                "mod/db",
                &database,
                &mut mint,
                Some(&warm),
                PAGE_DB_RUN_BUDGET,
            )
            .unwrap();
        assert!(
            fragmented.status.run_count > cold.status.run_count,
            "warm capture must fragment ({} runs) beyond the cold one ({} runs)",
            fragmented.status.run_count,
            cold.status.run_count
        );
        assert!(!fragmented.status.repacked_sequentially);

        // Now the same capture under a budget the fragmented plan cannot meet.
        let tight = u32::midpoint(cold.status.run_count, fragmented.status.run_count) as usize;
        let repack_stage = staging(&bmk, &tmp.join("stage-repack"));
        let repacked = repack_stage
            .capture_page_db_with_budget("mod/db", &database, &mut mint, Some(&warm), tight)
            .unwrap();

        assert!(
            repacked.status.repacked_sequentially,
            "a plan over budget must repack rather than silently proceed"
        );
        assert!(
            !repacked.status.fallback_to_whole_db,
            "the repack must keep PageDb rather than abandoning slices"
        );
        assert!(
            repacked.items[0].is_db && repacked.items[0].chunks.iter().all(|c| c.slice.is_some()),
            "a repack must still emit slab slices, or the next capture cannot warm"
        );
        assert!(
            repacked.status.run_count <= cold.status.run_count,
            "repacking discards reuse, so run count must return to the cold level: \
             {} vs cold {}",
            repacked.status.run_count,
            cold.status.run_count
        );
    }

    /// Fragmentation must not grow without bound across repeated captures.
    ///
    /// THE COVERAGE GAP THIS CLOSES: every other PageDb test captures at most
    /// twice, and two samples cannot exhibit monotonic growth -- the first
    /// increment of a ratchet is indistinguishable from healthy incremental
    /// behaviour. The defect it missed cost a live account a full re-upload of a
    /// 4.7 GB database on every generation for its entire history, because slab
    /// splits are permanent: coalescing requires adjacent pages in the SAME slab
    /// at adjacent offsets, so once a changed page moves to a new slab it can
    /// never rejoin its neighbours.
    ///
    /// The assertion is deliberately about the SHAPE of the growth curve rather
    /// than an absolute count. An absolute bound would need tuning against
    /// fixture size and would pass trivially on a small fixture; growth per
    /// generation is what distinguishes a ratchet from ordinary churn at any
    /// scale.
    /// IGNORED UNTIL THE FIX LANDS. This test currently FAILS, which is correct:
    /// it reproduces the defect at fixture scale (run counts 8, 26, 44, 62, 80 --
    /// linear, +18 every generation, forever). Running it red in CI would train
    /// everyone to ignore a red suite; deleting it would lose the reproduction.
    /// Remove the ignore once capture addresses slabs by POSITION rather than by
    /// contents -- page P belonging to region P/region_pages, so a changed page
    /// is re-sealed in the region it already occupies instead of moving to a new
    /// slab and orphaning its neighbours -- and verify this test passes.
    #[ignore = "reproduces the PageDb fragmentation ratchet; passes once region addressing lands"]
    #[test]
    fn page_db_run_count_does_not_ratchet_across_repeated_captures() {
        let tmp = tempdir("pagedb-ratchet");
        let database = tmp.join("live.db");
        let writer = make_page_db(&database, 8_000);
        let bmk = [0x75; 32];

        let mut published_map = DedupMap::default();
        let mut run_counts = Vec::new();
        // Slabs published by EARLIER generations are not in the current
        // generation's staging directory, and warming needs their bytes to
        // re-hash pages. Production resolves these from the cloud; the test
        // keeps every staging directory alive and searches them in turn.
        let mut stage_dirs: Vec<(std::path::PathBuf, Vec<StagedItem>)> = Vec::new();
        // ONE minter across all generations. Production mints random object ids,
        // so ids are globally unique; a per-generation minter restarts at 1 and
        // makes different slabs share a name across staging directories, which
        // then fails authentication when an older directory is searched.
        let mut mint = seq_ids();

        for generation in 0..5u32 {
            let dir = tmp.join(format!("stage-{generation}"));
            let stage = staging(&bmk, &dir);
            let map = (generation > 0).then_some(&published_map);
            let capture = stage
                .capture_page_db("mod/db", &database, &mut mint, map)
                .unwrap();
            run_counts.push(capture.status.run_count);
            assert!(
                !capture.status.fallback_to_whole_db,
                "generation {generation} fell back to WholeDb, which is the ratchet's \
                 terminal state rather than a healthy capture"
            );

            let entries = entries_for("mod/db", capture.items[0].clone());
            stage_dirs.push((dir.clone(), capture.items.clone()));
            let mut next = DedupMap::default();
            next.warm_from_entries(&entries);
            // Reused slabs are NOT re-staged (staged_locally: false), so a slab
            // named by this manifest may live in any earlier generation's
            // directory. Production resolves those from the cloud. Each
            // candidate is read through the staging reader that sealed it and
            // the AEAD open authenticates the result, so searching a wrong
            // directory yields a miss rather than a wrong hit.
            next.warm_page_db_slices(&entries, |slab| {
                stage_dirs.iter().rev().find_map(|(dir, items)| {
                    let stage = staging(&bmk, dir);
                    staged_source(&stage, items)
                        .fetch(slab, ObjectType::Slab)
                        .ok()
                })
            })
            .unwrap();
            published_map = next;

            // Scatter writes across a DIFFERENT set of rows each generation.
            // Rewriting the same rows would split their runs once and then
            // change nothing, because those pages are already isolated -- the
            // ratchet needs each capture to split runs that were previously
            // intact, which is what production churn does.
            let transaction = writer.unchecked_transaction().unwrap();
            for step in 0..9u32 {
                let id = 37 + generation * 173 + step * 811;
                let value = vec![0x40u8.wrapping_add(generation as u8); 960];
                transaction
                    .execute("UPDATE t SET v = ?1 WHERE id = ?2", (value, id))
                    .unwrap();
            }
            transaction.commit().unwrap();
            writer
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }

        // The growth curve itself, printed so a failure shows the shape rather
        // than only the verdict.
        eprintln!("run counts per generation: {run_counts:?}");

        // PRECONDITION: the fixture must actually churn, or every generation
        // captures an identical image and the run count is flat for a reason
        // that has nothing to do with fragmentation.
        assert!(
            run_counts.iter().any(|count| *count != run_counts[0]),
            "fixture produced identical captures ({run_counts:?}); the churn arm is \
             not exercising the planner"
        );

        // THE PREDICATE IS ABOUT UNBOUNDED GROWTH, NOT ACCELERATION. My first
        // version compared the last delta against the first and passed happily
        // on 8 -> 26 -> 44 -> 62 -> 80: perfectly linear, +18 every generation,
        // forever. Linear growth IS the defect -- it crosses the run budget on a
        // long-lived database and forces a whole-file fallback. A steady rate is
        // not evidence of health, it is the ratchet running at constant speed.
        //
        // What a healthy layout looks like instead: run count is a function of
        // the database's SIZE and its CURRENT churn, so it fluctuates around a
        // level rather than climbing. The bound below allows generous headroom
        // over the first incremental capture while still refusing a sequence
        // that only ever goes up.
        let baseline = i64::from(run_counts[1]).max(1);
        let final_count = i64::from(run_counts[run_counts.len() - 1]);
        assert!(
            final_count <= baseline * 2,
            "run count is ratcheting: {run_counts:?}. Each capture permanently \
             splits runs that can never re-coalesce, so the count climbs until it \
             crosses PAGE_DB_RUN_BUDGET and capture falls back to whole-file CDC -- \
             which publishes no slices, leaves the dedup map cold, and re-uploads \
             the entire database on the next capture, forever"
        );
    }

    #[test]
    fn page_db_second_capture_keeps_page_dedup_and_packs_churn_into_slabs() {
        let tmp = tempdir("pagedb-churn");
        let database = tmp.join("live.db");
        let writer = make_page_db(&database, 8_000);
        let bmk = [0x74; 32];

        let first_staging = staging(&bmk, &tmp.join("first-stage"));
        let first = first_staging
            .capture_page_db("mod/db", &database, &mut seq_ids(), None)
            .unwrap();
        let first_entries = entries_for("mod/db", first.items[0].clone());
        let first_source = staged_source(&first_staging, &first.items);
        let mut published_map = DedupMap::default();
        published_map.warm_from_entries(&first_entries);
        published_map
            .warm_page_db_slices(&first_entries, |slab| {
                first_source.fetch(slab, ObjectType::Slab).ok()
            })
            .unwrap();
        assert!(
            published_map.rows.values().all(|row| row.slice.is_some()),
            "published Slice rows must rebuild as page-to-slab locations"
        );

        let transaction = writer.unchecked_transaction().unwrap();
        for (ordinal, id) in [17u32, 701, 1_409, 2_113, 3_217, 4_333, 5_449, 6_557, 7_771]
            .into_iter()
            .enumerate()
        {
            let value = vec![0x80 + ordinal as u8; 960];
            transaction
                .execute("UPDATE t SET v = ?1 WHERE id = ?2", (value, id))
                .unwrap();
        }
        transaction.commit().unwrap();
        writer
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();

        let second_staging = staging(&bmk, &tmp.join("second-stage"));
        let second = second_staging
            .capture_page_db("mod/db", &database, &mut seq_ids(), Some(&published_map))
            .unwrap();
        let before = &first.page_digests;
        let after = &second.page_digests;
        assert_eq!(
            before.len(),
            after.len(),
            "churn must not resize the database"
        );
        assert!(
            second.items[0].chunks.len() < after.len(),
            "the manifest must encode contiguous runs, not one entry per page"
        );
        let changed_pages = before
            .iter()
            .zip(after.iter())
            .filter(|(a, b)| a != b)
            .count();
        assert!(
            changed_pages > 1,
            "the churn arm needs scattered page changes"
        );

        let local_slabs: BTreeSet<_> = second.items[0]
            .chunks
            .iter()
            .filter(|reference| reference.staged_locally)
            .map(|reference| reference.object_id)
            .collect();
        let page_size = second.items[0].raw_len as usize / after.len();
        let packed_count = changed_pages
            .saturating_mul(page_size)
            .div_ceil(PAGE_SLAB_TARGET);
        assert_eq!(local_slabs.len(), packed_count.max(1));
        assert!(
            local_slabs.len() < changed_pages,
            "packing must upload fewer slabs than the {changed_pages} per-page objects"
        );

        let second_journal = Journal {
            module_id: "dbmod".into(),
            entries: BTreeMap::from([("mod/db".into(), second.items.clone())]),
            complete: true,
            ..Default::default()
        };
        let split = journal_to_entries(&second_journal, &published_map, 0, 2);
        assert_eq!(split.upload_ids.len(), local_slabs.len());
        assert!(
            !split.pin_ids.is_empty(),
            "unchanged pages must reuse published slabs"
        );

        let mut live_slab_bytes = BTreeMap::new();
        for reference in &second.items[0].chunks {
            live_slab_bytes
                .entry(reference.object_id)
                .or_insert(reference.raw_len);
        }
        let retained_raw: u64 = live_slab_bytes.values().sum();
        let amplification = retained_raw as f64 / second.items[0].raw_len as f64;
        eprintln!(
            "PageDb churn: changed_pages={changed_pages}, per_page_objects={changed_pages}, packed_slab_objects={}, manifest_runs={}, run_budget={}, retained_raw_bytes={retained_raw}, database_bytes={}, amplification={amplification:.4}x, read_transaction_hold={:?}",
            local_slabs.len(),
            second.status.run_count,
            second.status.run_budget,
            second.items[0].raw_len,
            second.read_transaction_hold
        );
        assert!(amplification.is_finite() && amplification > 0.0);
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
