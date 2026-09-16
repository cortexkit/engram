//! SQLite database capture mechanisms.
//!
//! WholeDb uses the online backup API, verifies the copied image, then applies
//! content-defined chunking. PageDb reads pager-resolved pages through
//! `sqlite_dbpage` on a `mode=ro` WAL connection, verifies the assembled image,
//! and seals position-addressed whole regions. Both paths keep plaintext only
//! in a private staging subdirectory and delete it before returning.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};

use crate::chunker::MAX_CHUNK;
use crate::commit::MANIFEST_REFERENCE_BUDGET;
use crate::dedup::{DedupMap, RegionColdReason, PAGE_DB_GEOMETRY_VERSION};
use crate::staging::{
    CaptureCost, ChunkRef, PageDbReuploadReason, PageDbStatus, StageError, StagedItem, Staging,
};
/// Compatibility budget for callers capturing one PageDb outside a fleet plan.
/// Production fleet capture apportions the same 60,000-reference manifest budget
/// across every PageDb entry after reserving references for other mechanisms.
pub const PAGE_DB_RUN_BUDGET: usize = MANIFEST_REFERENCE_BUDGET;

/// The strict decoder accepts at most 65,536 DataRefs in one Item.
pub const PAGE_DB_ITEM_REFERENCE_LIMIT: usize = 1 << 16;

#[derive(Debug)]
pub enum DbCaptureError {
    Open(String),
    Backup(String),
    PageSweep(String),
    PageFragmentation {
        run_count: usize,
        run_budget: usize,
    },
    ManifestReferenceBudget {
        projected: usize,
        budget: usize,
    },
    PageDbCannotFitManifestBudget {
        entry_id: String,
        page_count: usize,
        page_size: usize,
        run_budget: usize,
        minimum_run_count: usize,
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
/// in a 0700 dir). The whole database is copied in one step so another
/// connection cannot commit between steps and restart the backup. In WAL mode,
/// the source's writers remain unblocked because the backup holds a snapshot;
/// only checkpointing is deferred for the sub-second copy duration of WholeDb
/// stores. Multi-gigabyte stores use PageDb instead. In rollback-journal mode,
/// the copy holds a SHARED lock and blocks writers for its duration, which is
/// preferable to an unbounded restart storm. Acquiring the read transaction
/// retries every 50ms when busy/locked, bounded by `max_wall`.
fn snapshot_db(source_db: &Path, dest: &Path, max_wall: Duration) -> Result<(), DbCaptureError> {
    let src = Connection::open_with_flags(
        source_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| DbCaptureError::Open(format!("open source read-only: {e}")))?;
    src.busy_timeout(Duration::ZERO)
        .map_err(|e| DbCaptureError::Open(format!("disable source busy timeout: {e}")))?;
    let mut dst = Connection::open(dest)
        .map_err(|e| DbCaptureError::Open(format!("open snapshot dest: {e}")))?;

    let backup =
        Backup::new(&src, &mut dst).map_err(|e| DbCaptureError::Backup(format!("init: {e}")))?;
    let deadline = std::time::Instant::now() + max_wall;
    loop {
        match backup
            .step(-1)
            .map_err(|e| DbCaptureError::Backup(format!("step: {e}")))?
        {
            StepResult::Done => break,
            StepResult::Busy | StepResult::Locked => {
                if std::time::Instant::now() >= deadline {
                    return Err(DbCaptureError::Backup(
                        "source stayed busy past the capture deadline".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            // A one-step backup cannot return More. StepResult is also
            // non-exhaustive, so refuse both More and any future variant.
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
    pub capture_cost: CaptureCost,
    /// Wall time from BEGIN through COMMIT. Packing, sealing, integrity check,
    /// and plaintext cleanup all occur after this interval.
    pub read_transaction_hold: Duration,
    /// Test/telemetry view of the swept page digests. It is returned to the
    /// caller but never serialized into the region manifest or journal.
    pub page_digests: Vec<[u8; 32]>,
}

struct PageSweep {
    page_size: usize,
    page_digests: Vec<[u8; 32]>,
    image_digest: [u8; 32],
    raw_len: u64,
    read_transaction_hold: Duration,
}

/// Cheap PageDb shape read used before any page bytes are swept or staged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageDbSourceGeometry {
    pub page_count: usize,
    pub page_size: usize,
}

/// One entry's fleet-apportioned geometry projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlannedPageDbGeometry {
    pub run_budget: usize,
    pub projected_run_count: usize,
    pub region_bytes: u64,
}

enum PageDbAttempt {
    Captured(PageDbCapture),
    Fragmented {
        sweep: PageSweep,
        run_count: usize,
        run_budget: usize,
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

/// Read only the pager shape needed for fleet planning. This deliberately uses
/// the same WAL and journal-mode guards as the later sweep, but it never reads a
/// page body, hashes content, compresses, encrypts, or creates staging output.
pub fn inspect_page_db_geometry(source_db: &Path) -> Result<PageDbSourceGeometry, DbCaptureError> {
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
    let transaction = connection.transaction().map_err(|error| {
        DbCaptureError::PageSweep(format!("BEGIN planning transaction: {error}"))
    })?;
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
    transaction.commit().map_err(|error| {
        DbCaptureError::PageSweep(format!("COMMIT planning transaction: {error}"))
    })?;
    Ok(PageDbSourceGeometry {
        page_count,
        page_size,
    })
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

fn check_page_db_run_budget(run_count: usize, run_budget: usize) -> Result<(), DbCaptureError> {
    if run_count > run_budget {
        return Err(DbCaptureError::PageFragmentation {
            run_count,
            run_budget,
        });
    }
    Ok(())
}

fn region_pages_for(page_count: usize, budget: usize) -> Option<usize> {
    if page_count == 0 || budget == 0 {
        return None;
    }
    page_count.div_ceil(budget).checked_next_power_of_two()
}

fn region_bytes_for(page_count: usize, page_size: usize, budget: usize) -> Option<u64> {
    let pages = region_pages_for(page_count, budget)?;
    let bytes = pages.checked_mul(page_size)?;
    (bytes <= MAX_CHUNK).then_some(bytes as u64)
}

#[derive(Debug, Clone, Copy)]
struct SelectedRegionGeometry {
    region_bytes: u64,
    full_reupload_reason: Option<PageDbReuploadReason>,
    repacked_sequentially: bool,
    prior_region_count: u64,
}

fn select_region_geometry(
    entry_id: &str,
    page_count: usize,
    page_size: usize,
    dedup: Option<&DedupMap>,
    budget: usize,
) -> Option<SelectedRegionGeometry> {
    let established = match dedup.map(|map| map.region_geometry(entry_id)) {
        Some(Ok(geometry)) => geometry,
        Some(Err(RegionColdReason::Migration)) => {
            return Some(SelectedRegionGeometry {
                region_bytes: region_bytes_for(page_count, page_size, budget)?,
                full_reupload_reason: Some(PageDbReuploadReason::Migration),
                repacked_sequentially: false,
                prior_region_count: 0,
            });
        }
        Some(Err(RegionColdReason::NonConforming)) => {
            return Some(SelectedRegionGeometry {
                region_bytes: region_bytes_for(page_count, page_size, budget)?,
                full_reupload_reason: Some(PageDbReuploadReason::InvalidRegionMetadata),
                repacked_sequentially: false,
                prior_region_count: 0,
            });
        }
        None => None,
    };

    let Some(established) = established else {
        return Some(SelectedRegionGeometry {
            region_bytes: region_bytes_for(page_count, page_size, budget)?,
            full_reupload_reason: Some(PageDbReuploadReason::Cold),
            repacked_sequentially: false,
            prior_region_count: 0,
        });
    };

    let established_pages = usize::try_from(established.region_bytes)
        .ok()
        .filter(|bytes| *bytes <= MAX_CHUNK && bytes.is_multiple_of(page_size))
        .map(|bytes| bytes / page_size)
        .filter(|pages| pages.is_power_of_two());
    let Some(established_pages) = established_pages else {
        return Some(SelectedRegionGeometry {
            region_bytes: region_bytes_for(page_count, page_size, budget)?,
            full_reupload_reason: Some(PageDbReuploadReason::InvalidRegionMetadata),
            repacked_sequentially: false,
            prior_region_count: 0,
        });
    };
    if page_count.div_ceil(established_pages) <= budget {
        return Some(SelectedRegionGeometry {
            region_bytes: established.region_bytes,
            full_reupload_reason: None,
            repacked_sequentially: false,
            prior_region_count: established.region_count,
        });
    }

    // A geometry change already re-uploads the entry. Select for twice the
    // current page count so the next boundary is a full doubling away.
    let projected = page_count.checked_mul(2)?;
    let projected_bytes = region_bytes_for(projected, page_size, budget)?;
    let selected_bytes = projected_bytes.max(established.region_bytes.checked_mul(2)?);
    if selected_bytes > MAX_CHUNK as u64 {
        return None;
    }
    Some(SelectedRegionGeometry {
        region_bytes: selected_bytes,
        full_reupload_reason: Some(PageDbReuploadReason::GeometryChange),
        repacked_sequentially: true,
        prior_region_count: 0,
    })
}

/// Apportion one generation's remaining reference budget in proportion to each
/// PageDb's page count. Equal shares would grant small databases unnecessarily
/// fine regions while forcing the largest database into coarse, high-amplification
/// reuploads; proportional shares keep the target region size roughly uniform.
/// A one-reference floor keeps small databases capturable. Leftover references
/// go to the largest fractional remainders, which makes allocation deterministic
/// and preserves the full budget.
pub(crate) fn plan_page_db_geometries(
    sources: &BTreeMap<String, PageDbSourceGeometry>,
    reference_budget: usize,
    dedup: Option<&DedupMap>,
) -> Result<BTreeMap<String, PlannedPageDbGeometry>, DbCaptureError> {
    if sources.is_empty() {
        return Ok(BTreeMap::new());
    }
    if reference_budget < sources.len() {
        return Err(DbCaptureError::ManifestReferenceBudget {
            projected: sources.len(),
            budget: reference_budget,
        });
    }

    let total_pages: u128 = sources
        .values()
        .map(|source| source.page_count as u128)
        .sum();
    let distributable = reference_budget - sources.len();
    let mut allocations = BTreeMap::new();
    let mut remainders = Vec::with_capacity(sources.len());
    let mut allocated = 0usize;
    for (entry_id, source) in sources {
        let product = (distributable as u128) * (source.page_count as u128);
        let (weighted, remainder) = match product.checked_div(total_pages) {
            Some(weighted) => (weighted as usize, product - weighted * total_pages),
            None => (0usize, 0u128),
        };
        let share = 1usize.checked_add(weighted).ok_or_else(|| {
            DbCaptureError::PageSweep("PageDb reference allocation overflow".into())
        })?;
        allocated = allocated.checked_add(share).ok_or_else(|| {
            DbCaptureError::PageSweep("PageDb reference allocation overflow".into())
        })?;
        allocations.insert(entry_id.clone(), share);
        remainders.push((entry_id.clone(), remainder));
    }
    remainders.sort_by(|(left_id, left), (right_id, right)| {
        right.cmp(left).then_with(|| left_id.cmp(right_id))
    });
    let unallocated = reference_budget.checked_sub(allocated).ok_or_else(|| {
        DbCaptureError::PageSweep("PageDb reference allocation exceeded its budget".into())
    })?;
    for (entry_id, _) in remainders.into_iter().take(unallocated) {
        *allocations
            .get_mut(&entry_id)
            .expect("allocation and remainder keys are identical") += 1;
    }

    let mut planned = BTreeMap::new();
    for (entry_id, source) in sources {
        let run_budget = allocations[entry_id].min(PAGE_DB_ITEM_REFERENCE_LIMIT);
        if source.page_count == 0 {
            planned.insert(
                entry_id.clone(),
                PlannedPageDbGeometry {
                    run_budget,
                    projected_run_count: 0,
                    region_bytes: 0,
                },
            );
            continue;
        }
        let Some(geometry) = select_region_geometry(
            entry_id,
            source.page_count,
            source.page_size,
            dedup,
            run_budget,
        ) else {
            // Do not fall back to WholeDb here. Its 256 KiB minimum CDC chunks
            // can emit up to sixteen references for the bytes represented by one
            // legal 4 MiB region, so fallback cannot prove the apportioned share.
            // A named planning refusal is cheaper and safer than gambling on a
            // second geometry after payload capture has begun.
            let maximum_region_pages = MAX_CHUNK / source.page_size;
            return Err(DbCaptureError::PageDbCannotFitManifestBudget {
                entry_id: entry_id.clone(),
                page_count: source.page_count,
                page_size: source.page_size,
                run_budget,
                minimum_run_count: source.page_count.div_ceil(maximum_region_pages),
            });
        };
        let region_pages = usize::try_from(geometry.region_bytes)
            .ok()
            .filter(|bytes| *bytes > 0 && bytes.is_multiple_of(source.page_size))
            .map(|bytes| bytes / source.page_size)
            .ok_or_else(|| {
                DbCaptureError::PageSweep("planned PageDb region geometry is invalid".into())
            })?;
        let projected_run_count = source.page_count.div_ceil(region_pages);
        if projected_run_count > run_budget || projected_run_count > PAGE_DB_ITEM_REFERENCE_LIMIT {
            return Err(DbCaptureError::PageDbCannotFitManifestBudget {
                entry_id: entry_id.clone(),
                page_count: source.page_count,
                page_size: source.page_size,
                run_budget,
                minimum_run_count: projected_run_count,
            });
        }
        planned.insert(
            entry_id.clone(),
            PlannedPageDbGeometry {
                run_budget,
                projected_run_count,
                region_bytes: geometry.region_bytes,
            },
        );
    }
    Ok(planned)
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

    pub(crate) fn capture_page_db_with_budget(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        run_budget: usize,
    ) -> Result<PageDbCapture, DbCaptureError> {
        self.capture_page_db_with_budget_policy(
            entry_id,
            source_db,
            mint_object_id,
            dedup,
            run_budget,
            true,
        )
    }

    pub(crate) fn capture_page_db_with_manifest_budget(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        run_budget: usize,
    ) -> Result<PageDbCapture, DbCaptureError> {
        self.capture_page_db_with_budget_policy(
            entry_id,
            source_db,
            mint_object_id,
            dedup,
            run_budget,
            false,
        )
    }

    fn capture_page_db_with_budget_policy(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        run_budget: usize,
        allow_whole_db_fallback: bool,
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
            let page_count = sweep.page_digests.len();
            let Some(geometry) =
                select_region_geometry(entry_id, page_count, sweep.page_size, dedup, run_budget)
            else {
                let maximum_region_pages = MAX_CHUNK / sweep.page_size;
                return Ok(PageDbAttempt::Fragmented {
                    sweep,
                    run_count: page_count.div_ceil(maximum_region_pages),
                    run_budget,
                });
            };
            let region_bytes = usize::try_from(geometry.region_bytes)
                .ok()
                .filter(|bytes| *bytes > 0 && bytes.is_multiple_of(sweep.page_size))
                .ok_or_else(|| {
                    DbCaptureError::PageSweep("selected PageDb region geometry is invalid".into())
                })?;
            let run_count = usize::try_from(sweep.raw_len.div_ceil(geometry.region_bytes))
                .map_err(|_| DbCaptureError::PageSweep("region count overflows usize".into()))?;
            if check_page_db_run_budget(run_count, run_budget).is_err() {
                return Ok(PageDbAttempt::Fragmented {
                    sweep,
                    run_count,
                    run_budget,
                });
            }

            let mut image = fs::File::open(&image_path)?;
            let mut remaining = usize::try_from(sweep.raw_len)
                .map_err(|_| DbCaptureError::PageSweep("database image is too large".into()))?;
            let mut regions = Vec::with_capacity(run_count);
            for region_index in 0..run_count {
                let len = remaining.min(region_bytes);
                let mut bytes = vec![0u8; len];
                image.read_exact(&mut bytes)?;
                remaining -= len;
                let region_digest = *blake3::hash(&bytes).as_bytes();

                let reusable = geometry.full_reupload_reason.is_none().then(|| {
                    dedup?
                        .region_row(
                            entry_id,
                            PAGE_DB_GEOMETRY_VERSION,
                            geometry.region_bytes,
                            region_index as u64,
                        )
                        .filter(|row| {
                            row.region_digest == region_digest
                                && row.object.digest == region_digest
                                && row.object.raw_len == len as u64
                                && (region_index as u64) < geometry.prior_region_count
                        })
                });
                let reference = match reusable.flatten() {
                    Some(row) => ChunkRef {
                        object_id: row.object.object_id,
                        digest: row.object.digest,
                        raw_len: row.object.raw_len,
                        encoding_id: row.object.encoding_id,
                        key_epoch: row.object.key_epoch,
                        slice: None,
                        wire_len: row.wire_len,
                        staged_locally: false,
                    },
                    None => self.seal_region(&bytes, mint_object_id)?,
                };
                regions.push(reference);
            }
            if remaining != 0 || regions.len() != run_count {
                return Err(DbCaptureError::PageSweep(
                    "region capture did not cover the complete image".into(),
                ));
            }

            let items = vec![StagedItem {
                path: "db".into(),
                raw_len: sweep.raw_len,
                digest: sweep.image_digest,
                is_db: true,
                chunks: regions,
            }];
            let capture_cost = CaptureCost::from_staged_items(&items, sweep.raw_len);
            Ok(PageDbAttempt::Captured(PageDbCapture {
                items,
                status: PageDbStatus {
                    run_count: u32::try_from(run_count).unwrap_or(u32::MAX),
                    run_budget: u32::try_from(run_budget).unwrap_or(u32::MAX),
                    fallback_to_whole_db: false,
                    geometry_version: PAGE_DB_GEOMETRY_VERSION,
                    region_bytes: geometry.region_bytes,
                    full_reupload_reason: geometry.full_reupload_reason,
                    repacked_sequentially: geometry.repacked_sequentially,
                },
                capture_cost,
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
                if !allow_whole_db_fallback {
                    return Err(DbCaptureError::PageFragmentation {
                        run_count,
                        run_budget,
                    });
                }
                // Standalone PageDb callers retain the legacy WholeDb fallback.
                // Fleet capture disables it because CDC cannot prove that a
                // fallback stays inside this entry's manifest share.
                let mut capture_cost = CaptureCost {
                    source_bytes_read: sweep.raw_len,
                    local_bytes_written: sweep.raw_len,
                };
                let items = self.capture_whole_db(entry_id, source_db, mint_object_id, dedup)?;
                let snapshot_bytes = items
                    .iter()
                    .fold(0u64, |total, item| total.saturating_add(item.raw_len));
                capture_cost.merge(CaptureCost::from_staged_items(&items, snapshot_bytes));
                Ok(PageDbCapture {
                    items,
                    status: PageDbStatus {
                        run_count: u32::try_from(run_count).unwrap_or(u32::MAX),
                        run_budget: u32::try_from(run_budget).unwrap_or(u32::MAX),
                        fallback_to_whole_db: true,
                        geometry_version: PAGE_DB_GEOMETRY_VERSION,
                        region_bytes: 0,
                        full_reupload_reason: Some(PageDbReuploadReason::InvalidRegionMetadata),
                        repacked_sequentially: true,
                    },
                    capture_cost,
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
            snapshot_db(source_db, &snap, crate::staging::CAPTURE_HOLD_DEADLINE)?;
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
    use crate::commit::{
        CommitHeader, DataRef, Entry, ManifestReferenceProjectionError, ObjRef, SignedCommit,
    };
    use crate::dedup::{DedupMap, MapRow};
    use crate::envelope::{Encoding, ObjectContext, ObjectType};
    use crate::publish::journal_to_entries;
    use crate::restore::{ChunkSource, RestoreError, RestoreJournal, RestoreRun, RestoreState};
    use crate::staging::{CaptureRoots, Journal, StageError, Staging};
    use std::collections::BTreeMap;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    };
    use std::thread;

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

    fn make_hot_backup_db(path: &Path, rows: u32) -> (i64, u32) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
            )
            .unwrap();
        let value = vec![0xA5; 3072];
        let transaction = connection.unchecked_transaction().unwrap();
        for _ in 0..rows {
            transaction
                .execute("INSERT INTO t (v) VALUES (?1)", [&value])
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let page_count = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        (i64::from(rows), page_count)
    }

    struct HotWriter {
        stop: Arc<AtomicBool>,
        committed_counts: Arc<Mutex<Vec<i64>>>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl Drop for HotWriter {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(join) = self.join.take() {
                join.join().expect("hot writer thread panicked");
            }
        }
    }

    fn start_hot_writer(path: PathBuf, initial_count: i64) -> HotWriter {
        let stop = Arc::new(AtomicBool::new(false));
        let committed_counts = Arc::new(Mutex::new(vec![initial_count]));
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread_stop = Arc::clone(&stop);
        let thread_counts = Arc::clone(&committed_counts);
        let join = thread::spawn(move || {
            let connection = Connection::open(path).unwrap();
            connection
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     PRAGMA synchronous=OFF;
                     PRAGMA wal_autocheckpoint=0;",
                )
                .unwrap();
            let mut next_id = initial_count + 1;
            while !thread_stop.load(Ordering::Acquire) {
                connection
                    .execute(
                        "INSERT INTO t (id, v) VALUES (?1, ?2)",
                        (next_id, b"writer".as_slice()),
                    )
                    .unwrap();
                thread_counts.lock().unwrap().push(next_id);
                let _ = ready_tx.try_send(());
                next_id += 1;
                thread::sleep(Duration::from_millis(1));
            }
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("hot writer did not commit its first row");
        HotWriter {
            stop,
            committed_counts,
            join: Some(join),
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

    #[test]
    fn one_step_snapshot_is_point_in_time_under_continuous_commits() {
        let tmp = tempdir("point-in-time");
        let source = tmp.join("source.db");
        let snapshot = tmp.join("snapshot.db");
        let (initial_count, _) = make_hot_backup_db(&source, 3_000);
        let writer = start_hot_writer(source.clone(), initial_count);
        let committed_counts = Arc::clone(&writer.committed_counts);

        snapshot_db(&source, &snapshot, Duration::from_secs(10)).unwrap();
        drop(writer);

        integrity_check(&snapshot).unwrap();
        let connection =
            Connection::open_with_flags(&snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let (row_count, max_rowid): (i64, Option<i64>) = connection
            .query_row("SELECT COUNT(*), MAX(id) FROM t", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(
            max_rowid,
            Some(row_count),
            "the snapshot must contain a contiguous committed prefix"
        );
        assert!(
            committed_counts.lock().unwrap().contains(&row_count),
            "snapshot row count {row_count} was never observed after a writer commit"
        );
    }

    #[test]
    fn one_step_snapshot_finishes_under_continuous_commits() {
        let tmp = tempdir("continuous-liveness");
        let source = tmp.join("source.db");
        let snapshot = tmp.join("snapshot.db");
        let (initial_count, page_count) = make_hot_backup_db(&source, 8_192);
        assert!(
            page_count >= 2_000,
            "liveness fixture has only {page_count} pages"
        );
        let writer = start_hot_writer(source.clone(), initial_count);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let started = Instant::now();
        let snapshot_thread = thread::spawn(move || {
            let result = snapshot_db(&source, &snapshot, Duration::from_secs(10));
            let _ = result_tx.send(result);
        });

        let outcome = result_rx.recv_timeout(Duration::from_secs(10));
        drop(writer);
        match outcome {
            Ok(result) => {
                snapshot_thread.join().unwrap();
                result.expect("snapshot returned an error before the liveness deadline");
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "snapshot returned after the 10 s liveness deadline"
                );
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                drop(snapshot_thread);
                panic!("snapshot did not return within 10 s under continuous commits");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                snapshot_thread.join().unwrap();
                panic!("snapshot thread disconnected without returning a result");
            }
        }
    }

    #[test]
    fn snapshot_busy_retry_stops_at_capture_deadline() {
        let tmp = tempdir("busy-deadline");
        let source = tmp.join("source.db");
        let snapshot = tmp.join("snapshot.db");
        let setup = Connection::open(&source).unwrap();
        setup
            .execute_batch(
                "PRAGMA journal_mode=DELETE;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO t (v) VALUES ('held');",
            )
            .unwrap();
        drop(setup);

        let blocker = Connection::open(&source).unwrap();
        blocker
            .execute_batch("PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;")
            .unwrap();
        let max_wall = Duration::from_millis(250);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let started = Instant::now();
        let snapshot_thread = thread::spawn(move || {
            let result = snapshot_db(&source, &snapshot, max_wall);
            let _ = result_tx.send(result);
        });

        let outcome = result_rx.recv_timeout(max_wall + Duration::from_secs(2));
        let elapsed = started.elapsed();
        blocker.execute_batch("ROLLBACK;").unwrap();
        match outcome {
            Ok(Err(DbCaptureError::Backup(message))) => {
                snapshot_thread.join().unwrap();
                assert_eq!(message, "source stayed busy past the capture deadline");
            }
            Ok(other) => {
                snapshot_thread.join().unwrap();
                panic!("busy snapshot returned an unexpected result: {other:?}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                drop(snapshot_thread);
                panic!("busy snapshot did not return within 2 s of its capture deadline");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                snapshot_thread.join().unwrap();
                panic!("busy snapshot thread disconnected without returning a result");
            }
        }
        assert!(
            elapsed >= max_wall,
            "busy snapshot returned after {elapsed:?}, before its {max_wall:?} deadline"
        );
        assert!(
            elapsed < max_wall + Duration::from_secs(1),
            "busy snapshot returned too late: {elapsed:?} for a {max_wall:?} deadline"
        );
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
    fn page_db_geometry_adapts_before_the_last_resort_fallback() {
        assert_eq!(
            region_pages_for(1_170_792, PAGE_DB_RUN_BUDGET),
            Some(32),
            "cold selection uses current pages and matches the measured 128 KiB geometry"
        );
        assert_eq!(
            region_pages_for(1_920_001 * 2, PAGE_DB_RUN_BUDGET),
            Some(128),
            "an established geometry crossing its boundary selects against twice the current pages"
        );
        let mut established = DedupMap::default();
        established.region_rows.insert(
            crate::dedup::RegionMapKey {
                entry_id: "mod/db".into(),
                geometry_version: PAGE_DB_GEOMETRY_VERSION,
                region_bytes: 32 * 4096,
                region_index: 0,
            },
            crate::dedup::RegionMapRow {
                region_digest: [3; 32],
                object: ObjRef {
                    object_id: [4; 16],
                    digest: [3; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 32 * 4096,
                },
                wire_len: None,
            },
        );
        let grown = select_region_geometry(
            "mod/db",
            1_920_001,
            4096,
            Some(&established),
            PAGE_DB_RUN_BUDGET,
        )
        .unwrap();
        assert_eq!(grown.region_bytes, 128 * 4096);
        assert_eq!(
            grown.full_reupload_reason,
            Some(PageDbReuploadReason::GeometryChange)
        );

        let (_, mut invalid_row) = established.region_rows.pop_first().unwrap();
        invalid_row.object.raw_len = 3 * 4096;
        established.region_rows.insert(
            crate::dedup::RegionMapKey {
                entry_id: "mod/db".into(),
                geometry_version: PAGE_DB_GEOMETRY_VERSION,
                region_bytes: 3 * 4096,
                region_index: 0,
            },
            invalid_row,
        );
        let invalid =
            select_region_geometry("mod/db", 100, 4096, Some(&established), PAGE_DB_RUN_BUDGET)
                .unwrap();
        assert_eq!(
            invalid.full_reupload_reason,
            Some(PageDbReuploadReason::InvalidRegionMetadata)
        );
        assert_eq!(invalid.region_bytes, 4096);
        assert!(matches!(
            check_page_db_run_budget(PAGE_DB_RUN_BUDGET + 1, PAGE_DB_RUN_BUDGET),
            Err(DbCaptureError::PageFragmentation {
                run_count,
                run_budget
            }) if run_count == PAGE_DB_RUN_BUDGET + 1 && run_budget == PAGE_DB_RUN_BUDGET
        ));

        let tmp = tempdir("pagedb-geometry-budget");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 4_000);
        let stage = staging(&[0x76; 32], &tmp.join("stage"));
        let capture = stage
            .capture_page_db_with_budget("mod/db", &database, &mut seq_ids(), None, 1)
            .unwrap();
        assert!(!capture.status.fallback_to_whole_db);
        assert_eq!(capture.status.run_count, 1);
        assert_eq!(capture.items[0].chunks.len(), 1);
        assert!(capture.items[0].chunks[0].slice.is_none());

        // A zero reference budget is impossible for any non-empty SQLite image
        // and therefore falls back to WholeDb instead of publishing an undecodable Item.
        let fallback_stage = staging(&[0x76; 32], &tmp.join("fallback-stage"));
        let fallback = fallback_stage
            .capture_page_db_with_budget("mod/db", &database, &mut seq_ids(), None, 0)
            .unwrap();
        assert!(fallback.status.fallback_to_whole_db);
        assert!(fallback.items.iter().all(|item| !item.is_db));
        for reference in &fallback.items[0].chunks {
            fallback_stage
                .read_chunk(reference)
                .expect("last-resort fallback stages ordinary WholeDb chunks");
        }
    }

    #[test]
    fn fleet_geometry_seals_multiple_large_page_dbs_with_one_manifest_budget() {
        let sources = BTreeMap::from([
            (
                "magic-context/context-db".to_string(),
                PageDbSourceGeometry {
                    page_count: 1_170_792,
                    page_size: 4096,
                },
            ),
            (
                "prefrontal-core/store".to_string(),
                PageDbSourceGeometry {
                    page_count: 374_285,
                    page_size: 4096,
                },
            ),
            (
                "prefrontal-routing/store".to_string(),
                PageDbSourceGeometry {
                    page_count: 123_065,
                    page_size: 4096,
                },
            ),
        ]);
        let old_per_entry_projection = sources
            .iter()
            .map(|(entry_id, source)| {
                let geometry = select_region_geometry(
                    entry_id,
                    source.page_count,
                    source.page_size,
                    None,
                    PAGE_DB_RUN_BUDGET,
                )
                .unwrap();
                source
                    .page_count
                    .div_ceil(geometry.region_bytes as usize / source.page_size)
            })
            .sum::<usize>();
        assert_eq!(old_per_entry_projection, 114_141);
        assert!(old_per_entry_projection > MANIFEST_REFERENCE_BUDGET);

        let planned = plan_page_db_geometries(&sources, MANIFEST_REFERENCE_BUDGET, None)
            .expect("the fleet geometry must fit one manifest budget");
        let projected = planned
            .values()
            .map(|entry| entry.projected_run_count)
            .sum::<usize>();
        assert!(projected <= MANIFEST_REFERENCE_BUDGET);
        assert!(
            planned
                .values()
                .all(|entry| entry.region_bytes == 32 * 4096),
            "proportional shares should select one fleet-wide target region granularity"
        );
        assert_eq!(
            planned
                .values()
                .map(|entry| entry.run_budget)
                .sum::<usize>(),
            MANIFEST_REFERENCE_BUDGET,
            "proportional apportionment must preserve the entire fleet budget"
        );

        let mut journal = Journal {
            module_id: "fleet".into(),
            ..Default::default()
        };
        let mut serial = 0u64;
        for (entry_id, source) in &sources {
            let geometry = planned[entry_id];
            let mut chunks = Vec::with_capacity(geometry.projected_run_count);
            for _ in 0..geometry.projected_run_count {
                serial += 1;
                let digest = *blake3::hash(&serial.to_le_bytes()).as_bytes();
                let mut object_id = [0u8; 16];
                object_id.copy_from_slice(&digest[..16]);
                chunks.push(ChunkRef {
                    object_id,
                    digest,
                    raw_len: geometry.region_bytes,
                    encoding_id: Encoding::Zstd as u8,
                    key_epoch: 0,
                    slice: None,
                    wire_len: None,
                    staged_locally: true,
                });
            }
            journal.entries.insert(
                entry_id.clone(),
                vec![StagedItem {
                    path: "db".into(),
                    raw_len: (source.page_count * source.page_size) as u64,
                    digest: *blake3::hash(entry_id.as_bytes()).as_bytes(),
                    is_db: true,
                    chunks,
                }],
            );
        }
        assert_eq!(crate::staging::journal_reference_count(&journal), projected);

        let entries = journal_to_entries(&journal, &DedupMap::default(), 0, 1).entries;
        crate::commit::validate_manifest_reference_projection(
            projected,
            &entries,
            MANIFEST_REFERENCE_BUDGET,
        )
        .expect("journal projection and canonical manifest must agree");
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
        let commit = SignedCommit::build(
            CommitHeader {
                fmt_features: 0,
                writer_device_id: [0x11; 16],
                writer_device_seq: 1,
                control_head: [0x22; 32],
                parents: vec![],
                key_epoch: 0,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: true,
                checkpoint_anchors: vec![],
                header_archives: vec![],
            },
            &entries,
            &signing_key,
        );
        let plaintext = commit.to_manifest_plaintext(&entries);
        let bmk = [0x33; 32];
        let context = ObjectContext {
            account_id: [0x44; 16],
            keyset_id: [0x55; 16],
            key_epoch: 0,
            object_type: ObjectType::Manifest,
            object_id: [0x66; 16],
            encoding: Encoding::Zstd,
        };
        let wire = crate::envelope::seal(&bmk, &context, &[0x77; 24], &plaintext)
            .expect("the multi-PageDb generation must seal below the manifest wire cap");
        assert!(wire.len() as u64 <= crate::envelope::wire_cap(ObjectType::Manifest));
        let opened = crate::envelope::open(&bmk, &context, &wire).unwrap();
        let (_, sealed_entries) = crate::commit::decode_manifest_plaintext(&opened).unwrap();
        assert_eq!(
            crate::commit::manifest_reference_count(&sealed_entries),
            projected,
            "the projection must equal the references decoded from the sealed manifest"
        );

        let mut mutated = entries.clone();
        let extra = mutated[0].items[0].data[0].clone();
        mutated[0].items[0].data.push(extra);
        assert_eq!(
            crate::commit::validate_manifest_reference_projection(
                projected,
                &mutated,
                MANIFEST_REFERENCE_BUDGET,
            ),
            Err(ManifestReferenceProjectionError::Drift {
                projected,
                actual: projected + 1,
            }),
            "adding one unprojected DataRef must trip the pre-seal drift guard"
        );
    }

    #[test]
    fn fleet_geometry_refuses_the_first_page_that_cannot_fit_maximum_regions() {
        let maximum_region_pages = MAX_CHUNK / 4096;
        let boundary_pages = maximum_region_pages * MANIFEST_REFERENCE_BUDGET;
        let boundary = BTreeMap::from([(
            "mod/db".to_string(),
            PageDbSourceGeometry {
                page_count: boundary_pages,
                page_size: 4096,
            },
        )]);
        let accepted = plan_page_db_geometries(&boundary, MANIFEST_REFERENCE_BUDGET, None)
            .expect("the exact maximum-region boundary must remain capturable");
        assert_eq!(
            accepted["mod/db"].projected_run_count,
            MANIFEST_REFERENCE_BUDGET
        );
        assert_eq!(accepted["mod/db"].region_bytes, MAX_CHUNK as u64);

        let mutated = BTreeMap::from([(
            "mod/db".to_string(),
            PageDbSourceGeometry {
                page_count: boundary_pages + 1,
                page_size: 4096,
            },
        )]);
        assert!(matches!(
            plan_page_db_geometries(&mutated, MANIFEST_REFERENCE_BUDGET, None),
            Err(DbCaptureError::PageDbCannotFitManifestBudget {
                run_budget: MANIFEST_REFERENCE_BUDGET,
                minimum_run_count,
                ..
            }) if minimum_run_count == MANIFEST_REFERENCE_BUDGET + 1
        ));
    }

    #[test]
    fn page_db_catalog_dispatch_emits_ordered_whole_regions() {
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
        let status = journal.page_db["dbmod/db"];
        assert!(journal.complete);
        assert!(item.is_db);
        assert!(item
            .chunks
            .iter()
            .all(|reference| reference.slice.is_none()));
        assert_eq!(item.chunks.len(), status.run_count as usize);
        assert_eq!(staging.resume().unwrap(), journal);
    }

    #[test]
    fn page_db_real_roundtrip_region_restore_and_whole_db_differential() {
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
        assert!(page_capture.read_transaction_hold < Duration::from_secs(5));
        assert!(!page_staging.dir.join("snapshot").exists());
        assert!(page_capture.items[0].is_db);
        assert!(page_capture.items[0]
            .chunks
            .iter()
            .all(|reference| reference.slice.is_none()));
        let page_entries = entries_for("mod/db", page_capture.items[0].clone());
        assert!(page_entries[0].items[0]
            .data
            .iter()
            .all(|data| matches!(data, DataRef::Whole { .. })));
        let page_source = staged_source(&page_staging, &page_capture.items);
        let restored_page = restore_database(&tmp, "page", "mod/db", &page_entries, &page_source);
        let page_bytes = fs::read(&restored_page).unwrap();
        assert_eq!(page_bytes, source_bytes);

        let whole_staging = staging(&bmk, &tmp.join("whole-stage"));
        let whole_items = whole_staging
            .capture_whole_db("mod/db", &database, &mut seq_ids(), None)
            .unwrap();
        let whole_entries = entries_for("mod/db", whole_items[0].clone());
        let whole_source = staged_source(&whole_staging, &whole_items);
        let restored_whole =
            restore_database(&tmp, "whole", "mod/db", &whole_entries, &whole_source);
        let whole_bytes = fs::read(&restored_whole).unwrap();
        assert_eq!(differing_offsets(&source_bytes, &whole_bytes), vec![27, 95]);
        assert_eq!(differing_offsets(&page_bytes, &whole_bytes), vec![27, 95]);
    }

    #[test]
    fn page_db_region_restore_authenticates_object_digest_and_length() {
        let tmp = tempdir("pagedb-region-mutation");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 2_000);
        let bmk = [0x73; 32];
        let staging = staging(&bmk, &tmp.join("stage"));
        let capture = staging
            .capture_page_db("mod/db", &database, &mut seq_ids(), None)
            .unwrap();
        let entries = entries_for("mod/db", capture.items[0].clone());
        assert!(matches!(entries[0].items[0].data[0], DataRef::Whole { .. }));
        let source = staged_source(&staging, &capture.items);

        type Mutation = (&'static str, fn(&mut DataRef));
        let mutations: [Mutation; 2] = [
            ("digest", |data| {
                if let DataRef::Whole { obj } = data {
                    obj.digest[0] ^= 1;
                }
            }),
            ("length", |data| {
                if let DataRef::Whole { obj } = data {
                    obj.raw_len = obj.raw_len.saturating_add(1);
                }
            }),
        ];
        for (label, mutate) in mutations {
            let mut mutated = entries.clone();
            mutate(&mut mutated[0].items[0].data[0]);
            assert_ne!(mutated, entries, "{label} mutation must actually apply");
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
                .expect_err("mutated region identity must fail before install");
            assert!(
                matches!(error, RestoreError::ObjectCorrupt(_)),
                "wrong {label} must fail object authentication, got {error:?}"
            );
        }
    }

    /// Crossing a geometry budget is an explicit full re-upload, not a silent
    /// return to content-addressed slices.
    #[test]
    fn page_db_geometry_change_reuploads_and_is_reported() {
        let tmp = tempdir("pagedb-geometry-change");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 8_000);
        let bmk = [0x77; 32];
        let mut mint = seq_ids();

        let first_stage = staging(&bmk, &tmp.join("stage-first"));
        let first = first_stage
            .capture_page_db("mod/db", &database, &mut mint, None)
            .unwrap();
        let first_entries = entries_for("mod/db", first.items[0].clone());
        let mut published = DedupMap::default();
        published.warm_from_entries(&first_entries);
        assert_eq!(
            published
                .warm_page_db_regions(&first_entries)
                .region_entries,
            1
        );
        assert!(first.status.run_count > 2, "fixture needs multiple regions");

        let tighter_budget = usize::try_from(first.status.run_count / 2).unwrap();
        assert!(
            first.status.run_count as usize > tighter_budget,
            "established geometry must exceed the injected budget"
        );
        let changed_stage = staging(&bmk, &tmp.join("stage-changed"));
        let changed = changed_stage
            .capture_page_db_with_budget(
                "mod/db",
                &database,
                &mut mint,
                Some(&published),
                tighter_budget,
            )
            .unwrap();

        assert_eq!(
            changed.status.full_reupload_reason,
            Some(PageDbReuploadReason::GeometryChange)
        );
        assert!(changed.status.repacked_sequentially);
        assert!(changed.status.region_bytes > first.status.region_bytes);
        assert!(changed.status.run_count as usize <= tighter_budget);
        assert!(
            changed.items[0]
                .chunks
                .iter()
                .all(|reference| reference.staged_locally && reference.slice.is_none()),
            "a geometry change must upload every whole region"
        );
    }

    /// Fragmentation must not grow across repeated captures.
    ///
    /// Two captures are blind to accumulated layout state: the first split can
    /// look like ordinary incremental work. Five generations vary their writes
    /// and assert that the reference-count level stays a function of file geometry,
    /// not the history of which pages changed.
    #[test]
    fn page_db_run_count_does_not_ratchet_across_repeated_captures() {
        let tmp = tempdir("pagedb-ratchet");
        let database = tmp.join("live.db");
        let writer = make_page_db(&database, 8_000);
        let bmk = [0x75; 32];

        let mut published_map = DedupMap::default();
        let mut run_counts = Vec::new();
        let mut local_region_counts = Vec::new();
        let mut previous_pages: Option<Vec<[u8; 32]>> = None;
        let mut changed_pages_per_round = Vec::new();
        let mut mint = seq_ids();

        for generation in 0..5u32 {
            let stage = staging(&bmk, &tmp.join(format!("stage-{generation}")));
            let capture = stage
                .capture_page_db(
                    "mod/db",
                    &database,
                    &mut mint,
                    (generation > 0).then_some(&published_map),
                )
                .unwrap();
            run_counts.push(capture.status.run_count);
            local_region_counts.push(
                capture.items[0]
                    .chunks
                    .iter()
                    .filter(|reference| reference.staged_locally)
                    .count(),
            );
            assert!(!capture.status.fallback_to_whole_db);
            assert_eq!(
                capture.items[0].chunks.len(),
                capture.status.run_count as usize,
                "each logical region must emit exactly one ordered reference"
            );
            if let Some(previous) = previous_pages.as_ref() {
                let changed = previous
                    .iter()
                    .zip(&capture.page_digests)
                    .filter(|(left, right)| left != right)
                    .count();
                changed_pages_per_round.push(changed);
            }
            previous_pages = Some(capture.page_digests.clone());

            let entries = entries_for("mod/db", capture.items[0].clone());
            let mut next = DedupMap::default();
            next.warm_from_entries(&entries);
            let report = next.warm_page_db_regions(&entries);
            assert_eq!(report.region_entries, 1);
            published_map = next;

            // Use a different set of rows each generation. Rewriting one set
            // repeatedly would stop changing the image after its first round.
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

        eprintln!("run counts per generation: {run_counts:?}");
        assert!(
            changed_pages_per_round.iter().all(|changed| *changed > 0),
            "every churn round must change the image; observed {changed_pages_per_round:?}"
        );
        assert!(
            run_counts.windows(2).all(|pair| pair[0] == pair[1]),
            "fixed-size captures must stay at one reference per position-addressed region: {run_counts:?}"
        );
        assert!(
            local_region_counts[1..]
                .iter()
                .all(|local| *local > 0 && *local < run_counts[0] as usize / 2),
            "incremental captures must upload changed regions without re-uploading the image: {local_region_counts:?}"
        );
        let baseline = i64::from(run_counts[1]).max(1);
        let final_count = i64::from(*run_counts.last().unwrap());
        assert!(
            final_count <= baseline * 2,
            "run count is ratcheting above its geometry-defined level: {run_counts:?}"
        );
    }

    #[test]
    fn page_db_growth_below_boundary_reuses_unchanged_regions() {
        let tmp = tempdir("pagedb-growth");
        let database = tmp.join("live.db");
        let writer = make_page_db(&database, 8_000);
        let bmk = [0x74; 32];
        let mut mint = seq_ids();

        let first_stage = staging(&bmk, &tmp.join("first-stage"));
        let first = first_stage
            .capture_page_db("mod/db", &database, &mut mint, None)
            .unwrap();
        let first_entries = entries_for("mod/db", first.items[0].clone());
        let mut published_map = DedupMap::default();
        published_map.warm_from_entries(&first_entries);
        published_map.warm_page_db_regions(&first_entries);

        let transaction = writer.unchecked_transaction().unwrap();
        for id in 8_000..8_500u32 {
            transaction
                .execute(
                    "INSERT INTO t (id, v) VALUES (?1, ?2)",
                    (id, vec![id as u8; 960]),
                )
                .unwrap();
        }
        transaction.commit().unwrap();
        writer
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();

        let second_stage = staging(&bmk, &tmp.join("second-stage"));
        let second = second_stage
            .capture_page_db("mod/db", &database, &mut mint, Some(&published_map))
            .unwrap();
        assert!(
            second.items[0].raw_len > first.items[0].raw_len,
            "growth fixture must increase the captured image"
        );
        let page_size = first.items[0].raw_len as usize / first.page_digests.len();
        let established_pages = first.status.region_bytes as usize / page_size;
        assert!(
            second.page_digests.len().div_ceil(established_pages) <= PAGE_DB_RUN_BUDGET,
            "fixture must grow without crossing the established geometry boundary"
        );
        assert_eq!(second.status.region_bytes, first.status.region_bytes);
        assert_eq!(second.status.full_reupload_reason, None);
        assert!(second.status.run_count > first.status.run_count);

        let local = second.items[0]
            .chunks
            .iter()
            .filter(|reference| reference.staged_locally)
            .count();
        let reused = second.items[0].chunks.len() - local;
        assert!(local > 0, "growth must upload appended or changed regions");
        assert!(
            reused > 0,
            "growth below a boundary must retain unchanged regions"
        );
        assert!(second.items[0]
            .chunks
            .iter()
            .all(|reference| reference.slice.is_none()));

        let journal = Journal {
            module_id: "dbmod".into(),
            entries: BTreeMap::from([("mod/db".into(), second.items.clone())]),
            complete: true,
            ..Default::default()
        };
        let split = journal_to_entries(&journal, &published_map, 0, 2);
        assert_eq!(split.upload_ids.len(), local);
        assert!(!split.pin_ids.is_empty());
    }

    #[test]
    fn page_db_vacuum_and_truncation_keep_established_geometry() {
        let tmp = tempdir("pagedb-vacuum-truncate");
        let database = tmp.join("live.db");
        let writer = make_page_db(&database, 12_000);
        let bmk = [0x78; 32];
        let mut mint = seq_ids();

        let first_stage = staging(&bmk, &tmp.join("first-stage"));
        let first = first_stage
            .capture_page_db("mod/db", &database, &mut mint, None)
            .unwrap();
        let first_entries = entries_for("mod/db", first.items[0].clone());
        let mut map = DedupMap::default();
        map.warm_from_entries(&first_entries);
        map.warm_page_db_regions(&first_entries);

        let transaction = writer.unchecked_transaction().unwrap();
        for id in (0..12_000u32).step_by(97) {
            transaction
                .execute("UPDATE t SET v = ?1 WHERE id = ?2", (vec![0xA5; 960], id))
                .unwrap();
        }
        transaction.commit().unwrap();
        writer
            .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();

        let vacuum_stage = staging(&bmk, &tmp.join("vacuum-stage"));
        let vacuum = vacuum_stage
            .capture_page_db("mod/db", &database, &mut mint, Some(&map))
            .unwrap();
        let vacuum_changes = first
            .page_digests
            .iter()
            .zip(&vacuum.page_digests)
            .filter(|(left, right)| left != right)
            .count();
        assert!(
            vacuum_changes > 0,
            "VACUUM fixture must rewrite database pages"
        );
        assert_eq!(vacuum.status.region_bytes, first.status.region_bytes);
        assert_eq!(vacuum.status.full_reupload_reason, None);
        assert_eq!(
            vacuum.items[0].chunks.len(),
            vacuum.status.run_count as usize
        );

        let vacuum_entries = entries_for("mod/db", vacuum.items[0].clone());
        let mut vacuum_map = DedupMap::default();
        vacuum_map.warm_from_entries(&vacuum_entries);
        vacuum_map.warm_page_db_regions(&vacuum_entries);

        writer
            .execute("DELETE FROM t WHERE id >= 2_000", [])
            .unwrap();
        writer
            .execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let truncated_stage = staging(&bmk, &tmp.join("truncated-stage"));
        let truncated = truncated_stage
            .capture_page_db("mod/db", &database, &mut mint, Some(&vacuum_map))
            .unwrap();
        assert!(
            truncated.items[0].raw_len < vacuum.items[0].raw_len,
            "truncation fixture must reduce the image: {} vs {}",
            truncated.items[0].raw_len,
            vacuum.items[0].raw_len
        );
        assert_eq!(
            truncated.status.region_bytes, vacuum.status.region_bytes,
            "shrinkage must never select a finer geometry"
        );
        assert_eq!(truncated.status.full_reupload_reason, None);
        assert!(truncated.status.run_count < vacuum.status.run_count);
        assert_eq!(
            truncated.items[0].chunks.len(),
            truncated.status.run_count as usize
        );
    }

    #[test]
    fn page_db_content_addressed_head_migrates_with_reported_full_upload() {
        let tmp = tempdir("pagedb-migration");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 4_000);
        let bmk = [0x79; 32];
        let mut mint = seq_ids();

        let legacy_stage = staging(&bmk, &tmp.join("legacy-stage"));
        let seed = legacy_stage
            .capture_page_db("mod/db", &database, &mut mint, None)
            .unwrap();
        let mut legacy_entries = entries_for("mod/db", seed.items[0].clone());
        for data in &mut legacy_entries[0].items[0].data {
            let DataRef::Whole { obj } = data.clone() else {
                panic!("seed capture must produce whole regions");
            };
            *data = DataRef::Slice {
                len: obj.raw_len,
                slab: obj,
                offset: 0,
            };
        }
        assert!(legacy_entries[0].items[0]
            .data
            .iter()
            .all(|data| matches!(data, DataRef::Slice { .. })));

        let mut migration_map = DedupMap::default();
        migration_map.warm_from_entries(&legacy_entries);
        let report = migration_map.warm_page_db_regions(&legacy_entries);
        assert_eq!(report.migration_entries, 1);
        assert!(migration_map.region_rows.is_empty());
        assert_eq!(
            migration_map.region_geometry("mod/db"),
            Err(RegionColdReason::Migration)
        );

        let migrated_stage = staging(&bmk, &tmp.join("migrated-stage"));
        let migrated = migrated_stage
            .capture_page_db("mod/db", &database, &mut mint, Some(&migration_map))
            .unwrap();
        assert_eq!(
            migrated.status.full_reupload_reason,
            Some(PageDbReuploadReason::Migration)
        );
        assert!(migrated.items[0]
            .chunks
            .iter()
            .all(|reference| reference.staged_locally && reference.slice.is_none()));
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
