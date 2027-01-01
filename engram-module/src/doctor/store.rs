use std::{
    io::{self, Read},
    path::Path,
    time::{Duration, Instant},
};

use cortexkit_doctor::{
    module::{CheckError, FixOutcome, FixRefusal},
    Evidence, EvidenceValue, Finding, Mode, PathCategory, Severity,
};
use cortexkit_store::{acquire_store_lease, StoreError, StoreLease};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use engram_store::{Compaction, EngramStore, PageUsage};
use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::{
    disk::{self, Space, MIB},
    evidence, failed, finding, path_evidence, repair, report, summaries,
};

pub(super) const DB: &str = "store.db";
pub(super) const FREE_SPACE: &str = "store.free_space";
/// The name that the CortexKit service gives every module's own store. The lease
/// and the owner in the database carry it, so with another name the doctor would
/// neither notice a running program nor recognize its database.
const STORAGE_NAMESPACE: &str = "default";

pub(super) fn missing() -> Result<Finding, CheckError> {
    report(
        "store.missing",
        Severity::Info,
        summaries::STORE_MISSING,
        vec![],
    )
}

pub(super) fn in_use(data: &Path) -> io::Result<bool> {
    Ok(disk::exists(&data.join("store.db-wal"))? || disk::exists(&data.join("store.db-shm"))?)
}

enum Database {
    Missing,
    NotSqlite,
    Sqlite(Header),
}

struct Header {
    pages: Pages,
    user_version: u32,
}

struct Pages {
    bytes: u64,
    page_size: u64,
    page_count: u64,
    freelist: u64,
}

impl Pages {
    fn free_bytes(&self) -> u64 {
        self.freelist * self.page_size
    }

    fn worth_compacting(&self) -> bool {
        self.page_size.is_power_of_two()
            && (512..=65_536).contains(&self.page_size)
            && self.freelist < self.page_count
            && self.free_bytes() <= self.bytes
            && self.free_bytes() >= 256 * MIB
            && self.free_bytes() >= self.bytes.div_ceil(4)
    }

    fn live_bytes(&self) -> u64 {
        self.bytes - self.free_bytes()
    }

    /// VACUUM builds a copy and journals the replacement. Reserve room for
    /// both, with extra space for metadata and filesystem allocation overhead.
    fn space_to_compact(&self) -> u64 {
        self.live_bytes().saturating_mul(2).saturating_add(64 * MIB)
    }
}

fn read_header(path: &Path) -> io::Result<Database> {
    let Some(mut file) = disk::open(path)? else {
        return Ok(Database::Missing);
    };
    let bytes = file.metadata()?.len();
    let mut header = [0; 100];
    match file.read_exact(&mut header) {
        Ok(()) if &header[..16] == b"SQLite format 3\0" => {}
        Ok(()) => return Ok(Database::NotSqlite),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            return Ok(Database::NotSqlite)
        }
        Err(error) => return Err(error),
    }
    let u32_at = |offset| u32::from_be_bytes(header[offset..offset + 4].try_into().unwrap());
    let page_size = u16::from_be_bytes([header[16], header[17]]);
    Ok(Database::Sqlite(Header {
        pages: Pages {
            bytes,
            page_size: if page_size == 1 {
                65_536
            } else {
                page_size.into()
            },
            page_count: u32_at(28).into(),
            freelist: u32_at(36).into(),
        },
        user_version: u32_at(60),
    }))
}

fn use_finding() -> Result<Finding, CheckError> {
    report(
        "store.in_use",
        Severity::Info,
        summaries::STORE_IN_USE,
        vec![],
    )
}

fn with_store_file(id: &str, summary: &str, path: &Path) -> Result<Finding, CheckError> {
    report(
        id,
        Severity::Error,
        summary,
        vec![path_evidence("store_file", PathCategory::Data, path)?],
    )
}

pub(super) fn check(
    data: &Path,
    mode: Mode,
    findings: &mut Vec<Finding>,
) -> Result<(), CheckError> {
    let path = data.join(DB);
    let busy = in_use(data).map_err(|_| CheckError)?;
    let noted = repair::has_damage_note(data);
    match read_header(&path).map_err(|_| CheckError)? {
        Database::Missing => findings.push(missing()?),
        Database::NotSqlite if noted => {
            let bytes = path.metadata().map_or(0, |meta| meta.len());
            findings.push(repair::finding(data, &path, bytes, true)?);
        }
        Database::NotSqlite => findings.push(with_store_file(
            "store.not_sqlite",
            summaries::STORE_NOT_SQLITE,
            &path,
        )?),
        Database::Sqlite(header) => {
            if u64::from(header.user_version) > EngramStore::binary_schema_head() {
                findings.push(newer(header.user_version.into())?);
                return Ok(());
            }
            if !noted && header.pages.worth_compacting() {
                findings.push(finding(
                    FREE_SPACE,
                    Severity::Warning,
                    summaries::STORE_FREE_SPACE,
                    vec![
                        evidence(
                            "free_bytes",
                            EvidenceValue::Bytes(header.pages.free_bytes()),
                        )?,
                        evidence("store_in_use", EvidenceValue::Bool(busy))?,
                    ],
                    Some((true, summaries::STORE_COMPACT_STEP, 600_000)),
                )?);
            }
            if mode == Mode::Full && !busy {
                // Recheck immediately before the immutable open: the daemon may
                // have started since the quick scan read the main file header.
                if in_use(data).map_err(|_| CheckError)? {
                    findings.push(use_finding()?);
                    if noted {
                        findings.push(repair::finding(data, &path, header.pages.bytes, true)?);
                    }
                } else {
                    full(data, &path, &header, findings)?;
                }
            } else if noted {
                findings.push(repair::finding(data, &path, header.pages.bytes, true)?);
            }
        }
    }
    if busy {
        findings.push(use_finding()?);
    }
    Ok(())
}

fn newer(version: u64) -> Result<Finding, CheckError> {
    report(
        "store.newer_than_program",
        Severity::Warning,
        summaries::STORE_NEWER_THAN_PROGRAM,
        vec![evidence("schema_version", EvidenceValue::Count(version))?],
    )
}

fn table(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name = ?1 AND type = 'table')",
        [name],
        |row| row.get(0),
    )
}

fn full(
    data: &Path,
    path: &Path,
    header: &Header,
    findings: &mut Vec<Finding>,
) -> Result<(), CheckError> {
    let mut owned = false;
    let checked = (|| -> rusqlite::Result<_> {
        let url = reqwest::Url::from_file_path(path)
            .map_err(|_| rusqlite::Error::InvalidPath(path.into()))?;
        let conn = Connection::open_with_flags(
            format!("{url}?mode=ro&immutable=1"),
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;")?;
        use rusqlite::OptionalExtension as _;
        let owner = if table(&conn, "cortexkit_owner")? {
            conn.query_row(
                "SELECT module_id, storage_namespace FROM cortexkit_owner WHERE id = 1",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
        } else {
            None
        };
        owned = owner.as_ref().is_some_and(|(module, namespace)| {
            module == crate::DEFAULT_MODULE_ID && namespace == STORAGE_NAMESPACE
        });
        if owner.is_some() && !owned {
            return Ok((conn, 0, true, true));
        }
        let recorded: i64 = if table(&conn, "cortexkit_schema_version")? {
            conn.query_row("SELECT COALESCE(MAX(version), 0) FROM cortexkit_schema_version WHERE namespace = 'engram'", [], |row| row.get(0))?
        } else {
            0
        };
        let version = recorded.max(header.user_version.into());
        let newer = version > EngramStore::binary_schema_head() as i64;
        let healthy = newer
            || conn.query_row("PRAGMA quick_check(1)", [], |row| row.get::<_, String>(0))? == "ok";
        Ok((conn, version, healthy, false))
    })();
    let (conn, version, healthy, foreign) = match checked {
        Ok(checked) => checked,
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
            ) =>
        {
            findings.push(use_finding()?);
            return Ok(());
        }
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
            ) =>
        {
            findings.push(repair::finding(
                data,
                path,
                header.pages.bytes,
                owned && u64::from(header.user_version) <= EngramStore::binary_schema_head(),
            )?);
            return Ok(());
        }
        Err(_) => return Err(CheckError),
    };
    if foreign {
        findings.push(with_store_file(
            "store.foreign",
            "This database belongs to another program.",
            path,
        )?);
        return Ok(());
    }
    let version = u64::try_from(version).map_err(|_| CheckError)?;
    if version > EngramStore::binary_schema_head() {
        findings.push(newer(version)?);
        // A newer store can change or drop the tables these checks know.
        return Ok(());
    }
    if !healthy {
        findings.push(repair::finding(data, path, header.pages.bytes, owned)?);
        return Ok(());
    }
    if !in_use(data).map_err(|_| CheckError)? {
        repair::clear_damage_note(data);
    }
    let has_table = |name| table(&conn, name).map_err(|_| CheckError);
    if has_table("restore_journal")? {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT restore_id) FROM restore_journal
             WHERE state IN ('prepared', 'installing', 'installed', 'validated_offline', 'seeded')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| CheckError)?;
        if count > 0 {
            findings.push(report(
                "restore.unrecovered",
                Severity::Warning,
                summaries::RESTORE_INTERRUPTED,
                vec![evidence(
                    "restore_count",
                    EvidenceValue::Count(count as u64),
                )?],
            )?);
        }
    }
    if has_table("generations")? {
        let mut stmt = conn
            .prepare("SELECT pub_id FROM generations WHERE published = 0")
            .map_err(|_| CheckError)?;
        let mut rows = stmt.query([]).map_err(|_| CheckError)?;
        let mut missing = 0;
        let staging = data.join("staging");
        let staging_exists = disk::directory(&staging);
        while let Some(row) = rows.next().map_err(|_| CheckError)? {
            let id: [u8; 16] = row.get(0).map_err(|_| CheckError)?;
            if !staging_exists || !disk::directory(&staging.join(crate::hex16(&id))) {
                missing += 1;
            }
        }
        if missing > 0 {
            findings.push(report(
                "staging.missing",
                Severity::Warning,
                summaries::STAGING_MISSING,
                vec![evidence("generation_count", EvidenceValue::Count(missing))?],
            )?);
        }
    }
    Ok(())
}

pub(super) fn descriptor(data: &Path) -> Option<StorageDescriptor> {
    Some(StorageDescriptor {
        module_id: crate::DEFAULT_MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data.join(DB).to_str()?.into(),
        },
    })
}

pub(super) fn lease(data: &Path) -> Result<StoreLease, FixOutcome> {
    let descriptor = descriptor(data).ok_or_else(|| failed("invalid_store_path"))?;
    // Taking the daemon's lease prepares the directory as owner-only, just
    // as startup does. Success also advances the writer counter in the lease.
    acquire_store_lease(&descriptor).map_err(|error| match error {
        StoreError::Lease(cortexkit_lease::LeaseError::Held { .. }) => {
            FixOutcome::refused(FixRefusal::ModuleRunning)
        }
        error if error.is_storage_full() => failed("disk_full"),
        _ => failed("lease_failed"),
    })
}

pub(super) fn compact(data: &Path, space: impl Fn(&Path) -> io::Result<Space>) -> FixOutcome {
    let _lease = match lease(data) {
        Ok(lease) => lease,
        Err(outcome) => return outcome,
    };
    let path = data.join(DB);
    let pages = match read_header(&path) {
        Ok(Database::Sqlite(header)) if header.pages.worth_compacting() => header.pages,
        Ok(_) => return FixOutcome::refused(FixRefusal::PlanChanged),
        Err(_) => return failed("store_unreadable"),
    };
    match space(data) {
        Ok(space) if space.available < pages.space_to_compact() => return failed("disk_full"),
        Err(_) => return failed("disk_space_unavailable"),
        _ => {}
    }
    let vacuum = || -> rusqlite::Result<()> {
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL; VACUUM;")
    };
    if let Err(error) = vacuum() {
        return match error.sqlite_error_code() {
            Some(ErrorCode::DiskFull) => failed("disk_full"),
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                FixOutcome::refused(FixRefusal::FilesInUse)
            }
            _ => failed("compact_failed"),
        };
    }
    let result = (|| -> Result<Vec<Evidence>, CheckError> {
        let after = std::fs::metadata(&path).map_err(|_| CheckError)?.len();
        Ok(vec![
            evidence("before_bytes", EvidenceValue::Bytes(pages.bytes))?,
            evidence("after_bytes", EvidenceValue::Bytes(after))?,
        ])
    })();
    match result {
        Ok(evidence) => FixOutcome::fixed(evidence).unwrap_or_else(|_| failed("compact_failed")),
        Err(_) => failed("compact_failed"),
    }
}

/// The daemon isn't ready until startup ends, so it only compacts a store
/// whose rewrite is quick. The offline doctor handles larger ones.
const STARTUP_LIVE_LIMIT: u64 = 1_000_000_000;
/// The supervisor restarts a module that misses its health checks for about a
/// minute and a half. Give up well before that on a disk too slow for the
/// rewrite, or every restart would be cut short in the same way.
const STARTUP_TIME_LIMIT: Duration = Duration::from_secs(20);

/// Return the free space of the daemon's own store to the disk, when the
/// doctor would advise it. `store` holds the module's lease for as long as
/// this runs. The store is usable afterwards whatever happens here, so
/// failures are logged and startup goes on.
pub(crate) fn compact_at_startup(store: &EngramStore, data: &Path) {
    let Some(outcome) = startup_compaction(store, data, disk::space) else {
        return;
    };
    match outcome {
        StartupCompaction::Skipped(detail) => tracing::info!(
            detail = %detail,
            "the local database has unused space, but it is not freed now"
        ),
        StartupCompaction::Done {
            before_bytes,
            after_bytes,
            elapsed_ms,
        } => tracing::info!(
            before_bytes,
            after_bytes,
            elapsed_ms,
            "freed the unused space of the local database"
        ),
        StartupCompaction::FileKeptByReader {
            after_bytes,
            elapsed_ms,
        } => tracing::info!(
            after_bytes,
            elapsed_ms,
            "freed the unused space of the local database; the file shrinks once no other program \
             reads it"
        ),
        StartupCompaction::Failed {
            before_bytes,
            elapsed_ms,
            error,
        } => tracing::warn!(
            before_bytes,
            elapsed_ms,
            error = %error,
            "could not free the unused space of the local database; it is unchanged"
        ),
    }
}

/// What happened to the unused space of the store at startup.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StartupCompaction {
    Skipped(String),
    Done {
        before_bytes: u64,
        after_bytes: u64,
        elapsed_ms: u64,
    },
    FileKeptByReader {
        after_bytes: u64,
        elapsed_ms: u64,
    },
    Failed {
        before_bytes: u64,
        elapsed_ms: u64,
        error: String,
    },
}

enum Startup {
    NotNeeded,
    Skip(String),
    Compact,
}

fn startup_plan(usage: PageUsage, space: impl FnOnce() -> io::Result<Space>) -> Startup {
    let pages = Pages {
        bytes: usage.page_count * usage.page_size,
        page_size: usage.page_size,
        page_count: usage.page_count,
        freelist: usage.free_pages,
    };
    if !pages.worth_compacting() {
        return Startup::NotNeeded;
    }
    let live = pages.live_bytes();
    if live > STARTUP_LIVE_LIMIT {
        return Startup::Skip(format!(
            "{live} live bytes would delay startup; `ck-engram doctor` can compact it while the module is stopped"
        ));
    }
    let required = pages.space_to_compact();
    match space() {
        Ok(space) if space.available < required => Startup::Skip(format!(
            "it needs {required} free bytes and the disk has {}",
            space.available
        )),
        Err(error) => Startup::Skip(format!("cannot read free disk space: {error}")),
        Ok(_) => Startup::Compact,
    }
}

/// `None` when there is nothing to free.
pub(super) fn startup_compaction(
    store: &EngramStore,
    data: &Path,
    space: impl Fn(&Path) -> io::Result<Space>,
) -> Option<StartupCompaction> {
    let usage = match store.page_usage() {
        Ok(usage) => usage,
        Err(error) => return Some(StartupCompaction::Skipped(error.to_string())),
    };
    match startup_plan(usage, || space(data)) {
        Startup::NotNeeded => return None,
        Startup::Skip(reason) => return Some(StartupCompaction::Skipped(reason)),
        Startup::Compact => {}
    }
    let file_bytes = || std::fs::metadata(data.join(DB)).map_or(0, |meta| meta.len());
    let before_bytes = file_bytes();
    let started = Instant::now();
    let outcome = store.compact(STARTUP_TIME_LIMIT);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let after_bytes = file_bytes();
    Some(match outcome {
        Ok(Compaction::Done) => StartupCompaction::Done {
            before_bytes,
            after_bytes,
            elapsed_ms,
        },
        Ok(Compaction::FileKeptByReader) => StartupCompaction::FileKeptByReader {
            after_bytes,
            elapsed_ms,
        },
        Ok(Compaction::SkippedForReader) => {
            StartupCompaction::Skipped("another program is reading it".into())
        }
        Err(error) => StartupCompaction::Failed {
            before_bytes,
            elapsed_ms,
            error: error.to_string(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_compacts_only_what_the_doctor_would_when_it_is_quick_and_fits() {
        let plan = |live: u64, free: u64, available: u64| {
            let usage = PageUsage {
                page_size: 4096,
                page_count: (live + free) / 4096,
                free_pages: free / 4096,
            };
            match startup_plan(usage, || Ok(Space { available })) {
                Startup::NotNeeded => "not needed",
                Startup::Skip(_) => "skip",
                Startup::Compact => "compact",
            }
        };
        let room = 10 * 1024 * MIB;
        assert_eq!(plan(240 * MIB, 3000 * MIB, room), "compact");
        assert_eq!(plan(240 * MIB, 255 * MIB, room), "not needed");
        assert_eq!(plan(900 * MIB, 299 * MIB, room), "not needed");
        assert_eq!(plan(953 * MIB, 3000 * MIB, room), "compact");
        assert_eq!(plan(954 * MIB, 3000 * MIB, room), "skip");
        let needed = 2 * 240 * MIB + 64 * MIB;
        assert_eq!(plan(240 * MIB, 3000 * MIB, needed), "compact");
        assert_eq!(plan(240 * MIB, 3000 * MIB, needed - 1), "skip");
    }
}
