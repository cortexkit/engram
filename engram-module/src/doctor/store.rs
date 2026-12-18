use std::{
    io::{self, Read},
    path::Path,
};

use cortexkit_doctor::{
    module::{CheckError, FixOutcome, FixRefusal},
    Evidence, EvidenceValue, Finding, Mode, PathCategory, Severity,
};
use cortexkit_store::{acquire_store_lease, StoreError, StoreLease};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use rusqlite::{Connection, ErrorCode, OpenFlags};

use super::{
    disk::{self, Space, MIB},
    evidence, failed, finding, path_evidence, report, summaries,
};

pub(super) const DB: &str = "store.db";
pub(super) const FREE_SPACE: &str = "store.free_space";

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
    bytes: u64,
    page_size: u64,
    page_count: u64,
    freelist: u64,
    user_version: u32,
}

impl Header {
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
        bytes,
        page_size: if page_size == 1 {
            65_536
        } else {
            page_size.into()
        },
        page_count: u32_at(28).into(),
        freelist: u32_at(36).into(),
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
    match read_header(&path).map_err(|_| CheckError)? {
        Database::Missing => findings.push(missing()?),
        Database::NotSqlite => findings.push(with_store_file(
            "store.not_sqlite",
            summaries::STORE_NOT_SQLITE,
            &path,
        )?),
        Database::Sqlite(header) => {
            if header.worth_compacting() {
                findings.push(finding(
                    FREE_SPACE,
                    Severity::Warning,
                    summaries::STORE_FREE_SPACE,
                    vec![
                        evidence("free_bytes", EvidenceValue::Bytes(header.free_bytes()))?,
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
                } else {
                    full(data, &path, &header, findings)?;
                }
            }
        }
    }
    if busy {
        findings.push(use_finding()?);
    }
    Ok(())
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
    let checked = (|| -> rusqlite::Result<Option<_>> {
        let url = reqwest::Url::from_file_path(path)
            .map_err(|_| rusqlite::Error::InvalidPath(path.into()))?;
        let conn = Connection::open_with_flags(
            format!("{url}?mode=ro&immutable=1"),
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;")?;
        let result: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if result != "ok" {
            return Ok(None);
        }
        let recorded: i64 = if table(&conn, "cortexkit_schema_version")? {
            conn.query_row("SELECT COALESCE(MAX(version), 0) FROM cortexkit_schema_version WHERE namespace = 'engram'", [], |row| row.get(0))?
        } else {
            0
        };
        Ok(Some((conn, recorded)))
    })();
    let (conn, recorded) = match checked {
        Ok(Some(checked)) => checked,
        Ok(None) => {
            findings.push(with_store_file(
                "store.corrupt",
                summaries::STORE_CORRUPT,
                path,
            )?);
            return Ok(());
        }
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
            ) =>
        {
            findings.push(with_store_file(
                "store.corrupt",
                summaries::STORE_CORRUPT,
                path,
            )?);
            return Ok(());
        }
        Err(_) => return Err(CheckError),
    };
    let version =
        u64::try_from(recorded.max(header.user_version.into())).map_err(|_| CheckError)?;
    if version > engram_store::EngramStore::binary_schema_head() {
        findings.push(report(
            "store.newer_than_program",
            Severity::Error,
            summaries::STORE_NEWER_THAN_PROGRAM,
            vec![evidence("schema_version", EvidenceValue::Count(version))?],
        )?);
        // A newer store can change or drop the tables these checks know.
        return Ok(());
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
        storage_namespace: crate::DEFAULT_MODULE_ID.into(),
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
    let header = match read_header(&path) {
        Ok(Database::Sqlite(header)) if header.worth_compacting() => header,
        Ok(_) => return FixOutcome::refused(FixRefusal::PlanChanged),
        Err(_) => return failed("store_unreadable"),
    };
    // VACUUM builds a copy and journals the replacement. Reserve room for
    // both, with extra space for metadata and filesystem allocation overhead.
    let required = header
        .live_bytes()
        .saturating_mul(2)
        .saturating_add(64 * MIB);
    match space(data) {
        Ok(space) if space.available < required => return failed("disk_full"),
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
            evidence("before_bytes", EvidenceValue::Bytes(header.bytes))?,
            evidence("after_bytes", EvidenceValue::Bytes(after))?,
        ])
    })();
    match result {
        Ok(evidence) => FixOutcome::fixed(evidence).unwrap_or_else(|_| failed("compact_failed")),
        Err(_) => failed("compact_failed"),
    }
}
