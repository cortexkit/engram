use std::{io, path::Path, sync::OnceLock};

use cortexkit_store::{
    acquire_store_lease, Migration, SqliteOpenOptions, SqliteOpener, StoreError,
};
use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use rusqlite::{Connection, Error, ErrorCode, OpenFlags};

use crate::{EngramStoreError, SharedConnection, NS};

impl EngramStoreError {
    pub fn is_startup_damage(&self) -> bool {
        match self {
            Self::Store(error) => error.is_damaged(),
            Self::Db(error) => matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
            ),
            Self::InvalidData(_) | Self::PendingLegacyControlAppends => true,
            Self::Conflict(_) => false,
        }
    }
}

pub(crate) fn open(
    descriptor: &StorageDescriptor,
    chain: &[Migration],
) -> Result<SharedConnection, EngramStoreError> {
    // cortexkit-store serializes SQLite initialization before opening its
    // own connections. Our immutable connection can be the first to use
    // SQLite, so serialize that initialization across Engram opens too.
    static SQLITE_INIT: OnceLock<Result<(), String>> = OnceLock::new();
    SQLITE_INIT
        .get_or_init(|| {
            Connection::open_in_memory()
                .map(drop)
                .map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(|error| StoreError::Backend(format!("sqlite initialization: {error}")))?;
    let lease = acquire_store_lease(descriptor)?;
    let store = if let StorageBackend::Sqlite { path } = &descriptor.backend {
        // SQLite's write opener can claim an owner, change journal mode and
        // checkpoint. Refuse conclusive damage in a clean file before that.
        // A pending journal or WAL can supply the committed schema instead;
        // let SQLite do its normal replay before validating those files.
        if path.is_empty()
            || path == ":memory:"
            || path.starts_with("file:")
            || needs_recovery(path)
        {
            // The opener that checks for lost commits takes its own lease.
            // It can also finish a replacement before SQLite sees the old file.
            drop(lease);
            SqliteOpener::new(descriptor)
                .look_for_lost_commits()
                .open()?
        } else {
            // Without a log or an outstanding report there is no loss to look
            // for. Keep the lease from this check through the first write.
            if let Err(error) = inspect_clean_file(path, chain) {
                if error.is_startup_damage() {
                    return Err(error);
                }
            }
            lease.open_live(SqliteOpenOptions::default())?
        }
    } else {
        lease.open_live(SqliteOpenOptions::default())?
    };
    crate::repair::notices::after_open(descriptor, &store);
    let inner = SharedConnection::new(store);
    inner.with_conn(|conn| Ok(check_startup_schema(conn, chain)))??;
    Ok(inner)
}

fn needs_recovery(path: &str) -> bool {
    fn may_exist(path: &Path) -> bool {
        !std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }
    let has_log = match std::fs::symlink_metadata(format!("{path}-wal")) {
        Ok(meta) => !meta.is_file() || meta.len() != 0,
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    };
    if has_log || may_exist(Path::new(&format!("{path}.cortexkit-repair"))) {
        return true;
    }
    // A previous open can have checkpointed the WAL before acknowledging its
    // report. The library still reports that loss even though the WAL is gone.
    let dir = Path::new(path).with_file_name(crate::repair::notices::DAMAGED_COPIES);
    match dir.read_dir() {
        Ok(mut entries) => entries.any(|entry| {
            entry.map_or(true, |entry| {
                entry.file_name().to_string_lossy().ends_with("-wal")
                    && may_exist(&entry.path().join("lost-commits.json"))
            })
        }),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

fn inspect_clean_file(path: &str, chain: &[Migration]) -> Result<(), EngramStoreError> {
    let bytes = match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.len() > 0 => metadata.len(),
        _ => return Ok(()),
    };
    for suffix in ["-journal", "-wal"] {
        match std::fs::metadata(format!("{path}{suffix}")) {
            Ok(metadata) if metadata.len() == 0 => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => return Ok(()),
        }
    }

    // An ordinary read-only WAL connection can still create -wal and -shm.
    // The store lease excludes cooperating writers during this immutable look.
    let uri = immutable_uri(Path::new(path)).map_err(StoreError::Io)?;
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let page_size: u32 = conn.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let pages: u32 = conn.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    if u64::from(pages) * u64::from(page_size) > bytes {
        return Err(EngramStoreError::InvalidData(
            "database is shorter than its SQLite page count".into(),
        ));
    }
    check_startup_schema(&conn, chain)
}

pub(crate) fn check_startup_schema(
    conn: &Connection,
    chain: &[Migration],
) -> Result<(), EngramStoreError> {
    check_ledger(conn, chain).map_err(|error| {
        // Missing columns and invalid types in the ledger are not temporary
        // SQLite failures. The same read on the write path rejects them too.
        if matches!(error.sqlite_error_code(), Some(ErrorCode::Unknown))
            || matches!(
                error,
                Error::InvalidColumnType(..) | Error::IntegralValueOutOfRange(..)
            )
        {
            EngramStoreError::InvalidData(error.to_string())
        } else {
            error.into()
        }
    })?;
    // Migration 36 dropped the generic append journal. The old binary must
    // finish any outstanding append before that journal can be removed.
    let legacy: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='pending_control_appends')",
        [], |row| row.get(0),
    )?;
    if legacy
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pending_control_appends)",
            [],
            |row| row.get(0),
        )?
    {
        return Err(EngramStoreError::PendingLegacyControlAppends);
    }
    Ok(())
}

fn check_ledger(conn: &Connection, chain: &[Migration]) -> rusqlite::Result<()> {
    let has_ledger: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='cortexkit_schema_version')",
        [],
        |row| row.get(0),
    )?;
    if !has_ledger {
        return Ok(());
    }
    let mut statement = conn.prepare(
        "SELECT version, applied_at_unix FROM cortexkit_schema_version WHERE namespace=?1 ORDER BY version",
    )?;
    let mut rows = statement.query([NS])?;
    let mut expected = chain.iter().map(|migration| migration.version).peekable();
    while let Some(row) = rows.next()? {
        let version: u32 = row.get(0)?;
        let _: i64 = row.get(1)?;
        if expected.next_if_eq(&version).is_none() {
            // An older binary cannot know which later versions were released.
            // It can still verify its own prefix, including after an undo.
            if expected.peek().is_none() && chain.last().is_none_or(|m| version > m.version) {
                continue;
            }
            return Err(Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                Some(format!("unexpected migration ledger entry {version}")),
            ));
        }
    }
    Ok(())
}

fn immutable_uri(path: &Path) -> io::Result<String> {
    let path = std::path::absolute(path)?;
    let path = path
        .to_str()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    #[cfg(windows)]
    let path = path.replace('\\', "/");
    let mut uri = String::from("file:");
    #[cfg(windows)]
    if path.starts_with("//") {
        // Keep a UNC path in the path portion, not the URI authority.
        uri.push_str("//");
    }
    if !path.starts_with('/') {
        uri.push('/');
    }
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'_' | b'.') {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write;
            let _ = write!(uri, "%{byte:02X}");
        }
    }
    uri.push_str("?immutable=1");
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{tests::descriptor_at, tests::store, tests::store_dir, EngramStore};

    #[test]
    fn a_future_migration_does_not_make_a_valid_ledger_damaged() {
        let (dir, store) = store();
        let future = EngramStore::binary_schema_head() + 1;
        drop(store);
        let raw = Connection::open(dir.join("store.db")).unwrap();
        raw.execute(
            "INSERT INTO cortexkit_schema_version VALUES ('engram', ?1, 0)",
            [i64::try_from(future).unwrap()],
        )
        .unwrap();
        drop(raw);
        let reopened = EngramStore::open(&descriptor_at(&dir)).unwrap();
        assert_eq!(reopened.schema_head().unwrap(), future);
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_pending_wal_can_supply_the_committed_migration_ledger() {
        let (dir, store) = store();
        drop(store);
        let path = dir.join("store.db");
        let raw = Connection::open(&path).unwrap();
        raw.execute(
            "DELETE FROM cortexkit_schema_version WHERE namespace='engram' AND version=2",
            [],
        )
        .unwrap();
        raw.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA wal_autocheckpoint=0;")
            .unwrap();
        // The main file alone is inconsistent. The restored row is committed,
        // but only in the WAL, as after a process exits without a checkpoint.
        raw.execute(
            "INSERT INTO cortexkit_schema_version VALUES ('engram', 2, 0)",
            [],
        )
        .unwrap();
        let copy = store_dir();
        for name in ["store.db", "store.db-wal"] {
            std::fs::copy(dir.join(name), copy.join(name)).unwrap();
        }
        drop(raw);
        let reopened = EngramStore::open(&descriptor_at(&copy)).unwrap();
        assert_eq!(
            reopened.schema_head().unwrap(),
            EngramStore::binary_schema_head()
        );
        drop(reopened);
        std::fs::remove_dir_all(copy).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
