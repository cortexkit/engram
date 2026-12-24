//! Reading a database that its module closed.
//!
//! When the last connection to a WAL database closes, SQLite writes the log
//! back into the file and removes the `-wal` and the `-shm`. The file alone is
//! then the whole database. It is opened as `immutable`, because any other open
//! would create both files again.
//!
//! An immutable connection takes no lock and doesn't notice other writers. The
//! module may start in the middle, so the file is compared before and after,
//! and nothing that was read is used unless the database stayed closed.

use super::{header_declares_wal, open_page_source, sqlite_uri, DbCaptureError};
use rusqlite::{Connection, OpenFlags};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How old a file's last change must be before an unchanged time stamp proves
/// that nobody wrote to it since. The coarsest stamps in use, on FAT, have steps
/// of two seconds.
const SETTLED: Duration = Duration::from_millis(if cfg!(any(test, feature = "test-support")) {
    50
} else {
    2_000
});

/// A closed database, as it was before it was read.
pub(super) struct ClosedDatabase {
    path: PathBuf,
    seen: Seen,
}

/// What changes when somebody writes to a file or replaces it.
///
/// SQLite's change counter in the header isn't part of it: in WAL mode only a
/// commit that writes the first page raises it, and most commits don't.
#[derive(PartialEq, Eq)]
struct Seen {
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(windows)]
    identity: crate::windows_file::FileIdentity,
    bytes: u64,
    modified: SystemTime,
}

impl Seen {
    fn of(path: &Path) -> std::io::Result<Self> {
        let file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        Ok(Self {
            #[cfg(unix)]
            identity: {
                use std::os::unix::fs::MetadataExt;
                (metadata.dev(), metadata.ino())
            },
            #[cfg(windows)]
            identity: crate::windows_file::handle_full_identity(&file)?,
            bytes: metadata.len(),
            modified: metadata.modified()?,
        })
    }
}

/// The file SQLite keeps beside a database under this suffix.
pub(super) fn companion(database: &Path, suffix: &str) -> PathBuf {
    let mut name = database.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

/// Whether the file alone is the database: it declares WAL, and none of the
/// files lies beside it that SQLite needs while a database is open. If only
/// some are missing, somebody removed them, and commits may be missing too.
fn is_closed(database: &Path) -> bool {
    // A companion that can't be looked up is not known to be absent.
    let absent = |suffix| {
        fs::symlink_metadata(companion(database, suffix))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    };
    absent("-wal") && absent("-shm") && absent("-journal") && header_declares_wal(database)
}

fn open_failed(error: impl std::fmt::Display) -> DbCaptureError {
    DbCaptureError::Open(format!("read a closed database: {error}"))
}

/// Open the file by itself. SQLite creates nothing beside it, takes no lock and
/// ignores a `-wal` that is there.
pub(super) fn open_file_alone(database: &Path) -> Result<Connection, DbCaptureError> {
    Connection::open_with_flags(
        sqlite_uri(database, "mode=ro&immutable=1")?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(open_failed)
}

/// Open a PageDb source to look at it, whether or not its module runs. Nothing
/// may be backed up from this connection: the module can start at any moment,
/// and only [`ClosedDatabase::still_closed`] would show it.
pub(super) fn open_for_a_look(database: &Path) -> Result<Connection, DbCaptureError> {
    if is_closed(database) {
        open_file_alone(database)
    } else {
        open_page_source(database)
    }
}

impl ClosedDatabase {
    /// `None` if the database is open, or wasn't closed cleanly.
    ///
    /// Waits up to two seconds if the file was changed only just now: a write
    /// right after this could otherwise leave the same time stamp.
    pub(super) fn find(database: &Path) -> Result<Option<Self>, DbCaptureError> {
        for _ in 0..3 {
            if !is_closed(database) {
                return Ok(None);
            }
            let seen = Seen::of(database).map_err(open_failed)?;
            match SystemTime::now().duration_since(seen.modified) {
                Ok(age) if age < SETTLED => std::thread::sleep(SETTLED - age),
                // Old enough, or from the future after the clock was set back.
                _ => {
                    return Ok(Some(Self {
                        path: database.to_path_buf(),
                        seen,
                    }))
                }
            }
        }
        Err(open_failed("the file keeps changing"))
    }

    pub(super) fn open(&self) -> Result<Connection, DbCaptureError> {
        open_file_alone(&self.path)
    }

    /// Fails if the module opened the database since [`ClosedDatabase::find`].
    /// What was read may then be a mix of two states.
    pub(super) fn still_closed(&self) -> Result<(), DbCaptureError> {
        // In this order: a module that closes in between has finished writing
        // once its companions are gone, so its changes show in the second look.
        if is_closed(&self.path) && Seen::of(&self.path).is_ok_and(|now| now == self.seen) {
            Ok(())
        } else {
            Err(open_failed("its module opened it in the meantime"))
        }
    }
}

/// Lets a test act on a source while it is being read.
#[cfg(any(test, feature = "test-support"))]
pub mod while_reading {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    type Act = Box<dyn FnOnce() + Send>;
    static ACTS: Mutex<Option<HashMap<PathBuf, Act>>> = Mutex::new(None);

    /// Run `act` once, in the middle of the next capture of `database`: between
    /// two pages of a PageDb, right before the copy of a WholeDb.
    pub fn once(database: &Path, act: impl FnOnce() + Send + 'static) {
        ACTS.lock()
            .unwrap()
            .get_or_insert_default()
            .insert(database.canonicalize().unwrap(), Box::new(act));
    }

    pub(in crate::capture_db) fn reached(connection: &rusqlite::Connection) {
        let Some(database) = connection
            .path()
            .and_then(|p| Path::new(p).canonicalize().ok())
        else {
            return;
        };
        let act = ACTS
            .lock()
            .unwrap()
            .as_mut()
            .and_then(|acts| acts.remove(&database));
        if let Some(act) = act {
            act();
        }
    }
}
