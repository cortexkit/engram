use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
};

use engram_store::{EngramStore, EngramStoreError};

#[derive(thiserror::Error, Debug)]
pub(crate) enum CleanupError {
    #[error("archive journal: {0}")]
    Store(#[from] EngramStoreError),
    #[error("archive cleanup: {0}")]
    Io(#[from] io::Error),
    /// Only the log may show this: a reply or a health text must not name a
    /// path.
    #[error("archive cleanup: {path}: {error}")]
    File { path: String, error: io::Error },
}

impl CleanupError {
    /// Say which file an error belongs to.
    pub(crate) fn at(path: &Path) -> impl FnOnce(Self) -> Self + '_ {
        move |error| match error {
            Self::Io(error) => Self::File {
                path: path.display().to_string(),
                error,
            },
            error => error,
        }
    }
}

/// Serialize final-name ownership changes and file operations for each ID.
/// Take this lock before the store transaction, and keep it through the link
/// or unlink. Streaming and read-back do not hold it.
#[derive(Default)]
pub(crate) struct Locks(Mutex<HashMap<[u8; 16], Weak<Mutex<()>>>>);

impl Locks {
    pub(crate) fn for_id(&self, id: [u8; 16]) -> Arc<Mutex<()>> {
        let mut locks = self.0.lock().unwrap();
        if let Some(lock) = locks.get(&id).and_then(Weak::upgrade) {
            return lock;
        }
        locks.retain(|_, lock| lock.strong_count() != 0);
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id, Arc::downgrade(&lock));
        lock
    }
}

pub(crate) struct Paths {
    pub(crate) folder: PathBuf,
    pub(crate) temp: PathBuf,
    pub(crate) published: PathBuf,
}

impl Paths {
    pub(crate) fn new(data_dir: &Path, id: [u8; 16]) -> Self {
        let folder = data_dir.join("archives");
        let hex = crate::hex16(&id);
        Self {
            temp: folder.join(".tmp").join(format!("{hex}.tmp")),
            published: folder.join(format!("{hex}.ckagent")),
            folder,
        }
    }
}

pub(crate) fn unlink(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// The caller holds the archive ID lock across this check and the unlink.
pub(crate) fn unlink_unowned(
    store: &EngramStore,
    id: [u8; 16],
    path: &Path,
) -> Result<(), CleanupError> {
    if store.archive_id_owner(id)?.is_none() {
        unlink(path)?;
    }
    Ok(())
}

pub(crate) fn sweep_temps(data_dir: &Path, locks: &Locks) -> Result<(), CleanupError> {
    for_file_name(&data_dir.join("archives/.tmp"), |path, name| {
        if let Some(stem) = name.strip_suffix(".tmp") {
            let lock = engram_core::wire_hex::decode(stem).map(|id| locks.for_id(id));
            let _guard = lock.as_ref().map(|lock| lock.lock().unwrap());
            unlink(path)?;
        }
        Ok(())
    })
}

/// Delete the files of archives whose writing was given up before the program
/// ended. A file that the store doesn't know stays. An archive is often the
/// only copy of a Fonso and is in no backup, and the store can be newer or
/// older than it: `ck upgrade --undo` puts the store from before the update
/// back, and a damaged store is replaced by an empty one. Importing the file
/// makes the archive known again.
pub(crate) fn sweep_given_up(
    data_dir: &Path,
    locks: &Locks,
    store: &EngramStore,
) -> Result<(), CleanupError> {
    let mut unknown = 0u64;
    for_file_name(&data_dir.join("archives"), |path, name| {
        if let Some(id) = name
            .strip_suffix(".ckagent")
            .and_then(engram_core::wire_hex::decode)
        {
            let lock = locks.for_id(id);
            let _guard = lock.lock().unwrap();
            if store.archive_write_given_up(id)? {
                unlink_unowned(store, id, path)?;
            } else if store.archive_id_owner(id)?.is_none() {
                unknown += 1;
            }
        }
        Ok(())
    })?;
    if unknown != 0 {
        tracing::warn!(
            n_files = unknown,
            "the archive folder has archives that the local database doesn't know; they stay \
            there, and importing one makes it usable again"
        );
    }
    Ok(())
}

fn for_file_name(
    folder: &Path,
    mut action: impl FnMut(&Path, &str) -> Result<(), CleanupError>,
) -> Result<(), CleanupError> {
    let entries = match fs::read_dir(folder) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result.map_err(|error| CleanupError::at(folder)(error.into()))?,
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            let path = entry.path();
            action(&path, name).map_err(CleanupError::at(&path))?;
        }
    }
    Ok(())
}
