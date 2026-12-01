use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
};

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
