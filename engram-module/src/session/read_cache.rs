//! Bounded, disk-backed cache of authenticated session object ciphertext.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Held for every access to a cache folder. It also remembers what each folder
/// holds, because listing a folder of thousands of small objects for each write
/// costs more than the write. A folder without an entry is listed on its next
/// write: after the program started, after a clear, and after a failed write.
static LANE: Mutex<BTreeMap<PathBuf, Inventory>> = Mutex::new(BTreeMap::new());
pub const BYTE_CAP: u64 = 64 * 1024 * 1024;

/// The files of one cache folder, their size, and the order of their last use.
#[derive(Default)]
struct Inventory {
    files: BTreeMap<OsString, File>,
    by_use: BTreeMap<u64, OsString>,
    total: u64,
    next_use: u64,
}

struct File {
    len: u64,
    used: u64,
}

impl Inventory {
    fn list(root: &Path) -> Result<Self, String> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(root).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let meta = entry.metadata().map_err(|e| e.to_string())?;
            if meta.is_file() {
                entries.push((
                    meta.modified().map_err(|e| e.to_string())?,
                    meta.len(),
                    entry.file_name(),
                ));
            }
        }
        entries.sort_by_key(|(time, _, _)| *time);
        let mut inventory = Self::default();
        for (_, len, name) in entries {
            inventory.record(name, len);
        }
        Ok(inventory)
    }

    /// Note a file that was just written or read. It becomes the last one to
    /// be evicted.
    fn record(&mut self, name: OsString, len: u64) {
        self.forget(&name);
        let used = self.next_use;
        self.next_use += 1;
        self.total += len;
        self.by_use.insert(used, name.clone());
        self.files.insert(name, File { len, used });
    }

    fn forget(&mut self, name: &OsStr) {
        if let Some(file) = self.files.remove(name) {
            self.total -= file.len;
            self.by_use.remove(&file.used);
        }
    }

    /// Delete the files that were not used for longest until `len` more bytes
    /// fit under `cap`.
    fn make_room(&mut self, root: &Path, len: u64, cap: u64) -> Result<(), String> {
        while self.total + len > cap {
            let Some(name) = self.by_use.values().next().cloned() else {
                return Ok(());
            };
            match fs::remove_file(root.join(&name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.to_string()),
            }
            self.forget(&name);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct ReadCache {
    root: PathBuf,
    prefix: String,
    cap: u64,
}

thread_local! {
    static WRITER_CACHE: std::cell::RefCell<Option<ReadCache>> = const { std::cell::RefCell::new(None) };
}

pub(crate) struct WriterCacheScope {
    previous: Option<ReadCache>,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

/// A synchronous writer pass shares authenticated object reads with its nested
/// planner, closure calculation and confirmation. The existing disk cache keeps
/// the bytes bounded; the guard restores the previous scope even after a panic.
pub(crate) fn writer_scope(cache: ReadCache) -> WriterCacheScope {
    WriterCacheScope {
        previous: WRITER_CACHE.with(|slot| slot.replace(Some(cache))),
        _thread: Default::default(),
    }
}

pub(crate) fn writer_cache() -> Option<ReadCache> {
    WRITER_CACHE.with(|slot| slot.borrow().clone())
}

impl Drop for WriterCacheScope {
    fn drop(&mut self) {
        WRITER_CACHE.with(|slot| slot.replace(self.previous.take()));
    }
}

impl ReadCache {
    pub fn new(root: PathBuf, account: [u8; 16], session: [u8; 16]) -> Self {
        Self {
            root,
            prefix: format!("{}-{}-", crate::hex16(&account), crate::hex16(&session)),
            cap: BYTE_CAP,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_cap(self, cap: u64) -> Self {
        Self { cap, ..self }
    }

    fn name(&self, id: [u8; 16]) -> OsString {
        format!("{}{}", self.prefix, crate::hex16(&id)).into()
    }

    pub fn get(&self, id: [u8; 16]) -> Result<Option<Vec<u8>>, String> {
        let mut lane = LANE.lock().map_err(|e| e.to_string())?;
        let name = self.name(id);
        let path = self.root.join(&name);
        match fs::read(&path) {
            Ok(bytes) => {
                // The time on disk keeps the order of use for the next start.
                // Updating it needs write access on Windows
                // (FILE_WRITE_ATTRIBUTES); a read-only handle is refused.
                fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|file| {
                        file.set_times(
                            fs::FileTimes::new().set_modified(std::time::SystemTime::now()),
                        )
                    })
                    .map_err(|e| e.to_string())?;
                if let Some(inventory) = lane.get_mut(&self.root) {
                    inventory.record(name, bytes.len() as u64);
                }
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(inventory) = lane.get_mut(&self.root) {
                    inventory.forget(&name);
                }
                Ok(None)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn put(&self, id: [u8; 16], bytes: &[u8]) -> Result<(), String> {
        let mut lane = LANE.lock().map_err(|e| e.to_string())?;
        // Cached ciphertext is engram-private: the directory and each file
        // are owner-only from creation on every OS.
        engram_core::private_fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        let len = bytes.len() as u64;
        if len > self.cap {
            return Ok(());
        }
        // Taken out while files change, and put back only after all of it
        // worked. After an error the next write lists the folder, so a file
        // that was written in part still counts.
        let mut inventory = match lane.remove(&self.root) {
            Some(inventory) => inventory,
            None => Inventory::list(&self.root)?,
        };
        // An older copy of this object still counts here: it stays on disk
        // until the rename replaces it.
        inventory.make_room(&self.root, len, self.cap)?;
        let name = self.name(id);
        let path = self.root.join(&name);
        let pending = path.with_extension("pending");
        engram_core::private_fs::write(&pending, bytes)
            .and_then(|_| fs::rename(&pending, &path))
            .map_err(|e| e.to_string())?;
        // An interrupted earlier write can have left this name in the listing.
        if let Some(pending) = pending.file_name() {
            inventory.forget(pending);
        }
        inventory.record(name, len);
        lane.insert(self.root.clone(), inventory);
        Ok(())
    }

    pub fn clear(&self) -> Result<(), String> {
        let mut lane = LANE.lock().map_err(|e| e.to_string())?;
        lane.remove(&self.root);
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(&self.prefix)
            {
                fs::remove_file(entry.path()).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

/// Delete every cached object under `root`, for all accounts and sessions.
///
/// Used when the account the cache was filled for stops existing locally
/// (unenroll) or in the cloud (purge): the files are that account's
/// ciphertext, and nothing may serve them to a later enrolment. Takes the
/// same lane as `put`, so a write that is already running finishes before
/// the directory goes, rather than recreating a file inside it afterwards.
pub fn remove_all(root: &Path) -> Result<(), String> {
    let mut lane = LANE.lock().map_err(|e| e.to_string())?;
    lane.remove(root);
    match fs::remove_dir_all(root) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_cache_scope_restores_nested_container_context_after_unwind() {
        let a = ReadCache::new(PathBuf::from("a"), [1; 16], [2; 16]);
        let b = ReadCache::new(PathBuf::from("b"), [1; 16], [3; 16]);
        assert!(writer_cache().is_none());
        {
            let _scope = writer_scope(a.clone());
            let inner = std::panic::catch_unwind(|| {
                let _scope = writer_scope(b.clone());
                assert_eq!(writer_cache().unwrap().prefix, b.prefix);
                panic!("interrupt a nested writer pass");
            });
            assert!(inner.is_err());
            assert_eq!(writer_cache().unwrap().prefix, a.prefix);
        }
        assert!(writer_cache().is_none());
    }
    #[test]
    fn disk_cache_is_bounded_lru_and_container_scoped() {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).unwrap();
        let dir = super::super::TestDirectory(std::env::temp_dir().join(crate::hex16(&random)));
        let mut a = ReadCache::new(dir.0.clone(), [1; 16], [2; 16]);
        a.cap = 6;
        let b = ReadCache::new(dir.0.clone(), [1; 16], [3; 16]);
        a.put([4; 16], b"abc").unwrap();
        a.put([5; 16], b"def").unwrap();
        assert_eq!(a.get([4; 16]).unwrap().unwrap(), b"abc");
        a.put([6; 16], b"ghi").unwrap();
        assert!(a.get([5; 16]).unwrap().is_none());
        assert!(a.get([4; 16]).unwrap().is_some());
        b.put([7; 16], b"jkl").unwrap();
        a.clear().unwrap();
        assert!(a.get([4; 16]).unwrap().is_none());
        assert_eq!(b.get([7; 16]).unwrap().unwrap(), b"jkl");
    }

    fn test_root() -> super::super::TestDirectory {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).unwrap();
        super::super::TestDirectory(std::env::temp_dir().join(crate::hex16(&random)))
    }

    fn bytes_on_disk(root: &Path) -> u64 {
        fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum()
    }

    #[test]
    fn replaced_and_deleted_files_do_not_count_against_the_limit() {
        let dir = test_root();
        let cache = ReadCache::new(dir.0.clone(), [1; 16], [2; 16]).with_cap(6);
        for _ in 0..5 {
            cache.put([4; 16], b"abc").unwrap();
        }
        cache.put([5; 16], b"def").unwrap();
        assert!(cache.get([4; 16]).unwrap().is_some());
        assert!(cache.get([5; 16]).unwrap().is_some());

        // Deleted behind the cache's back: the read that misses it makes the
        // room usable again, so nothing else has to go for the next object.
        fs::remove_file(dir.0.join(cache.name([4; 16]))).unwrap();
        assert!(cache.get([4; 16]).unwrap().is_none());
        cache.put([6; 16], b"ghi").unwrap();
        assert!(cache.get([5; 16]).unwrap().is_some());

        // The same without a read in between: the eviction finds it gone.
        fs::remove_file(dir.0.join(cache.name([6; 16]))).unwrap();
        cache.put([7; 16], b"jkl").unwrap();
        cache.put([8; 16], b"mno").unwrap();
        assert!(bytes_on_disk(&dir.0) <= 6);
        assert!(cache.get([8; 16]).unwrap().is_some());

        remove_all(&dir.0).unwrap();
        cache.put([4; 16], b"abc").unwrap();
        cache.put([5; 16], b"def").unwrap();
        assert!(cache.get([4; 16]).unwrap().is_some());
    }

    #[test]
    fn the_limit_holds_after_a_restart_and_after_a_failed_write() {
        let dir = test_root();
        let cache = ReadCache::new(dir.0.clone(), [1; 16], [2; 16]).with_cap(6);
        cache.put([4; 16], b"abc").unwrap();
        // A crash between the write and the rename leaves this file. A new
        // process knows only what the folder lists.
        let left = dir.0.join(cache.name([5; 16])).with_extension("pending");
        fs::write(&left, b"def").unwrap();
        LANE.lock().unwrap().remove(&dir.0);
        cache.put([6; 16], b"ghi").unwrap();
        assert!(bytes_on_disk(&dir.0) <= 6);
        assert!(cache.get([6; 16]).unwrap().is_some());

        // A folder in the way of the pending file makes the write fail.
        let _ = fs::remove_file(&left);
        fs::create_dir(&left).unwrap();
        assert!(cache.put([5; 16], b"def").is_err());
        fs::remove_dir(&left).unwrap();
        fs::write(&left, b"def").unwrap();
        cache.put([7; 16], b"jkl").unwrap();
        assert!(bytes_on_disk(&dir.0) <= 6);
        assert!(cache.get([7; 16]).unwrap().is_some());
    }
}
