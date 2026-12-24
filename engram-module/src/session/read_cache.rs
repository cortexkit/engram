//! Bounded, disk-backed cache of authenticated session object ciphertext.

use std::{fs, path::PathBuf, sync::Mutex};

static LANE: Mutex<()> = Mutex::new(());
pub const BYTE_CAP: u64 = 64 * 1024 * 1024;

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

    fn path(&self, id: [u8; 16]) -> PathBuf {
        self.root
            .join(format!("{}{}", self.prefix, crate::hex16(&id)))
    }

    pub fn get(&self, id: [u8; 16]) -> Result<Option<Vec<u8>>, String> {
        let _lane = LANE.lock().map_err(|e| e.to_string())?;
        match fs::read(self.path(id)) {
            Ok(bytes) => {
                // Updating the time needs write access on Windows
                // (FILE_WRITE_ATTRIBUTES); a read-only handle is refused.
                fs::OpenOptions::new()
                    .write(true)
                    .open(self.path(id))
                    .and_then(|file| {
                        file.set_times(
                            fs::FileTimes::new().set_modified(std::time::SystemTime::now()),
                        )
                    })
                    .map_err(|e| e.to_string())?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn put(&self, id: [u8; 16], bytes: &[u8]) -> Result<(), String> {
        let _lane = LANE.lock().map_err(|e| e.to_string())?;
        // Cached ciphertext is engram-private: the directory and each file
        // are owner-only from creation on every OS.
        engram_core::private_fs::create_dir_all(&self.root).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > self.cap {
            return Ok(());
        }
        let mut entries = Vec::new();
        let mut total = 0;
        for entry in fs::read_dir(&self.root).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let meta = entry.metadata().map_err(|e| e.to_string())?;
            if meta.is_file() {
                total += meta.len();
                entries.push((
                    meta.modified().map_err(|e| e.to_string())?,
                    meta.len(),
                    entry.path(),
                ));
            }
        }
        entries.sort_by_key(|(time, _, _)| *time);
        for (_, len, path) in entries {
            if total + bytes.len() as u64 <= self.cap {
                break;
            }
            fs::remove_file(path).map_err(|e| e.to_string())?;
            total -= len;
        }
        let path = self.path(id);
        let pending = path.with_extension("pending");
        engram_core::private_fs::write(&pending, bytes)
            .and_then(|_| fs::rename(&pending, &path))
            .map_err(|e| e.to_string())
    }

    pub fn clear(&self) -> Result<(), String> {
        let _lane = LANE.lock().map_err(|e| e.to_string())?;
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
pub fn remove_all(root: &std::path::Path) -> Result<(), String> {
    let _lane = LANE.lock().map_err(|e| e.to_string())?;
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
}
