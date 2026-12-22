//! Returning a store's free pages to the file system while the daemon holds
//! the store open.

use super::{EngramStore, EngramStoreError};
use rusqlite::{Connection, ErrorCode};
use std::time::{Duration, Instant};

/// How the store's pages are used, as its own connection sees them.
///
/// This is read through SQLite and not from the file's header. The newest
/// header can still be in the WAL. And a process that opens and closes a
/// database file it also has open in SQLite loses SQLite's locks on it,
/// because POSIX drops a process's locks when any of its descriptors closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageUsage {
    pub page_size: u64,
    pub page_count: u64,
    pub free_pages: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compaction {
    /// The free pages are gone from the file and the WAL is empty.
    Done,
    /// The store is compacted, but another reader's snapshot arrived in the
    /// meantime. The file shrinks at the next checkpoint without a reader.
    FileKeptByReader,
    /// Another reader already held a snapshot, so nothing was changed.
    SkippedForReader,
}

/// Copy all of the WAL into the database file and empty it. `false` means a
/// reader still needs the WAL.
fn truncate_wal(conn: &Connection) -> rusqlite::Result<bool> {
    match conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, i64>(0)
    }) {
        Ok(busy) => Ok(busy == 0),
        Err(error)
            if matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

impl EngramStore {
    pub fn page_usage(&self) -> Result<PageUsage, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| {
            let pragma = |name| conn.pragma_query_value(None, name, |row| row.get::<_, u32>(0));
            Ok(PageUsage {
                page_size: pragma("page_size")?.into(),
                page_count: pragma("page_count")?.into(),
                free_pages: pragma("freelist_count")?.into(),
            })
        })?)
    }

    /// Rewrite the store without its free pages, keeping the store and its
    /// lease held throughout.
    ///
    /// `limit` stops the rewrite while it is still building the compact copy,
    /// which is a temporary file. An error at any point leaves the store as it
    /// was: the result reaches the store as one WAL transaction. After a crash
    /// SQLite ignores that transaction unless its commit record was synced to
    /// disk. Once it was, the WAL holds every page of the new store until a
    /// checkpoint has copied and synced them, so an interrupted copy into the
    /// database file is simply done again at the next open.
    pub fn compact(&self, limit: Duration) -> Result<Compaction, EngramStoreError> {
        Ok(self.inner.with_conn_mut(|conn| {
            // A snapshot that pins the WAL now would also stop the checkpoint
            // that shrinks the file, so find out before the expensive part.
            if !truncate_wal(conn)? {
                return Ok(Compaction::SkippedForReader);
            }
            let started = Instant::now();
            conn.progress_handler(100, Some(move || started.elapsed() >= limit))?;
            let vacuumed = conn.execute_batch("VACUUM");
            conn.progress_handler(0, None::<fn() -> bool>)?;
            vacuumed?;
            // VACUUM itself only commits to the WAL. The file is cut to its new
            // length when a checkpoint has copied the whole WAL into it.
            Ok(if truncate_wal(conn)? {
                Compaction::Done
            } else {
                Compaction::FileKeptByReader
            })
        })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageDescriptor;

    const ROWS: i64 = 64;

    /// A store with one kept row in every eight, so live pages lie between
    /// free ones all through the file.
    fn fragmented() -> (tempdir::Dir, EngramStore) {
        let dir = tempdir::Dir::new();
        let store = EngramStore::open(&StorageDescriptor {
            module_id: "engram".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: dir.db().to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        store
            .inner
            .with_conn(|conn| {
                conn.execute_batch(&format!(
                    "CREATE TABLE filler(id INTEGER PRIMARY KEY, body BLOB);
                     WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{ROWS})
                     INSERT INTO filler SELECT i, randomblob(65536) FROM n;
                     DELETE FROM filler WHERE id % 8 <> 0;"
                ))
            })
            .unwrap();
        (dir, store)
    }

    fn kept(conn: &Connection) -> Vec<(i64, Vec<u8>)> {
        conn.prepare("SELECT id, body FROM filler ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn rows(store: &EngramStore) -> Vec<(i64, Vec<u8>)> {
        store.inner.with_conn(|conn| Ok(kept(conn))).unwrap()
    }

    #[test]
    fn compaction_shrinks_the_open_store_and_empties_its_wal() {
        let (dir, store) = fragmented();
        let (before, content) = (store.page_usage().unwrap(), rows(&store));
        assert!(before.free_pages * 2 > before.page_count, "{before:?}");

        let outcome = store.compact(Duration::from_secs(60)).unwrap();

        assert_eq!(outcome, Compaction::Done);
        let after = store.page_usage().unwrap();
        assert_eq!(after.free_pages, 0);
        assert_eq!(dir.len(""), after.page_count * after.page_size);
        assert!(after.page_count * 2 < before.page_count, "{after:?}");
        assert_eq!(dir.len("-wal"), 0);
        assert_eq!(rows(&store), content);
        // Later statements must not inherit the time limit.
        store
            .inner
            .with_conn_fenced(|conn| conn.execute("DELETE FROM filler WHERE id=8", []))
            .unwrap();
    }

    #[test]
    fn compaction_past_its_time_limit_leaves_the_store_as_it_was() {
        let (dir, store) = fragmented();
        let (before, content) = (store.page_usage().unwrap(), rows(&store));

        assert!(store.compact(Duration::ZERO).is_err());

        assert_eq!(store.page_usage().unwrap(), before);
        assert_eq!(dir.len(""), before.page_count * before.page_size);
        assert_eq!(rows(&store), content);
        assert_eq!(
            store.compact(Duration::from_secs(60)).unwrap(),
            Compaction::Done
        );
    }

    #[test]
    fn compaction_changes_nothing_while_a_reader_pins_the_wal() {
        let (dir, store) = fragmented();
        let before = store.page_usage().unwrap();
        let reader = Connection::open(dir.db()).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let content = kept(&reader);

        assert_eq!(
            store.compact(Duration::from_secs(60)).unwrap(),
            Compaction::SkippedForReader
        );
        assert_eq!(store.page_usage().unwrap(), before);

        reader.execute_batch("ROLLBACK").unwrap();
        assert_eq!(
            store.compact(Duration::from_secs(60)).unwrap(),
            Compaction::Done
        );
        assert_eq!(kept(&reader), content);
    }

    /// Copy the store's files as a crash would leave them: while a reader
    /// holds the old database file in place, the compacted store exists only
    /// in the WAL.
    #[test]
    fn a_crash_before_the_file_shrinks_reopens_as_a_valid_store() {
        let (dir, store) = fragmented();
        let content = rows(&store);
        assert!(store.inner.with_conn(truncate_wal).unwrap());
        // With an empty WAL this reader uses the database file itself. That
        // lets the first checkpoint pass and blocks the one after VACUUM.
        let reader = Connection::open(dir.db()).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        kept(&reader);
        assert_eq!(
            store.compact(Duration::from_secs(60)).unwrap(),
            Compaction::FileKeptByReader
        );
        assert!(dir.len("-wal") > 0);
        let whole = tempdir::Dir::new();
        let torn = tempdir::Dir::new();
        for copy in [&whole, &torn] {
            std::fs::copy(dir.db(), copy.db()).unwrap();
            std::fs::copy(dir.path("-wal"), copy.path("-wal")).unwrap();
        }
        // Losing the end of the WAL loses the commit record, as when the
        // crash comes before the commit was synced.
        std::fs::File::options()
            .write(true)
            .open(torn.path("-wal"))
            .unwrap()
            .set_len(dir.len("-wal") - 4096)
            .unwrap();

        let free_pages = |copy: &tempdir::Dir| {
            let conn = Connection::open(copy.db()).unwrap();
            let check: String = conn
                .query_row("PRAGMA integrity_check", [], |row| row.get(0))
                .unwrap();
            assert_eq!(check, "ok");
            assert_eq!(kept(&conn), content);
            conn.pragma_query_value(None, "freelist_count", |row| row.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(free_pages(&whole), 0, "the committed compaction survives");
        assert!(free_pages(&torn) > 0, "the uncommitted one never happened");
    }

    mod tempdir {
        use std::path::PathBuf;

        pub(super) struct Dir(PathBuf);

        impl Dir {
            pub(super) fn new() -> Self {
                static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                let dir = std::env::temp_dir().join(format!(
                    "engram-compaction-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&dir).unwrap();
                Self(dir)
            }

            pub(super) fn path(&self, suffix: &str) -> PathBuf {
                self.0.join(format!("store.db{suffix}"))
            }

            pub(super) fn db(&self) -> PathBuf {
                self.path("")
            }

            pub(super) fn len(&self, suffix: &str) -> u64 {
                std::fs::metadata(self.path(suffix)).unwrap().len()
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }
}
