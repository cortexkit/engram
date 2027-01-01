//! The database connection that saving a conversation shares with a backup.
//!
//! cortexkit-store has one connection for writing, behind a mutex, and most
//! reads use it too. A backup's threads run at a lower priority. One that is
//! put aside while it holds the connection would keep every conversation from
//! being saved, so each closure below runs at normal priority where the system
//! allows it. The closures must stay short all the same.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use cortexkit_store::{Migration, MigrationOutcome, SqliteStore, StoreError};
use engram_core::low_priority::normal_while_locked;
use rusqlite::{Connection, ErrorCode, Transaction};

use super::{
    find_conflict,
    session_changes::{SessionChangeSubscription, SessionChanges},
    session_history::{check_live_generation, HistoryFence},
    store_conflict, EngramStoreError, StoreConflict,
};

pub(crate) struct SharedConnection {
    store: Arc<SqliteStore>,
    history: Option<HistoryFence>,
    cleanup: Arc<SessionChanges<()>>,
    /// Every scope of this store sees the damage that one of them met.
    damaged: Arc<AtomicBool>,
}

impl SharedConnection {
    pub(crate) fn new(store: SqliteStore) -> Self {
        Self {
            store: Arc::new(store),
            history: None,
            cleanup: Arc::default(),
            damaged: Arc::default(),
        }
    }

    pub(crate) fn history_scope(&self, fence: HistoryFence) -> Self {
        Self {
            store: Arc::clone(&self.store),
            history: self.history.or(Some(fence)),
            cleanup: Arc::clone(&self.cleanup),
            damaged: Arc::clone(&self.damaged),
        }
    }

    pub(crate) fn scoped_session(&self) -> Option<[u8; 16]> {
        self.history.map(|fence| fence.session)
    }

    pub(crate) fn damage_seen(&self) -> bool {
        self.damaged.load(Ordering::Relaxed)
    }

    pub(crate) fn lost_commits_seen(&self) -> bool {
        self.store.lost_commits().is_some()
    }

    fn remember_damage<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if result.as_ref().is_err_and(|error| error.is_damaged()) {
            self.mark_damaged();
        }
        result
    }

    pub(crate) fn mark_damaged(&self) {
        // Health must not forget a corrupt page just because the next query
        // reads from a different table, connection, or enrollment scope.
        self.damaged.store(true, Ordering::Relaxed);
        // The library doesn't see damage in an error that a reader keeps for
        // itself. Writing the log into the database can take from a repair what
        // it needs.
        self.store.keep_log_at_close();
    }

    /// Keep a typed error when a reader needs more than StoreError preserves.
    pub(crate) fn with_conn_snapshot_typed<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        self.unwrap_typed(self.with_conn_snapshot(|conn| Ok(f(conn)))?)
    }

    pub(crate) fn with_read_snapshot_typed<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        self.unwrap_typed(self.with_read_snapshot(|conn| Ok(f(conn)))?)
    }

    fn unwrap_typed<T>(&self, result: rusqlite::Result<T>) -> Result<T, EngramStoreError> {
        if result.as_ref().is_err_and(|error| {
            matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
            )
        }) {
            self.mark_damaged();
        }
        result.map_err(Into::into)
    }

    pub(crate) fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.read(false, false, f)
    }

    pub(crate) fn with_conn_mut<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        if self.history.is_some() {
            return Err(history_conflict(StoreConflict {
                reason: "session_history_scope_mismatch",
            }));
        }
        self.remember_damage(self.store.with_conn_mut(f))
    }

    pub(crate) fn with_conn_fenced<T>(
        &self,
        f: impl FnOnce(&Transaction) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        let mut conflict = None;
        let result = self.remember_damage(self.store.with_conn_fenced(|tx| {
            self.check_history(tx, &mut conflict)?;
            f(tx)
        }));
        conflict.map_or(result, |conflict| Err(history_conflict(conflict)))
    }

    pub(crate) fn with_conn_snapshot<T>(
        &self,
        read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.read(false, true, read)
    }

    /// Reads through one of a few pooled connections, which others may wait for.
    pub(crate) fn with_read_snapshot<T>(
        &self,
        read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.read(true, true, read)
    }

    fn read<T>(
        &self,
        pooled: bool,
        snapshot: bool,
        read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        let mut conflict = None;
        let run = |conn: &Connection| {
            if snapshot || self.history.is_some() {
                read_snapshot(conn, |conn| {
                    self.check_history(conn, &mut conflict)?;
                    read(conn)
                })
            } else {
                read(conn)
            }
        };
        let result = self.remember_damage(if pooled {
            self.store.with_read(run)
        } else {
            self.store.with_conn(run)
        });
        conflict.map_or(result, |conflict| Err(history_conflict(conflict)))
    }

    fn check_history(
        &self,
        conn: &Connection,
        conflict: &mut Option<StoreConflict>,
    ) -> rusqlite::Result<()> {
        if let Some(fence) = self.history {
            if let Err(error) = check_live_generation(conn, fence.session, Some(fence.generation)) {
                *conflict = find_conflict(&error);
                return Err(error);
            }
        }
        Ok(())
    }

    pub(crate) fn migrate(
        &self,
        namespace: &str,
        migrations: &[Migration],
    ) -> Result<MigrationOutcome, StoreError> {
        self.remember_damage(self.store.migrate(namespace, migrations))
    }
}

// The backend error flattens SQL errors. Keep the typed scope refusal as the
// source instead of relying on the backend's diagnostic text.
fn history_conflict(conflict: StoreConflict) -> StoreError {
    StoreError::Io(std::io::Error::other(conflict))
}

impl super::EngramStore {
    /// Subscribe to commits that may make session history reclaimable.
    pub fn subscribe_history_cleanup(
        &self,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> SessionChangeSubscription {
        self.inner.cleanup.subscribe((), Arc::new(wake))
    }

    pub(crate) fn wake_history_cleanup(&self) {
        self.inner.cleanup.notify(Some(()));
    }

    pub(crate) fn with_cleanup_change<T>(
        &self,
        session: Option<[u8; 16]>,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        let value = self.with_session_change(session, f)?;
        self.wake_history_cleanup();
        Ok(value)
    }

    pub(super) fn with_session_change<T>(
        &self,
        session: Option<[u8; 16]>,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, EngramStoreError> {
        if let Some(session) = session {
            self.require_session_scope(session)?;
        }
        let result = self.with_conn_fenced(f)?;
        self.session_changes.notify(session);
        Ok(result)
    }

    pub(super) fn with_conn_fenced<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, rusqlite::Error>,
    ) -> Result<T, EngramStoreError> {
        // Capture typed conflicts before the storage wrapper turns them into text.
        // Return the error through the transaction so the write rolls back.
        let mut conflict = None;
        let inner = &self.inner;
        let result = inner.with_conn_fenced(|conn| {
            let result = (|| {
                if let Some(expected) = self.enrollment_generation {
                    let current: i64 = conn.query_row(
                        "SELECT enrollment_generation FROM generation_seq_watermark WHERE id=1",
                        [],
                        |row| row.get(0),
                    )?;
                    if current != expected {
                        return Err(store_conflict("enrollment_changed"));
                    }
                }
                let result = f(conn);
                if result.is_ok() {
                    // This fence covers every lease mutation, including bulk clears.
                    self.renewable_lease_hint.invalidate();
                }
                result
            })();
            if let Err(error) = &result {
                conflict = find_conflict(error);
            }
            result
        });
        match (result, conflict) {
            (Err(_), Some(conflict)) => Err(EngramStoreError::Conflict(conflict)),
            (result, _) => result.map_err(Into::into),
        }
    }
}

// Resolving history and using its tables must see the same SQLite snapshot.
fn read_snapshot<T>(
    conn: &Connection,
    read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    if !conn.is_autocommit() {
        return read(conn);
    }
    let tx = conn.unchecked_transaction()?;
    let value = read(&tx)?;
    tx.commit()?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use engram_core::low_priority::{lower_current_thread, works_for_backup};

    /// Every way to the shared connection gives a backup's thread its normal
    /// priority back for as long as it holds it. Linux has no way back.
    #[test]
    fn a_backup_holds_the_connection_at_normal_priority_where_the_system_allows() {
        let (dir, store) = crate::tests::store();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                lower_current_thread().unwrap();
                let lowered = || Ok(works_for_backup());
                let held = [
                    store.inner.with_conn(|_| lowered()).unwrap(),
                    store.inner.with_conn_mut(|_| lowered()).unwrap(),
                    store.inner.with_conn_fenced(|_| lowered()).unwrap(),
                    store.inner.with_read_snapshot(|_| lowered()).unwrap(),
                ];
                assert_eq!(held, [cfg!(target_os = "linux"); 4]);
                assert!(works_for_backup());
            });
        });
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A repair needs the log as it was when the damage was met. The library
    /// can't know of damage that a reader or the daily check found.
    #[test]
    fn a_store_with_damage_leaves_its_log_when_it_closes() {
        type Find = fn(&crate::EngramStore);
        let checked: Find = |store| store.note_damage();
        let read: Find = |store| {
            let corrupt = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT);
            let read = |_: &rusqlite::Connection| {
                Err::<(), _>(rusqlite::Error::SqliteFailure(corrupt, None))
            };
            assert!(store.inner.with_conn_snapshot_typed(read).is_err());
        };
        let healthy: Find = |_| ();
        for (find, kept) in [(healthy, false), (checked, true), (read, true)] {
            let (dir, store) = crate::tests::store();
            store.record_capture_phase("staging").unwrap();
            find(&store);
            assert_eq!(store.damage_seen(), kept);
            drop(store);
            let has_log = std::fs::read_dir(&dir).unwrap().any(|file| {
                let file = file.unwrap();
                let name = file.file_name();
                name.to_str().unwrap().ends_with("-wal") && file.metadata().unwrap().len() > 0
            });
            assert_eq!(has_log, kept);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
