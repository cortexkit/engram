//! The database connection that saving a conversation shares with a backup.
//!
//! cortexkit-store has one connection for writing, behind a mutex, and most
//! reads use it too. A backup's threads run at a lower priority. One that is
//! put aside while it holds the connection would keep every conversation from
//! being saved, so each closure below runs at normal priority where the system
//! allows it. The closures must stay short all the same.

use cortexkit_store::{Migration, MigrationOutcome, SqliteStore, StoreError};
use engram_core::low_priority::normal_while_locked;
use rusqlite::{Connection, Transaction};
use std::sync::Arc;

use super::{
    find_conflict,
    session_changes::{SessionChangeSubscription, SessionChanges},
    session_history::{check_live_generation, HistoryFence},
    store_conflict, EngramStoreError, StoreConflict,
};

pub(crate) struct SharedConnection(
    Arc<SqliteStore>,
    Option<HistoryFence>,
    Arc<SessionChanges<()>>,
);

impl SharedConnection {
    pub(crate) fn new(store: SqliteStore) -> Self {
        Self(Arc::new(store), None, Arc::default())
    }

    pub(crate) fn history_scope(&self, fence: HistoryFence) -> Self {
        Self(
            Arc::clone(&self.0),
            self.1.or(Some(fence)),
            Arc::clone(&self.2),
        )
    }

    pub(crate) fn scoped_session(&self) -> Option<[u8; 16]> {
        self.1.map(|fence| fence.session)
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
        if self.1.is_some() {
            return Err(history_conflict(StoreConflict {
                reason: "session_history_scope_mismatch",
            }));
        }
        self.0.with_conn_mut(f)
    }

    pub(crate) fn with_conn_fenced<T>(
        &self,
        f: impl FnOnce(&Transaction) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        let mut conflict = None;
        let result = self.0.with_conn_fenced(|tx| {
            self.check_history(tx, &mut conflict)?;
            f(tx)
        });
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
            if snapshot || self.1.is_some() {
                read_snapshot(conn, |conn| {
                    self.check_history(conn, &mut conflict)?;
                    read(conn)
                })
            } else {
                read(conn)
            }
        };
        let result = if pooled {
            self.0.with_read(run)
        } else {
            self.0.with_conn(run)
        };
        conflict.map_or(result, |conflict| Err(history_conflict(conflict)))
    }

    fn check_history(
        &self,
        conn: &Connection,
        conflict: &mut Option<StoreConflict>,
    ) -> rusqlite::Result<()> {
        if let Some(fence) = self.1 {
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
        self.0.migrate(namespace, migrations)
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
        self.inner.2.subscribe((), Arc::new(wake))
    }

    pub(crate) fn wake_history_cleanup(&self) {
        self.inner.2.notify(Some(()));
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
}
