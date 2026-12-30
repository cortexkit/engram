//! The database connection that saving a conversation shares with a backup.
//!
//! cortexkit-store has one connection for writing, behind a mutex, and most
//! reads use it too. A backup's threads run at a lower priority. One that is
//! put aside while it holds the connection would keep every conversation from
//! being saved, so each closure below runs at normal priority where the system
//! allows it. The closures must stay short all the same.

use std::sync::atomic::{AtomicBool, Ordering};

use cortexkit_store::{Migration, MigrationOutcome, SqliteStore, StoreError};
use engram_core::low_priority::normal_while_locked;
use rusqlite::{Connection, ErrorCode, Transaction};

use crate::EngramStoreError;

pub(crate) struct SharedConnection {
    store: SqliteStore,
    damaged: AtomicBool,
}

impl SharedConnection {
    pub(crate) fn new(store: SqliteStore) -> Self {
        Self {
            store,
            damaged: AtomicBool::new(false),
        }
    }

    pub(crate) fn damage_seen(&self) -> bool {
        self.damaged.load(Ordering::Relaxed)
    }

    fn remember_damage<T>(&self, result: Result<T, StoreError>) -> Result<T, StoreError> {
        if result.as_ref().is_err_and(|error| error.is_damaged()) {
            self.mark_damaged();
        }
        result
    }

    fn mark_damaged(&self) {
        // Health must not forget a corrupt page just because the next query
        // reads from a different table, connection, or enrollment scope.
        self.damaged.store(true, Ordering::Relaxed);
    }

    /// Keep a typed error when a reader needs more than StoreError preserves.
    pub(crate) fn with_conn_typed<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        self.unwrap_typed(self.with_conn(|conn| Ok(f(conn)))?)
    }

    pub(crate) fn with_read_typed<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        self.unwrap_typed(self.with_read(|conn| Ok(f(conn)))?)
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
        let _normal = normal_while_locked();
        self.remember_damage(self.store.with_conn(f))
    }

    pub(crate) fn with_conn_mut<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        self.remember_damage(self.store.with_conn_mut(f))
    }

    pub(crate) fn with_conn_fenced<T>(
        &self,
        f: impl FnOnce(&Transaction) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        self.remember_damage(self.store.with_conn_fenced(f))
    }

    /// Reads through one of a few pooled connections, which others may wait for
    /// just the same.
    pub(crate) fn with_read<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        self.remember_damage(self.store.with_read(f))
    }

    pub(crate) fn migrate(
        &self,
        namespace: &str,
        migrations: &[Migration],
    ) -> Result<MigrationOutcome, StoreError> {
        self.remember_damage(self.store.migrate(namespace, migrations))
    }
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
                    store.inner.with_read(|_| lowered()).unwrap(),
                ];
                assert_eq!(held, [cfg!(target_os = "linux"); 4]);
                assert!(works_for_backup());
            });
        });
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
