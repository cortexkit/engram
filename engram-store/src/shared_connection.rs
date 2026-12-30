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

pub(crate) struct SharedConnection(SqliteStore);

impl SharedConnection {
    pub(crate) fn new(store: SqliteStore) -> Self {
        Self(store)
    }

    pub(crate) fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        self.0.with_conn(f)
    }

    pub(crate) fn with_conn_mut<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        self.0.with_conn_mut(f)
    }

    pub(crate) fn with_conn_fenced<T>(
        &self,
        f: impl FnOnce(&Transaction) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        self.0.with_conn_fenced(f)
    }

    /// Reads through one of a few pooled connections, which others may wait for
    /// just the same.
    pub(crate) fn with_read<T>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        let _normal = normal_while_locked();
        self.0.with_read(f)
    }

    pub(crate) fn with_conn_snapshot<T>(
        &self,
        read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.with_conn(|conn| read_snapshot(conn, read))
    }

    pub(crate) fn with_read_snapshot<T>(
        &self,
        read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Result<T, StoreError> {
        self.with_read(|conn| read_snapshot(conn, read))
    }

    pub(crate) fn migrate(
        &self,
        namespace: &str,
        migrations: &[Migration],
    ) -> Result<MigrationOutcome, StoreError> {
        self.0.migrate(namespace, migrations)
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
