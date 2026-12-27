//! Which other computers this one goes on for: those whose backup a module's
//! data was restored from, and those that a recovery counted as lost.
//!
//! A module that opens restored data finds conversations that belonged to the
//! computer which made the backup. In the cloud their containers still name that
//! computer. These rows tell such a container apart from one of a computer that
//! is still in use, even while the old computer is listed in the account.
//!
//! A recovery adds a computer to the account and takes none off the list. The
//! person has lost the others, or at least couldn't ask them. Some containers can
//! name a computer that was lost long before the one whose backup is restored,
//! so the restore alone doesn't say enough.

use super::*;
use std::collections::BTreeSet;

pub(crate) const AUTHORS: &str = "restored_module_authors";
pub(crate) const LOST: &str = "lost_computers";

pub(crate) const MIGRATION: Migration = Migration {
    version: 88,
    statements: "
        CREATE TABLE restored_module_authors (
            module_id TEXT NOT NULL,
            -- The computer that signed the backup.
            author BLOB NOT NULL CHECK(length(author)=16),
            PRIMARY KEY(module_id,author)
        ) STRICT;
        CREATE TABLE lost_computers (
            device BLOB PRIMARY KEY CHECK(length(device)=16),
            -- When this computer recovered the account.
            recovered_at_ms INTEGER NOT NULL
        ) STRICT;
    ",
};

pub(super) fn insert_restored_author(
    conn: &rusqlite::Connection,
    module_id: &str,
    author: [u8; 16],
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT OR IGNORE INTO restored_module_authors(module_id,author) VALUES(?1,?2)",
        params![module_id, author],
    )?;
    Ok(())
}

impl EngramStore {
    /// Remember that data of `modules` comes from a backup of `author`.
    pub fn record_restored_author<'a>(
        &self,
        modules: impl IntoIterator<Item = &'a str>,
        author: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            for module in modules {
                insert_restored_author(conn, module, author)?;
            }
            Ok(())
        })
    }

    /// The computers from whose backups data of `module` was restored here.
    pub fn restored_authors(&self, module: &str) -> Result<BTreeSet<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.prepare("SELECT author FROM restored_module_authors WHERE module_id=?1")?
                    .query_map([module], |row| {
                        fixed_bytes(row.get(0)?, "invalid restore author")
                    })?
                    .collect()
            })
            .map_err(Into::into)
    }

    /// Remember that the account still listed `devices` when this computer
    /// recovered it. A later recovery replaces an earlier time.
    pub fn record_lost_computers(
        &self,
        devices: impl IntoIterator<Item = [u8; 16]>,
        recovered_at_ms: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            for device in devices {
                conn.execute(
                    "INSERT INTO lost_computers(device,recovered_at_ms) VALUES(?1,?2)
                     ON CONFLICT(device) DO UPDATE
                     SET recovered_at_ms=max(recovered_at_ms,excluded.recovered_at_ms)",
                    params![device, sql_u64(recovered_at_ms)?],
                )?;
            }
            Ok(())
        })
    }

    /// When this computer recovered the account with `device` still listed.
    pub fn lost_at_recovery(&self, device: [u8; 16]) -> Result<Option<u64>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT recovered_at_ms FROM lost_computers WHERE device=?1",
                    [device],
                    |row| get_unsigned(row, 0),
                )
                .optional()
            })
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::MIGRATION;
    use crate::tests::{descriptor_at, store, store_dir};
    use crate::{EngramStore, MIGRATIONS};

    #[test]
    fn authors_stay_for_a_new_place_in_the_account_and_go_with_the_account() {
        const A: [u8; 16] = [1; 16];
        const B: [u8; 16] = [2; 16];
        let recorded = || {
            let (dir, s) = store();
            s.record_restored_author(["chats", "notes"], A).unwrap();
            s.record_restored_author(["chats"], B).unwrap();
            s.record_restored_author(["chats"], A).unwrap();
            s.record_lost_computers([A, B], 20).unwrap();
            s.record_lost_computers([A], 30).unwrap();
            s.record_lost_computers([B], 10).unwrap();
            (dir, s)
        };
        let (_dir, s) = recorded();
        assert_eq!(s.restored_authors("chats").unwrap(), [A, B].into());
        assert_eq!(s.restored_authors("notes").unwrap(), [A].into());
        assert!(s.restored_authors("other").unwrap().is_empty());
        assert_eq!(s.lost_at_recovery(A).unwrap(), Some(30));
        assert_eq!(s.lost_at_recovery(B).unwrap(), Some(20));
        assert_eq!(s.lost_at_recovery([3; 16]).unwrap(), None);
        for shared in [false, true] {
            s.clear_for_replacement(None, shared).unwrap();
            assert_eq!(s.restored_authors("chats").unwrap(), [A, B].into());
            assert_eq!(s.lost_at_recovery(A).unwrap(), Some(30));
        }
        // A wipe deletes what is in the cloud. The restored data stays.
        s.wipe_backup_plane().unwrap();
        assert_eq!(s.restored_authors("chats").unwrap(), [A, B].into());
        assert_eq!(s.lost_at_recovery(A).unwrap(), Some(30));

        s.clear_for_unenroll().unwrap();
        assert!(s.restored_authors("chats").unwrap().is_empty());
        assert_eq!(s.lost_at_recovery(A).unwrap(), None);

        let (_dir, s) = recorded();
        s.put_pending_purge(crate::PendingPurge { account_id: A })
            .unwrap();
        s.complete_pending_purge(A).unwrap();
        assert!(s.restored_authors("chats").unwrap().is_empty());
        assert_eq!(s.lost_at_recovery(A).unwrap(), None);
    }

    /// After a downgrade the previous program opens the same store. When this
    /// computer leaves the account, it also clears the tables that it doesn't know.
    #[test]
    fn the_previous_program_works_on_with_the_tables_in_place() {
        const A: [u8; 16] = [1; 16];
        let previous = &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version < MIGRATION.version)];
        assert!(previous.len() < MIGRATIONS.len());
        let directory = store_dir();
        let descriptor = descriptor_at(&directory);
        let s = EngramStore::open(&descriptor).unwrap();
        s.record_restored_author(["chats"], A).unwrap();
        s.record_lost_computers([A], 30).unwrap();
        drop(s);

        let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
        old.wipe_backup_plane().unwrap();
        old.put_pending_purge(crate::PendingPurge { account_id: A })
            .unwrap();
        assert!(old.pending_purge().unwrap().is_some());
        drop(old);

        let s = EngramStore::open(&descriptor).unwrap();
        assert_eq!(s.restored_authors("chats").unwrap(), [A].into());
        assert_eq!(s.lost_at_recovery(A).unwrap(), Some(30));
        drop(s);

        let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
        old.clear_for_unenroll().unwrap();
        drop(old);
        let s = EngramStore::open(&descriptor).unwrap();
        assert!(s.restored_authors("chats").unwrap().is_empty());
        assert_eq!(s.lost_at_recovery(A).unwrap(), None);
        drop(s);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
