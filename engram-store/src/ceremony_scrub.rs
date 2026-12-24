use super::{Migration, SharedConnection, StoreError};
use rusqlite::{ErrorCode, OptionalExtension};

#[cfg(test)]
thread_local! {
    static VACUUM_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) const MIGRATION: Migration = Migration {
    version: 66,
    statements: r#"
        DELETE FROM pending_enrollment;
        DELETE FROM enrollment_challenges;
        DELETE FROM enrollment_intents;
        ALTER TABLE pending_enrollment DROP COLUMN ephemeral_secret;
        ALTER TABLE pending_enrollment DROP COLUMN device_seed;
        ALTER TABLE enrollment_challenges DROP COLUMN responder_ephemeral_secret;
        ALTER TABLE enrollment_intents DROP COLUMN responder_ephemeral_secret;
        CREATE TABLE ceremony_scrub_pending (
            id INTEGER PRIMARY KEY CHECK(id = 1),
            vacuumed INTEGER NOT NULL CHECK(vacuumed IN (0,1))
        ) STRICT;
        INSERT INTO ceremony_scrub_pending VALUES(1,0);
    "#,
};

pub(super) fn finish(store: &SharedConnection) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        conn.pragma_update(None, "secure_delete", "FAST")?;
        let has_marker = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='ceremony_scrub_pending' AND type='table')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        if !has_marker {
            return Ok(());
        }
        let Some(vacuumed) = conn.query_row(
            "SELECT vacuumed FROM ceremony_scrub_pending WHERE id=1",
            [],
            |row| row.get::<_, bool>(0),
        ).optional()? else {
            return Ok(());
        };

        let bytes = || conn.path().and_then(|path| std::fs::metadata(path).ok()).map(|meta| meta.len());
        let vacuum = if vacuumed {
            None
        } else {
            // VACUUM cannot run inside the migration transaction. Record it
            // separately so a reader pinning the WAL cannot force a rebuild
            // every time the store opens.
            conn.pragma_update(None, "secure_delete", "ON")?;
            let before = bytes();
            let started = std::time::Instant::now();
            conn.execute_batch("VACUUM")?;
            #[cfg(test)]
            VACUUM_RUNS.with(|runs| runs.set(runs.get() + 1));
            let elapsed = started.elapsed();
            conn.execute("UPDATE ceremony_scrub_pending SET vacuumed=1 WHERE id=1", [])?;
            conn.pragma_update(None, "secure_delete", "FAST")?;
            Some((elapsed, before))
        };

        let checkpoint = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))
        });
        if let Some((elapsed, before)) = vacuum {
            tracing::info!(
                elapsed_ms = elapsed.as_millis() as u64,
                before_bytes = before,
                after_bytes = bytes(),
                "rewrote the local database to remove old key material"
            );
        }
        let truncated = match checkpoint {
            Ok((busy, frames, checkpointed)) => busy == 0 && frames <= 0 && checkpointed <= 0,
            Err(error) if matches!(error.sqlite_error_code(), Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)) => false,
            Err(error) => return Err(error),
        };
        if !truncated {
            tracing::warn!(
                "old key material may remain in the local database's write log; removing it is \
                tried again at the next start"
            );
            return Ok(());
        }
        // The marker's deletion can create a new frame, but it contains only
        // the already scrubbed marker page, never an old ceremony page.
        conn.execute("DELETE FROM ceremony_scrub_pending WHERE id=1", [])?;
        Ok(())
    })
}

#[cfg(test)]
mod scrub_regression {
    use super::VACUUM_RUNS;
    use crate::{params, EngramStore, StorageDescriptor, MIGRATIONS};

    #[test]
    fn upgrade_erases_live_and_previously_deleted_ceremony_bytes() {
        rehearsal(false);
    }

    #[test]
    fn interrupted_scrub_keeps_marker_until_next_open_truncates_wal() {
        rehearsal(true);
    }

    fn rehearsal(block_checkpoint: bool) {
        let dir = std::env::temp_dir().join(format!(
            "engram-scrub-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: "engram".into(),
            storage_namespace: "default".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: db.to_string_lossy().into_owned(),
            },
        };
        let previous = MIGRATIONS
            .iter()
            .position(|migration| migration.version == 65)
            .unwrap();
        let old = EngramStore::open_with_chain(&descriptor, &MIGRATIONS[..=previous]).unwrap();
        drop(old);
        let legacy = rusqlite::Connection::open(&db).unwrap();
        legacy
            .execute_batch("PRAGMA journal_mode=WAL; PRAGMA secure_delete=OFF;")
            .unwrap();
        let canaries: Vec<Vec<u8>> = (0..8)
            .map(|_| {
                legacy
                    .query_row("SELECT randomblob(32)", [], |r| r.get(0))
                    .unwrap()
            })
            .collect();
        for (index, batch) in canaries.as_chunks::<4>().0.iter().enumerate() {
            legacy.execute("INSERT INTO pending_enrollment VALUES(1,zeroblob(16),zeroblob(32),X'01',?1,?2,0)", params![batch[0], batch[1]]).unwrap();
            legacy.execute("INSERT INTO enrollment_challenges VALUES(zeroblob(32),zeroblob(16),zeroblob(32),X'01',X'02',?1,zeroblob(32),zeroblob(32),0,0)", params![batch[2]]).unwrap();
            legacy.execute("INSERT INTO enrollment_intents VALUES(zeroblob(32),zeroblob(16),zeroblob(32),X'01',X'02',?1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),0,zeroblob(16),X'03',0,0)", params![batch[3]]).unwrap();
            if index == 0 {
                legacy.execute_batch("DELETE FROM pending_enrollment; DELETE FROM enrollment_challenges; DELETE FROM enrollment_intents; PRAGMA wal_checkpoint(PASSIVE);").unwrap();
            }
        }
        let contains = |name: &str, secret: &[u8]| match std::fs::read(dir.join(name)) {
            Ok(bytes) => bytes.windows(secret.len()).any(|window| window == secret),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => panic!("read {name}: {error}"),
        };
        let files = ["store.db", "store.db-wal", "store.db-shm"];
        assert!(
            canaries
                .iter()
                .all(|secret| files.iter().any(|name| contains(name, secret))),
            "control: pre-upgrade files must contain every canary"
        );
        let initial_vacuums = VACUUM_RUNS.with(std::cell::Cell::get);
        if block_checkpoint {
            // A reader established before migration keeps its old WAL view.
            // The upgrade and VACUUM can commit, but TRUNCATE cannot finish.
            legacy.execute_batch("BEGIN").unwrap();
            assert_eq!(
                legacy
                    .query_row("SELECT COUNT(*) FROM pending_enrollment", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                1
            );
            let opened = EngramStore::open(&descriptor)
                .expect("a WAL reader must not stop the store from opening");
            opened
                .inner
                .with_conn(|conn| {
                    assert!(conn.query_row(
                        "SELECT vacuumed FROM ceremony_scrub_pending WHERE id=1",
                        [],
                        |r| r.get::<_, bool>(0)
                    )?);
                    assert_eq!(
                        conn.query_row("PRAGMA secure_delete", [], |r| r.get::<_, i64>(0))?,
                        2
                    );
                    Ok(())
                })
                .unwrap();
            assert!(
                canaries
                    .iter()
                    .any(|secret| contains("store.db-wal", secret)),
                "control: the reader must hold a WAL with legacy bytes"
            );
            assert_eq!(VACUUM_RUNS.with(std::cell::Cell::get), initial_vacuums + 1);
            drop(opened);
            legacy.execute_batch("ROLLBACK").unwrap();
        }
        let upgraded = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            VACUUM_RUNS.with(std::cell::Cell::get),
            initial_vacuums + 1,
            "checkpoint retry must not repeat VACUUM"
        );
        for file in files {
            assert!(
                canaries.iter().all(|secret| !contains(file, secret)),
                "ceremony bytes survived the upgrade in {file}"
            );
        }
        upgraded
            .inner
            .with_conn(|conn| {
                assert_eq!(
                    conn.query_row("PRAGMA secure_delete", [], |r| r.get::<_, i64>(0))?,
                    2,
                    "routine connections use FAST"
                );
                assert!(!conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM ceremony_scrub_pending)",
                    [],
                    |r| r.get::<_, bool>(0)
                )?);
                for (table, columns) in [
                    (
                        "pending_enrollment",
                        &["ephemeral_secret", "device_seed"][..],
                    ),
                    ("enrollment_challenges", &["responder_ephemeral_secret"][..]),
                    ("enrollment_intents", &["responder_ephemeral_secret"][..]),
                ] {
                    assert!(!conn.query_row(
                        &format!("SELECT EXISTS(SELECT 1 FROM {table})"),
                        [],
                        |r| r.get::<_, bool>(0)
                    )?);
                    for column in columns {
                        assert!(!conn.query_row(
                            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
                            params![table, column],
                            |r| r.get::<_, bool>(0)
                        )?);
                    }
                }
                Ok(())
            })
            .unwrap();
        drop(upgraded);
        drop(legacy);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
