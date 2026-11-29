use super::{Migration, SqliteStore, StoreError};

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
        CREATE TABLE ceremony_scrub_pending (id INTEGER PRIMARY KEY CHECK(id = 1)) STRICT;
        INSERT INTO ceremony_scrub_pending VALUES(1);
    "#,
};

pub(super) fn finish(store: &SqliteStore) -> Result<(), StoreError> {
    store.with_conn(|conn| {
        conn.pragma_update(None, "secure_delete", "FAST")?;
        let has_marker = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='ceremony_scrub_pending' AND type='table')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
        if !has_marker || !conn.query_row("SELECT EXISTS(SELECT 1 FROM ceremony_scrub_pending)", [], |row| row.get::<_, bool>(0))? {
            return Ok(());
        }

        // The migration cannot VACUUM inside its transaction. Rebuild out of
        // transaction and discard old WAL frames before marking the scrub done.
        conn.pragma_update(None, "secure_delete", "ON")?;
        let bytes = || conn.path().and_then(|path| std::fs::metadata(path).ok()).map(|meta| meta.len());
        let before = bytes();
        let started = std::time::Instant::now();
        conn.execute_batch("VACUUM")?;
        let elapsed = started.elapsed();
        let (busy, frames, checkpointed): (i64, i64, i64) = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        eprintln!("engram store: ceremony scrub VACUUM took {} ms; database bytes {:?} -> {:?}", elapsed.as_millis(), before, bytes());
        if busy != 0 || frames > 0 || checkpointed > 0 {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                Some("ceremony scrub could not truncate the write-ahead log; retry opening the store".into()),
            ));
        }
        // The marker's deletion can create a new frame, but it contains only
        // the already scrubbed marker page, never an old ceremony page.
        conn.execute("DELETE FROM ceremony_scrub_pending WHERE id=1", [])?;
        conn.pragma_update(None, "secure_delete", "FAST")?;
        Ok(())
    })
}

#[cfg(test)]
mod scrub_regression {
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
            let error = EngramStore::open(&descriptor)
                .err()
                .expect("open must refuse a busy TRUNCATE checkpoint");
            assert!(
                error
                    .to_string()
                    .contains("ceremony scrub could not truncate"),
                "{error}"
            );
            legacy.execute_batch("ROLLBACK").unwrap();
            assert_eq!(
                legacy
                    .query_row("SELECT id FROM ceremony_scrub_pending", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                1
            );
        }
        let upgraded = EngramStore::open(&descriptor).unwrap();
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
