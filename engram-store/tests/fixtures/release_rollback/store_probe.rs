use super::*;
use cortexkit_store_types::StorageBackend;
use rusqlite::types::Value;

const SESSION: [u8; 16] = [5; 16];
const ACCOUNT: [u8; 16] = [7; 16];
const CUT: [u8; 16] = [3; 16];
const STREAM: &str = "side";
const MIGRATION: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../probe_migration.sql"
));

fn append(store: &EngramStore, offset: u64) -> Result<SessionRecordAppend, EngramStoreError> {
    store.append_session_record(SESSION, STREAM, Some(offset), 3, |offset| {
        engram_core::session_index::encode_record_frame(STREAM, offset, b"abc")
            .map_err(|error| error.to_string())
    })
}

fn snapshot(store: &EngramStore, only_sessions: bool) -> BTreeMap<String, Vec<Vec<Value>>> {
    store
        .inner
        .with_conn(|conn| {
            let mut query =
                conn.prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")?;
            let names = query
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            names
                .into_iter()
                .filter(|name| {
                    !only_sessions
                        || name.starts_with("session_")
                        || matches!(
                            name.as_str(),
                            "lease_state" | "writer_upload_watermarks" | "writer_fold_state"
                        )
                })
                .map(|name| {
                    let mut query = conn.prepare(&format!("SELECT * FROM \"{name}\""))?;
                    let columns = query.column_count();
                    let rows = query
                        .query_map([], |r| {
                            (0..columns)
                                .map(|i| r.get(i))
                                .collect::<Result<Vec<Value>, _>>()
                        })?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok((name, rows))
                })
                .collect()
        })
        .unwrap()
}

fn fails<T: std::fmt::Debug>(
    profile: &str,
    name: &str,
    result: Result<T, EngramStoreError>,
    expected: &str,
) {
    let message = result.expect_err(name).to_string();
    assert!(message.contains(expected), "{profile} {name}: {message}");
    eprintln!("{profile} {name}: {message}");
}

#[test]
fn previous_release_rolls_back_clears_and_cannot_access_renamed_history() {
    assert_eq!(EngramStore::binary_schema_head(), 92);
    for profile in ["empty", "filled", "with generation"] {
        let dir = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&dir);
        let old = EngramStore::open(&descriptor).unwrap();
        let filled = profile != "empty";
        if filled {
            append(&old, 0).unwrap();
            assert!(!old.read_session_wal(SESSION, 1, 1).unwrap().is_empty());
            old.start_hub_takeover(
                CUT,
                &HubTakeoverRequest {
                    author: [1; 16],
                    manifest_sha256: [2; 32],
                    sealed_key: vec![3; 80],
                },
                [6; 16],
            )
            .unwrap();
        }
        old.put_pending_purge(PendingPurge {
            account_id: ACCOUNT,
        })
        .unwrap();
        drop(old);

        let StorageBackend::Sqlite { path } = &descriptor.backend else {
            unreachable!()
        };
        let pre_update = dir.join("before-update.db");
        std::fs::copy(path, &pre_update).unwrap();
        let mut before_descriptor = descriptor.clone();
        before_descriptor.backend = StorageBackend::Sqlite {
            path: pre_update.to_string_lossy().into(),
        };
        let before = EngramStore::open(&before_descriptor).unwrap();
        append(&before, if filled { 3 } else { 0 }).unwrap();
        assert_eq!(
            before.session_stream_offsets(SESSION).unwrap()[STREAM],
            if filled { 6 } else { 3 }
        );
        assert!(!before.read_session_wal(SESSION, 1, 1).unwrap().is_empty());
        drop(before);

        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE").unwrap();
        conn.execute_batch(MIGRATION).unwrap();
        conn.execute("UPDATE cortexkit_schema_version SET version=93 WHERE namespace='engram' AND version=92", []).unwrap();
        if profile == "with generation" {
            conn.execute_batch("INSERT INTO session_history_generations(session_ref) VALUES(X'05050505050505050505050505050505');
                INSERT INTO session_generation_wal_records(generation_id,session_ref,seq,bytes)
                    SELECT 1,session_ref,seq,bytes FROM session_original_wal_records;
                INSERT INTO session_generation_record_index(generation_id,session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail)
                    SELECT 1,session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail FROM session_original_record_index;
                INSERT INTO session_generation_stream_offsets SELECT 1,session_ref,stream,end_offset FROM session_original_stream_offsets;
                INSERT INTO session_generation_stream_floors SELECT 1,session_ref,stream,0,zeroblob(32),X'' FROM session_original_stream_offsets;
                INSERT INTO session_live_generations(session_ref,generation_id) SELECT session_ref,1 FROM session_history_generations;
                INSERT INTO session_cut_generations(cut_id,session_ref,generation_id) VALUES(X'03030303030303030303030303030303',X'05050505050505050505050505050505',1);").unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
        drop(conn);

        let previous = EngramStore::open(&descriptor).unwrap();
        assert_eq!(previous.schema_head().unwrap(), 93);
        let all_rows = snapshot(&previous, false);
        let missing = "no such table: session_";
        fails(
            profile,
            "read WAL",
            previous.read_session_wal(SESSION, 1, 1),
            missing,
        );
        fails(
            profile,
            "read offsets",
            previous.session_stream_offsets(SESSION),
            missing,
        );
        fails(
            profile,
            "read floor",
            previous.session_stream_read_floor(SESSION, STREAM),
            missing,
        );
        fails(
            profile,
            "read index",
            previous.session_stream_covered_offset(SESSION, STREAM, 1),
            missing,
        );
        fails(
            profile,
            "append",
            append(&previous, if filled { 3 } else { 0 }),
            missing,
        );
        fails(
            profile,
            "write offset",
            previous.import_session_stream_offsets(SESSION, &BTreeMap::from([(STREAM.into(), 8)])),
            missing,
        );
        fails(
            profile,
            "wipe",
            previous.wipe_backup_plane(),
            "backup_wipe_unclassified_table",
        );
        assert_eq!(snapshot(&previous, false), all_rows);
        fails(profile, "unenroll", previous.clear_for_unenroll(), missing);
        assert_eq!(snapshot(&previous, false), all_rows);
        fails(
            profile,
            "purge completion",
            previous.complete_pending_purge(ACCOUNT),
            missing,
        );
        assert_eq!(snapshot(&previous, false), all_rows);
        let record = previous.session_cloud_record(SESSION).unwrap();
        for backups in [false, true] {
            fails(
                profile,
                "named adopted wipe",
                previous.adopt_backup_wipe(
                    ACCOUNT,
                    &[1],
                    "{}",
                    backups,
                    &[WipedSession {
                        record: record.clone(),
                        held_here: true,
                    }],
                ),
                missing,
            );
            assert_eq!(snapshot(&previous, false), all_rows);
        }
        let session_rows = snapshot(&previous, true);
        for backups in [false, true] {
            assert!(
                previous
                    .adopt_backup_wipe(ACCOUNT, &[2 + u8::from(backups)], "{}", backups, &[])
                    .unwrap()
            );
            assert_eq!(
                snapshot(&previous, true),
                session_rows,
                "{profile} empty adopt backups={backups}"
            );
            eprintln!("{profile} empty adopted wipe backups={backups}: session rows unchanged");
        }
        drop(previous);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
