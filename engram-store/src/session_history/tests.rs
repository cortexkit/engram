use super::{ORIGINAL, PRE_GENERATIONS};
use crate::{tests::table_rows, EngramStore, HubManifestInstall, HubTakeoverPhase, MIGRATIONS};
use rusqlite::{params, Connection};

mod switched;

pub(crate) const KEPT_LOCAL_TABLES: &[&str] = &[
    "session_fragment_binds",
    "session_fragment_parts",
    "session_fragment_checkpoints",
    "session_fragment_move_records",
    "fragment_deletion_keys",
    "fragment_seeded_hub",
    "fragment_computer_boxes",
    ORIGINAL.records,
    ORIGINAL.offsets,
    ORIGINAL.floors,
    "session_discard_requests",
    ORIGINAL.index,
    "session_sequence_floors",
    "session_local_authority",
    "session_local_only_floors",
    "session_lost_prefixes",
    "session_container_removals",
    "session_module_trims",
    "session_hub_latches",
    "session_hub_upload_jobs",
    "session_hub_object_tokens",
    "session_hub_handoff_progress",
    "session_hub_takeover_jobs",
    "session_hub_takeover_streams",
    "session_hub_object_receipts",
    "session_hub_receiver_fences",
    "session_hub_receiver_reservations",
    "session_hub_payload_pins",
    "session_accepted_hub_imports",
    "session_hub_outstanding_deletes",
    "session_archive_jobs",
    "session_archive_records",
    "session_archive_restore_links",
    "session_archive_import_uploads",
    "session_history_generations",
    "session_live_generations",
    "session_cut_generations",
    "session_generation_wal_records",
    "session_generation_record_index",
    "session_generation_stream_offsets",
    "session_generation_stream_floors",
    "session_cut_stream_baselines",
    "session_cut_parts",
    "session_staged_live_revisions",
    "session_held_ranges",
    "session_unexplained_prefix_records",
    "session_container_records",
    "session_container_deletion_numbers",
    "session_staged_takeover_jobs",
    "session_staged_takeover_streams",
    "session_staged_archive_restore_links",
    "session_in_place_takeovers",
    "session_cut_owners",
];

pub(crate) const INVENTORY_FOREIGN_KEY_PARENTS: &[&str] = &[
    "session_cuts",
    "session_fragment_binds",
    "session_fragment_parts",
    "session_hub_takeover_jobs",
    "session_archive_jobs",
    "session_history_generations",
    "session_cut_generations",
    "session_container_deletion_numbers",
    "session_staged_takeover_jobs",
];

/// A pending receiver job written before jobs recorded which storage they use.
pub(crate) fn seed_legacy_takeover(
    conn: &Connection,
    id: [u8; 16],
    request: &crate::HubTakeoverRequest,
    receiver: [u8; 16],
) -> rusqlite::Result<()> {
    let data = serde_json::json!({
        "cut_id": id,
        "items": engram_core::cut::encode_items(&[]).unwrap(),
        "digest": engram_core::cut::items_digest(&[]).unwrap(),
        "author": request.author,
        "local": false,
        "state": "pending",
        "publish_sent": false,
        "fenced": false,
        "abort_requested": false,
        "failure": null,
        "handoff": {},
        "takeover": {}
    });
    conn.execute(
        "INSERT INTO session_cuts(cut_id,data,route,receiver) VALUES(?1,?2,'hub',?3)",
        params![id, data.to_string().into_bytes(), receiver],
    )?;
    conn.execute(
        "INSERT INTO session_hub_takeover_jobs(cut_id,author,manifest_sha256,sealed_key,phase,job_state)
         VALUES(?1,?2,?3,?4,'importing','running')",
        params![id, request.author, request.manifest_sha256, request.sealed_key],
    )?;
    Ok(())
}

const SESSION: [u8; 16] = [5; 16];
const CUT: [u8; 16] = [3; 16];
const V92: &str = include_str!("v92.sql");

// The v0.1.3 release (28a77505) reads and writes history by these names.
// Exercise a read and a write on each table without the current resolver.
const OLD_HISTORY: &[(&str, &str, &str)] = &[
    (
        "session_wal_records",
        "SELECT seq,bytes FROM session_wal_records WHERE session_ref=?1 AND seq>=?2 AND seq<=?3 ORDER BY seq",
        "INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)",
    ),
    (
        "session_record_index",
        "SELECT seq,sha_chaining,sha_tail FROM session_record_index WHERE session_ref=?1 AND stream=?2 AND end_offset=?3 ORDER BY seq LIMIT 1",
        "INSERT INTO session_record_index(session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5,?6,?7)",
    ),
    (
        "session_stream_offsets",
        "SELECT end_offset FROM session_stream_offsets WHERE session_ref=?1 AND stream=?2",
        "INSERT INTO session_stream_offsets(session_ref,stream,end_offset) VALUES(?1,?2,?3) ON CONFLICT(session_ref,stream) DO UPDATE SET end_offset=excluded.end_offset",
    ),
    (
        "session_stream_floors",
        "SELECT floor,sha_chaining,sha_tail FROM session_stream_floors WHERE session_ref=?1 AND stream=?2",
        "INSERT INTO session_stream_floors(session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(session_ref,stream) DO UPDATE SET floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
    ),
];

fn history_rows(
    conn: &Connection,
    tables: [&str; 4],
) -> Vec<(i64, Vec<Vec<rusqlite::types::Value>>)> {
    tables
        .into_iter()
        .map(|name| {
            let root = conn
                .query_row(
                    "SELECT rootpage FROM sqlite_schema WHERE name=?1",
                    [name],
                    |r| r.get(0),
                )
                .unwrap();
            (root, table_rows(conn, name).unwrap())
        })
        .collect()
}

#[test]
fn version_92_history_renames_in_place_and_old_sql_fails_closed() {
    for filled in [false, true] {
        let dir = crate::tests::store_dir();
        let descriptor = crate::tests::descriptor_at(&dir);
        let old = EngramStore::open_with_chain(
            &descriptor,
            &MIGRATIONS[..MIGRATIONS.partition_point(|migration| migration.version <= 92)],
        )
        .unwrap();
        assert_eq!(old.schema_head().unwrap(), 92);
        let old_rows = old
            .with_conn_fenced(|conn| {
                if filled {
                    conn.execute_batch(V92)?;
                }
                for (_, read, write) in OLD_HISTORY {
                    conn.prepare(read)?;
                    conn.prepare(write)?;
                }
                Ok(history_rows(conn, PRE_GENERATIONS.names()))
            })
            .unwrap();
        drop(old);

        let current = EngramStore::open(&descriptor).unwrap();
        assert_eq!(
            current.schema_head().unwrap(),
            u64::from(MIGRATIONS.last().unwrap().version)
        );
        current
            .with_conn_fenced(|conn| {
                assert_eq!(history_rows(conn, ORIGINAL.names()), old_rows);
                for (table, read, write) in OLD_HISTORY {
                    for sql in [read, write] {
                        let error = conn.prepare(sql).unwrap_err();
                        assert_eq!(error.to_string(), format!("no such table: {table}"));
                    }
                }
                Ok(())
            })
            .unwrap();
        if filled {
            assert_eq!(current.session_stream_offsets(SESSION).unwrap()["side"], 3);
            assert!(!current.read_session_wal(SESSION, 1, 1).unwrap().is_empty());
            assert_eq!(
                current.install_hub_manifest(CUT, &[], None).unwrap(),
                HubManifestInstall::Ready
            );
            assert!(current.accept_hub_takeover(CUT).unwrap().is_empty());
        }
        drop(current);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn new_takeover_is_staged_and_unmarked_legacy_jobs_convert_at_install() {
    let dir = crate::tests::store_dir();
    let store = EngramStore::open(&crate::tests::descriptor_at(&dir)).unwrap();
    let request = crate::HubTakeoverRequest {
        author: [1; 16],
        manifest_sha256: [2; 32],
        sealed_key: vec![3; 80],
    };
    let receiver = [6; 16];
    let from_old_program = [4; 16];
    let marked = [5; 16];
    store.start_hub_takeover(CUT, &request, receiver).unwrap();
    store
        .start_in_place_hub_takeover(marked, &request, receiver)
        .unwrap();
    store
        .with_conn_fenced(|conn| {
            seed_legacy_takeover(conn, from_old_program, &request, receiver)?;
            let marks: Vec<Vec<rusqlite::types::Value>> =
                table_rows(conn, "session_in_place_takeovers")?;
            assert_eq!(marks, [vec![rusqlite::types::Value::Blob(marked.to_vec())]]);
            assert_eq!(table_rows(conn, "session_hub_takeover_jobs")?.len(), 2);
            assert_eq!(table_rows(conn, "session_staged_takeover_jobs")?.len(), 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store
            .install_hub_manifest(from_old_program, &[], None)
            .unwrap(),
        HubManifestInstall::Ready
    );
    assert_eq!(
        store.hub_takeover(from_old_program).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    store
        .inner
        .with_conn(|conn| {
            assert_eq!(table_rows(conn, "session_hub_takeover_jobs")?.len(), 1);
            assert_eq!(table_rows(conn, "session_staged_takeover_jobs")?.len(), 2);
            Ok(())
        })
        .unwrap();
    store.abort_hub_takeover(from_old_program).unwrap();
    assert_eq!(
        store.hub_takeover(from_old_program).unwrap().unwrap().phase,
        HubTakeoverPhase::Aborted
    );
    store
        .with_conn_fenced(|conn| {
            let candidate = generation(conn, SESSION)?;
            conn.execute(
                "INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)",
                params![SESSION, candidate],
            )?;
            Ok(())
        })
        .unwrap();
    let running = engram_core::session_index::RunningSha256::new();
    let item = crate::HubImportItem {
        index: 0,
        session_ref: SESSION,
        stream: "side",
        end_offset: 0,
        digest: running.finish(),
        floor: 0,
        chaining: running.chaining_value(),
        tail: &[],
        records: &[],
        seq_head: 0,
    };
    assert_eq!(
        store.install_hub_manifest(marked, &[item], None).unwrap(),
        HubManifestInstall::Ready
    );
    store
        .inner
        .with_conn(|conn| {
            assert!(table_rows(conn, "session_hub_takeover_jobs")?.is_empty());
            assert!(table_rows(conn, "session_in_place_takeovers")?.is_empty());
            assert_eq!(table_rows(conn, "session_staged_takeover_jobs")?.len(), 3);
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

fn generation(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO session_history_generations(session_ref) VALUES(?1)",
        [session],
    )?;
    Ok(conn.last_insert_rowid())
}

#[test]
fn generations_have_unique_owners_and_only_live_history_invalidates_receipts() {
    let dir = crate::tests::store_dir();
    let store = EngramStore::open(&crate::tests::descriptor_at(&dir)).unwrap();
    store.with_conn_fenced(|conn| {
        let retired = generation(conn, [8; 16])?;
        conn.execute("DELETE FROM session_history_generations WHERE generation_id=?1", [retired])?;
        let candidate = generation(conn, SESSION)?;
        assert!(candidate > retired);
        let payload = "INSERT INTO session_generation_wal_records(generation_id,session_ref,seq,bytes) VALUES(?1,?2,1,X'61')";
        assert_eq!(conn.execute(payload, params![candidate, [8u8; 16]]).unwrap_err().sqlite_error_code(), Some(rusqlite::ErrorCode::ConstraintViolation));
        let put_receipt = || conn.execute("INSERT INTO session_verified_heads(session_ref,receipt) VALUES(?1,X'61')", [SESSION]);
        let has_receipt = || conn.query_row("SELECT EXISTS(SELECT 1 FROM session_verified_heads WHERE session_ref=?1)", [SESSION], |r| r.get::<_, bool>(0));
        let drop_payload = || conn.execute("DELETE FROM session_generation_wal_records WHERE generation_id=?1", [candidate]);
        let original_records = crate::test_history_tables().records;
        conn.execute(&format!("INSERT INTO {original_records}(session_ref,seq,bytes) VALUES(?1,1,X'61')"), [SESSION])?;

        put_receipt()?;
        conn.execute(payload, params![candidate, SESSION])?;
        drop_payload()?;
        assert!(has_receipt()?, "repair of a candidate invalidated the live receipt");
        conn.execute("INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)", params![SESSION, candidate])?;
        assert!(!has_receipt()?, "live pointer switch kept the old receipt");
        conn.execute(payload, params![candidate, SESSION])?;
        put_receipt()?;
        conn.execute(&format!("DELETE FROM {original_records} WHERE session_ref=?1"), [SESSION])?;
        assert!(has_receipt()?, "retiring the original copy invalidated the live receipt");
        drop_payload()?;
        assert!(!has_receipt()?, "pruning the live generation kept the old receipt");
        Ok(())
    }).unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

// Keep the previous release's write order: progress is written after the
// latches and the accepted-import deletion, so the insert must roll them back.
fn old_handoff(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)
        ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
        params![session, CUT],
    )?;
    conn.execute(
        "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)
        ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
        params![session, CUT],
    )?;
    conn.execute(
        "DELETE FROM session_accepted_hub_imports WHERE session_ref=?1",
        [session],
    )?;
    conn.execute("INSERT INTO session_hub_handoff_progress(cut_id,session_ref,state,lease_term)
        VALUES(?1,?2,?3,CASE WHEN ?4 THEN (SELECT classification_term FROM lease_state WHERE session_ref=?2) END)",
        params![CUT, session, "released", false])?;
    Ok(())
}

#[test]
fn old_handoff_trigger_rolls_back_earlier_sessions_and_cannot_bypass_a_staged_fence() {
    let dir = crate::tests::store_dir();
    let store = EngramStore::open(&crate::tests::descriptor_at(&dir)).unwrap();
    let incoming = [4u8; 16];
    let unrelated = [1u8; 16];
    store.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO session_cuts(cut_id,data,route) VALUES(?1,X'7b7d','hub'),(?2,X'7b7d','hub')", params![CUT,incoming])?;
        conn.execute("INSERT INTO session_accepted_hub_imports(session_ref,cut_id) VALUES(?1,?3),(?2,?3)", params![unrelated,SESSION,incoming])?;
        let candidate = generation(conn, SESSION)?;
        conn.execute("INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)", params![SESSION,candidate])?;
        Ok(())
    }).unwrap();

    let latch = || {
        store.with_conn_fenced(|conn| {
            old_handoff(conn, unrelated)?;
            old_handoff(conn, SESSION)
        })
    };
    let unchanged = || {
        store
            .inner
            .with_conn(|conn| {
                for table in [
                    "session_handed_off",
                    "session_hub_latches",
                    "session_hub_handoff_progress",
                ] {
                    assert!(
                        table_rows(conn, table)?.is_empty(),
                        "previous handoff changed {table}"
                    );
                }
                assert_eq!(table_rows(conn, "session_accepted_hub_imports")?.len(), 2);
                Ok(())
            })
            .unwrap()
    };
    assert!(latch()
        .unwrap_err()
        .to_string()
        .contains("cut_handoff_requires_live_check"));
    unchanged();
    store.with_conn_fenced(|conn| {
        conn.execute("DELETE FROM session_live_generations", [])?;
        conn.execute("INSERT INTO session_container_records(session_ref,state,cut_id) VALUES(?1,'not_compared',?2)", params![SESSION,incoming])?;
        Ok(())
    }).unwrap();
    assert!(latch()
        .unwrap_err()
        .to_string()
        .contains("cut_handoff_requires_live_check"));
    unchanged();
    store.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO session_cut_generations(cut_id,session_ref,handoff_checked) VALUES(?1,?2,1)", params![CUT,SESSION])?;
        conn.execute("INSERT INTO session_staged_takeover_jobs(cut_id,author,manifest_sha256,sealed_key,phase,job_state) VALUES(?1,zeroblob(16),zeroblob(32),zeroblob(80),'importing','running')", [incoming])?;
        conn.execute("INSERT INTO session_hub_receiver_fences(cut_id,session_ref) VALUES(?1,?2)", params![incoming,SESSION])?;
        Ok(())
    }).unwrap();
    for phase in ["importing", "taken"] {
        store
            .with_conn_fenced(|conn| {
                conn.execute("UPDATE session_staged_takeover_jobs SET phase=?1", [phase])
            })
            .unwrap();
        assert!(latch()
            .unwrap_err()
            .to_string()
            .contains("cut_pending_handoff"));
        unchanged();
    }
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_staged_takeover_jobs SET phase='aborted'",
                [],
            )
        })
        .unwrap();
    latch().unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
