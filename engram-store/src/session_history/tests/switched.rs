use super::{generation, SESSION};
use crate::{
    archives::{ArchiveSealProtection, ArchiveSealRequest},
    session_history::{resolve_history, select_history, HistoryScope, Selection, ORIGINAL},
    ComparedCloudCopy, CutOutcome, EngramStore, EngramStoreError, HubFrameRange,
    SessionConfirmedState, SessionRecordAppend, SESSION_HISTORY_CHANGED,
};
use engram_core::{
    cut::CutItem,
    session_index::{encode_record_frame, RunningSha256},
};
use rusqlite::{params, Connection};

const STREAM: &str = "reserved:history";
const NEIGHBOR: [u8; 16] = [71; 16];
const PLANE: u64 = engram_core::session_plane::SESSION_RETENTION_PLANE_VERSION;

fn frame(offset: u64, bytes: &[u8]) -> Vec<u8> {
    encode_record_frame(STREAM, offset, bytes).unwrap()
}

fn state(bytes: &[u8]) -> RunningSha256 {
    let mut sha = RunningSha256::new();
    sha.update(bytes);
    sha
}

fn seed(conn: &Connection, session: [u8; 16], seq: u64, bytes: &[u8]) -> rusqlite::Result<i64> {
    let id = generation(conn, session)?;
    let history = select_history(conn, ORIGINAL, Selection::Generation(id));
    let raw = frame(0, bytes);
    let parsed = engram_core::session_index::parse_record_frame(&raw).unwrap();
    let wal = history
        .records
        .write()?
        .insert("session_ref,seq,bytes", "?1,?2,?3");
    conn.execute(
        &format!("INSERT INTO {wal}"),
        params![session, crate::sql_u64(seq)?, raw],
    )?;
    crate::insert_session_record_index(conn, &history, session, seq, &parsed, &state(bytes))?;
    let offset = history
        .offsets
        .write()?
        .insert("session_ref,stream,end_offset", "?1,?2,?3");
    conn.execute(
        &format!("INSERT INTO {offset}"),
        params![session, STREAM, crate::sql_u64(bytes.len())?],
    )?;
    Ok(id)
}

fn point(conn: &Connection, id: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)
         ON CONFLICT(session_ref) DO UPDATE SET generation_id=excluded.generation_id",
        params![SESSION, id],
    )?;
    Ok(())
}

fn append(store: &EngramStore, session: [u8; 16], bytes: &[u8]) -> SessionRecordAppend {
    store
        .append_session_record(session, STREAM, None, bytes.len() as u64, |offset| {
            Ok(frame(offset, bytes))
        })
        .unwrap()
}

#[test]
fn switched_consumers_use_only_live_history_and_leave_the_neighbour_alone() {
    let (dir, store) = crate::tests::store();
    append(&store, SESSION, b"original");
    append(&store, NEIGHBOR, b"neighbour");
    let (candidate, retired) = store
        .with_conn_fenced(|conn| {
            let candidate = seed(conn, SESSION, 1, b"candidate")?;
            let retired = seed(conn, SESSION, 1, b"retired")?;
            seed(conn, SESSION, 99, b"not the allocator head")?;
            let live = seed(conn, SESSION, 1, b"live")?;
            point(conn, live)?;
            Ok((candidate, retired))
        })
        .unwrap();

    assert_eq!(
        store.read_session_wal(SESSION, 1, 1).unwrap(),
        frame(0, b"live")
    );
    assert_eq!(
        store.read_session_wal_packed(SESSION, 1, 1, 256).unwrap(),
        (1, frame(0, b"live"))
    );
    assert_eq!(store.session_wal_held_range(SESSION).unwrap(), Some((1, 1)));
    assert_eq!(store.session_wal_watermark(SESSION).unwrap(), 1);
    assert_eq!(
        store
            .session_stream_digest(SESSION, STREAM, 4)
            .unwrap()
            .unwrap()
            .digest,
        state(b"live").finish()
    );
    assert!(store
        .session_stream_digest(SESSION, STREAM, 8)
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .session_stream_offset_snapshot(SESSION, STREAM, |_| Ok(1))
            .unwrap(),
        (4, 4)
    );
    let mut page = Vec::new();
    assert!(store
        .visit_indexed_session_wal_page(SESSION, 1, STREAM, 0..4, |raw| {
            page.push(raw);
            true
        })
        .unwrap());
    assert_eq!(page, [frame(0, b"live")]);
    assert_eq!(
        store.session_history_streams(SESSION, 1).unwrap().unwrap()[0].end,
        4
    );
    let cloud = ComparedCloudCopy {
        token_object_id: [0; 16],
        last_seq: 0,
        state: &SessionConfirmedState {
            last_seq: 0,
            streams: vec![],
            reservations: vec![],
        },
        ends: &Default::default(),
        proofs: &Default::default(),
    };
    assert_eq!(
        store.first_copy_bytes(SESSION, &cloud).unwrap(),
        frame(0, b"live").len() as u64
    );
    assert!(store.session_has_history(SESSION).unwrap());
    store
        .declare_session_checkpoint(SESSION, STREAM, 0, 4, PLANE)
        .unwrap();
    assert!(store
        .declare_session_checkpoint(SESSION, STREAM, 0, 8, PLANE)
        .is_err());
    assert_eq!(
        append(&store, SESSION, b"!"),
        SessionRecordAppend::Appended {
            seq: 2,
            offset: 4,
            end_offset: 5
        }
    );
    assert_eq!(
        store.session_stream_arrived_ends(SESSION).unwrap()[STREAM],
        5
    );
    assert_eq!(store.session_stream_offsets(NEIGHBOR).unwrap()[STREAM], 9);
    store
        .with_conn_fenced(|conn| crate::hub_cuts::prune_uploaded_wal(conn, SESSION, 2, &[]))
        .unwrap();
    assert_eq!(store.read_held_session_wal(SESSION, 1).unwrap(), None);
    assert_eq!(
        store.read_held_session_wal(SESSION, 2).unwrap(),
        Some(frame(4, b"!"))
    );
    assert_eq!(
        store.read_held_session_wal(NEIGHBOR, 1).unwrap(),
        Some(frame(0, b"neighbour"))
    );
    store
        .inner
        .with_conn(|conn| {
            let original: Vec<u8> = conn.query_row(
                &format!(
                    "SELECT bytes FROM {} WHERE session_ref=?1 AND seq=1",
                    ORIGINAL.records
                ),
                [SESSION],
                |r| r.get(0),
            )?;
            assert_eq!(original, frame(0, b"original"));
            for (id, bytes) in [
                (candidate, b"candidate".as_slice()),
                (retired, b"retired".as_slice()),
            ] {
                let actual: Vec<u8> = conn.query_row(
                    &format!(
                        "SELECT bytes FROM {} WHERE generation_id=?1 AND seq=1",
                        super::super::GENERATED.records
                    ),
                    [id],
                    |r| r.get(0),
                )?;
                assert_eq!(actual, frame(0, bytes));
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn source_and_archive_seals_bind_the_generation_they_checked() {
    let (dir, store) = crate::tests::store();
    append(&store, SESSION, b"original");
    let (frozen, next) = store
        .with_conn_fenced(|conn| {
            let frozen = seed(conn, SESSION, 1, b"first")?;
            let next = seed(conn, SESSION, 1, b"other")?;
            point(conn, frozen)?;
            Ok((frozen, next))
        })
        .unwrap();
    let items = [CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: 5,
        digest: state(b"first").finish(),
    }];
    let CutOutcome::Row(source) = store
        .seal_hub_session_cut([26; 16], &items, [2; 16], [3; 16])
        .unwrap()
        .outcome
    else {
        panic!("source did not seal")
    };
    let request = ArchiveSealRequest {
        protection: ArchiveSealProtection::Password {
            ticket_fingerprint: [4; 32],
        },
        label_json: "{}",
        created_at: 20,
        owner: None,
    };
    let CutOutcome::Row(archive) = store
        .seal_archive_session_cut([27; 16], &items, [2; 16], &request)
        .unwrap()
        .outcome
    else {
        panic!("archive did not seal")
    };
    store.with_conn_fenced(|conn| point(conn, next)).unwrap();
    assert_eq!(
        store.read_held_session_wal(SESSION, 1).unwrap().unwrap(),
        frame(0, b"other")
    );
    for row in [source, archive] {
        store
            .inner
            .with_conn_snapshot(|conn| {
                assert_eq!(
                    resolve_history(conn, HistoryScope::Cut(SESSION, row.cut_id))?
                        .generation()
                        .0,
                    Some(frozen)
                );
                Ok(())
            })
            .unwrap();
        let range = store
            .verify_hub_source_range(&row, &items[0])
            .unwrap()
            .unwrap();
        assert_eq!(
            store
                .read_hub_source_frame(
                    SESSION,
                    STREAM,
                    HubFrameRange {
                        cut_id: row.cut_id,
                        floor: range.floor,
                        chaining: range.chaining,
                        tail: &range.tail,
                        records: &range.records,
                    },
                    0..5,
                    |_| panic!("frozen payload is present")
                )
                .unwrap(),
            b"first"
        );
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

fn is_conflict(error: EngramStoreError, reason: &str) -> bool {
    matches!(error, EngramStoreError::Conflict(conflict) if conflict.reason == reason)
}

#[test]
fn scoped_calls_and_cas_recovery_refuse_a_history_switch() {
    let (dir, store) = crate::tests::store();
    append(&store, SESSION, b"original");
    append(&store, NEIGHBOR, b"neighbour");
    let a = store
        .enrollment_scope()
        .unwrap()
        .session_history_scope(SESSION)
        .unwrap();
    let b = store
        .session_history_scope(SESSION)
        .unwrap()
        .enrollment_scope()
        .unwrap();
    assert!(is_conflict(
        a.session_stream_offsets(NEIGHBOR).unwrap_err(),
        "session_history_scope_mismatch"
    ));
    let position = a.session_read_position(SESSION, STREAM).unwrap();
    a.put_session_cas_intent_v3(SESSION, b"exact CAS request")
        .unwrap();
    let next = store
        .with_conn_fenced(|conn| {
            let next = seed(conn, SESSION, 1, b"next")?;
            point(conn, next)?;
            Ok(next)
        })
        .unwrap();
    for scoped in [&a, &b] {
        assert!(is_conflict(
            scoped.read_session_wal(SESSION, 1, 1).unwrap_err(),
            SESSION_HISTORY_CHANGED
        ));
        assert!(is_conflict(
            scoped.put_writer_uploaded_through(SESSION, 1).unwrap_err(),
            SESSION_HISTORY_CHANGED
        ));
        assert!(is_conflict(
            scoped
                .complete_session_cas_v3(
                    SESSION,
                    b"exact CAS request",
                    [3; 16],
                    1,
                    &[],
                    b"confirmed"
                )
                .unwrap_err(),
            SESSION_HISTORY_CHANGED
        ));
    }
    assert!(is_conflict(
        store
            .read_held_session_wal_at(SESSION, Some(position.generation), 1)
            .unwrap_err(),
        SESSION_HISTORY_CHANGED
    ));
    drop((a, b, store));

    let reopened = EngramStore::open(&crate::tests::descriptor_at(&dir)).unwrap();
    let scoped = reopened.session_history_scope(SESSION).unwrap();
    assert_eq!(
        scoped.session_history_generation(SESSION).unwrap().0,
        Some(next)
    );
    assert!(is_conflict(
        scoped.session_cas_intent_v3(SESSION).unwrap_err(),
        SESSION_HISTORY_CHANGED
    ));
    assert!(is_conflict(
        scoped
            .complete_session_cas_v3(SESSION, b"exact CAS request", [3; 16], 1, &[], b"confirmed")
            .unwrap_err(),
        SESSION_HISTORY_CHANGED
    ));
    assert_eq!(scoped.writer_uploaded_through(SESSION).unwrap(), None);
    assert!(scoped.session_protected_union(SESSION).unwrap().is_none());
    assert!(scoped.session_history_receipt(SESSION).unwrap().is_none());
    reopened
        .inner
        .with_conn(|conn| {
            let intent: (Vec<u8>, Option<i64>) = conn.query_row(
                "SELECT request,generation_id FROM session_cas_intents_v3 WHERE session_ref=?1",
                [SESSION],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(intent, (b"exact CAS request".to_vec(), None));
            Ok(())
        })
        .unwrap();
    drop((scoped, reopened));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn open_snapshot_keeps_its_selection_during_replaced_generation_cleanup() {
    let (dir, store) = crate::tests::store();
    let (old, next) = store
        .with_conn_fenced(|conn| {
            let old = seed(conn, SESSION, 1, b"before")?;
            let next = seed(conn, SESSION, 1, b"after")?;
            point(conn, old)?;
            Ok((old, next))
        })
        .unwrap();
    let reader = Connection::open(dir.join("store.db")).unwrap();
    let tx = reader.unchecked_transaction().unwrap();
    let history = resolve_history(&tx, HistoryScope::Live(SESSION)).unwrap();
    assert_eq!(history.generation().0, Some(old));
    store
        .with_conn_fenced(|conn| {
            point(conn, next)?;
            conn.execute(
                &format!(
                    "DELETE FROM {} WHERE generation_id=?1 AND session_ref=?2",
                    super::super::GENERATED.records
                ),
                params![old, SESSION],
            )?;
            Ok(())
        })
        .unwrap();
    let bytes: Vec<u8> = tx
        .query_row(
            &format!(
                "SELECT bytes FROM {} WHERE session_ref=?1 AND seq=1",
                history.records
            ),
            [SESSION],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(bytes, frame(0, b"before"));
    tx.commit().unwrap();
    assert_eq!(
        store.read_held_session_wal(SESSION, 1).unwrap(),
        Some(frame(0, b"after"))
    );
    drop((reader, store));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hot_history_reads_seek_in_both_storage_layouts() {
    let (dir, store) = crate::tests::store();
    store.with_conn_fenced(|conn| {
        let next = seed(conn, SESSION, 1, b"next")?;
        for generation in [None, Some(next)] {
            if let Some(id) = generation {
                point(conn, id)?;
            }
            let history = resolve_history(conn, HistoryScope::Live(SESSION))?;
            let records = history.records;
            let offsets = history.offsets;
            let index = history.index.indexed("");
            for (sql, label, count) in [
                (history.wal_head_sql(), "wal_records", 1),
                (format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream='reserved:history'"), "stream_offsets", 1),
                (format!("SELECT seq,bytes FROM {records} WHERE session_ref=?1 AND seq>=1 AND seq<=100 ORDER BY seq"), "wal_records", 1),
                (format!("SELECT seq,sha_chaining,sha_tail FROM {index} WHERE session_ref=?1 AND stream='reserved:history' AND end_offset=4 ORDER BY seq LIMIT 1"), "record_index", 1),
                ("SELECT generation_id FROM session_live_generations WHERE session_ref=?1".into(), "session_live_generations", 1),
            ] {
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let rows = stmt.query_map([SESSION], |r| r.get::<_, String>(3))?.collect::<rusqlite::Result<Vec<_>>>()?;
                assert_eq!(rows.iter().filter(|row| row.contains("SEARCH") && row.contains(label)).count(), count, "{sql}: {rows:?}");
                assert!(!rows.iter().any(|row| row.contains("TEMP B-TREE") || (row.contains("SCAN") && !row.contains("CONSTANT ROW"))), "{sql}: {rows:?}");
            }
        }
        Ok(())
    }).unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lifecycle_maintenance_repairs_only_live_sequence_floors_and_ends() {
    let (dir, store) = crate::tests::store();
    append(&store, SESSION, b"original");
    append(&store, NEIGHBOR, b"other");
    let live = store
        .with_conn_fenced(|conn| {
            let live = seed(conn, SESSION, 1, b"live")?;
            let candidate = seed(conn, SESSION, 88, b"candidate")?;
            let generated = super::super::GENERATED;
            let larger_end =
                |table, condition| format!("UPDATE {table} SET end_offset=27 WHERE {condition}");
            conn.execute(&larger_end(generated.offsets, "generation_id=?1"), [live])?;
            conn.execute(&larger_end(ORIGINAL.offsets, "session_ref=?1"), [NEIGHBOR])?;
            conn.execute(
                &format!("DELETE FROM {} WHERE generation_id=?1", generated.records),
                [live],
            )?;
            conn.execute(
                &format!("DELETE FROM {} WHERE session_ref=?1", ORIGINAL.records),
                [NEIGHBOR],
            )?;
            conn.execute(
                &format!(
                    "INSERT INTO {}(generation_id,session_ref,seq,bytes) VALUES(?1,?2,7,X'61')",
                    generated.records
                ),
                params![live, SESSION],
            )?;
            conn.execute(
                &format!(
                    "INSERT INTO {}(session_ref,seq,bytes) VALUES(?1,8,X'62')",
                    ORIGINAL.records
                ),
                [NEIGHBOR],
            )?;
            point(conn, live)?;
            for session in [SESSION, NEIGHBOR] {
                let zero = RunningSha256::new();
                let signed = SessionConfirmedState {
                    last_seq: 10,
                    reservations: vec![],
                    streams: vec![engram_core::commit::SessionStream {
                        label: STREAM.into(),
                        floor: 0,
                        end: 27,
                        sha_chaining: zero.chaining_value(),
                        sha_tail: vec![],
                    }],
                };
                conn.execute(
                    "INSERT INTO session_confirmed_state(session_ref,data) VALUES(?1,?2)",
                    params![session, serde_json::to_vec(&signed).unwrap()],
                )?;
            }
            crate::hub_cuts::preserve_local_session_state(conn)?;
            let offset: i64 = conn.query_row(
                &format!(
                    "SELECT end_offset FROM {} WHERE generation_id=?1",
                    generated.offsets
                ),
                [candidate],
                |r| r.get(0),
            )?;
            assert_eq!(offset, 9);
            let original: i64 = conn.query_row(
                &format!(
                    "SELECT end_offset FROM {} WHERE session_ref=?1",
                    ORIGINAL.offsets
                ),
                [SESSION],
                |r| r.get(0),
            )?;
            assert_eq!(original, 8);
            Ok(live)
        })
        .unwrap();
    assert_eq!(
        store.session_history_generation(SESSION).unwrap().0,
        Some(live)
    );
    for (session, floor) in [(SESSION, 4), (NEIGHBOR, 5)] {
        let position = store.session_read_position(session, STREAM).unwrap();
        assert_eq!(position.end, floor);
        assert_eq!(position.floor.unwrap().0, floor);
        assert!(store.session_history_is_lost(session, STREAM).unwrap());
    }
    store
        .inner
        .with_conn(|conn| {
            for (session, expected) in [(SESSION, 7), (NEIGHBOR, 8)] {
                let actual: i64 = conn.query_row(
                    "SELECT floor FROM session_sequence_floors WHERE session_ref=?1",
                    [session],
                    |r| r.get(0),
                )?;
                assert_eq!(actual, expected);
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn recovery_trim_and_discard_mutate_only_the_new_live_copy() {
    let (dir, store) = crate::tests::store();
    append(&store, SESSION, b"original");
    append(&store, NEIGHBOR, b"neighbour");
    store
        .with_conn_fenced(|conn| {
            let next = seed(conn, SESSION, 1, b"base")?;
            point(conn, next)
        })
        .unwrap();
    let row = frame(4, b"cloud");
    store.import_session_record(SESSION, 2, &row).unwrap();
    store.import_session_record(SESSION, 2, &row).unwrap();
    assert!(store
        .import_session_record(SESSION, 2, &frame(4, b"wrong"))
        .is_err());
    assert_eq!(
        store
            .session_stream_digest(SESSION, STREAM, 9)
            .unwrap()
            .unwrap()
            .digest,
        state(b"basecloud").finish()
    );
    store
        .declare_session_checkpoint(SESSION, STREAM, 4, 9, PLANE)
        .unwrap();
    store
        .put_lease_state(&crate::LeaseRow {
            session_ref: SESSION,
            state: crate::LeaseState::Active,
            classification_term: Some(1),
            classification_token_hash: None,
            classification_cloud_durable: Some(true),
            last_token_hash: None,
            acquire_id: None,
            pub_ok: crate::LeasePubOk::Ok,
            renewal_deadline_unix_ms: None,
            ack_through_seq: 0,
        })
        .unwrap();
    store
        .with_conn_fenced(|conn| {
            let confirmed = SessionConfirmedState {
                last_seq: 2,
                reservations: vec![],
                streams: vec![engram_core::commit::SessionStream {
                    label: STREAM.into(),
                    floor: 0,
                    end: 9,
                    sha_chaining: RunningSha256::new().chaining_value(),
                    sha_tail: vec![],
                }],
            };
            crate::retention::write_confirmed_state(conn, SESSION, &confirmed)
        })
        .unwrap();
    store
        .request_session_trim(SESSION, STREAM, 4, PLANE)
        .unwrap();
    assert_eq!(
        store
            .session_trim_status(SESSION, STREAM)
            .unwrap()
            .requested_floor,
        4
    );
    assert_eq!(
        store
            .discard_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        9
    );
    assert!(!store.prune_session_discard_batch(SESSION, STREAM).unwrap());
    let floor = store
        .session_stream_read_floor(SESSION, STREAM)
        .unwrap()
        .unwrap();
    assert_eq!(floor.0, 9);
    assert_eq!(floor.1.sha_tail, b"basecloud");
    assert_eq!(store.read_held_session_wal(SESSION, 1).unwrap(), None);
    assert_eq!(store.read_held_session_wal(SESSION, 2).unwrap(), None);
    assert_eq!(
        store.read_held_session_wal(NEIGHBOR, 1).unwrap(),
        Some(frame(0, b"neighbour"))
    );
    store
        .inner
        .with_conn(|conn| {
            let persisted: Vec<u8> = conn.query_row(
                &format!(
                    "SELECT bytes FROM {} WHERE session_ref=?1 AND seq=1",
                    ORIGINAL.records
                ),
                [SESSION],
                |r| r.get(0),
            )?;
            assert_eq!(persisted, frame(0, b"original"));
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
