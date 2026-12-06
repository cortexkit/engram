//! Which connection reads a hub source's payload, and what each reader checks.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use super::{tests::TestStore, *};
use engram_core::session_index::encode_record_frame;

const ID: [u8; 16] = [8; 16];
const SESSION: [u8; 16] = [4; 16];
const STREAM: &str = "reserved:a";
const RECORD: usize = 4096;
const RECORDS: usize = 24;

fn payload(index: usize) -> Vec<u8> {
    vec![index as u8; RECORD]
}

/// One stream of `RECORDS` records, ready to seal.
fn source(name: &str) -> (TestStore, EngramStore, CutItem) {
    let dir = TestStore::new(name);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let mut sha = RunningSha256::new();
    for index in 0..RECORDS {
        let bytes = payload(index);
        store
            .append_session_record(
                SESSION,
                STREAM,
                Some((index * RECORD) as u64),
                RECORD as u64,
                |offset| encode_record_frame(STREAM, offset, &bytes).map_err(|e| e.to_string()),
            )
            .unwrap();
        sha.update(&bytes);
    }
    let item = CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: (RECORDS * RECORD) as u64,
        digest: sha.finish(),
    };
    (dir, store, item)
}

/// Report whether the store's writer connection prepares any statement that
/// reads a WAL payload column while `run` executes.
fn writer_reads_payload(store: &EngramStore, run: impl FnOnce()) -> bool {
    let read = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&read);
    store
        .inner
        .with_conn_mut(|conn| {
            conn.authorizer(Some(move |context: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name: "session_wal_records",
                    column_name: "bytes",
                } = context.action
                {
                    seen.store(true, Ordering::Relaxed);
                }
                Authorization::Allow
            }))
        })
        .unwrap();
    run();
    store
        .inner
        .with_conn_mut(|conn| conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>))
        .unwrap();
    read.load(Ordering::Relaxed)
}

fn raw_db(dir: &TestStore) -> rusqlite::Connection {
    let cortexkit_store_types::StorageBackend::Sqlite { path } = dir.descriptor().backend else {
        unreachable!("hub cut tests use SQLite stores")
    };
    rusqlite::Connection::open(path).unwrap()
}

#[test]
fn hub_seal_and_upload_check_read_no_payload_on_the_writer() {
    let (_dir, store, item) = source("source-read-writer");
    let sealed = writer_reads_payload(&store, || {
        let seal = store
            .seal_hub_session_cut(ID, std::slice::from_ref(&item), [1; 16], [2; 16])
            .unwrap();
        assert!(matches!(seal.outcome, CutOutcome::Row(_)));
    });
    assert!(
        !sealed,
        "the seal read payload bytes on the writer connection"
    );

    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let mut range = None;
    let checked = writer_reads_payload(&store, || {
        range = store.verify_hub_source_range(&row, &item).unwrap();
    });
    assert!(!checked, "the upload check read payload bytes");
    let range = range.expect("intact range verifies");
    assert_eq!(range.floor, 0);
    assert_eq!(range.records.len(), RECORDS);
    assert_eq!(
        range.records.last(),
        Some(&(RECORDS as u64, item.end_offset))
    );
}

#[test]
fn hub_seal_refuses_a_missing_payload_found_by_its_read_walk() {
    let (dir, store, item) = source("source-read-missing");
    raw_db(&dir)
        .execute(
            "DELETE FROM session_wal_records WHERE session_ref=?1 AND seq=7",
            params![SESSION],
        )
        .unwrap();
    let seal = store
        .seal_hub_session_cut(ID, std::slice::from_ref(&item), [1; 16], [2; 16])
        .unwrap();
    assert!(
        matches!(&seal.outcome, CutOutcome::Refused { code, .. } if code == "cut_range_not_local"),
        "{:?}",
        seal.outcome
    );
}

#[test]
fn a_walk_is_accepted_only_while_its_floor_index_and_payloads_are_unchanged() {
    let (dir, store, item) = source("source-read-moved");
    let walked = store
        .prewalk_hub_seal(ID, std::slice::from_ref(&item))
        .unwrap()
        .unwrap()
        .remove(&hub_floor_key(&item))
        .unwrap();
    let recheck = || {
        store
            .inner
            .with_conn(|conn| {
                recheck_prewalked(conn, &item, RECORDS as u64, Some(&walked))
                    .map(|range| range.is_some())
            })
            .unwrap()
    };
    assert!(recheck());

    // A payload pruned after the walk.
    let db = raw_db(&dir);
    let saved: Vec<u8> = db
        .query_row(
            "SELECT bytes FROM session_wal_records WHERE session_ref=?1 AND seq=9",
            params![SESSION],
            |r| r.get(0),
        )
        .unwrap();
    db.execute(
        "DELETE FROM session_wal_records WHERE session_ref=?1 AND seq=9",
        params![SESSION],
    )
    .unwrap();
    assert!(!recheck());
    db.execute(
        "INSERT INTO session_wal_records(session_ref,seq,bytes) VALUES(?1,9,?2)",
        params![SESSION, saved],
    )
    .unwrap();
    assert!(recheck());

    // A floor raised after the walk.
    let (_, chaining, tail) = retention::indexed_state(&db, SESSION, STREAM, (4 * RECORD) as u64)
        .unwrap()
        .unwrap();
    db.execute(
        "INSERT INTO session_stream_floors(session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5)",
        params![SESSION, STREAM, (4 * RECORD) as i64, chaining, tail],
    )
    .unwrap();
    assert!(!recheck());
}

#[test]
fn an_upload_frame_read_rejects_payload_bytes_that_disagree_with_the_index() {
    let (dir, store, item) = source("source-read-frame");
    store
        .seal_hub_session_cut(ID, std::slice::from_ref(&item), [1; 16], [2; 16])
        .unwrap();
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let range = store.verify_hub_source_range(&row, &item).unwrap().unwrap();
    let frame = |take: std::ops::Range<u64>| {
        store
            .read_hub_source_frame(
                SESSION,
                STREAM,
                HubFrameRange {
                    floor: range.floor,
                    chaining: range.chaining,
                    tail: &range.tail,
                    records: &range.records,
                },
                take,
            )
            .unwrap()
    };
    // A frame starting mid-record starts from the indexed state before it.
    let take = (5 * RECORD + 100) as u64..(7 * RECORD) as u64;
    assert_eq!(
        frame(take.clone()).unwrap(),
        [&payload(5)[100..], &payload(6)[..]].concat()
    );

    // A well-formed record at the right offset, but with other bytes.
    let forged = encode_record_frame(STREAM, (6 * RECORD) as u64, &payload(200)).unwrap();
    raw_db(&dir)
        .execute(
            "UPDATE session_wal_records SET bytes=?2 WHERE session_ref=?1 AND seq=7",
            params![SESSION, forged],
        )
        .unwrap();
    assert_eq!(frame(take), None);
    assert!(frame(0..(5 * RECORD) as u64).is_some());
}
