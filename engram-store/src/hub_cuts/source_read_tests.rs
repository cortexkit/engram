//! Which connection reads a hub source's payload, and what each reader checks.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

use super::{tests::TestStore, *};
use engram_core::session_index::encode_record_frame;

const ID: [u8; 16] = [8; 16];
pub(super) const SESSION: [u8; 16] = [4; 16];
pub(super) const STREAM: &str = "reserved:a";
pub(super) const RECORD: usize = 4096;
pub(super) const RECORDS: usize = 24;

fn payload(index: usize) -> Vec<u8> {
    vec![index as u8; RECORD]
}

/// One stream of `RECORDS` records, ready to seal.
pub(super) fn source(name: &str) -> (TestStore, EngramStore, CutItem) {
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
                if matches!(context.action, AuthAction::Read {
                    table_name,
                    column_name: "bytes",
                } if table_name == crate::test_history_tables().records)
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

pub(super) fn raw_db(dir: &TestStore) -> rusqlite::Connection {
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

pub(super) fn prune_confirmed_prefix(store: &EngramStore) {
    store
        .put_lease_state(&crate::LeaseRow {
            session_ref: SESSION,
            state: crate::LeaseState::Active,
            classification_term: Some(1),
            classification_token_hash: Some([0; 32]),
            classification_cloud_durable: Some(true),
            pub_ok: crate::LeasePubOk::Ok,
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: RECORDS as u64,
            renewal_deadline_unix_ms: None,
        })
        .unwrap();
    let header_hash = [1; 32];
    let plan = crate::WriterFoldPlan {
        kind: crate::WriterFoldKind::Fold,
        plane_version: 2,
        confirmed_state: None,
        dropped_entries: Vec::new(),
        written_summaries: Vec::new(),
        bytes_verified: Default::default(),
        next_compaction_seq: None,
        covered_through: RECORDS as u64,
        last_seq: RECORDS as u64,
        retention_floor: 13,
        lease_term: 1,
        account_generation: 1,
        token_seq: 1,
        token_header_hash: header_hash,
        signed_token_header: Vec::new(),
        objects: Vec::new(),
        memberships: Vec::new(),
    };
    store.put_writer_fold_plan(SESSION, &plan, &[]).unwrap();
    store
        .complete_writer_fold_plan(SESSION, header_hash)
        .unwrap();
    assert_eq!(
        store.session_wal_held_range(SESSION).unwrap(),
        Some((13, 24))
    );
}

pub(super) fn seal_source(store: &EngramStore, item: &CutItem) -> CutOutcome {
    store
        .seal_hub_session_cut(ID, std::slice::from_ref(item), [1; 16], [2; 16])
        .unwrap()
        .outcome
}

fn assert_range_refused(outcome: CutOutcome) {
    assert!(
        matches!(&outcome, CutOutcome::Refused { code, .. } if code == "cut_range_not_local"),
        "{outcome:?}"
    );
}

#[test]
fn hub_seal_accepts_a_confirmed_fold_pruned_prefix() {
    let (_dir, store, item) = source("source-read-confirmed-fold");
    let store = store.enrollment_scope().unwrap();
    prune_confirmed_prefix(&store);
    let outcome = seal_source(&store, &item);
    assert!(
        matches!(&outcome, CutOutcome::Row(row) if row.hub_floors[&hub_floor_key(&item)] == 0),
        "{outcome:?}"
    );
}

#[test]
fn hub_seal_needs_no_live_lease_for_a_pruned_prefix() {
    for (state, cause, sealed) in [
        // A computer that slept longer than the lease lasts.
        ("local_only", Some("expired"), true),
        // The program was restarted and is taking its lease back.
        ("acquire_ambiguous", None, true),
        ("takeover_verify", None, true),
        // Another computer goes on with the session.
        ("local_only", Some("foreign_holder"), false),
        ("acquire_ambiguous", Some("foreign_holder"), false),
        ("takeover_verify", Some("foreign_holder"), false),
        // Lost without a known cause, or the history failed its check.
        ("local_only", None, false),
        ("parked", None, false),
    ] {
        let (dir, store, item) = source("source-read-lease-state");
        let store = store.enrollment_scope().unwrap();
        prune_confirmed_prefix(&store);
        raw_db(&dir)
            .execute(
                "UPDATE lease_state SET state=?2,loss_cause=?3 WHERE session_ref=?1",
                params![SESSION, state, cause],
            )
            .unwrap();
        let outcome = seal_source(&store, &item);
        if sealed {
            assert!(
                matches!(outcome, CutOutcome::Row(_)),
                "{state} {cause:?}: {outcome:?}"
            );
        } else {
            assert_range_refused(outcome);
        }
    }
}

#[test]
fn hub_seal_refuses_a_missing_payload_without_enrollment() {
    let (dir, store, item) = source("source-read-missing");
    prune_confirmed_prefix(&store);
    assert_range_refused(seal_source(&store, &item));
    let store = store.enrollment_scope().unwrap();
    raw_db(&dir)
        .execute(
            &format!(
                "DELETE FROM {} WHERE session_ref=?1 AND seq=13",
                crate::test_history_tables().records
            ),
            params![SESSION],
        )
        .unwrap();
    assert_range_refused(seal_source(&store, &item));
}

#[test]
fn hub_seal_refuses_a_pruned_range_from_a_foreign_head() {
    let (dir, store, item) = source("source-read-foreign-head");
    let store = store.enrollment_scope().unwrap();
    prune_confirmed_prefix(&store);
    raw_db(&dir)
        .execute(
            "UPDATE lease_state SET loss_cause='foreign_holder' WHERE session_ref=?1",
            params![SESSION],
        )
        .unwrap();
    assert_range_refused(seal_source(&store, &item));
}

#[test]
fn hub_seal_requires_contiguity_from_the_trim_floor_even_with_a_confirmed_fold() {
    let (dir, store, item) = source("source-read-index-gap");
    let store = store.enrollment_scope().unwrap();
    prune_confirmed_prefix(&store);
    let db = raw_db(&dir);
    let tx = db.unchecked_transaction().unwrap();
    let (_, chaining, tail) = retention::indexed_state(&tx, SESSION, STREAM, (4 * RECORD) as u64)
        .unwrap()
        .unwrap();
    tx.commit().unwrap();
    db.execute(
        &format!(
            "INSERT INTO {}(session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5)",
            crate::test_history_tables().floors
        ),
        params![SESSION, STREAM, (4 * RECORD) as i64, chaining, tail],
    )
    .unwrap();
    db.execute(
        &format!(
            "DELETE FROM {} WHERE session_ref=?1 AND seq=9",
            crate::test_history_tables().index
        ),
        params![SESSION],
    )
    .unwrap();
    assert_range_refused(seal_source(&store, &item));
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
        store.read_hub_source_frame(
            SESSION,
            STREAM,
            HubFrameRange {
                cut_id: ID,
                floor: range.floor,
                chaining: range.chaining,
                tail: &range.tail,
                records: &range.records,
            },
            take,
            |_| panic!("a held record must not contact the cloud"),
        )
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
            &format!(
                "UPDATE {} SET bytes=?2 WHERE session_ref=?1 AND seq=7",
                crate::test_history_tables().records
            ),
            params![SESSION, forged],
        )
        .unwrap();
    assert!(matches!(frame(take), Err(HubSourceReadError::Mismatch)));
    assert!(frame(0..(5 * RECORD) as u64).is_ok());
}

#[test]
fn an_upload_frame_needs_every_frozen_record_and_asks_for_the_pruned_ones() {
    let (dir, store, item) = source("source-read-frame-pruned");
    let store = store.enrollment_scope().unwrap();
    prune_confirmed_prefix(&store);
    assert!(matches!(seal_source(&store, &item), CutOutcome::Row(_)));
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let range = store.verify_hub_source_range(&row, &item).unwrap().unwrap();
    let frame = |take: std::ops::Range<u64>, pruned: &[u64]| {
        store.read_hub_source_frame(
            SESSION,
            STREAM,
            HubFrameRange {
                cut_id: ID,
                floor: range.floor,
                chaining: range.chaining,
                tail: &range.tail,
                records: &range.records,
            },
            take,
            |missing| {
                assert_eq!(missing, pruned);
                Ok(missing
                    .iter()
                    .map(|&seq| {
                        let index = seq as usize - 1;
                        let offset = (index * RECORD) as u64;
                        let bytes = encode_record_frame(STREAM, offset, &payload(index)).unwrap();
                        (seq, bytes)
                    })
                    .collect())
            },
        )
    };
    let record = RECORD as u64;
    // Sequences 1 to 12 were pruned; the record at index 11 has sequence 12.
    assert_eq!(
        frame(10 * record + 1..14 * record - 1, &[11, 12]).unwrap(),
        [
            &payload(10)[1..],
            &payload(11)[..],
            &payload(12)[..],
            &payload(13)[..RECORD - 1]
        ]
        .concat()
    );
    // The first and the last frame touch both ends of the frozen list.
    assert_eq!(frame(0..1, &[1]).unwrap(), [0]);
    assert_eq!(
        frame(item.end_offset - 1..item.end_offset, &[]).unwrap(),
        [RECORDS as u8 - 1]
    );

    let db = raw_db(&dir);
    db.execute(
        &format!(
            "UPDATE {} SET start_offset=start_offset+1 WHERE session_ref=?1 AND seq=16",
            crate::test_history_tables().index
        ),
        params![SESSION],
    )
    .unwrap();
    db.execute(
        &format!(
            "DELETE FROM {} WHERE session_ref=?1 AND seq=20",
            crate::test_history_tables().index
        ),
        params![SESSION],
    )
    .unwrap();
    for damaged in [15 * record..16 * record, 18 * record..21 * record] {
        assert!(matches!(
            frame(damaged, &[]),
            Err(HubSourceReadError::Mismatch)
        ));
    }
    assert_eq!(frame(16 * record..17 * record, &[]).unwrap(), payload(16));
}
