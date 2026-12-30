use std::io::{self, Read};
use std::sync::mpsc;
use std::time::Duration;

use super::{tests::TestStore, *};
use engram_core::session_index::encode_record_frame;

const ID: [u8; 16] = [8; 16];
const LATER: [u8; 16] = [9; 16];
const SESSION: [u8; 16] = [4; 16];
const OTHER: [u8; 16] = [5; 16];
const STREAM: &str = "reserved:a";
const MANIFEST_FILE: &str =
    "01010101010101010101010101010101.02020202020202020202020202020202.manifest-of-this-cut__";
const STREAM_FILE: &str =
    "01010101010101010101010101010101.02020202020202020202020202020202.stream-0-of-this-cut__";
const MIB: usize = 1024 * 1024;
const RECORDS: usize = 33;

struct Stream {
    item_floor: RunningSha256,
    records: Vec<(u64, u64)>,
    digest: [u8; 32],
    session: [u8; 16],
    index: usize,
    record_len: usize,
}

impl Stream {
    fn new(
        session: [u8; 16],
        index: usize,
        prefix: &[u8],
        count: usize,
        record_len: usize,
    ) -> Self {
        let mut item_floor = RunningSha256::new();
        item_floor.update(prefix);
        let mut running = item_floor.clone();
        let bytes = vec![0x91; record_len];
        let records = (1..=count)
            .map(|seq| {
                running.update(&bytes);
                (seq as u64, running.len())
            })
            .collect();
        Self {
            item_floor,
            records,
            digest: running.finish(),
            session,
            index,
            record_len,
        }
    }

    fn item(&self) -> HubImportItem<'_> {
        HubImportItem {
            index: self.index,
            session_ref: self.session,
            stream: STREAM,
            floor: self.item_floor.len(),
            chaining: self.item_floor.chaining_value(),
            tail: self.item_floor.tail(),
            records: &self.records,
            end_offset: self.records.last().unwrap().1,
            digest: self.digest,
            seq_head: self.records.len() as u64 + 10,
        }
    }

    fn import(
        &self,
        store: &EngramStore,
        id: [u8; 16],
        before_read: impl Fn(usize, usize) -> io::Result<()>,
    ) -> Result<bool, EngramStoreError> {
        let mut pass = 0;
        store.import_hub_takeover_stream(
            id,
            &self.item(),
            STREAM_FILE,
            self.record_len + 64,
            || {
                pass += 1;
                Ok(Spool {
                    pass,
                    at: 0,
                    end: self.record_len * self.records.len(),
                    before_read: &before_read,
                })
            },
        )
    }
}

struct Spool<F> {
    pass: usize,
    at: usize,
    end: usize,
    before_read: F,
}

impl<F: Fn(usize, usize) -> io::Result<()>> Read for Spool<F> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        (self.before_read)(self.pass, self.at)?;
        let len = out.len().min(self.end - self.at);
        out[..len].fill(0x91);
        self.at += len;
        Ok(len)
    }
}

fn fixture(name: &str) -> (TestStore, EngramStore, rusqlite::Connection) {
    let dir = TestStore::new(name);
    let descriptor = dir.descriptor();
    let cortexkit_store_types::StorageBackend::Sqlite { path } = &descriptor.backend else {
        unreachable!()
    };
    let store = EngramStore::open(&descriptor).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    db.busy_timeout(Duration::ZERO).unwrap();
    (dir, store, db)
}

fn install(store: &EngramStore, id: [u8; 16], items: &[HubImportItem<'_>]) {
    store
        .start_hub_takeover(
            id,
            &HubTakeoverRequest {
                author: [1; 16],
                manifest_sha256: [2; 32],
                sealed_key: vec![3; 80],
            },
            [6; 16],
        )
        .unwrap();
    assert!(matches!(
        store
            .install_hub_manifest(id, items, MANIFEST_FILE)
            .unwrap(),
        HubManifestInstall::Ready
    ));
}

#[derive(Debug, PartialEq, Eq)]
struct State {
    wal: usize,
    index: usize,
    max_end: Option<u64>,
    durable: Option<u64>,
    floor: Option<u64>,
}

fn state(db: &rusqlite::Connection, session: [u8; 16]) -> State {
    db.query_row(
        &format!(
            "SELECT
            (SELECT COUNT(*) FROM {records} WHERE session_ref=?1),
            (SELECT COUNT(*) FROM {index} WHERE session_ref=?1),
            (SELECT MAX(end_offset) FROM {index} WHERE session_ref=?1 AND stream=?2),
            (SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2),
            (SELECT floor FROM {floors} WHERE session_ref=?1 AND stream=?2)",
            records = crate::test_history_tables().records,
            index = crate::test_history_tables().index,
            offsets = crate::test_history_tables().offsets,
            floors = crate::test_history_tables().floors
        ),
        params![session, STREAM],
        |r| {
            Ok(State {
                wal: get_unsigned(r, 0)?,
                index: get_unsigned(r, 1)?,
                max_end: get_optional_unsigned(r, 2)?,
                durable: get_optional_unsigned(r, 3)?,
                floor: get_optional_unsigned(r, 4)?,
            })
        },
    )
    .unwrap()
}

fn chunk_count(db: &rusqlite::Connection, session: [u8; 16]) -> usize {
    state(db, session).wal
}

fn interrupt_after(
    stream: &Stream,
    store: &EngramStore,
    db: &rusqlite::Connection,
    id: [u8; 16],
    chunks: usize,
) {
    let records = chunks * 16;
    let error = stream
        .import(store, id, |_, at| {
            if at == records * MIB && chunk_count(db, stream.session) == records {
                return Err(io::Error::other("simulated process loss after commit"));
            }
            Ok(())
        })
        .expect_err("a committed chunk must be visible to the fault injector");
    assert!(
        error
            .to_string()
            .contains("simulated process loss after commit"),
        "{error}"
    );
    let job = store.hub_takeover(id).unwrap().unwrap();
    assert_eq!(job.phase, HubTakeoverPhase::Importing);
    assert!(!job.imported[stream.index]);
    let partial = state(db, stream.session);
    assert_eq!((partial.wal, partial.index), (records, records));
    assert_eq!(
        partial.max_end,
        Some(stream.item_floor.len() + (records * MIB) as u64)
    );
}

fn assert_complete(stream: &Stream, store: &EngramStore, db: &rusqlite::Connection, id: [u8; 16]) {
    let item = stream.item();
    let job = store.hub_takeover(id).unwrap().unwrap();
    assert_eq!(job.phase, HubTakeoverPhase::Taken);
    assert!(job.imported[stream.index]);
    let final_state = state(db, stream.session);
    assert_eq!(
        (final_state.wal, final_state.index),
        (stream.records.len(), stream.records.len())
    );
    assert_eq!(
        (final_state.durable, final_state.max_end),
        (Some(item.end_offset), Some(item.end_offset))
    );
    assert_eq!(
        store
            .session_stream_digest(stream.session, STREAM, item.end_offset)
            .unwrap()
            .unwrap()
            .digest,
        stream.digest
    );
}

#[test]
fn takeover_opens_spool_once_before_writing_for_fresh_and_matching_history() {
    use std::cell::Cell;

    for name in ["fresh-passes", "move-back-passes"] {
        let (_dir, store, db) = fixture(name);
        let stream = Stream::new(SESSION, 0, b"", 17, MIB);
        if name == "move-back-passes" {
            let payload = vec![0x91; MIB];
            for record in 0..16 {
                store
                    .append_session_record(
                        SESSION,
                        STREAM,
                        Some((record * MIB) as u64),
                        MIB as u64,
                        |at| Ok(encode_record_frame(STREAM, at, &payload).unwrap()),
                    )
                    .unwrap();
            }
        }
        install(&store, ID, &[stream.item()]);
        let passes = Cell::new(0);
        assert!(stream
            .import(&store, ID, |pass, _| {
                passes.set(pass);
                Ok(())
            })
            .unwrap());
        assert_complete(&stream, &store, &db, ID);
        assert_eq!(
            passes.get(),
            2,
            "{name}: expected one preflight and one write pass"
        );
    }
}

#[test]
fn takeover_retry_after_second_chunk_has_exact_rows_and_digest() {
    let (dir, store, db) = fixture("retry-after-chunk");
    let stream = Stream::new(SESSION, 0, b"", RECORDS, MIB);
    install(&store, ID, &[stream.item()]);
    interrupt_after(&stream, &store, &db, ID, 2);
    assert_eq!(state(&db, SESSION).durable, None);
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    assert!(stream.import(&store, ID, |_, _| Ok(())).unwrap());
    assert_complete(&stream, &store, &db, ID);
}

#[test]
fn takeover_move_back_retries_after_discarding_stale_prefix() {
    let (_dir, store, db) = fixture("retry-stale-prefix");
    store
        .append_session_record(SESSION, STREAM, Some(0), 5, |at| {
            Ok(encode_record_frame(STREAM, at, b"stale").unwrap())
        })
        .unwrap();
    let stream = Stream::new(SESSION, 0, b"longer signed sender prefix", 17, MIB);
    install(&store, ID, &[stream.item()]);
    interrupt_after(&stream, &store, &db, ID, 1);
    let partial = state(&db, SESSION);
    assert_eq!(partial.durable, Some(5));
    assert_eq!(partial.floor, Some(stream.item_floor.len()));
    assert!(stream.import(&store, ID, |_, _| Ok(())).unwrap());
    assert_complete(&stream, &store, &db, ID);
    assert_eq!(state(&db, SESSION).floor, partial.floor);
}

#[test]
fn staged_move_back_retries_without_exposing_or_deleting_the_stale_prefix() {
    let (dir, store, db) = fixture("staged-retry-stale-prefix");
    let stale = encode_record_frame(STREAM, 0, b"stale").unwrap();
    store
        .append_session_record(SESSION, STREAM, Some(0), 5, |_| Ok(stale.clone()))
        .unwrap();
    let stream = Stream::new(SESSION, 0, b"longer signed sender prefix", 17, MIB);
    store
        .with_conn_fenced(|conn| {
            insert_takeover(
                conn,
                ID,
                &HubTakeoverRequest {
                    author: [1; 16],
                    manifest_sha256: [2; 32],
                    sealed_key: vec![3; 80],
                },
                [6; 16],
                ReceiverMode::Staged,
            )
        })
        .unwrap();
    assert_eq!(
        store
            .install_hub_manifest(ID, &[stream.item()], MANIFEST_FILE)
            .unwrap(),
        HubManifestInstall::Ready
    );
    stop_after_first_chunk(&stream, &store, ID);
    assert_eq!(store.read_session_wal(SESSION, 1, 1).unwrap(), stale);
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    assert!(stream.import(&store, ID, |_, _| Ok(())).unwrap());
    store.finish_hub_takeover_parts(ID).unwrap();
    store.accept_hub_takeover(ID).unwrap();
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let floor = stream.item_floor.len();
    let page = store
        .read_hub_receiver_page(ID, SESSION, STREAM, floor, MIB)
        .unwrap();
    assert_eq!(
        (page.range.floor, page.range.bytes),
        (floor, vec![0x91; MIB])
    );
    assert_eq!(page.item.digest, stream.digest);
    let incoming = encode_record_frame(STREAM, floor, &vec![0x91; MIB]).unwrap();
    assert_eq!(store.read_session_wal(SESSION, 1, 1).unwrap(), incoming);
    assert_eq!(state(&db, SESSION).wal, 1);
    assert_eq!(db.query_row("SELECT live_floor,arrived_end,missing_end,payload_present_bytes FROM session_active_held_ranges WHERE session_ref=?1 AND stream=?2",
        params![SESSION, STREAM], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))).unwrap(), (0, 5, floor as i64, 5));
}

fn append_all(store: &EngramStore) {
    let payload = vec![0x91; MIB];
    for record in 0..RECORDS {
        store
            .append_session_record(
                SESSION,
                STREAM,
                Some((record * MIB) as u64),
                MIB as u64,
                |at| Ok(encode_record_frame(STREAM, at, &payload).unwrap()),
            )
            .unwrap();
    }
}

/// Fail the write pass after its first chunk of 16 records.
fn stop_after_first_chunk(stream: &Stream, store: &EngramStore, id: [u8; 16]) {
    stream
        .import(store, id, |pass, at| {
            if pass == 2 && at == 16 * MIB {
                return Err(io::Error::other("simulated process loss after commit"));
            }
            Ok(())
        })
        .expect_err("the import must stop between two chunks");
}

#[test]
fn a_whole_stream_returns_whole_where_only_its_rest_was_left() {
    const KEPT: usize = 13;
    let (_dir, store, db) = fixture("whole-over-rest");
    let stream = Stream::new(SESSION, 0, b"", RECORDS, MIB);
    append_all(&store);
    // A fold dropped the uploaded payload, and then cloud backup ended.
    db.execute(
        &format!(
            "DELETE FROM {records} WHERE seq<=?1",
            records = crate::test_history_tables().records
        ),
        [(RECORDS - KEPT) as i64],
    )
    .unwrap();
    store.clear_for_unenroll().unwrap();
    let lost = || {
        store
            .inner
            .with_conn(|conn| lost::lost_through(conn, SESSION, STREAM))
            .unwrap()
    };
    let rest = state(&db, SESSION);
    assert_eq!(lost(), rest.floor);
    assert_eq!(rest.floor, Some(((RECORDS - KEPT) * MIB) as u64));

    install(&store, ID, &[stream.item()]);
    stop_after_first_chunk(&stream, &store, ID);
    let partial = state(&db, SESSION);
    assert_eq!(partial.wal, KEPT + 16);
    assert_eq!(partial.floor, rest.floor, "shown only once it is whole");
    assert_eq!(lost(), rest.floor);
    assert!(stream.import(&store, ID, |_, _| Ok(())).unwrap());
    assert_complete(&stream, &store, &db, ID);
    assert_eq!(state(&db, SESSION).floor, None);
    assert!(!store.session_floor_is_local_only(SESSION, STREAM).unwrap());
    assert_eq!(lost(), None);
}

#[test]
fn a_stream_deleted_here_after_it_moved_away_returns_whole() {
    let (_dir, store, db) = fixture("whole-over-deleted");
    let stream = Stream::new(SESSION, 0, b"", RECORDS, MIB);
    append_all(&store);
    let end = (RECORDS * MIB) as u64;
    assert_eq!(
        store
            .discard_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        end
    );
    let deleted = |store: &EngramStore| {
        while store.prune_session_discard_batch(SESSION, STREAM).unwrap() {}
        assert_eq!(
            state(&db, SESSION),
            State {
                wal: 0,
                index: 0,
                max_end: None,
                durable: Some(end),
                floor: Some(end),
            }
        );
    };
    deleted(&store);

    // An import that is given up leaves nothing behind.
    install(&store, ID, &[stream.item()]);
    stop_after_first_chunk(&stream, &store, ID);
    assert_eq!(state(&db, SESSION).wal, 16);
    assert!(!store.prune_session_discard_batch(SESSION, STREAM).unwrap());
    assert_eq!(state(&db, SESSION).wal, 16, "the import holds the stream");
    store.abort_hub_takeover(ID).unwrap();
    deleted(&store);

    install(&store, LATER, &[stream.item()]);
    assert!(stream.import(&store, LATER, |_, _| Ok(())).unwrap());
    assert_complete(&stream, &store, &db, LATER);
    assert_eq!(state(&db, SESSION).floor, None);
    store.accept_hub_takeover(LATER).unwrap();
    store.release_hub_takeover(LATER).unwrap();
    assert!(!store.prune_session_discard_batch(SESSION, STREAM).unwrap());
    assert_eq!(state(&db, SESSION).wal, RECORDS);
}

/// What was sealed comes back, also over a floor that the cloud has signed. The
/// container keeps its own floors, so the session has to be bound and compared
/// anew before anything is written.
#[test]
fn a_stream_returns_as_sealed_over_a_floor_that_the_cloud_has_signed() {
    const LEN: usize = 64;
    const COUNT: usize = 6;
    let end = (COUNT * LEN) as u64;
    // How much was trimmed when the copy was sealed, and after that here. The
    // last case is a stream that was deleted here.
    for (sealed, signed) in [(0, 3), (1, 3), (3, 3), (0, COUNT), (2, COUNT)] {
        let case = format!("sealed at {sealed}, signed at {signed}");
        let (_dir, store, db) = fixture("signed-floor");
        let payload = [0x91; LEN];
        for record in 0..COUNT {
            store
                .append_session_record(
                    SESSION,
                    STREAM,
                    Some((record * LEN) as u64),
                    LEN as u64,
                    |at| Ok(encode_record_frame(STREAM, at, &payload).unwrap()),
                )
                .unwrap();
        }
        store
            .put_lease_state(&crate::LeaseRow {
                session_ref: SESSION,
                state: crate::LeaseState::Active,
                classification_term: Some(1),
                classification_token_hash: Some([0; 32]),
                classification_cloud_durable: Some(true),
                last_token_hash: None,
                acquire_id: None,
                pub_ok: crate::LeasePubOk::Ok,
                renewal_deadline_unix_ms: None,
                ack_through_seq: 0,
            })
            .unwrap();
        if signed == COUNT {
            store
                .discard_session_stream(SESSION, STREAM, true, false)
                .unwrap();
        }
        let mut at_floor = RunningSha256::new();
        at_floor.update(&vec![0x91; signed * LEN]);
        store
            .with_conn_fenced(|conn| {
                retention::write_confirmed_state(
                    conn,
                    SESSION,
                    &SessionConfirmedState {
                        last_seq: COUNT as u64,
                        streams: vec![engram_core::commit::SessionStream {
                            label: STREAM.into(),
                            floor: at_floor.len(),
                            end,
                            sha_chaining: at_floor.chaining_value(),
                            sha_tail: at_floor.tail().to_vec(),
                        }],
                        reservations: Default::default(),
                    },
                )?;
                conn.execute(
                    "INSERT INTO session_protected_unions(session_ref,token_object_id,token_seq,roots)
                     VALUES(?1,zeroblob(16),4,X'')",
                    [SESSION],
                )?;
                for sql in [
                    &format!("DELETE FROM {records} WHERE session_ref=?1 AND seq<=?2", records = crate::test_history_tables().records),
                    &format!("DELETE FROM {index} WHERE session_ref=?1 AND seq<=?2", index = crate::test_history_tables().index),
                ] {
                    conn.execute(sql, params![SESSION, signed as i64])?;
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            state(&db, SESSION).floor,
            Some((signed * LEN) as u64),
            "{case}"
        );

        let trims_above = |floor: usize| {
            db.query_row(
                "SELECT COUNT(*) FROM session_module_trims WHERE session_ref=?1 AND floor>?2",
                params![SESSION, (floor * LEN) as i64],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(trims_above(sealed), i64::from(signed == COUNT), "{case}");

        let mut stream = Stream::new(SESSION, 0, &vec![0x91; sealed * LEN], COUNT - sealed, LEN);
        for record in &mut stream.records {
            record.0 += sealed as u64;
        }
        install(&store, ID, &[stream.item()]);
        assert!(stream.import(&store, ID, |_, _| Ok(())).unwrap(), "{case}");
        let floor = (sealed * LEN) as u64;
        let readable = || {
            let start = store.session_stream_read_floor(SESSION, STREAM).unwrap();
            assert_eq!(start.map_or(0, |(floor, _)| floor), floor, "{case}");
            assert_eq!(state(&db, SESSION).wal, COUNT - sealed, "{case}");
            assert_eq!(state(&db, SESSION).index, COUNT - sealed, "{case}");
        };
        readable();
        let item = CutItem {
            session_ref: SESSION,
            stream: STREAM.into(),
            end_offset: end,
            digest: stream.digest,
        };
        let read = store
            .read_hub_receiver_range(ID, &item, floor..end)
            .unwrap()
            .unwrap();
        assert_eq!(read.bytes, vec![0x91; (COUNT - sealed) * LEN], "{case}");
        assert_eq!(
            store
                .session_trim_status(SESSION, STREAM)
                .unwrap()
                .requested_floor,
            floor,
            "nothing trims it again: {case}"
        );
        assert_eq!(trims_above(sealed), 0, "nor another copy: {case}");

        store.accept_hub_takeover(ID).unwrap();
        store.release_hub_takeover(ID).unwrap();
        while store.prune_session_discard_batch(SESSION, STREAM).unwrap() {}
        readable();
        // Only a floor below the signed one needs another look at the cloud.
        let compare = sealed < signed;
        assert_eq!(
            store.get_lease_state(SESSION).unwrap().is_none(),
            compare,
            "{case}"
        );
        assert_eq!(
            store.session_cloud_records().unwrap().is_empty(),
            compare,
            "{case}"
        );
        assert_eq!(store.locally_held_containers().unwrap(), [SESSION]);
    }
}

#[test]
fn waiting_end_includes_archive_restore_without_the_lease_marker() {
    let (_dir, store, db) = fixture("waiting-archive-restore");
    let archive_id = [7; 16];
    db.execute(
        "INSERT INTO session_archive_records(archive_id,size,sha256,created_at,protection)
         VALUES(?1,10,zeroblob(32),100,'account_keys')",
        params![archive_id],
    )
    .unwrap();
    let link = archives::ArchiveRestoreLink {
        archive_id,
        ticket_fingerprint: None,
        agent_id: "agent-1".into(),
        participants_json: r#"[{"module":"reserved:a","format":1}]"#.into(),
    };
    store
        .start_archive_restore(ID, OTHER, &link, [1; 32])
        .unwrap();
    let stream = Stream::new(SESSION, 0, b"", 1, 4);
    assert_eq!(
        store
            .install_hub_manifest(ID, &[stream.item()], None)
            .unwrap(),
        HubManifestInstall::Ready
    );
    assert!(store
        .import_hub_takeover_stream_with_progress(
            ID,
            &stream.item(),
            None,
            1024,
            || Ok(io::Cursor::new([0x91; 4])),
            || {},
        )
        .unwrap());
    assert_eq!(
        latest_receiver_stream_end(&db, SESSION, STREAM).unwrap(),
        None
    );

    store.accept_hub_takeover(ID).unwrap();
    assert_eq!(
        latest_receiver_stream_end(&db, SESSION, STREAM).unwrap(),
        Some(4)
    );
    store.release_hub_takeover(ID).unwrap();
    assert_eq!(
        db.execute(
            "DELETE FROM session_accepted_hub_imports WHERE session_ref=?1",
            params![SESSION]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        latest_receiver_stream_end(&db, SESSION, STREAM).unwrap(),
        Some(4)
    );
    assert_eq!(
        latest_receiver_stream_end(&db, OTHER, STREAM).unwrap(),
        None
    );
    assert_eq!(
        latest_receiver_stream_end(&db, SESSION, "reserved:b").unwrap(),
        None
    );
}

#[test]
fn waiting_end_cannot_be_replaced_by_a_shorter_receiver_import() {
    let (_dir, store, db) = fixture("waiting-shorter-import");
    let longer = Stream::new(SESSION, 0, b"", 2, 4);
    install(&store, ID, &[longer.item()]);
    assert!(longer.import(&store, ID, |_, _| Ok(())).unwrap());
    store.accept_hub_takeover(ID).unwrap();
    store.release_hub_takeover(ID).unwrap();

    let shorter = Stream::new(SESSION, 0, b"", 1, 4);
    install(&store, LATER, &[shorter.item()]);
    assert_refusal(
        shorter.import(&store, LATER, |_, _| Ok(())),
        "cut_import_conflict",
    );
    assert_eq!(state(&db, SESSION).durable, Some(8));
    assert_eq!(
        latest_receiver_stream_end(&db, SESSION, STREAM).unwrap(),
        Some(8)
    );
}

fn seed_conflict(db: &rusqlite::Connection, seq: usize) {
    let start = (seq - 1) * MIB;
    let raw = encode_record_frame(STREAM, start as u64, &vec![0xa1; MIB]).unwrap();
    let seq = seq as i64;
    db.execute(
        &format!(
            "INSERT INTO {records}(session_ref,seq,bytes) VALUES(?1,?2,?3)",
            records = crate::test_history_tables().records
        ),
        params![SESSION, seq, raw],
    )
    .unwrap();
    db.execute(
        &format!("INSERT INTO {index}(session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail)
         VALUES(?1,?2,?3,?4,?5,zeroblob(32),X'')", index = crate::test_history_tables().index),
        params![SESSION,seq,STREAM,start as i64,(start+MIB) as i64],
    ).unwrap();
}

fn assert_refusal<T: std::fmt::Debug>(result: Result<T, EngramStoreError>, expected: &str) {
    let err = result.unwrap_err();
    assert!(
        matches!(&err, EngramStoreError::Conflict(conflict) if conflict.reason == expected),
        "expected {expected}, got {err}"
    );
}

#[test]
fn takeover_last_chunk_conflict_checks_without_a_write_transaction_and_changes_no_rows() {
    let (_dir, store, db) = fixture("last-conflict");
    seed_conflict(&db, RECORDS);
    let stream = Stream::new(SESSION, 0, b"", RECORDS, MIB);
    install(&store, ID, &[stream.item()]);
    let before = state(&db, SESSION);
    let unblocked = std::cell::Cell::new(0);
    assert_refusal(
        stream.import(&store, ID, |_, at| {
            if at == (RECORDS - 1) * MIB && db.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").is_ok() {
                unblocked.set(unblocked.get() + 1);
            }
            Ok(())
        }),
        "cut_import_conflict",
    );
    assert_eq!(state(&db, SESSION), before);
    assert_eq!(store.hub_takeover(ID).unwrap().unwrap().imported, [false]);
    assert_eq!(
        unblocked.get(),
        1,
        "the combined authentication/overlap pass must not hold a write transaction"
    );
}

#[test]
fn takeover_spool_digest_mismatch_wins_over_overlap_conflict_without_changes() {
    let (_dir, store, db) = fixture("digest-mismatch");
    seed_conflict(&db, 1);
    let mut stream = Stream::new(SESSION, 0, b"", 1, MIB);
    stream.digest[0] ^= 1;
    install(&store, ID, &[stream.item()]);
    let before = state(&db, SESSION);
    assert_refusal(stream.import(&store, ID, |_, _| Ok(())), "verify_failed");
    assert_eq!(state(&db, SESSION), before);
    assert_eq!(store.hub_takeover(ID).unwrap().unwrap().imported, [false]);
}

fn seed_latch(db: &rusqlite::Connection, session: [u8; 16], hub: bool) {
    db.execute(
        "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)",
        params![session, LATER],
    )
    .unwrap();
    if hub {
        db.execute(
            "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)",
            params![session, LATER],
        )
        .unwrap();
    }
}

fn assert_latched(store: &EngramStore, db: &rusqlite::Connection, session: [u8; 16], id: [u8; 16]) {
    let latch: Option<[u8; 16]> = db
        .query_row(
            "SELECT cut_id FROM session_hub_latches WHERE session_ref=?1",
            params![session],
            |r| fixed_bytes(r.get(0)?, "bad latch"),
        )
        .optional()
        .unwrap();
    assert_eq!(latch, Some(id));
    let DoorAppend::Fenced { cut_id, handed_off } = store
        .append_session_local_record(session, STREAM, 0, 1, |at| {
            Ok(encode_record_frame(STREAM, at, b"x").unwrap())
        })
        .unwrap()
    else {
        panic!("local admit must be fenced")
    };
    assert_eq!(cut_id, id);
    assert!(handed_off);
}

#[test]
fn takeover_full_abort_upgrades_cloud_latch_and_preserves_existing_hub_latch() {
    let (_dir, store, db) = fixture("full-abort-latch");
    seed_latch(&db, SESSION, false);
    seed_latch(&db, OTHER, true);
    let stream = Stream::new(SESSION, 0, b"", 1, 256);
    let other = Stream::new(OTHER, 1, b"", 1, 256);
    install(&store, ID, &[stream.item(), other.item()]);
    assert!(stream.import(&store, ID, |_, _| Ok(())).unwrap());
    assert!(other.import(&store, ID, |_, _| Ok(())).unwrap());
    store.abort_hub_takeover(ID).unwrap();
    assert_latched(&store, &db, SESSION, ID);
    assert_latched(&store, &db, OTHER, LATER);
    store.clear_for_unenroll().unwrap();
    assert_latched(&store, &db, SESSION, ID);
    assert_latched(&store, &db, OTHER, LATER);
}

#[test]
fn takeover_abort_after_chunk_two_publishes_partial_end_and_upgrades_cloud_latch() {
    let (_dir, store, db) = fixture("partial-abort-latch");
    seed_latch(&db, SESSION, false);
    let stream = Stream::new(SESSION, 0, b"", RECORDS, MIB);
    install(&store, ID, &[stream.item()]);
    interrupt_after(&stream, &store, &db, ID, 2);
    assert_eq!(state(&db, SESSION).durable, None);
    store.abort_hub_takeover(ID).unwrap();
    let partial = state(&db, SESSION);
    assert_eq!(partial.durable, Some((32 * MIB) as u64));
    assert_eq!(partial.durable, partial.max_end);
    assert_latched(&store, &db, SESSION, ID);
    assert!(!stream.import(&store, ID, |_, _| Ok(())).unwrap());
    assert_eq!(state(&db, SESSION), partial);
    store.clear_for_unenroll().unwrap();
    assert_latched(&store, &db, SESSION, ID);
    assert_eq!(state(&db, SESSION), partial);
}

#[test]
fn takeover_abort_races_next_chunk_without_late_writes() {
    let (dir, store, db) = fixture("abort-race-chunk");
    let stream = Stream::new(SESSION, 0, b"", 17, MIB);
    install(&store, ID, &[stream.item()]);
    std::thread::scope(|threads| {
        let receiver = store.clone();
        let descriptor = dir.descriptor();
        let (paused_tx, paused_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let task = threads.spawn(move || {
            let cortexkit_store_types::StorageBackend::Sqlite { path } = &descriptor.backend else {
                unreachable!()
            };
            let db = rusqlite::Connection::open(path).unwrap();
            stream.import(&receiver, ID, |_, at| {
                if at == 16 * MIB && chunk_count(&db, SESSION) == 16 {
                    paused_tx.send(()).unwrap();
                    resume_rx.recv().unwrap();
                }
                Ok(())
            })
        });
        paused_rx
            .recv_timeout(Duration::from_secs(90))
            .expect("a chunk must commit before the spool finishes");
        store.abort_hub_takeover(ID).unwrap();
        let partial = state(&db, SESSION);
        resume_tx.send(()).unwrap();
        assert!(!task.join().unwrap().unwrap());
        assert_eq!(state(&db, SESSION), partial);
        assert_eq!(partial.durable, Some((16 * MIB) as u64));
        assert_latched(&store, &db, SESSION, ID);
    });
}

#[test]
fn takeover_later_move_completes_over_a_partial_aborted_copy() {
    let (_dir, store, db) = fixture("later-move-over-abort");
    let stream = Stream::new(SESSION, 0, b"", 17, MIB);
    seed_latch(&db, SESSION, false);
    install(&store, ID, &[stream.item()]);
    interrupt_after(&stream, &store, &db, ID, 1);
    store.abort_hub_takeover(ID).unwrap();
    assert_latched(&store, &db, SESSION, ID);
    install(&store, LATER, &[stream.item()]);
    assert!(stream.import(&store, LATER, |_, _| Ok(())).unwrap());
    assert_complete(&stream, &store, &db, LATER);
    assert_eq!(store.accept_hub_takeover(LATER).unwrap(), [SESSION]);
    assert!(store.session_cut_fence(SESSION).unwrap().is_none());
}

#[test]
fn takeover_upgrade_defaults_started_to_zero_for_old_streams() {
    let dir = TestStore::new("started-migration");
    let descriptor = dir.descriptor();
    let old_chain = &MIGRATIONS[..MIGRATIONS.iter().position(|m| m.version == 69).unwrap() + 1];
    let old = EngramStore::open_with_chain(&descriptor, old_chain).unwrap();
    old.with_conn_fenced(|conn| {
        crate::session_history::tests::seed_legacy_takeover(conn, ID, &HubTakeoverRequest {
            author: [1; 16], manifest_sha256: [2; 32], sealed_key: vec![3; 80],
        }, [6; 16])?;
        let streams = [Stream::new(SESSION, 0, b"", 1, 256), Stream::new(OTHER, 1, b"", 1, 256)];
        let items = streams.iter().map(|stream| {
            let item = stream.item();
            CutItem { session_ref: item.session_ref, stream: item.stream.to_owned(), end_offset: item.end_offset, digest: item.digest }
        }).collect::<Vec<_>>();
        let digest = serde_json::to_string(&engram_core::cut::items_digest(&items).unwrap()).unwrap();
        let items = serde_json::to_string(&engram_core::cut::encode_items(&items).unwrap()).unwrap();
        conn.execute("UPDATE session_cuts SET data=CAST(json_set(CAST(data AS TEXT),'$.state','published','$.items',json(?2),'$.digest',json(?3)) AS BLOB) WHERE cut_id=?1", params![ID, items, digest])?;
        conn.execute("UPDATE session_hub_takeover_jobs SET manifest_verified=1 WHERE cut_id=?1", params![ID])?;
        conn.execute("INSERT INTO session_hub_takeover_streams(cut_id,object_index,state) VALUES(?1,0,'imported'),(?1,1,'pending')", params![ID])?;
        Ok(())
    }).unwrap();
    drop(old);
    let upgraded = EngramStore::open(&descriptor).unwrap();
    let rows = upgraded.inner.with_conn(|conn| {
        let mut q = conn.prepare("SELECT state,started FROM session_hub_takeover_streams WHERE cut_id=?1 ORDER BY object_index")?;
        let rows = q.query_map(params![ID], |r| Ok((r.get::<_, String>(0)?,r.get::<_, i64>(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    }).expect("the store must add the started column during open");
    assert_eq!(rows, [("imported".into(), 0), ("pending".into(), 0)]);
}
