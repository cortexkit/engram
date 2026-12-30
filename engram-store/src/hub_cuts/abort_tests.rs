//! What an aborted import leaves of the chats that it began.

use super::{tests::TestStore, *};
use engram_core::session_index::encode_record_frame;

const FIRST: [u8; 16] = [8; 16];
const SECOND: [u8; 16] = [9; 16];
const EARLIER: [u8; 16] = [7; 16];
const SESSION: [u8; 16] = [4; 16];
const A: &str = "reserved:a";
const B: &str = "reserved:b";
const MIB: usize = 1024 * 1024;

/// A chat's stream in an archive, from its start.
struct Sealed {
    stream: &'static str,
    index: usize,
    bytes: Vec<u8>,
    records: Vec<(u64, u64)>,
    digest: [u8; 32],
    seq_head: u64,
    start: RunningSha256,
}

impl Sealed {
    fn new(stream: &'static str, index: usize, records: &[(u64, &[u8])], seq_head: u64) -> Self {
        let mut running = RunningSha256::new();
        let mut bytes = Vec::new();
        let records = records
            .iter()
            .map(|&(seq, payload)| {
                running.update(payload);
                bytes.extend_from_slice(payload);
                (seq, running.len())
            })
            .collect();
        Self {
            stream,
            index,
            bytes,
            records,
            digest: running.finish(),
            seq_head,
            start: RunningSha256::new(),
        }
    }

    fn item(&self) -> HubImportItem<'_> {
        HubImportItem {
            index: self.index,
            session_ref: SESSION,
            stream: self.stream,
            end_offset: self.bytes.len() as u64,
            digest: self.digest,
            floor: 0,
            chaining: self.start.chaining_value(),
            tail: self.start.tail(),
            records: &self.records,
            seq_head: self.seq_head,
        }
    }

    fn import(&self, store: &EngramStore, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        store.import_hub_takeover_stream_with_progress(
            id,
            &self.item(),
            None,
            2 * MIB,
            || Ok(std::io::Cursor::new(&self.bytes)),
            || {},
        )
    }

    /// Import only the first 16 MiB, as if the process ended then.
    fn import_first_chunk(&self, store: &EngramStore, id: [u8; 16]) {
        use std::io::Read;
        let mut pass = 0;
        let stopped = store.import_hub_takeover_stream_with_progress(
            id,
            &self.item(),
            None,
            2 * MIB,
            || {
                pass += 1;
                // The first pass only checks the input.
                let end = if pass == 1 {
                    self.bytes.len()
                } else {
                    16 * MIB
                };
                Ok(std::io::Cursor::new(&self.bytes[..end]).chain(Stop))
            },
            || {},
        );
        assert!(stopped.unwrap_err().to_string().contains("process ended"));
    }
}

/// Fails unless the input before it was all of the stream.
struct Stop;

impl std::io::Read for Stop {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        // The end of a whole input is probed with a single byte.
        if out.len() == 1 {
            return Ok(0);
        }
        Err(std::io::Error::other("process ended"))
    }
}

fn install(store: &EngramStore, id: [u8; 16], streams: &[&Sealed]) {
    let request = HubTakeoverRequest {
        author: [1; 16],
        manifest_sha256: [2; 32],
        sealed_key: vec![3; 80],
    };
    store
        .start_in_place_hub_takeover(id, &request, [6; 16])
        .unwrap();
    let items: Vec<_> = streams.iter().map(|stream| stream.item()).collect();
    assert_eq!(
        store.install_hub_manifest(id, &items, None).unwrap(),
        HubManifestInstall::Ready
    );
}

fn write(store: &EngramStore, stream: &str, from: usize, bytes: &[u8]) -> DoorAppend {
    store
        .append_session_local_record(SESSION, stream, from as u64, bytes.len() as u64, |offset| {
            Ok(encode_record_frame(stream, offset, bytes).unwrap())
        })
        .unwrap()
}

/// Write, and return the sequence that the record got.
#[track_caller]
fn written(store: &EngramStore, stream: &str, from: usize, bytes: &[u8]) -> u64 {
    match write(store, stream, from, bytes) {
        DoorAppend::Record(SessionRecordAppend::Appended { seq, .. }) => seq,
        other => panic!("the chat must be writable: {other:?}"),
    }
}

#[track_caller]
fn assert_fenced(store: &EngramStore, by: [u8; 16]) {
    let end = store
        .session_stream_offsets(SESSION)
        .unwrap()
        .get(A)
        .copied()
        .unwrap_or(0);
    let refused = write(store, A, end as usize, b"x");
    assert!(
        matches!(refused, DoorAppend::Fenced { cut_id, handed_off: true } if cut_id == by),
        "{refused:?}"
    );
    assert_eq!(
        store.session_hub_writer_refusal(SESSION).unwrap(),
        Some("container_handed_off")
    );
}

fn assert_conflict(result: Result<bool, EngramStoreError>) {
    let refused = result.unwrap_err();
    assert!(
        matches!(&refused, EngramStoreError::Conflict(c) if c.reason == "cut_import_conflict"),
        "{refused}"
    );
}

/// `aaa` in one stream and `bb` in the other, as they are here and in the archive.
fn both() -> [Sealed; 2] {
    [
        Sealed::new(A, 0, &[(1, b"aaa")], 2),
        Sealed::new(B, 1, &[(2, b"bb")], 2),
    ]
}

fn open(dir: &TestStore) -> EngramStore {
    EngramStore::open(&dir.descriptor()).unwrap()
}

fn database(dir: &TestStore) -> rusqlite::Connection {
    let cortexkit_store_types::StorageBackend::Sqlite { path } = dir.descriptor().backend else {
        unreachable!()
    };
    rusqlite::Connection::open(path).unwrap()
}

#[test]
fn a_chat_that_was_whole_here_stays_writable() {
    let dir = TestStore::new("abort-whole");
    let store = open(&dir);
    assert_eq!(written(&store, A, 0, b"aaa"), 1);
    assert_eq!(written(&store, B, 0, b"bb"), 2);
    let sealed = both();
    // A module that has the chat but wrote nothing in it yet has an empty stream.
    let empty = Sealed::new("reserved:c", 2, &[], 2);
    let streams = [&sealed[0], &sealed[1], &empty];
    for id in [FIRST, EARLIER] {
        install(&store, id, &streams);
        for stream in streams.iter().rev() {
            assert!(stream.import(&store, id).unwrap());
        }
        assert_eq!(
            store.hub_takeover(id).unwrap().unwrap().phase,
            HubTakeoverPhase::Taken
        );
        store.abort_hub_takeover(id).unwrap();
        assert_eq!(store.session_cut_fence(SESSION).unwrap(), None);
        assert_eq!(store.session_hub_writer_refusal(SESSION).unwrap(), None);
    }
    assert_eq!(written(&store, A, 3, b"next"), 3);

    // The chat has gone on, so the archive doesn't fit any more.
    install(&store, SECOND, &streams);
    assert_conflict(sealed[0].import(&store, SECOND));
    store.abort_hub_takeover(SECOND).unwrap();
    assert_eq!(written(&store, A, 7, b"more"), 4);
}

#[test]
fn a_chat_that_went_on_in_one_stream_stays_writable_in_both() {
    let dir = TestStore::new("abort-went-on");
    let store = open(&dir);
    written(&store, A, 0, b"aaa");
    written(&store, B, 0, b"bb");
    assert_eq!(written(&store, B, 2, b" and more"), 3);
    let [a, b] = both();
    for id in [FIRST, SECOND] {
        install(&store, id, &[&a, &b]);
        assert!(a.import(&store, id).unwrap());
        assert_conflict(b.import(&store, id));
        store.abort_hub_takeover(id).unwrap();
    }
    assert_eq!(written(&store, A, 3, b"next"), 4);
    assert_eq!(written(&store, B, 11, b"next"), 5);
}

#[test]
fn a_chat_that_the_import_brought_or_made_longer_is_not_writable() {
    let [a, b] = both();
    // What was here before, and which streams the import got to.
    type Here = &'static [(&'static str, &'static [u8])];
    let cases: [(&str, Here, &[&Sealed]); 5] = [
        ("nothing", &[], &[&a, &b]),
        ("nothing, first stream only", &[], &[&a]),
        ("shorter", &[(A, b"a")], &[&a]),
        ("one whole, the other new", &[(A, b"aaa")], &[&a, &b]),
        ("the other new, before the whole one", &[(A, b"aaa")], &[&b]),
    ];
    // The local `a` has to be a record of the archive too.
    let longer = Sealed::new(A, 0, &[(1, b"a"), (3, b"aa")], 3);
    for (case, here, begun) in cases {
        let dir = TestStore::new(&format!("abort-longer-{}", case.replace([' ', ','], "-")));
        let store = open(&dir);
        for (stream, bytes) in here {
            written(&store, stream, 0, bytes);
        }
        let a = if case == "shorter" { &longer } else { &a };
        install(&store, FIRST, &[a, &b]);
        for stream in begun {
            let stream = if stream.stream == A { a } else { stream };
            assert!(stream.import(&store, FIRST).unwrap(), "{case}");
        }
        store.abort_hub_takeover(FIRST).unwrap();
        assert_fenced(&store, FIRST);

        // Restored again and accepted, it goes on here.
        install(&store, SECOND, &[a, &b]);
        assert!(a.import(&store, SECOND).unwrap(), "{case}");
        assert!(b.import(&store, SECOND).unwrap(), "{case}");
        assert_eq!(
            store.accept_hub_takeover(SECOND).unwrap(),
            [SESSION],
            "{case}"
        );
        written(&store, A, 3, b"next");
    }
}

/// The archive is further along in a stream that the import hadn't begun. Uploads
/// read the records by sequence and stop at one that is missing.
#[test]
fn an_aborted_import_leaves_no_gap_in_the_sequences_of_a_writable_chat() {
    let dir = TestStore::new("abort-gap");
    let store = open(&dir);
    written(&store, A, 0, b"aaa");
    written(&store, B, 0, b"bb");
    let a = Sealed::new(A, 0, &[(1, b"aaa")], 40);
    let b = Sealed::new(B, 1, &[(2, b"bb"), (40, b"more")], 40);
    install(&store, FIRST, &[&a, &b]);
    assert!(a.import(&store, FIRST).unwrap());
    store.abort_hub_takeover(FIRST).unwrap();
    assert_eq!(written(&store, A, 3, b"next"), 3);

    // An accepted import does take over how far the source was, also if all of its
    // records were here.
    let a = Sealed::new(A, 0, &[(1, b"aaa"), (3, b"next")], 50);
    let b = Sealed::new(B, 1, &[(2, b"bb")], 50);
    install(&store, SECOND, &[&a, &b]);
    assert!(a.import(&store, SECOND).unwrap());
    assert!(b.import(&store, SECOND).unwrap());
    store.accept_hub_takeover(SECOND).unwrap();
    assert_eq!(written(&store, A, 7, b"!"), 51);
}

#[test]
fn an_import_that_went_on_after_a_restart_still_knows_what_was_here() {
    let payload = vec![0x91; MIB];
    let records: Vec<_> = (1..=33).map(|seq| (seq, payload.as_slice())).collect();
    let sealed = Sealed::new(A, 0, &records, 33);
    // How many records were here, how many of them are still kept, and whether the
    // import gets to its end after the restart.
    for (here, kept, ends) in [
        (0, 0, false),
        (0, 0, true),
        (4, 4, false),
        (4, 4, true),
        (33, 13, false),
        (33, 13, true),
    ] {
        let case = format!("{here} records here, {kept} kept, ends {ends}");
        let dir = TestStore::new(&format!("abort-restart-{here}-{ends}"));
        let store = open(&dir);
        for record in 0..here {
            written(&store, A, record * MIB, &payload);
        }
        if kept < here {
            // The older part was only in the cloud when cloud backup ended.
            database(&dir)
                .execute(
                    &format!(
                        "DELETE FROM {records} WHERE seq<=?1",
                        records = crate::test_history_tables().records
                    ),
                    [(here - kept) as i64],
                )
                .unwrap();
            store.clear_for_unenroll().unwrap();
        }
        let before = store.session_stream_offsets(SESSION).unwrap();
        let end_before = || {
            database(&dir)
                .query_row(
                    "SELECT end_before FROM session_hub_takeover_streams",
                    [],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .unwrap()
        };
        let expected = (here > 0).then_some((here * MIB) as i64);
        install(&store, FIRST, &[&sealed]);
        sealed.import_first_chunk(&store, FIRST);
        assert_eq!(end_before(), expected, "{case}");
        drop(store);

        // What the first part brought must not count as what was here.
        let store = open(&dir);
        if ends {
            assert!(sealed.import(&store, FIRST).unwrap(), "{case}");
        } else {
            sealed.import_first_chunk(&store, FIRST);
        }
        assert_eq!(end_before(), expected, "{case}");
        store.abort_hub_takeover(FIRST).unwrap();
        if here < records.len() {
            assert_fenced(&store, FIRST);
        } else {
            assert_eq!(store.session_cut_fence(SESSION).unwrap(), None, "{case}");
            assert_eq!(store.session_stream_offsets(SESSION).unwrap(), before);
            assert_eq!(written(&store, A, 33 * MIB, b"next"), 34, "{case}");
        }
    }
}

#[test]
fn a_chat_that_was_handed_off_before_stays_so() {
    for hub in [true, false] {
        let dir = TestStore::new(&format!("abort-handed-off-{hub}"));
        let store = open(&dir);
        written(&store, A, 0, b"aaa");
        written(&store, B, 0, b"bb");
        let db = database(&dir);
        let mut tables = vec!["session_handed_off"];
        tables.extend(hub.then_some("session_hub_latches"));
        for table in &tables {
            db.execute(
                &format!("INSERT INTO {table}(session_ref,cut_id) VALUES(?1,?2)"),
                params![SESSION, EARLIER],
            )
            .unwrap();
        }
        let [a, b] = both();
        install(&store, FIRST, &[&a, &b]);
        assert!(a.import(&store, FIRST).unwrap());
        assert!(b.import(&store, FIRST).unwrap());
        store.abort_hub_takeover(FIRST).unwrap();
        assert_eq!(
            store.session_cut_fence(SESSION).unwrap(),
            Some((EARLIER, true))
        );
        assert_eq!(
            store.session_hub_writer_refusal(SESSION).unwrap().is_some(),
            hub
        );
        if hub {
            assert_fenced(&store, EARLIER);
        }

        install(&store, SECOND, &[&a, &b]);
        assert!(a.import(&store, SECOND).unwrap());
        assert!(b.import(&store, SECOND).unwrap());
        assert_eq!(store.accept_hub_takeover(SECOND).unwrap(), [SESSION]);
        assert_eq!(written(&store, A, 3, b"next"), 3);
    }
}

/// A version without the column began the import, so nobody knows what was here.
#[test]
fn an_import_without_a_saved_end_is_not_writable_after_an_abort() {
    let dir = TestStore::new("abort-old-version");
    let store = open(&dir);
    written(&store, A, 0, b"aaa");
    let a = Sealed::new(A, 0, &[(1, b"aaa")], 1);
    install(&store, FIRST, &[&a]);
    assert!(a.import(&store, FIRST).unwrap());
    database(&dir)
        .execute(
            "UPDATE session_hub_takeover_streams SET end_before=NULL",
            [],
        )
        .unwrap();
    store.abort_hub_takeover(FIRST).unwrap();
    assert_fenced(&store, FIRST);
}

/// The import brought back a part that was trimmed here and in the cloud. The
/// cloud's copy can't take that part back, so the chat has to be compared and bound
/// anew before anything more is uploaded. One that lives elsewhere isn't taken back.
#[test]
fn a_writable_chat_is_bound_anew_if_its_trimmed_part_came_back() {
    for handed_off in [false, true] {
        let dir = TestStore::new(&format!("abort-signed-floor-{handed_off}"));
        let store = open(&dir);
        written(&store, A, 0, b"trimmed");
        written(&store, A, 7, b"kept");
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
        store.clear_session_local_authority(SESSION).unwrap();
        let mut floor = RunningSha256::new();
        floor.update(b"trimmed");
        let signed = SessionConfirmedState {
            last_seq: 2,
            streams: vec![engram_core::commit::SessionStream {
                label: A.into(),
                floor: 7,
                end: 11,
                sha_chaining: floor.chaining_value(),
                sha_tail: floor.tail().to_vec(),
            }],
            reservations: Default::default(),
        };
        store
            .with_conn_fenced(|conn| {
                retention::write_confirmed_state(conn, SESSION, &signed)?;
                conn.execute(
                    &format!(
                        "DELETE FROM {records} WHERE seq=1",
                        records = crate::test_history_tables().records
                    ),
                    [],
                )?;
                conn.execute(
                    &format!(
                        "DELETE FROM {index} WHERE seq=1",
                        index = crate::test_history_tables().index
                    ),
                    [],
                )
            })
            .unwrap();
        if handed_off {
            for table in ["session_handed_off", "session_hub_latches"] {
                database(&dir)
                    .execute(
                        &format!("INSERT INTO {table}(session_ref,cut_id) VALUES(?1,?2)"),
                        params![SESSION, EARLIER],
                    )
                    .unwrap();
            }
        }
        let start = || store.session_stream_read_floor(SESSION, A).unwrap();
        assert_eq!(start().map(|(floor, _)| floor), Some(7));

        let a = Sealed::new(A, 0, &[(1, b"trimmed"), (2, b"kept")], 2);
        install(&store, FIRST, &[&a]);
        assert!(a.import(&store, FIRST).unwrap());
        store.abort_hub_takeover(FIRST).unwrap();
        assert_eq!(start().map_or(0, |(floor, _)| floor), 0);
        if handed_off {
            assert_fenced(&store, EARLIER);
            assert!(store.get_lease_state(SESSION).unwrap().is_some());
            assert!(store.locally_held_containers().unwrap().is_empty());
            continue;
        }
        assert!(store.get_lease_state(SESSION).unwrap().is_none());
        assert_eq!(store.locally_held_containers().unwrap(), [SESSION]);
        assert_eq!(written(&store, A, 11, b"next"), 3);
    }
}
