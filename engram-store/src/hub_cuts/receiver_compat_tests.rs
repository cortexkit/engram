use super::{tests::TestStore, *};
use crate::archives::{ArchiveRecord, ArchiveRestoreLink};
use engram_core::session_index::encode_record_frame;
use rusqlite::Connection;

const CUT: [u8; 16] = [41; 16];
const SESSION: [u8; 16] = [42; 16];
const RECEIVER: [u8; 16] = [43; 16];
const ARCHIVE: [u8; 16] = [44; 16];
const STREAMS: [&str; 2] = ["stdout", "stderr"];
const PAYLOADS: [&[u8]; 2] = [b"a", b"bc"];
const RECORDS: [&[(u64, u64)]; 2] = [&[(1, 1)], &[(2, 1), (3, 2)]];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum At {
    Unverified,
    Verified,
    Partial,
    Taken,
    Accepted,
    Released,
    Empty,
}

fn manifest() -> Vec<HubImportItem<'static>> {
    STREAMS
        .iter()
        .enumerate()
        .map(|(index, stream)| {
            let mut end = RunningSha256::new();
            end.update(PAYLOADS[index]);
            HubImportItem {
                index,
                session_ref: SESSION,
                stream,
                floor: 0,
                chaining: RunningSha256::new().chaining_value(),
                tail: &[],
                records: RECORDS[index],
                end_offset: end.len(),
                digest: end.finish(),
                seq_head: 9,
            }
        })
        .collect()
}

fn archive_link() -> ArchiveRestoreLink {
    ArchiveRestoreLink {
        archive_id: ARCHIVE,
        ticket_fingerprint: None,
        agent_id: "agent".into(),
        participants_json: "[]".into(),
    }
}

fn request() -> HubTakeoverRequest {
    HubTakeoverRequest {
        author: [45; 16],
        manifest_sha256: [46; 32],
        sealed_key: vec![47; 81],
    }
}

// Freeze the rows committed by the old receiver at these boundaries. Current
// code never runs import against a version-92 store. In the half-written case
// stderr's first record exists, but its offset and receipt were not published.
fn seed_progress(conn: &Connection, at: At, migrated: bool, restore: bool) -> rusqlite::Result<()> {
    if at == At::Unverified {
        return Ok(());
    }
    let items = if at == At::Empty {
        Vec::new()
    } else {
        manifest()
    };
    let cuts: Vec<_> = items
        .iter()
        .map(|item| CutItem {
            session_ref: SESSION,
            stream: item.stream.into(),
            end_offset: item.end_offset,
            digest: item.digest,
        })
        .collect();
    let floors: BTreeMap<_, _> = cuts.iter().map(|item| (hub_floor_key(item), 0)).collect();
    let indexes: BTreeMap<_, _> = cuts
        .iter()
        .enumerate()
        .map(|(i, item)| (hub_floor_key(item), i))
        .collect();
    let heads: BTreeMap<_, _> = (!items.is_empty())
        .then(|| (cut_hex(&SESSION), 9))
        .into_iter()
        .collect();
    conn.execute(
        "UPDATE session_cuts SET data=CAST(json_set(CAST(data AS TEXT),'$.state','published',
          '$.items',json(?2),'$.digest',json(?3),'$.hub_floors',json(?4),
          '$.hub_stream_indexes',json(?5),'$.hub_seq_heads',json(?6)) AS BLOB) WHERE cut_id=?1",
        params![
            CUT,
            serde_json::to_string(&engram_core::cut::encode_items(&cuts).unwrap()).unwrap(),
            serde_json::to_string(&engram_core::cut::items_digest(&cuts).unwrap()).unwrap(),
            serde_json::to_string(&floors).unwrap(),
            serde_json::to_string(&indexes).unwrap(),
            serde_json::to_string(&heads).unwrap()
        ],
    )?;
    let (phase, accept, release) = match at {
        At::Taken | At::Empty => ("taken", None, None),
        At::Accepted => ("accepted", Some("[]"), None),
        At::Released => ("released", Some("[]"), Some("published")),
        _ => ("importing", None, None),
    };
    conn.execute(
        "UPDATE session_hub_takeover_jobs SET manifest_verified=1,phase=?2,accept_outcome=?3,release_outcome=?4 WHERE cut_id=?1",
        params![CUT, phase, accept, release],
    )?;
    if items.is_empty() {
        return Ok(());
    }
    let (wal, index, offsets, floors) = if migrated {
        let names = crate::test_history_tables();
        (names.records, names.index, names.offsets, names.floors)
    } else {
        (
            "session_wal_records",
            "session_record_index",
            "session_stream_offsets",
            "session_stream_floors",
        )
    };
    for (i, item) in items.iter().enumerate() {
        let published = at >= At::Taken || (at == At::Partial && i == 0);
        let started = at >= At::Partial;
        conn.execute(
            "INSERT INTO session_hub_takeover_streams(cut_id,object_index,state,started,end_before) VALUES(?1,?2,?3,?4,?5)",
            params![CUT, i as i64, if published { "imported" } else { "pending" }, started, started.then_some(0)],
        )?;
        if !started {
            continue;
        }
        let stream = item.stream;
        let mut running = RunningSha256::new();
        conn.execute(
            &format!("INSERT INTO {floors} VALUES(?1,?2,0,?3,?4)"),
            params![SESSION, stream, running.chaining_value(), running.tail()],
        )?;
        for (&(seq, end), byte) in item
            .records
            .iter()
            .zip(PAYLOADS[i].chunks(1))
            .take(if published { 2 } else { 1 })
        {
            let start = running.len();
            let raw = encode_record_frame(stream, start, byte).unwrap();
            running.update(byte);
            conn.execute(
                &format!("INSERT INTO {wal} VALUES(?1,?2,?3)"),
                params![SESSION, sql_u64(seq)?, raw],
            )?;
            conn.execute(
                &format!("INSERT INTO {index} VALUES(?1,?2,?3,?4,?5,?6,?7)"),
                params![
                    SESSION,
                    sql_u64(seq)?,
                    stream,
                    sql_u64(start)?,
                    sql_u64(end)?,
                    running.chaining_value(),
                    running.tail()
                ],
            )?;
        }
        if published {
            conn.execute(
                &format!("INSERT INTO {offsets} VALUES(?1,?2,?3)"),
                params![SESSION, stream, sql_u64(item.end_offset)?],
            )?;
        }
    }
    if at >= At::Partial {
        conn.execute(
            "INSERT INTO session_sequence_floors VALUES(?1,9)",
            [SESSION],
        )?;
    }
    if at < At::Accepted {
        conn.execute(
            "INSERT INTO session_hub_receiver_fences VALUES(?1,?2)",
            params![CUT, SESSION],
        )?;
    }
    if at < At::Released {
        for table in [
            "session_hub_receiver_reservations",
            "session_hub_payload_pins",
        ] {
            conn.execute(
                &format!("INSERT INTO {table}(cut_id,session_ref) VALUES(?1,?2)"),
                params![CUT, SESSION],
            )?;
        }
    }
    if at >= At::Accepted {
        conn.execute(
            "INSERT INTO session_accepted_hub_imports VALUES(?1,?2)",
            params![SESSION, CUT],
        )?;
        conn.execute(
            "INSERT INTO session_local_authority(session_ref) VALUES(?1)",
            [SESSION],
        )?;
        if restore {
            conn.execute(
                "UPDATE session_archive_records SET spent=1 WHERE archive_id=?1",
                [ARCHIVE],
            )?;
        }
    }
    Ok(())
}

fn open_fixture(dir: &TestStore, at: At, migrated: bool, restore: bool) -> EngramStore {
    let descriptor = dir.descriptor();
    let initial = if migrated {
        let last = MIGRATIONS.iter().position(|m| m.version == 92).unwrap();
        let initial = EngramStore::open_with_chain(&descriptor, &MIGRATIONS[..=last]).unwrap();
        initial.with_conn_fenced(|conn| {
            crate::session_history::tests::seed_legacy_takeover(conn, CUT, &request(), RECEIVER)?;
            if restore {
                conn.execute(
                    "INSERT INTO session_archive_records(archive_id,size,sha256,created_at,protection)
                      VALUES(?1,1,zeroblob(32),1,'account_keys')", [ARCHIVE],
                )?;
                conn.execute(
                    "INSERT INTO session_archive_restore_links(cut_id,archive_id,protection,agent_id,participants_json)
                      VALUES(?1,?2,'account_keys','agent','[]')", params![CUT, ARCHIVE],
                )?;
            }
            seed_progress(conn, at, false, restore)
        }).unwrap();
        initial
    } else {
        let initial = EngramStore::open(&descriptor).unwrap();
        if restore {
            initial
                .add_archive_record(&ArchiveRecord {
                    archive_id: ARCHIVE,
                    size: 1,
                    sha256: [46; 32],
                    created_at: 1,
                    protection: "account_keys".into(),
                    spent: false,
                })
                .unwrap();
            initial
                .start_archive_restore_in_mode(
                    CUT,
                    RECEIVER,
                    &archive_link(),
                    [46; 32],
                    ReceiverMode::InPlace,
                )
                .unwrap();
        } else {
            initial
                .start_in_place_hub_takeover(CUT, &request(), RECEIVER)
                .unwrap();
        }
        initial
            .with_conn_fenced(|conn| seed_progress(conn, at, true, restore))
            .unwrap();
        initial
    };
    drop(initial);
    EngramStore::open(&descriptor).unwrap()
}

fn assert_marker(store: &EngramStore) {
    store
        .inner
        .with_conn(|conn| {
            assert_eq!(ReceiverMode::for_cut(conn, CUT)?, ReceiverMode::InPlace);
            assert!(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_in_place_takeovers WHERE cut_id=?1)",
                [CUT],
                |r| r.get::<_, bool>(0),
            )?);
            Ok(())
        })
        .unwrap();
}

#[test]
fn in_place_hub_and_restore_continue_at_each_durable_phase() {
    for migrated in [true, false] {
        for restore in [false, true] {
            for at in [
                At::Unverified,
                At::Verified,
                At::Partial,
                At::Taken,
                At::Accepted,
                At::Released,
                At::Empty,
            ] {
                for abort in [false, true] {
                    let dir = TestStore::new("in-place-continue");
                    let store = open_fixture(&dir, at, migrated, restore);
                    let case =
                        format!("{at:?}, migrated={migrated}, restore={restore}, abort={abort}");
                    assert_marker(&store);
                    if restore {
                        assert_eq!(
                            store.archive_restore_link(CUT).unwrap().unwrap(),
                            archive_link(),
                            "{case}"
                        );
                    } else {
                        // Retrying admission must preserve the storage mode of a marked job.
                        store.start_hub_takeover(CUT, &request(), RECEIVER).unwrap();
                    }
                    let closed = matches!(at, At::Accepted | At::Released);
                    let empty = at == At::Empty;
                    if abort && !closed {
                        store.abort_hub_takeover(CUT).unwrap();
                        assert_eq!(
                            store.hub_takeover(CUT).unwrap().unwrap().phase,
                            HubTakeoverPhase::Aborted,
                            "{case}"
                        );
                        let extended = matches!(at, At::Partial | At::Taken);
                        assert_eq!(
                            store.session_cut_fence(SESSION).unwrap(),
                            extended.then_some((CUT, true)),
                            "{case}"
                        );
                        assert_eq!(
                            store.session_wal_page(SESSION, 1, 10).unwrap().len(),
                            if at == At::Partial {
                                2
                            } else if at == At::Taken {
                                3
                            } else {
                                0
                            },
                            "{case}"
                        );
                        if at == At::Partial {
                            assert_eq!(
                                store.session_stream_offsets(SESSION).unwrap()[STREAMS[1]],
                                1,
                                "{case}"
                            );
                        }
                        if restore {
                            assert!(
                                !store.archive_record(ARCHIVE).unwrap().unwrap().spent,
                                "{case}"
                            );
                        }
                        continue;
                    }
                    if abort {
                        assert!(
                            matches!(store.abort_hub_takeover(CUT), Err(EngramStoreError::Conflict(c)) if c.reason == "cut_takeover_closed"),
                            "{case}"
                        );
                    }
                    let manifest = manifest();
                    if at == At::Unverified {
                        assert_eq!(
                            store.install_hub_manifest(CUT, &manifest, None).unwrap(),
                            HubManifestInstall::Ready,
                            "{case}"
                        );
                    }
                    for item in &manifest {
                        let job = store.hub_takeover(CUT).unwrap().unwrap();
                        if !empty && !job.imported[item.index] {
                            assert!(
                                store
                                    .import_hub_takeover_stream_with_progress(
                                        CUT,
                                        item,
                                        None,
                                        1024,
                                        || Ok(PAYLOADS[item.index]),
                                        || {},
                                    )
                                    .unwrap(),
                                "{case}"
                            );
                        }
                    }
                    assert!(store.accept_hub_takeover(CUT).unwrap().is_empty(), "{case}");
                    for item in &manifest {
                        if !empty {
                            let digest = store
                                .session_stream_digest(SESSION, item.stream, item.end_offset)
                                .unwrap()
                                .unwrap();
                            assert_eq!(digest.digest, item.digest, "{case}");
                            let page =
                                store.read_hub_receiver_page(CUT, SESSION, item.stream, 0, 100);
                            if at == At::Released {
                                assert!(
                                    matches!(page, Err(EngramStoreError::Conflict(c)) if c.reason == "cut_takeover_closed"),
                                    "{case}"
                                );
                            } else {
                                let page = page.unwrap();
                                assert_eq!(page.range.floor, 0, "{case}");
                                assert_eq!(page.item.end_offset, item.end_offset, "{case}");
                                assert_eq!(page.range.bytes, PAYLOADS[item.index], "{case}");
                                assert_eq!(page.archive_id, restore.then_some(ARCHIVE), "{case}");
                            }
                        }
                    }
                    assert_eq!(
                        store.session_wal_page(SESSION, 1, 10).unwrap().len(),
                        if empty { 0 } else { 3 },
                        "{case}"
                    );
                    assert!(
                        store.session_cut_fence(SESSION).unwrap().is_none(),
                        "{case}"
                    );
                    assert_eq!(
                        store.release_hub_takeover(CUT).unwrap(),
                        ReleasedCutOutcome::Published,
                        "{case}"
                    );
                    if restore {
                        assert!(
                            store.archive_record(ARCHIVE).unwrap().unwrap().spent,
                            "{case}"
                        );
                    }
                    assert_marker(&store);
                }
            }
        }
    }
}
