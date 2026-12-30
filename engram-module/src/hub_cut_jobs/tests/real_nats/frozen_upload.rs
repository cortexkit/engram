use super::super::frozen_source::{
    payloads, populate, seed_frozen_floor, FLOOR, MAIN, SIBLING, SIZE,
};
use super::*;
use engram_core::session_index::{encode_record_frame, RunningSha256};
use rusqlite::Connection;

const STREAMS: [(&str, &[u8], usize); 2] = [(A, &MAIN, 2), (B, &SIBLING, 0)];

async fn wire(hub: &NatsHubObjects, name: &ObjectRef) -> Vec<u8> {
    let mut object = hub.get(name).await.unwrap();
    let mut wire = Vec::new();
    while let Some(chunk) = object.chunks.next().await {
        wire.extend(chunk.unwrap());
    }
    assert_eq!(wire.len() as u64, object.meta.size);
    wire
}

async fn assert_upload(
    access: &NatsAccess,
    identity: CutIdentity,
    status: &Value,
) -> Vec<ObjectRef> {
    assert_eq!(status["state"], "sealed", "{status}");
    assert_eq!(status["objectCount"], 3, "{status}");
    let sealed = hub_cut::SealedKey::from_hex(status["sealedKey"].as_str().unwrap()).unwrap();
    let key = access.open_key(&sealed, &identity).await.unwrap();
    let hash = engram_core::wire_hex::decode(status["manifestSha256"].as_str().unwrap()).unwrap();
    let name = |index| ObjectRef::new(&identity, &sealed, index);
    let manifest_name = name(ObjectIndex::Manifest);
    let manifest = Manifest::open(
        &wire(&access.0, &manifest_name).await,
        &key,
        &identity,
        &hash,
    )
    .unwrap();
    assert_eq!(manifest.items.len(), STREAMS.len());

    let mut names = Vec::new();
    for (index, (stream, seqs, skip)) in STREAMS.into_iter().enumerate() {
        let all = payloads(seqs);
        let floor = skip * SIZE;
        let mut prefix = RunningSha256::new();
        prefix.update(&all[..floor]);
        assert_eq!(
            manifest.items[index],
            ManifestItem {
                digest: Sha256::digest(&all).into(),
                end_offset: all.len() as u64,
                floor: floor as u64,
                index,
                midstate: Midstate {
                    chaining: prefix.chaining_value(),
                    tail: all[floor - (floor % 64)..floor].to_vec(),
                },
                plain_length: (all.len() - floor) as u64,
                records: seqs
                    .iter()
                    .enumerate()
                    .skip(skip)
                    .map(|(i, &seq)| (u64::from(seq), ((i + 1) * SIZE) as u64))
                    .collect(),
                seq_head: 9,
                session_ref: SESSION,
                stream: stream.into(),
            }
        );
        let object_index = ObjectIndex::Stream(index);
        let object = name(object_index);
        let plaintext = hub_cut::open_frames(
            &key,
            &identity.cut_id,
            object_index,
            &wire(&access.0, &object).await,
        )
        .unwrap();
        assert_eq!(plaintext, all[floor..], "{stream}");
        names.push(object);
    }
    names.push(manifest_name);
    names
}

fn assert_import(store: &EngramStore, db: &Connection) {
    let mut expected = Vec::new();
    for (stream, seqs, skip) in STREAMS {
        for (i, &seq) in seqs.iter().enumerate().skip(skip) {
            let start = (i * SIZE) as i64;
            let end = start + SIZE as i64;
            expected.push((i64::from(seq), stream.to_owned(), start, end));
            let frame = encode_record_frame(stream, start as u64, &[seq; SIZE]).unwrap();
            assert_eq!(
                store.read_held_session_wal(SESSION, seq.into()).unwrap(),
                Some(frame)
            );
        }
    }
    expected.sort_unstable();
    let mut records = db.prepare(
        &format!("SELECT seq,stream,start_offset,end_offset FROM {index} WHERE session_ref=?1 ORDER BY seq", index = engram_store::test_history_tables().index),
    ).unwrap();
    let indexed: Vec<(i64, String, i64, i64)> = records
        .query_map([SESSION], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(indexed, expected);
    let mut wal = db
        .prepare(&format!(
            "SELECT seq FROM {records} WHERE session_ref=?1 ORDER BY seq",
            records = engram_store::test_history_tables().records
        ))
        .unwrap();
    let stored: Vec<i64> = wal
        .query_map([SESSION], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(stored, expected.iter().map(|r| r.0).collect::<Vec<_>>());

    let (floor, tail): (i64, Vec<u8>) = db
        .query_row(
            &format!(
                "SELECT floor,sha_tail FROM {floors} WHERE session_ref=?1 AND stream=?2",
                floors = engram_store::test_history_tables().floors
            ),
            rusqlite::params![SESSION, A],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(floor, FLOOR as i64);
    let before = payloads(&MAIN[..2]);
    assert_eq!(tail, before[FLOOR - (FLOOR % 64)..]);
}

#[tokio::test]
async fn frozen_upload_round_trips_after_restart_and_re_exports() {
    frozen_round_trip(true).await;
}

#[tokio::test]
async fn staged_frozen_upload_round_trips_after_restart_and_re_exports() {
    frozen_round_trip(false).await;
}

async fn frozen_round_trip(in_place: bool) {
    let (federation, stream) = ready().await;
    let sender = access(&federation, AUTHOR).await;
    let destination = access(&federation, RECEIVER).await;
    let (_source_dir, descriptor, source) = setup();
    let store = source.store.as_ref().unwrap();
    let items = populate(store);
    assert_eq!(seal(&source, ID, &items).unwrap()["state"], "pending");
    seed_frozen_floor(&db(&descriptor), &source);

    let pause = sender.0.pause_after_chunk_ack();
    let mut driver = Driver::default();
    let mut pass = Box::pin(driver.uploads(store, &sender, &source.hub_cuts));
    let (interrupted, resume) = tokio::select! {
        paused = pause => paused.unwrap(),
        result = &mut pass => panic!("the upload did not pause after its first chunk: {result:?}"),
    };
    assert_eq!(object_messages(&stream, &interrupted).await, [1, 0]);
    let raw = stream
        .get_last_raw_message_by_subject(&format!("$O.cuts.C.{interrupted}"))
        .await
        .unwrap();
    assert_eq!(
        raw.payload.len(),
        (MAIN.len() - 2) * SIZE + FRAME_WIRE_LEN - FRAME_PLAIN_LEN
    );
    drop(pass);
    drop(resume);
    drop(source);

    let source = EngramState {
        store: Some(EngramStore::open(&descriptor).unwrap()),
        ..Default::default()
    };
    let store = source.store.as_ref().unwrap();
    store.recover_hub_source_uploads().unwrap();
    assert_eq!(
        source_status(store, ID).unwrap()["upload"]["detail"],
        "restart recovery"
    );
    Driver::default().tick(store, &sender).await.unwrap();
    let status = source_status(store, ID).unwrap();
    let identity = CutIdentity {
        cut_id: ID,
        author_box: AUTHOR,
        receiver_box: RECEIVER,
    };
    let objects = assert_upload(&destination, identity, &status).await;
    assert!(!objects.contains(&interrupted));
    assert_eq!(object_messages(&stream, &interrupted).await, [0, 0]);

    let lookup = json!({"cutId":crate::hex16(&ID)});
    let (receiver_dir, receiver_descriptor, receiver) = setup();
    let received = receiver.store.as_ref().unwrap();
    assert_eq!(received.session_wal_held_range(SESSION).unwrap(), None);
    let request = offer(ID, &status);
    let receiver_db = db(&receiver_descriptor);
    if in_place {
        assert_eq!(
            command(&receiver, RECEIVER, "cut.takeover", &request)["takeover"],
            "in_progress"
        );
        crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(&receiver_db, ID);
    }
    take_over(&receiver, &receiver_dir.0, &destination, &request).await;
    if in_place {
        assert_import(received, &receiver_db);
    } else {
        assert!(received
            .session_wal_page(SESSION, 1, 10)
            .unwrap()
            .is_empty());
        assert!(received.session_stream_offsets(SESSION).unwrap().is_empty());
    }
    for (stream, seqs, skip) in STREAMS {
        let all = payloads(seqs);
        let floor = skip * SIZE;
        let page = read(&receiver, ID, stream, floor, all.len());
        assert_eq!(page["floor"], floor);
        assert_eq!(page["digest"], crate::hex_bytes(&Sha256::digest(&all)));
        assert_eq!(page["bytes"], crate::hex_bytes(&all[floor..]));
    }
    command(&receiver, RECEIVER, "cut.accept", &lookup);
    if !in_place {
        let mut frames = Vec::new();
        for (stream, seqs, skip) in STREAMS {
            let size = seqs.len() * SIZE;
            assert_eq!(
                received.session_stream_offsets(SESSION).unwrap()[stream],
                size as u64
            );
            let floor = received.session_stream_read_floor(SESSION, stream).unwrap();
            assert_eq!(floor.map_or(0, |(floor, _)| floor), (skip * SIZE) as u64);
            for (i, &seq) in seqs.iter().enumerate().skip(skip) {
                frames.push((
                    u64::from(seq),
                    encode_record_frame(stream, (i * SIZE) as u64, &[seq; SIZE]).unwrap(),
                ));
            }
        }
        frames.sort_unstable_by_key(|(seq, _)| *seq);
        assert_eq!(received.session_wal_page(SESSION, 1, 10).unwrap(), frames);
    }
    assert_eq!(
        command(&source, AUTHOR, "cut.handoff", &lookup)["state"],
        "released"
    );
    assert_eq!(
        command(&receiver, RECEIVER, "cut.release", &lookup)["outcome"],
        "published"
    );
    release_and_assert_gone(received, &destination, &stream, &objects).await;
    assert_eq!(
        command(&source, AUTHOR, "cut.release", &lookup)["outcome"],
        "published"
    );
    release_and_assert_gone(store, &sender, &stream, &objects).await;

    // The receiver now seals from its own live floor through the normal path.
    let back = [0x79; 16];
    let mut request = params(back, &items);
    request["receiver"] = json!(crate::hex16(&AUTHOR));
    assert_eq!(
        command(&receiver, RECEIVER, "cut.seal", &request)["state"],
        "pending"
    );
    Driver::default()
        .tick(received, &destination)
        .await
        .unwrap();
    let status = source_status(received, back).unwrap();
    let reexport = CutIdentity {
        cut_id: back,
        author_box: RECEIVER,
        receiver_box: AUTHOR,
    };
    let objects = assert_upload(&sender, reexport, &status).await;
    call_abort(&receiver, back);
    release_and_assert_gone(received, &destination, &stream, &objects).await;
    assert_eq!(message_count(&stream).await, 0);
}
