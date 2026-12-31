use super::*;

const MIB: usize = 1024 * 1024;

#[tokio::test]
async fn staged_disk_shortfall_and_full_chunk_leave_live_history_untouched() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(
        &hub,
        ID,
        vec![item(0, A, b"floor", &[(3, b"first"), (4, b"second")], 9)],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"firstsecond").await;
    command(&state, "cut.takeover", &params).unwrap();

    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        unreachable!()
    };
    let path = Path::new(path);
    // Never the file: only its folder answers on Windows, and on Linux only the
    // folder knows of a limit that is set for it.
    let folder = path.parent().unwrap();
    tick(&state, store, &hub, &dir.0, |measured: &Path| {
        assert_eq!(
            measured.canonicalize().unwrap(),
            folder.canonicalize().unwrap()
        );
        // Check the real API accepts the resolved directory, including Windows
        // verbatim paths, before simulating a shortfall.
        fs4::available_space(measured)?;
        Ok(DISK_MARGIN)
    })
    .await
    .unwrap();
    assert_eq!(
        cut_status(&state, &params),
        failure(true, None, "receiver_disk_full")
    );
    assert_eq!(count(&db, "session_hub_takeover_jobs"), 0);
    assert_eq!(count(&db, "session_staged_takeover_jobs"), 1);

    // Exhaust a real SQLite AUTOINCREMENT so the second row aborts the chunk.
    db.execute_batch(
        "CREATE TABLE exhausted_ids (id INTEGER PRIMARY KEY AUTOINCREMENT);
        INSERT INTO exhausted_ids VALUES (9223372036854775807);
        CREATE TRIGGER reject_staged_record BEFORE INSERT ON session_generation_record_index
        WHEN NEW.seq=4 BEGIN INSERT INTO exhausted_ids VALUES (NULL); END;",
    )
    .unwrap();
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(
        cut_status(&state, &params),
        failure(true, Some(0), "receiver_disk_full")
    );
    assert_eq!(count(&db, "session_generation_wal_records"), 0);
    assert_eq!(count(&db, "session_generation_record_index"), 0);
    assert_eq!(count(&db, engram_store::test_history_tables().records), 0);

    db.execute("DROP TRIGGER reject_staged_record", []).unwrap();
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
    assert_eq!(count(&db, "session_generation_wal_records"), 2);
    assert_eq!(count(&db, engram_store::test_history_tables().records), 0);
}

#[tokio::test]
async fn sqlite_full_during_import_surfaces_disk_full_and_rolls_back() {
    let (dir, descriptor, state) = setup();
    let db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(
        &hub,
        ID,
        vec![item(0, A, b"floor", &[(3, b"first"), (4, b"second")], 9)],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"firstsecond").await;
    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db, ID);

    // An AUTOINCREMENT table with the largest ROWID cannot allocate another
    // one. SQLite returns SQLITE_FULL when the trigger attempts the insert.
    db.execute_batch(&format!(
        "CREATE TABLE exhausted_ids (id INTEGER PRIMARY KEY AUTOINCREMENT);
         INSERT INTO exhausted_ids VALUES (9223372036854775807);
         CREATE TRIGGER reject_second_record BEFORE INSERT ON {index}
         WHEN NEW.seq=4 BEGIN INSERT INTO exhausted_ids VALUES (NULL); END;",
        index = engram_store::test_history_tables().index
    ))
    .unwrap();
    drive(&state, &hub, &dir.0).await;

    assert_eq!(
        cut_status(&state, &params),
        failure(true, Some(0), "receiver_disk_full")
    );
    assert_eq!(count(&db, engram_store::test_history_tables().records), 0);
    assert_eq!(count(&db, engram_store::test_history_tables().index), 0);
    assert_eq!(count(&db, "session_hub_object_receipts"), 1);
    assert!(!dir.0.join(crate::hex16(&ID)).exists());

    db.execute("DROP TRIGGER reject_second_record", []).unwrap();
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
    assert_eq!(count(&db, "session_hub_object_receipts"), 2);
}

#[tokio::test]
async fn sqlite_full_at_import_commit_reports_receiver_disk_full() {
    let (dir, descriptor, state) = setup();
    let mut db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, b"record")], 1)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"record").await;
    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db, ID);

    // Contentless FTS5 with no column sizes buffers the index write until
    // COMMIT. Writing the index then hits an exhausted AUTOINCREMENT table.
    db.execute_batch(&format!(
        "CREATE VIRTUAL TABLE import_terms USING fts5(body, content='', columnsize=0);
         CREATE TABLE exhausted_ids (id INTEGER PRIMARY KEY AUTOINCREMENT);
         INSERT INTO exhausted_ids VALUES (9223372036854775807);
         CREATE TRIGGER reject_index_flush BEFORE INSERT ON import_terms_data
         BEGIN INSERT INTO exhausted_ids VALUES (NULL); END;
         CREATE TRIGGER index_import AFTER INSERT ON {index}
         BEGIN INSERT INTO import_terms (rowid, body) VALUES (NEW.seq, 'record'); END;",
        index = engram_store::test_history_tables().index
    ))
    .unwrap();

    let probe = db.transaction().unwrap();
    probe
        .execute(
            "INSERT INTO import_terms (rowid, body) VALUES (1, 'record')",
            [],
        )
        .expect("the insert itself must succeed");
    assert_eq!(
        probe.commit().unwrap_err().sqlite_error_code(),
        Some(rusqlite::ErrorCode::DiskFull),
    );

    drive(&state, &hub, &dir.0).await;

    assert_eq!(
        cut_status(&state, &params),
        failure(true, Some(0), "receiver_disk_full")
    );
    assert_eq!(count(&db, engram_store::test_history_tables().records), 0);
    assert_eq!(count(&db, engram_store::test_history_tables().index), 0);
    assert_eq!(count(&db, "session_hub_object_receipts"), 1);

    db.execute("DROP TRIGGER reject_index_flush", []).unwrap();
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
}

#[tokio::test]
async fn free_space_covers_the_spool_and_database_growth() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let hub = Hub::default();
    let bytes = b"payload";
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, bytes)], 1)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), bytes).await;
    let wire_size = bytes.len() + (FRAME_WIRE_LEN - FRAME_PLAIN_LEN);
    let required = (16 * MIB + wire_size * 2) as u64;

    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db(&descriptor), ID);
    tick(&state, store, &hub, &dir.0, |_: &Path| Ok(required - 1))
        .await
        .unwrap();
    assert_eq!(
        cut_status(&state, &params),
        failure(true, Some(0), "receiver_disk_full")
    );

    command(&state, "cut.takeover", &params).unwrap();
    tick(&state, store, &hub, &dir.0, |_: &Path| Ok(required))
        .await
        .unwrap();
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
}

#[tokio::test(start_paused = true)]
async fn deferred_stream_retries_back_off_independently_and_cap() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(
        &hub,
        ID,
        vec![
            item(0, A, b"", &[(1, b"a")], 2),
            item(1, B, b"", &[(2, b"b")], 2),
        ],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"a").await;
    publish(&hub, ID, ObjectIndex::Stream(1), b"b").await;
    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db, ID);

    db.execute_batch(&format!(
        "CREATE TRIGGER blocked_stream BEFORE INSERT ON {index}
         WHEN NEW.seq=1 BEGIN SELECT RAISE(ABORT, 'write failure'); END;",
        index = engram_store::test_history_tables().index
    ))
    .unwrap();
    let attempts = AtomicUsize::new(0);
    let pass = || {
        tick(&state, store, &hub, &dir.0, |_: &Path| {
            attempts.fetch_add(1, Ordering::Relaxed);
            Ok(u64::MAX)
        })
    };

    pass().await.unwrap();
    assert_eq!(
        store.hub_takeover(ID).unwrap().unwrap().imported,
        [false, true]
    );
    assert_eq!(attempts.load(Ordering::Relaxed), 2);

    let epsilon = Duration::from_millis(1);
    for (retry, seconds) in [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]
        .into_iter()
        .enumerate()
    {
        tokio::time::advance(Duration::from_secs(seconds) - epsilon).await;
        pass().await.unwrap();
        assert_eq!(attempts.load(Ordering::Relaxed), retry + 2, "early retry");
        tokio::time::advance(epsilon).await;
        pass().await.unwrap();
        assert_eq!(attempts.load(Ordering::Relaxed), retry + 3, "retry due");
    }
    db.execute("DROP TRIGGER blocked_stream", []).unwrap();
    tokio::time::advance(Duration::from_secs(300)).await;
    pass().await.unwrap();
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
}

#[tokio::test(start_paused = true)]
async fn deferred_stream_retry_resets_on_new_chunk_but_not_its_replay() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let db = db(&descriptor);
    let hub = Hub::default();
    let record = vec![b'a'; 256 * 1024];
    let mut records: Vec<_> = (1..=64).map(|seq| (seq, record.as_slice())).collect();
    records.push((65, b"last"));
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &records, 65)]).await;
    let mut bytes = vec![b'a'; 16 * MIB];
    bytes.extend(b"last");
    publish(&hub, ID, ObjectIndex::Stream(0), &bytes).await;
    command(&state, "cut.takeover", &params).unwrap();
    seed_in_place_job(&db, ID);

    let attempts = AtomicUsize::new(0);
    let pass = |can_spool| {
        tick(&state, store, &hub, &dir.0, move |_: &Path| {
            if can_spool {
                Ok(u64::MAX)
            } else {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        })
    };
    pass(false).await.unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    pass(false).await.unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;

    db.execute_batch(&format!(
        "CREATE TRIGGER blocked_chunk BEFORE INSERT ON {index}
         WHEN NEW.seq=65 BEGIN SELECT RAISE(ABORT, 'write failure'); END;",
        index = engram_store::test_history_tables().index
    ))
    .unwrap();
    pass(true).await.unwrap();
    assert_eq!(count(&db, engram_store::test_history_tables().index), 64);
    assert_eq!(store.hub_takeover(ID).unwrap().unwrap().imported, [false]);

    let retry = || {
        tick(&state, store, &hub, &dir.0, |_: &Path| {
            attempts.fetch_add(1, Ordering::Relaxed);
            Ok(u64::MAX)
        })
    };
    retry().await.unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), 0);
    tokio::time::advance(Duration::from_secs(1)).await;
    retry().await.unwrap();
    assert_eq!(
        attempts.load(Ordering::Relaxed),
        1,
        "new chunk reset the delay"
    );

    db.execute("DROP TRIGGER blocked_chunk", []).unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    retry().await.unwrap();
    assert_eq!(
        attempts.load(Ordering::Relaxed),
        1,
        "replayed chunk did not reset the delay"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    retry().await.unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
}
