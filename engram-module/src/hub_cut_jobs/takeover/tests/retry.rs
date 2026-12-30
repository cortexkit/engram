use super::*;

#[tokio::test]
async fn s14_disk_full_retries_the_same_cut_without_lifting_fences() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, b"authentic")], 10)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"authentic").await;
    assert_eq!(command(&state, "cut.takeover", &params).unwrap(), started());
    seed_in_place_job(&db(&descriptor), ID);
    for attempt in 0..2 {
        if attempt > 0 {
            assert_eq!(
                command(&state, "cut.takeover", &params).unwrap()["code"],
                "receiver_disk_full"
            );
        }
        tick(&state, store, &hub, &dir.0, |_: &Path| Ok(0))
            .await
            .unwrap();
        assert_eq!(
            cut_status(&state, &params),
            failure(true, Some(0), "receiver_disk_full")
        );
        assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, false)));
        assert_eq!(
            read_session(&state, ID, A, 0).unwrap_err()["error"],
            "cut_import_pending"
        );
        assert_eq!(
            command(&state, "cut.accept", &params).unwrap_err()["error"],
            "cut_takeover_incomplete"
        );
    }
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
    assert_eq!(
        read_session(&state, ID, A, 0).unwrap()["bytes"],
        crate::hex_bytes(b"authentic")
    );
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, false)));
}

#[tokio::test]
async fn s14_deferred_manifest_install_reuses_key_and_manifest() {
    let (dir, descriptor, state) = setup();
    let db = db(&descriptor);
    let hub = Hub::default();
    let params = publish_manifest(&hub, ID, vec![item(0, A, b"", &[(1, b"a")], 1)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"a").await;
    command(&state, "cut.takeover", &params).unwrap();
    let plan = json!({"Plan":{"kind":"compaction","covered_through":0,"last_seq":0,"retention_floor":1,"lease_term":1,"account_generation":1,"token_seq":1,"token_header_hash":vec![0;32],"signed_token_header":[],"objects":[],"memberships":[]}});
    db.execute(
        "INSERT INTO writer_fold_state(session_ref,pending_fold) VALUES(?1,?2)",
        rusqlite::params![SESSION, serde_json::to_vec(&plan).unwrap()],
    )
    .unwrap();
    drive(&state, &hub, &dir.0).await;
    let calls = hub.objects.calls();
    for _ in 0..2 {
        drive(&state, &hub, &dir.0).await;
        assert_eq!(cut_status(&state, &params), initial_status());
    }
    assert_eq!(hub.opens.load(Ordering::Relaxed), 1);
    assert_eq!(hub.objects.calls(), calls);
    db.execute("DELETE FROM writer_fold_state", []).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(hub.opens.load(Ordering::Relaxed), 1);
    assert_eq!(&hub.objects.calls()[calls.len()..], &[Operation::Get]);
    assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
}

#[tokio::test]
async fn s14_mismatched_floor_checkpoint_refuses_matching_suffix() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    let hub = Hub::default();
    append_at(store, A, 1, 0, b"other!");
    append_at(store, A, 2, 6, b"suffix");
    // A WAL record without an index entry still carries local bytes. Since
    // the suffix matches, only checking the floor checkpoint can catch this.
    db(&descriptor)
        .execute(
            &format!(
                "DELETE FROM {index} WHERE seq=2",
                index = engram_store::test_history_tables().index
            ),
            [],
        )
        .unwrap();
    let params =
        publish_manifest(&hub, ID, vec![item(0, A, b"source", &[(2, b"suffix")], 2)]).await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"suffix").await;
    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    assert_eq!(
        cut_status(&state, &params),
        failure(true, Some(0), "cut_import_conflict")
    );
    assert_eq!(
        read_session(&state, ID, A, 6).unwrap_err()["error"],
        "cut_takeover_closed"
    );
    assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((ID, false)));
}

#[tokio::test]
async fn s14_entirely_obsolete_prefix_can_reuse_incoming_sequence_without_rewinding_head() {
    for unindexed in [false, true] {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let hub = Hub::default();
        append_at(store, A, 2, 0, b"other!");
        append_at(store, A, 20, 6, b"old");
        if unindexed {
            db(&descriptor)
                .execute(
                    &format!(
                        "DELETE FROM {index} WHERE stream=?1",
                        index = engram_store::test_history_tables().index
                    ),
                    [A],
                )
                .unwrap();
        }
        let params =
            publish_manifest(&hub, ID, vec![item(0, A, b"newprefix", &[(2, b"tail")], 2)]).await;
        publish(&hub, ID, ObjectIndex::Stream(0), b"tail").await;
        command(&state, "cut.takeover", &params).unwrap();
        seed_in_place_job(&db(&descriptor), ID);
        drive(&state, &hub, &dir.0).await;
        assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
        assert_eq!(
            read_session(&state, ID, A, 0).unwrap_err()["error"],
            "below_floor"
        );
        assert_eq!(
            read_session(&state, ID, A, 9).unwrap()["bytes"],
            crate::hex_bytes(b"tail")
        );
        let rows = store.session_wal_page(SESSION, 1, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, 2);
        assert_eq!(store.session_wal_watermark(SESSION).unwrap(), 20);
    }
}

#[tokio::test]
async fn staged_gap_can_reuse_a_held_sequence_without_rewinding_head() {
    for unindexed in [false, true] {
        let (dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let hub = Hub::default();
        append_at(store, A, 2, 0, b"other!");
        append_at(store, A, 20, 6, b"old");
        let db = db(&descriptor);
        if unindexed {
            db.execute(
                &format!(
                    "DELETE FROM {} WHERE stream=?1",
                    engram_store::test_history_tables().index
                ),
                [A],
            )
            .unwrap();
        }
        let before = store.session_wal_page(SESSION, 1, 21).unwrap();
        let params = publish_manifest(
            &hub,
            ID,
            vec![item(0, A, b"new prefix", &[(2, b"tail")], 2)],
        )
        .await;
        publish(&hub, ID, ObjectIndex::Stream(0), b"tail").await;
        command(&state, "cut.takeover", &params).unwrap();
        drive(&state, &hub, &dir.0).await;
        assert_eq!(cut_status(&state, &params)["takeover"]["state"], "taken");
        assert_eq!(store.session_wal_page(SESSION, 1, 21).unwrap(), before);
        assert_eq!(
            read_session(&state, ID, A, 10).unwrap()["bytes"],
            crate::hex_bytes(b"tail")
        );
        command(&state, "cut.accept", &params).unwrap();
        let live = store.session_wal_page(SESSION, 1, 21).unwrap();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].0, 2);
        assert_eq!(
            crate::session::records::decode(&live[0].1).unwrap()[0].bytes,
            b"tail"
        );
        assert_eq!(store.session_wal_watermark(SESSION).unwrap(), 20);
        assert_eq!(db.query_row("SELECT live_floor,arrived_end,missing_end FROM session_active_held_ranges WHERE session_ref=?1 AND stream=?2",
            rusqlite::params![SESSION, A], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))).unwrap(), (0, 9, 10));
    }
}
