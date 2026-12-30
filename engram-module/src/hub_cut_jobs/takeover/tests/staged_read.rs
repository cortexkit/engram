use super::*;

#[test]
fn staged_accept_reports_sqlite_full_as_unavailable() {
    let error = engram_store::EngramStoreError::Db(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
        None,
    ));
    assert_eq!(call_error(error)["error"], "unavailable");
}

#[tokio::test]
async fn staged_bound_replies_use_current_progress_even_with_a_preloaded_job() {
    let (dir, descriptor, state) = setup();
    let store = state.store.as_ref().unwrap();
    append_at(store, A, 1, 0, b"a");
    append_at(store, A, 2, 1, b"b");
    let db = db(&descriptor);
    db.execute(
        &format!(
            "DELETE FROM {} WHERE session_ref=?1 AND seq=1",
            engram_store::test_history_tables().records
        ),
        [SESSION],
    )
    .unwrap();
    store.clear_for_unenroll().unwrap();

    let hub = Hub::default();
    let params = publish_manifest(
        &hub,
        ID,
        vec![item(0, A, b"ab", &[(3, b"cd")], 3), item(1, B, b"", &[], 3)],
    )
    .await;
    publish(&hub, ID, ObjectIndex::Stream(0), b"cd").await;
    publish(&hub, ID, ObjectIndex::Stream(1), b"").await;
    command(&state, "cut.takeover", &params).unwrap();
    db.execute("DELETE FROM session_in_place_takeovers", [])
        .unwrap();
    tick(&state, store, &hub, &dir.0, |_| Ok(0)).await.unwrap();
    let pending = store.hub_takeover(ID).unwrap().unwrap();
    assert_eq!(manifest(store, &pending).unwrap()["items"][0]["floor"], 2);
    assert_eq!(
        read(store, &pending, SESSION, A, 1, 3),
        Err(json!({"error":"cut_import_pending"}))
    );

    command(&state, "cut.takeover", &params).unwrap();
    drive(&state, &hub, &dir.0).await;
    let view = manifest(store, &pending).unwrap();
    assert_eq!(view["items"][0]["floor"], 1);
    assert!(view["items"][0].get("midstate").is_none());
    assert_eq!(
        read(store, &pending, SESSION, A, 0, 0),
        Err(json!({"error":"below_floor","floor":1}))
    );
    assert_eq!(
        read(store, &pending, SESSION, A, 1, 3).unwrap()["bytes"],
        "626364"
    );
    let empty = read(store, &pending, SESSION, B, 0, 0).unwrap();
    assert_eq!(empty["floor"], 0);
    assert!(empty["midstate"].is_object());
    assert!(store.read_session_wal(SESSION, 3, 3).is_err());

    command(&state, "cut.abort", &params).unwrap();
    assert_eq!(
        read(store, &pending, SESSION, B, 0, 0),
        Err(json!({"error":"cut_takeover_closed"}))
    );
    assert_eq!(
        manifest(store, &pending),
        Err(json!({"error":"cut_not_published"}))
    );
}
