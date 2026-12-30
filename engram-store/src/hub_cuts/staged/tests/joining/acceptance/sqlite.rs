use super::*;

#[cfg(feature = "test-sql-trace")]
#[test]
fn staged_accept_work_is_independent_of_payload_size_and_record_count() {
    use rusqlite::{
        hooks::{AuthAction, AuthContext, Authorization},
        trace::{TraceEvent, TraceEventCodes},
        StatementStatus,
    };
    use std::{
        sync::{Arc, Mutex},
        time::Instant,
    };

    fn authorize(ctx: AuthContext<'_>) -> Authorization {
        match ctx.action {
            AuthAction::Read {
                table_name,
                column_name,
            } if table_name.ends_with("wal_records") && column_name == "bytes" => {
                Authorization::Deny
            }
            AuthAction::Delete { table_name }
            | AuthAction::Insert { table_name }
            | AuthAction::Update { table_name, .. }
                if table_name.ends_with("wal_records") || table_name.ends_with("record_index") =>
            {
                Authorization::Deny
            }
            _ => Authorization::Allow,
        }
    }

    let mut baseline = None;
    // Compare equal record counts at very different payload sizes, then ten
    // times as many records at the first size. Both histories have the same shape.
    for (count, record_size) in [(48, 1), (48, MIB), (480, 1)] {
        let dir = TestStore::new("staged-accept-cost");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let payload = vec![b'x'; count * record_size];
        let ends: Vec<_> = (1..=count)
            .map(|i| (i as u64, (i * record_size) as u64))
            .collect();
        for (i, bytes) in payload.chunks_exact(record_size).enumerate() {
            let start = (i * record_size) as u64;
            store
                .append_session_local_record(SESSION, STREAM, start, record_size as u64, |_| {
                    engram_core::session_index::encode_record_frame(STREAM, start, bytes)
                        .map_err(|e| e.to_string())
                })
                .unwrap();
        }
        queue(&store, CUT);
        let incoming = HubImportItem {
            seq_head: 500,
            ..item(0, STREAM, &ends, &payload)
        };
        taken(&store, CUT, &[incoming], &[&payload]);
        let samples = Arc::new(Mutex::new(Vec::new()));
        store
            .inner
            .with_conn_mut(|conn| {
                conn.flush_prepared_statement_cache();
                conn.authorizer(Some(authorize))?;
                let samples = samples.clone();
                conn.trace_v2(
                    TraceEventCodes::SQLITE_TRACE_PROFILE,
                    Some(move |event: TraceEvent<'_>| {
                        if let TraceEvent::Profile(stmt, _) = event {
                            samples.lock().unwrap().push((
                                stmt.sql().into_owned(),
                                stmt.get_status(StatementStatus::VmStep),
                            ));
                        }
                    }),
                )
            })
            .unwrap();
        let time = Instant::now();
        let result = store.accept_hub_takeover(CUT);
        let elapsed = time.elapsed();
        store
            .inner
            .with_conn_mut(|conn| {
                conn.trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)?;
                conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            })
            .unwrap();
        result.unwrap();
        let samples = Arc::try_unwrap(samples).unwrap().into_inner().unwrap();
        assert!(samples.len() > 10 && samples.iter().all(|(_, n)| *n > 0));
        eprintln!(
            "accept: {} bytes, {count} records, {} statement profiles, {elapsed:?}; no cloud clear",
            payload.len(),
            samples.len()
        );
        if let Some(expected) = &baseline {
            assert_eq!(expected, &samples);
        } else {
            baseline = Some(samples);
        }
    }
}

fn assert_failed_accept_is_retryable(store: &EngramStore) {
    let job = store.hub_takeover(CUT).unwrap().unwrap();
    assert_eq!(job.phase, HubTakeoverPhase::Taken);
    assert!(job.failure.is_none());
    assert!(!spent(store));
    assert_eq!(store.session_wal_watermark(SESSION).unwrap(), 0);
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_live_generations"))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_container_records"))
            .unwrap(),
        0
    );
}

#[test]
fn staged_accept_can_retry_after_sqlite_full() {
    let dir = TestStore::new("staged-accept-full");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue_restore(&store, CUT);
    taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    store
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "CREATE TABLE accept_growth(bytes BLOB);
         CREATE TRIGGER accept_uses_last_free_page BEFORE UPDATE OF spent ON session_archive_records
         BEGIN INSERT INTO accept_growth VALUES(zeroblob(1048576)); END;",
            )
        })
        .unwrap();
    let pages: i64 = store
        .inner
        .with_conn(|conn| conn.pragma_query_value(None, "page_count", |r| r.get(0)))
        .unwrap();
    store
        .inner
        .with_conn(|conn| conn.pragma_update(None, "max_page_count", pages))
        .unwrap();
    let error = store.accept_hub_takeover(CUT).unwrap_err();
    assert!(
        match &error {
            EngramStoreError::Store(StoreError::StorageFull(_)) => true,
            EngramStoreError::Db(error) =>
                error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull),
            _ => false,
        },
        "{error}"
    );
    assert_failed_accept_is_retryable(&store);
    store
        .inner
        .with_conn(|conn| conn.pragma_update(None, "max_page_count", pages + 1024))
        .unwrap();
    store.accept_hub_takeover(CUT).unwrap();
    assert!(spent(&store));
}

#[test]
fn staged_accept_can_retry_after_commit_refusal() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let dir = TestStore::new("staged-accept-commit-refused");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue_restore(&store, CUT);
    taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    let commits = Arc::new(AtomicUsize::new(0));
    store
        .inner
        .with_conn_mut(|conn| {
            let commits = commits.clone();
            conn.commit_hook(Some(move || commits.fetch_add(1, Ordering::SeqCst) == 0))
        })
        .unwrap();
    assert!(store.accept_hub_takeover(CUT).is_err());
    assert_eq!(commits.load(Ordering::SeqCst), 1);
    assert_failed_accept_is_retryable(&store);
    store.accept_hub_takeover(CUT).unwrap();
    assert_eq!(commits.load(Ordering::SeqCst), 2);
    assert!(spent(&store));
}
