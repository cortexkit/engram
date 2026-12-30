use super::*;
use crate::test_sqlite::Sqlite;

const START: u64 = 10 * HOUR_MS as u64 + 1_000;
const READ: MeterDelta = MeterDelta {
    do_requests: 1,
    worker_requests: 1,
    r2_class_a_ops: 0,
    r2_class_b_ops: 0,
    do_sql_rows_written: 0,
    do_sql_rows_read: 0,
    egress_bytes: 0,
};

fn request(db: &Arc<Sqlite>, now: u64) -> SqlRows<Sqlite> {
    let gauge = Arc::new(InstanceGauge::new("usage".into()));
    SqlRows::new(CountingSql::new(
        Arc::clone(db),
        RequestCounters::new(gauge),
    ))
    .with_request_time(now)
    .with_product_meters(true, true)
}

fn setup(db: &Arc<Sqlite>) -> SqlRows<Sqlite> {
    let rows = request(db, START);
    rows.prepare_publish_schema().unwrap();
    rows.atomic(|| product::activate(&rows, START)).unwrap();
    rows
}

fn query(rows: &SqlRows<Sqlite>, sql: &str) -> Vec<serde_json::Value> {
    rows.counting()
        .query_typed::<serde_json::Value>(sql, &[])
        .unwrap()
        .into_iter()
        .map(|row| (*row).clone())
        .collect()
}

#[test]
fn deferred_reads_keep_counts_on_failure_and_bound_successful_batches() {
    let db = Arc::new(Sqlite::new());
    let sql = setup(&db);
    let mut buffer = DeferredReads::default();
    for _ in 0..63 {
        let rows = request(&db, START);
        buffer = flush_request(&rows, READ, START, START, buffer, true).unwrap();
        assert_eq!(
            rows.counting.counters().metered_usage().do_sql_rows_written,
            0
        );
    }
    sql.usage_exec("CREATE TRIGGER broken_meter BEFORE INSERT ON v2_usage_open BEGIN SELECT RAISE(ABORT,'meter write failed'); END", &[]).unwrap();
    let broken = request(&db, START);
    let error = flush_request(&broken, READ, START, START, buffer, true)
        .err()
        .unwrap();
    assert!(error.to_string().contains("meter write failed"));
    assert_eq!(query(&sql, "SELECT * FROM v2_usage_open").len(), 0);
    assert_eq!(buffer.requests, 63);
    sql.usage_exec("DROP TRIGGER broken_meter", &[]).unwrap();

    let rolled_back: R<()> = sql.atomic(|| {
        assert!(flush_request(&request(&db, START), READ, START, START, buffer, true)?.is_empty());
        Err(RowsError::Conflict(
            "outer storage transaction failed".into(),
        ))
    });
    assert!(rolled_back.is_err());
    assert_eq!(query(&sql, "SELECT * FROM v2_usage_open").len(), 0);
    let rows = request(&db, START);
    buffer = flush_request(&rows, READ, START, START, buffer, true).unwrap();
    assert!(buffer.is_empty());
    assert_eq!(
        query(
            &sql,
            "SELECT do_requests,worker_requests,do_sql_rows_written FROM v2_usage_open"
        ),
        [serde_json::json!({"do_requests":64,"worker_requests":64,"do_sql_rows_written":1})]
    );
    assert_eq!(
        rows.counting.counters().metered_usage().do_sql_rows_written,
        1
    );
}

#[test]
fn deferred_reads_use_the_flush_hour_and_never_reopen_a_reported_hour() {
    let db = Arc::new(Sqlite::new());
    let mut sql = setup(&db);
    let hour = metering::hour_start(START as i64);
    let next = (hour + HOUR_MS) as u64;
    record_counts(&sql, READ, START).unwrap();
    let buffer = flush_request(
        &request(&db, next - 1),
        READ,
        next - 1,
        next - 1,
        DeferredReads::default(),
        true,
    )
    .unwrap();
    sql.atomic(|| {
        flush_deferred_reads(&sql, buffer, next + 1)?;
        seal_and_fold(&mut sql.fork(), next + 1).map(|_| ())
    })
    .unwrap();
    assert_eq!(
        query(
            &sql,
            "SELECT hour,do_requests,worker_requests FROM v2_usage_open"
        ),
        [serde_json::json!({"hour":next,"do_requests":1,"worker_requests":1})]
    );
    let sealed = query(&sql, "SELECT resource,period_start,quantity FROM v2_usage_facts WHERE resource IN ('do_requests','worker_requests') ORDER BY resource");
    assert_eq!(
        sealed,
        ["do_requests", "worker_requests"].map(
            |resource| serde_json::json!({"resource":resource,"period_start":hour,"quantity":"1"})
        )
    );

    let buffer = flush_request(
        &request(&db, START),
        READ,
        START,
        START,
        DeferredReads::default(),
        true,
    )
    .unwrap();
    sql.atomic(|| flush_deferred_reads(&sql, buffer, START))
        .unwrap();
    assert_eq!(
        query(&sql, "SELECT hour,do_requests FROM v2_usage_open"),
        [serde_json::json!({"hour":next,"do_requests":2})]
    );
    seal_and_fold(&mut sql, next + 2).unwrap();
    assert_eq!(query(&sql, "SELECT resource,period_start,quantity FROM v2_usage_facts WHERE resource IN ('do_requests','worker_requests') ORDER BY resource"), sealed);
}

#[test]
fn terminal_usage_seals_later_open_hours_after_a_boundary_or_a_clock_rewind() {
    let hour = metering::hour_start(START as i64);
    let next = (hour + HOUR_MS) as u64;
    for (freeze_at, flush_at, rewind) in [(next - 2, next + 1, false), (next - 3, next - 2, true)] {
        let db = Arc::new(Sqlite::new());
        let mut sql = setup(&db);
        if rewind {
            // A previous alarm has already reported this hour. Even a flush
            // whose clock is now earlier must not reopen that hour.
            record_counts(&sql, READ, START).unwrap();
            seal_and_fold(&mut sql, next + 2).unwrap();
        }
        let pending = flush_request(
            &request(&db, freeze_at),
            READ,
            freeze_at,
            freeze_at,
            DeferredReads::default(),
            true,
        )
        .unwrap();
        assert_eq!(pending.requests, 1);
        let terminal = request(&db, freeze_at);
        let empty = flush_request(&terminal, READ, freeze_at, flush_at, pending, false).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            seal_for_purge(&mut sql, freeze_at).unwrap().hours_sealed,
            if rewind { 1 } else { 2 }
        );
        assert!(query(&sql, "SELECT hour FROM v2_usage_open").is_empty());
        let events = query(&sql, "SELECT period_start,quantity FROM v2_usage_facts WHERE resource='do_requests' ORDER BY period_start");
        assert_eq!(
            events,
            [
                serde_json::json!({"period_start":hour,"quantity":"1"}),
                serde_json::json!({"period_start":next,"quantity":if rewind { "2" } else { "1" }})
            ]
        );
        assert_eq!(seal_for_purge(&mut sql, freeze_at).unwrap().hours_sealed, 0);
        assert_eq!(sql.usage_meta().unwrap().open_floor, next as i64 + HOUR_MS);
    }
}

#[test]
fn operational_storage_backward_clock_after_eviction_has_no_gap_or_overlap() {
    let db = Arc::new(Sqlite::new());
    let rows = setup(&db);
    let hour = HOUR_MS as u64;
    let start = metering::hour_start(START as i64) as u64 + hour;
    let change = |at, multiple| {
        let mut rows = request(&db, at);
        rows.apply(&[Effect::UpdateRegisters(Registers {
            account_generation: 1,
            quota_bytes: 10 * hour,
            used_bytes: multiple * hour,
            ..Registers::default()
        })])
        .unwrap();
    };
    change(start, 1);
    change(start + hour / 4, 2);
    drop(rows);

    let mut restarted = request(&db, start + hour / 2);
    seal_and_fold(&mut restarted, start + hour / 2).unwrap();
    let before = restarted
        .counting
        .counters()
        .metered_usage()
        .do_sql_rows_written;
    seal_and_fold(&mut restarted, start + hour * 3 / 4).unwrap();
    assert_eq!(
        restarted
            .counting
            .counters()
            .metered_usage()
            .do_sql_rows_written,
        before
    );
    let saved = restarted.usage_meta().unwrap().fold;
    assert_eq!(saved.gauge_changed_at_ms as u64, start + hour / 4);
    drop(restarted);

    change(start + hour / 2, 3);
    let mut restarted = request(&db, start + hour / 2);
    let after_step = restarted.usage_meta().unwrap().fold;
    assert_eq!(after_step.gauge_changed_at_ms as u64, start + hour / 2);
    assert_eq!(
        after_step.pending_byte_ms,
        u128::from(hour) * u128::from(hour / 4 + 2 * hour / 4)
    );
    change(start + hour / 8, 4);
    let clamped = restarted.usage_meta().unwrap().fold;
    assert_eq!(clamped.gauge_changed_at_ms, after_step.gauge_changed_at_ms);
    assert_eq!(clamped.pending_byte_ms, after_step.pending_byte_ms);

    seal_and_fold(&mut restarted, start + hour).unwrap();
    let spans = [hour / 4, hour / 4, 0, hour / 2];
    assert_eq!(spans.iter().sum::<u64>(), hour);
    let quantity = spans
        .into_iter()
        .zip(1..=4)
        .map(|(duration, level)| duration * level)
        .sum::<u64>();
    assert_eq!(query(&restarted, "SELECT period_start,quantity FROM v2_usage_facts WHERE resource='r2_storage_byte_hours'"),
        [serde_json::json!({"period_start":start,"quantity":quantity.to_string()})]);
}

#[test]
fn deferred_reads_match_eager_metering_and_count_only_physical_writes() {
    let eager_db = Arc::new(Sqlite::new());
    let deferred_db = Arc::new(Sqlite::new());
    // Alternate quiet periods, mutations, idle hours, and new SQL handles
    // over the same durable state. The remaining reads at eviction are lost.
    let mut states = [setup(&eager_db), setup(&deferred_db)];
    for sql in &states {
        sql.usage_exec(
            "CREATE TABLE fixture_mutations(id INTEGER PRIMARY KEY)",
            &[],
        )
        .unwrap();
    }
    let mut pending = DeferredReads::default();
    let mut physical = [0; 2];
    let mut pending_lost = 0;
    let mut now = START;
    let mut seed = 0x31_51_32_81_u64;
    for n in 0..400 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        if seed.is_multiple_of(29) {
            pending_lost += pending.delta.do_requests;
            pending = DeferredReads::default();
            states = [request(&eager_db, now), request(&deferred_db, now)];
        }
        if seed.is_multiple_of(23) {
            now += HOUR_MS as u64 * 2;
            let alarm = request(&deferred_db, now);
            alarm
                .atomic(|| flush_deferred_reads(&alarm, pending, now))
                .unwrap();
            physical[1] += alarm
                .counting
                .counters()
                .metered_usage()
                .do_sql_rows_written;
            pending = DeferredReads::default();
            for state in &mut states {
                seal_and_fold(state, now).unwrap();
            }
        }
        now += 1_000;
        if seed.is_multiple_of(5) {
            // The old cost fold integrated the unchanged level whenever a
            // drain tried to seal usage, even before an hour was complete.
            states[0]
                .atomic(|| {
                    let mut meta = states[0].usage_meta_at(now)?;
                    let used_bytes = states[0].registers()?.used_bytes;
                    fold_into_buffer(&states[0], &mut meta, used_bytes, now)?;
                    states[0].save_usage_meta(&meta)
                })
                .unwrap();
            for state in &mut states {
                seal_and_fold(state, now).unwrap();
            }
        }
        for (index, db) in [&eager_db, &deferred_db].into_iter().enumerate() {
            let mut req = request(db, now);
            let mut delta = READ;
            if seed.is_multiple_of(7) {
                req.usage_exec("INSERT INTO fixture_mutations VALUES(?)", &[n.into()])
                    .unwrap();
                req.apply(&[Effect::UpdateRegisters(Registers {
                    account_generation: 1,
                    quota_bytes: 10_000,
                    used_bytes: seed % 10_000,
                    ..Registers::default()
                })])
                .unwrap();
                delta.r2_class_a_ops = 1;
                delta.r2_class_b_ops = 2;
                delta.egress_bytes = 12;
            }
            let optimized = index == 1;
            let rest = flush_request(
                &req,
                delta,
                now,
                now,
                if optimized {
                    pending
                } else {
                    DeferredReads::default()
                },
                optimized,
            )
            .unwrap();
            if optimized {
                pending = rest;
            }
            physical[index] += req.counting.counters().metered_usage().do_sql_rows_written;
        }
    }
    let alarm = request(&deferred_db, now);
    alarm
        .atomic(|| flush_deferred_reads(&alarm, pending, now))
        .unwrap();
    physical[1] += alarm
        .counting
        .counters()
        .metered_usage()
        .do_sql_rows_written;
    now += HOUR_MS as u64;
    for state in &mut states {
        seal_and_fold(state, now).unwrap();
    }

    let totals = |db: &SqlRows<Sqlite>| {
        query(db,
        "SELECT resource, SUM(CAST(quantity AS INTEGER)) AS n FROM v2_usage_facts WHERE resource IN ('do_requests','worker_requests','do_sql_rows_written') GROUP BY resource ORDER BY resource")
    };
    for (index, db) in states.iter().enumerate() {
        let requests = 400 - if index == 1 { pending_lost } else { 0 };
        assert_eq!(
            totals(db),
            [
                serde_json::json!({"resource":"do_requests","n":requests}),
                serde_json::json!({"resource":"do_sql_rows_written","n":physical[index]}),
                serde_json::json!({"resource":"worker_requests","n":requests}),
            ]
        );
    }
    assert!(pending_lost > 0);
    assert!(physical[1] < physical[0]);
    let by_hour = |state: &SqlRows<Sqlite>| {
        query(state,
        "SELECT resource,period_start,quantity,reason FROM v2_usage_facts WHERE resource IN ('r2_class_a_ops','r2_class_b_ops','r2_storage_byte_hours','egress_bytes') ORDER BY resource,period_start")
    };
    assert_eq!(by_hour(&states[0]), by_hour(&states[1]));
}

#[test]
fn usage_meta_is_written_once_and_nested_rollback_restores_the_staged_value() {
    let db = Arc::new(Sqlite::new());
    setup(&db);
    let rows = request(&db, START);
    rows.atomic(|| {
        observe_gauge(&rows, 120, START + 10)?;
        let rolled_back: R<()> = rows.atomic(|| {
            observe_gauge(&rows, 480, START + 15)?;
            Err(RowsError::Conflict("rolled back".into()))
        });
        assert!(rolled_back.is_err());
        assert_eq!(rows.usage_meta()?.fold.gauge_at_fold, 120);
        observe_gauge(&rows, 240, START + 20)?;
        assert_eq!(rows.usage_meta()?.fold.gauge_at_fold, 240);
        assert_eq!(
            rows.counting.counters().metered_usage().do_sql_rows_written,
            0
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(
        rows.counting.counters().metered_usage().do_sql_rows_written,
        1
    );
    let fold = rows.usage_meta().unwrap().fold;
    assert_eq!(fold.gauge_at_fold, 240);
    assert_eq!(fold.pending_byte_ms, 120 * 10);
}
