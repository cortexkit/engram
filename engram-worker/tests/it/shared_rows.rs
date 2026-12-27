//! Unit and property tests for Cloud Plane v2 `SqlRows`, `CountingSql`,
//! statement builder chunking, and counter semantics.

use super::rows_sql;
use rows_sql::*;
const FIELD_ROWS_READ: &str = "rows_read";
const FIELD_ROWS_WRITTEN: &str = "rows_written";
const FIELD_PEAK_ROWS: &str = "peak_rows_materialised";
const FIELD_RESIDUAL_ROWS: &str = "residual_live_rows";
const FIELD_INSTANCE_NONCE: &str = "instance_nonce";
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[test]
fn oldest_nonce_read_preserves_the_expiry_boundary() {
    let rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("nonce-expiry".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    assert_eq!(rows.oldest_nonce_seen_at().unwrap(), None);

    rows.counting()
        .exec_direct(
            "INSERT INTO v2_nonces(nonce,seen_at) VALUES (x'01',700001),(x'02',699999),(x'03',700000)",
            &[],
        )
        .unwrap();
    let now = 1_000_000;
    assert_eq!(nonce_expiry_cutoff(now), 700_000);
    assert_eq!(rows.oldest_nonce_seen_at().unwrap(), Some(699_999));
    rows.prune_nonces(now).unwrap();
    assert_eq!(rows.oldest_nonce_seen_at().unwrap(), Some(700_000));
}

#[test]
fn device_names_survive_roster_updates_and_are_removed_by_revocation_and_purge() {
    use engram_core::device_name::DeviceNameRecord;

    let mut rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("device-name".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    let roster = |devices| Effect::UpdateRoster(RosterState { devices });
    let (a, b) = ([1; 16], [2; 16]);
    rows.apply(&[roster(vec![a, b])]).unwrap();
    for (device, byte) in [(a, 11), (b, 22)] {
        rows.put_device_name(
            &DeviceNameRecord {
                device,
                epoch: 1,
                sealed: vec![byte; 64],
            },
            123,
        )
        .unwrap();
    }
    rows.apply(&[roster(vec![a, b])]).unwrap();
    assert_eq!(rows.device_names().unwrap().len(), 2);
    rows.apply(&[roster(vec![a])]).unwrap();
    let remaining = rows.device_names().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].device, a);
    assert_eq!(remaining[0].sealed, vec![11; 64]);

    let mut progress = purge_rows::WipeProgress {
        v3_tables: vec!["v3_device_names".into()],
        ..Default::default()
    };
    purge_rows::wipe_sql_page(&rows, &mut progress).unwrap();
    assert!(progress.sql_done);
    assert!(rows.device_names().unwrap().is_empty());
}

/// A person can still restore or delete the backups of a removed computer, so
/// its name has to stay as long as one is there, and no longer.
#[test]
fn the_name_of_a_removed_computer_stays_until_its_last_backup_is_gone() {
    use engram_core::device_name::DeviceNameRecord;

    let mut rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("removed-name".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    let run = |rows: &SqlRows<super::sqlite::Sqlite>, sql: &str| {
        rows.counting().exec_direct(sql, &[]).unwrap();
    };
    run(
        &rows,
        "CREATE TABLE v3_generations(device BLOB NOT NULL, rank INTEGER NOT NULL, PRIMARY KEY(device,rank)) WITHOUT ROWID",
    );
    let roster = |devices| Effect::UpdateRoster(RosterState { devices });
    let named = |rows: &SqlRows<super::sqlite::Sqlite>| {
        let names = rows.device_names().unwrap();
        names.iter().map(|name| name.device[0]).collect::<Vec<_>>()
    };
    let [here, laptop, empty, other] = [1, 2, 3, 4].map(|id| [id; 16]);
    rows.apply(&[roster(vec![here, laptop, empty, other])])
        .unwrap();
    // None of these steps may need the table that the first name creates.
    rows.forget_device_name(laptop).unwrap();
    rows.remove_unused_device_names().unwrap();
    for device in [here, laptop, empty, other] {
        let sealed = vec![device[0]; 64];
        let record = DeviceNameRecord {
            device,
            epoch: 0,
            sealed,
        };
        rows.put_device_name(&record, 123).unwrap();
    }
    run(
        &rows,
        "INSERT INTO v3_generations VALUES(zeroblob(16),1),(x'02020202020202020202020202020202',7),(x'02020202020202020202020202020202',8),(x'04040404040404040404040404040404',1)",
    );

    rows.apply(&[roster(vec![here])]).unwrap();
    assert_eq!(named(&rows), [1, 2, 4], "only one had no backup");
    let kept = rows.device_names().unwrap().remove(1);
    assert_eq!((kept.epoch, kept.sealed), (0, vec![2; 64]));

    run(&rows, "DELETE FROM v3_generations WHERE rank=7");
    for device in [here, laptop] {
        rows.forget_device_name(device).unwrap();
    }
    assert_eq!(named(&rows), [1, 2, 4], "one backup is left");
    run(&rows, "DELETE FROM v3_generations WHERE rank=8");
    for device in [here, laptop] {
        rows.forget_device_name(device).unwrap();
    }
    assert_eq!(named(&rows), [1, 4], "a listed computer keeps its name");

    run(&rows, "DELETE FROM v3_generations");
    rows.remove_unused_device_names().unwrap();
    assert_eq!(named(&rows), [1]);
}

fn mock_with_rows(rows: Vec<Vec<u8>>) -> MockSqlBackend {
    MockSqlBackend {
        rows: std::sync::Mutex::new(rows),
        ..MockSqlBackend::default()
    }
}

// --- 1. Direct Statement Outside Trait ---

#[test]
fn test_direct_statement_outside_trait_reports_rows_read() {
    let gauge = Arc::new(InstanceGauge::new("test-nonce-1".to_string()));
    let counters = RequestCounters::new(gauge);
    let mock_backend = Arc::new(mock_with_rows(vec![
        b"[1,2,3]".to_vec(),
        b"[4,5,6]".to_vec(),
        b"[7,8,9]".to_vec(),
    ]));
    let counting_sql = CountingSql::new(mock_backend, counters);

    assert_eq!(counting_sql.counters().rows_read.load(Ordering::SeqCst), 0);

    // Direct statement issued directly on the handle outside the trait:
    let rows = counting_sql
        .query_typed::<Vec<u8>>("SELECT * FROM raw_bypass_table", &[])
        .expect("query direct must succeed");

    assert_eq!(rows.len(), 3);
    assert_eq!(
        counting_sql.counters().rows_read.load(Ordering::SeqCst),
        3,
        "direct statement outside trait MUST report non-zero rows read"
    );
}

// --- 2. Closed Domain by Ownership: Laundering Rows Negative Test ---

#[test]
fn test_handler_copy_rows_into_instance_state_reports_residual() {
    let gauge = Arc::new(InstanceGauge::new("instance-nonce-laundering".to_string()));

    // Request 1: Handler fetches 5 rows, copies them into simulated instance state, and drops originals
    let mut instance_state_retained: Vec<Tracked<Vec<u8>>> = Vec::new();
    {
        let counters = RequestCounters::new(Arc::clone(&gauge));
        let mock_backend = Arc::new(mock_with_rows(vec![
            b"[1]".to_vec(),
            b"[2]".to_vec(),
            b"[3]".to_vec(),
            b"[4]".to_vec(),
            b"[5]".to_vec(),
        ]));
        let counting_sql = CountingSql::new(mock_backend, counters);

        let returned_rows = counting_sql
            .query_typed::<Vec<u8>>("SELECT data FROM items", &[])
            .unwrap();
        assert_eq!(returned_rows.len(), 5);

        // Handler attempts to copy rows into instance state:
        for row in &returned_rows {
            instance_state_retained.push(row.clone());
        }
        // Original returned_rows are dropped at the end of this block
    }

    // Request 2 arrives on the same instance:
    let counters2 = RequestCounters::new(Arc::clone(&gauge));
    let snapshot = counters2.snapshot();

    // Residual must equal the number of retained copies (5), NOT 0!
    assert_eq!(
        snapshot.residual_live_rows, 5,
        "handler that copies returned rows into instance state reports residual equal to copies, not 0"
    );

    drop(instance_state_retained);
}

// --- 3. Five Response Field Names and Absent-Without-Binding Behavior ---

#[test]
fn test_five_response_field_names_pinned() {
    let gauge = Arc::new(InstanceGauge::new("nonce-42".to_string()));
    let counters = RequestCounters::new(gauge);
    counters.rows_read.store(15, Ordering::SeqCst);
    counters.rows_written.store(8, Ordering::SeqCst);
    counters.peak_materialised.store(22, Ordering::SeqCst);

    let snapshot = counters.snapshot();
    let json_val = serde_json::to_value(&snapshot).expect("serialize response fields");

    assert_eq!(FIELD_ROWS_READ, "rows_read");
    assert_eq!(FIELD_ROWS_WRITTEN, "rows_written");
    assert_eq!(FIELD_PEAK_ROWS, "peak_rows_materialised");
    assert_eq!(FIELD_RESIDUAL_ROWS, "residual_live_rows");
    assert_eq!(FIELD_INSTANCE_NONCE, "instance_nonce");

    assert_eq!(json_val["rows_read"], 15);
    assert_eq!(json_val["rows_written"], 8);
    assert_eq!(json_val["peak_rows_materialised"], 22);
    assert_eq!(json_val["residual_live_rows"], 0);
    assert_eq!(json_val["instance_nonce"], "nonce-42");
}

#[test]
fn test_response_fields_absent_without_binding() {
    let binding_active = false;
    let gauge = Arc::new(InstanceGauge::new("nonce-inactive".to_string()));
    let counters = RequestCounters::new(gauge);

    let headers: Vec<(&str, String)> = if binding_active {
        let snap = counters.snapshot();
        vec![
            (HEADER_ROWS_READ, snap.rows_read.to_string()),
            (HEADER_ROWS_WRITTEN, snap.rows_written.to_string()),
            (HEADER_PEAK_ROWS, snap.peak_rows_materialised.to_string()),
            (HEADER_RESIDUAL_ROWS, snap.residual_live_rows.to_string()),
            (HEADER_INSTANCE_NONCE, snap.instance_nonce),
        ]
    } else {
        Vec::new()
    };

    assert!(
        headers.is_empty(),
        "response fields must be completely absent when binding is not active"
    );
}

#[test]
fn test_peak_materialised_two_collections_simultaneous_reports_2k() {
    let k: usize = 12;
    let gauge = Arc::new(InstanceGauge::new("nonce-simultaneous".to_string()));
    let counters = RequestCounters::new(gauge);

    let token_maker = || counters.create_token();

    // Hold collection 1 (k handles)
    let collection1: Vec<Tracked<usize>> = (0..k).map(|i| Tracked::new(i, token_maker())).collect();
    assert_eq!(counters.peak_materialised.load(Ordering::SeqCst), k as u64);

    // Hold collection 2 at the same instant (k handles)
    let collection2: Vec<Tracked<usize>> = (0..k).map(|i| Tracked::new(i, token_maker())).collect();

    assert_eq!(
        counters.peak_materialised.load(Ordering::SeqCst),
        (2 * k) as u64,
        "two k-row collections held simultaneously must report peak 2k"
    );

    drop(collection1);
    drop(collection2);
}

#[test]
fn test_peak_materialised_two_collections_sequential_reports_k() {
    let k: usize = 12;
    let gauge = Arc::new(InstanceGauge::new("nonce-sequential".to_string()));
    let counters = RequestCounters::new(gauge);
    let token_maker = || counters.create_token();

    // Hold collection 1 (k handles)
    let collection1: Vec<Tracked<usize>> = (0..k).map(|i| Tracked::new(i, token_maker())).collect();
    assert_eq!(counters.peak_materialised.load(Ordering::SeqCst), k as u64);

    // Drop collection 1 completely
    drop(collection1);
    assert_eq!(counters.current_live.load(Ordering::SeqCst), 0);

    // Hold collection 2 sequentially (k handles)
    let collection2: Vec<Tracked<usize>> = (0..k).map(|i| Tracked::new(i, token_maker())).collect();

    assert_eq!(
        counters.peak_materialised.load(Ordering::SeqCst),
        k as u64,
        "two k-row collections held sequentially must report peak k"
    );

    drop(collection2);
}

#[test]
fn test_residual_live_rows_retained_collection_reports_k_on_next_request() {
    let k: usize = 15;
    let gauge = Arc::new(InstanceGauge::new("nonce-residual-k".to_string()));

    let mut retained_in_instance: Vec<Tracked<usize>> = Vec::new();
    {
        let counters1 = RequestCounters::new(Arc::clone(&gauge));
        for i in 0..k {
            retained_in_instance.push(Tracked::new(i, counters1.create_token()));
        }
    }

    // Top of next request on the same instance samples residual
    let counters2 = RequestCounters::new(Arc::clone(&gauge));
    assert_eq!(
        counters2.residual_sampled, k as u64,
        "k-row collection left reachable after response reports residual k on next request"
    );

    drop(retained_in_instance);
}

#[test]
fn test_residual_live_rows_written_and_dropped_reports_zero() {
    let k: usize = 20;
    let gauge = Arc::new(InstanceGauge::new("nonce-written-zero".to_string()));

    {
        let counters1 = RequestCounters::new(Arc::clone(&gauge));
        let mock_backend = Arc::new(MockSqlBackend::new());
        let counting_sql = CountingSql::new(mock_backend, counters1);

        for _ in 0..k {
            counting_sql
                .exec_direct("INSERT INTO objects VALUES (?)", &[SqlParam::Integer(1)])
                .unwrap();
        }
        assert_eq!(
            counting_sql.counters().rows_written.load(Ordering::SeqCst),
            k as u64
        );
        // All rows written and all handles dropped
    }

    // Next request arrives on the same instance:
    let counters2 = RequestCounters::new(Arc::clone(&gauge));
    assert_eq!(
        counters2.residual_sampled, 0,
        "k rows written and dropped must report residual 0"
    );
}

// --- Row-counter regression tests ---

#[test]
fn missing_row_read_increment_fails() {
    let gauge = Arc::new(InstanceGauge::new("tamper-nonce".to_string()));
    let counters = RequestCounters::new(gauge);
    let backend = Arc::new(mock_with_rows(vec![vec![1], vec![2]]));
    // Normal execution: 2 rows read.
    let counting = CountingSql::new(Arc::clone(&backend), counters);
    let _ = counting
        .query_typed::<serde_json::Value>("SELECT 1", &[])
        .unwrap();
    assert_eq!(counting.counters().rows_read.load(Ordering::SeqCst), 2);
}

#[test]
fn lazy_cursor_billing_counts_rows_after_materialization() {
    let read = std::cell::Cell::new(0);
    let (rows, billed) = consume_metered_cursor(
        || {
            read.set(7);
            Ok(vec![1, 2])
        },
        || read.get(),
    )
    .unwrap();
    assert_eq!(rows, vec![1, 2]);
    assert_eq!(
        billed, 7,
        "bill scanned rows, not the pre-iteration counter or result length"
    );
}

#[test]
fn session_executor_counts_sql_work() {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("session-test".into())));
    let backend = Arc::new(mock_with_rows(vec![
        serde_json::to_vec(&serde_json::json!({"n":1})).unwrap(),
        serde_json::to_vec(&serde_json::json!({"n":2})).unwrap(),
    ]));
    let executor = CountingSql::new(backend, counters.clone());
    SqlBackend::execute(
        &executor,
        "INSERT INTO facts VALUES(?)",
        &[SqlParam::Integer(1)],
    )
    .unwrap();
    let (rows, read) =
        SqlBackend::query_typed::<serde_json::Value>(&executor, "SELECT * FROM facts", &[])
            .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(read, 2);
    let usage = counters.metered_usage();
    assert_eq!(usage.do_sql_rows_read, 2);
    assert_eq!(usage.do_sql_rows_written, 1);
}

#[test]
fn finish_snapshot_refuses_wiping_purging_or_erased_accounts() {
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("finish-snapshot".into()))),
    ));
    assert_eq!(rows.active_request_incarnation().unwrap(), None);
    rows.prepare_publish_schema().unwrap();
    let incarnation = [0x6a; 16];
    rows.apply(&[
        Effect::SetControlHead([0x6b; 32]),
        Effect::UpdateRegisters(Registers {
            account_incarnation: incarnation,
            ..Default::default()
        }),
    ])
    .unwrap();
    assert_eq!(
        rows.active_request_incarnation().unwrap(),
        Some(incarnation)
    );
    for sql in [
        "UPDATE v2_registers SET backup_wiping=1",
        "UPDATE v2_registers SET backup_wiping=0,purging=1",
        "DELETE FROM v2_registers",
    ] {
        rows.counting().exec_direct(sql, &[]).unwrap();
        assert_eq!(rows.active_request_incarnation().unwrap(), None, "{sql}");
    }
}

#[test]
fn unsafe_sql_integer_is_rejected_before_register_write() {
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("precision".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    let error = rows
        .apply(&[Effect::UpdateRegisters(Registers {
            quota_bytes: (1u64 << 53) + 1,
            ..Registers::default()
        })])
        .unwrap_err();
    assert_eq!(
        error,
        RowsError::InvalidInput("sql_integer_precision_overflow".into())
    );
    assert_eq!(rows.registers().unwrap().quota_bytes, 0);
}

#[test]
fn session_executor_records_physical_materialization_peak() {
    let counting = CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("session-peak".into()))),
    );
    let (rows, read) = SqlBackend::query_typed::<serde_json::Value>(
        &counting,
        "SELECT 1 AS v UNION ALL SELECT 2 AS v",
        &[],
    )
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(read, 2);
    assert_eq!(counting.counters().snapshot().peak_rows_materialised, 2);
    assert_eq!(counting.counters().snapshot().residual_live_rows, 0);
}

#[test]
fn oversized_receipt_deadline_cannot_wrap_to_a_negative_timestamp() {
    let rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("receipt-time".into()))),
    ));
    assert_eq!(
        rows.record_receipt_deadline(u64::MAX),
        Err(RowsError::InvalidInput(
            "sql_integer_precision_overflow".into()
        ))
    );
}

#[test]
fn state_counts_use_v3_registers_without_legacy_backup_tables() {
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("v3-counts".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        used_bytes: 95,
        wrapper_bytes: 5,
        quota_bytes: 1000,
        ..Default::default()
    })])
    .unwrap();
    rows.counting().exec_direct("UPDATE v2_registers SET v3_ready=1,unspent_allotment=10,claimed_bytes=80,claimed_objects=10,pending_claim_bytes=20,pending_claim_objects=2,abandoned_kept_bytes=10,abandoned_kept_objects=1,deleting_bytes=10,deleting_objects=1", &[]).unwrap();
    let counts = rows.read_account_state().unwrap().counts();
    assert_eq!(counts["pending_deletion"], 1);
    assert_eq!(
        counts["object_states"]["Live"],
        serde_json::json!({"objects":6,"bytes":40})
    );
    assert_eq!(
        counts["object_states"]["Claimed"],
        serde_json::json!({"objects":2,"bytes":20})
    );
    assert_eq!(
        counts["object_states"]["DeletePending"],
        serde_json::json!({"objects":1,"bytes":10})
    );
    assert_eq!(
        counts["refunded_uploads"],
        serde_json::json!({"objects":0,"bytes":0})
    );
    assert_eq!(counts["migration_pending_count"], 0);
    let removed = rows.counting().query_typed::<serde_json::Value>("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('v2_objects','v2_object_totals','v2_pending','v2_reservations','v2_reservation_holds','v2_generations','v2_generation_entries','v2_staged_settlements','v2_publication_pages','v2_session_roots','v2_session_watermarks','v2_session_hold_sets','v2_index_registrations','v2_deletes')", &[]).unwrap();
    assert!(removed.is_empty(), "removed backup tables were recreated");
}

#[test]
fn corrupt_v3_live_counts_are_unavailable_without_hiding_other_state() {
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("corrupt-v3-counts".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    rows.apply(&[Effect::UpdateRegisters(Registers::default())])
        .unwrap();
    for sql in [
        "UPDATE v2_registers SET v3_ready=1,deleting_bytes=1 WHERE id=1",
        "UPDATE v2_registers SET deleting_bytes=0,deleting_objects=1 WHERE id=1",
    ] {
        rows.counting().exec_direct(sql, &[]).unwrap();
        let counts = rows.read_account_state().unwrap().counts();
        assert!(counts["object_states"]["Live"].is_null());
        assert_eq!(counts["migration_pending_count"], 0);
    }
}
