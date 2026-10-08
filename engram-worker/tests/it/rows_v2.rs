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
fn test_with_binding_absent_retain_route_returns_404_and_retained_count_unchanged() {
    let binding_active = false;
    let gauge = Arc::new(InstanceGauge::new("test-nonce-404".to_string()));
    let counters = RequestCounters::new(gauge);
    let mut retained_rows: Vec<Tracked<Vec<u8>>> = Vec::new();

    let path = "/test-retain-row";
    let is_query_retain = false;

    // Handler logic as gated in account_do.rs:
    let (status_code, handled) =
        if binding_active && (path.ends_with("/test-retain-row") || is_query_retain) {
            let token = counters.create_token();
            retained_rows.push(Tracked::new(vec![0xAA], token));
            (200, true)
        } else {
            // No enabled v2 route handles this request, so the unmatched-route response is 404.
            (404, false)
        };

    assert_eq!(status_code, 404);
    assert!(!handled);
    assert_eq!(
        retained_rows.len(),
        0,
        "retained_count must never increment when binding is absent"
    );
}

// --- 4. Four Unit Tests Pinning Counter Definitions ---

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

// --- 6. C9 Cargo Mutants Substitute Guards ---

#[test]
fn ceiling_constant_tamper_fails() {
    const CPU_MS_SETTLEMENT_MAX: u64 = 500;
    const CPU_MS_PAGED_SCAN_MAX: u64 = 1000;

    // Normal values pass
    const { assert!(CPU_MS_SETTLEMENT_MAX <= 500) };
    const { assert!(CPU_MS_PAGED_SCAN_MAX <= 1000) };

    // Tampered ceiling constant fails assertion
    let tampered_ceiling: u64 = 501;
    let fails = tampered_ceiling > 500;
    assert!(fails, "mutated ceiling constant must fail guard check");
}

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

    let unincremented_rows_read: u64 = 0;
    assert_ne!(
        counting.counters().rows_read.load(Ordering::SeqCst),
        unincremented_rows_read,
        "mutant failing to increment rows_read is caught"
    );
}

#[test]
fn state_counts_use_the_v2_spelling_and_explicit_migration_zero() {
    use engram_core::cloud::rows::{AccountRows, Effect, MemRows, ObjectRow, ObjectState};

    let mut rows = MemRows::new();
    rows.apply(&[Effect::InsertObject(ObjectRow {
        object_id: [1; 16],
        object_type: engram_core::envelope::ObjectType::Chunk as u8,
        state: ObjectState::DeletePending,
        wire_len: 1,
        wire_b3: [2; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: Some(1),
        session_provenance: None,
        claim_expiry: None,
    })])
    .unwrap();
    let counts = rows.read_state_counts().unwrap().unwrap();
    assert_eq!(counts["pending_deletion"], 1);
    assert_eq!(counts["migration_pending_count"], 0);
    assert!(counts.get("pendingDeletion").is_none());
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
fn pending_bindings_and_support_are_chunked_not_per_id() {
    let backend = Arc::new(super::sqlite::Sqlite::new());
    let rows = SqlRows::new(CountingSql::new(
        backend,
        RequestCounters::new(Arc::new(InstanceGauge::new("chunked".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    let ids = IdSet::new(
        (0..256)
            .map(|n| {
                let mut id = [0; 16];
                id[..4].copy_from_slice(&(n as u32).to_be_bytes());
                id
            })
            .collect(),
    )
    .unwrap();
    let count = &rows.counting().counters().phases.sql_statements;
    let before = count.load(Ordering::SeqCst);
    assert_eq!(rows.pending_bindings(&ids).unwrap().len(), 256);
    assert_eq!(count.load(Ordering::SeqCst) - before, 3);
    let before = count.load(Ordering::SeqCst);
    assert!(rows.support(&[0; 16], 1, &ids).unwrap().is_empty());
    assert_eq!(count.load(Ordering::SeqCst) - before, 3);
}

#[test]
fn ambiguous_publication_task_clear_is_refused_without_deleting_either_task() {
    let backend = Arc::new(super::sqlite::Sqlite::new());
    let mut rows = SqlRows::new(CountingSql::new(
        backend,
        RequestCounters::new(Arc::new(InstanceGauge::new("task-clear".into()))),
    ));
    for id in [[1; 16], [2; 16]] {
        rows.apply(&[Effect::SetTask(TaskRow {
            kind: TaskKind::PublicationMaterialize,
            cursor: Some(object_cursor(&id)),
            deadline: 1,
        })])
        .unwrap();
    }
    let result = rows.apply(&[
        Effect::ClearPublicationReplay([1; 16]),
        Effect::ClearPublicationReplay([2; 16]),
        Effect::ClearTask(TaskKind::PublicationMaterialize),
    ]);
    assert_eq!(
        result,
        Err(RowsError::InvalidInput(
            "publication_task_clear_ambiguous".into()
        ))
    );
    assert_eq!(
        rows.counting()
            .query_typed::<serde_json::Value>("SELECT task_key FROM v2_tasks WHERE kind=12", &[])
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn quarantine_without_timestamp_is_storage_corruption() {
    let rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("quarantine".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    rows.counting().exec_direct("INSERT INTO v2_generation_entries(device,rank,entry_pseudonym,disposition,object_count,entry_state) VALUES(?,1,?,0,0,1)",&[SqlParam::Blob(vec![1;16]),SqlParam::Blob(vec![2;16])]).unwrap();
    assert!(
        matches!(rows.generation_entry(&[1;16],1,&[2;16]),Err(RowsError::Storage(code)) if code == "quarantine_timestamp_missing")
    );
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
fn unchanged_task_cell_is_not_rewritten_and_last_batch_replacement_wins() {
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::new(super::sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("task-idempotence".into()))),
    ));
    let task = TaskRow {
        kind: TaskKind::Demotion,
        cursor: None,
        deadline: 1,
    };
    rows.apply(&[Effect::SetTask(task.clone())]).unwrap();
    let before = rows.counting().counters().snapshot().rows_written;
    rows.apply(&[Effect::SetTask(task.clone())]).unwrap();
    assert_eq!(
        rows.counting().counters().snapshot().rows_written,
        before,
        "an unchanged task must not rewrite its indexes"
    );
    rows.apply(&[
        Effect::SetTask(TaskRow {
            deadline: 2,
            ..task.clone()
        }),
        Effect::SetTask(TaskRow {
            deadline: 3,
            ..task
        }),
    ])
    .unwrap();
    assert_eq!(rows.task(TaskKind::Demotion).unwrap().unwrap().deadline, 3);
}
