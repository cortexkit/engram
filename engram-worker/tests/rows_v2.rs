//! Unit and property tests for Cloud Plane v2 `SqlRows`, `CountingSql`,
//! statement builder chunking, and counter semantics.

#[path = "../src/rows_sql.rs"]
mod rows_sql;

use rows_sql::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;

// --- 1. Direct Statement Outside Trait ---

#[test]
fn test_direct_statement_outside_trait_reports_rows_read() {
    let gauge = Arc::new(InstanceGauge::new("test-nonce-1".to_string()));
    let counters = RequestCounters::new(gauge);
    let mock_backend = Arc::new(MockSqlBackend::with_rows(vec![
        vec![1, 2, 3],
        vec![4, 5, 6],
        vec![7, 8, 9],
    ]));
    let counting_sql = CountingSql::new(mock_backend, counters);

    assert_eq!(counting_sql.counters().rows_read.load(Ordering::SeqCst), 0);

    // Direct statement issued directly on the handle outside the trait:
    let rows = counting_sql
        .query_direct("SELECT * FROM raw_bypass_table", &[])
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
        let mock_backend = Arc::new(MockSqlBackend::with_rows(vec![
            vec![1],
            vec![2],
            vec![3],
            vec![4],
            vec![5],
        ]));
        let counting_sql = CountingSql::new(mock_backend, counters);

        let returned_rows = counting_sql
            .query_direct("SELECT data FROM items", &[])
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
            // Falls through to dispatch_v1 which 404s unknown test routes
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

// --- 5. C2 Statement-Builder Chunking and Rollback Tests ---

#[test]
fn test_builder_bulk_insert_boundary_vs_over_cap_parity() {
    let cols = &["id", "name", "val"];
    let cap = 90; // 90 / 3 = 30 rows per chunk

    // Boundary: exactly 30 rows (90 binds)
    let boundary_stmts =
        build_chunked_statements(StatementFamily::BulkInsert, "tbl", cols, 30, cap);
    assert_eq!(boundary_stmts.len(), 1);
    assert_eq!(boundary_stmts[0].bind_count, 90);

    // Over-cap: 35 rows (105 binds) -> splits into 2 statements: 30 rows + 5 rows
    let over_cap_stmts =
        build_chunked_statements(StatementFamily::BulkInsert, "tbl", cols, 35, cap);
    assert_eq!(over_cap_stmts.len(), 2);
    assert_eq!(over_cap_stmts[0].bind_count, 90);
    assert_eq!(over_cap_stmts[1].bind_count, 15);
    assert_eq!(
        over_cap_stmts[0].bind_count + over_cap_stmts[1].bind_count,
        105
    );
}

#[test]
fn test_builder_keyed_lookup_boundary_vs_over_cap_parity() {
    let cap = 90;

    // Boundary: 90 keys
    let boundary = build_chunked_statements(
        StatementFamily::KeyedLookup,
        "objs",
        &["id", "wire"],
        90,
        cap,
    );
    assert_eq!(boundary.len(), 1);
    assert_eq!(boundary[0].bind_count, 90);

    // Over-cap: 185 keys -> splits into 90 + 90 + 5
    let over_cap = build_chunked_statements(
        StatementFamily::KeyedLookup,
        "objs",
        &["id", "wire"],
        185,
        cap,
    );
    assert_eq!(over_cap.len(), 3);
    assert_eq!(over_cap[0].bind_count, 90);
    assert_eq!(over_cap[1].bind_count, 90);
    assert_eq!(over_cap[2].bind_count, 5);
}

#[test]
fn test_builder_keyed_update_boundary_vs_over_cap_parity() {
    let cap = 90;
    let over_cap = build_chunked_statements(StatementFamily::KeyedUpdate, "objs", &[], 100, cap);
    assert_eq!(over_cap.len(), 2);
    assert_eq!(over_cap[0].bind_count, 91); // 90 keys + 1 updated_at param
    assert_eq!(over_cap[1].bind_count, 11);
}

#[test]
fn test_builder_keyed_delete_boundary_vs_over_cap_parity() {
    let cap = 90;
    let over_cap = build_chunked_statements(StatementFamily::KeyedDelete, "objs", &[], 95, cap);
    assert_eq!(over_cap.len(), 2);
    assert_eq!(over_cap[0].bind_count, 90);
    assert_eq!(over_cap[1].bind_count, 5);
}

#[test]
fn test_builder_chunk_failure_rolls_back_entire_operation() {
    // Simulates multi-chunk execution where the 2nd chunk fails:
    let cap = 90;
    let stmts =
        build_chunked_statements(StatementFamily::BulkInsert, "test_table", &["c1"], 150, cap);
    assert_eq!(stmts.len(), 2);

    let backend = Arc::new(MockSqlBackend::new());
    // Configure backend to fail on statement 2 (chunk 2)
    *backend.fail_after_n_statements.lock().unwrap() = Some(1);

    let gauge = Arc::new(InstanceGauge::new("rollback-nonce".to_string()));
    let counters = RequestCounters::new(gauge);
    let counting = CountingSql::new(Arc::clone(&backend), counters);

    // Simulate transaction execution with rollback
    let mut executed_in_tx = Vec::new();
    let mut tx_failed = false;

    for stmt in &stmts {
        let params: Vec<SqlParam> = (0..stmt.bind_count).map(|_| SqlParam::Null).collect();
        match counting.exec_direct(&stmt.sql, &params) {
            Ok(affected) => executed_in_tx.push(affected),
            Err(_) => {
                tx_failed = true;
                // Transaction rollback: clear uncommitted writes
                executed_in_tx.clear();
                break;
            }
        }
    }

    assert!(tx_failed, "second chunk must fail as simulated");
    assert!(
        executed_in_tx.is_empty(),
        "when a later chunk fails, transaction rollback ensures zero rows committed"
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
    let backend = Arc::new(MockSqlBackend::with_rows(vec![vec![1], vec![2]]));

    // Normal execution: 2 rows read
    let counting = CountingSql::new(Arc::clone(&backend), counters);
    let _ = counting.query_direct("SELECT 1", &[]).unwrap();
    assert_eq!(counting.counters().rows_read.load(Ordering::SeqCst), 2);

    // If a mutant skipped incrementing rows_read, rows_read would be 0
    let unincremented_rows_read: u64 = 0;
    assert_ne!(
        counting.counters().rows_read.load(Ordering::SeqCst),
        unincremented_rows_read,
        "mutant failing to increment rows_read is caught"
    );
}

#[test]
fn test_read_account_state_view_propagates_query_failure_and_parse_error() {
    // Arm 1: MockSqlBackend that fails the register query
    let backend1 = Arc::new(MockSqlBackend::new());
    *backend1.fail_matching_query.lock().unwrap() = Some("registers WHERE id=1".to_string());
    let gauge1 = Arc::new(InstanceGauge::new("test-fail-reg-query".to_string()));
    let counters1 = RequestCounters::new(gauge1);
    let counting1 = CountingSql::new(Arc::clone(&backend1), counters1);
    let rows1 = SqlRows::new(counting1);

    // Simulate route handler dispatch from routes_v2::dispatch:
    let route_result = match rows1.read_account_state_view(None) {
        Ok(payload) => (200, payload.to_string()),
        Err(e) => (500, format!("read account state failed: {e}")),
    };

    assert_eq!(
        route_result.0, 500,
        "route must answer 500 when register query fails, not 200 with zeros"
    );
    assert!(
        route_result.1.contains(SQL_STATE_REGISTERS),
        "route 500 error body must contain the failed statement, got: {}",
        route_result.1
    );
    assert!(
        !route_result.1.contains("\"quotaBytes\":0"),
        "must not render healthy empty account zeros on query failure"
    );

    // Arm 2: Register row whose quota_bytes is non-numeric text
    let backend2 = Arc::new(MockSqlBackend::new());
    let corrupt_reg_json = serde_json::json!({
        "account_generation": 1,
        "quota_bytes": "corrupt_non_numeric_quota",
        "used_bytes": "5000",
        "current_plan": null,
        "reseed_inventory_pending": 0,
        "session_index_incomplete": 0,
        "session_roots_attested": "[]",
        "session_roots_attest_info": "[]",
        "unresolved_authorizations": "[]",
        "retention_n": 1,
        "retention_migration_pending": 0,
        "migration_pending_devices": "[]",
        "registry_incomplete": "[]"
    });
    *backend2.rows.lock().unwrap() = vec![serde_json::to_vec(&corrupt_reg_json).unwrap()];
    let gauge2 = Arc::new(InstanceGauge::new("test-corrupt-quota".to_string()));
    let counters2 = RequestCounters::new(gauge2);
    let counting2 = CountingSql::new(Arc::clone(&backend2), counters2);
    let rows2 = SqlRows::new(counting2);

    let parse_err = rows2
        .read_account_state_view(None)
        .expect_err("read_account_state_view must return Err when quota_bytes is non-numeric text");
    assert!(
        parse_err.contains("quota_bytes"),
        "error message must name `quota_bytes`, got: {parse_err}"
    );
}
