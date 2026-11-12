use super::{rows_sql::*, sqlite::Sqlite};
use std::sync::Arc;

#[path = "../../src/account_state.rs"]
#[allow(dead_code)]
pub(super) mod record;

fn sql_rows() -> SqlRows<Sqlite> {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("account-state".into())));
    let mut rows = SqlRows::new(CountingSql::new(Arc::new(Sqlite::new()), counters));
    rows.prepare_publish_schema().unwrap();
    rows.apply(&[Effect::UpdateRegisters(Registers::default())])
        .unwrap();
    // Snapshot queries read metadata only. Minimal v3 fixture tables keep the
    // test independent of publication and set-payload construction.
    exec(&rows, "CREATE TABLE v3_generations(device BLOB NOT NULL,rank INTEGER NOT NULL,manifest_id BLOB NOT NULL,published_at INTEGER NOT NULL,state INTEGER NOT NULL,PRIMARY KEY(device,rank)) WITHOUT ROWID", &[]);
    exec(
        &rows,
        "CREATE TABLE v3_floors(device BLOB PRIMARY KEY,head BLOB) WITHOUT ROWID",
        &[],
    );
    exec(&rows, "UPDATE v2_registers SET v3_ready=1 WHERE id=1", &[]);
    rows
}
fn exec(rows: &SqlRows<Sqlite>, sql: &str, params: &[SqlParam]) {
    rows.counting().exec_direct(sql, params).unwrap();
}
fn counters(rows: &SqlRows<Sqlite>) -> engram_core::cloud::v3::store::Registers {
    let mut row = rows
        .counting()
        .query_typed::<serde_json::Value>("SELECT * FROM v2_registers WHERE id=1", &[])
        .unwrap()[0]
        .clone()
        .into_inner();
    row["halted"] = serde_json::json!(row["halted"].as_u64().unwrap() != 0);
    serde_json::from_value(row).unwrap()
}
fn snapshot(rows: &SqlRows<Sqlite>) -> serde_json::Value {
    serde_json::to_value(
        record::build(
            rows,
            &counters(rows),
            "01K9C6X0000000000000000000".into(),
            123456,
        )
        .unwrap(),
    )
    .unwrap()
}
fn generation(rows: &SqlRows<Sqlite>, device: u8, rank: u64, at: u64, state: u64) {
    exec(
        rows,
        "INSERT INTO v3_generations(device,rank,manifest_id,published_at,state) VALUES(?,?,?,?,?)",
        &[
            SqlParam::Blob(vec![device; 16]),
            SqlParam::Integer(rank as i64),
            SqlParam::Blob(vec![device; 16]),
            SqlParam::Integer(at as i64),
            SqlParam::Integer(state as i64),
        ],
    );
}
fn head(rows: &SqlRows<Sqlite>, device: u8) {
    exec(
        rows,
        "INSERT INTO v3_floors(device,head) VALUES(?,?)",
        &[
            SqlParam::Blob(vec![device; 16]),
            SqlParam::Blob(vec![device; 16]),
        ],
    );
}

#[test]
fn account_state_v3_empty_counts_and_generation_heads() {
    let mut rows = sql_rows();
    let empty = snapshot(&rows);
    assert!(empty["newest_generation"].is_null());
    assert_eq!(empty["devices"], serde_json::json!([]));
    assert_eq!(empty["quota_bytes"], 10 * 1024 * 1024 * 1024u64);
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: vec![[2; 16], [1; 16], [3; 16]],
    })])
    .unwrap();
    exec(&rows,"UPDATE v2_registers SET used_bytes=900,claimed_bytes=800,stream_bytes=10,wrapper_bytes=20,unspent_allotment=70,claimed_objects=10,pending_claim_objects=2,pending_claim_bytes=100,abandoned_kept_objects=1,abandoned_kept_bytes=50,deleting_objects=3,deleting_bytes=150 WHERE id=1",&[]);
    generation(&rows, 1, 58, 700, 0);
    generation(&rows, 2, 2, 800, 0);
    generation(&rows, 4, 3, 900, 1);
    head(&rows, 1);
    head(&rows, 2);
    head(&rows, 4);
    let populated = snapshot(&rows);
    assert_eq!(populated["used_bytes"], 900);
    assert_eq!(
        populated["objects"],
        serde_json::json!({"live":4,"delete_pending":3,"claimed":2})
    );
    assert_eq!(
        populated["newest_generation"],
        serde_json::json!({"number":3,"at_ms":900})
    );
    assert_eq!(
        populated["devices"],
        serde_json::json!([
            {"device_ref":"01010101010101010101010101010101","head_generation":58,"last_publish_ms":700},
            {"device_ref":"02020202020202020202020202020202","head_generation":2,"last_publish_ms":800}
        ])
    );
    rows.apply(&[
        Effect::AccountStateAttempt(10),
        Effect::AccountStateAttempt(9),
    ])
    .unwrap();
    assert_eq!(rows.fork().account_state_attempt_hour().unwrap(), Some(10));
    // Snapshots must work without either obsolete object table.
    let removed = rows
        .counting()
        .query_typed::<serde_json::Value>(
            "SELECT name FROM sqlite_master WHERE name IN ('v2_objects','v2_object_totals')",
            &[],
        )
        .unwrap();
    assert!(removed.is_empty());
    assert_eq!(snapshot(&rows), populated);
}

#[test]
fn account_state_v3_not_ready_and_corrupt_registers_skip() {
    let rows = sql_rows();
    for sql in [
        "UPDATE v2_registers SET v3_ready=0 WHERE id=1",
        "UPDATE v2_registers SET v3_ready=1,deleting_bytes=1 WHERE id=1",
        "UPDATE v2_registers SET deleting_bytes=0,deleting_objects=1 WHERE id=1",
    ] {
        exec(&rows, sql, &[]);
        assert!(
            record::build(&rows, &counters(&rows), "account".into(), 1).is_err(),
            "{sql}"
        );
    }
}

#[test]
fn account_state_v3_device_bound_and_invalid_heads_refuse() {
    for excessive_roster in [false, true] {
        let mut rows = sql_rows();
        let devices = if excessive_roster {
            (0..65).map(|n| [n; 16]).collect()
        } else {
            vec![[1; 16]]
        };
        rows.apply(&[Effect::UpdateRoster(RosterState { devices })])
            .unwrap();
        if !excessive_roster {
            head(&rows, 1);
        }
        assert!(rows.published_device_heads().is_err());
    }
    let mut rows = sql_rows();
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: vec![[1; 16]],
    })])
    .unwrap();
    head(&rows, 1);
    generation(&rows, 1, 1, 500, 1);
    assert!(
        rows.published_device_heads().is_err(),
        "head must be retained"
    );
    exec(
        &rows,
        "UPDATE v3_generations SET state=0,manifest_id=x'00'",
        &[],
    );
    assert!(rows.published_device_heads().is_err(), "head id must match");
}

#[test]
fn account_state_counts_use_primary_key_aggregates_not_object_scans() {
    let rows = sql_rows();
    #[derive(serde::Deserialize)]
    struct Plan {
        detail: String,
    }
    let plan = rows
        .counting()
        .query_typed::<Plan>(
            &format!("EXPLAIN QUERY PLAN {ACCOUNT_STATE_COUNTS_SQL}"),
            &[],
        )
        .unwrap();
    assert!(plan.iter().any(|row| row
        .detail
        .contains("SEARCH v2_registers USING INTEGER PRIMARY KEY")));
    let counts = rows.read_account_state().unwrap().counts();
    assert_eq!(counts["pending_deletion"], 0);
    assert_eq!(counts["object_states"]["Live"]["objects"], 0);
    assert_eq!(counts["object_states"]["Claimed"]["objects"], 0);
}
