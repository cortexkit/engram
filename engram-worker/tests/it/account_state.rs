use super::{rows_sql::*, sqlite::Sqlite};
use engram_core::cloud::rows::MemRows;
use std::sync::Arc;

#[path = "../../src/account_state.rs"]
#[allow(dead_code)]
pub(super) mod record;

fn sql_rows() -> SqlRows<Sqlite> {
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("account-state".into())));
    let rows = SqlRows::new(CountingSql::new(Arc::new(Sqlite::new()), counters));
    rows.prepare_publish_schema().unwrap();
    rows
}

fn snapshot<S: AccountRows>(rows: &S) -> serde_json::Value {
    serde_json::to_value(record::build(rows, "01K9C6X0000000000000000000".into(), 123456).unwrap())
        .unwrap()
}

fn object(id: u8, state: ObjectState) -> ObjectRow {
    ObjectRow {
        object_id: [id; 16],
        object_type: 1,
        state,
        wire_len: 100,
        wire_b3: [id; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: None,
        session_provenance: None,
        claim_expiry: None,
    }
}

fn generation(device: u8, number: u64, at_ms: u64, state: GenerationState) -> GenerationRow {
    GenerationRow {
        device: [device; 16],
        rank: number,
        manifest_id: [device; 16],
        commit_hash: [device; 32],
        parent_manifest_id: None,
        published_at: at_ms,
        key_epoch: 1,
        state,
        retire_after: None,
    }
}

#[test]
fn account_state_rows_parity_empty_pre_publish_and_heads() {
    let mut mem = MemRows::new();
    let mut sql = sql_rows();
    assert_eq!(snapshot(&mem), snapshot(&sql));
    assert_eq!(snapshot(&sql)["newest_generation"], serde_json::Value::Null);
    assert_eq!(snapshot(&sql)["devices"], serde_json::json!([]));
    assert_eq!(snapshot(&sql)["quota_bytes"], 10 * 1024 * 1024 * 1024u64);

    let registers = Registers {
        used_bytes: 900,
        quota_bytes: 0,
        ..Default::default()
    };
    let effects = vec![
        Effect::UpdateRegisters(registers),
        Effect::UpdateRoster(RosterState {
            devices: vec![[2; 16], [1; 16], [3; 16]],
        }),
        Effect::InsertObject(object(1, ObjectState::Claimed)),
        Effect::InsertObject(object(2, ObjectState::Live)),
        Effect::InsertObject(object(3, ObjectState::DeletePending)),
        Effect::InsertObject(object(4, ObjectState::ProtectedUnknown)),
        Effect::InsertGeneration(generation(1, 1, 500, GenerationState::Staged)),
    ];
    mem.apply(&effects).unwrap();
    sql.apply(&effects).unwrap();
    let pre_publish = snapshot(&sql);
    assert_eq!(snapshot(&mem), pre_publish);
    assert_eq!(pre_publish["used_bytes"], 900);
    assert_eq!(
        pre_publish["objects"],
        serde_json::json!({"live":1,"delete_pending":1,"claimed":1})
    );
    assert!(pre_publish["newest_generation"].is_null());
    assert_eq!(pre_publish["devices"], serde_json::json!([]));

    let effects = vec![
        Effect::InsertGeneration(generation(1, 58, 700, GenerationState::Retained)),
        Effect::InsertGeneration(generation(2, 2, 800, GenerationState::Retained)),
        Effect::InsertGeneration(generation(4, 3, 900, GenerationState::Retained)),
        Effect::InsertGeneration(generation(3, 99, 999, GenerationState::Staged)),
        Effect::UpsertHead(HeadRow {
            device: [1; 16],
            rank: 58,
            manifest_id: [1; 16],
            head_hash: [1; 32],
        }),
        Effect::UpsertHead(HeadRow {
            device: [2; 16],
            rank: 2,
            manifest_id: [2; 16],
            head_hash: [2; 32],
        }),
        Effect::UpsertHead(HeadRow {
            device: [4; 16],
            rank: 3,
            manifest_id: [4; 16],
            head_hash: [4; 32],
        }),
        Effect::AccountStateAttempt(10),
    ];
    mem.apply(&effects).unwrap();
    sql.apply(&effects).unwrap();
    let published = snapshot(&sql);
    assert_eq!(snapshot(&mem), published);
    assert_eq!(
        published["newest_generation"],
        serde_json::json!({"number":3,"at_ms":900})
    );
    assert_eq!(
        published["devices"],
        serde_json::json!([
            {"device_ref":"01010101010101010101010101010101","head_generation":58,"last_publish_ms":700},
            {"device_ref":"02020202020202020202020202020202","head_generation":2,"last_publish_ms":800}
        ])
    );
    assert_eq!(sql.fork().account_state_attempt_hour().unwrap(), Some(10));
    assert_eq!(mem.account_state_attempt_hour().unwrap(), Some(10));
    let effects = [
        Effect::AccountStateAttempt(9),
        Effect::InsertObject(object(1, ObjectState::Live)),
        Effect::UpdateObjectState {
            id: [3; 16],
            state: ObjectState::Deleted,
        },
    ];
    mem.apply(&effects).unwrap();
    sql.apply(&effects).unwrap();
    assert_eq!(snapshot(&mem), snapshot(&sql));
    assert_eq!(
        snapshot(&sql)["objects"],
        serde_json::json!({"live":2,"delete_pending":0,"claimed":0})
    );
    assert_eq!(sql.account_state_attempt_hour().unwrap(), Some(10));
    let registers = Registers {
        quota_bytes: 128849018880,
        ..sql.registers().unwrap()
    };
    mem.apply(&[Effect::UpdateRegisters(registers.clone())])
        .unwrap();
    sql.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
    assert_eq!(snapshot(&mem), snapshot(&sql));
    assert_eq!(snapshot(&sql)["quota_bytes"], 128849018880u64);
}

#[test]
fn account_state_device_bound_and_invalid_heads_refuse_in_both_rows() {
    for excessive_roster in [false, true] {
        let mut mem = MemRows::new();
        let mut sql = sql_rows();
        let effects = if excessive_roster {
            vec![Effect::UpdateRoster(RosterState {
                devices: (0..65).map(|n| [n; 16]).collect(),
            })]
        } else {
            vec![
                Effect::UpdateRoster(RosterState {
                    devices: vec![[1; 16]],
                }),
                Effect::UpsertHead(HeadRow {
                    device: [1; 16],
                    rank: 1,
                    manifest_id: [1; 16],
                    head_hash: [1; 32],
                }),
            ]
        };
        mem.apply(&effects).unwrap();
        sql.apply(&effects).unwrap();
        assert!(mem.published_device_heads().is_err());
        assert!(sql.published_device_heads().is_err());
    }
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
            &format!("EXPLAIN QUERY PLAN {ACCOUNT_STATE_COUNT_SQL}"),
            &[SqlParam::Integer(1)],
        )
        .unwrap();
    assert!(
        plan.iter().any(|row| row
            .detail
            .contains("SEARCH v2_object_totals USING INTEGER PRIMARY KEY")),
        "{}",
        plan.iter()
            .map(|row| row.detail.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    );
    for state in [
        ObjectState::Live,
        ObjectState::DeletePending,
        ObjectState::Claimed,
    ] {
        assert_eq!(rows.object_state_count(state).unwrap(), 0);
    }
}
