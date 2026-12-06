//! The quota-audit sequence must advance exactly once for every transaction
//! that writes reservation or claim-batch rows, whichever path writes them.
use super::*;
use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
use engram_core::client_ops::PublishClaim;
use std::sync::Arc;

type Sqlite = crate::test_sqlite::Sqlite;

/// Open reservations expire long after the prune deadline below, so the
/// settlement page prunes instead of expiring them.
const FAR: u64 = 1 << 50;

fn rows() -> SqlRows<Sqlite> {
    SqlRows::new(CountingSql::new(
        Arc::new(Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("audit-sequence".into()))),
    ))
}

fn sequence(rows: &SqlRows<Sqlite>) -> u64 {
    rows.counting()
        .query_typed::<serde_json::Value>(
            "SELECT audit_mutation_seq AS n FROM v2_registers WHERE id=1",
            &[],
        )
        .unwrap()[0]["n"]
        .as_u64()
        .unwrap()
}

fn row_triggers(rows: &SqlRows<Sqlite>) -> usize {
    rows.counting()
        .query_typed::<serde_json::Value>(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE '%_audit_%'
             AND tbl_name IN ('v3_reservations','v3_claim_batches')",
            &[],
        )
        .unwrap()
        .len()
}

fn reservation(id: u8, state: ReservationState, expires_at: u64) -> Effect {
    Effect::Reservation(Reservation {
        pub_id: [id; 16],
        device: [0; 16],
        state,
        expires_at,
        unspent: 0,
        sources: vec![],
    })
}

fn batch(id: u8, state: BatchState) -> Batch {
    Batch {
        key: BatchKey {
            domain: Domain::Session,
            owner: [1; 16],
            seq_key: SeqKey::ClientKey([id; 16]),
        },
        batch_id: [id; 16],
        device: [2; 16],
        expires_at: 1_000,
        claims: vec![PublishClaim {
            object_id: [id; 16],
            object_type: 1,
            wire_len: 100,
            wire_b3: [0; 32],
        }],
        settlements: vec![Settlement::Pending],
        state,
        named_seq: 0,
    }
}

#[test]
fn every_reservation_and_claim_batch_writer_advances_the_audit_sequence_once() {
    let rows = rows();
    let store = SqlStore::new(&rows).unwrap();
    store
        .apply(&[Effect::Registers(Registers {
            quota_bytes: 1_000_000,
            ..Default::default()
        })])
        .unwrap();
    assert_eq!(
        row_triggers(&rows),
        0,
        "activation installs no row triggers"
    );
    let mut expected = sequence(&rows);
    let mut step = |label: &str, effects: &[Effect], advances: bool| {
        store.apply(effects).unwrap();
        expected += u64::from(advances);
        assert_eq!(sequence(&rows), expected, "{label}");
    };

    // Effects that write neither table leave the sequence alone.
    step(
        "registers only",
        &[Effect::Registers(Registers {
            quota_bytes: 2_000_000,
            ..Default::default()
        })],
        false,
    );
    step("head only", &[Effect::Head([3; 16], [4; 16])], false);

    // Without a register write in the batch, a separate step is written.
    step(
        "reservation alone",
        &[reservation(1, ReservationState::Open, FAR)],
        true,
    );
    // With one, the step rides on it, still exactly once per batch.
    step(
        "reservations with registers",
        &[
            reservation(2, ReservationState::Open, FAR),
            reservation(3, ReservationState::Open, FAR),
            Effect::Registers(Registers {
                quota_bytes: 2_000_000,
                ..Default::default()
            }),
        ],
        true,
    );
    let open = batch(4, BatchState::Open);
    step(
        "claim batch put with registers",
        &[
            Effect::Batches {
                put: vec![open.clone()],
                remove: vec![],
                open: [open.key].into_iter().collect(),
            },
            Effect::Registers(Registers {
                quota_bytes: 2_000_000,
                ..Default::default()
            }),
        ],
        true,
    );
    let mut committed = open.clone();
    committed.state = BatchState::Committed;
    committed.settlements = vec![Settlement::Named];
    step(
        "claim batch state change",
        &[Effect::Batches {
            put: vec![committed.clone()],
            remove: vec![],
            open: Default::default(),
        }],
        true,
    );
    step(
        "claim batch removal",
        &[Effect::Batches {
            put: vec![],
            remove: vec![committed.key],
            open: Default::default(),
        }],
        true,
    );

    // The settlement prune page deletes terminal reservations outside
    // `apply`; it advances the sequence once per page that deletes rows.
    store
        .apply(&[reservation(5, ReservationState::Committed, 0)])
        .unwrap();
    expected += 1;
    let prune_at = 7 * 24 * 60 * 60 * 1_000;
    crate::v3::settlement::expire_due(&rows, prune_at).unwrap();
    assert!(store.reservation([5; 16]).unwrap().is_none());
    expected += 1;
    assert_eq!(sequence(&rows), expected, "settlement prune page");
}

#[test]
fn activation_removes_row_triggers_left_by_an_earlier_worker() {
    let rows = rows();
    let store = SqlStore::new(&rows).unwrap();
    store
        .apply(&[Effect::Registers(Registers::default())])
        .unwrap();
    for table in ["v3_reservations", "v3_claim_batches"] {
        for operation in ["INSERT", "UPDATE", "DELETE"] {
            rows.counting()
                .exec_direct(
                    &format!(
                        "CREATE TRIGGER {table}_audit_{operation} AFTER {operation} ON {table}
                         BEGIN UPDATE v2_registers SET audit_mutation_seq=audit_mutation_seq+1 WHERE id=1; END"
                    ),
                    &[],
                )
                .unwrap();
        }
    }
    assert_eq!(row_triggers(&rows), 6);
    activation::prepare_claim_schema(&rows, 0, 0).unwrap();
    assert_eq!(row_triggers(&rows), 0);
    let before = sequence(&rows);
    store
        .apply(&[reservation(1, ReservationState::Open, FAR)])
        .unwrap();
    assert_eq!(sequence(&rows) - before, 1, "one step, from apply alone");
}
