//! Native SQL work counters for individual alarm pages, not billing counters.
use super::{rows_sql::*, sqlite::Sqlite};
use std::sync::{atomic::Ordering, Arc};

use super::account_state::record as account_state;

fn sample<T>(rows: &SqlRows<Sqlite>, backend: &Sqlite, label: &str, work: impl FnOnce() -> T) -> T {
    let before = rows.counting().counters().metered_usage();
    let vm = backend.query_vm_steps.load(Ordering::Relaxed);
    let scan = backend.query_fullscan_steps.load(Ordering::Relaxed);
    let result = work();
    let after = rows.counting().counters().metered_usage();
    println!("ROW_COST_NATIVE {label} result_rows={} table_writes={} query_vm_steps={} query_fullscan_steps={}", after.do_sql_rows_read-before.do_sql_rows_read, after.do_sql_rows_written-before.do_sql_rows_written, backend.query_vm_steps.load(Ordering::Relaxed)-vm, backend.query_fullscan_steps.load(Ordering::Relaxed)-scan);
    result
}

#[test]
#[ignore = "measurement experiment; run explicitly with --ignored --nocapture"]
fn do_row_cost_alarm_pages() {
    let backend = Arc::new(Sqlite::new());
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::clone(&backend),
        RequestCounters::new(Arc::new(InstanceGauge::new("row-cost".into()))),
    ));
    rows.prepare_publish_schema().unwrap();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 1_000_000_000,
        used_bytes: 3_000_000,
        account_generation: 1,
        retention_keep_generations: 7,
        ..Default::default()
    })])
    .unwrap();
    backend.connection.lock().unwrap().execute_batch("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<90000) INSERT INTO v2_objects(object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount) SELECT CAST(printf('z%015d',x) AS BLOB),0,CASE WHEN x<=30000 THEN 1 ELSE 4 END,100,zeroblob(32),0,CASE WHEN x<=30000 THEN 7 ELSE 0 END FROM n; INSERT INTO v2_object_totals VALUES(1,30000,3000000),(4,60000,6000000); WITH RECURSIVE ranks(r) AS (VALUES(1) UNION ALL SELECT r+1 FROM ranks WHERE r<7) INSERT INTO v2_support SELECT zeroblob(16),r,object_id,1 FROM ranks CROSS JOIN v2_objects WHERE state=1;").unwrap();
    let now = 2_000_000_000;
    rows.set_request_time(now);
    sample(&rows, &backend, "scheduler/backfill", || {
        reclamation_tasks::backfill_reclamation_tasks(&rows, now)
    })
    .unwrap();
    sample(&rows, &backend, "scheduler/reconcile", || {
        reclamation_tasks::ensure_reclamation_tasks(&rows, now)
    })
    .unwrap();
    sample(&rows, &backend, "scheduler/min_deadline", || {
        rows.earliest_alarm_deadline()
    })
    .unwrap();
    type Page = fn(&mut SqlRows<Sqlite>, u64) -> R<reclamation_tasks::PageReport>;
    let pages: &[(&str, Page)] = &[
        ("demotion/idle", reclamation_tasks::demotion_page),
        ("retirement/idle", reclamation_tasks::retirement_page),
        ("delete_claim/idle", reclamation_tasks::delete_claim_page),
        ("generation_gc/idle", reclamation_tasks::generation_gc_page),
        ("pin_sweep/idle", reclamation_tasks::pin_sweep_page),
    ];
    for (label, page) in pages {
        let before = rows.counting().counters().snapshot();
        let vm = backend.query_vm_steps.load(Ordering::Relaxed);
        let scan = backend.query_fullscan_steps.load(Ordering::Relaxed);
        page(&mut rows, now).unwrap();
        let after = rows.counting().counters().snapshot();
        println!("ROW_COST_NATIVE {label} result_rows={} table_writes={} query_vm_steps={} query_fullscan_steps={}", after.rows_read-before.rows_read, after.rows_written-before.rows_written, backend.query_vm_steps.load(Ordering::Relaxed)-vm, backend.query_fullscan_steps.load(Ordering::Relaxed)-scan);
    }
    sample(&rows, &backend, "delete_execute/empty_candidates", || {
        reclamation_tasks::delete_execute_candidates(&rows, None)
    })
    .unwrap();
    sample(&rows, &backend, "intent_revoke/idle", || {
        reclamation_tasks::intent_revoke_candidates(&rows)
    })
    .unwrap();
    sample(&rows, &backend, "reservation_sweep/idle", || {
        sweep_reservations_page(&mut rows.fork(), now)
    })
    .unwrap();
    sample(&rows, &backend, "unfinished_index/idle", || {
        sweep_unfinished_indexes(&rows, now, None)
    })
    .unwrap();
    sample(&rows, &backend, "account_state/build", || {
        account_state::build(&rows, "measurement".into(), now)
    })
    .unwrap();
    let product = rows.fork().with_product_meters(true, true);
    sample(&product, &backend, "usage/activate_and_record", || {
        usage_rows::flush_request(
            &product,
            metering::MeterDelta {
                do_requests: 1,
                ..Default::default()
            },
            now,
        )
    })
    .unwrap();
    sample(&product, &backend, "usage/one_hour_seal", || {
        usage_rows::seal_and_fold(&mut product.fork(), now + 3_600_000)
    })
    .unwrap();

    for count in [1, 32, 256] {
        let pub_id = [count as u8; 16];
        rows.apply(&[Effect::InsertReservation(ReservationRow {
            pub_id,
            state: ReservationState::Committed,
            bytes: 100 * count,
            unspent_allotment: 0,
            created_at: now,
            expires_at: now + 600_000,
        })])
        .unwrap();
        for i in 0..count {
            let mut id = [0x55; 16];
            id[..8].copy_from_slice(&count.to_le_bytes());
            id[8..].copy_from_slice(&i.to_le_bytes());
            rows.apply(&[
                Effect::InsertObject(ObjectRow {
                    object_id: id,
                    object_type: 0,
                    state: ObjectState::Claimed,
                    wire_len: 100,
                    wire_b3: [0; 32],
                    upload_seq: 0,
                    refcount: 1,
                    unreferenced_since: None,
                    session_provenance: None,
                    claim_expiry: None,
                }),
                Effect::InsertPending(PendingRow {
                    object_id: id,
                    pub_id,
                    object_type: 0,
                    wire_len: 100,
                    wire_b3: [0; 32],
                    state: ObjectState::Claimed,
                    in_closure: true,
                }),
            ])
            .unwrap();
        }
        sample(
            &product,
            &backend,
            &format!("materialize/{count}/product_on"),
            || materialize_publication_page(&mut product.fork(), pub_id, None, now + 3_600_000),
        )
        .unwrap();
    }

    // A zero-reference object past the server grace exercises real claim and
    // confirmation effects without requiring R2 in this native SQL probe.
    let object = ObjectRow {
        object_id: [0x11; 16],
        object_type: 0,
        state: ObjectState::Live,
        wire_len: 100,
        wire_b3: [0; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: Some(1),
        session_provenance: None,
        claim_expiry: None,
    };
    rows.apply(&[Effect::InsertObject(object)]).unwrap();
    let before = rows.counting().counters().snapshot();
    reclamation_tasks::delete_claim_page(&mut rows, now).unwrap();
    let after = rows.counting().counters().snapshot();
    println!(
        "ROW_COST_NATIVE delete_claim/one result_rows={} table_writes={}",
        after.rows_read - before.rows_read,
        after.rows_written - before.rows_written
    );
    let deletes = reclamation_tasks::delete_execute_candidates(&rows, None).unwrap();
    assert_eq!(deletes.len(), 1);
    let before = rows.counting().counters().snapshot();
    assert!(reclamation_tasks::delete_execute_confirm(&mut rows, &deletes[0].token, now).unwrap());
    let after = rows.counting().counters().snapshot();
    println!(
        "ROW_COST_NATIVE delete_confirm/one result_rows={} table_writes={}",
        after.rows_read - before.rows_read,
        after.rows_written - before.rows_written
    );
    assert_eq!(
        rows.object(&[0x11; 16]).unwrap().unwrap().state,
        ObjectState::Deleted
    );
}
