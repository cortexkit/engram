//! Host tests of the account object's usage buffer (`src/usage_rows.rs`)
//! over a real SQLite database. The ingest is simulated by building its
//! outcome vector.

use super::rows_sql;
use super::sqlite::Sqlite;

use rows_sql::metering::{self, IngestOutcome, IngestResponse, MeterDelta, HOUR_MS};
use rows_sql::usage_rows as usage;
use rows_sql::*;
use std::sync::Arc;

const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
/// 2026-01-01T00:00:00Z, an hour boundary.
const T0: u64 = 1_767_225_600_000;
const H: u64 = HOUR_MS as u64;

fn account_rows(now: u64) -> SqlRows<Sqlite> {
    let backend = Arc::new(Sqlite::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("usage".into())));
    let rows = SqlRows::new(CountingSql::new(backend, counters)).with_request_time(now);
    rows.prepare_publish_schema().unwrap();
    rows.record_account_identity(ACCOUNT).unwrap();
    rows
}

fn fact_keys(rows: &SqlRows<Sqlite>) -> Vec<(String, String, i64)> {
    #[derive(serde::Deserialize)]
    struct Row {
        fact_key: String,
        quantity: String,
        state: i64,
    }
    rows.counting()
        .query_typed::<Row>(
            "SELECT fact_key,quantity,state FROM v2_usage_facts ORDER BY fact_key",
            &[],
        )
        .unwrap()
        .iter()
        .map(|row| (row.fact_key.clone(), row.quantity.clone(), row.state))
        .collect()
}

#[test]
fn counts_seal_into_hourly_facts_and_late_clocks_land_in_the_open_floor() {
    let mut rows = account_rows(T0);
    usage::record_counts(
        &rows,
        MeterDelta {
            r2_class_a_ops: 2,
            r2_class_b_ops: 3,
            ..MeterDelta::default()
        },
        T0 + 10,
    )
    .unwrap();
    usage::record_counts(
        &rows,
        MeterDelta {
            r2_class_a_ops: 1,
            ..MeterDelta::default()
        },
        T0 + 20,
    )
    .unwrap();
    // Recording arms the drain for just after the hour closes.
    assert_eq!(
        usage::drain_deadline(&rows).unwrap(),
        Some(T0 + H + usage::DRAIN_SLACK_MS)
    );
    let report = usage::seal_and_fold(&mut rows, T0 + H + 1).unwrap();
    assert_eq!(report.hours_sealed, 1);
    assert_eq!(
        fact_keys(&rows),
        vec![
            (
                format!("r2_class_a_ops@{T0}"),
                "3".into(),
                usage::FACT_PENDING
            ),
            (
                format!("r2_class_b_ops@{T0}"),
                "3".into(),
                usage::FACT_PENDING
            ),
        ]
    );
    // A request whose clock still reads the sealed hour counts into the
    // open floor, never into the sealed hour.
    usage::record_counts(
        &rows,
        MeterDelta {
            r2_class_a_ops: 5,
            ..MeterDelta::default()
        },
        T0 + 30,
    )
    .unwrap();
    usage::seal_and_fold(&mut rows, T0 + 2 * H + 1).unwrap();
    assert!(fact_keys(&rows).contains(&(
        format!("r2_class_a_ops@{}", T0 + H),
        "5".into(),
        usage::FACT_PENDING
    )));
    assert_eq!(rows.usage_meta().unwrap().pending_facts, 3);
}

#[test]
fn analytics_receipt_rolls_back_with_counts_and_never_reopens_a_sealed_hour() {
    let mut rows = account_rows(T0);
    usage::record_counts(
        &rows,
        MeterDelta {
            r2_class_b_ops: 3,
            ..Default::default()
        },
        T0,
    )
    .unwrap();
    usage::seal_and_fold(&mut rows, T0 + 2 * H + 1).unwrap();
    assert_eq!(rows.usage_meta().unwrap().open_floor, (T0 + 2 * H) as i64);
    let sealed = fact_keys(&rows);
    rows.counting().exec_direct(
        "CREATE TRIGGER fail_read_count BEFORE INSERT ON v2_usage_open BEGIN SELECT RAISE(ABORT, 'fail count'); END",
        &[],
    ).unwrap();
    let counts = MeterDelta {
        r2_class_a_ops: 2,
        r2_class_b_ops: 8,
        worker_requests: 7,
        ..Default::default()
    };
    let attempt =
        || rows.atomic(|| usage::record_analytics_counts(&rows, T0 as i64, counts, T0 + H + 1));
    assert!(attempt().unwrap_err().to_string().contains("fail count"));
    rows.counting()
        .exec_direct("DROP TRIGGER fail_read_count", &[])
        .unwrap();
    attempt().unwrap();
    attempt().unwrap();
    assert_eq!(fact_keys(&rows), sealed);
    let open = rows
        .counting()
        .query_typed::<serde_json::Value>(
            "SELECT hour,r2_class_a_ops,r2_class_b_ops,worker_requests FROM v2_usage_open",
            &[],
        )
        .unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        *open[0],
        serde_json::json!({"hour": T0 + 2 * H, "r2_class_a_ops":2, "r2_class_b_ops":8, "worker_requests":7})
    );
}

#[test]
fn every_used_bytes_change_is_folded_in_its_own_transaction() {
    let mut rows = account_rows(T0);
    let registers = |used_bytes| {
        Effect::UpdateRegisters(Registers {
            used_bytes,
            quota_bytes: 1_000_000,
            account_generation: 1,
            ..Registers::default()
        })
    };
    rows.apply(&[registers(100)]).unwrap();
    rows.set_request_time(T0 + H / 2);
    rows.apply(&[registers(300)]).unwrap();
    rows.set_request_time(T0 + H + H / 4);
    usage::seal_and_fold(&mut rows, T0 + 2 * H).unwrap();
    let facts = fact_keys(&rows);
    // Half an hour at 100 and half at 300; then a full hour at 300.
    assert!(facts.contains(&(
        format!("r2_storage_byte_hours@{T0}"),
        "200".into(),
        usage::FACT_PENDING
    )));
    assert!(facts.contains(&(
        format!("r2_storage_byte_hours@{}", T0 + H),
        "300".into(),
        usage::FACT_PENDING
    )));
}

fn outcome(fact_id: &str, value: &str, reason: Option<&str>) -> IngestOutcome {
    IngestOutcome {
        fact_id: fact_id.into(),
        outcome: value.into(),
        reason: reason.map(str::to_owned),
    }
}

/// Buffer one hour of four counted resources and seal it.
fn sealed_hour() -> SqlRows<Sqlite> {
    let mut rows = account_rows(T0);
    usage::record_counts(
        &rows,
        MeterDelta {
            r2_class_a_ops: 1,
            r2_class_b_ops: 2,
            do_requests: 3,
            worker_requests: 4,
            ..MeterDelta::default()
        },
        T0 + 5,
    )
    .unwrap();
    usage::seal_and_fold(&mut rows, T0 + H + 1).unwrap();
    rows
}

#[test]
fn the_drain_batch_carries_the_ingest_shape_and_deterministic_fact_ids() {
    let rows = sealed_hour();
    let facts = usage::pending_batch(&rows, metering::MAX_INGEST_BATCH).unwrap();
    assert_eq!(facts.len(), 4);
    let (batch, sent) = usage::build_batch(ACCOUNT, &facts, 0, since(&rows), T0 + H + 2).unwrap();
    let ulid = metering::account_ulid(
        (0..16)
            .map(|index| u8::from_str_radix(&ACCOUNT[index * 2..index * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
    );
    assert_eq!(batch.watermark_through_hour, None);
    assert_eq!(batch.events.len(), 4);
    for (event, (fact_id, _)) in batch.events.iter().zip(&sent) {
        assert_eq!(&event.fact_id, fact_id);
        assert_eq!(event.account_id, ulid);
        assert_eq!(
            event.fact_id,
            format!("engram:{}:{ulid}:2026-01-01T00", event.resource)
        );
        assert_eq!(event.period_start, "2026-01-01T00:00:00Z");
        assert_eq!(event.period_end, "2026-01-01T01:00:00Z");
    }
}

#[test]
fn outcomes_settle_or_flag_each_fact_and_the_watermark_passes_only_settled_facts() {
    let mut rows = sealed_hour();
    let facts = usage::pending_batch(&rows, metering::MAX_INGEST_BATCH).unwrap();
    let (_, sent) = usage::build_batch(ACCOUNT, &facts, 0, since(&rows), T0 + H + 2).unwrap();
    let id = |resource: &str| {
        sent.iter()
            .find(|(_, key)| key.starts_with(resource))
            .unwrap()
            .0
            .clone()
    };
    // accepted, duplicate, rejected; worker_requests gets no outcome at all.
    let response = IngestResponse {
        metered_since_by_resource: Default::default(),
        metered_since: None,
        watermark: None,
        credit: None,
        outcomes: vec![
            outcome(&id("r2_class_a_ops"), "accepted", None),
            outcome(&id("r2_class_b_ops"), "duplicate", None),
            outcome(&id("do_requests"), "rejected", Some("unit_mismatch")),
        ],
    };
    let report = usage::apply_outcomes(
        &mut rows,
        &sent,
        &response,
        usage::BatchFields::default(),
        T0 + H + 4,
    )
    .unwrap();
    assert_eq!((report.settled, report.flagged, report.retry), (2, 1, 1));
    assert_eq!(
        fact_keys(&rows),
        vec![
            (format!("do_requests@{T0}"), "3".into(), usage::FACT_FLAGGED),
            (
                format!("worker_requests@{T0}"),
                "4".into(),
                usage::FACT_PENDING
            ),
        ]
    );
    // The flagged fact is never selected again; the unanswered one is.
    let next = usage::pending_batch(&rows, metering::MAX_INGEST_BATCH).unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].resource, "worker_requests");
    // The hour still holds an unsettled fact, so the watermark stays at it.
    assert_eq!(report.watermark, T0 as i64);

    // Settling the pending fact still leaves the flagged one holding it.
    let (_, sent) = usage::build_batch(ACCOUNT, &next, 0, since(&rows), T0 + H + 3).unwrap();
    let response = IngestResponse {
        metered_since_by_resource: Default::default(),
        metered_since: None,
        watermark: None,
        credit: None,
        outcomes: vec![outcome(&sent[0].0, "accepted", None)],
    };
    let report = usage::apply_outcomes(
        &mut rows,
        &sent,
        &response,
        usage::BatchFields::default(),
        T0 + H + 4,
    )
    .unwrap();
    assert_eq!(report.watermark, T0 as i64);
    let meta = rows.usage_meta().unwrap();
    assert_eq!((meta.pending_facts, meta.flagged_facts), (0, 1));
    // The next drain has nothing to send and only the open hour to wait for.
    assert!(usage::pending_batch(&rows, 500).unwrap().is_empty());
}

#[test]
fn the_watermark_advances_through_hours_whose_facts_all_settled() {
    let mut rows = sealed_hour();
    let facts = usage::pending_batch(&rows, metering::MAX_INGEST_BATCH).unwrap();
    let (_, sent) = usage::build_batch(ACCOUNT, &facts, 0, since(&rows), T0 + H + 2).unwrap();
    let response = IngestResponse {
        metered_since_by_resource: Default::default(),
        metered_since: None,
        watermark: None,
        credit: None,
        outcomes: sent
            .iter()
            .map(|(id, _)| outcome(id, "accepted", None))
            .collect(),
    };
    let report = usage::apply_outcomes(
        &mut rows,
        &sent,
        &response,
        usage::BatchFields::default(),
        T0 + H + 4,
    )
    .unwrap();
    assert_eq!(report.watermark, (T0 + H) as i64);
    // This fixture has no stored bytes: an active storage gauge must keep
    // the drain armed even after every counter fact has settled.
    assert_eq!(rows.usage_meta().unwrap().fold.gauge_at_fold, 0);
    // The ledger is told the last complete hour on the next batch.
    let (batch, _) =
        usage::build_batch(ACCOUNT, &facts, report.watermark, since(&rows), T0 + H + 3).unwrap();
    assert_eq!(
        batch.watermark_through_hour.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    // Even with zero storage, future quiet hours need a drain to advance
    // the ledger watermark once it falls behind.
    assert_eq!(
        usage::next_drain_deadline(&rows, T0 + H + 3, true).unwrap(),
        Some(T0 + 2 * H + usage::DRAIN_SLACK_MS)
    );
}

#[test]
fn an_uninitialized_zero_gauge_with_no_work_clears_the_drain() {
    let rows = unmetered_account(0);
    assert_eq!(
        usage::next_drain_deadline(&rows, T0 + H, true).unwrap(),
        None
    );
}

#[test]
fn settled_storage_keeps_the_drain_armed_without_open_hours() {
    let mut rows = unmetered_account(600);
    request(&rows, T0 + 20 * MINUTE);
    usage::seal_and_fold(&mut rows, T0 + H + usage::DRAIN_SLACK_MS).unwrap();
    settle_all(&mut rows, T0 + H + usage::DRAIN_SLACK_MS + 1);
    assert!(usage::pending_batch(&rows, 500).unwrap().is_empty());
    assert_eq!(
        usage::next_drain_deadline(&rows, T0 + H + usage::DRAIN_SLACK_MS + 1, true).unwrap(),
        Some(T0 + 2 * H + usage::DRAIN_SLACK_MS)
    );
}

#[test]
fn quiet_storage_drains_emit_and_advance_the_watermark_every_hour() {
    let mut rows = unmetered_account(600);
    request(&rows, T0 + 20 * MINUTE);
    let first_drain = T0 + H + usage::DRAIN_SLACK_MS;
    usage::seal_and_fold(&mut rows, first_drain).unwrap();
    settle_all(&mut rows, first_drain + 1);
    assert_eq!(rows.usage_meta().unwrap().watermark, (T0 + H) as i64);

    // No further requests touch the account; only scheduled drains fold storage.
    for hour in 1..=2 {
        let deadline = T0 + (hour + 1) * H + usage::DRAIN_SLACK_MS;
        let previous = T0 + hour * H + usage::DRAIN_SLACK_MS + 1;
        assert_eq!(
            usage::next_drain_deadline(&rows, previous, true).unwrap(),
            Some(deadline)
        );
        usage::set_drain_deadline(&rows, Some(deadline)).unwrap();
        assert!(usage::drain_due(&rows, deadline).unwrap());
        let report = usage::seal_and_fold(&mut rows, deadline).unwrap();
        assert_eq!(report.facts_added, 1);
        assert_eq!(
            fact_keys(&rows),
            vec![(
                format!("r2_storage_byte_hours@{}", T0 + hour * H),
                "600".into(),
                usage::FACT_PENDING
            )]
        );
        settle_all(&mut rows, deadline + 1);
        assert!(usage::pending_batch(&rows, 500).unwrap().is_empty());
        assert_eq!(
            rows.usage_meta().unwrap().watermark,
            (T0 + (hour + 1) * H) as i64
        );
    }
}

#[test]
fn a_drain_without_progress_backs_off_instead_of_spinning() {
    let rows = sealed_hour();
    let now = T0 + H + 2;
    assert_eq!(
        usage::next_drain_deadline(&rows, now, true).unwrap(),
        Some(now)
    );
    assert_eq!(
        usage::next_drain_deadline(&rows, now, false).unwrap(),
        Some(now + usage::DRAIN_RETRY_MS)
    );
}

#[test]
fn usage_bookkeeping_rows_are_metered_but_stay_out_of_the_route_counters() {
    let rows = account_rows(T0);
    let before = rows.counting().counters().snapshot();
    usage::record_counts(
        &rows,
        MeterDelta {
            do_requests: 1,
            ..MeterDelta::default()
        },
        T0 + 1,
    )
    .unwrap();
    let after = rows.counting().counters().snapshot();
    assert_eq!(after.rows_written, before.rows_written);
    assert_eq!(after.rows_read, before.rows_read);
    let metered = rows.counting().counters().metered_usage();
    assert!(metered.do_sql_rows_written > before.rows_written);
}

fn since(rows: &SqlRows<Sqlite>) -> Option<i64> {
    rows.usage_meta()
        .unwrap()
        .origin
        .map(|origin| origin.metered_since)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
struct FactRow {
    fact_key: String,
    quantity: String,
    kind: String,
    supersedes: Option<String>,
    reason: Option<String>,
}

fn facts(rows: &SqlRows<Sqlite>) -> Vec<FactRow> {
    rows.counting()
        .query_typed::<FactRow>(
            "SELECT fact_key,quantity,kind,supersedes,reason FROM v2_usage_facts ORDER BY fact_key",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(Tracked::into_inner)
        .collect()
}

fn fact(rows: &SqlRows<Sqlite>, key: &str) -> Option<FactRow> {
    facts(rows).into_iter().find(|row| row.fact_key == key)
}

const MINUTE: u64 = 60 * 1000;

/// An account whose `used_bytes` register holds `used_bytes` and on which
/// nothing has been metered yet. The register is written with no request
/// clock, so the storage fold does not see it.
fn unmetered_account(used_bytes: u64) -> SqlRows<Sqlite> {
    let mut rows = account_rows(0);
    rows.apply(&[Effect::UpdateRegisters(Registers {
        used_bytes,
        quota_bytes: 1_000_000_000,
        account_generation: 1,
        ..Registers::default()
    })])
    .unwrap();
    assert_eq!(rows.usage_meta().unwrap(), usage::UsageMeta::default());
    rows
}

fn request(rows: &SqlRows<Sqlite>, now: u64) {
    usage::flush_request(
        rows,
        MeterDelta {
            do_requests: 1,
            ..MeterDelta::default()
        },
        now,
        now,
        Default::default(),
        false,
    )
    .unwrap();
}

fn settle_all(rows: &mut SqlRows<Sqlite>, now: u64) -> usage::OutcomeReport {
    let pending = usage::pending_batch(rows, metering::MAX_INGEST_BATCH).unwrap();
    let (_, sent) = usage::build_batch(ACCOUNT, &pending, 0, since(rows), now).unwrap();
    let response = IngestResponse {
        metered_since_by_resource: Default::default(),
        outcomes: sent
            .iter()
            .map(|(id, _)| outcome(id, "accepted", None))
            .collect(),
        metered_since: None,
        watermark: None,
        credit: None,
    };
    usage::apply_outcomes(rows, &sent, &response, usage::BatchFields::default(), now).unwrap()
}

#[test]
fn storage_fold_starts_at_metered_since_not_at_its_first_call() {
    let mut rows = unmetered_account(600);
    // The first metered request, 20 minutes into the hour, records the start.
    let start = T0 + 20 * MINUTE;
    request(&rows, start);
    assert_eq!(since(&rows), Some(start as i64));
    // No used_bytes change and no drain until two hours later.
    usage::seal_and_fold(&mut rows, T0 + 2 * H + 5).unwrap();
    let first = fact(&rows, &format!("r2_storage_byte_hours@{T0}"))
        .expect("the partial first hour is emitted");
    // 40 minutes at 600 bytes.
    assert_eq!(first.quantity, "400");
    assert_eq!(
        first.reason.as_deref(),
        Some("metering began at 2026-01-01T00:20:00Z; this hour is measured from that instant")
    );
    let second = fact(&rows, &format!("r2_storage_byte_hours@{}", T0 + H)).unwrap();
    assert_eq!((second.quantity.as_str(), second.reason), ("600", None));
    // Every meter's fact for that hour says it is partial, not only storage.
    let requests = fact(&rows, &format!("do_requests@{T0}")).unwrap();
    assert!(requests
        .reason
        .is_some_and(|reason| reason.contains("2026-01-01T00:20:00Z")));
}

#[test]
fn metered_since_is_set_once_and_cannot_be_moved() {
    let rows = unmetered_account(0);
    request(&rows, T0 + 5 * MINUTE);
    request(&rows, T0 + 2 * H);
    assert_eq!(since(&rows), Some((T0 + 5 * MINUTE) as i64));
    let meta = rows.usage_meta().unwrap();
    assert_eq!(meta.origin.unwrap().source, usage::ORIGIN_FIRST_REQUEST);
    // The storage refuses to move or remove it.
    for statement in [
        "UPDATE v2_usage_origin SET metered_since=0",
        "DELETE FROM v2_usage_origin",
    ] {
        let error = rows.counting().exec_direct(statement, &[]).unwrap_err();
        assert!(error.contains("metered_since is set once"), "{error}");
    }
    // A staged operator value arriving later is inert.
    usage::stage_operator_input(&rows, T0 as i64, None).unwrap();
    request(&rows, T0 + 3 * H);
    assert_eq!(since(&rows), Some((T0 + 5 * MINUTE) as i64));
}

#[test]
fn a_new_account_takes_its_first_request_even_while_an_override_is_staged() {
    let rows = unmetered_account(0);
    usage::stage_operator_input(&rows, T0 as i64, Some((T0 as i64, 0))).unwrap();
    request(&rows, T0 + 7 * MINUTE);
    let origin = rows.usage_meta().unwrap().origin.unwrap();
    assert_eq!(origin.metered_since, (T0 + 7 * MINUTE) as i64);
    assert_eq!(origin.source, usage::ORIGIN_FIRST_REQUEST);
    assert_eq!(origin.reseat, None);
}

#[test]
fn metered_since_is_sent_at_second_precision_truncated() {
    let mut rows = unmetered_account(0);
    // 00:20:16.987: the milliseconds are dropped, never rounded up.
    request(&rows, T0 + 20 * MINUTE + 16_987);
    usage::seal_and_fold(&mut rows, T0 + H + 1).unwrap();
    let pending = usage::pending_batch(&rows, 500).unwrap();
    let (batch, _) = usage::build_batch(ACCOUNT, &pending, 0, since(&rows), T0 + H + 2).unwrap();
    // Exactly the ledger's instant form (`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`);
    // anything else rejects the whole batch there.
    assert_eq!(batch.metered_since.as_deref(), Some("2026-01-01T00:20:16Z"));
    let wire = serde_json::to_value(&batch).unwrap();
    assert_eq!(wire["meteredSince"], "2026-01-01T00:20:16Z");
}

#[test]
fn the_watermark_holds_at_the_hour_of_metered_since_until_its_facts_settle() {
    let mut rows = unmetered_account(600);
    request(&rows, T0 + 20 * MINUTE);
    usage::seal_and_fold(&mut rows, T0 + H + 1).unwrap();
    let meta = rows.usage_meta().unwrap();
    // The hour containing the start still has unsettled facts.
    assert_eq!(meta.watermark, T0 as i64);
    let pending = usage::pending_batch(&rows, 500).unwrap();
    let (batch, _) =
        usage::build_batch(ACCOUNT, &pending, meta.watermark, since(&rows), T0 + H + 2).unwrap();
    // Nothing is claimed: the only hour before the watermark ends at T0,
    // before metering began.
    assert_eq!(batch.watermark_through_hour, None);
    let report = settle_all(&mut rows, T0 + H + 3);
    assert_eq!(report.watermark, (T0 + H) as i64);
    let (batch, _) = usage::build_batch(
        ACCOUNT,
        &pending,
        report.watermark,
        since(&rows),
        T0 + H + 4,
    )
    .unwrap();
    assert_eq!(
        batch.watermark_through_hour.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
}

fn ack(outcome: &str, stored: &str) -> Option<metering::BatchAck> {
    Some(metering::BatchAck {
        relabeled_complete_hours: None,
        outcome: outcome.into(),
        stored: Some(stored.into()),
    })
}

/// Apply one reply to an hour of settled-on-arrival facts, with the given
/// acknowledgements, and return the report and the `/state` usage view.
fn reply(
    rows: &mut SqlRows<Sqlite>,
    now: u64,
    metered_since: Option<metering::BatchAck>,
    watermark: Option<metering::BatchAck>,
) -> (usage::OutcomeReport, serde_json::Value) {
    request(rows, now - H);
    usage::seal_and_fold(rows, now).unwrap();
    let meta = rows.usage_meta().unwrap();
    let pending = usage::pending_batch(rows, 500).unwrap();
    let (batch, sent) =
        usage::build_batch(ACCOUNT, &pending, meta.watermark, since(rows), now).unwrap();
    assert!(
        batch.metered_since.is_some(),
        "every batch carries meteredSince"
    );
    let response = IngestResponse {
        metered_since_by_resource: Default::default(),
        outcomes: sent
            .iter()
            .map(|(id, _)| outcome(id, "accepted", None))
            .collect(),
        metered_since,
        watermark,
        credit: None,
    };
    let report =
        usage::apply_outcomes(rows, &sent, &response, usage::BatchFields::of(&batch), now).unwrap();
    (report, usage::usage_summary(rows).unwrap())
}

#[test]
fn a_refused_metered_since_is_recorded_and_the_facts_still_settle() {
    let mut rows = unmetered_account(0);
    request(&rows, T0 + 20 * MINUTE);
    let start = since(&rows);
    // First batch: recorded.
    let (report, state) = reply(
        &mut rows,
        T0 + H + 1,
        ack("recorded", "2026-01-01T00:20:00Z"),
        None,
    );
    assert_eq!(report.metered_since_outcome.as_deref(), Some("recorded"));
    assert_eq!(state["ledger_metered_since"]["outcome"], "recorded");
    assert_eq!(state["ledger_metered_since"]["incident"], false);
    // Unchanged is normal.
    let (_, state) = reply(
        &mut rows,
        T0 + 2 * H + 1,
        ack("unchanged", "2026-01-01T00:20:00Z"),
        None,
    );
    assert_eq!(state["ledger_metered_since"]["outcome"], "unchanged");
    // Refused: an incident on /state with the ledger's value, but every fact
    // settles and engram keeps its own value.
    let (report, state) = reply(
        &mut rows,
        T0 + 3 * H + 1,
        ack("refused", "2025-12-31T23:00:00Z"),
        None,
    );
    assert!(report.settled > 0);
    assert_eq!((report.flagged, report.retry), (0, 0));
    assert_eq!(state["pending_facts"], 0);
    assert_eq!(state["ledger_metered_since"]["outcome"], "refused");
    assert_eq!(
        state["ledger_metered_since"]["stored"],
        "2025-12-31T23:00:00Z"
    );
    assert_eq!(state["ledger_metered_since"]["incident"], true);
    assert_eq!(since(&rows), start);
    assert_eq!(state["metered_since_iso"], "2026-01-01T00:20:00Z");
    // A reply without the field still reports "absent" for the attempt,
    // but does not erase the last meaningful acknowledgement from state.
    let (report, state) = reply(&mut rows, T0 + 4 * H + 1, None, None);
    assert_eq!(report.metered_since_outcome.as_deref(), Some("absent"));
    assert_eq!(state["ledger_metered_since"]["outcome"], "refused");
    assert_eq!(
        state["ledger_metered_since"]["stored"],
        "2025-12-31T23:00:00Z"
    );
}

#[test]
fn zero_storage_can_send_empty_watermark_batches_without_requests() {
    let mut rows = unmetered_account(0);
    request(&rows, T0 + 20 * MINUTE);
    usage::seal_and_fold(&mut rows, T0 + H + usage::DRAIN_SLACK_MS).unwrap();
    settle_all(&mut rows, T0 + H + usage::DRAIN_SLACK_MS + 1);
    for hour in 1..=2 {
        let now = T0 + (hour + 1) * H + usage::DRAIN_SLACK_MS;
        assert_eq!(
            usage::next_drain_deadline(&rows, now - H, true).unwrap(),
            Some(now)
        );
        let sealed = usage::seal_and_fold(&mut rows, now).unwrap();
        assert_eq!(sealed.facts_added, 0);
        let meta = rows.usage_meta().unwrap();
        assert!(usage::watermark_needs_ack(&meta));
        let (batch, sent) =
            usage::build_batch(ACCOUNT, &[], meta.watermark, since(&rows), now).unwrap();
        assert!(batch.events.is_empty());
        assert!(sent.is_empty());
        assert_eq!(
            batch.account_id,
            metering::account_ulid([
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ])
        );
        let response = IngestResponse {
            metered_since_by_resource: Default::default(),
            outcomes: vec![],
            watermark: ack("applied", &batch.watermark_through_hour.clone().unwrap()),
            credit: None,
            metered_since: ack("unchanged", &batch.metered_since.clone().unwrap()),
        };
        usage::apply_outcomes(
            &mut rows,
            &sent,
            &response,
            usage::BatchFields::of(&batch),
            now,
        )
        .unwrap();
        assert!(!usage::watermark_needs_ack(&rows.usage_meta().unwrap()));
    }
}

#[test]
fn null_stored_and_not_applied_are_decoded_and_recorded_without_losing_facts() {
    let response: IngestResponse = serde_json::from_value(serde_json::json!({
        "outcomes": [],
        "meteredSince": {"outcome": "recorded", "stored": null},
        "watermark": {"outcome": "not_applied", "stored": null}
    }))
    .unwrap();
    assert_eq!(response.metered_since.as_ref().unwrap().stored, None);
    assert_eq!(response.watermark.as_ref().unwrap().stored, None);
    let mut rows = unmetered_account(0);
    request(&rows, T0 + 20 * MINUTE);
    usage::seal_and_fold(&mut rows, T0 + H + 1).unwrap();
    settle_all(&mut rows, T0 + H + 2);
    usage::seal_and_fold(&mut rows, T0 + 2 * H + 1).unwrap();
    let meta = rows.usage_meta().unwrap();
    let pending = usage::pending_batch(&rows, 500).unwrap();
    let (batch, sent) = usage::build_batch(
        ACCOUNT,
        &pending,
        meta.watermark,
        since(&rows),
        T0 + 2 * H + 1,
    )
    .unwrap();
    let response = IngestResponse {
        metered_since_by_resource: Default::default(),
        outcomes: sent
            .iter()
            .map(|(id, _)| outcome(id, "accepted", None))
            .collect(),
        ..response
    };
    let report = usage::apply_outcomes(
        &mut rows,
        &sent,
        &response,
        usage::BatchFields::of(&batch),
        T0 + 2 * H + 2,
    )
    .unwrap();
    assert_eq!(report.retry, 0);
    let state = usage::usage_summary(&rows).unwrap();
    assert_eq!(state["ledger_metered_since"]["outcome"], "recorded");
    assert!(state["ledger_metered_since"]["stored"].is_null());
    assert_eq!(state["ledger_watermark"]["outcome"], "not_applied");
    assert!(state["ledger_watermark"]["stored"].is_null());
    assert_eq!(state["ledger_watermark"]["incident"], true);
}

#[test]
fn ledger_watermark_acknowledgements_flag_a_ledger_ahead_of_the_producer() {
    let mut rows = unmetered_account(0);
    request(&rows, T0 + 20 * MINUTE);
    // The first batch claims no hour, so there is nothing to acknowledge.
    let (_, state) = reply(&mut rows, T0 + H + 1, None, None);
    assert_eq!(
        state["ledger_watermark"]["outcome"],
        serde_json::Value::Null
    );
    assert_eq!(state["emitted_watermark"], (T0 + H) as i64);
    // Applied: the ledger holds the hour sent (00:00, the hour before
    // engram's watermark once this batch settles at 02:00).
    let (report, state) = reply(
        &mut rows,
        T0 + 2 * H + 1,
        None,
        ack("applied", "2026-01-01T00:00:00Z"),
    );
    assert_eq!(report.watermark_outcome.as_deref(), Some("applied"));
    assert_eq!(state["ledger_watermark"]["incident"], false);
    assert_eq!(state["emitted_watermark"], (T0 + 2 * H) as i64);
    // Behind, holding an hour engram has itself passed: normal.
    let (_, state) = reply(
        &mut rows,
        T0 + 3 * H + 1,
        None,
        ack("behind", "2026-01-01T02:00:00Z"),
    );
    assert_eq!(state["ledger_watermark"]["outcome"], "behind");
    assert_eq!(state["ledger_watermark"]["incident"], false);
    // Behind, holding an hour engram has not settled: an incident.
    let (report, state) = reply(
        &mut rows,
        T0 + 4 * H + 1,
        None,
        ack("behind", "2026-01-01T09:00:00Z"),
    );
    assert!(report.watermark_incident);
    assert_eq!(state["ledger_watermark"]["stored"], "2026-01-01T09:00:00Z");
    assert_eq!(state["ledger_watermark"]["incident"], true);
    assert_eq!(state["pending_facts"], 0);
    // No acknowledgement at all: "absent", and the incident clears.
    let (_, state) = reply(&mut rows, T0 + 5 * H + 1, None, None);
    assert_eq!(state["ledger_watermark"]["outcome"], "absent");
    assert_eq!(state["ledger_watermark"]["incident"], false);
}

/// Deploy of the metering Worker in these tests: 00:27:16.
const DEPLOY: u64 = T0 + 27 * MINUTE + 16_000;
const GAUGE: u64 = 36_000;

/// An account metered before `metered_since` existed, like the first live
/// account: the fold started late, at a drain five minutes into hour 1, and
/// every fact through hour 2 has settled (the buffer is empty).
fn legacy_account() -> SqlRows<Sqlite> {
    let rows = unmetered_account(GAUGE);
    rows.counting()
        .exec_direct(
            "INSERT INTO v2_usage_meta(id,watermark,open_floor,pending_facts,flagged_facts,fold_initialized,last_fold_hour,gauge_at_fold,gauge_changed_at,pending_byte_ms) VALUES (1,?,?,0,0,1,?,?,?,'0')",
            &[
                SqlParam::Integer((T0 + 3 * H) as i64),
                SqlParam::Integer((T0 + 3 * H) as i64),
                SqlParam::Integer((T0 + 3 * H) as i64),
                SqlParam::Integer(GAUGE as i64),
                SqlParam::Integer((T0 + 3 * H + 5 * MINUTE) as i64),
            ],
        )
        .unwrap();
    rows
}

#[test]
fn an_existing_account_without_an_override_takes_its_earliest_evidence() {
    let rows = legacy_account();
    let fold = rows.usage_meta().unwrap().fold;
    request(&rows, T0 + 3 * H + 10 * MINUTE);
    let meta = rows.usage_meta().unwrap();
    let origin = meta.origin.unwrap();
    // The ledger was told hour 2 is complete; nothing earlier is known.
    assert_eq!(origin.metered_since, (T0 + 2 * H) as i64);
    assert_eq!(origin.source, usage::ORIGIN_EARLIEST_EVIDENCE);
    assert_eq!(meta.fold, fold, "a started fold is left alone");
    assert!(facts(&rows).is_empty());
}

#[test]
fn an_operator_value_later_than_the_evidence_is_refused() {
    let rows = legacy_account();
    usage::stage_operator_input(&rows, (T0 + 3 * H) as i64, None).unwrap();
    request(&rows, T0 + 3 * H + 10 * MINUTE);
    let origin = rows.usage_meta().unwrap().origin.unwrap();
    assert_eq!(origin.metered_since, (T0 + 2 * H) as i64);
    assert!(origin.source.contains("refused"), "{}", origin.source);
}

#[test]
fn without_the_reseat_opt_in_setting_metered_since_reseats_nothing() {
    let rows = legacy_account();
    let fold = rows.usage_meta().unwrap().fold;
    usage::stage_operator_input(&rows, DEPLOY as i64, None).unwrap();
    request(&rows, T0 + 3 * H + 10 * MINUTE);
    let meta = rows.usage_meta().unwrap();
    let origin = meta.origin.unwrap();
    assert_eq!(origin.metered_since, DEPLOY as i64);
    assert_eq!(origin.source, usage::ORIGIN_OPERATOR);
    assert_eq!(origin.reseat, None);
    assert_eq!(meta.fold, fold);
    assert!(facts(&rows).is_empty(), "{:?}", facts(&rows));
}

#[test]
fn the_reseat_opt_in_backfills_the_gap_and_corrects_the_late_first_hour() {
    let rows = legacy_account();
    usage::stage_operator_input(&rows, DEPLOY as i64, Some(((T0 + H) as i64, GAUGE))).unwrap();
    request(&rows, T0 + 3 * H + 10 * MINUTE);
    let origin = rows.usage_meta().unwrap().origin.unwrap();
    assert_eq!(origin.metered_since, DEPLOY as i64);
    assert!(
        origin
            .reseat
            .as_deref()
            .is_some_and(|r| r.starts_with("applied")),
        "{:?}",
        origin.reseat
    );
    let buffered = facts(&rows);
    assert_eq!(buffered.len(), 2, "{buffered:?}");
    // Hour 0, from 00:27:16: 32 min 44 s = 1964 s at 36000 bytes.
    let late = fact(&rows, &format!("r2_storage_byte_hours@{T0}")).unwrap();
    assert_eq!(late.kind, "emission");
    assert_eq!(late.quantity, "19640");
    let reason = late.reason.unwrap();
    assert!(
        reason.contains("metering began at 2026-01-01T00:27:16Z"),
        "{reason}"
    );
    assert!(reason.contains("late fact"), "{reason}");
    // Hour 1 was sent covering only 01:05 to 02:00; restated as a full hour.
    let supersedes = format!("r2_storage_byte_hours@{}", T0 + H);
    let correction = fact(&rows, &format!("{supersedes}#reseat")).unwrap();
    assert_eq!(correction.kind, "correction");
    assert_eq!(correction.quantity, "36000");
    assert_eq!(correction.supersedes.as_deref(), Some(supersedes.as_str()));
    assert!(correction.reason.unwrap().starts_with("correction: "));

    // On the wire: the correction supersedes the emission's factId, and its
    // own id is that id plus the suffix, as the ledger expects.
    let pending = usage::pending_batch(&rows, 500).unwrap();
    let (batch, _) =
        usage::build_batch(ACCOUNT, &pending, 0, since(&rows), T0 + 3 * H + 11 * MINUTE).unwrap();
    let wire = batch
        .events
        .iter()
        .find(|event| event.kind == "correction")
        .unwrap();
    let emission_id = format!(
        "engram:r2_storage_byte_hours:{}:2026-01-01T01",
        batch.events[0].account_id
    );
    assert_eq!(wire.supersedes.as_deref(), Some(emission_id.as_str()));
    assert_eq!(wire.fact_id, format!("{emission_id}:reseat"));
    assert_eq!(wire.period_start, "2026-01-01T01:00:00Z");
    assert_eq!(batch.metered_since.as_deref(), Some("2026-01-01T00:27:16Z"));
}

#[test]
fn the_reseat_is_refused_when_the_gauge_disagrees_with_the_fold() {
    let rows = legacy_account();
    usage::stage_operator_input(&rows, DEPLOY as i64, Some(((T0 + H) as i64, GAUGE + 1))).unwrap();
    request(&rows, T0 + 3 * H + 10 * MINUTE);
    let origin = rows.usage_meta().unwrap().origin.unwrap();
    assert_eq!(origin.metered_since, DEPLOY as i64);
    assert!(
        origin
            .reseat
            .as_deref()
            .is_some_and(|r| r.starts_with("refused: supplied gauge")),
        "{:?}",
        origin.reseat
    );
    assert!(facts(&rows).is_empty());
}

#[test]
fn terminal_usage_seals_only_the_elapsed_partial_hour() {
    let mut rows = account_rows(T0);
    rows.apply(&[Effect::UpdateRegisters(Registers {
        used_bytes: 3600,
        quota_bytes: 10000,
        ..Registers::default()
    })])
    .unwrap();
    usage::flush_request(
        &rows,
        MeterDelta {
            r2_class_b_ops: 7,
            ..Default::default()
        },
        T0,
        T0,
        Default::default(),
        false,
    )
    .unwrap();
    usage::seal_for_purge(&mut rows, T0 + H / 2).unwrap();
    let facts = fact_keys(&rows);
    assert!(facts
        .iter()
        .any(|(key, quantity, _)| key == &format!("r2_class_b_ops@{T0}") && quantity == "7"));
    assert!(
        facts.iter().any(
            |(key, quantity, _)| key == &format!("r2_storage_byte_hours@{T0}")
                && quantity == "1800"
        ),
        "partial storage is the elapsed integral, not a whole-hour charge: {facts:?}"
    );
    assert_eq!(
        rows.usage_meta().unwrap().watermark,
        T0 as i64,
        "purge cannot claim the current hour is already complete"
    );
    usage::seal_for_purge(&mut rows, T0 + H / 2).unwrap();
    assert_eq!(
        fact_keys(&rows),
        facts,
        "a terminal snapshot is retry-idempotent"
    );
}

#[test]
fn purge_wipe_pages_are_bounded_and_resume_without_skipping_rows() {
    for size in [5_000, 50_000] {
        let rows = account_rows(T0);
        rows.counting()
            .exec_direct(
                "CREATE TABLE v2_wipe_fixture (id INTEGER PRIMARY KEY, value TEXT)",
                &[],
            )
            .unwrap();
        rows.counting().exec_direct("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<?) INSERT INTO v2_wipe_fixture SELECT x,'payload' FROM n", &[SqlParam::Integer(size)]).unwrap();
        let mut progress = purge_rows::WipeProgress::default();
        let mut pages = 0;
        while !progress.sql_done {
            // This host backend reports SQLite changes(), which retains the
            // preceding DML count through DDL. Clear that count so dropping
            // the purge trigger cannot be mistaken for fixture insertions.
            rows.counting()
                .exec_direct("DELETE FROM v2_wipe_fixture WHERE id<0", &[])
                .unwrap();
            let before = rows
                .counting()
                .counters()
                .metered_usage()
                .do_sql_rows_written;
            purge_rows::wipe_sql_page(&rows, &mut progress).unwrap();
            let written = rows
                .counting()
                .counters()
                .metered_usage()
                .do_sql_rows_written
                - before;
            assert!(
                written <= purge_rows::WIPE_ROWS_PER_SLICE as u64,
                "one wipe page wrote {written} rows for size {size}"
            );
            // A serialized checkpoint models a new object instance resuming.
            progress = serde_json::from_str(&serde_json::to_string(&progress).unwrap()).unwrap();
            pages += 1;
            assert!(pages < 250);
        }
        assert!(pages >= (size as usize).div_ceil(purge_rows::WIPE_ROWS_PER_SLICE));
        let residue = rows
            .counting()
            .query_typed::<serde_json::Value>("SELECT id FROM v2_wipe_fixture LIMIT 1", &[])
            .unwrap();
        assert!(residue.is_empty());
    }
}

#[test]
fn genesis_does_not_prepare_unused_receipt_or_session_bookkeeping() {
    let rows = account_rows(T0);
    let absent = rows.counting().query_typed::<serde_json::Value>("SELECT name FROM sqlite_master WHERE name IN ('v2_receipt_deadline','v2_session_objects')", &[]).unwrap();
    assert!(
        absent.is_empty(),
        "genesis must not prepare receipt/session storage it does not use"
    );
    rows.record_receipt_deadline(T0 + H).unwrap();
    let present = rows.counting().query_typed::<serde_json::Value>("SELECT name FROM sqlite_master WHERE name IN ('v2_receipt_deadline','v2_session_objects')", &[]).unwrap();
    assert_eq!(present.len(), 1);
    assert_eq!(present[0]["name"], "v2_receipt_deadline");
}

#[test]
fn corrupt_usage_counter_is_refused_without_deleting_open_hour() {
    let mut rows = account_rows(T0);
    rows.counting()
        .exec_usage(
            "INSERT INTO v2_usage_open VALUES(?, -1,0,0,0,0,0,0)",
            &[SqlParam::Integer(T0 as i64)],
        )
        .unwrap();
    assert_eq!(
        usage::seal_and_fold(&mut rows, T0 + H),
        Err(RowsError::Storage("negative_usage_quantity".into()))
    );
    assert_eq!(
        rows.counting()
            .query_usage::<serde_json::Value>("SELECT hour FROM v2_usage_open", &[])
            .unwrap()
            .len(),
        1
    );
}

fn product_transition(
    rows: &SqlRows<Sqlite>,
    live: u64,
    pending: u64,
    abandoned: u64,
    deleting: u64,
    uploaded: u64,
) -> R<()> {
    rows.atomic(|| {
        #[derive(serde::Deserialize)]
        struct Uploaded { uploaded_bytes: u64 }
        let before = rows.counting().query_typed::<Uploaded>("SELECT uploaded_bytes FROM v2_registers WHERE id=1", &[]).map_err(RowsError::Storage)?.first().map_or(0, |r| r.uploaded_bytes);
        let mut page = rows.fork();
        let mut registers = page.registers()?;
        registers.used_bytes = live + pending + abandoned + deleting;
        page.apply(&[Effect::UpdateRegisters(registers)])?;
        rows.counting().exec_direct("UPDATE v2_registers SET v3_ready=1,claimed_bytes=?,pending_claim_bytes=?,abandoned_kept_bytes=?,deleting_bytes=?,uploaded_bytes=? WHERE id=1", &[SqlParam::Integer((live + pending + abandoned + deleting) as i64),SqlParam::Integer(pending as i64),SqlParam::Integer(abandoned as i64),SqlParam::Integer(deleting as i64),SqlParam::Integer(uploaded as i64)]).map_err(RowsError::Storage)?;
        usage::product::v3_changed(rows, before)
    })
}

fn product_fact(rows: &SqlRows<Sqlite>, resource: &str, hour: u64) -> Option<String> {
    fact_keys(rows)
        .into_iter()
        .find(|(key, _, _)| *key == format!("{resource}@{hour}"))
        .map(|(_, quantity, _)| quantity)
}

#[test]
fn product_live_integral_activation_boundary_idle_and_mid_hour_change_are_exact() {
    let mut rows = account_rows(T0);
    // Pending, abandoned and deleting claims, wrappers and unspent allotments
    // must all be excluded from the live-byte integral.
    let mut registers = rows.registers().unwrap();
    registers.used_bytes = 201;
    registers.wrapper_bytes = 13;
    rows.apply(&[Effect::UpdateRegisters(registers)]).unwrap();
    rows.counting().exec_direct(
        "UPDATE v2_registers SET v3_ready=1,unspent_allotment=17,claimed_bytes=171,pending_claim_bytes=19,abandoned_kept_bytes=23,deleting_bytes=29 WHERE id=1",
        &[],
    ).unwrap();
    rows = rows
        .with_product_meters(true, true)
        .with_request_time(T0 + H / 4);
    rows.atomic(|| usage::product::activate(&rows, T0 + H / 4))
        .unwrap();
    rows.set_request_time(T0 + H / 2);
    rows.atomic(|| {
        rows.counting().exec_direct(
            "UPDATE v2_registers SET used_bytes=used_bytes+200,claimed_bytes=claimed_bytes+200 WHERE id=1",
            &[],
        ).map_err(RowsError::Storage)?;
        usage::product::v3_changed(&rows, 0)
    }).unwrap();
    usage::seal_and_fold(&mut rows, T0 + 2 * H).unwrap();
    assert_eq!(
        product_fact(&rows, "stored_live_byte_hours", T0),
        Some("175".into())
    );
    assert_eq!(
        product_fact(&rows, "stored_live_byte_hours", T0 + H),
        Some("300".into())
    );
    let starts = usage::product::starts_to_send(&rows).unwrap();
    assert_eq!(starts.len(), 4);
    assert!(starts
        .values()
        .all(|start| *start == metering::iso_timestamp((T0 + H / 4) as i64)));
    assert_eq!(
        rows.usage_meta().unwrap().watermark,
        T0 as i64,
        "product fact holds completeness"
    );

    rows.set_request_time(T0 + 2 * H + H / 2);
    rows.atomic(|| {
        rows.counting()
            .exec_direct(
                "UPDATE v2_registers SET deleting_bytes=deleting_bytes+200 WHERE id=1",
                &[],
            )
            .map_err(RowsError::Storage)?;
        usage::product::v3_changed(&rows, 0)
    })
    .unwrap();
    usage::seal_and_fold(&mut rows, T0 + 3 * H).unwrap();
    assert_eq!(
        product_fact(&rows, "stored_live_byte_hours", T0 + 2 * H),
        Some("200".into())
    );
}

#[test]
fn product_live_storage_does_not_discard_a_long_idle_gap() {
    let mut rows = account_rows(T0).with_product_meters(true, true);
    product_transition(&rows, 7, 0, 0, 0, 7).unwrap();
    usage::seal_and_fold(&mut rows, T0 + 722 * H).unwrap();
    assert_eq!(
        product_fact(&rows, "stored_live_byte_hours", T0),
        Some("7".into())
    );
    assert_eq!(
        product_fact(&rows, "stored_live_byte_hours", T0 + 721 * H),
        Some("7".into())
    );
    assert_eq!(
        fact_keys(&rows)
            .iter()
            .filter(|(key, _, _)| key.starts_with("stored_live_byte_hours@"))
            .count(),
        722
    );
}

#[test]
fn product_uploads_count_physical_materialization_once_not_reuse_or_expiry() {
    let mut rows = account_rows(T0).with_product_meters(true, true);
    product_transition(&rows, 31, 40, 0, 0, 0).unwrap();
    // A reservation/claim is not an uploaded-byte product event.
    assert_eq!(
        usage::product::summary(&rows).unwrap()["uploaded_bytes"]["quantity"],
        serde_json::Value::Null
    );
    rows.set_request_time(T0 + H + 10);
    product_transition(&rows, 48, 23, 0, 0, 17).unwrap();
    product_transition(&rows, 48, 23, 0, 0, 17).unwrap();
    product_transition(&rows, 48, 0, 23, 0, 17).unwrap();
    // Reusing an already-live source leaves the upload register unchanged.
    product_transition(&rows, 48, 0, 23, 0, 17).unwrap();
    usage::seal_and_fold(&mut rows, T0 + 2 * H).unwrap();
    assert_eq!(product_fact(&rows, "uploaded_bytes", T0), None);
    assert_eq!(
        product_fact(&rows, "uploaded_bytes", T0 + H),
        Some("17".into())
    );
}

#[test]
fn product_effect_rollback_leaves_no_uploaded_bytes_or_live_level_change() {
    let rows = account_rows(T0).with_product_meters(true, true);
    product_transition(&rows, 0, 17, 0, 0, 0).unwrap();
    let result: R<()> = rows.atomic(|| {
        product_transition(&rows, 17, 0, 0, 0, 17)?;
        Err(RowsError::Conflict("roll back counting transaction".into()))
    });
    assert!(result.is_err());
    let state = usage::product::summary(&rows).unwrap();
    assert_eq!(state["uploaded_bytes"]["quantity"], serde_json::Value::Null);
    assert_eq!(state["stored_live_byte_hours"]["quantity"], "0");
}

#[test]
fn product_gate_off_has_no_rows_state_facts_or_coverage_map() {
    let mut rows = account_rows(T0);
    product_transition(&rows, 17, 0, 0, 0, 17).unwrap();
    usage::seal_and_fold(&mut rows, T0 + H).unwrap();
    assert!(usage::product::starts_to_send(&rows).unwrap().is_empty());
    assert!(fact_keys(&rows)
        .iter()
        .all(|(key, _, _)| !key.starts_with("uploaded_bytes")
            && !key.starts_with("stored_live_byte_hours")));
    let meta = rows.counting().query_typed::<serde_json::Value>("SELECT name FROM sqlite_master WHERE name LIKE 'v2_usage_product%' OR name='v2_usage_live'", &[]).unwrap();
    assert!(
        meta.is_empty(),
        "gate off does not initialize product schema/state"
    );
    let (batch, _) = usage::build_batch(ACCOUNT, &[], T0 as i64, since(&rows), T0 + H).unwrap();
    assert!(serde_json::to_value(batch)
        .unwrap()
        .get("meteredSinceByResource")
        .is_none());
}

#[test]
fn product_coverage_is_immutable_and_settles_explicit_null_refusal() {
    let mut rows = account_rows(T0).with_product_meters(true, true);
    rows.atomic(|| usage::product::activate(&rows, T0)).unwrap();
    let starts = usage::product::starts_to_send(&rows).unwrap();
    assert_eq!(starts.len(), 4);
    assert!(rows
        .counting()
        .exec_usage(
            "UPDATE v2_usage_product_origin SET metered_since=? WHERE resource='uploaded_bytes'",
            &[((T0 + H) as i64).into()]
        )
        .is_err());
    let response: IngestResponse = serde_json::from_value(serde_json::json!({
        "outcomes": [], "meteredSinceByResource": {
            "uploaded_bytes": {"outcome":"recorded","stored":starts["uploaded_bytes"],"relabeledCompleteHours":2},
            "restored_bytes": {"outcome":"refused","stored":null},
            "restore_ops": {"outcome":"unchanged","stored":"2020-01-01T00:00:00Z"}
        }
    })).unwrap();
    usage::apply_outcomes(
        &mut rows,
        &[],
        &response,
        usage::BatchFields {
            resources: starts.clone(),
            ..Default::default()
        },
        T0 + H,
    )
    .unwrap();
    let resend = usage::product::starts_to_send(&rows).unwrap();
    assert!(!resend.contains_key("uploaded_bytes"));
    assert!(
        !resend.contains_key("restored_bytes"),
        "an explicit null refusal settles the resource start"
    );
    assert_eq!(resend.len(), 2);
    assert_eq!(resend["restore_ops"], starts["restore_ops"]);
    assert_eq!(
        resend["stored_live_byte_hours"],
        starts["stored_live_byte_hours"]
    );
    let summary = usage::product::summary(&rows).unwrap();
    assert_eq!(
        summary["restored_bytes"]["ledger_metered_since"]["outcome"],
        "refused"
    );
    assert_eq!(
        summary["restored_bytes"]["ledger_metered_since"]["incident"],
        true
    );
    assert_eq!(
        summary["stored_live_byte_hours"]["ledger_metered_since"]["outcome"],
        "absent"
    );
}

fn start_only_reply(
    rows: &mut SqlRows<Sqlite>,
    now: u64,
    reply: serde_json::Value,
) -> (metering::IngestBatch, usage::OutcomeReport) {
    let meta = rows.usage_meta().unwrap();
    let usage::DrainBatch::Ready((batch, sent)) =
        usage::prepare_drain_batch(rows, &meta, Some(ACCOUNT), &[], now).unwrap()
    else {
        panic!("a pending start must be sent even without facts or a watermark");
    };
    assert!(sent.is_empty());
    assert!(batch.events.is_empty());
    assert!(batch.watermark_through_hour.is_none());
    let report = usage::apply_outcomes(
        rows,
        &sent,
        &serde_json::from_value(reply).unwrap(),
        usage::BatchFields::of(&batch),
        now,
    )
    .unwrap();
    (batch, report)
}

#[test]
fn inconclusive_start_replies_retry_without_repeating_the_same_incident() {
    use serde_json::json;

    let mut rows = unmetered_account(0).with_product_meters(true, true);
    request(&rows, T0);
    rows.atomic(|| usage::product::activate(&rows, T0)).unwrap();
    let local = "2026-01-01T00:00:00Z";
    let earlier = "2025-12-31T23:00:00Z";

    let reply = |outcome, stored| {
        json!({
            "outcomes": [],
            "meteredSince": {"outcome":outcome,"stored":stored},
            "meteredSinceByResource": {"uploaded_bytes":{"outcome":outcome,"stored":stored}}
        })
    };
    let (_, first) = start_only_reply(&mut rows, T0 + 1, reply("recorded", earlier));
    assert!(first.retry_starts && first.new_service_start_incident);
    assert_eq!(first.new_resource_start_incidents.len(), 1);

    let (_, absent) = start_only_reply(&mut rows, T0 + 2, json!({"outcomes":[]}));
    assert!(absent.retry_starts);
    assert!(!absent.new_service_start_incident && absent.new_resource_start_incidents.is_empty());
    let (_, invalid) = start_only_reply(&mut rows, T0 + 3, reply("unknown", local));
    assert!(invalid.retry_starts);
    let state = usage::usage_summary(&rows).unwrap();
    for ack in [
        &state["ledger_metered_since"],
        &state["product"]["uploaded_bytes"]["ledger_metered_since"],
    ] {
        assert_eq!(
            ack,
            &json!({"outcome":"recorded","stored":earlier,"at":T0 + 1,"incident":true})
        );
    }

    for (offset, outcome, stored, new) in [
        (4, "unchanged", earlier, false),
        (5, "refused", "2026-02-31T00:00:00Z", true),
        (6, "recorded", earlier, true),
    ] {
        let (batch, report) = start_only_reply(&mut rows, T0 + offset, reply(outcome, stored));
        assert_eq!(batch.metered_since.as_deref(), Some(local));
        assert_eq!(batch.metered_since_by_resource["uploaded_bytes"], local);
        assert!(report.retry_starts);
        assert_eq!(report.new_service_start_incident, new);
        assert_eq!(report.new_resource_start_incidents.len(), usize::from(new));
    }

    // A valid but later service value is not a conclusive refusal. For a
    // resource the ledger can settle the dispute with any valid stored value.
    let later = "2026-01-01T00:01:00Z";
    let (_, report) = start_only_reply(&mut rows, T0 + 7, reply("refused", later));
    assert!(report.retry_starts && report.new_service_start_incident);
    assert_eq!(report.new_resource_start_incidents.len(), 1);
    let (batch, _) = start_only_reply(&mut rows, T0 + 8, reply("refused", earlier));
    assert_eq!(batch.metered_since.as_deref(), Some(local));
    assert!(!batch
        .metered_since_by_resource
        .contains_key("uploaded_bytes"));
    let (batch, _) = start_only_reply(&mut rows, T0 + 9, json!({"outcomes":[]}));
    assert!(batch.metered_since.is_none());
    let state = usage::usage_summary(&rows).unwrap();
    assert_eq!(state["metered_since_iso"], local);
    assert_eq!(state["ledger_metered_since"]["stored"], earlier);
    assert_eq!(
        state["product"]["uploaded_bytes"]["metered_since_iso"],
        local
    );
    assert_eq!(
        state["product"]["uploaded_bytes"]["ledger_metered_since"]["stored"],
        later
    );
}

#[test]
fn legacy_start_acks_and_explicit_null_survive_eviction_but_not_purge() {
    use serde_json::json;

    let backend = Arc::new(Sqlite::new());
    let reopen = || {
        SqlRows::new(CountingSql::new(
            Arc::clone(&backend),
            RequestCounters::new(Arc::new(InstanceGauge::new("usage".into()))),
        ))
        .with_product_meters(true, true)
    };
    let mut rows = reopen();
    rows.prepare_publish_schema().unwrap();
    rows.record_account_identity(ACCOUNT).unwrap();
    request(&rows, T0);
    rows.atomic(|| usage::product::activate(&rows, T0)).unwrap();
    rows.counting().exec_usage(
        "INSERT INTO v2_usage_ledger_ack(id,since_outcome,since_stored,since_at) VALUES (1,'refused','2025-12-31T23:00:00Z',?)",
        &[((T0 + 1) as i64).into()],
    ).unwrap();
    for (resource, outcome, stored) in [
        ("uploaded_bytes", "refused", SqlParam::Null),
        ("restored_bytes", "refused", "2025-12-31T23:30:00Z".into()),
        (
            "stored_live_byte_hours",
            "recorded",
            "2026-01-01T00:00:00Z".into(),
        ),
        ("restore_ops", "unchanged", "2026-01-01T00:00:00Z".into()),
    ] {
        rows.counting()
            .exec_usage(
                "INSERT INTO v2_usage_product_ack(resource,outcome,stored,at) VALUES (?,?,?,?)",
                &[
                    resource.into(),
                    outcome.into(),
                    stored,
                    ((T0 + 1) as i64).into(),
                ],
            )
            .unwrap();
    }
    let (batch, report) = start_only_reply(
        &mut rows,
        T0 + 2,
        json!({
            "outcomes": [], "meteredSinceByResource":{"uploaded_bytes":{"outcome":"refused"}}
        }),
    );
    assert!(
        batch.metered_since.is_none(),
        "legacy service refusal settles"
    );
    assert_eq!(
        batch.metered_since_by_resource.keys().collect::<Vec<_>>(),
        vec!["uploaded_bytes"]
    );
    assert!(
        report.retry_starts,
        "omitted stored is not an explicit null"
    );
    assert!(
        report.new_resource_start_incidents.is_empty(),
        "the legacy mismatch was already observed"
    );

    let explicit_null = json!({
        "outcomes": [], "meteredSinceByResource":{"uploaded_bytes":{"outcome":"refused","stored":null}}
    });
    let (_, report) = start_only_reply(&mut rows, T0 + 3, explicit_null.clone());
    assert!(!report.retry_starts);
    assert!(
        report.new_resource_start_incidents[0].no_origin,
        "explicit null is a distinct incident"
    );

    drop(rows);
    let mut rows = reopen();
    let meta = rows.usage_meta().unwrap();
    assert!(matches!(
        usage::prepare_drain_batch(&rows, &meta, Some(ACCOUNT), &[], T0 + 4).unwrap(),
        usage::DrainBatch::Idle
    ));
    let state = usage::usage_summary(&rows).unwrap();
    assert_eq!(state["product"].as_object().unwrap().len(), 4);
    assert_eq!(
        state["product"]["uploaded_bytes"]["ledger_metered_since"],
        json!({"outcome":"refused","stored":null,"at":T0 + 3,"incident":true})
    );

    // The old reader joins the original ack row and does not see or need the
    // explicit-null marker. If an old worker subsequently rewrites that row,
    // an old marker cannot turn an ambiguous null back into a settled start.
    let old = rows
        .counting()
        .query_typed::<serde_json::Value>(
            "SELECT outcome,stored,at FROM v2_usage_product_ack WHERE resource='uploaded_bytes'",
            &[],
        )
        .unwrap();
    assert_eq!(
        *old[0],
        json!({"outcome":"refused","stored":null,"at":T0 + 3})
    );
    rows.counting()
        .exec_usage(
            "UPDATE v2_usage_product_ack SET at=? WHERE resource='uploaded_bytes'",
            &[((T0 + 4) as i64).into()],
        )
        .unwrap();
    let (_, report) = start_only_reply(&mut rows, T0 + 5, explicit_null);
    assert!(!report.retry_starts);

    let mut progress = purge_rows::WipeProgress::default();
    while !progress.sql_done {
        purge_rows::wipe_sql_page(&rows, &mut progress).unwrap();
    }
    let acks = rows
        .counting()
        .query_typed::<serde_json::Value>("SELECT * FROM v2_usage_product_ack", &[])
        .unwrap();
    assert!(
        acks.is_empty(),
        "full purge erases acknowledgements and explicit-null metadata"
    );

    let rows = reopen();
    rows.prepare_publish_schema().unwrap();
    rows.record_account_identity(ACCOUNT).unwrap();
    request(&rows, T0 + H);
    rows.atomic(|| usage::product::activate(&rows, T0 + H))
        .unwrap();
    let meta = rows.usage_meta().unwrap();
    let usage::DrainBatch::Ready((batch, _)) =
        usage::prepare_drain_batch(&rows, &meta, Some(ACCOUNT), &[], T0 + H).unwrap()
    else {
        panic!("a new store needs to send its own starts");
    };
    assert_eq!(batch.metered_since.as_deref(), Some("2026-01-01T01:00:00Z"));
    assert_eq!(batch.metered_since_by_resource.len(), 4);
    assert!(batch
        .metered_since_by_resource
        .values()
        .all(|since| since == "2026-01-01T01:00:00Z"));
}
