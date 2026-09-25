//! Host tests of the account object's usage buffer (`src/usage_rows.rs`) and
//! of the class A count taken from claim batches, over a real SQLite
//! database. The ingest is simulated by building its outcome vector.

mod sql_state {
    use super::rows_sql::SqlParam;

    #[allow(dead_code)]
    pub trait StateReadSql {
        fn rows<T: serde::de::DeserializeOwned>(
            &self,
            sql: &str,
            params: &[SqlParam],
        ) -> worker::Result<Vec<T>>;
    }
}

#[path = "../src/rows_sql.rs"]
mod rows_sql;

use rows_sql::metering::{self, IngestOutcome, IngestResponse, MeterDelta, HOUR_MS};
use rows_sql::usage_rows as usage;
use rows_sql::*;
use std::sync::{Arc, Mutex};

struct Sqlite {
    connection: Mutex<rusqlite::Connection>,
}

fn sql_value(value: &SqlParam) -> rusqlite::types::Value {
    match value {
        SqlParam::Integer(value) => (*value).into(),
        SqlParam::Float(value) => (*value).into(),
        SqlParam::Text(value) => value.clone().into(),
        SqlParam::Blob(value) => value.clone().into(),
        SqlParam::Boolean(value) => i64::from(*value).into(),
        SqlParam::Null => rusqlite::types::Value::Null,
    }
}

impl SqlBackend for Sqlite {
    fn execute(&self, sql: &str, params: &[SqlParam]) -> Result<u64, String> {
        self.connection
            .lock()
            .unwrap()
            .execute(
                sql,
                rusqlite::params_from_iter(params.iter().map(sql_value)),
            )
            .map(|count| count as u64)
            .map_err(|error| error.to_string())
    }

    fn query_rows(&self, sql: &str, params: &[SqlParam]) -> Result<Vec<Vec<u8>>, String> {
        let connection = self.connection.lock().unwrap();
        let mut statement = connection.prepare(sql).map_err(|error| error.to_string())?;
        let names = statement
            .column_names()
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let rows = statement
            .query_map(
                rusqlite::params_from_iter(params.iter().map(sql_value)),
                |row| {
                    let mut object = serde_json::Map::new();
                    for (index, name) in names.iter().enumerate() {
                        let value = match row.get_ref(index)? {
                            rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                            rusqlite::types::ValueRef::Integer(value) => value.into(),
                            rusqlite::types::ValueRef::Real(value) => serde_json::json!(value),
                            rusqlite::types::ValueRef::Text(value) => {
                                String::from_utf8_lossy(value).into_owned().into()
                            }
                            rusqlite::types::ValueRef::Blob(value) => serde_json::json!(value),
                        };
                        object.insert(name.clone(), value);
                    }
                    Ok(serde_json::to_vec(&object).unwrap())
                },
            )
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())
    }

    fn query_typed<T: for<'de> serde::Deserialize<'de>>(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<(Vec<T>, usize), String> {
        let raw = self.query_rows(sql, params)?;
        let count = raw.len();
        let decoded = raw
            .iter()
            .map(|row| serde_json::from_slice(row).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((decoded, count))
    }
}

const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
/// 2026-01-01T00:00:00Z, an hour boundary.
const T0: u64 = 1_767_225_600_000;
const H: u64 = HOUR_MS as u64;

fn account_rows(now: u64) -> SqlRows<Sqlite> {
    let backend = Arc::new(Sqlite {
        connection: Mutex::new(rusqlite::Connection::open_in_memory().unwrap()),
    });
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

fn claim(marker: u8, wire_len: u64) -> PublishClaim {
    PublishClaim {
        object_id: [marker; 16],
        object_type: engram_core::envelope::ObjectType::Chunk as u8,
        wire_len,
        wire_b3: [marker; 32],
    }
}

fn claimed_uploads(reply: PublishReply) -> u64 {
    match reply {
        PublishReply::Claimed { uploads, .. } => uploads,
        other => panic!("expected a claim reply, got {other:?}"),
    }
}

#[test]
fn class_a_counts_the_upload_claims_of_a_claim_batch_not_its_total_claims() {
    let mut rows = account_rows(T0);
    rows.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 1_000_000,
        account_generation: 1,
        ..Registers::default()
    })])
    .unwrap();
    // An object already Live: claiming it again is a reuse, not an upload.
    let live = claim(0x10, 5);
    rows.apply(&[Effect::InsertObject(ObjectRow {
        object_id: live.object_id,
        object_type: live.object_type,
        state: ObjectState::Live,
        wire_len: live.wire_len,
        wire_b3: live.wire_b3,
        upload_seq: 1,
        refcount: 1,
        unreferenced_since: None,
        session_provenance: None,
        claim_expiry: None,
    })])
    .unwrap();
    let pub_id = [0x77; 16];
    process_publish(
        &mut rows,
        PublishRequest::Reserve {
            pub_id,
            bytes: 100,
            expires_at: T0 + 600_000,
        },
        T0,
    )
    .unwrap();
    let batch = vec![live.clone(), claim(0x11, 7), claim(0x12, 9)];
    let reply = process_publish(
        &mut rows,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims: batch.clone(),
        },
        T0,
    )
    .unwrap();
    let PublishReply::Claimed {
        classifications,
        uploads,
    } = reply
    else {
        panic!("expected a claim reply");
    };
    assert_eq!(classifications.len(), 3);
    assert_eq!(uploads, 2, "two new upload claims, one reuse");

    // The retried batch reports the same classifications (uploads may be
    // resent) but admits no new upload, so nothing is counted twice.
    let retried = process_publish(
        &mut rows,
        PublishRequest::ClaimBatch {
            batch_seq: 0,
            pub_id,
            claims: batch,
        },
        T0,
    )
    .unwrap();
    assert_eq!(claimed_uploads(retried), 0);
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
    let (batch, sent) = usage::build_batch(ACCOUNT, &facts, 0, T0 + H + 2).unwrap();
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
    let (_, sent) = usage::build_batch(ACCOUNT, &facts, 0, T0 + H + 2).unwrap();
    let id = |resource: &str| {
        sent.iter()
            .find(|(_, key)| key.starts_with(resource))
            .unwrap()
            .0
            .clone()
    };
    // accepted, duplicate, rejected; worker_requests gets no outcome at all.
    let response = IngestResponse {
        outcomes: vec![
            outcome(&id("r2_class_a_ops"), "accepted", None),
            outcome(&id("r2_class_b_ops"), "duplicate", None),
            outcome(&id("do_requests"), "rejected", Some("unit_mismatch")),
        ],
    };
    let report = usage::apply_outcomes(&mut rows, &sent, &response).unwrap();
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
    let (_, sent) = usage::build_batch(ACCOUNT, &next, 0, T0 + H + 3).unwrap();
    let response = IngestResponse {
        outcomes: vec![outcome(&sent[0].0, "accepted", None)],
    };
    let report = usage::apply_outcomes(&mut rows, &sent, &response).unwrap();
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
    let (_, sent) = usage::build_batch(ACCOUNT, &facts, 0, T0 + H + 2).unwrap();
    let response = IngestResponse {
        outcomes: sent
            .iter()
            .map(|(id, _)| outcome(id, "accepted", None))
            .collect(),
    };
    let report = usage::apply_outcomes(&mut rows, &sent, &response).unwrap();
    assert_eq!(report.watermark, (T0 + H) as i64);
    // The ledger is told the last complete hour on the next batch.
    let (batch, _) = usage::build_batch(ACCOUNT, &facts, report.watermark, T0 + H + 3).unwrap();
    assert_eq!(
        batch.watermark_through_hour.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(
        usage::next_drain_deadline(&rows, T0 + H + 3, true).unwrap(),
        None
    );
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
