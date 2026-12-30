use super::*;
use crate::test_sqlite::Sqlite;

const START: u64 = 20 * HOUR_MS as u64;

fn open(db: &Arc<Sqlite>) -> SqlRows<Sqlite> {
    let gauge = Arc::new(InstanceGauge::new("product".into()));
    SqlRows::new(CountingSql::new(
        Arc::clone(db),
        RequestCounters::new(gauge),
    ))
    .with_product_meters(true, true)
    .with_request_time(START)
}

fn setup(db: &Arc<Sqlite>) -> SqlRows<Sqlite> {
    let rows = open(db);
    rows.prepare_publish_schema().unwrap();
    rows.atomic(|| activate(&rows, START)).unwrap();
    rows
}

fn facts(rows: &SqlRows<Sqlite>) -> Vec<serde_json::Value> {
    rows.counting().query_typed::<serde_json::Value>(
        "SELECT fact_key,resource,period_start,quantity,reason FROM v2_usage_facts ORDER BY fact_key", &[],
    ).unwrap().into_iter().map(|row| (*row).clone()).collect()
}

// The eager fold stores a cursor even when an observation neither emits a
// fact nor moves the level.
fn eager(rows: &SqlRows<Sqlite>, meta: &mut UsageMeta, level: u64, now: u64) -> R<()> {
    let mut fold = live(rows)?.unwrap();
    let end = (now as i64).max(fold.gauge_changed_at_ms);
    while fold.gauge_changed_at_ms < end {
        let chunk = end.min(fold.last_fold_hour + metering::MAX_FOLD_HOURS as i64 * HOUR_MS);
        let previous = fold.gauge_at_fold;
        for hour in metering::fold_storage(&mut fold, previous, chunk) {
            if hour.quantity != "0" {
                rows.insert_emission(
                    meta,
                    UsageResource::StoredLiveByteHours,
                    hour.period_start_ms,
                    hour.quantity,
                    reason(
                        rows,
                        UsageResource::StoredLiveByteHours,
                        hour.period_start_ms,
                    )?,
                    now,
                )?;
            }
        }
    }
    fold.gauge_at_fold = level;
    save_live(rows, &fold)
}

#[test]
fn product_usage_matches_eager_hourly_facts_over_changes_idle_hours_and_restarts() {
    let dbs = [Arc::new(Sqlite::new()), Arc::new(Sqlite::new())];
    let mut copies = [setup(&dbs[0]), setup(&dbs[1])];
    let mut state = 0x5177_ab45_1090_23ef_u64;
    let mut now = START;
    let mut live_bytes = 0;
    for _ in 0..400 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        now += 1 + state % 69_000;
        let event = state % 11;
        match event {
            1 => live_bytes += state % 3_000, // A save makes new uploads live.
            2 => live_bytes = live_bytes.saturating_sub(state % 1_500), // A deletion completes.
            3 => now += 8 * HOUR_MS as u64,
            4 => copies = [open(&dbs[0]), open(&dbs[1])],
            _ => {} // Admission, expiry or replay leaves the live level unchanged.
        }
        for (index, rows) in copies.iter().enumerate() {
            rows.atomic(|| {
                let mut meta = rows.usage_meta_at(now)?;
                if index == 0 {
                    eager(rows, &mut meta, live_bytes, now)?;
                } else {
                    integrate(rows, &mut meta, live_bytes, now, false)?;
                }
                if event == 1 {
                    record(rows, UsageResource::UploadedBytes, state % 3_000, now)?;
                }
                if event == 5 {
                    record(rows, UsageResource::RestoreOps, 1, now)?;
                    record(rows, UsageResource::RestoredBytes, state % 3_000, now)?;
                }
                rows.save_usage_meta(&meta)
            })
            .unwrap();
        }
    }
    now += 30 * HOUR_MS as u64;
    for rows in &copies {
        rows.atomic(|| {
            let mut meta = rows.usage_meta_at(now)?;
            seal(rows, &mut meta, now, false)?;
            rows.save_usage_meta(&meta)
        })
        .unwrap();
    }
    let old = facts(&copies[0]);
    assert!(old.len() > 100);
    assert_eq!(facts(&copies[1]), old);
}

#[test]
fn product_usage_backward_clock_after_eviction_has_no_gap_or_overlap() {
    let db = Arc::new(Sqlite::new());
    let rows = setup(&db);
    let hour = HOUR_MS as u64;
    let change = |rows: &SqlRows<Sqlite>, step: u64, multiple: u64| {
        rows.atomic(|| {
            let mut meta = rows.usage_meta_at(START + step)?;
            integrate(rows, &mut meta, hour * multiple, START + step, false)?;
            rows.save_usage_meta(&meta)
        })
        .unwrap();
    };
    change(&rows, 0, 1);
    change(&rows, hour / 4, 2);
    change(&rows, hour * 3 / 4, 2);
    drop(rows);

    let rows = open(&db);
    assert_eq!(
        live(&rows).unwrap().unwrap().gauge_changed_at_ms as u64,
        START + hour / 4
    );
    change(&rows, hour / 2, 3);
    let after_step = live(&rows).unwrap().unwrap();
    assert_eq!(after_step.gauge_changed_at_ms as u64, START + hour / 2);
    assert_eq!(
        after_step.pending_byte_ms,
        u128::from(hour) * u128::from(hour / 4 + 2 * hour / 4)
    );
    change(&rows, hour / 8, 4);
    let clamped = live(&rows).unwrap().unwrap();
    assert_eq!(clamped.gauge_changed_at_ms, after_step.gauge_changed_at_ms);
    assert_eq!(clamped.pending_byte_ms, after_step.pending_byte_ms);

    change(&rows, hour, 4);
    let durations = [hour / 4, hour / 4, 0, hour / 2];
    assert_eq!(durations.iter().sum::<u64>(), hour);
    let quantity = durations
        .into_iter()
        .zip(1..=4)
        .map(|(duration, level)| duration * level)
        .sum::<u64>();
    let facts = facts(&rows);
    assert_eq!(facts.len(), 1);
    assert_eq!(facts[0]["quantity"], quantity.to_string());
}
