//! Remove retired agent data and former cloud move manifests and abort records in pages.
use crate::rows_sql::{RowsError, SqlBackend, SqlParam, SqlRows, R};
use serde::Deserialize;

const TASK: i64 = crate::rows_sql::task_kinds::RETIRED_AGENT_SYNC_CLEANUP;
const PAGE: usize = crate::rows_sql::purge_rows::WIPE_ROWS_PER_SLICE;
pub(crate) fn retry_at(now: u64) -> u64 {
    now.saturating_add(60_000)
}

fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<()> {
    rows.counting()
        .exec_direct(sql, args)
        .map_err(RowsError::Storage)?;
    Ok(())
}

const TABLES: &[&str] = &[
    "v2_agent_claims",
    "v2_agent_receipts",
    "v2_agent_record_receipts",
    "v2_agent_records",
    "v2_identity_entries",
    "v2_identity_head",
    "v2_cut_receipts",
];

fn next_table<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<&'static str>> {
    for &name in TABLES {
        // Prepare a bounded table probe without reading rows or counting a
        // full schema scan against the first request after eviction.
        let sql = format!("SELECT 1 FROM \"{name}\" LIMIT 0");
        match rows.counting().query_typed::<serde_json::Value>(&sql, &[]) {
            Ok(_) => return Ok(Some(name)),
            Err(error) if error.contains("no such table") => {}
            Err(error) => return Err(RowsError::Storage(error)),
        }
    }
    Ok(None)
}

/// Only existing accounts with retired tables need a wake. Once the last table
/// is gone, a new Durable Object incarnation has nothing to schedule.
pub(crate) fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    if next_table(rows)?.is_none() {
        return Ok(false);
    }
    exec(
        rows,
        "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?)",
        &[TASK.into(), (now as i64).into()],
    )?;
    Ok(true)
}

/// Delay a failed page without holding up any other alarm task.
pub(crate) fn defer<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    exec(
        rows,
        "UPDATE v2_tasks SET deadline=? WHERE kind=? AND task_key=''",
        &[(retry_at(now) as i64).into(), TASK.into()],
    )
}

/// Run at most one bounded deletion page; return true when the task is gone.
/// The tables themselves are the checkpoint: no live route writes these rows.
pub(crate) fn run_due<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    #[derive(Deserialize)]
    struct Task {
        deadline: u64,
    }
    let tasks = rows
        .counting()
        .query_typed::<Task>(
            "SELECT deadline FROM v2_tasks WHERE kind=? AND task_key=''",
            &[TASK.into()],
        )
        .map_err(RowsError::Storage)?;
    let Some(task) = tasks.first() else {
        return Ok(true);
    };
    if task.deadline > now {
        return Ok(false);
    }
    rows.atomic(|| {
        if let Some(table) = next_table(rows)? {
            // These rows were never charged to quota. Leave registers and
            // usage gauges alone: their values account for other data.
            crate::rows_sql::purge_rows::empty_page(rows, table, PAGE)?;
            // Use logical changes, not billed row writes, which may include
            // index maintenance. A short page proves this table is empty.
            if rows.logical_changes()? == PAGE as u64 {
                return Ok(false);
            }
            exec(rows, &format!("DROP TABLE \"{table}\""), &[])?;
            if next_table(rows)?.is_some() {
                return Ok(false);
            }
        }
        exec(
            rows,
            "DELETE FROM v2_tasks WHERE kind=? AND task_key=''",
            &[TASK.into()],
        )?;
        Ok(true)
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::rows_sql::{usage_rows, AccountRows, CountingSql, InstanceGauge, RequestCounters};
    use crate::test_sqlite::Sqlite;
    use std::sync::Arc;

    fn rows(backend: &Arc<Sqlite>) -> SqlRows<Sqlite> {
        SqlRows::new(CountingSql::new(
            Arc::clone(backend),
            RequestCounters::new(Arc::new(InstanceGauge::new("retired-agent-sync".into()))),
        ))
    }

    fn query(rows: &SqlRows<Sqlite>, sql: &str) -> Vec<serde_json::Value> {
        rows.counting()
            .query_typed::<serde_json::Value>(sql, &[])
            .unwrap()
            .into_iter()
            .map(|row| row.into_inner())
            .collect()
    }

    #[test]
    fn cleanup_resumes_across_pages_without_changing_quota_or_gauges() {
        let backend = Arc::new(Sqlite::new());
        let mut first = rows(&backend);
        first.prepare_publish_schema().unwrap();
        first.set_request_time(4_000);
        exec(&first, "INSERT INTO v2_registers(id,used_bytes,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,wrapper_bytes) VALUES(1,190,1000,3,1,0,0,1,90)", &[]).unwrap();
        usage_rows::observe_gauge(&first, 190, 4_000).unwrap();
        let registers = query(&first, "SELECT * FROM v2_registers");
        let usage = query(&first, "SELECT * FROM v2_usage_meta");
        assert_eq!(registers[0]["used_bytes"], 190);
        assert_eq!(usage[0]["gauge_at_fold"], 190);
        let tables = [
            "v2_agent_claims",
            "v2_agent_receipts",
            "v2_agent_record_receipts",
            "v2_agent_records",
            "v2_identity_entries",
            "v2_identity_head",
        ];
        for name in tables {
            exec(
                &first,
                &format!("CREATE TABLE {name}(id INTEGER PRIMARY KEY, wire BLOB)"),
                &[],
            )
            .unwrap();
            exec(
                &first,
                &format!("INSERT INTO {name} VALUES (1,zeroblob(1000))"),
                &[],
            )
            .unwrap();
        }
        exec(&first, "WITH RECURSIVE seq(i) AS (VALUES(2) UNION ALL SELECT i+1 FROM seq WHERE i<520) INSERT INTO v2_agent_claims SELECT i,zeroblob(4096) FROM seq", &[]).unwrap();
        assert!(arm(&first, 4_000).unwrap());
        assert_eq!(first.earliest_alarm_deadline().unwrap(), Some(4_000));
        assert!(!run_due(&first, 4_000).unwrap());
        assert_eq!(
            query(&first, "SELECT COUNT(*) AS n FROM v2_agent_claims")[0]["n"],
            264
        );
        drop(first);

        let restarted = rows(&backend);
        assert!(arm(&restarted, 4_001).unwrap());
        assert!(!run_due(&restarted, 4_001).unwrap());
        assert_eq!(
            query(&restarted, "SELECT COUNT(*) AS n FROM v2_agent_claims")[0]["n"],
            8
        );
        for _ in 0..5 {
            assert!(!run_due(&restarted, 4_002).unwrap());
        }
        assert!(run_due(&restarted, 4_003).unwrap());
        assert_eq!(next_table(&restarted).unwrap(), None);
        assert_eq!(restarted.earliest_alarm_deadline().unwrap(), None);
        assert_eq!(query(&restarted, "SELECT * FROM v2_registers"), registers);
        assert_eq!(query(&restarted, "SELECT * FROM v2_usage_meta"), usage);
        assert!(!arm(&rows(&backend), 4_004).unwrap());
        assert!(run_due(&restarted, 4_005).unwrap());
    }

    #[test]
    fn retired_cut_receipts_are_removed_in_bounded_pages() {
        let backend = Arc::new(Sqlite::new());
        let first = rows(&backend);
        first.prepare_publish_schema().unwrap();
        exec(&first, "CREATE TABLE v2_cut_receipts (cut_id BLOB PRIMARY KEY, kind INTEGER NOT NULL CHECK(kind IN (0,1)), digest BLOB NOT NULL, wire BLOB NOT NULL)", &[]).unwrap();
        exec(&first, "WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<513) INSERT INTO v2_cut_receipts SELECT CAST(printf('%016x',i) AS BLOB),0,zeroblob(32),x'12' FROM seq", &[]).unwrap();
        let count = |rows: &SqlRows<Sqlite>| {
            query(rows, "SELECT COUNT(*) AS n FROM v2_cut_receipts")[0]["n"].clone()
        };

        assert!(
            arm(&first, 4_000).unwrap(),
            "cut receipts must schedule cleanup"
        );
        assert!(!run_due(&first, 4_000).unwrap());
        assert_eq!(count(&first), 257);
        drop(first);

        let restarted = rows(&backend);
        assert_eq!(restarted.earliest_alarm_deadline().unwrap(), Some(4_000));
        assert!(!run_due(&restarted, 4_001).unwrap());
        assert_eq!(count(&restarted), 1);
        assert!(run_due(&restarted, 4_002).unwrap());
        assert!(query(
            &restarted,
            "SELECT name FROM sqlite_master WHERE name='v2_cut_receipts'"
        )
        .is_empty());
        assert_eq!(restarted.earliest_alarm_deadline().unwrap(), None);
        assert!(!arm(&rows(&backend), 4_003).unwrap());
    }

    #[test]
    fn failed_drop_rolls_back_the_page_and_retries_later() {
        let backend = Arc::new(Sqlite::new());
        let rows = rows(&backend);
        rows.prepare_publish_schema().unwrap();
        exec(
            &rows,
            "CREATE TABLE v2_identity_entries(position INTEGER PRIMARY KEY, wire BLOB)",
            &[],
        )
        .unwrap();
        exec(
            &rows,
            "INSERT INTO v2_identity_entries VALUES(1,x'FF')",
            &[],
        )
        .unwrap();
        assert!(arm(&rows, 10).unwrap());
        *backend.fail_matching.lock().unwrap() = Some("DROP TABLE".into());
        assert!(run_due(&rows, 10).is_err());
        defer(&rows, 10).unwrap();
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(retry_at(10)));
        assert_eq!(
            query(&rows, "SELECT COUNT(*) AS n FROM v2_identity_entries")[0]["n"],
            1
        );
        *backend.fail_matching.lock().unwrap() = None;
        assert!(!run_due(&rows, 11).unwrap());
        assert!(run_due(&rows, retry_at(10)).unwrap());
    }
}
