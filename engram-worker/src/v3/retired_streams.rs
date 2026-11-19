//! One-time deletion of the retired device-stream tables and their quota charge.
//!
//! The task row is the durable checkpoint. Each alarm deletes at most one keyed
//! page and commits the row deletion, quota refund and next cursor together, so
//! eviction or a failed alarm can repeat a page without refunding it twice.
use crate::rows_sql::{AccountRows, RowsError, SqlBackend, SqlParam, SqlRows, R};
use serde::{Deserialize, Serialize};

const PAGE: usize = 256;
const DONE_DEADLINE: i64 = crate::rows_sql::MAX_SQL_INTEGER;
const TASK: i64 = crate::rows_sql::task_kinds::RETIRED_STREAM_CLEANUP;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Cursor {
    #[serde(with = "serde_bytes")]
    writer: Vec<u8>,
    #[serde(with = "serde_bytes")]
    module_tag: Vec<u8>,
    seq: u64,
    #[serde(default)]
    row_bytes: u64,
    #[serde(default)]
    charged_bytes: u64,
}

#[derive(Deserialize)]
struct Task {
    cursor: Option<String>,
    deadline: i64,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(with = "serde_bytes")]
    writer: Vec<u8>,
    #[serde(with = "serde_bytes")]
    module_tag: Vec<u8>,
    seq: u64,
    bytes: u64,
}

#[derive(Deserialize)]
struct Charge {
    used_bytes: u64,
    stream_bytes: u64,
}

struct Mismatch {
    row_bytes: u64,
    charged_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Run {
    /// No cleanup is due on this invocation.
    Idle,
    /// The durable completion marker was already present.
    Complete,
    /// One deletion page committed; continue other work on the next alarm.
    Page,
}

fn error(message: impl ToString) -> RowsError {
    RowsError::Storage(message.to_string())
}

fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<u64> {
    rows.counting()
        .exec_direct(sql, args)
        .map_err(RowsError::Storage)
}

fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    args: &[SqlParam],
) -> R<Vec<T>> {
    rows.counting()
        .query_typed::<T>(sql, args)
        .map(|found| found.into_iter().map(|row| row.into_inner()).collect())
        .map_err(RowsError::Storage)
}

/// Schedule once per account. A completed task remains as a tiny tombstone so
/// a later Durable Object incarnation does not run the migration again.
pub(crate) fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    exec(
        rows,
        "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?)",
        &[
            SqlParam::Integer(TASK),
            SqlParam::Integer(i64::try_from(now).map_err(error)?),
        ],
    )?;
    Ok(())
}

fn read_charge<B: SqlBackend>(rows: &SqlRows<B>) -> R<Charge> {
    query(
        rows,
        "SELECT used_bytes,stream_bytes FROM v2_registers WHERE id=1",
        &[],
    )?
    .pop()
    .ok_or_else(|| error("retired stream cleanup register missing"))
}

fn finish<B: SqlBackend>(rows: &SqlRows<B>) -> R<()> {
    exec(rows, "DROP TABLE IF EXISTS v2_stream_entries", &[])?;
    exec(rows, "DROP TABLE IF EXISTS v2_stream_heads", &[])?;
    exec(
        rows,
        "UPDATE v2_tasks SET cursor=NULL,deadline=? WHERE kind=? AND task_key=''",
        &[SqlParam::Integer(DONE_DEADLINE), SqlParam::Integer(TASK)],
    )?;
    Ok(())
}

fn page<B: SqlBackend>(
    rows: &SqlRows<B>,
    cursor: Option<Cursor>,
    limit: usize,
    now: u64,
) -> R<Option<Mismatch>> {
    let (previous_row_bytes, previous_charge, resuming) = match &cursor {
        Some(cursor) => (cursor.row_bytes, cursor.charged_bytes, true),
        None => (0, 0, false),
    };
    let (predicate, args) = match cursor {
        Some(cursor) => (
            "WHERE (writer,module_tag,seq)>(?,?,?)",
            vec![
                SqlParam::Blob(cursor.writer),
                SqlParam::Blob(cursor.module_tag),
                SqlParam::Integer(i64::try_from(cursor.seq).map_err(error)?),
            ],
        ),
        None => ("", Vec::new()),
    };
    let entries = match query::<_, Entry>(
        rows,
        &format!(
            "SELECT writer,module_tag,seq,length(wire) AS bytes FROM v2_stream_entries {predicate} ORDER BY writer,module_tag,seq LIMIT {limit}"
        ),
        &args,
    ) {
        Ok(entries) => entries,
        Err(RowsError::Storage(message)) if message.contains("no such table") => Vec::new(),
        Err(error) => return Err(error),
    };
    let charge = read_charge(rows)?;
    let charged_bytes = if resuming {
        previous_charge
    } else {
        charge.stream_bytes
    };
    let page_bytes = entries.iter().try_fold(0u64, |sum, entry| {
        sum.checked_add(entry.bytes)
            .ok_or_else(|| error("retired stream byte total overflow"))
    })?;
    let row_bytes = previous_row_bytes
        .checked_add(page_bytes)
        .ok_or_else(|| error("retired stream byte total overflow"))?;
    let complete = entries.len() < limit;

    // The old counter is the charge authority. A drifted row total must not
    // block every later alarm, and neither register may wrap below zero.
    let refund = page_bytes.min(charge.stream_bytes).min(charge.used_bytes);
    let stream_after = charge.stream_bytes - refund;
    let used_after = charge.used_bytes - refund;
    let (new_used, new_stream) = if complete {
        (used_after - stream_after.min(used_after), 0)
    } else {
        (used_after, stream_after)
    };

    if !entries.is_empty() {
        exec(
            rows,
            &format!(
                "DELETE FROM v2_stream_entries WHERE (writer,module_tag,seq) IN (SELECT writer,module_tag,seq FROM v2_stream_entries {predicate} ORDER BY writer,module_tag,seq LIMIT {limit})"
            ),
            &args,
        )?;
    }
    if new_used != charge.used_bytes || new_stream != charge.stream_bytes {
        crate::rows_sql::usage_rows::observe_gauge(rows, new_used, rows.request_time())?;
        exec(
            rows,
            "UPDATE v2_registers SET used_bytes=?,stream_bytes=? WHERE id=1",
            &[
                SqlParam::Integer(i64::try_from(new_used).map_err(error)?),
                SqlParam::Integer(i64::try_from(new_stream).map_err(error)?),
            ],
        )?;
    }

    if complete {
        finish(rows)?;
        return Ok((row_bytes != charged_bytes).then_some(Mismatch {
            row_bytes,
            charged_bytes,
        }));
    }
    let last = entries
        .last()
        .ok_or_else(|| error("retired stream page empty"))?;
    let cursor = serde_json::to_string(&Cursor {
        writer: last.writer.clone(),
        module_tag: last.module_tag.clone(),
        seq: last.seq,
        row_bytes,
        charged_bytes,
    })
    .map_err(error)?;
    exec(
        rows,
        "UPDATE v2_tasks SET cursor=?,deadline=? WHERE kind=? AND task_key=''",
        &[
            SqlParam::Text(cursor),
            SqlParam::Integer(i64::try_from(now).map_err(error)?),
            SqlParam::Integer(TASK),
        ],
    )?;
    Ok(None)
}

/// Run one due page. The caller invokes this before every other alarm task,
/// including a backup wipe, so no wipe can preserve rows that are being retired.
pub(crate) fn run_due<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<Run> {
    let task = query::<_, Task>(
        rows,
        "SELECT cursor,deadline FROM v2_tasks WHERE kind=? AND task_key=''",
        &[SqlParam::Integer(TASK)],
    )?
    .pop();
    let Some(task) = task else {
        return Ok(Run::Idle);
    };
    if task.deadline == DONE_DEADLINE {
        return Ok(Run::Complete);
    }
    if task.deadline > i64::try_from(now).map_err(error)? {
        return Ok(Run::Idle);
    }
    let cursor = task
        .cursor
        .map(|cursor| serde_json::from_str(&cursor).map_err(error))
        .transpose()?;
    let mismatch = rows.atomic(|| page(rows, cursor, PAGE, now))?;
    if let Some(mismatch) = mismatch {
        crate::do_rows::log_line(&format!(
            "{{\"engram_retired_stream_mismatch\":1,\"row_bytes\":{},\"stream_bytes\":{}}}",
            mismatch.row_bytes, mismatch.charged_bytes
        ));
    }
    Ok(Run::Page)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
    use std::sync::Arc;

    type Sqlite = crate::test_sqlite::Sqlite;

    fn rows(backend: &Arc<Sqlite>, incarnation: &str) -> SqlRows<Sqlite> {
        SqlRows::new(CountingSql::new(
            Arc::clone(backend),
            RequestCounters::new(Arc::new(InstanceGauge::new(incarnation.into()))),
        ))
    }

    fn account(backend: &Arc<Sqlite>) -> SqlRows<Sqlite> {
        let rows = rows(backend, "cleanup-setup");
        rows.prepare_publish_schema().unwrap();
        exec(
            &rows,
            "CREATE TABLE v2_stream_entries (writer BLOB NOT NULL, module_tag BLOB NOT NULL, seq INTEGER NOT NULL, digest BLOB NOT NULL, wire BLOB NOT NULL, PRIMARY KEY(writer,module_tag,seq))",
            &[],
        )
        .unwrap();
        exec(
            &rows,
            "CREATE TABLE v2_stream_heads (writer BLOB NOT NULL, module_tag BLOB NOT NULL, head INTEGER NOT NULL, PRIMARY KEY(writer,module_tag))",
            &[],
        )
        .unwrap();
        rows
    }

    #[derive(Deserialize)]
    struct Count {
        n: u64,
    }

    fn count(rows: &SqlRows<Sqlite>, sql: &str) -> u64 {
        query::<_, Count>(rows, sql, &[]).unwrap()[0].n
    }

    fn seed_entries(rows: &SqlRows<Sqlite>, count: u64) {
        exec(
            rows,
            &format!(
                "WITH RECURSIVE seqs(seq) AS (VALUES(1) UNION ALL SELECT seq+1 FROM seqs WHERE seq<{count}) INSERT INTO v2_stream_entries(writer,module_tag,seq,digest,wire) SELECT zeroblob(16),zeroblob(32),seq,zeroblob(32),zeroblob(1) FROM seqs"
            ),
            &[],
        )
        .unwrap();
        exec(
            rows,
            &format!(
                "INSERT INTO v2_stream_heads(writer,module_tag,head) VALUES(zeroblob(16),zeroblob(32),{count})"
            ),
            &[],
        )
        .unwrap();
    }

    fn seed_charge(rows: &SqlRows<Sqlite>, used: u64, stream: u64, wrapper: u64) {
        exec(
            rows,
            &format!(
                "INSERT INTO v2_registers(id,used_bytes,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,stream_bytes,wrapper_bytes) VALUES(1,{used},1000,0,0,0,0,0,{stream},{wrapper})"
            ),
            &[],
        )
        .unwrap();
    }

    #[test]
    fn cleanup_refunds_each_page_and_resumes_after_a_restart() {
        const WRAPPERS: u64 = 24;
        let backend = Arc::new(Sqlite::new());
        let first = account(&backend);
        exec(
            &first,
            "WITH RECURSIVE seqs(seq) AS (VALUES(1) UNION ALL SELECT seq+1 FROM seqs WHERE seq<257) INSERT INTO v2_stream_entries(writer,module_tag,seq,digest,wire) SELECT zeroblob(16),zeroblob(32),seq,zeroblob(32),zeroblob(1) FROM seqs",
            &[],
        )
        .unwrap();
        exec(
            &first,
            "INSERT INTO v2_stream_heads(writer,module_tag,head) VALUES(zeroblob(16),zeroblob(32),257)",
            &[],
        )
        .unwrap();
        exec(
            &first,
            "INSERT INTO v2_registers(id,used_bytes,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,stream_bytes,wrapper_bytes) VALUES(1,281,1000,0,0,0,0,0,257,24)",
            &[],
        )
        .unwrap();
        arm(&first, 10).unwrap();

        assert_eq!(run_due(&first, 10).unwrap(), Run::Page);
        assert_eq!(
            count(&first, "SELECT COUNT(*) AS n FROM v2_stream_entries"),
            1
        );
        let charge = read_charge(&first).unwrap();
        assert_eq!(charge.stream_bytes, 1);
        assert_eq!(charge.used_bytes, WRAPPERS + 1);

        // Only SQLite survives this incarnation change. The next instance must
        // load the keyset cursor from v2_tasks rather than memory.
        drop(first);
        let second = rows(&backend, "cleanup-after-restart");
        arm(&second, 11).unwrap();
        assert_eq!(run_due(&second, 11).unwrap(), Run::Page);
        assert_eq!(
            count(
                &second,
                "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN ('v2_stream_entries','v2_stream_heads')"
            ),
            0
        );
        let charge = read_charge(&second).unwrap();
        assert_eq!(charge.stream_bytes, 0);
        assert_eq!(charge.used_bytes, WRAPPERS);
        assert_eq!(run_due(&second, 12).unwrap(), Run::Complete);

        drop(second);
        let third = rows(&backend, "cleanup-completed-restart");
        assert_eq!(run_due(&third, 13).unwrap(), Run::Complete);
        assert_eq!(read_charge(&third).unwrap().used_bytes, WRAPPERS);
    }

    #[test]
    fn cleanup_refunds_a_larger_counter_and_logs_one_mismatch() {
        let backend = Arc::new(Sqlite::new());
        let rows = account(&backend);
        seed_entries(&rows, PAGE as u64 + 1);
        seed_charge(&rows, 324, 300, 24);
        arm(&rows, 1).unwrap();

        let (runs, logs) = crate::do_rows::capture_logs(|| {
            (run_due(&rows, 1).unwrap(), run_due(&rows, 2).unwrap())
        });
        assert_eq!(runs, (Run::Page, Run::Page));
        assert_eq!(
            logs,
            [r#"{"engram_retired_stream_mismatch":1,"row_bytes":257,"stream_bytes":300}"#]
        );
        let charge = read_charge(&rows).unwrap();
        assert_eq!(charge.stream_bytes, 0);
        assert_eq!(charge.used_bytes, 24);
        assert_eq!(run_due(&rows, 3).unwrap(), Run::Complete);
    }

    #[test]
    fn cleanup_clamps_a_smaller_counter_without_negative_registers() {
        let backend = Arc::new(Sqlite::new());
        let rows = account(&backend);
        seed_entries(&rows, PAGE as u64 + 1);
        // The counter is below the row bytes, and used_bytes is lower still:
        // both subtraction points must clamp rather than wrapping or stopping.
        seed_charge(&rows, 1, 2, 0);
        arm(&rows, 1).unwrap();

        let (runs, logs) = crate::do_rows::capture_logs(|| {
            (run_due(&rows, 1).unwrap(), run_due(&rows, 2).unwrap())
        });
        assert_eq!(runs, (Run::Page, Run::Page));
        assert_eq!(
            logs,
            [r#"{"engram_retired_stream_mismatch":1,"row_bytes":257,"stream_bytes":2}"#]
        );
        let charge = read_charge(&rows).unwrap();
        assert_eq!(charge.stream_bytes, 0);
        assert_eq!(charge.used_bytes, 0);
        assert_eq!(run_due(&rows, 3).unwrap(), Run::Complete);
    }

    #[test]
    fn cleanup_without_retired_tables_is_idempotent() {
        let backend = Arc::new(Sqlite::new());
        let rows = rows(&backend, "cleanup-empty");
        rows.prepare_publish_schema().unwrap();
        exec(
            &rows,
            "INSERT INTO v2_registers(id,used_bytes,quota_bytes,current_rank,account_generation,delete_episode_seq,purging,retention_keep_generations,stream_bytes,wrapper_bytes) VALUES(1,19,1000,0,0,0,0,0,0,19)",
            &[],
        )
        .unwrap();
        arm(&rows, 1).unwrap();
        assert_eq!(run_due(&rows, 1).unwrap(), Run::Page);
        assert_eq!(read_charge(&rows).unwrap().used_bytes, 19);
        assert_eq!(run_due(&rows, 2).unwrap(), Run::Complete);
    }
}
