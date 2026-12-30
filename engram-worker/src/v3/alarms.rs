//! Dispatch the account's bounded maintenance pages from their durable deadlines.
use super::{retention, routes::AlarmTask, sessions, settlement, sweep};
use crate::{
    account_do::EngramAccountDo,
    rows_sql::{task_kinds, AccountRows, RowsError, SqlBackend, SqlParam, SqlRows, R},
};
use serde::Deserialize;
use worker::{Error, Response, Result};

const RETRY_MS: u64 = 60_000;

fn number(at: u64) -> R<SqlParam> {
    i64::try_from(at)
        .map(SqlParam::Integer)
        .map_err(|e| RowsError::Storage(e.to_string()))
}

fn worker_error(error: RowsError) -> Error {
    Error::RustError(error.to_string())
}

fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<()> {
    let written = rows
        .counting()
        .exec_direct(sql, args)
        .map_err(RowsError::Storage)?;
    super::store::note_write(rows, sql, written);
    Ok(())
}

#[derive(Deserialize)]
struct Task {
    kind: i64,
    deadline: u64,
}

enum Work {
    SessionExpiry,
    Singleton {
        kind: i64,
        key: &'static str,
        retry: u64,
    },
}

pub(crate) struct Completion {
    pub(crate) response: Response,
    pub(crate) incarnation: Option<[u8; 16]>,
    pub(crate) started_wipe: bool,
}

// Iteration order is the tie break. Only canonical singleton task rows count.
const TASKS: [(i64, &str); 6] = [
    (task_kinds::PUBLISH_EXPIRY, "v3"),
    (task_kinds::RESOLUTION, "v3"),
    (task_kinds::RETENTION, ""),
    (task_kinds::PIN_SWEEP, ""),
    (task_kinds::SWEEP, ""),
    (task_kinds::CREDIT_EXPIRY, ""),
];

fn select<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<Option<(Work, [u8; 16])>> {
    rows.atomic(|| {
        let now_param = number(now)?;
        let due = rows
            .counting()
            .query_typed::<Task>(
                "SELECT kind,deadline FROM v2_tasks WHERE (kind,task_key) IN
                 (VALUES (?,'v3'),(?,'v3'),(?,''),(?,''),(?,''),(?,'')) AND deadline<=?",
                &[
                    TASKS[0].0.into(),
                    TASKS[1].0.into(),
                    TASKS[2].0.into(),
                    TASKS[3].0.into(),
                    TASKS[4].0.into(),
                    TASKS[5].0.into(),
                    now_param.clone(),
                ],
            )
            .map_err(RowsError::Storage)?;
        let singleton = TASKS
            .iter()
            .filter_map(|(kind, key)| {
                due.iter()
                    .find(|row| row.kind == *kind)
                    .map(|row| (row, *key))
            })
            .min_by_key(|(row, _)| row.deadline);

        #[derive(Deserialize)]
        struct Deadline {
            deadline: Option<u64>,
        }
        // One indexed minimum per expiry kind, even when many sessions are due.
        let session = rows
            .counting()
            .query_typed::<Deadline>(
                "SELECT MIN(deadline) AS deadline FROM v2_tasks WHERE kind=?1 AND deadline<=?3
                 UNION ALL
                 SELECT MIN(deadline) AS deadline FROM v2_tasks WHERE kind=?2 AND deadline<=?3",
                &[
                    task_kinds::SESSION_BATCH_EXPIRY.into(),
                    task_kinds::SESSION_INDEX_EXPIRY.into(),
                    now_param,
                ],
            )
            .map_err(RowsError::Storage)?
            .iter()
            .filter_map(|row| row.deadline)
            .min();
        let work =
            if session.is_some_and(|at| singleton.is_none_or(|(task, _)| at <= task.deadline)) {
                // A sweep continuation is scheduled at its last page's completion
                // time. On a tie let the session expiry page go first.
                Work::SessionExpiry
            } else if let Some((task, key)) = singleton {
                let retry = now.saturating_add(RETRY_MS);
                exec(
                    rows,
                    "UPDATE v2_tasks SET deadline=? WHERE kind=? AND task_key=?",
                    &[number(retry)?, task.kind.into(), key.into()],
                )?;
                Work::Singleton {
                    kind: task.kind,
                    key,
                    retry,
                }
            } else {
                return Ok(None);
            };
        Ok(Some((work, rows.registers()?.account_incarnation)))
    })
}

fn defer_session_expiry<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    let retry = now.saturating_add(RETRY_MS);
    rows.atomic(|| {
        exec(
            rows,
            "UPDATE v2_tasks SET deadline=? WHERE kind IN (?,?) AND deadline<=?",
            &[
                number(retry)?,
                task_kinds::SESSION_BATCH_EXPIRY.into(),
                task_kinds::SESSION_INDEX_EXPIRY.into(),
                number(now)?,
            ],
        )
    })
}

fn current<B: SqlBackend>(rows: &SqlRows<B>, incarnation: [u8; 16]) -> R<bool> {
    Ok(rows.account_wipe_state()? == Some(false)
        && rows.registers()?.account_incarnation == incarnation)
}

pub(super) fn finish<B: SqlBackend>(
    rows: &SqlRows<B>,
    kind: i64,
    key: &str,
    retry: u64,
    next: Option<u64>,
) -> R<()> {
    // The row might have been removed by a wipe. Never recreate it here.
    let args = [kind.into(), key.into(), number(retry)?];
    if let Some(next) = next {
        exec(
            rows,
            "UPDATE v2_tasks SET deadline=CASE WHEN deadline<?3 THEN MIN(deadline,?4) ELSE ?4 END
             WHERE kind=?1 AND task_key=?2 AND deadline<=?3",
            &[kind.into(), key.into(), number(retry)?, number(next)?],
        )?;
    } else {
        exec(
            rows,
            "DELETE FROM v2_tasks WHERE kind=? AND task_key=? AND deadline=?",
            &args,
        )?;
    }
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
pub(super) fn consume_for_test<B: SqlBackend>(
    rows: &SqlRows<B>,
    kind: i64,
    key: &str,
    now: u64,
) -> R<u64> {
    let retry = now.saturating_add(RETRY_MS);
    exec(
        rows,
        "UPDATE v2_tasks SET deadline=? WHERE kind=? AND task_key=?",
        &[number(retry)?, kind.into(), key.into()],
    )?;
    Ok(retry)
}

pub(crate) async fn run_due<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Option<Completion>> {
    // A session-only account may never publish a backup to arm the daily sweep.
    // Seed it on an alarm wake too, without changing any earlier deadline.
    sweep::arm(rows, now).map_err(worker_error)?;
    let Some((work, incarnation)) = select(rows, now).map_err(worker_error)? else {
        return Ok(None);
    };
    let Work::Singleton { kind, key, retry } = work else {
        crate::do_rows::route("session-expiry");
        if let Err(error) = sessions::expiry_page(rows, now) {
            // The page rolled back. Defer both due expiry kinds separately so
            // the runtime's next wake can run other tasks even if expiry keeps failing.
            let message = format!("session expiry: {}", error.code());
            return Err(Error::RustError(match defer_session_expiry(rows, now) {
                Ok(()) => message,
                Err(error) => format!("{message}; retry not deferred: {error}"),
            }));
        }
        return Ok(Some(Completion {
            response: Response::from_json(&())?,
            incarnation: Some(incarnation),
            started_wipe: false,
        }));
    };
    crate::do_rows::route(match kind {
        task_kinds::PUBLISH_EXPIRY => "publish-expiry",
        task_kinds::RESOLUTION => "resolve-abandoned",
        task_kinds::RETENTION => "retention",
        task_kinds::PIN_SWEEP => "pin-sweep",
        task_kinds::SWEEP => "sweep",
        task_kinds::CREDIT_EXPIRY => "credit-expiry",
        _ => unreachable!("selected a maintenance task"),
    });
    // Do not rely on a successful return to schedule the retry: the isolate
    // can disappear after consuming the deadline and before the task's I/O.
    account.rearm_publish_alarm(rows).await?;
    if !current(rows, incarnation).map_err(worker_error)? {
        return Ok(Some(Completion {
            response: Response::ok("maintenance superseded")?,
            incarnation: None,
            started_wipe: false,
        }));
    }
    if kind == task_kinds::CREDIT_EXPIRY {
        let started_wipe =
            crate::credit::confirm_expiry(rows, &account.env, now, retry, incarnation).await?;
        return Ok(Some(Completion {
            response: Response::from_json(&serde_json::json!({"creditWipeStarted": started_wipe}))?,
            incarnation: (!started_wipe).then_some(incarnation),
            started_wipe,
        }));
    }
    let (response, next) = match kind {
        task_kinds::PUBLISH_EXPIRY | task_kinds::RESOLUTION => {
            let task = if kind == task_kinds::PUBLISH_EXPIRY {
                AlarmTask::PublishExpiry
            } else {
                AlarmTask::ResolveAbandoned
            };
            let response = settlement::page(task, rows, account, now).await?;
            #[cfg(feature = "test-hooks")]
            if task == AlarmTask::PublishExpiry {
                super::hooks::after_await(account, super::hooks::CrashPoint::ExpiryPage)?;
            }
            let next = if current(rows, incarnation).map_err(worker_error)? {
                settlement::deadline(rows, kind).map_err(worker_error)?
            } else {
                None
            };
            (response, next)
        }
        task_kinds::RETENTION => retention::page(rows, account, now).await?,
        task_kinds::PIN_SWEEP => retention::pin_page(rows, now)?,
        task_kinds::SWEEP => sweep::page(rows, account, now).await?,
        _ => unreachable!("selected a maintenance task"),
    };
    let next = next.map(|at| {
        if at <= now {
            account.maintenance_now().max(now)
        } else {
            at
        }
    });
    rows.atomic(|| {
        if current(rows, incarnation)? {
            finish(rows, kind, key, retry, next)?;
        }
        Ok(())
    })
    .map_err(worker_error)?;
    Ok(Some(Completion {
        response,
        incarnation: Some(incarnation),
        started_wipe: false,
    }))
}
