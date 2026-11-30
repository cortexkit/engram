//! Expiry refunds only the unused allotment. Pending uploads stay charged until
//! the upload window has elapsed and R2 can be inspected without racing the edge.
use super::{routes::AlarmTask, store::SqlStore};
use crate::{
    account_do::EngramAccountDo,
    rows_sql::{self, SqlBackend, SqlParam, SqlRows},
};
use engram_core::cloud::v3::{
    claim::bind,
    decide::{self, HeadObservation, MAX_EDGE_UPLOAD_MS},
    refusal::Refusal,
    store::*,
    Id,
};
use serde::Deserialize;
use worker::{Response, Result};

// Durable task ranges: retention 100, settlement 101-109,
// sweep 110-119, session expiry 120-129.
pub const EXPIRY_TASK: i64 = crate::rows_sql::task_kinds::PUBLISH_EXPIRY;
pub const RESOLUTION_TASK: i64 = crate::rows_sql::task_kinds::RESOLUTION;
const HEAD_LIMIT: usize = 100;
const RESERVATION_PRUNE_PAGE: i64 = 100;
const RESERVATION_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

// State and domain values in the indexed store columns.
const OPEN: i64 = 0;
const COMMITTED_RESERVATION: i64 = 1;
const EXPIRED_RESERVATION: i64 = 2;
const RESOLVING_BATCH: i64 = 2;
const PUBLISH: i64 = 0;
const SESSION: i64 = 1;

fn storage(error: impl std::fmt::Debug) -> rows_sql::RowsError {
    rows_sql::RowsError::Storage(format!("{error:?}"))
}
fn worker_error(error: impl std::fmt::Debug) -> worker::Error {
    worker::Error::RustError(format!("{error:?}"))
}
fn number(n: u64) -> rows_sql::R<SqlParam> {
    Ok(SqlParam::Integer(i64::try_from(n).map_err(storage)?))
}
fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, params: &[SqlParam]) -> rows_sql::R<()> {
    let before = super::store::read_count(rows);
    let written = rows.counting().exec_direct(sql, params).map_err(storage)?;
    super::store::note_write(rows, sql, written);
    super::store::note_reads(rows, sql, before);
    Ok(())
}

/// Must share the transaction that expires the reservation or refuses its
/// declaration, so a crash cannot refund quota while leaving staging live.
pub fn expire<B: SqlBackend>(
    rows: &SqlRows<B>,
    store: &SqlStore<'_, B>,
    pub_id: Id,
) -> std::result::Result<(), Refusal> {
    store.transaction(|| {
        store.apply(&decide::expire_reservation(store, pub_id)?)?;
        exec(
            rows,
            "DELETE FROM v3_staging WHERE pub_id=?",
            &[SqlParam::Blob(pub_id.to_vec())],
        )
        .map_err(|_| Refusal::SetCorrupt)?;
        Ok(())
    })
}

fn min_expiry<B: SqlBackend>(
    rows: &SqlRows<B>,
    sql: &str,
    params: &[SqlParam],
) -> rows_sql::R<Option<u64>> {
    #[derive(Deserialize)]
    struct Deadline {
        deadline: Option<u64>,
    }
    Ok(rows
        .counting()
        .query_typed::<Deadline>(sql, params)
        .map_err(storage)?
        .first()
        .and_then(|r| r.deadline))
}

fn reservation_expiry<B: SqlBackend>(rows: &SqlRows<B>, state: i64) -> rows_sql::R<Option<u64>> {
    min_expiry(
        rows,
        "SELECT MIN(expires_at) AS deadline FROM v3_reservations
         INDEXED BY v3_reservations_state_expires_at WHERE state=?",
        &[state.into()],
    )
}

fn reservation_prune_deadline<B: SqlBackend>(rows: &SqlRows<B>) -> rows_sql::R<Option<u64>> {
    Ok(reservation_expiry(rows, COMMITTED_RESERVATION)?
        .into_iter()
        .chain(reservation_expiry(rows, EXPIRED_RESERVATION)?)
        .min()
        .map(|at| at.saturating_add(RESERVATION_RETENTION_MS)))
}

/// Seed legacy terminal rows during activation without delaying any existing
/// publication expiry work. New terminal rows are scheduled by `arm`.
pub(super) fn seed_reservation_pruning<B: SqlBackend>(
    rows: &SqlRows<B>,
    now: u64,
) -> rows_sql::R<()> {
    let terminal = rows
        .counting()
        .query_typed::<serde::de::IgnoredAny>(
            "SELECT 1 FROM v3_reservations INDEXED BY v3_reservations_state_expires_at
             WHERE state IN (?,?) LIMIT 1",
            &[COMMITTED_RESERVATION.into(), EXPIRED_RESERVATION.into()],
        )
        .map_err(storage)?;
    if terminal.is_empty() {
        return Ok(());
    }
    let at = reservation_prune_deadline(rows)?
        .ok_or_else(|| storage("terminal reservation without an expiry"))?;
    exec(
        rows,
        "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'v3','',?)
         ON CONFLICT(kind,task_key) DO UPDATE SET deadline=MIN(deadline,excluded.deadline)",
        &[EXPIRY_TASK.into(), number(at.max(now))?],
    )
}

/// Persist deadlines alongside admission, even if no client sends another
/// request. The session task owns Open Session expiry and calls `arm` when it
/// moves a batch to Resolving, where settlement owns it in either domain.
pub fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    let store = SqlStore::existing(rows);
    // Bind every leading index column to a single value so SQLite can find
    // each minimum at the start of its partition without reading batch bodies.
    let batch_expiry = |state: i64, domain: i64| {
        min_expiry(
            rows,
            "SELECT MIN(expires_at) AS deadline FROM v3_claim_batches
             INDEXED BY v3_claim_batches_state_domain_expires_at WHERE state=? AND domain=?",
            &[state.into(), domain.into()],
        )
    };
    let expiry = reservation_prune_deadline(rows)?
        .into_iter()
        .chain(reservation_expiry(rows, OPEN)?)
        .chain(batch_expiry(OPEN, PUBLISH)?)
        .min();
    let resolution = batch_expiry(RESOLVING_BATCH, PUBLISH)?
        .into_iter()
        .chain(batch_expiry(RESOLVING_BATCH, SESSION)?)
        .map(|at| at.saturating_add(MAX_EDGE_UPLOAD_MS))
        .chain(store.uncharged_deadline().map_err(storage)?)
        .min();
    for (kind, deadline) in [(EXPIRY_TASK, expiry), (RESOLUTION_TASK, resolution)] {
        if let Some(at) = deadline {
            exec(rows,"INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'v3','',?) ON CONFLICT(kind,task_key) DO UPDATE SET deadline=excluded.deadline", &[SqlParam::Integer(kind),number(at.max(now))?])?;
        } else {
            exec(
                rows,
                "DELETE FROM v2_tasks WHERE kind=?",
                &[SqlParam::Integer(kind)],
            )?;
        }
    }
    Ok(())
}

fn prune_reservations<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    let Some(cutoff) = now.checked_sub(RESERVATION_RETENTION_MS) else {
        return Ok(());
    };
    exec(
        rows,
        "DELETE FROM v3_reservations WHERE pub_id IN (
            SELECT pub_id FROM v3_reservations INDEXED BY v3_reservations_state_expires_at
            WHERE state IN (?,?) AND expires_at<=?
            ORDER BY state,expires_at,pub_id LIMIT ?
        )",
        &[
            COMMITTED_RESERVATION.into(),
            EXPIRED_RESERVATION.into(),
            number(cutoff)?,
            RESERVATION_PRUNE_PAGE.into(),
        ],
    )
}

pub fn expire_due<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    let store = SqlStore::new(rows).map_err(storage)?;
    store.transaction(|| {
        #[derive(Deserialize)]
        struct Publication { #[serde(with="serde_bytes")] pub_id: Vec<u8> }
        let due = rows.counting().query_typed::<Publication>("SELECT pub_id FROM v3_reservations WHERE state=0 AND expires_at<=? ORDER BY expires_at,pub_id LIMIT 100", &[SqlParam::Integer(i64::try_from(now).map_err(|_|Refusal::InvalidInput)?)]).map_err(|_|Refusal::SetCorrupt)?;
        for p in due {
            expire(rows,&store,p.pub_id.clone().try_into().map_err(|_|Refusal::SetCorrupt)?)?;
        }
        Ok(())
    }).map_err(storage)?;
    prune_reservations(rows, now)?;
    arm(rows, now)
}

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    task: AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    if task == AlarmTask::PublishExpiry {
        expire_due(rows, now).map_err(worker_error)?;
        return Response::ok("publication expiry and reservation pruning");
    }
    let store = SqlStore::new(rows).map_err(worker_error)?;
    let bucket = account.env.bucket("ENGRAM_OBJECTS")?;
    let account_id = rows
        .account_identity()
        .map_err(worker_error)?
        .ok_or_else(|| worker_error("missing account identity"))?;
    let account_bytes = crate::decode_hex::<16>(&account_id)
        .ok_or_else(|| worker_error("invalid account identity"))?;
    let mut heads = 0;
    for key in store.open_batches().map_err(worker_error)? {
        let b = store
            .batch(key)
            .map_err(worker_error)?
            .ok_or_else(|| worker_error("missing open batch"))?;
        if b.state != BatchState::Resolving || now < b.expires_at.saturating_add(MAX_EDGE_UPLOAD_MS)
        {
            continue;
        }
        let mut observations = Vec::new();
        for (claim, state) in b.claims.iter().zip(&b.settlements) {
            if *state != Settlement::Pending {
                continue;
            }
            if heads == HEAD_LIMIT {
                break;
            }
            let object = bucket
                .head(crate::objects::object_key(&account_id, &claim.object_id))
                .await?;
            // One HEAD is one Class B read. Absent and present objects both paid it.
            rows.counting()
                .counters()
                .add_usage(crate::metering::MeterDelta {
                    r2_class_b_ops: 1,
                    ..Default::default()
                });
            #[cfg(feature = "test-hooks")]
            super::hooks::after_await(account, super::hooks::CrashPoint::ResolutionHead)?;
            heads += 1;
            let observation = match object {
                None => HeadObservation::Absent,
                Some(o)
                    if o.custom_metadata()?.get("bind")
                        == Some(&crate::hex(&bind(account_bytes, b.batch_id))) =>
                {
                    HeadObservation::OwnBind {
                        uploaded_at: o.uploaded().as_millis(),
                    }
                }
                Some(_) => {
                    worker::console_error!(
                        "abandoned_claim_foreign_bind account={} object={}",
                        account_id,
                        crate::hex(&claim.object_id)
                    );
                    HeadObservation::ForeignBind
                }
            };
            observations.push((claim.object_id, observation));
        }
        store
            .transaction(|| store.apply(&decide::settle(&store, key, &observations, now)?))
            .map_err(worker_error)?;
        if heads == HEAD_LIMIT {
            break;
        }
    }
    store.prune_uncharged(now).map_err(worker_error)?;
    arm(rows, now).map_err(worker_error)?;
    Response::from_json(&serde_json::json!({"heads":heads}))
}

/// Run at most one due page; callers retain the account's normal alarm rearm.
pub(crate) async fn run_due<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Option<Response>> {
    #[derive(Deserialize)]
    struct Due {
        kind: i64,
    }
    let due = rows.counting().query_typed::<Due>("SELECT kind FROM v2_tasks WHERE kind IN (101,102) AND deadline<=? ORDER BY deadline,kind LIMIT 1", &[number(now).map_err(worker_error)?]).map_err(worker_error)?;
    if let Some(task) = due.first() {
        return alarm(
            if task.kind == EXPIRY_TASK {
                AlarmTask::PublishExpiry
            } else {
                AlarmTask::ResolveAbandoned
            },
            rows,
            account,
            now,
        )
        .await
        .map(Some);
    }
    Ok(None)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{
        rows_sql::{CountingSql, InstanceGauge, RequestCounters},
        test_sqlite::Sqlite,
    };
    use std::sync::Arc;

    #[test]
    fn terminal_reservation_backlog_drains_in_bounded_pages() {
        let counters = RequestCounters::new(Arc::new(InstanceGauge::new("settlement".into())));
        let rows = SqlRows::new(CountingSql::new(Arc::new(Sqlite::new()), counters));
        let store = SqlStore::new(&rows).unwrap();
        let expires_at = 100;
        let prune_at = expires_at + RESERVATION_RETENTION_MS;
        let reservation = |id, state, expires_at| {
            Effect::Reservation(Reservation {
                pub_id: [id; 16],
                device: [0; 16],
                state,
                expires_at,
                unspent: 0,
                sources: vec![],
            })
        };
        let mut effects = (0..101)
            .map(|id| {
                reservation(
                    id,
                    if id % 2 == 0 {
                        ReservationState::Expired
                    } else {
                        ReservationState::Committed
                    },
                    expires_at,
                )
            })
            .collect::<Vec<_>>();
        effects.push(reservation(
            101,
            ReservationState::Committed,
            expires_at + 1,
        ));
        effects.push(reservation(102, ReservationState::Open, prune_at + 2));
        store.apply(&effects).unwrap();
        let count = || {
            rows.counting()
                .query_typed::<serde_json::Value>("SELECT COUNT(*) AS n FROM v3_reservations", &[])
                .unwrap()[0]["n"]
                .as_u64()
                .unwrap()
        };

        arm(&rows, prune_at - 1).unwrap();
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at));
        expire_due(&rows, prune_at).unwrap();
        assert_eq!(count(), 3);
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at));
        expire_due(&rows, prune_at).unwrap();
        assert_eq!(count(), 2);
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at + 1));
        expire_due(&rows, prune_at + 1).unwrap();
        assert!(store.reservation([101; 16]).unwrap().is_none());
        assert_eq!(count(), 1);
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at + 2));
    }
}
