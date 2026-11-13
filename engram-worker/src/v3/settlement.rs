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

/// Persist deadlines alongside admission. The account's existing MIN(deadline)
/// rearm includes these tasks, even if no client ever sends another request.
/// Publish expiry is owned here; session expiry is owned by the session task.
/// After moving a session batch to Resolving, that task must call `arm` in the
/// same transaction. Resolution then treats both domains identically.
pub fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    let store = SqlStore::new(rows).map_err(storage)?;
    #[derive(Deserialize)]
    struct Deadline {
        deadline: Option<u64>,
    }
    let mut expiry = rows
        .counting()
        .query_typed::<Deadline>(
            "SELECT MIN(expires_at) AS deadline FROM v3_reservations WHERE state=0",
            &[],
        )
        .map_err(storage)?
        .first()
        .and_then(|r| r.deadline);
    let mut resolution = store.uncharged_deadline().map_err(storage)?;
    for key in store.open_batches().map_err(storage)? {
        let b = store
            .batch(key)
            .map_err(storage)?
            .ok_or_else(|| storage("missing open batch"))?;
        if b.state == BatchState::Open && key.domain == Domain::Session {
            continue;
        }
        let target = if b.state == BatchState::Open {
            &mut expiry
        } else {
            &mut resolution
        };
        let at = if b.state == BatchState::Open {
            b.expires_at
        } else {
            b.expires_at.saturating_add(MAX_EDGE_UPLOAD_MS)
        };
        *target = Some(target.map_or(at, |old| old.min(at)));
    }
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
        return Response::ok("publication and session expiry");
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
