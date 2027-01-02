//! Expiry refunds only the unused allotment. Pending uploads stay charged until
//! the upload window has elapsed and R2 can be inspected without racing the edge.
use super::{routes::AlarmTask, store::SqlStore};
use crate::{
    account_do::EngramAccountDo,
    rows_sql::{self, AccountRows, SqlBackend, SqlParam, SqlRows},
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
const SESSION_EXPIRY_PAGE: i64 = 32;
pub(super) const OPEN_RESERVATION_CAP: usize = 32;
const RESERVATION_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

// State and domain values in the indexed store columns.
const OPEN: i64 = 0;
const COMMITTED_RESERVATION: i64 = 1;
const EXPIRED_RESERVATION: i64 = 2;
const RESOLVING_BATCH: i64 = 2;
const PUBLISH: i64 = 0;
const SESSION: i64 = 1;
const JOURNAL: i64 = 2;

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

pub(super) fn open_reservations<B: SqlBackend>(rows: &SqlRows<B>) -> rows_sql::R<Vec<Id>> {
    #[derive(Deserialize)]
    struct Publication {
        #[serde(with = "serde_bytes")]
        pub_id: Vec<u8>,
    }
    let sql = "SELECT pub_id FROM v3_reservations INDEXED BY v3_reservations_state_expires_at
         WHERE state=0 LIMIT ?";
    let before = super::store::read_count(rows);
    let result = rows
        .counting()
        .query_typed::<Publication>(sql, &[((OPEN_RESERVATION_CAP + 1) as i64).into()]);
    super::store::note_reads(rows, sql, before);
    result
        .map_err(storage)?
        .into_iter()
        .map(|row| row.pub_id.as_slice().try_into().map_err(storage))
        .collect()
}

pub(super) fn reservation_capacity_available<B: SqlBackend>(
    rows: &SqlRows<B>,
) -> rows_sql::R<bool> {
    #[derive(Deserialize)]
    struct Count {
        count: usize,
    }
    let count = rows
        .counting()
        .query_typed::<Count>(
            "SELECT COUNT(*) AS count FROM (SELECT 1 FROM v3_reservations
         INDEXED BY v3_reservations_state_expires_at WHERE state=0 LIMIT ?)",
            &[((OPEN_RESERVATION_CAP + 1) as i64).into()],
        )
        .map_err(storage)?
        .pop()
        .ok_or_else(|| storage("missing reservation count"))?
        .count;
    Ok(count < OPEN_RESERVATION_CAP)
}

fn reservation_prune_deadline<B: SqlBackend>(rows: &SqlRows<B>) -> rows_sql::R<Option<u64>> {
    Ok(reservation_expiry(rows, COMMITTED_RESERVATION)?
        .into_iter()
        .chain(reservation_expiry(rows, EXPIRED_RESERVATION)?)
        .min()
        .map(|at| at.saturating_add(RESERVATION_RETENTION_MS)))
}

fn batch_expiry<B: SqlBackend>(
    rows: &SqlRows<B>,
    state: i64,
    domain: i64,
) -> rows_sql::R<Option<u64>> {
    min_expiry(
        rows,
        "SELECT MIN(expires_at) AS deadline FROM v3_claim_batches
         INDEXED BY v3_claim_batches_state_domain_expires_at WHERE state=? AND domain=?",
        &[state.into(), domain.into()],
    )
}

fn resolving_expiry<B: SqlBackend>(rows: &SqlRows<B>) -> rows_sql::R<Option<(u64, i64)>> {
    Ok(batch_expiry(rows, RESOLVING_BATCH, PUBLISH)?
        .map(|at| (at, PUBLISH))
        .into_iter()
        .chain(batch_expiry(rows, RESOLVING_BATCH, SESSION)?.map(|at| (at, SESSION)))
        .chain(batch_expiry(rows, RESOLVING_BATCH, JOURNAL)?.map(|at| (at, JOURNAL)))
        .min())
}

pub(super) fn deadline<B: SqlBackend>(rows: &SqlRows<B>, kind: i64) -> rows_sql::R<Option<u64>> {
    // Equality on each leading index column lets MIN seek to one partition.
    if kind == EXPIRY_TASK {
        Ok(reservation_prune_deadline(rows)?
            .into_iter()
            .chain(reservation_expiry(rows, OPEN)?)
            .chain(batch_expiry(rows, OPEN, PUBLISH)?)
            .chain(batch_expiry(rows, OPEN, SESSION)?)
            .chain(batch_expiry(rows, OPEN, JOURNAL)?)
            .min())
    } else {
        Ok(resolving_expiry(rows)?
            .map(|(at, _)| at.saturating_add(MAX_EDGE_UPLOAD_MS))
            .into_iter()
            .chain(
                SqlStore::existing(rows)
                    .uncharged_deadline()
                    .map_err(storage)?,
            )
            .min())
    }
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

/// Persist deadlines alongside publication changes and the transition from
/// a legacy session expiry task to shared abandoned-upload resolution.
pub fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    for kind in [EXPIRY_TASK, RESOLUTION_TASK] {
        if let Some(at) = deadline(rows, kind)? {
            arm_task(rows, kind, at.max(now))?;
        }
    }
    Ok(())
}

/// Persist the expiry with admission, before the client can upload anything.
pub(super) fn arm_session_expiry<B: SqlBackend>(rows: &SqlRows<B>, at: u64) -> rows_sql::R<()> {
    arm_task(rows, EXPIRY_TASK, at)
}

fn arm_task<B: SqlBackend>(rows: &SqlRows<B>, kind: i64, at: u64) -> rows_sql::R<()> {
    exec(
        rows,
        "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'v3','',?)
         ON CONFLICT(kind,task_key) DO UPDATE SET deadline=excluded.deadline
         WHERE excluded.deadline<v2_tasks.deadline",
        &[kind.into(), number(at)?],
    )
}

fn prune_reservations<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    let Some(cutoff) = now.checked_sub(RESERVATION_RETENTION_MS) else {
        return Ok(());
    };
    rows.atomic(|| {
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
        )?;
        // This page writes reservation rows outside `SqlStore::apply`, so it
        // advances the audit sequence itself: once for the page, not per row.
        if rows.logical_changes()? != 0 {
            exec(rows, super::store::ADVANCE_AUDIT_SEQUENCE, &[])?;
        }
        Ok(())
    })
}

fn expiry_page<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    let open = reservation_expiry(rows, OPEN)?.filter(|at| *at <= now);
    let prune = reservation_prune_deadline(rows)?.filter(|at| *at <= now);
    let direct = batch_expiry(rows, OPEN, SESSION)?
        .map(|at| (at, SESSION))
        .into_iter()
        .chain(batch_expiry(rows, OPEN, JOURNAL)?.map(|at| (at, JOURNAL)))
        .min();
    if let Some((_, domain)) = direct
        .filter(|(at, _)| *at <= now && open.into_iter().chain(prune).all(|other| *at < other))
    {
        return expire_direct_page(rows, domain, now);
    }
    if prune.is_some_and(|at| open.is_none_or(|open| at < open)) {
        return prune_reservations(rows, now);
    }
    if open.is_none() {
        return Ok(());
    }
    let store = SqlStore::new(rows).map_err(storage)?;
    rows.atomic(|| {
        #[derive(Deserialize)]
        struct Publication { #[serde(with="serde_bytes")] pub_id: Vec<u8> }
        let due = rows.counting().query_typed::<Publication>("SELECT pub_id FROM v3_reservations INDEXED BY v3_reservations_state_expires_at WHERE state=0 AND expires_at<=? ORDER BY expires_at,pub_id LIMIT 100", &[number(now)?]).map_err(storage)?;
        for p in due {
            expire(rows,&store,p.pub_id.clone().try_into().map_err(storage)?).map_err(storage)?;
        }
        // Expiring a publication can create work for a different task.
        if let Some(at) = deadline(rows, RESOLUTION_TASK)? {
            arm_task(rows, RESOLUTION_TASK, at.max(now))?;
        }
        Ok(())
    })
}

fn expire_direct_page<B: SqlBackend>(rows: &SqlRows<B>, domain: i64, now: u64) -> rows_sql::R<()> {
    let store = SqlStore::existing(rows);
    rows.atomic(|| {
        // The first two columns are fixed. Ordering by only the third lets
        // SQLite stop at the limit even when many claims share a deadline.
        let keys = batch_keys(
            rows,
            "SELECT owner,seq_key FROM v3_claim_batches INDEXED BY v3_claim_batches_state_domain_expires_at
             WHERE state=? AND domain=? AND expires_at<=? ORDER BY expires_at LIMIT ?",
            OPEN,
            domain,
            now,
            SESSION_EXPIRY_PAGE,
        )?;
        for key in keys {
            let effects = match key.domain {
                Domain::Session => decide::expire_session_batch(&store, key, now),
                Domain::Journal => decide::expire_journal_batch(&store, key, now),
                Domain::Publish => return Err(storage("publication in direct claim expiry")),
            }.map_err(storage)?;
            store.apply(&effects).map_err(storage)?;
        }
        // Commit the handoff with the state transitions. After a crash the
        // expiry retry sees no Open rows for these claims, but resolution
        // must still find them and inspect the uploads.
        if let Some(at) = deadline(rows, RESOLUTION_TASK)? {
            arm_task(rows, RESOLUTION_TASK, at.max(now))?;
        }
        Ok(())
    })
}

#[cfg(test)]
pub fn expire_due<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> rows_sql::R<()> {
    let retry = super::alarms::consume_for_test(rows, EXPIRY_TASK, "v3", now)?;
    expiry_page(rows, now)?;
    super::alarms::finish(
        rows,
        EXPIRY_TASK,
        "v3",
        retry,
        deadline(rows, EXPIRY_TASK)?.map(|at| at.max(now)),
    )
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn alarm<B: SqlBackend + 'static>(
    task: AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    let kind = if task == AlarmTask::PublishExpiry {
        EXPIRY_TASK
    } else {
        RESOLUTION_TASK
    };
    let retry = super::alarms::consume_for_test(rows, kind, "v3", now).map_err(worker_error)?;
    let response = page(task, rows, account, now).await?;
    let next = deadline(rows, kind)
        .map_err(worker_error)?
        .map(|at| at.max(now));
    super::alarms::finish(rows, kind, "v3", retry, next).map_err(worker_error)?;
    Ok(response)
}

pub(super) async fn page<B: SqlBackend + 'static>(
    task: AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    if task == AlarmTask::PublishExpiry {
        expiry_page(rows, now).map_err(worker_error)?;
        return Response::ok("publication expiry and reservation pruning");
    }
    let store = SqlStore::new(rows).map_err(worker_error)?;
    let resolving = resolving_expiry(rows)
        .map_err(worker_error)?
        .and_then(|(at, domain)| {
            at.checked_add(MAX_EDGE_UPLOAD_MS)
                .filter(|at| *at <= now)
                .map(|at| (at, domain))
        });
    if store
        .uncharged_deadline()
        .map_err(worker_error)?
        .is_some_and(|at| at <= now && resolving.is_none_or(|(due, _)| at < due))
    {
        store.prune_uncharged(now).map_err(worker_error)?;
        return Response::from_json(&serde_json::json!({"heads":0}));
    }
    let Some((_, domain)) = resolving else {
        return Response::from_json(&serde_json::json!({"heads":0}));
    };
    let bucket = account.env.bucket("ENGRAM_OBJECTS")?;
    let account_id = rows
        .account_identity()
        .map_err(worker_error)?
        .ok_or_else(|| worker_error("missing account identity"))?;
    let account_bytes = crate::decode_hex::<16>(&account_id)
        .ok_or_else(|| worker_error("invalid account identity"))?;
    let incarnation = rows.registers().map_err(worker_error)?.account_incarnation;
    let mut heads = 0;
    for key in resolving_keys(rows, domain, now - MAX_EDGE_UPLOAD_MS).map_err(worker_error)? {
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
            {
                if crate::test_hooks_enabled(&account.env) {
                    account.test_resolution_pause.wait().await?;
                }
                super::hooks::after_await(account, super::hooks::CrashPoint::ResolutionHead)?;
            }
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
        let applied = rows
            .atomic(|| {
                if rows.account_wipe_state()? != Some(false)
                    || rows.registers()?.account_incarnation != incarnation
                {
                    return Ok(false);
                }
                store
                    .transaction(|| store.apply(&decide::settle(&store, key, &observations, now)?))
                    .map_err(storage)?;
                Ok(true)
            })
            .map_err(worker_error)?;
        if !applied || heads == HEAD_LIMIT {
            break;
        }
    }
    Response::from_json(&serde_json::json!({"heads":heads}))
}

fn resolving_keys<B: SqlBackend>(
    rows: &SqlRows<B>,
    domain: i64,
    cutoff: u64,
) -> rows_sql::R<Vec<BatchKey>> {
    batch_keys(
        rows,
        "SELECT owner,seq_key FROM v3_claim_batches INDEXED BY v3_claim_batches_state_domain_expires_at
         WHERE state=? AND domain=? AND expires_at<=? ORDER BY expires_at,owner,seq_key LIMIT ?",
        RESOLVING_BATCH,
        domain,
        cutoff,
        HEAD_LIMIT as i64,
    )
}

fn batch_keys<B: SqlBackend>(
    rows: &SqlRows<B>,
    sql: &str,
    state: i64,
    domain: i64,
    cutoff: u64,
    limit: i64,
) -> rows_sql::R<Vec<BatchKey>> {
    #[derive(Deserialize)]
    struct Key {
        #[serde(with = "serde_bytes")]
        owner: Vec<u8>,
        #[serde(with = "serde_bytes")]
        seq_key: Vec<u8>,
    }
    rows.counting()
        .query_typed::<Key>(
            sql,
            &[state.into(), domain.into(), number(cutoff)?, limit.into()],
        )
        .map_err(storage)?
        .into_iter()
        .map(|row| {
            let owner = row.owner.as_slice().try_into().map_err(storage)?;
            let (domain, seq_key) = match (domain, row.seq_key.split_first()) {
                (PUBLISH, Some((0, bytes))) => (
                    Domain::Publish,
                    SeqKey::BatchSeq(u64::from_be_bytes(bytes.try_into().map_err(storage)?)),
                ),
                (SESSION, Some((1, bytes))) => (
                    Domain::Session,
                    SeqKey::ClientKey(bytes.try_into().map_err(storage)?),
                ),
                (JOURNAL, Some((1, bytes))) => (
                    Domain::Journal,
                    SeqKey::ClientKey(bytes.try_into().map_err(storage)?),
                ),
                _ => return Err(storage("invalid claim batch key")),
            };
            Ok(BatchKey {
                domain,
                owner,
                seq_key,
            })
        })
        .collect()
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
    fn indexed_session_claim_expiry_drains_two_devices_in_bounded_pages() {
        let counters = RequestCounters::new(Arc::new(InstanceGauge::new("settlement".into())));
        let rows = SqlRows::new(CountingSql::new(Arc::new(Sqlite::new()), counters));
        let store = SqlStore::new(&rows).unwrap();
        store
            .apply(&[Effect::Registers(Registers::default())])
            .unwrap();
        let expires_at = 100;
        let put = (0..64)
            .map(|id| Batch {
                key: BatchKey {
                    domain: Domain::Session,
                    owner: [id / 32; 16],
                    seq_key: SeqKey::ClientKey([id; 16]),
                },
                batch_id: [id; 16],
                device: [id / 32; 16],
                expires_at: expires_at + u64::from(id == 63),
                claims: vec![],
                settlements: vec![],
                state: BatchState::Open,
                named_seq: 0,
            })
            .collect::<Vec<_>>();
        let last = put.last().unwrap().key;
        store
            .apply(&[Effect::Batches {
                open: put.iter().map(|b| b.key).collect(),
                put,
                remove: vec![],
            }])
            .unwrap();
        // Only the shared task is durable; there are no per-claim rows.
        arm_session_expiry(&rows, expires_at + 1).unwrap();
        arm_session_expiry(&rows, expires_at).unwrap();
        let open = || {
            rows.counting()
                .query_typed::<serde_json::Value>(
                    "SELECT COUNT(*) AS n FROM v3_claim_batches WHERE state=0",
                    &[],
                )
                .unwrap()[0]["n"]
                .as_u64()
                .unwrap()
        };

        assert_eq!(deadline(&rows, EXPIRY_TASK).unwrap(), Some(expires_at));
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(expires_at));
        expiry_page(&rows, expires_at - 1).unwrap();
        assert_eq!(open(), 64);
        expire_due(&rows, expires_at).unwrap();
        assert_eq!(open(), 32);
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(expires_at));
        expire_due(&rows, expires_at).unwrap();
        assert_eq!(open(), 1);
        assert_eq!(
            rows.earliest_alarm_deadline().unwrap(),
            Some(expires_at + 1)
        );
        expire_due(&rows, expires_at - 1).unwrap();
        assert_eq!(store.batch(last).unwrap().unwrap().state, BatchState::Open);
        expire_due(&rows, expires_at + 1).unwrap();
        assert_eq!(open(), 0);
        assert_eq!(deadline(&rows, EXPIRY_TASK).unwrap(), None);
        assert_eq!(
            rows.earliest_alarm_deadline().unwrap(),
            Some(expires_at + MAX_EDGE_UPLOAD_MS)
        );
    }

    #[test]
    fn terminal_reservation_backlog_drains_in_bounded_pages() {
        let counters = RequestCounters::new(Arc::new(InstanceGauge::new("settlement".into())));
        let rows = SqlRows::new(CountingSql::new(Arc::new(Sqlite::new()), counters));
        let store = SqlStore::new(&rows).unwrap();
        store
            .apply(&[Effect::Registers(Registers::default())])
            .unwrap();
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
        let audit_sequence = || {
            rows.counting()
                .query_typed::<serde_json::Value>(
                    "SELECT audit_mutation_seq AS n FROM v2_registers WHERE id=1",
                    &[],
                )
                .unwrap()[0]["n"]
                .as_u64()
                .unwrap()
        };
        let before = audit_sequence();
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at));
        expire_due(&rows, prune_at).unwrap();
        // One step for the whole 100-row page, not one per deleted row.
        assert_eq!(audit_sequence() - before, 1);
        assert_eq!(count(), 3);
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at));
        expire_due(&rows, prune_at).unwrap();
        assert_eq!(audit_sequence() - before, 2);
        assert_eq!(count(), 2);
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at + 1));
        expire_due(&rows, prune_at + 1).unwrap();
        assert!(store.reservation([101; 16]).unwrap().is_none());
        assert_eq!(count(), 1);
        assert_eq!(rows.earliest_alarm_deadline().unwrap(), Some(prune_at + 2));
    }
}
