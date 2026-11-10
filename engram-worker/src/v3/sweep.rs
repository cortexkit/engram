use super::{
    retention::SWEEP_TASK,
    routes::{AlarmTask, SweepPhase},
    store::SqlStore,
};
use crate::account_do::{
    rows_sql::{AccountRows, RowsError, SqlBackend, SqlParam, SqlRows, R},
    EngramAccountDo,
};
use engram_core::cloud::v3::{
    decide::{self, ClaimCheck, GRACE_MS},
    idset::OwnerKey,
    refusal::Refusal,
    store::*,
    Id,
};
use serde::{Deserialize, Serialize};
use worker::{Response, Result};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
// UTC 11:00 is outside the overnight capture window.
const START_HOUR: u64 = 11 * HOUR;
const STEPS: usize = 30;
const MAX_BATCHES: u32 = 20;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AuditFence {
    reservations: u64,
    batches: u64,
    open: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Progress {
    epoch: u64,
    incarnation: Id,
    phase: SweepPhase,
    cursor: String,
    listed_end: bool,
    missing_after: Option<Id>,
    verified_after: Option<Id>,
    reconciled: bool,
    seq: u64,
    batches: u32,
    anomalies: u64,
    list_steps: u64,
    listed: u64,
    audit_fence: AuditFence,
    audit_ok: bool,
    health_reason: Option<String>,
    halted_at: Option<u64>,
    audit: Option<Audit>,
    finished: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Audit {
    listed: u64,
    expected: u64,
    delta: i128,
}

#[derive(Deserialize)]
struct Task {
    cursor: Option<String>,
    deadline: u64,
}

fn error(e: impl ToString) -> RowsError {
    RowsError::Storage(e.to_string())
}
fn core(e: Refusal) -> RowsError {
    error(e.code())
}
fn integer(n: u64) -> R<SqlParam> {
    crate::bounded_sql_integer(n).map_err(error)?;
    Ok(SqlParam::Integer(i64::try_from(n).map_err(error)?))
}
fn blob(b: impl AsRef<[u8]>) -> SqlParam {
    SqlParam::Blob(b.as_ref().to_vec())
}
fn exec<B: SqlBackend>(rows: &SqlRows<B>, sql: &str, args: &[SqlParam]) -> R<()> {
    rows.counting().exec_direct(sql, args).map_err(error)?;
    Ok(())
}
fn query<B: SqlBackend, T: for<'de> Deserialize<'de>>(
    rows: &SqlRows<B>,
    sql: &str,
    args: &[SqlParam],
) -> R<Vec<T>> {
    rows.counting()
        .query_typed::<T>(sql, args)
        .map(|v| v.into_iter().map(|r| r.into_inner()).collect())
        .map_err(error)
}
fn task<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Task>> {
    Ok(query(
        rows,
        "SELECT cursor,deadline FROM v2_tasks WHERE kind=? AND task_key=''",
        &[SqlParam::Integer(SWEEP_TASK)],
    )?
    .pop())
}
fn progress<B: SqlBackend>(rows: &SqlRows<B>) -> R<Option<Progress>> {
    task(rows)?
        .and_then(|t| t.cursor)
        .map(|s| serde_json::from_str(&s).map_err(error))
        .transpose()
}
fn save<B: SqlBackend>(rows: &SqlRows<B>, p: &Progress, deadline: u64) -> R<()> {
    exec(rows,"INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',?,?) ON CONFLICT(kind,task_key) DO UPDATE SET cursor=excluded.cursor,deadline=excluded.deadline",&[SqlParam::Integer(SWEEP_TASK),SqlParam::Text(serde_json::to_string(p).map_err(error)?),integer(deadline)?])
}
fn next_start(now: u64) -> u64 {
    let today = now / DAY * DAY + START_HOUR;
    if today > now {
        today
    } else {
        today.saturating_add(DAY)
    }
}
pub(crate) fn arm<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<()> {
    if super::retention::ready(rows)? {
        exec(
            rows,
            "INSERT OR IGNORE INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(?,'',NULL,?)",
            &[SqlParam::Integer(SWEEP_TASK), integer(next_start(now))?],
        )?;
    }
    Ok(())
}
pub(crate) fn due_task<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<Option<AlarmTask>> {
    if !allowed(rows)? {
        // A paused task must not leave an overdue alarm spinning while the
        // account waits for an operator or finishes a purge.
        exec(
            rows,
            "UPDATE v2_tasks SET deadline=MAX(deadline,?) WHERE kind=? AND task_key=''",
            &[integer(next_start(now))?, SqlParam::Integer(SWEEP_TASK)],
        )?;
        return Ok(None);
    }
    arm(rows, now)?;
    Ok(task(rows)?
        .filter(|t| t.deadline <= now)
        .map(|_| AlarmTask::Sweep))
}
fn allowed<B: SqlBackend>(rows: &SqlRows<B>) -> R<bool> {
    #[derive(Deserialize)]
    struct Gate {
        v3_ready: u64,
        purging: u64,
        halted: u64,
    }
    Ok(query::<_, Gate>(
        rows,
        "SELECT v3_ready,purging,halted FROM v2_registers WHERE id=1",
        &[],
    )?
    .first()
    .is_some_and(|r| r.v3_ready != 0 && r.purging == 0 && r.halted == 0))
}
fn current<B: SqlBackend>(rows: &SqlRows<B>, p: &Progress) -> R<bool> {
    Ok(allowed(rows)?
        && rows.registers()?.account_incarnation == p.incarnation
        && progress(rows)?.as_ref() == Some(p))
}
fn fence<B: SqlBackend>(rows: &SqlRows<B>) -> R<AuditFence> {
    #[derive(Deserialize)]
    struct Count {
        n: u64,
    }
    let count = |sql| -> R<u64> {
        Ok(query::<_, Count>(rows, sql, &[])?
            .first()
            .ok_or_else(|| error("set_corrupt"))?
            .n)
    };
    Ok(AuditFence {
        reservations: count("SELECT COUNT(*) AS n FROM v3_reservations")?,
        batches: count("SELECT COUNT(*) AS n FROM v3_claim_batches")?,
        open: count("SELECT (SELECT COUNT(*) FROM v3_reservations WHERE state=0)+(SELECT COUNT(*) FROM v3_claim_batches WHERE state IN (0,2)) AS n")?,
    })
}
fn audit_observe<B: SqlBackend>(rows: &SqlRows<B>, p: &mut Progress) -> R<()> {
    // Closed reservation and claim-batch rows survive until scan completion.
    // A changed row count therefore detects a reservation or claim batch that
    // was created and closed while the listing request was suspended.
    p.audit_ok &= p.audit_fence == fence(rows)? && p.audit_fence.open == 0;
    Ok(())
}
fn halt<B: SqlBackend>(rows: &SqlRows<B>, reason: &str, now: u64) -> R<()> {
    rows.atomic(|| {
        exec(rows, "UPDATE v2_registers SET halted=1 WHERE id=1", &[])?;
        let mut p = match progress(rows)? {
            Some(p) => p,
            None => new_progress(rows, now, AuditFence::default())?,
        };
        p.health_reason = Some(format!("sweep_halted {reason}"));
        p.halted_at = Some(now);
        save(rows, &p, next_start(now))?;
        worker::console_error!("sweep_halted {reason}");
        Ok(())
    })
}
fn prefix<B: SqlBackend>(rows: &SqlRows<B>) -> R<String> {
    let first = rows
        .chain_page(0, None)?
        .rows
        .into_iter()
        .next()
        .ok_or_else(|| error("set_corrupt"))?;
    let record =
        engram_core::control::record_from_bytes(&first.wire).ok_or_else(|| error("set_corrupt"))?;
    if let engram_core::control::RecordBody::Genesis { account_id, .. } = record.body {
        Ok(format!("{}/", crate::hex(&account_id)))
    } else {
        Err(error("set_corrupt"))
    }
}
fn mark_owner(seq: u64) -> OwnerKey {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&seq.to_be_bytes());
    OwnerKey {
        kind: 4,
        id,
        version: 0,
    }
}
fn new_progress<B: SqlBackend>(rows: &SqlRows<B>, now: u64, f: AuditFence) -> R<Progress> {
    Ok(Progress {
        epoch: now,
        incarnation: rows.registers()?.account_incarnation,
        phase: SweepPhase::Scan,
        cursor: String::new(),
        listed_end: false,
        missing_after: None,
        verified_after: None,
        reconciled: false,
        seq: 0,
        batches: 0,
        anomalies: 0,
        list_steps: 0,
        listed: 0,
        audit_ok: f.open == 0,
        audit_fence: f,
        health_reason: None,
        halted_at: None,
        audit: None,
        finished: false,
    })
}

pub(crate) fn halted_status<B: SqlBackend>(rows: &SqlRows<B>) -> R<serde_json::Value> {
    #[derive(Deserialize)]
    struct Halted {
        halted: u64,
    }
    let halted = query::<_, Halted>(rows, "SELECT halted FROM v2_registers WHERE id=1", &[])?
        .first()
        .is_some_and(|r| r.halted != 0);
    if !halted {
        return Ok(serde_json::Value::Null);
    }
    let p = progress(rows)?;
    Ok(
        serde_json::json!({"reason":p.as_ref().and_then(|p|p.health_reason.as_deref()).and_then(|s|s.strip_prefix("sweep_halted ")).unwrap_or("set_corrupt"),"at_ms":p.and_then(|p|p.halted_at).unwrap_or(0).to_string()}),
    )
}
fn release_mark<B: SqlBackend>(rows: &SqlRows<B>, store: &SqlStore<'_, B>) -> R<()> {
    if let Some(mark) = store.mark().map_err(core)? {
        super::set_store::SetStore::new(rows)
            .map_err(core)?
            .delete_set(mark_owner(mark.seq))
            .map_err(core)?;
    }
    exec(rows, "DELETE FROM v3_candidates WHERE epoch=1", &[])?;
    exec(
        rows,
        "UPDATE v3_sweep SET payload=NULL,mark_owner=NULL,scan_cursor=NULL WHERE id=1",
        &[],
    )
}
fn begin<B: SqlBackend>(rows: &SqlRows<B>, now: u64) -> R<bool> {
    if !allowed(rows)? {
        return Ok(false);
    }
    let store = SqlStore::new(rows).map_err(core)?;
    rows.atomic(|| {
        if let Some(p) = progress(rows)? {
            if !p.finished || now < p.epoch.saturating_add(DAY) {
                return Ok(false);
            }
        }
        let f = fence(rows)?;
        let p = new_progress(rows, now, f)?;
        save(rows, &p, now)?;
        let effects = decide::mark(&store, now).map_err(core)?;
        if effects
            .iter()
            .any(|e| matches!(e,Effect::Registers(r) if r.halted))
        {
            let reason = decide::live_contributors(&store, now)
                .err()
                .unwrap_or(Refusal::SetCorrupt);
            halt(rows, reason.code(), now)?;
            return Ok(false);
        }
        store.apply(&effects).map_err(core)?;
        let m = store
            .mark()
            .map_err(core)?
            .ok_or_else(|| error("set_corrupt"))?;
        let owner = mark_owner(m.seq);
        exec(
            rows,
            "UPDATE v3_sweep SET epoch=?,mark_owner=?,scan_cursor='' WHERE id=1",
            &[blob(now.to_be_bytes()), blob(owner.encode())],
        )?;
        Ok(true)
    })
}

pub(crate) async fn alarm<B: SqlBackend + 'static>(
    _task: AlarmTask,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    run(rows, account, now, None).await
}
#[cfg(feature = "test-hooks")]
pub(crate) async fn run_phase<B: SqlBackend + 'static>(
    phase: SweepPhase,
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
) -> Result<Response> {
    run(rows, account, now, Some(phase)).await
}

async fn run<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
    requested: Option<SweepPhase>,
) -> Result<Response> {
    let result = run_inner(rows, account, now, requested).await;
    match result {
        Ok(message) => Response::ok(message),
        Err(e) => {
            let text = e.to_string();
            if ["set_corrupt", "closure_digest_mismatch", "intent_mismatch"]
                .iter()
                .any(|s| text.contains(s))
            {
                let reason = if text.contains("closure_digest_mismatch") {
                    "closure_digest_mismatch"
                } else if text.contains("intent_mismatch") {
                    "intent_mismatch"
                } else {
                    "set_corrupt"
                };
                halt(rows, reason, now).map_err(|e| worker::Error::RustError(e.to_string()))?;
                return Response::from_json(
                    &serde_json::json!({"code":"sweep_halted","reason":reason}),
                )
                .map(|r| r.with_status(409));
            }
            Err(worker::Error::RustError(text))
        }
    }
}
async fn run_inner<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    now: u64,
    requested: Option<SweepPhase>,
) -> R<&'static str> {
    if account.sweep_frozen().await.map_err(error)? || !allowed(rows)? {
        return Ok("sweep disabled");
    }
    let store = SqlStore::new(rows).map_err(core)?;
    if let Some(mut p) = progress(rows)? {
        if !p.finished && now >= p.epoch.saturating_add(DAY) {
            rows.atomic(|| {
                release_mark(rows, &store)?;
                p.finished = true;
                save(rows, &p, next_start(now))
            })?;
            return Ok("sweep abandoned");
        }
    }
    if requested == Some(SweepPhase::Mark) || progress(rows)?.is_none_or(|p| p.finished) {
        if requested.is_none() && task(rows)?.is_some_and(|t| t.deadline > now) {
            return Ok("sweep not due");
        }
        begin(rows, now)?;
        return Ok("sweep marked");
    }
    for _ in 0..STEPS {
        if account.sweep_frozen().await.map_err(error)? || !allowed(rows)? {
            return Ok("sweep disabled");
        }
        let Some(p) = progress(rows)? else {
            return Ok("sweep idle");
        };
        if p.finished {
            break;
        }
        if let Some(phase) = requested {
            let matches = phase == p.phase
                || (phase == SweepPhase::Verify && p.phase == SweepPhase::Scan && p.listed_end);
            if !matches {
                break;
            }
        }
        match p.phase {
            SweepPhase::Scan => scan_step(rows, account, p, now).await?,
            SweepPhase::Delete => delete_step(rows, account, p, now).await?,
            SweepPhase::Verify => finish(rows, p, now)?,
            SweepPhase::Mark => return Err(error("set_corrupt")),
        }
    }
    Ok("sweep advanced")
}

fn direct_id(prefix: &str, key: &str) -> Option<Id> {
    let name = key.strip_prefix(prefix)?;
    if name.len() != 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    crate::decode_hex(name)
}
fn next_batch(p: &mut Progress) -> R<Id> {
    p.seq = p.seq.checked_add(1).ok_or_else(|| error("set_corrupt"))?;
    let mut id = [0; 16];
    id[..8].copy_from_slice(&p.epoch.to_be_bytes());
    id[8..].copy_from_slice(&p.seq.to_be_bytes());
    Ok(id)
}
fn buckets<B: SqlBackend>(rows: &SqlRows<B>, store: &SqlStore<'_, B>) -> R<()> {
    let mut deleting = 0u64;
    let mut objects = 0u64;
    for d in store.deletions().map_err(core)? {
        if !d.decremented {
            for m in d.members.iter().filter(|m| !m.uncharged) {
                deleting = deleting
                    .checked_add(m.object.wire_len)
                    .ok_or_else(|| error("set_corrupt"))?;
                objects += 1;
            }
        }
    }
    let abandoned = store
        .candidates()
        .map_err(core)?
        .into_iter()
        .filter(|c| c.abandoned && !c.uncharged)
        .collect::<Vec<_>>();
    let abandoned_bytes = abandoned.iter().try_fold(0u64, |n, c| {
        n.checked_add(c.object.wire_len)
            .ok_or_else(|| error("set_corrupt"))
    })?;
    exec(rows,"UPDATE v2_registers SET deleting_bytes=?,deleting_objects=?,in_flight_deletion_count=?,abandoned_kept_bytes=?,abandoned_kept_objects=?,claimed_bytes=used_bytes-stream_bytes-wrapper_bytes-unspent_allotment WHERE id=1",&[integer(deleting)?,integer(objects)?,integer(store.deletions().map_err(core)?.iter().filter(|d|!d.decremented).count() as u64)?,integer(abandoned_bytes)?,integer(abandoned.len() as u64)?])
}

async fn scan_step<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    mut p: Progress,
    now: u64,
) -> R<()> {
    let store = SqlStore::new(rows).map_err(core)?;
    let prefix = prefix(rows)?;
    let bucket = account.env.bucket("ENGRAM_OBJECTS").map_err(error)?;
    if !p.listed_end {
        // The service can return a short, truncated page. Only truncated=false
        // completes a listing; the cursor advances even across foreign keys.
        let mut list = bucket
            .list()
            .prefix(prefix.clone())
            .delimiter("/")
            .limit(1000);
        #[cfg(feature = "test-hooks")]
        if let Some(limit) = account.v3_hooks.borrow().sweep_list_limit {
            list = list.limit(limit);
        }
        if !p.cursor.is_empty() {
            list = list.start_after(p.cursor.clone());
        }
        let page = list.execute().await.map_err(error)?;
        if account.sweep_frozen().await.map_err(error)? || !current(rows, &p)? {
            return Ok(());
        }
        let mut objects = Vec::new();
        let mut listed = p.listed;
        let mut cursor = p.cursor.clone();
        for object in page.objects() {
            let key = object.key();
            cursor = cursor.max(key.clone());
            if let Some(id) = direct_id(&prefix, &key) {
                objects.push(Object {
                    id,
                    wire_len: object.size(),
                    uploaded_at: object.uploaded().as_millis(),
                });
                if !store.uncharged(id).map_err(core)? {
                    listed = listed
                        .checked_add(object.size())
                        .ok_or_else(|| error("set_corrupt"))?;
                }
            } else {
                worker::console_error!("engram_sweep_foreign_key {key}");
            }
        }
        for common in page.delimited_prefixes() {
            cursor = cursor.max(common);
        }
        if page.truncated() && cursor <= p.cursor {
            return Err(error("R2 listing cursor did not advance"));
        }
        let merged = decide::scan_merge(&store, &objects).map_err(core)?;
        if !merged.retry_delete.is_empty() {
            worker::console_error!("engram_sweep_delete_retry {}", merged.retry_delete.len());
            bucket
                .delete_multiple(
                    merged
                        .retry_delete
                        .iter()
                        .map(|id| format!("{prefix}{}", crate::hex(id)))
                        .collect::<Vec<_>>(),
                )
                .await
                .map_err(error)?;
            #[cfg(feature = "test-hooks")]
            super::hooks::after_await(account, super::hooks::CrashPoint::R2Delete)
                .map_err(error)?;
            if account.sweep_frozen().await.map_err(error)? || !current(rows, &p)? {
                return Ok(());
            }
        }
        rows.atomic(|| {
            store.apply(&merged.effects).map_err(core)?;
            audit_observe(rows, &mut p)?;
            p.listed = listed;
            p.list_steps += 1;
            p.cursor = cursor;
            p.listed_end = !page.truncated();
            exec(
                rows,
                "UPDATE v3_sweep SET scan_cursor=? WHERE id=1",
                &[SqlParam::Text(p.cursor.clone())],
            )?;
            save(rows, &p, now)
        })?;
        return Ok(());
    }
    let mut missing = decide::missing_candidates(&store).map_err(core)?;
    missing.sort_by_key(|c| c.object.id);
    if let Some(c) = missing
        .into_iter()
        .find(|c| p.missing_after.is_none_or(|id| c.object.id > id))
    {
        let object = bucket
            .head(format!("{prefix}{}", crate::hex(&c.object.id)))
            .await
            .map_err(error)?;
        if account.sweep_frozen().await.map_err(error)? || !current(rows, &p)? {
            return Ok(());
        }
        rows.atomic(|| {
            audit_observe(rows, &mut p)?;
            if object.is_none() {
                worker::console_error!(
                    "engram_sweep_missing_candidate {}",
                    crate::hex(&c.object.id)
                );
                let id = next_batch(&mut p)?;
                store
                    .apply(&decide::confirm_missing(&store, c.object.id, id, now).map_err(core)?)
                    .map_err(core)?;
                buckets(rows, &store)?;
            }
            p.missing_after = Some(c.object.id);
            save(rows, &p, now)
        })?;
        return Ok(());
    }
    let mut deletions = store.deletions().map_err(core)?;
    deletions.sort_by_key(|d| d.batch_id);
    if let Some(d) = deletions.into_iter().find(|d| {
        d.state == DeleteState::Deleted && p.verified_after.is_none_or(|id| d.batch_id > id)
    }) {
        let mut observations = Vec::new();
        for m in &d.members {
            let object = bucket
                .head(format!("{prefix}{}", crate::hex(&m.object.id)))
                .await
                .map_err(error)?;
            if account.sweep_frozen().await.map_err(error)? || !current(rows, &p)? {
                return Ok(());
            }
            observations.push((m.object.id, object.map(|o| o.uploaded().as_millis())));
        }
        rows.atomic(|| {
            store
                .apply(&decide::verify_deletion(&store, d.batch_id, &observations).map_err(core)?)
                .map_err(core)?;
            p.verified_after = Some(d.batch_id);
            audit_observe(rows, &mut p)?;
            save(rows, &p, now)
        })?;
        return Ok(());
    }
    rows.atomic(|| {
        audit_observe(rows, &mut p)?;
        if p.audit_ok {
            let r = store.registers().map_err(core)?;
            let expected = r
                .used_bytes
                .checked_sub(r.stream_bytes)
                .and_then(|n| n.checked_sub(r.wrapper_bytes))
                .ok_or_else(|| error("set_corrupt"))?;
            let audit = Audit {
                listed: p.listed,
                expected,
                delta: i128::from(p.listed) - i128::from(expected),
            };
            worker::console_log!(
                "engram_quota_audit {{listed: {}, expected: {}, delta: {}}}",
                audit.listed,
                audit.expected,
                audit.delta
            );
            if audit.delta != 0 {
                p.health_reason = Some("quota_audit_mismatch".into());
            }
            p.audit = Some(audit);
        }
        // complete_scan promotes this listing's candidates to the completed
        // candidate set and advances the watermark before releasing event sets.
        let mark = store
            .mark()
            .map_err(core)?
            .ok_or_else(|| error("set_corrupt"))?;
        let merged = store
            .event_batches()
            .map_err(core)?
            .into_iter()
            .filter(|b| {
                matches!(b.state, BatchState::Committed | BatchState::Resolved)
                    && b.named_seq <= mark.seq
            })
            .map(|b| b.batch_id)
            .collect::<Vec<_>>();
        store
            .apply(&decide::complete_scan(&store).map_err(core)?)
            .map_err(core)?;
        super::retention::scan_completed(rows, now)?;
        let sets = super::set_store::SetStore::new(rows).map_err(core)?;
        for id in merged {
            sets.delete_set(OwnerKey {
                kind: 17,
                id,
                version: 0,
            })
            .map_err(core)?;
        }
        release_mark(rows, &store)?;
        p.reconciled = true;
        p.phase = SweepPhase::Delete;
        save(rows, &p, now)
    })
}

fn intent(d: &Deletion) -> Vec<u8> {
    let mut bytes = b"engram-retired-v3\0".to_vec();
    bytes.extend(d.batch_id);
    bytes.extend((d.members.len() as u32).to_be_bytes());
    for m in &d.members {
        bytes.extend(m.object.id);
        bytes.extend(m.object.wire_len.to_be_bytes());
        bytes.extend(m.object.uploaded_at.to_be_bytes());
    }
    bytes
}
fn intent_key(prefix: &str, id: Id) -> String {
    format!(
        "{prefix}retired/v3/{}/{}",
        u64::from_be_bytes(id[..8].try_into().unwrap()),
        u64::from_be_bytes(id[8..].try_into().unwrap())
    )
}
fn claim<B: SqlBackend>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    p: &mut Progress,
    now: u64,
) -> R<()> {
    let store = SqlStore::new(rows).map_err(core)?;
    let id = next_batch(p)?;
    let result = decide::claim_deletion(&store, id, now).map_err(core)?;
    p.anomalies += result.anomalies.len() as u64;
    for anomaly in &result.anomalies {
        worker::console_error!("engram_sweep_claim_anomaly C4 {}", crate::hex(anomaly));
    }
    let mut halted = result
        .effects
        .iter()
        .any(|e| matches!(e,Effect::Registers(r) if r.halted));
    #[cfg(feature = "test-hooks")]
    let c7 = account.v3_hooks.borrow().sweep_c7.clone();
    #[cfg(not(feature = "test-hooks"))]
    let _ = account;
    let contributors = decide::live_contributors(&store, now).map_err(core)?;
    #[cfg(feature = "test-hooks")]
    let contributors = {
        let mut c = contributors;
        c.push(decide::Contributor {
            kind: decide::ContributorKind::C7,
            ids: c7,
        });
        c
    };
    let mut reason = "set_corrupt".to_string();
    for c in store.candidates().map_err(core)? {
        if (c.abandoned || c.first_seen.saturating_add(GRACE_MS) <= now)
            && !store
                .deletions()
                .map_err(core)?
                .iter()
                .any(|d| d.members.iter().any(|m| m.object.id == c.object.id))
        {
            if let ClaimCheck::Halt(kind) = decide::deletion_claim_check(&contributors, c.object.id)
            {
                halted = true;
                reason = format!("{kind:?}");
                break;
            }
        }
    }
    if halted {
        halt(rows, &reason, now)?;
        return Ok(());
    }
    let has_batch = result
        .effects
        .iter()
        .any(|e| matches!(e, Effect::Deletion(_)));
    store.apply(&result.effects).map_err(core)?;
    buckets(rows, &store)?;
    if has_batch {
        p.batches += 1;
    } else {
        p.phase = SweepPhase::Verify;
    }
    save(rows, p, now)
}
async fn delete_step<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    mut p: Progress,
    now: u64,
) -> R<()> {
    let store = SqlStore::new(rows).map_err(core)?;
    // Finish existing durable deletion claims before opening a new batch.
    let pending = store
        .deletions()
        .map_err(core)?
        .into_iter()
        .find(|d| d.state != DeleteState::Deleted);
    let Some(d) = pending else {
        if p.batches >= MAX_BATCHES {
            p.phase = SweepPhase::Verify;
            save(rows, &p, now)?;
            return Ok(());
        }
        return rows.atomic(|| claim(rows, account, &mut p, now));
    };
    let prefix = prefix(rows)?;
    let bucket = account.env.bucket("ENGRAM_OBJECTS").map_err(error)?;
    if d.state == DeleteState::Claimed {
        let bytes = intent(&d);
        let key = intent_key(&prefix, d.batch_id);
        let written = bucket
            .put(&key, bytes.clone())
            .only_if(worker::Conditional {
                etag_does_not_match: Some("*".into()),
                ..Default::default()
            })
            .execute()
            .await
            .map_err(error)?;
        #[cfg(feature = "test-hooks")]
        super::hooks::after_await(account, super::hooks::CrashPoint::IntentPut).map_err(error)?;
        if account.sweep_frozen().await.map_err(error)? || !current(rows, &p)? {
            return Ok(());
        }
        if written.is_none() {
            let object = bucket
                .get(&key)
                .execute()
                .await
                .map_err(error)?
                .ok_or_else(|| error("intent_mismatch"))?;
            let existing = object
                .body()
                .ok_or_else(|| error("intent_mismatch"))?
                .bytes()
                .await
                .map_err(error)?;
            if account.sweep_frozen().await.map_err(error)? || !current(rows, &p)? {
                return Ok(());
            }
            if existing != bytes {
                return Err(error("intent_mismatch"));
            }
        }
        rows.atomic(|| {
            store
                .apply(&decide::intent_written(&store, d.batch_id).map_err(core)?)
                .map_err(core)
        })?;
        return Ok(());
    }
    bucket
        .delete_multiple(
            d.members
                .iter()
                .map(|m| format!("{prefix}{}", crate::hex(&m.object.id)))
                .collect::<Vec<_>>(),
        )
        .await
        .map_err(error)?;
    #[cfg(feature = "test-hooks")]
    super::hooks::after_await(account, super::hooks::CrashPoint::R2Delete).map_err(error)?;
    if account.sweep_frozen().await.map_err(error)? || !current(rows, &p)? {
        return Ok(());
    }
    rows.atomic(|| {
        store
            .apply(&decide::confirm_delete(&store, d.batch_id, now).map_err(core)?)
            .map_err(core)?;
        buckets(rows, &store)
    })
}
fn finish<B: SqlBackend>(rows: &SqlRows<B>, mut p: Progress, now: u64) -> R<()> {
    p.finished = true;
    save(
        rows,
        &p,
        next_start(now.max(p.epoch.saturating_add(DAY - 1))),
    )
}

#[cfg(feature = "test-hooks")]
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Fixture {
    Init,
    Inspect,
    Sql {
        sql: String,
    },
    Query {
        sql: String,
    },
    Object {
        key: String,
        bytes: Vec<u8>,
    },
    Head {
        key: String,
    },
    Remove {
        key: String,
    },
    Candidate {
        id: Id,
        bytes: u64,
        first_seen: u64,
        #[serde(default)]
        uncharged: bool,
        #[serde(default)]
        abandoned: bool,
    },
    Contributor {
        kind: String,
        id: Id,
    },
    ListLimit {
        limit: u32,
    },
    Objects {
        count: u32,
    },
    Candidates {
        count: u32,
    },
    Deleted {
        id: Id,
        deleted_at: u64,
        #[serde(default)]
        state: Option<u8>,
    },
    Stats,
    ReplayDelete,
}

#[cfg(feature = "test-hooks")]
pub(crate) async fn fixture<B: SqlBackend + 'static>(
    rows: &SqlRows<B>,
    account: &EngramAccountDo,
    data: serde_json::Value,
) -> Result<Response> {
    let action: Fixture =
        serde_json::from_value(data).map_err(|e| worker::Error::RustError(e.to_string()))?;
    let store = SqlStore::new(rows).map_err(|e| worker::Error::RustError(e.code().into()))?;
    let result: R<serde_json::Value>=async {
        match action {
            Fixture::Init=>{
                exec(rows,"UPDATE v2_registers SET v3_ready=1,used_bytes=0,stream_bytes=0,wrapper_bytes=0,halted=0 WHERE id=1",&[])?;
                arm(rows,rows.request_time())?;
            }
            Fixture::ListLimit{limit}=>{account.v3_hooks.borrow_mut().sweep_list_limit=Some(limit);}
            Fixture::Objects{count}=>{
                let bucket=account.env.bucket("ENGRAM_OBJECTS").map_err(error)?;
                let prefix=prefix(rows)?;
                for i in 0..count {
                    let mut id=[0;16];id[12..].copy_from_slice(&i.to_be_bytes());
                    bucket.put(format!("{prefix}{}",crate::hex(&id)),vec![0;7]).execute().await.map_err(error)?;
                }
            }
            Fixture::Candidates{count}=>{
                let effects=(0..count).map(|i|{
                    let mut id=[0;16];id[12..].copy_from_slice(&i.to_be_bytes());
                    Effect::Candidate(Candidate{object:Object{id,wire_len:1,uploaded_at:0},first_seen:0,uncharged:false,abandoned:true})
                }).collect::<Vec<_>>();
                store.apply(&effects).map_err(core)?;
            }
            Fixture::Deleted{id,deleted_at,state}=>{
                let mut batch=[0;16];batch[0]=250;
                let state=match state.unwrap_or(2){0=>DeleteState::Claimed,1=>DeleteState::IntentWritten,_=>DeleteState::Deleted};
                store.apply(&[Effect::Deletion(Deletion{batch_id:batch,members:vec![Candidate{object:Object{id,wire_len:7,uploaded_at:0},first_seen:0,uncharged:false,abandoned:false}],state,decremented:state==DeleteState::Deleted,deleted_at:(state==DeleteState::Deleted).then_some(deleted_at)})]).map_err(core)?;
            }
            Fixture::ReplayDelete=>{
                let d=store.deletions().map_err(core)?.into_iter().next().ok_or_else(||error("missing fixture deletion"))?;
                store.apply(&decide::confirm_delete(&store,d.batch_id,rows.request_time()).map_err(core)?).map_err(core)?;
            }
            Fixture::Stats=>{
                let batches=store.deletions().map_err(core)?;
                let ids=batches.iter().flat_map(|d|d.members.iter().map(|m|m.object.id)).collect::<Vec<_>>();
                let unique=ids.iter().copied().collect::<std::collections::BTreeSet<_>>();
                return Ok(serde_json::json!({"batches":batches.len(),"members":ids.len(),"unique":unique.len(),"max_members":batches.iter().map(|d|d.members.len()).max().unwrap_or(0),"candidates":store.candidates().map_err(core)?.len(),"abandoned":store.candidates().map_err(core)?.iter().filter(|c|c.abandoned).count(),"first_seen":store.candidates().map_err(core)?.iter().map(|c|c.first_seen).collect::<Vec<_>>(),"scan":store.scan_candidates().map_err(core)?.iter().map(|c|serde_json::json!({"id":c.object.id,"first_seen":c.first_seen})).collect::<Vec<_>>()}));
            }
            Fixture::Inspect=>{
                return Ok(serde_json::json!({"now":rows.request_time(),"progress":progress(rows)?,"registers":query::<_,serde_json::Value>(rows,"SELECT * FROM v2_registers WHERE id=1",&[])?}));
            }
            Fixture::Sql{sql}=>{exec(rows,&sql,&[])?;}
            Fixture::Query{sql}=>{return Ok(serde_json::json!(query::<_,serde_json::Value>(rows,&sql,&[])?));}
            Fixture::Object{key,bytes}=>{account.env.bucket("ENGRAM_OBJECTS").map_err(error)?.put(key,bytes).execute().await.map_err(error)?;}
            Fixture::Head{key}=>{return Ok(serde_json::json!({"exists":account.env.bucket("ENGRAM_OBJECTS").map_err(error)?.head(key).await.map_err(error)?.is_some()}));}
            Fixture::Remove{key}=>{account.env.bucket("ENGRAM_OBJECTS").map_err(error)?.delete(key).await.map_err(error)?;}
            Fixture::Candidate{id,bytes,first_seen,uncharged,abandoned}=>{
                store.apply(&[Effect::Candidate(Candidate{object:Object{id,wire_len:bytes,uploaded_at:0},first_seen,uncharged,abandoned})]).map_err(core)?;
                if uncharged {store.apply(&[Effect::Uncharged(id)]).map_err(core)?;}
            }
            Fixture::Contributor{kind,id}=>{
                use engram_core::{client_ops::PublishClaim,cloud::v3::{session::{Head,Hex},closure::{Index,IndexKind},idset::content_digest}};
                let now=rows.request_time();
                let mut r=store.registers().map_err(core)?;
                let key=GenerationKey{device:[31;16],rank:1};
                let effects=match kind.as_str() {
                    "C1"|"C2"=>vec![Effect::Generation(Generation{key,state:if kind=="C1"{GenerationState::Retained}else{GenerationState::Retired},manifest:id,full:vec![id],generation_section:vec![id],sections:std::collections::BTreeMap::from([([32;16],vec![])]),floors:if kind=="C2"{std::collections::BTreeSet::from([[32;16]])}else{Default::default()}})],
                    "C3"=>vec![Effect::Pin(Pin{pin_id:[33;16],generation:key,expires_at:now+DAY,scope:vec![id]})],
                    "E2"=>{r.event_seq+=1;vec![Effect::PinEvent(PinEvent{seq:r.event_seq,scope:vec![id]}),Effect::Registers(r)]},
                    "E1"|"C4"=>{
                        let key=BatchKey{domain:Domain::Publish,owner:[34;16],seq_key:SeqKey::BatchSeq(1)};
                        let mut open=store.open_batches().map_err(core)?;
                        if kind=="C4" {open.insert(key);}else{r.event_seq+=1;}
                        vec![Effect::Batches{put:vec![Batch{key,batch_id:[35;16],device:[31;16],expires_at:now+DAY,claims:vec![PublishClaim{object_id:id,object_type:0,wire_len:7,wire_b3:[0;32]}],settlements:vec![if kind=="C4"{Settlement::Pending}else{Settlement::Named}],state:if kind=="C4"{BatchState::Open}else{BatchState::Committed},named_seq:if kind=="C4"{0}else{r.event_seq}}],remove:vec![],open},Effect::Registers(r)]
                    }
                    "C5"|"C6"|"closure_mismatch"=>{
                        let set=if kind=="C6"{vec![[36;16]]}else{vec![id]};
                        let mut closure=set.clone();closure.push([38;16]);if kind=="C6"{closure.push(id);}closure.sort();
                        let mut effects=vec![];
                        if kind=="C6"{effects.push(Effect::Index([36;16],Index{session_ref:[37;16],kind:IndexKind::Leaf,members:vec![id],finalized:true}));}
                        effects.push(Effect::Container(Container{session_ref:[37;16],holder_device:[31;16],holder_term:1,released:false,bind_gen:1,head:Head{seq:1,token_object_id:Some(Hex([38;16])),token_digest:Some(Hex([0;32])),header_hash:Some(Hex([0;32]))},set,set_version:1,closure_digest:if kind=="closure_mismatch"{[0;16]}else{content_digest(&closure)},handoff_to:None}));
                        effects
                    }
                    "C7"=>{account.v3_hooks.borrow_mut().sweep_c7=vec![id];vec![]}
                    _=>return Err(error("unknown fixture contributor")),
                };
                store.apply(&effects).map_err(core)?;
            }
        }
        Ok(serde_json::json!({"ok":true}))
    }.await;
    match result {
        Ok(v) => Response::from_json(&v),
        Err(e) => Err(worker::Error::RustError(e.to_string())),
    }
}
