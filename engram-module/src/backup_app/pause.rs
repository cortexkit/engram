use super::request_keys::{Answer, Refusal, RequestKey, Scope};
use crate::{approval, EngramState};
use engram_core::scheduler::HOURLY_MS;
use engram_store::BackupPause;
use serde_json::{json, Value};
use std::sync::Arc;
use subc_protocol::Frame;
use tokio::sync::mpsc;

pub(crate) const PAUSE: &str = "backup.pause";
pub(crate) const RESUME: &str = "backup.resume";
const DAY: u64 = 24 * HOURLY_MS;

pub(crate) fn handles(method: &str) -> bool {
    matches!(method, PAUSE | RESUME)
}

fn validate_until(params: &Value, now: u64) -> Result<Option<u64>, Refusal> {
    params
        .get("until")
        .map(|until| {
            until
                .as_u64()
                .filter(|&until| {
                    until > now && until <= now.saturating_add(engram_store::MAX_BACKUP_PAUSE_MS)
                })
                .ok_or_else(|| Refusal::new("invalid_request", "until must be in the next 30 days"))
        })
        .transpose()
}

pub(crate) async fn handle(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    method: &str,
    mut params: Value,
) -> Answer {
    let method = if method == PAUSE { PAUSE } else { RESUME };
    let request = RequestKey::parse(method, &mut params)?;
    let scope = super::jobs::blocking(state, |state| Scope::read(state)).await??;
    let gate = state.backup_request_keys.gate(scope.account, &request);
    let _locked = gate.lock().await;
    let (request, scope, replay) = super::jobs::blocking(state, move |_| {
        let replay = request.replay(&scope)?;
        Ok::<_, Refusal>((request, scope, replay))
    })
    .await??;
    if let Some(answer) = replay {
        return answer;
    }
    if method == PAUSE {
        if let Err(refusal) = validate_until(&params, super::now_ms()) {
            return super::jobs::blocking(state, move |_| {
                request.commit(&scope, |_, _| Ok(Err(refusal.before())))
            })
            .await
            .map_err(Refusal::uncertain)?;
        }
    }
    let summary = if method == PAUSE {
        "Pause scheduled backups on this computer?"
    } else {
        "Resume scheduled backups on this computer?"
    };
    state
        .operator
        .confirm(
            writer,
            frame,
            summary.into(),
            approval::routine_confirmation_operation(method, false),
        )
        .await
        .map_err(|refusal| {
            let mut detail = refusal.daemon_detail();
            detail["message"] = json!(crate::operator_confirm::REFUSAL_MESSAGE);
            Refusal::with_detail(refusal.code, detail).before()
        })?;

    super::jobs::blocking(state, move |state| {
        let answer = request.commit(&scope, |write, now| {
            if method == RESUME {
                write.clear_pause()?;
                return Ok(Ok(json!({})));
            }
            let until = match validate_until(&params, now) {
                Ok(until) => until,
                Err(refusal) => return Ok(Err(refusal.before())),
            };
            write.put_pause(BackupPause {
                started_at_ms: now,
                until_at_ms: until,
            })?;
            Ok(Ok(json!({"paused": paused_member(until)})))
        });
        if answer.is_ok() {
            if method == PAUSE {
                state.pause_running_upload();
            }
            state.backup_activity.pause_changed.notify_one();
            state.refresh_health_cache();
            state.backup_activity.notify();
        }
        answer
    })
    .await
    .map_err(Refusal::uncertain)?
}

pub(super) fn paused_member(until: Option<u64>) -> Value {
    until.map_or_else(|| json!({}), |until| json!({"until": until}))
}

pub(crate) fn health(pause: BackupPause, now: u64) -> (bool, String) {
    let days = now.saturating_sub(pause.started_at_ms) / DAY;
    if days >= 7 {
        return (false, format!("Backups have been paused for {days} days."));
    }
    let until = pause
        .until_at_ms
        .and_then(|ms| chrono::DateTime::from_timestamp_millis(ms.try_into().ok()?));
    let sentence = match until {
        Some(at) => format!(
            "Backups are paused until {}.",
            at.with_timezone(&chrono::Local).format("%-d %b, %H:%M %:z")
        ),
        None => "Backups are paused until you resume them.".into(),
    };
    (true, sentence)
}

// The read ignores expired rows; the scheduler removes them without deleting a
// pause that was extended concurrently.
pub(crate) fn scheduled_is_paused(
    state: &EngramState,
    store: &engram_store::EngramStore,
    account: [u8; 16],
    now: u64,
) -> Result<bool, engram_store::EngramStoreError> {
    if store.backup_pause(account, now)?.is_some() {
        return Ok(true);
    }
    if store.with_backup_app_write(account, |write| write.clear_expired_pause(now))? {
        state.backup_activity.notify();
    }
    Ok(store.backup_pause(account, now)?.is_some())
}

pub(crate) const PAUSED: &str = "paused";

pub(crate) fn admit_scheduled(
    store: &engram_store::EngramStore,
    account: [u8; 16],
    now: u64,
) -> Result<(), (String, String)> {
    match store
        .backup_pause(account, now)
        .map_err(crate::store_error)?
    {
        Some(pause) => Err((PAUSED.into(), health(pause, now).1)),
        None => Ok(()),
    }
}
