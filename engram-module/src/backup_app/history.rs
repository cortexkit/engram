use super::{now_ms, EngramState, Refusal};
use crate::store_error;
use engram_core::jwt::{b64url_decode, b64url_encode};
use engram_store::{
    BackupRun, BackupRunOutcome, BackupRunPosition, BackupRunTrigger, EngramStore,
    GenerationTrigger,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const HISTORY: &str = "backup.history";

#[derive(Serialize, Deserialize)]
struct Cursor {
    account: [u8; 16],
    account_generation: u32,
    limit: u32,
    after: (u64, u64),
}

impl EngramState {
    pub(crate) fn backup_history(&self, params: &Value) -> Result<Value, Refusal> {
        let ks = self.enrollment_checked()?.ok_or_else(super::not_enrolled)?;
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| ("no_storage".into(), "No managed storage.".into()))?;
        let limit = match params.get("limit") {
            None => 50,
            Some(limit) => limit
                .as_u64()
                .filter(|limit| (1..=100).contains(limit))
                .ok_or_else(|| {
                    (
                        "invalid_request".into(),
                        "limit must be an integer from 1 to 100.".into(),
                    )
                })? as u32,
        };
        let before = params
            .get("cursor")
            .map(|cursor| {
                cursor
                    .as_str()
                    .filter(|text| text.len() <= 512)
                    .and_then(b64url_decode)
                    .and_then(|bytes| serde_json::from_slice::<Cursor>(&bytes).ok())
                    .filter(|cursor| {
                        cursor.account == ks.account_id
                            && cursor.account_generation == ks.account_generation
                            && cursor.limit == limit
                            && cursor.after.0 <= i64::MAX as u64
                            && (1..=i64::MAX as u64).contains(&cursor.after.1)
                    })
                    .map(|cursor| BackupRunPosition {
                        started_at_ms: cursor.after.0,
                        id: cursor.after.1,
                    })
                    .ok_or_else(|| {
                        (
                            "invalid_cursor".into(),
                            "The cursor is not valid for this backup history query.".into(),
                        )
                    })
            })
            .transpose()?;
        let mut rows = store
            .backup_run_history(ks.account_id, before, limit + 1)
            .map_err(store_error)?;
        let next = if rows.len() > limit as usize {
            rows.pop();
            rows.last().map(|row| row.position())
        } else {
            None
        };
        let items: Vec<_> = rows.into_iter().map(|row| item(row.run)).collect();
        let mut reply = json!({"items": items});
        if let Some(next) = next {
            reply["nextCursor"] = json!(b64url_encode(
                &serde_json::to_vec(&Cursor {
                    account: ks.account_id,
                    account_generation: ks.account_generation,
                    limit,
                    after: (next.started_at_ms, next.id),
                })
                .expect("cursor serializes")
            ));
        }
        Ok(reply)
    }
}

fn item(run: BackupRun) -> Value {
    let mut reply = json!({
        "startedAt": run.started_at_ms, "endedAt": run.ended_at_ms,
        "trigger": run.trigger.as_str(), "outcome": run.outcome.as_str(),
        "bytesUploaded": run.bytes_uploaded, "objectsUploaded": run.objects_uploaded,
    });
    if let Some(generation) = run.generation {
        reply["generation"] = json!(generation);
    }
    if let Some(code) = run.code {
        reply["code"] = json!(code);
    }
    if let Some(reason) = run.reason {
        reply["reason"] = json!(reason);
    }
    reply
}

pub(crate) fn record(store: &EngramStore, account: [u8; 16], run: BackupRun) {
    if let Err(error) = store.with_backup_app_write(account, |write| write.record_run(&run)) {
        tracing::warn!(error = %error, "could not add a backup to the history");
    }
}

pub(crate) fn record_skip(store: &EngramStore, account: [u8; 16], code: &str, reason: &str) {
    let started_at_ms = now_ms();
    record(
        store,
        account,
        BackupRun {
            started_at_ms,
            ended_at_ms: started_at_ms,
            trigger: BackupRunTrigger::Skipped,
            outcome: BackupRunOutcome::Skipped,
            generation: None,
            bytes_uploaded: 0,
            objects_uploaded: 0,
            code: Some(code.into()),
            reason: Some(reason.into()),
        },
    );
}

/// A run that was refused before it captured anything. `sentence` is stored as
/// written, so it must not quote a cloud reply or a local path.
pub(crate) fn record_refusal(
    store: &EngramStore,
    account: [u8; 16],
    trigger: BackupRunTrigger,
    code: &str,
    sentence: &str,
) {
    let started_at_ms = now_ms();
    record(
        store,
        account,
        BackupRun {
            started_at_ms,
            ended_at_ms: started_at_ms,
            trigger,
            outcome: BackupRunOutcome::Failed,
            generation: None,
            bytes_uploaded: 0,
            objects_uploaded: 0,
            code: Some(code.into()),
            reason: Some(sentence.into()),
        },
    );
}

pub(crate) fn completed(
    activity: &super::progress::ActiveBackup<'_>,
    store: &EngramStore,
    account: [u8; 16],
    trigger: BackupRunTrigger,
    params: &Value,
    result: &Result<Value, Refusal>,
    metered_hold: bool,
) {
    let (started_at_ms, generation, bytes_uploaded, objects_uploaded) = activity.history();
    let (trigger, outcome, code, reason) = match result {
        Ok(reply) if reply["published"] == true => {
            (trigger, BackupRunOutcome::Published, None, None)
        }
        Ok(reply) if reply["uploadSteppedAside"] == true => (
            trigger,
            BackupRunOutcome::Staged,
            Some(super::STEPPED_ASIDE_CODE.into()),
            reply["detail"].as_str().map(Into::into),
        ),
        Ok(_) => {
            let (code, reason) = if params["captureOnly"] == true {
                (
                    "capture_only",
                    "The backup was saved locally because publication was not requested.",
                )
            } else if params["stageOnly"] == true
                && metered_hold
                && trigger == BackupRunTrigger::Capture(GenerationTrigger::Scheduled)
            {
                ("stage_only", super::METERED_SENTENCE)
            } else if params["stageOnly"] == true {
                (
                    "stage_only",
                    "The backup was saved locally; upload was deferred.",
                )
            } else {
                (super::NO_CLOUD_CODE, super::NO_CLOUD_SENTENCE)
            };
            (
                trigger,
                BackupRunOutcome::Staged,
                Some(code.into()),
                Some(reason.into()),
            )
        }
        Err((code, _)) if code == engram_store::NOTHING_TO_CAPTURE_CODE => (
            BackupRunTrigger::Skipped,
            BackupRunOutcome::Skipped,
            Some(code.clone()),
            Some("There was nothing to capture.".into()),
        ),
        // The scheduler looks again every few minutes, so the refusals become
        // one skipped row. A person who asked gets the numbers.
        Err((code, _))
            if code == engram_store::NOT_ENOUGH_DISK_SPACE_CODE
                && trigger == BackupRunTrigger::Capture(GenerationTrigger::Scheduled) =>
        {
            (
                BackupRunTrigger::Skipped,
                BackupRunOutcome::Skipped,
                Some(code.clone()),
                Some(crate::capture::space::SKIP_REASON.into()),
            )
        }
        // So do the refusals while a backup wipe is finishing.
        Err((code, _))
            if generation.is_none()
                && code == engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE
                && trigger == BackupRunTrigger::Capture(GenerationTrigger::Scheduled) =>
        {
            (
                BackupRunTrigger::Skipped,
                BackupRunOutcome::Skipped,
                Some(code.clone()),
                Some(crate::health::backup_run_failure_sentence(
                    code,
                    now_ms() / 1000,
                    false,
                )),
            )
        }
        // The upload of a waiting backup in front of a project's. It is still
        // staged and goes on later.
        Err((code, sentence)) if code == super::STEPPED_ASIDE_CODE => (
            trigger,
            BackupRunOutcome::Staged,
            Some(code.clone()),
            Some(sentence.clone()),
        ),
        // These are sentences this module wrote itself, without a path.
        Err((code, sentence))
            if code == super::credit::PAUSED
                || code == engram_store::NOT_ENOUGH_DISK_SPACE_CODE =>
        {
            (
                trigger,
                BackupRunOutcome::Failed,
                Some(code.clone()),
                Some(sentence.clone()),
            )
        }
        // Use the health sentence rather than persist raw paths or replies from
        // the cloud, which can contain credentials supplied by the caller.
        Err(error) => {
            let (code, _) = crate::https::name_local_fault(error.clone());
            let sentence = crate::health::backup_run_failure_sentence(
                &code,
                now_ms() / 1000,
                generation.is_some() || trigger == BackupRunTrigger::Retry,
            );
            (
                trigger,
                BackupRunOutcome::Failed,
                Some(code),
                Some(sentence),
            )
        }
    };
    record(
        store,
        account,
        BackupRun {
            started_at_ms,
            ended_at_ms: now_ms().max(started_at_ms),
            trigger,
            outcome,
            generation,
            bytes_uploaded,
            objects_uploaded,
            code,
            reason,
        },
    );
}
