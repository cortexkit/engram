use super::usage::{UsageReading, STATE_FRESH_MS};
use super::{now_ms, EngramState, Refusal};
use crate::RunKind;
use engram_store::BackupPause;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

const BEHIND_MS: u64 = 36 * engram_core::scheduler::HOURLY_MS;

#[derive(Default)]
pub(super) struct OverviewInputs {
    pub(super) now_ms: u64,
    pub(super) progress: Option<Value>,
    pub(super) health_problem: Option<Value>,
    pub(super) pause: Option<BackupPause>,
    pub(super) last_backup_at: Option<u64>,
    pub(super) next_backup_at: Option<u64>,
}

impl OverviewInputs {
    pub(super) fn render(self) -> Value {
        let state = if self.progress.is_some() {
            "backing_up"
        } else if self.health_problem.is_some() {
            "failing"
        } else if self.pause.is_some() {
            "paused"
        } else if self
            .last_backup_at
            .is_none_or(|last| self.now_ms.saturating_sub(last) >= BEHIND_MS)
        {
            "behind"
        } else {
            "up_to_date"
        };
        let mut reply = json!({"state": state});
        if let Some(progress) = self.progress {
            reply["progress"] = progress;
        } else if let Some(problem) = &self.health_problem {
            reply["code"] = problem["code"].clone();
            reply["sentence"] = problem["sentence"].clone();
        } else if let Some(pause) = self.pause {
            reply["code"] = json!("paused");
            reply["sentence"] = json!(pause_sentence(pause));
        }
        if let Some(pause) = self.pause {
            reply["paused"] = pause
                .until_at_ms
                .map_or_else(|| json!({}), |until| json!({"until": until}));
        }
        if let Some(last) = self.last_backup_at {
            reply["lastBackupAt"] = json!(last);
        }
        if self.pause.is_none() && self.health_problem.is_none() {
            if let Some(next) = self.next_backup_at {
                reply["nextBackupAt"] = json!(next);
            }
        }
        reply
    }
}

fn pause_sentence(pause: BackupPause) -> String {
    let until = pause
        .until_at_ms
        .and_then(|ms| chrono::DateTime::from_timestamp_millis(ms.try_into().ok()?));
    match until {
        Some(at) => format!(
            "Backups are paused until {}.",
            at.format("%-d %b, %H:%M UTC")
        ),
        None => "Backups are paused until you resume them.".into(),
    }
}

impl EngramState {
    /// Gather local inputs without network I/O or claiming the backup run slot.
    pub(super) fn backup_overview_inputs(
        &self,
        account: [u8; 16],
        cloud_configured: bool,
        now_ms: u64,
    ) -> Result<OverviewInputs, Refusal> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| ("no_storage".into(), "No managed storage.".into()))?;
        let pause = store
            .backup_pause(account, now_ms)
            .map_err(crate::store_error)?;
        let active = self.active_run.load(Ordering::Acquire);
        let progress = if active == RunKind::Publish.metric_code() {
            Some(json!({"phase": "uploading"}))
        } else if active == RunKind::Backup.metric_code() {
            let phase = store
                .capture_attempt()
                .ok()
                .flatten()
                .and_then(|row| row.phase);
            Some(
                json!({"phase": if phase.as_deref() == Some("publishing") { "uploading" } else { "reading" }}),
            )
        } else {
            None
        };
        let stats = store.generation_stats().map_err(crate::store_error)?;
        let last_backup_at = stats
            .last_publish_unix
            .map(|unix| unix.saturating_mul(1000));
        let last_capture_at = store
            .latest_capture_unix()
            .map_err(crate::store_error)?
            .saturating_mul(1000);
        let next_backup_at = Some(if last_capture_at == 0 || last_capture_at > now_ms {
            now_ms
        } else {
            (last_capture_at + engram_core::scheduler::FULL_CAPTURE_CADENCE_MS).max(now_ms)
        });
        Ok(OverviewInputs {
            now_ms,
            progress,
            health_problem: self.backup_health_problem_at(account, cloud_configured, now_ms / 1000),
            pause,
            last_backup_at,
            next_backup_at,
        })
    }

    pub(crate) fn backup_overview(&self, params: &Value) -> Result<Value, Refusal> {
        let ks = match self.enrollment_checked() {
            Ok(Some(ks)) => ks,
            Ok(None) => return Err(super::not_enrolled()),
            Err((code, _)) => {
                let sentence = self
                    .keystore
                    .as_ref()
                    .and_then(crate::keystore::KeystoreFile::key_failure)
                    .filter(|failure| failure.code() == code)
                    .map_or("The backup keystore could not be read.", |failure| {
                        failure.sentence()
                    });
                return Ok(json!({
                    "state": "failing", "code": code, "sentence": sentence
                }));
            }
        };
        let now_ms = now_ms();
        let cached = self.backup_usage_cache.latest(ks.account_id);
        let target = self.cloud_target_for_publish(params);
        let reading = match &target {
            Ok(Some(target))
                if !cached.is_some_and(|reading| reading_is_fresh(reading, now_ms)) =>
            {
                Self::fetch_usage(target, &ks).ok().or(cached)
            }
            _ => cached,
        };
        let mut inputs =
            self.backup_overview_inputs(ks.account_id, !matches!(target, Ok(None)), now_ms)?;
        if let Err((code, _)) = target {
            inputs.health_problem.get_or_insert_with(
                || json!({"code": code, "sentence": "Cloud backup settings are invalid."}),
            );
        }
        let mut reply = inputs.render();
        reply["recoveryCode"] = self.recovery_code_status(Some(ks.account_id));
        if let Some(reading) = reading {
            reply["usedBytes"] = json!(reading.used_bytes);
            reply["limitBytes"] = json!(reading.limit_bytes);
            if let Ok(Some(forecast)) = self.usage_forecast(ks.account_id, reading) {
                if let Some(at) = forecast.full_by {
                    reply["fullBy"] = json!(at);
                }
            }
        }
        Ok(reply)
    }
}

fn reading_is_fresh(reading: UsageReading, now_ms: u64) -> bool {
    now_ms
        .checked_sub(reading.read_at_ms)
        .is_some_and(|age| age < STATE_FRESH_MS)
}
