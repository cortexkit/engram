use super::usage::{UsageReading, STATE_FRESH_MS};
use super::{now_ms, EngramState, Refusal};
use engram_store::BackupPause;
use serde_json::{json, Value};

const BEHIND_MS: u64 = 36 * engram_core::scheduler::HOURLY_MS;

#[derive(Default)]
pub(super) struct OverviewInputs {
    pub(super) now_ms: u64,
    pub(super) progress: Option<Value>,
    pub(super) health_problem: Option<Value>,
    pub(super) pause: Option<BackupPause>,
    pub(super) credit: Option<super::credit::Reading>,
    /// A staged backup waits because the network is metered.
    pub(super) metered_hold: bool,
    pub(super) last_backup_at: Option<u64>,
    pub(super) next_backup_at: Option<u64>,
}

impl OverviewInputs {
    pub(super) fn render(self) -> Value {
        let out_of_credit = self.credit.is_some_and(|credit| credit.status.exhausted());
        let state = if self.progress.is_some() {
            "backing_up"
        } else if self.health_problem.is_some() {
            "failing"
        } else if out_of_credit {
            super::credit::PAUSED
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
        } else if out_of_credit {
            reply["code"] = json!(super::credit::PAUSED);
            if let Some(sentence) = self.credit.and_then(super::credit::Reading::notice) {
                reply["sentence"] = json!(sentence);
            }
        } else if let Some(pause) = self.pause {
            reply["code"] = json!("paused");
            reply["sentence"] = json!(super::pause::health(pause, self.now_ms).1);
        } else if self.metered_hold {
            reply["code"] = json!("network_metered");
            reply["sentence"] = json!(super::METERED_SENTENCE);
        }
        if let Some(credit) = self.credit {
            reply["credit"] = json!(credit.status);
        }
        if let Some(pause) = self.pause {
            reply["paused"] = super::pause::paused_member(pause.until_at_ms);
        }
        if let Some(last) = self.last_backup_at {
            reply["lastBackupAt"] = json!(last);
        }
        if self.pause.is_none() && self.health_problem.is_none() && !out_of_credit {
            if let Some(next) = self.next_backup_at {
                reply["nextBackupAt"] = json!(next);
            }
        }
        reply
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
        let progress = self.backup_activity.snapshot(Some(account));
        let stats = store.generation_stats().map_err(crate::store_error)?;
        let last_backup_at = stats
            .last_publish_unix
            .map(|unix| unix.saturating_mul(1000));
        let last_capture_at = store
            .latest_full_capture_unix()
            .map_err(crate::store_error)?
            .saturating_mul(1000);
        let backup_hour = self.settings.get().ok().and_then(|cfg| cfg.backup_hour);
        let next_backup_at = Some(super::schedule::next_capture_at(
            now_ms,
            last_capture_at,
            backup_hour,
        ));
        Ok(OverviewInputs {
            now_ms,
            progress,
            health_problem: self.backup_health_problem_at(account, cloud_configured, now_ms, pause),
            pause,
            credit: self.backup_usage_cache.credit.latest(account),
            metered_hold: cloud_configured
                && stats.staged_unpublished > 0
                && self.metered_network_holds_uploads(),
            last_backup_at,
            next_backup_at,
        })
    }

    pub(crate) fn backup_overview(&self, params: &Value) -> Result<Value, Refusal> {
        self.overview(params, true, None).map(|(_, reply)| reply)
    }

    pub(super) fn overview(
        &self,
        params: &Value,
        refresh: bool,
        transition: Option<super::progress::Transition>,
    ) -> Result<(Option<[u8; 16]>, Value), Refusal> {
        let recovery_problem = self
            .restore_recovery_refusal()
            .map(|(code, sentence)| json!({"code": code, "sentence": sentence}));
        if matches!(self.reporting_enrollment(false), Ok(None)) {
            // "behind" would be wrong here: no backup is due while it is off.
            let mut setup = self.backup_setup.off_snapshot();
            if recovery_problem.is_some() {
                // Nothing asks about the account until the restore is repaired.
                setup = setup.without_check();
            }
            let mut reply = match recovery_problem {
                Some(problem) => OverviewInputs {
                    health_problem: Some(problem),
                    ..OverviewInputs::default()
                }
                .render(),
                None => json!({"state": "off", "sentence": "Backup is off on this computer."}),
            };
            reply["setup"] = json!(setup);
            return Ok((None, reply));
        }
        let ks = match (self.enrollment_checked(), &recovery_problem) {
            (Ok(Some(ks)), _) => ks,
            (_, Some(problem)) => {
                let reply = OverviewInputs {
                    health_problem: Some(problem.clone()),
                    ..OverviewInputs::default()
                };
                return Ok((None, reply.render()));
            }
            (Ok(None), None) => return Err(super::not_enrolled()),
            (Err((code, _)), None) => {
                let sentence = self
                    .keystore
                    .as_ref()
                    .and_then(crate::keystore::KeystoreFile::key_failure)
                    .filter(|failure| failure.code() == code)
                    .map_or("The backup keystore could not be read.", |failure| {
                        failure.sentence()
                    });
                return Ok((
                    None,
                    json!({
                        "state": "failing", "code": code, "sentence": sentence
                    }),
                ));
            }
        };
        let now_ms = now_ms();
        let cached = self.backup_usage_cache.latest(ks.account_id);
        // A usage refresh persists a sample; recovery may only read cached usage.
        let (configured, reading, error) = if refresh && self.recovery_request_refusal().is_none() {
            match self.cloud_target_for_publish(params) {
                Ok(Some(target)) => {
                    let reading = if cached.is_some_and(|reading| reading_is_fresh(reading, now_ms))
                    {
                        cached
                    } else {
                        Self::fetch_usage(&target, &ks).ok().or(cached)
                    };
                    (true, reading, None)
                }
                Ok(None) => (false, cached, None),
                Err((code, _)) => (true, cached, Some(code)),
            }
        } else {
            (self.cloud_configured(params), cached, None)
        };
        let mut inputs = self.backup_overview_inputs(ks.account_id, configured, now_ms)?;
        if let Some(code) = error {
            inputs.health_problem.get_or_insert_with(
                || json!({"code": code, "sentence": "Cloud backup settings are invalid."}),
            );
        }
        if let Some(event) = transition.filter(|event| event.account == ks.account_id) {
            inputs.progress = event.progress;
        }
        if let Some(problem) = recovery_problem {
            inputs.health_problem = Some(problem);
            inputs.progress = None;
        }
        let mut reply = inputs.render();
        if let Some(setup) = crate::backup_enable::overview_setup(self) {
            reply["setup"] = json!(setup);
        }
        if let Some(key) = super::recovery_key_status(Some(&ks.persisted())) {
            reply["recoveryKey"] = key;
            if let Some(recovery_move) = crate::enrollment::recovery_move::overview(&ks) {
                reply["recoveryMove"] = recovery_move;
            }
        }
        if let Some(reading) = reading {
            reply["usedBytes"] = json!(reading.used_bytes);
            reply["limitBytes"] = json!(reading.limit_bytes);
            if let Ok(Some(forecast)) = self.usage_forecast(ks.account_id, reading) {
                if let Some(at) = forecast.full_by {
                    reply["fullBy"] = json!(at);
                }
            }
        }
        Ok((Some(ks.account_id), reply))
    }

    pub(super) fn refresh_overview_watch_usage(&self) {
        if self.recovery_request_refusal().is_some() {
            return;
        }
        let Ok(Some(ks)) = self.enrollment_checked() else {
            return;
        };
        let params = json!({});
        if !self.cloud_configured(&params) {
            return;
        }
        if self
            .backup_usage_cache
            .begin_watch_refresh(ks.account_id, now_ms())
        {
            if let Ok(Some(target)) = self.cloud_target_for_publish(&params) {
                if Self::fetch_usage(&target, &ks).is_ok() {
                    self.backup_activity.notify();
                }
            }
        }
    }
}

fn reading_is_fresh(reading: UsageReading, now_ms: u64) -> bool {
    now_ms
        .checked_sub(reading.read_at_ms)
        .is_some_and(|age| age < STATE_FRESH_MS)
}
