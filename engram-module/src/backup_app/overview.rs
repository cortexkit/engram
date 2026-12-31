use super::usage::{UsageReading, STATE_FRESH_MS};
use super::{now_ms, EngramState, Refusal};
use crate::enrollment::recovery_renewal::{self, RecoveryHealth, NO_LOCAL_KEY_CODE};
use cortexkit_causes::{Cause, MAX_CAUSES};
use engram_module::causes::{self, Observations, OuterCode};
use engram_store::BackupPause;
use serde_json::{json, Value};

const BEHIND_MS: u64 = 36 * engram_core::scheduler::HOURLY_MS;

/// A backup that waits for the end of a pause.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HeldUpload {
    /// Part of it is in the cloud.
    Begun,
    /// It is still being read, or none of it has been uploaded.
    NotBegun,
}

impl HeldUpload {
    fn sentence(self) -> &'static str {
        match self {
            Self::Begun => "The backup that was uploading goes on after that.",
            Self::NotBegun => "The newest backup is uploaded after that.",
        }
    }
}

#[derive(Default)]
pub(super) struct OverviewInputs {
    pub(super) now_ms: u64,
    pub(super) progress: Option<Value>,
    pub(super) health_problem: Option<Value>,
    pub(super) health_causes: Vec<Cause>,
    pub(super) upload_lapse_notice: Option<String>,
    pub(super) pause: Option<BackupPause>,
    /// Backups were paused while the running backup was already working. A
    /// backup that somebody starts during a pause isn't held by it.
    pub(super) run_paused: bool,
    pub(super) held_upload: Option<HeldUpload>,
    pub(super) credit: Option<super::credit::Reading>,
    /// A backup or a conversation waits because the network is metered.
    pub(super) metered_hold: bool,
    /// The account's backups are being deleted until then, so there is none.
    pub(super) wipe_ready_at_ms: Option<u64>,
    pub(super) last_backup_at: Option<u64>,
    pub(super) next_backup_at: Option<u64>,
}

/// Keep reply-only facts out of the JSON used for watch comparisons.
pub(crate) struct OverviewReply {
    pub(crate) value: Value,
    pub(crate) causes: OverviewCauses,
}

pub(crate) struct OverviewCauses {
    problem: Vec<Cause>,
    setup: Option<Cause>,
}

impl OverviewCauses {
    pub(crate) fn enrich(&self, value: &Value) -> Option<Value> {
        if self.problem.is_empty() && self.setup.is_none() {
            return None;
        }
        let mut enriched = value.clone();
        if !self.problem.is_empty() {
            enriched["causes"] = json!(self.problem);
        }
        if let Some(setup) = &self.setup {
            enriched["setup"]["causes"] = json!([setup]);
        }
        Some(enriched)
    }
}

impl OverviewReply {
    fn new(value: Value, problem: Vec<Cause>) -> Self {
        Self {
            value,
            causes: OverviewCauses {
                problem,
                setup: None,
            },
        }
    }

    fn failing(code: &str, sentence: &str) -> Self {
        Self::new(
            json!({"state": "failing", "code": code, "sentence": sentence}),
            classified_cause(code).into_iter().collect(),
        )
    }

    pub(super) fn warn_no_local_recovery_key(&mut self) {
        let warning = RecoveryHealth::NoLocalKey.detail();
        let sentence = self.value["sentence"].as_str().map_or_else(
            || warning.to_owned(),
            |sentence| format!("{sentence} {warning}"),
        );
        self.value["sentence"] = json!(sentence);
        if self.value.get("code").is_none() {
            self.value["code"] = json!(NO_LOCAL_KEY_CODE);
        }
        if self.causes.problem.len() < MAX_CAUSES {
            self.causes
                .problem
                .extend(classified_cause(NO_LOCAL_KEY_CODE));
        }
    }

    pub(super) fn set_setup(&mut self, setup: Option<crate::backup_enable::Setup>) {
        self.causes.setup = setup.as_ref().and_then(|setup| setup.overview_cause());
        self.value["setup"] = json!(setup);
    }
}

fn classified_cause(code: &str) -> Option<Cause> {
    causes::entry(
        None,
        Some(OuterCode::Classified(code)),
        Observations::default(),
        None,
    )
}

impl OverviewInputs {
    #[cfg(test)]
    pub(super) fn render(self) -> Value {
        self.render_overview().value
    }

    pub(super) fn use_recovery_problem(&mut self, code: &str, sentence: &str) {
        self.health_problem = Some(json!({"code": code, "sentence": sentence}));
        if let Some(first) = classified_cause(code) {
            self.health_causes.retain(|entry| entry.code != first.code);
            self.health_causes.truncate(MAX_CAUSES - 1);
            self.health_causes.insert(0, first);
        } else {
            self.health_causes.clear();
        }
        self.progress = None;
    }

    pub(super) fn render_overview(mut self) -> OverviewReply {
        let out_of_credit = self.credit.is_some_and(|credit| credit.status.exhausted());
        // After that day the backups are gone, so no other problem hides it.
        let credit_first = self
            .credit
            .is_some_and(super::credit::Reading::threatens_backups);
        // The cloud deleted them for lack of credit, so none has the folder either
        // that the problem names.
        if self.credit.is_some_and(|credit| credit.deleted.is_some()) {
            if let Some(problem) = self.health_problem.as_mut().and_then(Value::as_object_mut) {
                problem.remove("lastSavedAt");
            }
        }
        // Such a run stops within a minute, or goes on only because somebody
        // waits for its answer; backups as a whole are paused already.
        let stopping = self.pause.is_some()
            && (self.run_paused
                || self
                    .progress
                    .as_ref()
                    .zip(self.pause)
                    .is_some_and(|(progress, pause)| {
                        progress["startedAt"]
                            .as_u64()
                            .is_some_and(|at| at < pause.started_at_ms)
                    }));
        let state = if self.progress.is_some() {
            if stopping {
                "paused"
            } else {
                "backing_up"
            }
        } else if self.health_problem.is_some() && !credit_first {
            "failing"
        } else if out_of_credit {
            super::credit::PAUSED
        } else if self.pause.is_some() {
            "paused"
        } else if self.wipe_ready_at_ms.is_some()
            || self
                .last_backup_at
                .is_none_or(|last| self.now_ms.saturating_sub(last) >= BEHIND_MS)
        {
            "behind"
        } else {
            "up_to_date"
        };
        let mut reply = json!({"state": state});
        let mut problem_causes = Vec::new();
        let mut standalone_code = None;
        if let Some(progress) = self.progress {
            reply["progress"] = progress;
            if let Some(pause) = self.pause.filter(|_| stopping) {
                reply["code"] = json!("paused");
                reply["sentence"] = json!(paused_sentence(pause, self.now_ms, self.held_upload));
                standalone_code = Some("paused");
            }
        } else if let Some(problem) = self.health_problem.as_ref().filter(|_| !credit_first) {
            reply["code"] = problem["code"].clone();
            reply["sentence"] = problem["sentence"].clone();
            add_last_saved_at(&mut reply, problem);
            problem_causes = self.health_causes;
        } else if out_of_credit {
            reply["code"] = json!(super::credit::PAUSED);
            standalone_code = Some(super::credit::PAUSED);
            if let Some(mut sentence) = self.credit.and_then(super::credit::Reading::notice) {
                if let Some(problem) = &self.health_problem {
                    if let Some(other) = problem["sentence"].as_str() {
                        sentence = format!("{sentence} {other}");
                        add_last_saved_at(&mut reply, problem);
                    }
                }
                reply["sentence"] = json!(sentence);
            }
        } else if let Some(pause) = self.pause {
            reply["code"] = json!("paused");
            reply["sentence"] = json!(paused_sentence(pause, self.now_ms, self.held_upload));
            standalone_code = Some("paused");
        } else if self.wipe_ready_at_ms.is_some() {
            reply["code"] = json!(engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE);
            standalone_code = Some(engram_store::BACKUP_WIPE_DRAINING_PUBLISH_CODE);
            reply["sentence"] = json!(crate::health::wipe_draining_sentence(
                self.wipe_ready_at_ms,
                self.now_ms
            ));
        } else if self.metered_hold {
            reply["code"] = json!(super::METERED_CODE);
            reply["sentence"] = json!(super::METERED_SENTENCE);
            standalone_code = Some(super::METERED_CODE);
        }
        if let Some(notice) = self.upload_lapse_notice {
            reply["sentence"] = json!(reply["sentence"]
                .as_str()
                .map_or_else(|| notice.clone(), |sentence| format!("{sentence} {notice}"),));
        }
        if let Some(credit) = self.credit {
            reply["credit"] = json!(credit.status);
        }
        if let Some(pause) = self.pause {
            reply["paused"] = super::pause::paused_member(pause.until_at_ms);
        }
        if let Some(last) = self
            .last_backup_at
            .filter(|_| self.wipe_ready_at_ms.is_none())
        {
            reply["lastBackupAt"] = json!(last);
        }
        if self.pause.is_none() && self.health_problem.is_none() && !out_of_credit {
            if let Some(next) = self.next_backup_at.max(self.wipe_ready_at_ms) {
                reply["nextBackupAt"] = json!(next);
            }
        }
        if state != "up_to_date" {
            problem_causes.extend(standalone_code.and_then(classified_cause));
        }
        OverviewReply::new(reply, problem_causes)
    }
}

/// The problem's sentence names a folder that isn't in the last backup, and an
/// earlier one still has it.
fn add_last_saved_at(reply: &mut Value, problem: &Value) {
    if let Some(at) = problem.get("lastSavedAt") {
        reply["lastSavedAt"] = at.clone();
    }
}

fn paused_sentence(pause: BackupPause, now_ms: u64, held: Option<HeldUpload>) -> String {
    let paused = super::pause::health(pause, now_ms).1;
    match held {
        Some(held) => format!("{paused} {}", held.sentence()),
        None => paused,
    }
}

impl EngramState {
    /// What the overview says about a backup that a pause holds back.
    fn held_upload(
        &self,
        store: &engram_store::EngramStore,
        run_paused: bool,
    ) -> Result<Option<HeldUpload>, Refusal> {
        let begun = !store
            .waiting_publication_reservations()
            .map_err(crate::store_error)?
            .is_empty();
        Ok(if begun {
            Some(HeldUpload::Begun)
        } else if run_paused || self.waiting_full_backup()?.is_some() {
            Some(HeldUpload::NotBegun)
        } else {
            None
        })
    }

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
        let run_paused = pause.is_some() && progress.is_some() && self.upload_is_paused();
        // A run that the pause doesn't hold uploads now, not later.
        let held_upload =
            if pause.is_some() && cloud_configured && (progress.is_none() || run_paused) {
                self.held_upload(store, run_paused)?
            } else {
                None
            };
        let (health_problem, health_causes) =
            self.backup_health_problem_with_causes_at(account, cloud_configured, now_ms, pause);
        Ok(OverviewInputs {
            now_ms,
            progress,
            run_paused,
            held_upload,
            health_problem,
            health_causes,
            upload_lapse_notice: self
                .health_cache
                .read()
                .ok()
                .filter(|snap| {
                    snap.account_id == Some(account) && cloud_configured && !snap.account_gone
                })
                .and_then(|snap| snap.upload_lapses.notice()),
            pause,
            credit: self.backup_usage_cache.credit.latest(account),
            metered_hold: cloud_configured
                && (stats.staged_unpublished > 0 || self.conversations_wait_to_upload())
                && self.metered_network_holds_uploads(),
            wipe_ready_at_ms: self.backup_usage_cache.wipe_ready_at_ms(account, now_ms),
            last_backup_at,
            next_backup_at,
        })
    }

    #[cfg(test)]
    pub(crate) fn backup_overview(&self, params: &Value) -> Result<Value, Refusal> {
        self.backup_overview_reply(params).map(|reply| reply.value)
    }

    pub(crate) fn backup_overview_reply(&self, params: &Value) -> Result<OverviewReply, Refusal> {
        self.overview(params, Some(super::usage::OVERVIEW_WAIT), None)
            .map(|(_, overview)| overview)
    }

    /// With `usage_wait`, a usage reading that isn't fresh is read again, and the
    /// overview waits at most that long for it. A later answer reaches the watches.
    pub(super) fn overview(
        &self,
        params: &Value,
        usage_wait: Option<std::time::Duration>,
        transition: Option<super::progress::Transition>,
    ) -> Result<(Option<[u8; 16]>, OverviewReply), Refusal> {
        if let Some(sentence) = self.store_damage_sentence() {
            return Ok((
                None,
                OverviewReply::failing(crate::startup::storage::DAMAGED, sentence),
            ));
        }
        let recovery_problem = self.restore_recovery_refusal();
        if matches!(self.reporting_enrollment(false), Ok(None)) {
            return Ok((None, self.overview_without_enrollment(recovery_problem)));
        }
        if self.setup_of_a_gone_account().is_some() {
            return Ok((None, self.overview_of_a_gone_account(recovery_problem)));
        }
        let ks = match (self.enrollment_checked(), &recovery_problem) {
            (Ok(Some(ks)), _) => ks,
            (_, Some((code, sentence))) => {
                return Ok((None, OverviewReply::failing(code, sentence)));
            }
            // A new enrollment started to take the place of the old one just now.
            (Ok(None), None) => return Ok((None, self.overview_without_enrollment(None))),
            (Err((code, _)), None) => {
                use crate::enrollment::replace::FellOut;
                let lost = match self.fell_out() {
                    Some(FellOut::KeysLost { alone }) => Some(alone),
                    _ => None,
                };
                let sentence = self
                    .keystore
                    .as_ref()
                    .and_then(crate::keystore::KeystoreFile::key_failure)
                    .filter(|failure| failure.code() == code)
                    .map_or("The backup keystore could not be read.", |failure| {
                        failure.sentence(lost)
                    });
                let mut reply = OverviewReply::failing(&code, sentence);
                if lost.is_some() {
                    reply.set_setup(crate::backup_enable::overview_setup(self));
                }
                return Ok((None, reply));
            }
        };
        let now_ms = now_ms();
        let cached = self.backup_usage_cache.latest(ks.account_id);
        // A usage refresh persists a sample; recovery may only read cached usage.
        let usage_wait = usage_wait.filter(|_| self.recovery_request_refusal().is_none());
        let (configured, reading, error) = if let Some(wait) = usage_wait {
            match self.cloud_target_for_publish(params) {
                Ok(Some(target)) => {
                    let reading = if cached.is_some_and(|reading| reading_is_fresh(reading, now_ms))
                    {
                        cached
                    } else {
                        // The keys can't be copied, so the background gets its own.
                        let own_keys = self
                            .enrollment_checked()
                            .ok()
                            .flatten()
                            .filter(|own| own.account_id == ks.account_id);
                        own_keys
                            .and_then(|own| self.read_usage_in_background(target, own).wait(wait))
                            .or(cached)
                    };
                    (true, reading, None)
                }
                Ok(None) => (false, cached, None),
                Err((code, _)) => (true, cached, Some(code)),
            }
        } else {
            (self.cloud_configured(params), cached, None)
        };
        // The backup keys are in the Credential Vault, which can't be asked yet at the
        // first look at the health after a start. Without this the page would say for a
        // moment that everything is up to date.
        let lacks_keys = !ks.cloud_purged && ks.require_current_bmks().is_err();
        let cache = &self.health_cache;
        let is_known = cache.read().is_ok_and(|health| health.keys_out_of_date);
        if lacks_keys && !is_known {
            self.refresh_health_cache();
        }
        let mut inputs = self.backup_overview_inputs(ks.account_id, configured, now_ms)?;
        if let Some(code) = error.filter(|_| inputs.health_problem.is_none()) {
            inputs.health_causes = classified_cause(&code).into_iter().collect();
            inputs.health_problem =
                Some(json!({"code": code, "sentence": "Cloud backup settings are invalid."}));
        }
        if let Some(event) = transition.filter(|event| event.account == ks.account_id) {
            inputs.progress = event.progress;
        }
        if let Some((code, sentence)) = recovery_problem {
            inputs.use_recovery_problem(&code, &sentence);
        }
        let mut reply = inputs.render_overview();
        if let Some(setup) = crate::backup_enable::overview_setup(self) {
            reply.set_setup(Some(setup));
        }
        let persisted = ks.persisted();
        if recovery_renewal::health(&persisted) == Some(RecoveryHealth::NoLocalKey) {
            // A missing recovery key does not stop backups or change their schedule.
            reply.warn_no_local_recovery_key();
        }
        if let Some(key) = super::recovery_key_status(Some(&persisted)) {
            reply.value["recoveryKey"] = key;
            if let Some(recovery_move) = crate::enrollment::recovery_move::overview(&ks) {
                reply.value["recoveryMove"] = recovery_move;
            }
        }
        if let Some(reading) = reading {
            reply.value["usedBytes"] = json!(reading.used_bytes);
            reply.value["limitBytes"] = json!(reading.limit_bytes);
            if let Ok(Some(forecast)) = self.usage_forecast(ks.account_id, reading) {
                if let Some(at) = forecast.full_by {
                    reply.value["fullBy"] = json!(at);
                }
            }
        }
        Ok((Some(ks.account_id), reply))
    }

    /// The account is gone, and with it everything that the page says about the
    /// backups. What remains is how to start again, as on a computer without a
    /// setup.
    fn overview_of_a_gone_account(&self, recovery_problem: Option<Refusal>) -> OverviewReply {
        let mut reply = match recovery_problem {
            Some((code, sentence)) => OverviewReply::failing(&code, &sentence),
            None => OverviewReply::failing(super::ACCOUNT_GONE_CODE, super::ACCOUNT_GONE_SENTENCE),
        };
        reply.set_setup(crate::backup_enable::overview_setup(self));
        reply
    }

    fn overview_without_enrollment(&self, recovery_problem: Option<Refusal>) -> OverviewReply {
        // "behind" would be wrong here: no backup is due while it is off.
        let mut setup = crate::backup_enable::off_setup(self);
        if recovery_problem.is_some() {
            // Nothing asks about the account until the restore is repaired.
            setup = setup.without_check();
        }
        let mut reply = match recovery_problem {
            Some((code, sentence)) => OverviewReply::failing(&code, &sentence),
            None => OverviewReply::new(
                json!({"state": "off", "sentence": "Backup is off on this computer."}),
                Vec::new(),
            ),
        };
        reply.set_setup(Some(setup));
        reply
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
                self.read_usage_in_background(target, ks);
            }
        }
    }
}

fn reading_is_fresh(reading: UsageReading, now_ms: u64) -> bool {
    now_ms
        .checked_sub(reading.read_at_ms)
        .is_some_and(|age| age < STATE_FRESH_MS)
}
