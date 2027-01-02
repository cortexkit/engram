mod progress;
mod recovery;
mod reply_causes;
mod watch;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod worker_tests;

pub(crate) use progress::Job;
pub(crate) use recovery::recover as recover_jobs;
pub(crate) use reply_causes::with_status_causes;
pub(crate) use watch::{refuse, start as watch};

use super::now_ms;
use super::request_keys::{storage, Answer, Refusal, RequestKey, Scope};
use crate::{approval, hex16, hex_to_16, EngramState, RunGuard, RunKind};
use engram_store::{BackupJob, BackupJobKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use subc_protocol::Frame;
use tokio::sync::mpsc;

pub(crate) const RESTORE_START: &str = "restore.start";
pub(crate) const RESTORE_STATUS: &str = "restore.status";
pub(crate) const RESTORE_CANCEL: &str = "restore.cancel";
pub(crate) const EXPORT_START: &str = "export.start";
pub(crate) const EXPORT_STATUS: &str = "export.status";
pub(crate) const EXPORT_CANCEL: &str = "export.cancel";
pub(crate) const WATCH: &str = "job.watch";

#[derive(Clone, Copy)]
enum Action {
    Start(BackupJobKind),
    Status(BackupJobKind),
    Cancel(BackupJobKind),
}

fn action(method: &str) -> Option<(&'static str, Action)> {
    use Action::*;
    use BackupJobKind::*;
    Some(match method {
        RESTORE_START => (RESTORE_START, Start(Restore)),
        RESTORE_STATUS => (RESTORE_STATUS, Status(Restore)),
        RESTORE_CANCEL => (RESTORE_CANCEL, Cancel(Restore)),
        EXPORT_START => (EXPORT_START, Start(Export)),
        EXPORT_STATUS => (EXPORT_STATUS, Status(Export)),
        EXPORT_CANCEL => (EXPORT_CANCEL, Cancel(Export)),
        _ => return None,
    })
}

pub(crate) fn handles(method: &str) -> bool {
    action(method).is_some()
}

pub(crate) fn is_status(method: &str) -> bool {
    matches!(action(method), Some((_, Action::Status(_))))
}

#[derive(Default)]
pub(crate) struct Jobs {
    // Paired with RunGuard acquisition and release, so a busy refusal names
    // the job that actually holds the guard, never a later synchronous run.
    active: Mutex<Option<Arc<Job>>>,
    pub(crate) watches: crate::session_offsets_watch::Watches,
    #[cfg(test)]
    pub(super) test_before_run: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Planning,
    Downloading,
    Installing,
    Done,
    Failed,
    Cancelled,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    phase: Phase,
    started_at: u64,
    bytes_done: u64,
    objects_done: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    objects_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    eta_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<Refusal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<Value>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    recovered: bool,
    /// Restored databases to name to the person. Also here, not only in
    /// `result`, because a restore that finished after a crash has no result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    damaged: Vec<crate::restore_runtime::damaged::DamagedDatabase>,
}

impl Status {
    fn planning(started_at: u64) -> Self {
        Self {
            phase: Phase::Planning,
            started_at,
            bytes_done: 0,
            objects_done: 0,
            bytes_total: None,
            objects_total: None,
            eta_seconds: None,
            result: None,
            refusal: None,
            detail: None,
            recovered: false,
            damaged: Vec::new(),
        }
    }

    fn fail(&mut self, refusal: Refusal) {
        self.phase = Phase::Failed;
        self.refusal = Some(refusal);
        self.eta_seconds = None;
    }

    fn json(&self) -> Value {
        serde_json::to_value(self).expect("job status is serializable")
    }

    fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("job status is serializable")
    }
}

fn job_id(params: &Value) -> Result<[u8; 16], Refusal> {
    params["jobId"]
        .as_str()
        .and_then(hex_to_16)
        .ok_or_else(|| Refusal::new("invalid_request", "jobId must be 32 hex characters"))
}

fn unknown_job() -> Refusal {
    Refusal::new("unknown_job", "No unexpired job matches this id.")
}

impl Jobs {
    fn active(&self, scope: &Scope, id: [u8; 16]) -> Option<Arc<Job>> {
        self.active
            .lock()
            .unwrap()
            .as_ref()
            .filter(|job| job.account() == scope.account && job.id() == id)
            .cloned()
    }

    fn snapshot(
        &self,
        scope: &Scope,
        id: [u8; 16],
        kind: Option<BackupJobKind>,
    ) -> Result<Status, Refusal> {
        let row = scope
            .store
            .backup_job(scope.account, id, now_ms())
            .map_err(storage)?;
        let row = row
            .filter(|row| kind.is_none_or(|kind| row.kind == kind))
            .ok_or_else(unknown_job)?;
        if let Some(job) = self.active(scope, id) {
            return Ok(job.status());
        }
        // The worker may have persisted the terminal value and cleared the
        // active slot since the first read. Do not return an old live phase.
        let snapshot: Status = serde_json::from_slice(&row.status).map_err(storage)?;
        if snapshot.phase.terminal() {
            return Ok(snapshot);
        }
        let current = scope
            .store
            .backup_job(scope.account, id, now_ms())
            .map_err(storage)?
            .ok_or_else(unknown_job)?;
        serde_json::from_slice(&current.status).map_err(storage)
    }

    fn check_idle(
        active: &Option<Arc<Job>>,
        scope: &Scope,
        guard: Result<(), (String, String)>,
    ) -> Result<(), Refusal> {
        guard.map_err(|error| {
            let mut refusal = Refusal::from(error);
            if let Some(job) = active.as_ref().filter(|job| job.account() == scope.account) {
                refusal.detail["jobId"] = json!(hex16(&job.id()));
            }
            refusal
        })
    }

    fn start(
        state: &Arc<EngramState>,
        scope: Scope,
        request: &RequestKey,
        kind: BackupJobKind,
        params: Value,
    ) -> Answer {
        // Before the lock: this can wait for an upload to step aside, and the
        // status of a job must stay readable meanwhile.
        let guard = RunGuard::acquire_over_upload(state, RunKind::Restore);
        let active = state.backup_jobs.active.lock().unwrap();
        if let Err(refusal) = Self::check_idle(
            &active,
            &scope,
            guard.as_ref().map(|_| ()).map_err(Clone::clone),
        ) {
            return request.commit(&scope, |_, _| Ok(Err(refusal.before())));
        }
        let guard = guard.expect("guard acquisition was checked");
        drop(active);
        let preflight = || {
            let ks = state
                .enrollment_checked()?
                .filter(|ks| ks.account_id == scope.account)
                .ok_or_else(|| {
                    (
                        "not_enrolled".to_string(),
                        "The backup account changed.".to_string(),
                    )
                })?;
            match kind {
                BackupJobKind::Restore => state.preflight_restore_job(&params, &ks),
                BackupJobKind::Export => state.preflight_export_job(&params, &ks),
            }
        };
        if let Err(error) = state.explain_read(preflight()) {
            let refusal = Refusal::from(error).redact_params(&params).before();
            return request.commit(&scope, |_, _| Ok(Err(refusal)));
        }
        let mut active = state.backup_jobs.active.lock().unwrap();
        let mut id = [0; 16];
        crate::fill_random(&mut id).map_err(|error| Refusal::from(error).before())?;
        let job = Arc::new(Job::new(id, scope));
        let status = job.status();
        let answer = request.commit(job.scope(), |write, now| {
            write.insert_job(
                &BackupJob {
                    job_id: id,
                    kind,
                    started_at_ms: status.started_at,
                    status: status.encode(),
                },
                now,
            )?;
            Ok(Ok(json!({"jobId": hex16(&id)})))
        })?;
        tracing::info!(
            kind = match kind {
                BackupJobKind::Restore => "restore",
                BackupJobKind::Export => "export",
            },
            job_id = %hex16(&id),
            "a restore or export started"
        );
        *active = Some(Arc::clone(&job));
        let state = Arc::clone(state);
        tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            let _fixture = tests::InstallHooks::set(&state);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match kind {
                BackupJobKind::Restore => state.restore_run_inner(&params, Some(&job)),
                BackupJobKind::Export => state.export_generation_inner(&params, Some(&job)),
            }))
            .unwrap_or_else(|_| {
                Err((
                    "internal_error".into(),
                    "The job stopped on an internal failure.".into(),
                ))
            });
            let result = state.explain_read(result);
            job.finish(result.map_err(Refusal::from), &params, kind);
            let mut active = state.backup_jobs.active.lock().unwrap();
            drop(guard);
            *active = None;
        });
        Ok(answer)
    }
}

pub(crate) async fn handle(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    frame: &Frame,
    method: &str,
    mut params: Value,
) -> Answer {
    let (method, action) = action(method).expect("job method is routed");
    let request = match action {
        Action::Start(_) | Action::Cancel(_) => Some(RequestKey::parse(method, &mut params)?),
        Action::Status(_) => None,
    };
    let scope = blocking(state, |state| Scope::read(state)).await??;
    let gate = request
        .as_ref()
        .map(|key| state.backup_request_keys.gate(scope.account, key));
    let _locked = match gate.as_ref() {
        Some(gate) => Some(gate.lock().await),
        None => None,
    };
    if let Action::Status(kind) = action {
        return blocking(state, move |state| {
            Ok(state
                .backup_jobs
                .snapshot(&scope, job_id(&params)?, Some(kind))?
                .json())
        })
        .await?;
    }
    let request = request.expect("mutations have a request key");
    let (request, scope, params, prepared) = blocking(state, move |state| {
        if let Some(answer) = request.replay(&scope)? {
            return Ok::<_, Refusal>((request, scope, params, Prepared::Reply(answer)));
        }
        let prepared = match action {
            Action::Start(kind) => match prepare(state, &scope, kind, &params) {
                Ok(summary) => Prepared::Start(summary),
                Err(refusal) => Prepared::Reply(request.commit(&scope, |_, _| {
                    Ok(Err(refusal.redact_params(&params).before()))
                })),
            },
            Action::Cancel(kind) => Prepared::Reply(cancel(state, &scope, &request, kind, &params)),
            Action::Status(_) => unreachable!(),
        };
        Ok((request, scope, params, prepared))
    })
    .await??;
    match (action, prepared) {
        (_, Prepared::Reply(answer)) => answer,
        (Action::Start(kind), Prepared::Start(summary)) => {
            if let Some(summary) = summary {
                state
                    .operator
                    .confirm(writer, frame, summary, None)
                    .await
                    .map_err(|refusal| Refusal::from(refusal).before())?;
            }
            blocking(state, move |state| {
                Jobs::start(state, scope, &request, kind, params)
            })
            .await
            .map_err(Refusal::uncertain)?
        }
        _ => unreachable!(),
    }
}

enum Prepared {
    Reply(Answer),
    Start(Option<String>),
}

pub(crate) async fn blocking<T: Send + 'static>(
    state: &Arc<EngramState>,
    f: impl FnOnce(&Arc<EngramState>) -> T + Send + 'static,
) -> Result<T, Refusal> {
    let state = Arc::clone(state);
    joined(tokio::task::spawn_blocking(move || f(&state)).await)
}

/// [`blocking`] for a backup, which runs at a lower priority.
pub(crate) async fn backup<T: Send + 'static>(
    state: &Arc<EngramState>,
    f: impl FnOnce(&Arc<EngramState>) -> T + Send + 'static,
) -> Result<T, Refusal> {
    let state = Arc::clone(state);
    joined(crate::backup_thread::spawn(move || f(&state)).await)
}

fn joined<T>(result: Result<T, tokio::task::JoinError>) -> Result<T, Refusal> {
    result.map_err(|_| {
        Refusal::new(
            "internal_error",
            "The job request stopped on an internal failure.",
        )
    })
}

fn prepare(
    state: &EngramState,
    scope: &Scope,
    kind: BackupJobKind,
    params: &Value,
) -> Result<Option<String>, Refusal> {
    let enrollment = state
        .enrollment_checked()?
        .ok_or_else(|| Refusal::new("not_enrolled", crate::enrollment::NOT_ENROLLED_SENTENCE))?;
    let method = match kind {
        BackupJobKind::Restore => {
            if params["dryRun"].as_bool() == Some(true) {
                return Err(Refusal::new(
                    "invalid_request",
                    "Use restore.run for dry runs.",
                ));
            }
            crate::restore_runtime::validate_job_params(params, enrollment.device_pseudonym)?;
            crate::RESTORE_RUN_OP
        }
        BackupJobKind::Export => crate::EXPORT_GENERATION_OP,
    };
    if let Some(refusal) = state.recovery_request_refusal() {
        return Err(refusal.into());
    }
    if kind == BackupJobKind::Export {
        state.validate_export_job(params, &enrollment)?;
    }
    if state.membership.is_removed(enrollment.device_pseudonym) {
        // Nobody should have to confirm what the cloud then refuses. Ask it
        // again first, because its last answer may be out of date.
        state.cloud_worker_target_for_read(params, &enrollment)?;
    }
    let summary = approval::prepare(state, method, params)?;
    RunGuard::wait_for_account_work(state);
    let active = state.backup_jobs.active.lock().unwrap();
    Jobs::check_idle(&active, scope, RunGuard::check_available_over_upload(state))?;
    Ok(summary)
}

fn cancel(
    state: &EngramState,
    scope: &Scope,
    request: &RequestKey,
    kind: BackupJobKind,
    params: &Value,
) -> Answer {
    let status = job_id(params).and_then(|id| {
        let status = state.backup_jobs.snapshot(scope, id, Some(kind))?;
        if let Some(job) = state.backup_jobs.active(scope, id) {
            return Ok(Err(job.cancel(request)));
        }
        // The active job may have finished between the first read and lookup.
        let status = if status.phase.terminal() {
            status
        } else {
            state.backup_jobs.snapshot(scope, id, Some(kind))?
        };
        Ok(Ok(status.json()))
    });
    match status {
        Ok(Err(recorded)) => recorded,
        Ok(Ok(status)) => request.commit(scope, |_, _| Ok(Ok(status))),
        Err(refusal) => request.commit(scope, |_, _| Ok(Err(refusal))),
    }
}
