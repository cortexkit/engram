use super::{now_ms, Answer, Phase, Refusal, RequestKey, Scope, Status};
use engram_core::restore::{RestoreError, RestoreState};
use engram_store::BackupJobKind;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::time::Instant;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub(crate) const CANCELLED: &str = "job_cancelled";

pub(crate) struct Job {
    id: [u8; 16],
    scope: Scope,
    progress: Mutex<Progress>,
    /// Cancelled together with `Progress::cancel_requested`, for the reads that run
    /// in the background.
    stop: CancellationToken,
    terminal: watch::Sender<bool>,
}

struct Progress {
    status: Status,
    cancel_requested: bool,
    export_sealed: bool,
    export_cleanup_failed: bool,
    planned: BTreeMap<[u8; 16], u64>,
    satisfied: HashSet<[u8; 16]>,
    downloading_since: Option<Instant>,
}

impl Job {
    pub(super) fn new(id: [u8; 16], scope: Scope) -> Self {
        Self {
            id,
            scope,
            progress: Mutex::new(Progress {
                status: Status::planning(now_ms()),
                cancel_requested: false,
                export_sealed: false,
                export_cleanup_failed: false,
                planned: BTreeMap::new(),
                satisfied: HashSet::new(),
                downloading_since: None,
            }),
            stop: CancellationToken::new(),
            terminal: watch::channel(false).0,
        }
    }

    pub(crate) fn id(&self) -> [u8; 16] {
        self.id
    }

    pub(crate) fn account(&self) -> [u8; 16] {
        self.scope.account
    }

    pub(crate) fn scope(&self) -> &Scope {
        &self.scope
    }

    pub(super) fn status(&self) -> Status {
        self.progress.lock().unwrap().status.clone()
    }

    pub(super) fn terminal(&self) -> watch::Receiver<bool> {
        self.terminal.subscribe()
    }

    pub(super) fn cancel(&self, request: &RequestKey) -> Answer {
        let mut progress = self.progress.lock().unwrap();
        if progress.status.phase == Phase::Installing {
            return request.commit(&self.scope, |_, _| {
                Ok(Err(Refusal::new(
                    "restore_installing",
                    "Restore is installing and cannot be cancelled.",
                )))
            });
        }
        let answer = request.commit(&self.scope, |_, _| Ok(Ok(progress.status.json())))?;
        if !progress.status.phase.terminal() && !progress.export_sealed {
            progress.cancel_requested = true;
            self.stop.cancel();
        }
        Ok(answer)
    }

    pub(crate) fn stop(&self) -> CancellationToken {
        self.stop.clone()
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.progress.lock().unwrap().cancel_requested
    }

    pub(crate) fn restore_boundary(&self) -> Result<(), (String, String)> {
        if self.cancelled() {
            return Err((
                CANCELLED.into(),
                "Restore was cancelled before installation.".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn plan(&self, objects: BTreeMap<[u8; 16], u64>) {
        let mut progress = self.progress.lock().unwrap();
        progress.status.phase = Phase::Downloading;
        progress.status.bytes_total = Some(objects.values().copied().fold(0, u64::saturating_add));
        progress.status.objects_total = Some(objects.len() as u64);
        progress.status.bytes_done = progress
            .satisfied
            .iter()
            .filter_map(|id| objects.get(id))
            .copied()
            .fold(0, u64::saturating_add);
        progress.status.objects_done = progress
            .satisfied
            .iter()
            .filter(|id| objects.contains_key(*id))
            .count() as u64;
        progress.planned = objects;
        progress.downloading_since = Some(Instant::now());
        progress.update_eta();
        self.save(&progress.status);
    }

    pub(crate) fn satisfied(&self, id: [u8; 16]) {
        let mut progress = self.progress.lock().unwrap();
        if progress.satisfied.insert(id) {
            if let Some(size) = progress.planned.get(&id).copied() {
                progress.status.bytes_done = progress.status.bytes_done.saturating_add(size);
                progress.status.objects_done += 1;
                progress.update_eta();
            }
        }
    }

    /// Cancel and the durable Installing journal write must share a lock. A
    /// successful cancel can never slip between the last check and the write.
    pub(crate) fn journal_transition<T>(
        &self,
        state: RestoreState,
        write: impl FnOnce() -> Result<T, RestoreError>,
    ) -> Result<T, RestoreError> {
        if state != RestoreState::Installing {
            return write();
        }
        let mut progress = self.progress.lock().unwrap();
        if progress.cancel_requested {
            return Err(RestoreError::Io(std::io::Error::other(CANCELLED)));
        }
        let result = write()?;
        if progress.status.phase != Phase::Installing {
            progress.status.phase = Phase::Installing;
            progress.status.eta_seconds = None;
            self.save(&progress.status);
        }
        Ok(result)
    }

    pub(crate) fn seal_export(&self) -> bool {
        let mut progress = self.progress.lock().unwrap();
        if progress.cancel_requested {
            return false;
        }
        progress.export_sealed = true;
        true
    }

    pub(crate) fn export_cleanup_failed(&self) {
        self.progress.lock().unwrap().export_cleanup_failed = true;
    }

    pub(super) fn finish(&self, result: Answer, params: &serde_json::Value, kind: BackupJobKind) {
        let mut progress = self.progress.lock().unwrap();
        if progress.cancel_requested {
            progress.status.phase = Phase::Cancelled;
            if kind == BackupJobKind::Export {
                let message = if progress.export_cleanup_failed {
                    "Export cancelled, but the incomplete folder could not be removed."
                } else {
                    "Export cancelled; no export was left behind."
                };
                progress.status.detail = Some(json!({"message":message}));
            }
        } else {
            match result {
                Ok(result) => {
                    progress.status.phase = Phase::Done;
                    progress.status.damaged =
                        serde_json::from_value(result["damaged"].clone()).unwrap_or_default();
                    progress.status.result = Some(result);
                }
                Err(refusal) => {
                    if kind == BackupJobKind::Restore {
                        // A later failure does not undo earlier commits. Use
                        // the same evidence as recovery after a daemon restart.
                        progress.status.damaged = self
                            .scope
                            .store
                            .restore_rows_shared(self.id)
                            .map(|(entries, detail)| {
                                super::recovery::installed_damaged(&entries, detail.as_deref())
                            })
                            .unwrap_or_default();
                    }
                    // Legacy transport errors can include the caller's URL.
                    // Persist the classification without logging credentials.
                    progress.status.fail(refusal.redact_params(params));
                }
            }
        }
        progress.status.eta_seconds = None;
        self.log_end(&progress.status, kind);
        self.save(&progress.status);
        self.terminal.send_replace(true);
    }

    fn log_end(&self, status: &Status, kind: BackupJobKind) {
        let kind = match kind {
            BackupJobKind::Restore => "restore",
            BackupJobKind::Export => "export",
        };
        let job_id = crate::hex16(&self.id);
        let elapsed_ms = now_ms().saturating_sub(status.started_at);
        match (&status.phase, &status.refusal) {
            (Phase::Cancelled, _) => {
                tracing::info!(
                    kind,
                    job_id = %job_id,
                    elapsed_ms,
                    "a restore or export was cancelled"
                )
            }
            (_, Some(refusal)) => tracing::warn!(
                kind,
                job_id = %job_id,
                elapsed_ms,
                code = %refusal.code,
                "a restore or export failed"
            ),
            _ => tracing::info!(
                kind,
                job_id = %job_id,
                elapsed_ms,
                n_objects = status.objects_done,
                transferred_bytes = status.bytes_done,
                "a restore or export is done"
            ),
        }
    }

    fn save(&self, status: &Status) {
        if let Err(error) = self
            .scope
            .store
            .with_backup_app_write(self.scope.account, |write| {
                write.update_job_status(self.id, &status.encode(), now_ms())
            })
        {
            // Every progress step saves, so a failing database would fill the log.
            static LIMIT: crate::LogLimit = crate::LogLimit::new();
            if LIMIT.allow() {
                tracing::warn!(
                    error = %error,
                    "could not save the progress of a restore or export"
                );
            }
        }
    }
}

impl Progress {
    fn update_eta(&mut self) {
        let status = &mut self.status;
        let remaining = status
            .bytes_total
            .unwrap_or_default()
            .saturating_sub(status.bytes_done);
        status.eta_seconds = match (self.downloading_since, status.bytes_done, remaining) {
            (_, _, 0) => Some(0),
            (Some(start), done, remaining) if done != 0 => {
                let millis = start.elapsed().as_millis();
                Some(
                    (millis
                        .saturating_mul(remaining.into())
                        .div_ceil(u128::from(done) * 1000))
                    .min(u128::from(u64::MAX)) as u64,
                )
            }
            _ => None,
        };
    }
}
