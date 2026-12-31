//! Keeping a full backup that still waits to upload safe from a partial one.
//!
//! A full backup covers every module and every listed project folder. A partial
//! one captures a single project, or a single module named by the caller. Only
//! one generation can extend the published head, so publishing a partial backup
//! first would leave a staged full backup planned against a head that is gone:
//! it could never upload, and the newer module data it holds exists nowhere
//! else.

use super::BackupObservation;
use crate::*;
use engram_store::{BackupRunTrigger, EngramStore, GenerationRow, PublicationHead};

/// A partial backup was refused because a full one could not be uploaded first.
pub(crate) const WAITING_BACKUP_CODE: &str = "waiting_backup_not_uploaded";

impl EngramState {
    /// Keep the cloud's place for backups that wait to upload, also while backups
    /// are paused or the network is metered: the request is tiny, and without it
    /// what is uploaded already would have to be sent again.
    pub(crate) fn extend_waiting_reservations(&self, params: &serde_json::Value) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        let waiting = match cloud::waiting_reservations_to_extend(store) {
            Ok(waiting) if waiting.is_empty() => return,
            Ok(waiting) => waiting,
            Err(error) => {
                tracing::debug!(error = %error, "could not read the reservations of waiting backups");
                return;
            }
        };
        let Some(ks) = self.enrollment().filter(|ks| !ks.cloud_purged) else {
            return;
        };
        let Ok(Some(target)) = self.cloud_target_for_publish(params) else {
            return;
        };
        if let Err(error) = ensure_worker_token_resyncing(&target, &ks, self.keystore.as_ref()) {
            tracing::debug!(error = ?error, "could not reach the cloud for a waiting backup");
            return;
        }
        // Getting the token can bring the signed history up to date, and the
        // cloud accepts only its newest record.
        let Some(ks) = self.enrollment() else {
            return;
        };
        for waiting in &waiting {
            // Keep the staged backup until its replacement lands, but do
            // not keep storage reserved for a key the cloud no longer takes.
            if ks
                .verified_key_epoch
                .is_some_and(|epoch| waiting.key_epoch < epoch)
            {
                continue;
            }
            target.extend_waiting_reservation(ks.account_id, ks.control_head, store, waiting);
        }
    }

    /// Whether `generation` is a full backup whose base was replaced by a
    /// partial one. It can no longer upload, but nothing newer holds what it
    /// captured, so it stays until another full backup is published. If the
    /// published row cannot be read, that is assumed, because deleting the
    /// backup could not be undone.
    pub(crate) fn superseded_only_by_a_partial_backup(
        store: &EngramStore,
        generation: &GenerationRow,
        head: Option<&PublicationHead>,
    ) -> bool {
        let Some(head) = head else {
            return false;
        };
        generation.full_backup
            && match store.generation(Some(head.device_seq)) {
                Ok(Some(head)) => !head.full_backup,
                Ok(None) => false,
                Err(_) => true,
            }
    }

    /// Staged generations in the order they should upload: the newest first,
    /// with every full backup ahead of the partial ones. Publishing a full
    /// backup makes a staged partial one obsolete, never the reverse.
    pub(crate) fn staged_upload_order(
        store: &EngramStore,
    ) -> Result<Vec<GenerationRow>, (String, String)> {
        let (mut order, partial): (Vec<_>, Vec<_>) = store
            .list_unpublished_generations()
            .map_err(store_error)?
            .into_iter()
            .rev()
            .partition(|row| row.full_backup);
        order.extend(partial);
        Ok(order)
    }

    /// The newest full backup that has not uploaded, unless a newer full one
    /// is already published.
    pub(crate) fn waiting_full_backup(&self) -> Result<Option<GenerationRow>, (String, String)> {
        let Some(store) = self.store.as_ref() else {
            return Ok(None);
        };
        let Some(waiting) = store
            .list_unpublished_generations()
            .map_err(store_error)?
            .into_iter()
            .rev()
            .find(|row| row.full_backup)
        else {
            return Ok(None);
        };
        let head = store.newest_published_generation().map_err(store_error)?;
        let superseded =
            head.is_some_and(|head| head.full_backup && head.device_seq > waiting.device_seq);
        Ok((!superseded).then_some(waiting))
    }

    /// Upload the full backup that is still waiting, so that the partial backup
    /// about to run builds on it. If the cloud can never take it, for example
    /// because a computer was removed since and the keys changed, make and
    /// upload a new full backup instead. The caller holds the run guard for all
    /// of them. When neither is possible the partial backup must not run: the
    /// refusal says so, and the waiting backup keeps its place and its upload
    /// progress.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn upload_waiting_full_backup(
        &self,
        store: &EngramStore,
        account: [u8; 16],
        params: &serde_json::Value,
        waiting: &GenerationRow,
        caller: engram_store::CaptureCaller,
        stop: &mut Option<state::UploadStopReason>,
    ) -> Result<(), (String, String)> {
        if self.metered_network_holds_uploads() {
            return Err((
                WAITING_BACKUP_CODE.into(),
                backup_app::METERED_SENTENCE.into(),
            ));
        }
        let activity = self.backup_activity.start_waiting_backup(account);
        let mut request = params.clone();
        request["generation"] = json!(waiting.device_seq);
        let uploaded = |reply: serde_json::Value| {
            if reply["published"] == true {
                return Ok(reply);
            }
            // The upload answers without an error only when it was stopped or
            // the account has no credit, and then says so in `detail`.
            let code = if reply["uploadSteppedAside"] == true {
                backup_app::STEPPED_ASIDE_CODE
            } else {
                backup_app::credit::PAUSED
            };
            Err((
                code.into(),
                reply["detail"].as_str().unwrap_or_default().into(),
            ))
        };
        let mut observation = None;
        let mut result = self
            .backup_publish_inner_observed(&request, &mut observation)
            .and_then(uploaded);
        backup_app::history::completed(
            &activity,
            store,
            account,
            BackupRunTrigger::Retry,
            params,
            &result,
            false,
        );
        drop(activity);
        if result
            .as_ref()
            .is_err_and(|(code, _)| crate::health::needs_fresh_backup(code))
        {
            match crate::restore_runtime::confirmed::admit_backup(self) {
                Ok(admission) => {
                    tracing::info!(
                        generation_ref = waiting.device_seq,
                        "a waiting full backup can't upload any more; making a new one"
                    );
                    let activity = self.backup_activity.start(account, true);
                    let mut request = params.clone();
                    // A development build can ask for one module; this run covers all.
                    if let Some(request) = request.as_object_mut() {
                        request.remove("descriptorPath");
                        request.remove("sourceRoot");
                    }
                    let mut run = capture::run::RunContext::admitted(caller, admission);
                    result = self
                        .backup_run_in_context(&request, &mut None, &mut run)
                        .and_then(uploaded);
                    observation = run.observation;
                    backup_app::history::completed(
                        &activity,
                        store,
                        account,
                        BackupRunTrigger::Capture(crate::capture::run::generation_trigger(caller)),
                        params,
                        &result,
                        false,
                    );
                }
                Err(refusal) => result = Err(refusal),
            }
        }
        self.refresh_health_cache();
        let Err((code, detail)) = result else {
            return Ok(());
        };
        tracing::warn!(
            generation_ref = waiting.device_seq,
            code = %code,
            detail = %detail,
            "a waiting full backup could not upload before a partial one"
        );
        let reason = if matches!(
            code.as_str(),
            backup_app::credit::PAUSED | backup_app::STEPPED_ASIDE_CODE
        ) {
            *stop = BackupObservation::upload_stop(observation);
            detail
        } else {
            let paused = store
                .backup_pause(account, backup_app::now_ms())
                .is_ok_and(|pause| pause.is_some());
            why((code, detail), paused)
        };
        Err((
            WAITING_BACKUP_CODE.into(),
            format!(
                "The last full backup is still waiting to upload, so this backup didn't start. {}.",
                reason.trim_end_matches('.')
            ),
        ))
    }
}

/// Why the waiting backup didn't get into the cloud, as a sentence for the person.
fn why(failure: (String, String), paused: bool) -> String {
    let (code, _) = crate::https::name_local_fault(failure);
    paused
        .then(|| crate::health::paused_failure_sentence(&code))
        .flatten()
        .map_or_else(
            || {
                let now_unix = unix_now_secs().max(0) as u64;
                crate::health::backup_run_failure_sentence(&code, now_unix, true)
            },
            Into::into,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proxy_that_holds_up_the_waiting_backup_is_named() {
        let fault = crate::https::LocalFault::Refused;
        let failure = |text: &str| ("publish_cloud_health_failed".into(), text.into());
        for paused in [false, true] {
            assert_eq!(
                why(failure(&fault.mark("no tunnel")), paused),
                fault.message()
            );
            assert_ne!(why(failure("reset"), paused), fault.message());
        }
    }
}
