//! Keeping a full backup that still waits to upload safe from a partial one.
//!
//! A full backup covers every module and every listed project folder. A partial
//! one captures a single project, or a single module named by the caller. Only
//! one generation can extend the published head, so publishing a partial backup
//! first would leave a staged full backup planned against a head that is gone:
//! it could never upload, and the newer module data it holds exists nowhere
//! else.

use crate::*;
use engram_store::{BackupRunTrigger, EngramStore, GenerationRow, PublicationHead};

/// A partial backup was refused because a full one could not be uploaded first.
pub(crate) const WAITING_BACKUP_CODE: &str = "waiting_backup_not_uploaded";

/// The staging journal's module name for a partial backup. A full one is named
/// `fleet`, as is every journal an older build staged.
pub(crate) const PARTIAL_JOURNAL: &str = "partial";

impl EngramState {
    /// Whether `generation` captured the whole fleet. A generation whose
    /// journal cannot be read counts as full, the kind that must not be lost.
    fn generation_is_full(&self, ks: Option<&keystore::Keystore>, row: &GenerationRow) -> bool {
        ks.and_then(|ks| self.resume_generation_journal(row, ks).ok())
            .is_none_or(|(journal, _)| journal.module_id != PARTIAL_JOURNAL)
    }

    /// Whether uploads wait for another network: the scheduler's latest sample
    /// was metered and the person has not allowed uploads on such networks.
    pub(crate) fn metered_network_holds_uploads(&self) -> bool {
        self.signals.metered()
            && !self
                .settings
                .get()
                .is_ok_and(|config| config.metered_upload_optin)
    }

    /// Whether `generation` is a full backup whose base was replaced by a
    /// partial one. It can no longer upload, but nothing newer holds what it
    /// captured, so it stays until another full backup is published. If the
    /// published row cannot be read, that is assumed, because deleting the
    /// backup could not be undone.
    pub(crate) fn superseded_only_by_a_partial_backup(
        &self,
        store: &EngramStore,
        ks: &keystore::Keystore,
        generation: &GenerationRow,
        head: Option<&PublicationHead>,
    ) -> bool {
        let Some(head) = head else {
            return false;
        };
        self.generation_is_full(Some(ks), generation)
            && match store.generation(Some(head.device_seq)) {
                Ok(Some(head)) => !self.generation_is_full(Some(ks), &head),
                Ok(None) => false,
                Err(_) => true,
            }
    }

    /// Staged generations in the order they should upload: the newest first,
    /// with every full backup ahead of the partial ones. Publishing a full
    /// backup makes a staged partial one obsolete, never the reverse.
    pub(crate) fn staged_upload_order(
        &self,
        store: &EngramStore,
    ) -> Result<Vec<GenerationRow>, (String, String)> {
        let ks = self.enrollment_checked()?;
        let (mut order, partial): (Vec<_>, Vec<_>) = store
            .list_unpublished_generations()
            .map_err(store_error)?
            .into_iter()
            .rev()
            .partition(|row| self.generation_is_full(ks.as_ref(), row));
        order.extend(partial);
        Ok(order)
    }

    /// The newest full backup that has not uploaded, unless a newer full one
    /// is already published.
    pub(crate) fn waiting_full_backup(&self) -> Result<Option<GenerationRow>, (String, String)> {
        let Some(store) = self.store.as_ref() else {
            return Ok(None);
        };
        let ks = self.enrollment_checked()?;
        let Some(waiting) = store
            .list_unpublished_generations()
            .map_err(store_error)?
            .into_iter()
            .rev()
            .find(|row| self.generation_is_full(ks.as_ref(), row))
        else {
            return Ok(None);
        };
        let head = store.newest_published_generation().map_err(store_error)?;
        Ok((!head.is_some_and(|head| {
            head.device_seq > waiting.device_seq && self.generation_is_full(ks.as_ref(), &head)
        }))
        .then_some(waiting))
    }

    /// Upload the full backup that is still waiting, so that the partial backup
    /// about to run builds on it. The caller holds the run guard for both. When
    /// the upload is not possible the partial backup must not run: the refusal
    /// says so, and the waiting backup keeps its place and its upload progress.
    pub(crate) fn upload_waiting_full_backup(
        &self,
        store: &EngramStore,
        account: [u8; 16],
        params: &serde_json::Value,
        waiting: &GenerationRow,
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
        let result = self.backup_publish_inner(&request).and_then(|reply| {
            if reply["published"] == true {
                return Ok(reply);
            }
            // The upload answers without an error only when the account has no
            // credit, and then says so in `detail`.
            Err((
                backup_app::credit::PAUSED.into(),
                reply["detail"].as_str().unwrap_or_default().into(),
            ))
        });
        backup_app::history::completed(
            &activity,
            store,
            account,
            BackupRunTrigger::Retry,
            params,
            &result,
        );
        drop(activity);
        self.refresh_health_cache();
        let Err((code, detail)) = result else {
            return Ok(());
        };
        eprintln!(
            "engram: full backup {} could not upload before a partial one [{code}]: {detail}",
            waiting.device_seq
        );
        let reason = if code == backup_app::credit::PAUSED {
            detail
        } else {
            crate::health::backup_run_failure_sentence(&code, unix_now_secs().max(0) as u64, true)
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
