//! Telling an upload that failed only because the cloud gave no verdict from one
//! that somebody has to deal with, for the count of failed backups.

use crate::capture::run::RunContext;
use crate::*;
use std::sync::atomic::Ordering::Relaxed;

impl EngramState {
    /// The reason of a failed step of an upload. Remembers whether it was an outage.
    pub(crate) fn upload_failed(&self, failure: CloudFailure) -> (String, String) {
        if matches!(
            failure.cloud.as_deref(),
            Some(cloud::CloudError::SteppedAside)
        ) {
            if let Some(problem) = self.backup_account_problem() {
                self.forget_upload_outage();
                let (code, sentence) = problem.words();
                return (code.into(), sentence.into());
            }
        }
        self.upload_outage.store(failure.is_outage(), Relaxed);
        failure.reason
    }

    pub(crate) fn upload_request_failed(
        &self,
        code: &str,
        error: cloud::CloudError,
    ) -> (String, String) {
        self.upload_failed(CloudFailure::request(code, error))
    }

    pub(crate) fn forget_upload_outage(&self) {
        self.upload_outage.store(false, Relaxed);
    }

    /// What the count of failed backups hears about a run; `None` is a success.
    ///
    /// Every upload that failed for an outage is recorded with the code of an
    /// interrupted one, which neither adds to the count nor resets it. That goes
    /// for a backup that never got to its upload, too: it works as a backup, but
    /// says nothing about an earlier refusal by the cloud.
    ///
    /// `head_page_map_unavailable` isn't in it, although an outage can cause that,
    /// too: a database's page list is missing here and can't be read from the
    /// cloud. By then the run has read and staged most of the backup, and throws it
    /// away. If that didn't count, a computer without a network would do it again
    /// every five minutes.
    pub(crate) fn outcome_for_the_count(
        &self,
        run: &RunContext,
        result: &Result<serde_json::Value, (String, String)>,
    ) -> Option<(String, String)> {
        const INTERRUPTED: &str = engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE;
        match result {
            Err((code, detail)) if code != INTERRUPTED && self.upload_outage.load(Relaxed) => {
                Some((INTERRUPTED.into(), format!("[{code}] {detail}")))
            }
            Err(failure) => Some(failure.clone()),
            Ok(_) if run.sign_in_unanswered => Some((
                INTERRUPTED.into(),
                "the cloud gave no answer to the sign-in; the backup waits here for its upload"
                    .into(),
            )),
            Ok(_) => None,
        }
    }
}
