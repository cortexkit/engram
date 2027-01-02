use super::*;
use crate::entry_floors::{FloorPage, FloorView};
use object_read_metrics::{ObjectReadCaller, ObjectReadMetrics, OBJECT_READS};

#[cfg(test)]
mod tests;

type ManifestWithSourceHeader = (Vec<u8>, Option<String>);

impl CloudTarget {
    pub(crate) fn restore_generation_page(
        &self,
        account: &[u8; 16],
        caller: &[u8; 16],
        device: &[u8; 16],
        rank: u64,
        retry: bool,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        let after = engram_core::cloud::rows::generation_key_cursor(device, rank - 1);
        let read = || self.read_generations_page(account, caller, Some(&after), self.bearer()?);
        let page = if retry {
            retrying("generations read", read)
        } else {
            read().map_err(AttemptError::into_cloud_error)
        }?;
        page.get("rows")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .ok_or_else(|| CloudError::Http("generations page omitted rows".into()))
    }

    /// Management polls spend at most one mint and one generations request. Only
    /// if another computer changed the account since the last sync, the installed
    /// resync runs in between.
    pub(crate) fn backup_generation_page(
        &self,
        ks: &crate::keystore::Keystore,
        after: Option<&str>,
    ) -> Result<serde_json::Value, CloudError> {
        let creds = Self::mint_credentials(ks);
        let token = match self
            .mint_worker_token_once(&creds)
            .map_err(AttemptError::into_cloud_error)
        {
            Err(error) if error.is_stale_head_mint_refusal() => {
                self.resync_after_stale_head(&creds).ok_or(error)?
            }
            minted => minted?,
        };
        self.read_generations_page(&ks.account_id, &ks.device_pseudonym, after, token)
            .map_err(AttemptError::into_cloud_error)
    }

    pub(crate) fn authenticated_generation_page(
        &self,
        ks: &crate::keystore::Keystore,
        after: Option<&str>,
    ) -> Result<serde_json::Value, CloudError> {
        let token = self.bearer().map_err(AttemptError::into_cloud_error)?;
        self.read_generations_page(&ks.account_id, &ks.device_pseudonym, after, token)
            .map_err(AttemptError::into_cloud_error)
    }

    pub(super) fn read_generations_page<B: std::fmt::Display>(
        &self,
        account: &[u8; 16],
        pseudonym: &[u8; 16],
        after: Option<&str>,
        bearer: B,
    ) -> Result<serde_json::Value, AttemptError> {
        let url = format!("{}/a/{}/generations", self.base_url, hex(account));
        let mut request = self.client().get(&url);
        if let Some(after) = after {
            request = request.query(&[("after", after)]);
        }
        let reply = exchange(
            request
                .bearer_auth(bearer)
                .header("x-engram-device-pseudonym", hex(pseudonym)),
        )?;
        if reply.status != 200 {
            return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad generations page: {error}")).into())
    }

    pub(crate) fn entry_floor_page(
        &self,
        account: &[u8; 16],
        query: &[(&str, &str)],
    ) -> Result<FloorPage, CloudError> {
        let url = format!("{}/a/{}/generations", self.base_url, hex(account));
        let reply = retrying("entry floors read", || {
            let reply = exchange(
                self.client()
                    .get(&url)
                    .query(&[("floors", "1")])
                    .query(query)
                    .bearer_auth(self.bearer()?),
            )?;
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(reply)
        })?;
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad entry floors reply: {error}")))
    }

    pub(crate) fn entry_floor(
        &self,
        account: &[u8; 16],
        device: &str,
        entry: &str,
    ) -> Result<FloorView, CloudError> {
        let page = self.entry_floor_page(account, &[("device", device), ("entry", entry)])?;
        if page.next.is_some()
            || page.rows.len() != 1
            || page.rows[0].device != device
            || page.rows[0].entry != entry
        {
            return Err(CloudError::Http("invalid keyed entry floor reply".into()));
        }
        Ok(page.rows.into_iter().next().unwrap())
    }

    pub(crate) fn release_entry_floors(
        &self,
        ks: &crate::keystore::Keystore,
        floors: Vec<engram_core::control::EntryFloor>,
        approved: &[FloorView],
    ) -> Result<serde_json::Value, CloudError> {
        let wire = self.prepare_lifecycle_act(
            &ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            engram_core::control::LifecycleAct::ReleaseEntryFloors { floors },
        )?;
        // Sign first, then recheck that each approved floor still names the
        // same backup the operator saw. The signed act names the account's
        // latest control record as its parent. A backup wipe after this check
        // could reuse the same ranks for different backups, but the wipe also
        // appends a control record, so the cloud refuses this act as stale
        // instead of releasing the wrong copy. When the caller retries on a
        // stale head it re-signs and repeats this check, without asking the
        // operator again.
        for floor in approved {
            let current = self.entry_floor(&ks.account_id, &floor.device, &floor.entry)?;
            if &current != floor {
                return Err(CloudError::Rejected(409, "floor_rank_stale".into()));
            }
        }
        self.post_signed_lifecycle_act(&ks.account_id, &wire)
    }

    /// Read objects as part of `run` from now on, also through clones of this target.
    pub(crate) fn with_read_run(mut self, run: ReadRun) -> Self {
        self.read_run = Some(std::sync::Arc::new(run));
        self
    }

    pub(crate) fn object_read_metrics(&self) -> &ObjectReadMetrics {
        #[cfg(test)]
        if let Some(metrics) = &self.object_read_metrics {
            return metrics;
        }
        &OBJECT_READS
    }

    /// GET one object's wire bytes. 404 → None so the
    /// caller distinguishes absent from transport failure.
    pub fn get_object(
        &self,
        object_id: &[u8; 16],
        caller: ObjectReadCaller,
    ) -> Result<Option<Vec<u8>>, CloudError> {
        self.get_object_with_restore_pin(object_id, None, caller)
    }

    /// Do not retire a backup based on one negative object read. An error on
    /// the second read means that absence could not be established.
    pub(crate) fn read_session_history_object(
        &self,
        object_id: &[u8; 16],
        caller: ObjectReadCaller,
    ) -> Result<Option<Vec<u8>>, CloudError> {
        match self.get_object(object_id, caller)? {
            None if matches!(caller, ObjectReadCaller::ReplacementReadback) => {
                self.get_object(object_id, caller)
            }
            answer => Ok(answer),
        }
    }

    /// GET one object, optionally on behalf of a restore run. Only the restore
    /// run passes its `CloudRestorePin`; the pin id then goes out in the
    /// `x-engram-restore-pin` header, and the worker counts the body bytes as
    /// the account's `restored_bytes` product usage. Verification, session
    /// reads and publication readback call `get_object` (no pin) because they
    /// are not restores, and the account must not be metered as restoring for
    /// them.
    pub fn get_object_with_restore_pin(
        &self,
        object_id: &[u8; 16],
        pin: Option<&CloudRestorePin>,
        caller: ObjectReadCaller,
    ) -> Result<Option<Vec<u8>>, CloudError> {
        self.read_object_reply(object_id, pin, caller, false)
            .map(|reply| reply.map(|reply| reply.body))
    }

    /// Only the Worker's object-not-found answer can start the wait before
    /// giving up a journal. An intermediary's error page cannot.
    pub(crate) fn get_journal_object(
        &self,
        object_id: &[u8; 16],
        caller: ObjectReadCaller,
    ) -> Result<Option<Vec<u8>>, CloudError> {
        self.read_object_reply(object_id, None, caller, true)
            .map(|reply| reply.map(|reply| reply.body))
    }

    /// Read the manifest and its optional source header from the same completed GET.
    pub(crate) fn get_manifest_with_restore_pin(
        &self,
        object_id: &[u8; 16],
        pin: Option<&CloudRestorePin>,
    ) -> Result<Option<ManifestWithSourceHeader>, CloudError> {
        let reply = self.read_object_reply(object_id, pin, ObjectReadCaller::Restore, false)?;
        Ok(reply.map(|reply| {
            let source = reply
                .headers
                .get(engram_core::backup_source::HEADER_NAME)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            (reply.body, source)
        }))
    }

    fn read_object_reply(
        &self,
        object_id: &[u8; 16],
        pin: Option<&CloudRestorePin>,
        caller: ObjectReadCaller,
        journal: bool,
    ) -> Result<Option<HttpReply>, CloudError> {
        let url = format!("{}/o/{}", self.base_url, hex(object_id));
        let read = || -> Result<Option<HttpReply>, AttemptError> {
            let bearer = self.bearer()?;
            let mut request = self.client().get(&url).bearer_auth(&bearer);
            if let Some(pin) = pin {
                pin.ensure_valid()?;
                request = request.header("x-engram-restore-pin", hex(&pin.pin_id));
            }
            let metrics = self.object_read_metrics();
            self.check_container_work()?;
            metrics.get_attempt(caller);
            let reply = exchange(request)?;
            self.worker_tokens
                .discard_if_unauthorized(reply.status, &bearer);
            match reply.status {
                200 if journal
                    && reply
                        .headers
                        .get(reqwest::header::CONTENT_TYPE)
                        .and_then(|value| value.to_str().ok())
                        .is_some_and(|media_type| {
                            media_type.split(';').next().is_some_and(|kind| {
                                let kind = kind.trim().to_ascii_lowercase();
                                kind == "text/html"
                                    || kind.ends_with("/json")
                                    || kind.ends_with("+json")
                            })
                        }) =>
                {
                    Err(CloudError::Http("journal GET did not return an object".into()).into())
                }
                200 => {
                    metrics.downloaded(caller, reply.body.len());
                    Ok(Some(reply))
                }
                404 if !journal || reply.body == b"not found" => Ok(None),
                status => Err(CloudError::Rejected(status, reply.error_text()).into()),
            }
        };
        // Immutable reads can safely resend server failures, but a typed 503
        // remains an unavailable verdict rather than a lost reply.
        let is_lost =
            |error: &CloudError| error.http_status() != Some(503) && retryable_upload_error(error);
        let Some(run) = self.read_run.as_deref() else {
            return retrying_with_policy("object read", read, is_lost);
        };
        let mut waiting_since = std::time::Instant::now();
        retrying_with_policy(
            "object read",
            || {
                if run.is_over() {
                    return Err(CloudError::NotAsked.into());
                }
                let result = read();
                let now = std::time::Instant::now();
                match result {
                    Err(AttemptError::Transport(detail)) => {
                        run.unanswered(waiting_since, now);
                        waiting_since = now;
                        // An answered error is what ends the retries.
                        Err(if run.is_over() {
                            CloudError::Unanswered(detail).into()
                        } else {
                            AttemptError::Transport(detail)
                        })
                    }
                    Err(AttemptError::Answered(error)) if is_lost(&error) => {
                        run.unanswered(waiting_since, now);
                        waiting_since = now;
                        Err(error.into())
                    }
                    answered => {
                        run.answered(now);
                        answered
                    }
                }
            },
            |error| is_lost(error) && !run.is_over(),
        )
    }
}
