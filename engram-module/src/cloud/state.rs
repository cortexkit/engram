use super::{
    exchange, hex, observe_sweep_health, retrying, AttemptError, CloudError, CloudTarget, MintCreds,
};
use crate::backup_app::credit::{self, Exhausted};
use crate::backup_app::{now_ms, UsageObserver, UsageReading};
use crate::keystore::Keystore;
use serde_json::Value;

impl CloudTarget {
    pub(super) fn mint_credentials(keystore: &Keystore) -> MintCreds {
        MintCreds {
            device_seed: keystore.device_seed.into(),
            account_id: keystore.account_id,
            control_head: keystore.control_head,
            // DeviceAuth must use the live account generation after a reseed.
            account_generation: keystore.account_generation,
            device_pseudonym: keystore.device_pseudonym,
        }
    }

    pub(crate) fn with_usage_observer(mut self, observer: Option<UsageObserver>) -> Self {
        self.usage_observer = observer;
        self
    }

    /// The uploads of this target end as soon as `stop` says so.
    pub(crate) fn with_upload_stop(
        mut self,
        stop: std::sync::Arc<crate::upload_gate::UploadStop>,
    ) -> Self {
        self.upload_stop = Some(stop);
        self
    }

    pub(crate) fn with_default_upload_stop(
        mut self,
        stop: impl FnOnce() -> std::sync::Arc<crate::upload_gate::UploadStop>,
    ) -> Self {
        self.upload_stop.get_or_insert_with(stop);
        self
    }

    pub(super) fn refuse_stopped_upload(&self) -> Result<(), CloudError> {
        match self.upload_stop.as_ref().and_then(|stop| stop.since()) {
            Some(_) => Err(CloudError::SteppedAside),
            None => Ok(()),
        }
    }

    pub(super) fn admit_credit_upload(&self, account: [u8; 16]) -> Result<(), CloudError> {
        if let Some(observer) = &self.usage_observer {
            observer
                .credit()
                .admit(account, crate::session_wait_now_ms())
                .map_err(|refusal| CloudError::Rejected(402, refusal.body()))?;
        }
        Ok(())
    }

    pub(super) fn observe_credit_upload<T>(
        &self,
        account: [u8; 16],
        result: &Result<T, CloudError>,
    ) {
        let Some(observer) = &self.usage_observer else {
            return;
        };
        match result {
            Ok(_) => {
                if observer.credit().admitted(account) {
                    // The Worker may have returned a receipt issued before
                    // credit ran out. Read /state to confirm whether credit returned.
                    let _ = self.get_state(&account);
                }
            }
            Err(error) => {
                if let Some(detail) = credit_refusal(error) {
                    observer
                        .credit()
                        .refused(account, crate::session_wait_now_ms(), detail);
                    if detail.grace_expired(now_ms()) {
                        let _ = self.get_state(&account);
                    }
                }
            }
        }
    }

    pub fn get_state(&self, account_id: &[u8; 16]) -> Result<Value, CloudError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("/state requires minted device credentials".into()))?;
        self.state_for_device(account_id, &pseudonym, "state read")
    }

    pub(super) fn state_for_device(
        &self,
        account_id: &[u8; 16],
        pseudonym: &[u8; 16],
        what: &str,
    ) -> Result<Value, CloudError> {
        // Existing callers may fall back to an account JWT on this route. For
        // example, a device might be checking whether its enrollment still exists.
        self.read_account_state(account_id, pseudonym, what, || self.bearer_or_account_jwt())
            .map(|(state, _)| state)
    }

    pub(crate) fn read_usage_state(&self, ks: &Keystore) -> Result<UsageReading, CloudError> {
        self.read_own_state(ks).map(|(_, usage)| usage)
    }

    /// How many bytes the cloud would take from this account now, or None if it
    /// takes no upload because the credit is used up.
    pub(crate) fn read_upload_room(&self, ks: &Keystore) -> Result<Option<u64>, CloudError> {
        let (state, usage) = self.read_own_state(ks)?;
        let exhausted = credit::Status::read(&state).is_some_and(credit::Status::exhausted);
        Ok((!exhausted).then(|| usage.free_bytes()))
    }

    fn read_own_state(&self, ks: &Keystore) -> Result<(Value, UsageReading), CloudError> {
        // Use one short-lived token for this read, even if a transport retry is needed.
        let bearer = self
            .mint_worker_token_once(&Self::mint_credentials(ks))
            .map_err(AttemptError::into_cloud_error)?;
        let (state, usage) =
            self.read_account_state(&ks.account_id, &ks.device_pseudonym, "state read", || {
                bearer.as_str()
            })?;
        let usage = usage.ok_or_else(|| {
            CloudError::InvalidStateReply("invalid used_bytes or quota_bytes".into())
        })?;
        Ok((state, usage))
    }

    fn read_account_state<B: std::fmt::Display>(
        &self,
        account_id: &[u8; 16],
        pseudonym: &[u8; 16],
        what: &str,
        bearer: impl Fn() -> B,
    ) -> Result<(Value, Option<UsageReading>), CloudError> {
        let usage_observer = self.usage_observer.as_ref().and_then(UsageObserver::scoped);
        let url = format!("{}/a/{}/state", self.base_url, hex(account_id));
        let reply = retrying(what, || {
            let reply = exchange(
                self.client()
                    .get(&url)
                    .bearer_auth(bearer())
                    .header("x-engram-device-pseudonym", hex(pseudonym)),
            )?;
            if reply.status != 200 {
                let text = reply.error_text();
                self.maybe_discard_stale_token(reply.status, &text);
                return Err(CloudError::Rejected(reply.status, text).into());
            }
            Ok(reply)
        })?;
        let state = serde_json::from_slice(&reply.body)
            .map_err(|e| CloudError::InvalidStateReply(format!("bad json: {e}")))?;
        observe_sweep_health(*account_id, &state)?;
        let usage = UsageReading::from_state(&state, now_ms());
        if let Some(observer) = usage_observer {
            observer.credit().observe(*account_id, &state);
            observer.observe_wipe(*account_id, &state);
            if let Some(reading) = usage {
                observer.observe(*account_id, reading);
            }
        }
        Ok((state, usage))
    }
}

pub(crate) fn credit_refusal(error: &CloudError) -> Option<credit::Exhausted> {
    match error {
        CloudError::Rejected(status, body) => Exhausted::parse(*status, body),
        CloudError::PublishRefusal(refusal) => Exhausted::parse(refusal.status, &refusal.detail),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::SESSION_TEST_NOW_MS;

    #[test]
    fn the_pause_after_a_refusal_for_lack_of_credit_also_ends_during_sleep() {
        let _kdf = crate::test_support::kdf();
        let (path, state) = crate::test_support::ceremony_test_state();
        let target = CloudTarget::new("http://unused".into(), String::new(), None)
            .with_usage_observer(state.usage_observer());
        let account = [0x3d; 16];
        let refusal = serde_json::json!({
            "code":credit::REFUSAL,"detail":{"sinceMs":null,"deleteAfterMs":null},
        });
        // The time of the computer goes on while it sleeps.
        let refused_at = crate::session_wait_now_ms();
        SESSION_TEST_NOW_MS.set(Some(refused_at));
        target.observe_credit_upload(
            account,
            &Err::<(), _>(CloudError::Rejected(402, refusal.to_string())),
        );
        SESSION_TEST_NOW_MS.set(Some(refused_at + 59 * 1_000));
        let waiting = target.admit_credit_upload(account);
        SESSION_TEST_NOW_MS.set(Some(refused_at + 60 * 60 * 1_000));
        let after_waking = target.admit_credit_upload(account);
        SESSION_TEST_NOW_MS.set(None);
        assert!(waiting.is_err());
        assert!(after_waking.is_ok(), "{after_waking:?}");
        drop(target);
        crate::test_support::close_state_and_remove_dir(state, &path);
    }
}
