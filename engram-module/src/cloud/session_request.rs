use super::{
    exchange, hex, retrying, AttemptError, CloudError, CloudTarget, CLOUD_REQUEST_TIMEOUT_MS,
};
use crate::session::device_lease;

impl CloudTarget {
    pub fn session_status(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        device_lease::status(self, account_id, session_ref)
    }

    pub(crate) fn for_container_work(
        mut self,
        current: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        self.container_work_current = Some(std::sync::Arc::new(current));
        self
    }

    pub(crate) fn without_container_work_check(mut self) -> Self {
        self.container_work_current = None;
        self
    }

    pub(super) fn check_container_work(&self) -> Result<(), CloudError> {
        if self
            .container_work_current
            .as_ref()
            .is_some_and(|current| !current())
        {
            return Err(CloudError::NotAsked);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn age_worker_token(&self, seconds: u64) {
        if let Some(state) = self.worker_tokens.token.lock().unwrap().as_mut() {
            state.exp_unix = state.exp_unix.saturating_sub(seconds);
        }
    }
}

impl CloudTarget {
    /// Retry the original request, including its expected head and lease term.
    /// On a lost session compare-and-swap reply, the caller reads the head to
    /// find out whether the change landed before attempting another write.
    pub(crate) fn v3_session_request(
        &self,
        account: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, CloudError> {
        if body["operation"] == "v3.session_cas" {
            return self.v3_session_request_once(account, body);
        }
        let claims = matches!(
            body["operation"].as_str(),
            Some("v3.session_claim_batch" | "v3.journal_claim")
        );
        if claims {
            self.refuse_stopped_upload()?;
            self.admit_credit_upload(account)?;
        }
        let result = retrying("v3 session request", || self.session_once(account, body));
        if claims {
            self.observe_credit_upload(account, &result);
        }
        result
    }

    pub(crate) fn v3_session_request_once(
        &self,
        account: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, CloudError> {
        self.session_once(account, body)
            .map_err(AttemptError::into_cloud_error)
    }

    pub(crate) fn release_device_lease_once(
        &self,
        account: [u8; 16],
        device: [u8; 16],
        term: u64,
        instance: [u8; 16],
        deadline: std::time::Instant,
    ) {
        use engram_core::cloud::v3::{lease_wire::DeviceLeaseRequest, session::Hex};
        if self.check_backup_account(account, device).is_err() {
            return;
        }
        // Use the bearer for this exact lease owner. A reused target can now
        // hold a different account's credentials, and minting or syncing at
        // shutdown would compete with the release for the remaining budget.
        let Some(bearer) = self.worker_tokens.token.lock().ok().and_then(|state| {
            state
                .as_ref()
                .filter(|state| {
                    state.credentials.account_id == account
                        && state.credentials.device_pseudonym == device
                        && state.exp_unix > super::now_ms() / 1000
                })
                .map(|state| state.token.clone())
        }) else {
            return;
        };
        let wire = serde_json::to_vec(&DeviceLeaseRequest::Release {
            term,
            instance_id: Hex(instance),
        })
        .expect("device lease release serializes");
        let timeout = deadline.saturating_duration_since(std::time::Instant::now());
        if !timeout.is_zero() {
            let _ = exchange(self.session_http_request(account, device, &bearer, wire, timeout));
        }
    }

    pub(super) fn session_once(
        &self,
        account_id: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, AttemptError> {
        self.session_once_with_timeout(account_id, body, &|| {
            Ok(std::time::Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS))
        })
    }

    /// One `/session` request whose timeout is `timeout()`, asked for only
    /// once the bearer is in hand: `bearer()` may have to mint first, and a
    /// timeout fixed before that mint would let the request run past the
    /// deadline it was derived from by as long as the mint took.
    pub(super) fn session_once_with_timeout(
        &self,
        account_id: [u8; 16],
        body: &serde_json::Value,
        timeout: &dyn Fn() -> Result<std::time::Duration, CloudError>,
    ) -> Result<serde_json::Value, AttemptError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| {
                CloudError::Http("/session requires minted device credentials".into())
            })?;
        self.check_backup_account(account_id, pseudonym)?;
        let wire = serde_json::to_vec(body).map_err(|error| CloudError::Http(error.to_string()))?;
        let bearer = self.bearer()?;
        let timeout = timeout()?;
        let request = self.session_http_request(account_id, pseudonym, &bearer, wire, timeout);
        #[cfg(test)]
        let request = super::SESSION_TEST_NOW_MS.with(|clock| match clock.get() {
            Some(now) => request.header("x-engram-test-now-ms", now.to_string()),
            None => request,
        });
        let sent = device_lease::GrantTime::now().instant;
        self.check_container_work()?;
        self.check_backup_account(account_id, pseudonym)?;
        let reply = exchange(request)?;
        if reply.status != 200 {
            self.worker_tokens
                .discard_if_unauthorized(reply.status, &bearer);
            if reply.status == 409
                && serde_json::from_slice::<serde_json::Value>(&reply.body)
                    .is_ok_and(|body| body["code"] == "device_lease_not_active")
            {
                // Claim and index requests encode the term as a decimal string.
                let term = body["term"]
                    .as_u64()
                    .or_else(|| body["term"].as_str()?.parse().ok());
                let instance = body["instance_id"]
                    .as_str()
                    .and_then(engram_core::wire_hex::decode);
                if let (Some(term), Some(instance)) = (term, instance) {
                    device_lease::refuse_term(
                        &self.base_url,
                        account_id,
                        pseudonym,
                        instance,
                        term,
                        sent,
                    );
                }
            }
            let refusal = CloudError::Rejected(reply.status, reply.error_text());
            if refusal.is_account_gone_refusal() {
                // The next sign-in can be a while off, and until this is known,
                // nobody can write to a conversation here.
                self.membership.observe(pseudonym, Some(&refusal));
            }
            return Err(refusal.into());
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad session response: {error}")).into())
    }

    fn session_http_request(
        &self,
        account: [u8; 16],
        device: [u8; 16],
        bearer: &str,
        wire: Vec<u8>,
        timeout: std::time::Duration,
    ) -> reqwest::blocking::RequestBuilder {
        self.client()
            .post(format!("{}/a/{}/session", self.base_url, hex(&account)))
            .timeout(timeout)
            .bearer_auth(bearer)
            .header("content-type", "application/json")
            .header("x-engram-device-pseudonym", hex(&device))
            .body(wire)
    }
}
