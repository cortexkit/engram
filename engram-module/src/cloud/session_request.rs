use super::{exchange, hex, AttemptError, CloudError, CloudTarget, CLOUD_REQUEST_TIMEOUT_MS};
use crate::session::device_lease;

#[cfg(test)]
impl CloudTarget {
    pub(crate) fn age_worker_token(&self, seconds: u64) {
        if let Some(state) = self.token.lock().unwrap().as_mut() {
            state.exp_unix = state.exp_unix.saturating_sub(seconds);
        }
    }
}

impl CloudTarget {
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
        let wire = serde_json::to_vec(body).map_err(|error| CloudError::Http(error.to_string()))?;
        let bearer = self.bearer()?;
        let timeout = timeout()?;
        let request = self
            .client()
            .post(format!("{}/a/{}/session", self.base_url, hex(&account_id)))
            .timeout(timeout)
            .bearer_auth(bearer)
            .header("content-type", "application/json")
            .header("x-engram-device-pseudonym", hex(&pseudonym))
            .body(wire);
        #[cfg(test)]
        let request = super::SESSION_TEST_NOW_MS.with(|clock| match clock.get() {
            Some(now) => request.header("x-engram-test-now-ms", now.to_string()),
            None => request,
        });
        let sent = device_lease::GrantTime::now().instant;
        let reply = exchange(request)?;
        if reply.status != 200 {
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
            return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad session response: {error}")).into())
    }
}
