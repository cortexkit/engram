use super::{
    base64url_decode, exchange, hex, now_ms, typed_refusal_code, AttemptError, CloudError,
    CloudTarget, HttpReply, MintCreds, StaleHeadResync, TokenState,
};
use engram_core::signed_req::{req_to_bytes, sign_req, Operation};

// Mirror the Worker's reader threshold and DeviceAuth resource ID. The
// signed mint test checks the reported version and bytes against that contract.
const RECOVERY_RENEW_CONTROL_READER: u32 = 2;
const CONTROL_READER_RESOURCE_TAG: &[u8; 13] = b"controlReader";
const LEGACY_RESOURCE_ID: [u8; 32] = [0; 32];

fn control_reader_resource_id() -> [u8; 32] {
    let mut id = [0; 32];
    id[..13].copy_from_slice(CONTROL_READER_RESOURCE_TAG);
    id[13..17].copy_from_slice(&RECOVERY_RENEW_CONTROL_READER.to_le_bytes());
    id
}

impl CloudTarget {
    /// Install the sync `bearer()` runs, once, when its mid-run re-mint is
    /// refused because the captured control head is no longer the cloud's.
    pub fn set_stale_head_resync(&self, resync: StaleHeadResync) {
        *self
            .stale_head_resync
            .lock()
            .expect("stale head resync mutex") = Some(resync);
    }

    pub(crate) fn with_sync_cleanup(
        mut self,
        cleanup: Option<crate::generation_deletions::SyncCleanup>,
    ) -> Self {
        self.sync_cleanup = cleanup;
        self
    }

    pub(crate) fn cleanup_synced_deletions(
        &self,
        ks: &crate::keystore::Keystore,
        chain: &[engram_core::control::ControlRecord],
    ) {
        if let Some(cleanup) = &self.sync_cleanup {
            cleanup.apply_deletions(ks, chain);
        }
    }

    pub(crate) fn cleanup_synced_recovery_copy(
        &self,
        account_id: [u8; 16],
    ) -> Result<(), (String, String)> {
        match &self.sync_cleanup {
            Some(cleanup) => cleanup.clear_superseded_recovery_code(account_id),
            None => Ok(()),
        }
    }

    /// Mint a worker token, sending through `send`, which runs the signed
    /// request once or within a retry bound, and cache the token.
    pub(super) fn mint_worker_token_with(
        &self,
        creds: &MintCreds,
        send: impl FnOnce(
            &mut dyn FnMut() -> Result<HttpReply, AttemptError>,
        ) -> Result<HttpReply, CloudError>,
    ) -> Result<String, CloudError> {
        let key = ed25519_dalek::SigningKey::from_bytes(creds.device_seed.bytes());
        let url = format!("{}/a/{}/auth", self.base_url, hex(&creds.account_id));
        // The mint body contains a length-prefixed audience suffix followed
        // by the requested lifetime (seconds, little-endian u32).
        let audience = b"engram-worker";
        let mut op_body = Vec::with_capacity(1 + audience.len() + 4);
        op_body.push(audience.len() as u8);
        op_body.extend_from_slice(audience);
        op_body.extend_from_slice(&900u32.to_le_bytes());
        // Sign every send afresh, including the fallback. The Worker records
        // each successful mint's nonce, so a resend after a lost reply must
        // use a new nonce to succeed.
        let send_auth = |resource_id| -> Result<HttpReply, AttemptError> {
            let mut idempotency = [0u8; 16];
            getrandom::getrandom(&mut idempotency)
                .map_err(|error| CloudError::Http(error.to_string()))?;
            let signed = req_to_bytes(&sign_req(
                &key,
                creds.account_id,
                Operation::DeviceAuth,
                resource_id,
                &op_body,
                idempotency,
                Self::nonce(),
                now_ms().saturating_add(120_000),
                creds.control_head,
                creds.account_generation,
            ));
            let mut wire = (signed.len() as u32).to_le_bytes().to_vec();
            wire.extend_from_slice(&signed);
            wire.extend_from_slice(&op_body);
            exchange(self.client().post(&url).body(wire))
        };

        let mut resource_id = control_reader_resource_id();
        let mut attempt = || -> Result<HttpReply, AttemptError> {
            let mut reply = send_auth(resource_id)?;
            if resource_id != LEGACY_RESOURCE_ID
                && reply.status == 409
                && typed_refusal_code(&reply.error_text()).as_deref()
                    == Some("device_auth_operation_mismatch")
            {
                // A Worker rolled back to the old auth contract accepts only
                // the zero ID. Keep that ID for any transport retries of this
                // mint so the compatibility handshake itself is not repeated.
                resource_id = LEGACY_RESOURCE_ID;
                reply = send_auth(resource_id)?;
            }
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(reply)
        };
        let reply = send(&mut attempt)?;
        let value: serde_json::Value = serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad auth response: {error}")))?;
        let token = value["token"]
            .as_str()
            .or_else(|| value["workerToken"].as_str())
            .ok_or_else(|| CloudError::Http("auth response has no token".into()))?
            .to_string();
        let exp_unix = token
            .split('.')
            .nth(1)
            .and_then(base64url_decode)
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|claims| claims["exp"].as_u64())
            .ok_or_else(|| CloudError::Http("worker token has no expiry".into()))?;
        let state = TokenState {
            token: token.clone(),
            exp_unix,
            credentials: creds.clone(),
        };
        *self.token.lock().expect("worker token mutex") = Some(state);
        Ok(token)
    }
}
