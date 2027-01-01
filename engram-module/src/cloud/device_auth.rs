use super::{
    base64url_decode, client_builder, hex, now_ms, refuse_edge_loss, retrying,
    send_and_read_with_fault, typed_refusal_code, AttemptError, CloudError, CloudTarget, HttpReply,
    MintCreds, StaleHeadResync, TokenState, TOKEN_REFRESH_MARGIN_SECS,
};
use crate::https::LocalFault;
use engram_core::cloud::gateway::{GatewayError, EXPIRY_TOO_FAR};
use engram_core::signed_req::{req_to_bytes, sign_req, Operation};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::Duration;

// Mirror the Worker's reader threshold and DeviceAuth resource ID. The
// signed mint test checks the reported version and bytes against that contract.
const RECOVERY_LOCK_CONTROL_READER: u32 = 3;
const CONTROL_READER_RESOURCE_TAG: &[u8; 13] = b"controlReader";
const LEGACY_RESOURCE_ID: [u8; 32] = [0; 32];

/// A live worker-token mint failure. Keep the existing retry and refusal error
/// intact; the observed fault is for the immediate caller and is not stored.
pub(crate) struct MintFailure {
    pub(crate) error: CloudError,
    pub(crate) fault: Option<LocalFault>,
}

impl From<CloudError> for MintFailure {
    fn from(error: CloudError) -> Self {
        Self { error, fault: None }
    }
}

/// How long a signed sign-in request stays valid.
pub(super) const SIGNED_LIFETIME_MS: u64 = 120_000;

#[cfg(test)]
thread_local! {
    /// How far this computer's clock is off in a test, for its sign-ins only.
    pub(crate) static TEST_CLOCK_OFFSET_MS: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

/// This computer's clock, by which it signs in.
fn sign_in_clock_ms() -> u64 {
    let now = now_ms();
    #[cfg(test)]
    let now = now.saturating_add_signed(TEST_CLOCK_OFFSET_MS.get());
    now
}

/// Whether the refusal of a sign-in that was valid until `expires_at` proves that
/// this computer's clock and the cloud's disagree.
fn refused_for_the_clock(text: &str, expires_at: u64) -> bool {
    let Some(code) = typed_refusal_code(text) else {
        return false;
    };
    match code.strip_prefix("device_auth_fence:") {
        // The cloud's clock had passed the end of the request. If this one hasn't
        // even now, it is behind. Otherwise the request may just have taken too
        // long, for example because the computer slept.
        Some("Expired") => sign_in_clock_ms() < expires_at,
        // The end was further in the future than a sign-in ever asks for.
        Some(fence) => fence == format!("{:?}", GatewayError::Precondition(EXPIRY_TOO_FAR)),
        None => false,
    }
}

#[cfg(test)]
#[test]
fn a_late_sign_in_does_not_prove_a_wrong_clock() {
    let refused = |fence: &str| serde_json::json!({ "code": fence }).to_string();
    let expired = refused("device_auth_fence:Expired");
    let now = now_ms();
    // By this computer's clock the request is still valid, by the cloud's it isn't.
    assert!(refused_for_the_clock(&expired, now + SIGNED_LIFETIME_MS));
    // It ran out here as well, so it only took too long.
    assert!(!refused_for_the_clock(&expired, now - 1));

    let ahead = GatewayError::Precondition(EXPIRY_TOO_FAR);
    let ahead = refused(&format!("device_auth_fence:{ahead:?}"));
    assert!(refused_for_the_clock(&ahead, now + SIGNED_LIFETIME_MS));
    for other in [
        "device_auth_fence:NonceReplayed",
        "device_auth_fence:Precondition(\"account is being purged\")",
        "device_auth_account_mismatch",
    ] {
        assert!(
            !refused_for_the_clock(&refused(other), now + SIGNED_LIFETIME_MS),
            "{other}"
        );
    }
    assert!(!refused_for_the_clock("Expired", now + SIGNED_LIFETIME_MS));
}

fn control_reader_resource_id() -> [u8; 32] {
    let mut id = [0; 32];
    id[..13].copy_from_slice(CONTROL_READER_RESOURCE_TAG);
    id[13..17].copy_from_slice(&RECOVERY_LOCK_CONTROL_READER.to_le_bytes());
    id
}

#[derive(Default)]
pub(crate) struct WorkerTokenCache {
    pub(super) token: Mutex<Option<TokenState>>,
    mint_attempt: Mutex<()>,
    shared: bool,
}

impl WorkerTokenCache {
    pub(crate) fn shared() -> Arc<Self> {
        Arc::new(Self {
            shared: true,
            ..Self::default()
        })
    }

    pub(super) fn fresh_for(&self, creds: &MintCreds) -> Option<String> {
        let refresh_at = (now_ms() / 1_000).saturating_add(TOKEN_REFRESH_MARGIN_SECS);
        self.token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .filter(|state| state.credentials == *creds && state.exp_unix >= refresh_at)
            .map(|state| state.token.clone())
    }

    /// Keep the current refusal, but let the next call mint again. A late
    /// refusal of an older bearer must not evict a concurrent refresh.
    pub(super) fn discard_if_unauthorized(&self, status: u16, bearer: &str) {
        if self.shared && status == 401 {
            let mut cached = self.token.lock().expect("worker token mutex");
            if cached.as_ref().is_some_and(|state| state.token == bearer) {
                cached.take();
            }
        }
    }
}

impl CloudTarget {
    /// Share the bearer, not this operation's mint credentials or recovery policy.
    pub(crate) fn with_worker_tokens(mut self, worker_tokens: Arc<WorkerTokenCache>) -> Self {
        self.worker_tokens = worker_tokens;
        self.defer_contended_mint = false;
        self.mint_creds = Default::default();
        self.stale_head_resync = Default::default();
        self.stale_head_resync_lock = Default::default();
        self
    }

    pub(crate) fn with_renewal_worker_tokens(self, worker_tokens: Arc<WorkerTokenCache>) -> Self {
        let mut target = self.with_worker_tokens(worker_tokens);
        target.defer_contended_mint = true;
        target
    }

    /// `maybe_discard_stale_token` for a request that sent `bearer`. A late
    /// refusal of an older bearer must not evict the token that replaced it,
    /// or the uploads sharing it would mint again.
    pub(super) fn discard_stale_bearer(&self, status: u16, text: &str, bearer: &str) {
        let current = self
            .worker_tokens
            .token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .is_some_and(|state| state.token == bearer);
        if current {
            self.maybe_discard_stale_token(status, text);
        }
    }

    pub(super) fn lock_worker_token_mint(&self) -> Result<MutexGuard<'_, ()>, CloudError> {
        let mint = &self.worker_tokens.mint_attempt;
        // A door can spend several request timeouts retrying its mint. Renewal
        // must be free to retry on its own schedule instead of waiting for it.
        if self.defer_contended_mint {
            mint.try_lock().map_err(|error| match error {
                TryLockError::WouldBlock => {
                    CloudError::Http("worker token mint in progress".into())
                }
                TryLockError::Poisoned(_) => {
                    CloudError::Http("worker token mint mutex poisoned".into())
                }
            })
        } else {
            Ok(mint.lock().expect("worker token mint mutex"))
        }
    }

    /// Renewal has a short deadline. Its caller handles recovery if the cloud's
    /// control head has changed.
    pub(crate) fn session_renewal_target(
        &self,
        ks: &crate::keystore::Keystore,
        worker_tokens: Arc<WorkerTokenCache>,
    ) -> Result<Self, CloudError> {
        self.check_backup_account(ks.account_id, ks.device_pseudonym)?;
        let client = client_builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let mut target = self.clone().with_renewal_worker_tokens(worker_tokens);
        target.client = Arc::new(OnceLock::from(client));
        let creds = Self::mint_credentials(ks);
        *target.mint_creds.lock().expect("mint creds mutex") = Some(creds.clone());
        if target.worker_tokens.fresh_for(&creds).is_none() {
            target
                .mint_worker_token_once(&creds)
                .map_err(AttemptError::into_cloud_error)?;
        }
        Ok(target)
    }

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

    /// The account is known to be gone. Whether that is still true is asked only
    /// by a look, so that a computer in this state leaves the cloud alone.
    pub(crate) fn with_account_gone(mut self, gone: bool) -> Self {
        self.account_gone = gone;
        self
    }

    /// The answer to a request that isn't worth sending.
    pub(super) fn known_refusal(&self) -> Option<CloudError> {
        self.account_gone
            .then(|| CloudError::Rejected(404, super::ACCOUNT_NOT_FOUND.into()))
    }

    pub(super) fn check_backup_account(
        &self,
        account: [u8; 16],
        device: [u8; 16],
    ) -> Result<(), CloudError> {
        if self.membership.left_backup_as(account, device) {
            return Err(CloudError::SteppedAside);
        }
        Ok(())
    }

    pub(crate) fn with_membership(
        mut self,
        membership: crate::enrollment::membership::Membership,
    ) -> Self {
        self.membership = membership;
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

    /// Return a cached worker token while it has at least
    /// `TOKEN_REFRESH_MARGIN_SECS` left; otherwise mint one with the enrolled
    /// roster device key.
    pub fn ensure_worker_token(
        &self,
        keystore: &crate::keystore::Keystore,
    ) -> Result<String, CloudError> {
        self.ensure_worker_token_with_fault(keystore)
            .map_err(|failure| failure.error)
    }

    pub(crate) fn ensure_worker_token_with_fault(
        &self,
        keystore: &crate::keystore::Keystore,
    ) -> Result<String, MintFailure> {
        self.check_backup_account(keystore.account_id, keystore.device_pseudonym)?;
        let creds = Self::mint_credentials(keystore);
        *self.mint_creds.lock().expect("mint creds mutex") = Some(creds.clone());
        if let Some(cached) = self.worker_tokens.fresh_for(&creds) {
            return Ok(cached);
        }
        let _mint = self.lock_worker_token_mint()?;
        let mut fault = None;
        self.worker_tokens
            .fresh_for(&creds)
            .map_or_else(|| self.mint_worker_token_reporting(&creds, &mut fault), Ok)
            .map_err(|error| MintFailure { error, fault })
    }

    /// Mint and cache a worker token by signing with the roster device key,
    /// without presenting a bearer token.
    pub(super) fn mint_worker_token(&self, creds: &MintCreds) -> Result<String, CloudError> {
        self.mint_worker_token_reporting(creds, &mut None)
    }

    fn mint_worker_token_reporting(
        &self,
        creds: &MintCreds,
        fault: &mut Option<LocalFault>,
    ) -> Result<String, CloudError> {
        self.mint_worker_token_with(creds, fault, |attempt| {
            retrying("worker token mint", attempt)
        })
    }

    /// One mint, keeping a transport loss distinguishable from a refusal so
    /// the caller decides whether to retry.
    pub(super) fn mint_worker_token_once(&self, creds: &MintCreds) -> Result<String, AttemptError> {
        self.check_backup_account(creds.account_id, creds.device_pseudonym)?;
        // A request can reuse a token refreshed while it waited for the lock.
        let _mint = self.lock_worker_token_mint()?;
        if let Some(token) = self.worker_tokens.fresh_for(creds) {
            return Ok(token);
        }
        let mut transport = None;
        let minted = self.mint_worker_token_with(creds, &mut None, |attempt| {
            attempt().map_err(|error| match error {
                AttemptError::Transport(detail) => {
                    transport = Some(detail.clone());
                    CloudError::Unanswered(detail)
                }
                AttemptError::Answered(error) | AttemptError::UploadReply(error) => error,
            })
        });
        match (minted, transport) {
            (Err(_), Some(detail)) => Err(AttemptError::Transport(detail)),
            (minted, _) => minted.map_err(AttemptError::Answered),
        }
    }

    /// Mint a worker token, sending through `send`, which runs the signed
    /// request once or within a retry bound, and cache the token.
    pub(super) fn mint_worker_token_with(
        &self,
        creds: &MintCreds,
        observed_fault: &mut Option<LocalFault>,
        send: impl FnOnce(
            &mut dyn FnMut() -> Result<HttpReply, AttemptError>,
        ) -> Result<HttpReply, CloudError>,
    ) -> Result<String, CloudError> {
        self.check_backup_account(creds.account_id, creds.device_pseudonym)?;
        if let Some(refusal) = self.known_refusal() {
            return Err(refusal);
        }
        let minted = self.mint_and_cache(creds, observed_fault, send);
        self.membership
            .observe(creds.device_pseudonym, minted.as_ref().err());
        minted
    }

    fn mint_and_cache(
        &self,
        creds: &MintCreds,
        observed_fault: &mut Option<LocalFault>,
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
        let send_auth = |resource_id,
                         expires_at,
                         observed_fault: &mut Option<LocalFault>|
         -> Result<HttpReply, AttemptError> {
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
                expires_at,
                creds.control_head,
                creds.account_generation,
            ));
            let mut wire = (signed.len() as u32).to_le_bytes().to_vec();
            wire.extend_from_slice(&signed);
            wire.extend_from_slice(&op_body);
            refuse_edge_loss(send_and_read_with_fault(
                self.client().post(&url).body(wire),
                observed_fault,
            )?)
        };

        let mut resource_id = control_reader_resource_id();
        let mut attempt = || -> Result<HttpReply, AttemptError> {
            // Only the terminal attempt can explain the returned refusal.
            *observed_fault = None;
            let mut expires_at = sign_in_clock_ms().saturating_add(SIGNED_LIFETIME_MS);
            let mut reply = send_auth(resource_id, expires_at, observed_fault)?;
            if resource_id != LEGACY_RESOURCE_ID
                && reply.status == 409
                && typed_refusal_code(&reply.error_text()).as_deref()
                    == Some("device_auth_operation_mismatch")
            {
                // A Worker rolled back to the old auth contract accepts only
                // the zero ID. Keep that ID for any transport retries of this
                // mint so the compatibility handshake itself is not repeated.
                resource_id = LEGACY_RESOURCE_ID;
                expires_at = sign_in_clock_ms().saturating_add(SIGNED_LIFETIME_MS);
                reply = send_auth(resource_id, expires_at, observed_fault)?;
            }
            if reply.status != 200 {
                let mut text = reply.error_text();
                if refused_for_the_clock(&text, expires_at) {
                    *observed_fault = Some(LocalFault::Clock);
                    text = LocalFault::Clock.mark(&text);
                }
                return Err(CloudError::Rejected(reply.status, text).into());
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
        *self.worker_tokens.token.lock().expect("worker token mutex") = Some(state);
        Ok(token)
    }
}
