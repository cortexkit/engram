use super::{exchange, hex, now_ms, retrying, AttemptError, CloudError, CloudTarget, HttpReply};
use engram_core::cloud::sync::{
    open_sync_response, sign_request, SealedSyncResponse, SyncChallenge, SyncStateView,
};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SetupLanding {
    Enrolled,
    NotEnrolled { server_ms: Option<u64> },
    Unknown,
}

impl CloudTarget {
    /// Complete the unauthenticated challenge flow and open the sealed current
    /// control head for this enrolled device. No account JWT or worker token is sent.
    pub fn sync_state(
        &self,
        keystore: &crate::keystore::Keystore,
    ) -> Result<SyncStateView, CloudError> {
        self.check_backup_account(keystore.account_id, keystore.device_pseudonym)?;
        if let Some(refusal) = self.known_refusal() {
            return Err(refusal);
        }
        let synced = self.sync_state_for_device(keystore.account_id, keystore.device_seed);
        self.membership
            .observe(keystore.device_pseudonym, synced.as_ref().err());
        synced
    }

    pub(super) fn sync_state_for_device(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
    ) -> Result<SyncStateView, CloudError> {
        // The Worker consumes each answered challenge; repeat the entire read
        // with a fresh challenge and ephemeral key after a transport loss.
        retrying("sealed sync read", || {
            self.sync_once(account_id, device_seed, |_| {})
        })
    }

    pub(crate) fn backup_setup_landing(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
    ) -> SetupLanding {
        let mut server_ms = None;
        match self
            .sync_once(account_id, device_seed, |reply| server_ms = date_ms(reply))
            .map_err(AttemptError::into_cloud_error)
        {
            Ok(_) => SetupLanding::Enrolled,
            // Before the first record of an account, the cloud doesn't know the
            // account at all.
            Err(error)
                if error.is_device_not_enrolled_refusal() || error.is_account_gone_refusal() =>
            {
                SetupLanding::NotEnrolled { server_ms }
            }
            Err(_) => SetupLanding::Unknown,
        }
    }

    /// Ask whether the account is there, with nothing but this computer's public
    /// key. The cloud says that an account is gone before it looks at the key.
    /// Every other answer is about the key, and proves nothing without a
    /// signature.
    pub(crate) fn ask_without_keys(
        &self,
        account_id: [u8; 16],
        device_public: [u8; 32],
    ) -> Result<(), CloudError> {
        let reply = retrying("account check", || {
            self.request_challenge(account_id, device_public)
        })?;
        if reply.status == 200 {
            Ok(())
        } else {
            Err(CloudError::Rejected(reply.status, reply.error_text()))
        }
    }

    fn request_challenge(
        &self,
        account_id: [u8; 16],
        device_public: [u8; 32],
    ) -> Result<HttpReply, AttemptError> {
        let account = hex(&account_id);
        exchange(
            self.client()
                .get(format!("{}/a/{account}/sync-challenge", self.base_url))
                .header("x-engram-device-key", hex(&device_public)),
        )
    }

    fn sync_once(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        mut observe_refusal: impl FnMut(&HttpReply),
    ) -> Result<SyncStateView, AttemptError> {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let device_public = signing_key.verifying_key().to_bytes();
        let url = format!("{}/a/{}/sync", self.base_url, hex(&account_id));
        let challenge_reply = self.request_challenge(account_id, device_public)?;
        if challenge_reply.status != 200 {
            observe_refusal(&challenge_reply);
            return Err(
                CloudError::Rejected(challenge_reply.status, challenge_reply.error_text()).into(),
            );
        }
        let challenge: SyncChallenge = serde_json::from_slice(&challenge_reply.body)
            .map_err(|error| CloudError::Http(format!("bad sync challenge: {error}")))?;
        let mut ephemeral_secret = [0u8; 32];
        getrandom::getrandom(&mut ephemeral_secret)
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let ephemeral_public = PublicKey::from(&StaticSecret::from(ephemeral_secret)).to_bytes();
        let request = sign_request(&signing_key, challenge, now_ms(), ephemeral_public);
        let reply = exchange(
            self.client()
                .post(url)
                .header("content-type", "application/json")
                .body(
                    serde_json::to_vec(&request)
                        .map_err(|error| CloudError::Http(error.to_string()))?,
                ),
        )?;
        if reply.status != 200 {
            observe_refusal(&reply);
            return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
        }
        let sealed: SealedSyncResponse = serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad sync response: {error}")))?;
        open_sync_response(&account_id, ephemeral_secret, &sealed).map_err(|error| {
            CloudError::Http(format!("sync response verification failed: {error:?}")).into()
        })
    }
}

fn date_ms(reply: &HttpReply) -> Option<u64> {
    let mut time = reply.headers.get_all(reqwest::header::DATE).iter();
    let date = chrono::DateTime::parse_from_rfc2822(time.next()?.to_str().ok()?).ok()?;
    if time.next().is_some() {
        return None;
    }
    u64::try_from(date.timestamp_millis()).ok()
}
