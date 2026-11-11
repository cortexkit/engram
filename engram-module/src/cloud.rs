//! The module's cloud client: drives a STAGED publication through the
//! deployed Worker — reserve → Worker-claimed staged uploads → manifest
//! head CAS (which finalizes the reservation server-side,
//! design §7 PUBLISHING).
//!
//! Configuration is explicit (no ambient discovery): `backup.run`
//! params or module config supply {workerUrl, accountJwt}. The JWT is
//! transport identity only; every mutation is a §2A signed request
//! built by engram-core's client_ops — the same bytes the gateway
//! tests prove.
//!
//! Blocking HTTP (ureq-style hand-rolled over std TcpStream would cost
//! TLS; reqwest::blocking matches the fleet convention) — callers are
//! already on the blocking pool.

use engram_core::client_ops::{self, OpContext};
// Request bodies that may be sent more than once are held as `Bytes`, which
// reqwest sends without copying, so a retry costs a reference count instead
// of another copy of the object. tokio-util re-exports the one `bytes` crate
// reqwest itself uses.
use tokio_util::bytes::Bytes;

const MIN_CLOUD_PLANE_VERSION: u64 = 2;
const CLOUD_REQUEST_TIMEOUT_MS: u64 = 120_000;

#[cfg(test)]
thread_local! {
    // Local Worker tests send this clock through x-engram-test-now-ms.
    pub(crate) static SESSION_TEST_NOW_MS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Mirrors the Worker's `MAX_EDGE_UPLOAD_MS` admission window. Checking this
/// locally before every object attempt prevents a retry from spending its
/// entire timeout on a receipt the edge is already required to refuse.
const EDGE_UPLOAD_ADMISSION_MARGIN_MS: u64 = 180_000;
const _: () = assert!(
    CLOUD_REQUEST_TIMEOUT_MS < EDGE_UPLOAD_ADMISSION_MARGIN_MS,
    "an admitted upload must time out before its claim receipt expires"
);

/// Total sends of one request whose connection drops before a verdict. Sized
/// for object uploads, the most numerous request: eight attempts make
/// exhausting one object a 1e-8 event when a link independently drops one
/// transfer in ten. Across 21,676 objects that leaves less than a 0.022% chance
/// of abandoning the publication, while connect and request timeouts still
/// bound a wholly unreachable endpoint. Every other retried request shares the
/// same bound and backoff (`retry_on_transport`).
const TRANSPORT_ATTEMPTS: u32 = 8;
#[cfg(not(test))]
const TRANSPORT_BACKOFF_BASE_MS: u64 = 250;
#[cfg(test)]
const TRANSPORT_BACKOFF_BASE_MS: u64 = 1;
const TRANSPORT_BACKOFF_CAP_MS: u64 = 4_000;

// Immutable PUTs can be replayed after storage errors even if the first write
// landed. Six server-error attempts sleep 62–93 seconds in total, giving storage
// time to recover without changing the replay rules for control-plane writes.
const UPLOAD_SERVER_ATTEMPTS: u32 = 6;
#[cfg(not(test))]
const UPLOAD_BACKOFF_BASE_MS: u64 = 2_000;
#[cfg(test)]
const UPLOAD_BACKOFF_BASE_MS: u64 = 1;
const UPLOAD_BACKOFF_CAP_MS: u64 = 32_000;

/// Build the route code without adding a second static copy: the session
/// writer's typed-error table is the binary's canonical strings-check entry.
pub fn cloud_plane_version_mismatch_code() -> String {
    let mut code = String::from("cloud_plane_");
    code.push_str("version_mismatch");
    code
}

pub(crate) fn cloud_plane_version_mismatch_message(found: Option<u64>) -> String {
    format!(
        "worker cloud-plane version {} is below the required version {MIN_CLOUD_PLANE_VERSION}",
        found
            .map(|version| version.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    )
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub(crate) struct SweepHalted {
    pub reason: String,
    pub at_ms: String,
}

static SWEEP_HEALTH: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<[u8; 16], Option<SweepHalted>>>,
> = std::sync::OnceLock::new();

pub(crate) fn sweep_halted(account: Option<[u8; 16]>) -> Option<SweepHalted> {
    account.and_then(|a| {
        SWEEP_HEALTH
            .get_or_init(Default::default)
            .lock()
            .ok()?
            .get(&a)
            .cloned()
            .flatten()
    })
}

pub(crate) fn observe_sweep_health(
    account: [u8; 16],
    state: &serde_json::Value,
) -> Result<(), CloudError> {
    let halted: Option<SweepHalted> = serde_json::from_value(
        state
            .get("sweep_halted")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    )
    .map_err(|e| CloudError::InvalidStateReply(format!("invalid sweep halt: {e}")))?;
    if halted.as_ref().is_some_and(|h| {
        h.at_ms
            .parse::<u64>()
            .ok()
            .is_none_or(|n| n.to_string() != h.at_ms)
    }) {
        return Err(CloudError::InvalidStateReply(
            "invalid sweep halt time".into(),
        ));
    }
    SWEEP_HEALTH
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| CloudError::Http("sweep health cache poisoned".into()))?
        .insert(account, halted);
    Ok(())
}

#[derive(Clone)]
struct TokenState {
    token: String,
    exp_unix: u64,
    credentials: MintCreds,
}

/// The bearer token is a credential, so it is never printed.
impl std::fmt::Debug for TokenState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenState")
            .field("token", &"<redacted>")
            .field("exp_unix", &self.exp_unix)
            .field("credentials", &self.credentials)
            .finish()
    }
}

/// A cached worker token is reused only while it has at least this long left,
/// so a request that starts with it cannot have it expire in flight. One
/// margin for every reader of the cache: the cached token is the same token
/// whichever path asks for it.
const TOKEN_REFRESH_MARGIN_SECS: u64 = 90;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct WorkerTokenKey {
    base_url: String,
    account_id: [u8; 16],
    device_pseudonym: [u8; 16],
    control_head: [u8; 32],
}

type WorkerTokenSlot = std::sync::Arc<std::sync::Mutex<Option<TokenState>>>;

/// An opted-in CloudTarget is short-lived, but a device's token is not. Keep
/// mint results process-wide, isolated by endpoint, account, device and head.
/// Each slot serializes matching mints when the caller allows waiting;
/// unrelated accounts never wait on one another's network requests.
/// Each CloudTarget's captured credentials remain independent.
fn worker_token_slot(base_url: &str, creds: &MintCreds) -> WorkerTokenSlot {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<WorkerTokenKey, WorkerTokenSlot>>,
    > = std::sync::OnceLock::new();
    let mut cache = CACHE
        .get_or_init(Default::default)
        .lock()
        .expect("shared worker token cache mutex");
    let now = now_ms() / 1_000;
    // Do not retain slots with expired cached tokens indefinitely. A slot in use
    // cannot be removed while a mint or invalidation is working with it.
    cache.retain(|_, slot| {
        std::sync::Arc::strong_count(slot) > 1
            || slot
                .lock()
                .expect("shared worker token slot mutex")
                .as_ref()
                .is_some_and(|state| state.exp_unix > now)
    });
    cache
        .entry(WorkerTokenKey {
            base_url: base_url.to_owned(),
            account_id: creds.account_id,
            device_pseudonym: creds.device_pseudonym,
            control_head: creds.control_head,
        })
        .or_default()
        .clone()
}

/// The device seed the mint credentials carry, held once per capture.
///
/// The credentials live for the whole process and are cloned on every
/// request (`bearer()` reads them under a lock and works on a copy), so a
/// plain `[u8; 32]` field left a copy of the seed behind for every request,
/// none of them scrubbed, beside the keystore that zeroizes its own. The seed
/// is shared instead: a clone is a reference count, and the bytes are
/// scrubbed when the last holder drops. `Debug` names it without its bytes.
#[derive(Clone)]
struct DeviceSeed(std::sync::Arc<zeroize::Zeroizing<[u8; 32]>>);

impl DeviceSeed {
    fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for DeviceSeed {
    fn from(seed: [u8; 32]) -> Self {
        Self(std::sync::Arc::new(zeroize::Zeroizing::new(seed)))
    }
}

impl PartialEq for DeviceSeed {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes()
    }
}

impl Eq for DeviceSeed {}

impl std::fmt::Debug for DeviceSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Everything needed to re-mint a worker token without a keystore in
/// hand. Captured on the first ensure_worker_token call so that
/// `bearer()` can self-refresh MID-RUN: a publish can outlive any
/// single token, and the signed possession proof (a device-signed
/// request built from these credentials) can be recreated at will.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MintCreds {
    device_seed: DeviceSeed,
    account_id: [u8; 16],
    control_head: [u8; 32],
    account_generation: u32,
    device_pseudonym: [u8; 16],
}

/// Brings the keystore's control head level with the cloud's after a worker
/// token mint was refused for a stale head, and leaves a token minted at the
/// synced head cached on the target it is given. Installed by the module's
/// mint wrapper (`ensure_worker_token_resyncing` in main.rs), which owns the
/// keystore file and the chain verification this client does not.
pub type StaleHeadResync = std::sync::Arc<dyn Fn(&CloudTarget) -> Result<(), String> + Send + Sync>;

thread_local! {
    /// Set while this thread runs a `StaleHeadResync`. The sync reads the
    /// chain and roster through `bearer()`; if its own mint were refused again,
    /// a nested `bearer()` must not start a second sync from inside the first.
    static IN_STALE_HEAD_RESYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Clears `IN_STALE_HEAD_RESYNC` when the sync returns, even by panic.
struct StaleHeadResyncScope;

impl StaleHeadResyncScope {
    fn enter() -> Self {
        IN_STALE_HEAD_RESYNC.with(|flag| flag.set(true));
        Self
    }
}

impl Drop for StaleHeadResyncScope {
    fn drop(&mut self) {
        IN_STALE_HEAD_RESYNC.with(|flag| flag.set(false));
    }
}

#[derive(Clone)]
pub struct CloudTarget {
    pub base_url: String,
    pub jwt: String,
    /// CKCRED engram-enable attestation (JWS), present only for the
    /// bootstrap ops it authorizes (genesis + wrapper PUT). Short-lived
    /// (~5 min TTL), so it is threaded per-run, never persisted.
    pub attestation: Option<String>,
    /// One connection pool for the whole target. Built lazily so
    /// constructing a CloudTarget stays infallible; reused across every
    /// request because a publication makes thousands of calls and a
    /// per-call Client pays thread + pool + TLS handshake each time
    /// (the 4 Mbit/s upload ceiling, and the surface where a
    /// connect-phase hang wedged a publish for 30+ minutes).
    client: std::sync::Arc<std::sync::OnceLock<reqwest::blocking::Client>>,
    token: std::sync::Arc<std::sync::Mutex<Option<TokenState>>>,
    share_worker_tokens: bool,
    mint_creds: std::sync::Arc<std::sync::Mutex<Option<MintCreds>>>,
    /// How `bearer()` recovers when its mid-run re-mint is refused for a stale
    /// control head. `None` until the module installs one.
    stale_head_resync: std::sync::Arc<std::sync::Mutex<Option<StaleHeadResync>>>,
    /// Serializes those recoveries, so concurrent requests that all hit the
    /// refusal run one sync and share the token it mints.
    stale_head_resync_lock: std::sync::Arc<std::sync::Mutex<()>>,
}

impl CloudTarget {
    pub fn new(base_url: String, jwt: String, attestation: Option<String>) -> Self {
        Self {
            base_url,
            jwt,
            attestation,
            client: std::sync::Arc::new(std::sync::OnceLock::new()),
            token: std::sync::Arc::new(std::sync::Mutex::new(None)),
            share_worker_tokens: false,
            mint_creds: std::sync::Arc::new(std::sync::Mutex::new(None)),
            stale_head_resync: std::sync::Arc::new(std::sync::Mutex::new(None)),
            stale_head_resync_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
        }
    }

    pub(crate) fn with_shared_worker_tokens(mut self) -> Self {
        self.share_worker_tokens = true;
        self
    }

    /// Install the sync `bearer()` runs, once, when its mid-run re-mint is
    /// refused because the captured control head is no longer the cloud's.
    pub fn set_stale_head_resync(&self, resync: StaleHeadResync) {
        *self
            .stale_head_resync
            .lock()
            .expect("stale head resync mutex") = Some(resync);
    }

    /// The bearer for non-bootstrap calls: a live worker token, cached or
    /// freshly minted. SELF-REFRESHING — within `TOKEN_REFRESH_MARGIN_SECS` of
    /// expiry it re-mints from the captured creds, so a long publish never
    /// outlives its token (a 17-minute upload on a 15-minute token would
    /// otherwise die 401 at the tail).
    ///
    /// When a mint is needed and fails, the reason is the error: the mint's
    /// own refusal or its transport loss. An empty credential sent instead
    /// earned a 401 that named the wrong cause.
    /// A transport loss stays `AttemptError::Transport`, so the request that
    /// asked for the bearer retries it inside its own bound.
    fn bearer(&self) -> Result<String, AttemptError> {
        let now = now_ms() / 1_000;
        let creds = self.mint_creds.lock().expect("mint creds mutex").clone();
        let credentials_match = |state: &TokenState| {
            creds
                .as_ref()
                .is_none_or(|current| state.credentials == *current)
        };
        let cached = self
            .token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .filter(|state| state.exp_unix >= now.saturating_add(TOKEN_REFRESH_MARGIN_SECS))
            .filter(|state| credentials_match(state))
            .map(|state| state.token.clone());
        if let Some(token) = cached {
            return Ok(token);
        }
        let failure = match creds.as_ref() {
            // One mint attempt only: `bearer()` runs inside each attempt of the
            // request that needs it, and that request's own retry loop already
            // covers a lost connection. Retrying here too would multiply the
            // two bounds against an unreachable host.
            Some(creds) => match self.mint_worker_token_once(creds) {
                Ok(token) => return Ok(token),
                // The captured head fell behind during the run (another
                // device appended a record). Re-minting with the same
                // credentials can never succeed, so sync once and use the
                // token minted at the synced head.
                Err(AttemptError::Answered(error)) if error.is_stale_head_mint_refusal() => {
                    if let Some(token) = self.resync_after_stale_head(creds) {
                        return Ok(token);
                    }
                    AttemptError::Answered(error)
                }
                Err(error) => error,
            },
            // A target that never captured credentials (a bootstrap-era
            // target) has no mint whose failure could be reported. It presents
            // whatever token it holds, or none, and the Worker's typed 401 is
            // then the accurate answer.
            None => {
                return Ok(self
                    .token
                    .lock()
                    .expect("worker token mutex")
                    .as_ref()
                    .filter(|state| state.exp_unix > now)
                    .map(|state| state.token.clone())
                    .unwrap_or_default())
            }
        };
        // A cached token that is inside the refresh margin but not yet expired
        // still authenticates, so it beats failing. It is used only if it was
        // minted with the same control head and generation: a mismatched token
        // is a guaranteed 401.
        self.token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .filter(|state| state.exp_unix > now)
            .filter(|state| credentials_match(state))
            .map(|state| state.token.clone())
            .ok_or(failure)
    }

    /// The device bearer when one can be had, otherwise the account JWT. Only
    /// for routes the edge also admits on the account JWT.
    fn bearer_or_account_jwt(&self) -> String {
        match self.bearer() {
            Ok(token) if !token.is_empty() => token,
            _ => self.jwt.clone(),
        }
    }

    /// Run the installed `StaleHeadResync` once, after the Worker refused to
    /// mint a token for the credentials `refused` because their control head is
    /// no longer its current one, and return the token the sync left cached.
    ///
    /// Returns `None`, so `bearer()` falls back as it did before, when no sync
    /// is installed, when this thread is already running one, or when the sync
    /// fails or leaves no usable token. A request that waited on the lock while
    /// another one synced takes that sync's token rather than syncing again.
    fn resync_after_stale_head(&self, refused: &MintCreds) -> Option<String> {
        if IN_STALE_HEAD_RESYNC.with(std::cell::Cell::get) {
            return None;
        }
        let resync = self
            .stale_head_resync
            .lock()
            .expect("stale head resync mutex")
            .clone()?;
        let _serial = self
            .stale_head_resync_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(token) = self.fresh_token_replacing(refused) {
            return Some(token);
        }
        let outcome = {
            let _scope = StaleHeadResyncScope::enter();
            resync(self)
        };
        if let Err(detail) = outcome {
            eprintln!("engram: worker token re-mint was refused at a stale control head, and the sync that recovers from it failed: {detail}");
            return None;
        }
        self.fresh_token_replacing(refused)
    }

    /// The cached token, when it has at least 90 seconds left and was minted
    /// with the current credentials, and those differ from `refused`.
    fn fresh_token_replacing(&self, refused: &MintCreds) -> Option<String> {
        let creds = self.mint_creds.lock().expect("mint creds mutex").clone()?;
        if creds == *refused {
            return None;
        }
        let now = now_ms() / 1_000;
        self.token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .filter(|state| state.exp_unix >= now.saturating_add(TOKEN_REFRESH_MARGIN_SECS))
            .filter(|state| state.credentials == creds)
            .map(|state| state.token.clone())
    }

    /// Mint with the control head and account generation authenticated by the
    /// sealed `/sync` reply, before either is written to the keystore. The
    /// keystore is updated only after the paged chain read verifies that same
    /// head, so a failed mint or chain fetch leaves durable state intact.
    ///
    /// Takes the head and generation explicitly rather than a modified
    /// keystore because `Keystore` is deliberately not `Clone` — it zeroizes
    /// its secrets on drop, and duplicating them to vary two non-secret fields
    /// would trade a real protection for a convenience.
    pub fn mint_with_synced_head(
        &self,
        keystore: &crate::keystore::Keystore,
        synced_head: [u8; 32],
        synced_generation: u32,
    ) -> Result<String, CloudError> {
        let creds = MintCreds {
            device_seed: keystore.device_seed.into(),
            account_id: keystore.account_id,
            control_head: synced_head,
            account_generation: synced_generation,
            device_pseudonym: keystore.device_pseudonym,
        };
        let token = self.mint_worker_token(&creds)?;
        // Only cache credentials after the possession proof succeeds; bearer
        // refreshes must never sign against an unverified head.
        *self.mint_creds.lock().expect("mint creds mutex") = Some(creds);
        Ok(token)
    }

    /// Return a cached worker token while it has at least
    /// `TOKEN_REFRESH_MARGIN_SECS` left; otherwise mint one with the enrolled
    /// roster device key.
    pub fn ensure_worker_token(
        &self,
        keystore: &crate::keystore::Keystore,
    ) -> Result<String, CloudError> {
        let creds = MintCreds {
            device_seed: keystore.device_seed.into(),
            account_id: keystore.account_id,
            control_head: keystore.control_head,
            // The live generation from the keystore: DeviceAuth is a
            // non-bootstrap op, so the gateway fence demands equality —
            // a hardcoded 0 would fail-closed break minting (and with it
            // unattended publish) after the account's first reseed.
            account_generation: keystore.account_generation,
            device_pseudonym: keystore.device_pseudonym,
        };
        *self.mint_creds.lock().expect("mint creds mutex") = Some(creds.clone());
        let now = now_ms() / 1_000;
        if let Some(cached) = self
            .token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .filter(|state| state.exp_unix >= now.saturating_add(TOKEN_REFRESH_MARGIN_SECS))
            .filter(|state| state.credentials == creds)
            .cloned()
        {
            return Ok(cached.token);
        }
        self.mint_worker_token(&creds)
    }

    /// POST the possession proof (a device-signed DeviceAuth request
    /// built from the captured seed, account id, and control head) to
    /// the bearer-less mint route and cache the returned token. Pure
    /// client-side: no JWT involved.
    fn mint_worker_token(&self, creds: &MintCreds) -> Result<String, CloudError> {
        self.mint_worker_token_attempts(creds, true)
    }

    /// Mint a worker token, retrying a lost connection when `retry` is set.
    fn mint_worker_token_attempts(
        &self,
        creds: &MintCreds,
        retry: bool,
    ) -> Result<String, CloudError> {
        if retry {
            self.mint_worker_token_with(creds, true, |attempt| {
                retrying("worker token mint", attempt)
            })
        } else {
            self.mint_worker_token_once(creds)
                .map_err(AttemptError::into_cloud_error)
        }
    }

    /// One mint, keeping a transport loss distinguishable from a refusal so
    /// the caller decides whether to retry.
    fn mint_worker_token_once(&self, creds: &MintCreds) -> Result<String, AttemptError> {
        let mut transport = None;
        let minted = self.mint_worker_token_with(creds, false, |attempt| {
            attempt().map_err(|error| match error {
                AttemptError::Transport(detail) => {
                    transport = Some(detail.clone());
                    CloudError::Http(detail)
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
    fn mint_worker_token_with(
        &self,
        creds: &MintCreds,
        wait_for_mint: bool,
        send: impl FnOnce(
            &mut dyn FnMut() -> Result<HttpReply, AttemptError>,
        ) -> Result<HttpReply, CloudError>,
    ) -> Result<String, CloudError> {
        let slot = self
            .share_worker_tokens
            .then(|| worker_token_slot(&self.base_url, creds));
        // A single-attempt client's request deadline must not include waiting
        // behind another CloudTarget's longer mint timeout.
        let mut shared = match slot.as_ref() {
            Some(slot) if wait_for_mint => {
                Some(slot.lock().expect("shared worker token slot mutex"))
            }
            Some(slot) => slot.try_lock().ok(),
            None => None,
        };
        let now = now_ms() / 1_000;
        if let Some(state) = shared.as_deref().and_then(Option::as_ref).filter(|state| {
            state.exp_unix >= now.saturating_add(TOKEN_REFRESH_MARGIN_SECS)
                && state.credentials == *creds
        }) {
            *self.token.lock().expect("worker token mutex") = Some(state.clone());
            return Ok(state.token.clone());
        }
        let key = ed25519_dalek::SigningKey::from_bytes(creds.device_seed.bytes());
        let url = format!("{}/a/{}/auth", self.base_url, hex(&creds.account_id));
        // Every attempt signs a fresh request. The Worker records each mint's
        // nonce and refuses it again (auth_routes.rs:prepare_auth), so an
        // identical resend could never succeed; minting changes nothing else,
        // so a new request after a lost reply is harmless.
        let mut attempt = || -> Result<HttpReply, AttemptError> {
            let mut idempotency = [0u8; 16];
            getrandom::getrandom(&mut idempotency)
                .map_err(|error| CloudError::Http(error.to_string()))?;
            let context = OpContext {
                account_id: creds.account_id,
                control_head: creds.control_head,
                account_generation: creds.account_generation,
                expiry_do_ms: now_ms().saturating_add(120_000),
            };
            let body = client_ops::device_auth(
                &key,
                &context,
                "engram-worker",
                900,
                idempotency,
                Self::nonce(),
            )
            .map_err(|error| CloudError::Http(error.to_string()))?;
            let reply = exchange(self.client().post(&url).body(body))?;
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
        *self.token.lock().expect("worker token mutex") = Some(state.clone());
        if let Some(shared) = shared.as_deref_mut() {
            *shared = Some(state);
        }
        Ok(token)
    }

    /// Complete the unauthenticated challenge flow and open the sealed current
    /// control head for this enrolled device. No account JWT or worker token is
    /// sent on either request.
    pub fn sync_state(
        &self,
        keystore: &crate::keystore::Keystore,
    ) -> Result<engram_core::cloud::sync::SyncStateView, CloudError> {
        self.sync_state_for_device(keystore.account_id, keystore.device_seed)
    }

    fn sync_state_for_device(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
    ) -> Result<engram_core::cloud::sync::SyncStateView, CloudError> {
        use engram_core::cloud::sync::{
            open_sync_response, sign_request, SealedSyncResponse, SyncChallenge,
        };
        use x25519_dalek::{PublicKey, StaticSecret};

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let device_public = signing_key.verifying_key().to_bytes();
        let challenge_url = format!("{}/a/{}/sync-challenge", self.base_url, hex(&account_id));
        let sync_url = format!("{}/a/{}/sync", self.base_url, hex(&account_id));
        // The challenge/sync pair is one read, retried as a unit. The Worker
        // consumes a challenge when it answers /sync and refuses it again as
        // `challenge_consumed` (sync_routes.rs:sync), so a lost /sync reply is
        // retried with a fresh challenge and ephemeral key, never resent.
        retrying("sealed sync read", || {
            let challenge_reply = exchange(
                self.client()
                    .get(&challenge_url)
                    .header("x-engram-device-key", hex(&device_public)),
            )?;
            if challenge_reply.status != 200 {
                return Err(CloudError::Rejected(
                    challenge_reply.status,
                    challenge_reply.error_text(),
                )
                .into());
            }
            let challenge: SyncChallenge = serde_json::from_slice(&challenge_reply.body)
                .map_err(|error| CloudError::Http(format!("bad sync challenge: {error}")))?;

            let mut ephemeral_secret = [0u8; 32];
            getrandom::getrandom(&mut ephemeral_secret)
                .map_err(|error| CloudError::Http(error.to_string()))?;
            let ephemeral_public =
                PublicKey::from(&StaticSecret::from(ephemeral_secret)).to_bytes();
            let request = sign_request(&signing_key, challenge, now_ms(), ephemeral_public);
            let reply = exchange(
                self.client()
                    .post(&sync_url)
                    .header("content-type", "application/json")
                    .body(
                        serde_json::to_vec(&request)
                            .map_err(|error| CloudError::Http(error.to_string()))?,
                    ),
            )?;
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            let sealed: SealedSyncResponse = serde_json::from_slice(&reply.body)
                .map_err(|error| CloudError::Http(format!("bad sync response: {error}")))?;
            open_sync_response(&account_id, ephemeral_secret, &sealed)
                .map_err(|error| {
                    CloudError::Http(format!("sync response verification failed: {error:?}"))
                })
                .map_err(AttemptError::from)
        })
    }

    /// Refuse a pre-v2 Worker before the auth mint or any publication
    /// mutation. `/health` is deliberately unauthenticated, so this check does
    /// not need to mutate cloud state merely to learn whether mutation is safe.
    pub fn ensure_cloud_plane_version(&self) -> Result<u64, CloudError> {
        let url = format!("{}/health", self.base_url);
        let reply = retrying("health read", || {
            let reply = exchange(self.client().get(&url))?;
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(reply)
        })?;
        let body: serde_json::Value = serde_json::from_slice(&reply.body)
            .map_err(|_| CloudError::CloudPlaneVersionMismatch { found: None })?;
        let found = body.get("version").and_then(serde_json::Value::as_u64);
        match found {
            Some(version) if version >= MIN_CLOUD_PLANE_VERSION => Ok(version),
            found => Err(CloudError::CloudPlaneVersionMismatch { found }),
        }
    }

    /// Probe at the point of a retention operation, rather than caching a
    /// capability across targets or assuming every v2 Worker has been upgraded.
    /// Callers surface the shared refusal code before any local or cloud write.
    #[allow(dead_code)] // Shared preflight for the not-yet-registered checkpoint, trim and release methods.
    pub fn ensure_session_retention_plane(&self) -> Result<u64, CloudError> {
        let version = self.ensure_cloud_plane_version()?;
        engram_core::session_plane::require_session_retention_plane(version)
            .map_err(|code| CloudError::Rejected(409, code.to_owned()))?;
        Ok(version)
    }

    pub fn discard_worker_token(&self) {
        let discarded = self.token.lock().expect("worker token mutex").take();
        if let Some(discarded) = discarded.filter(|_| self.share_worker_tokens) {
            let slot = worker_token_slot(&self.base_url, &discarded.credentials);
            let mut shared = slot.lock().expect("shared worker token slot mutex");
            // A different CloudTarget may already have replaced the refused token.
            if shared
                .as_ref()
                .is_some_and(|state| state.token == discarded.token)
            {
                *shared = None;
            }
        }
    }

    /// Structural stale-credential detection for cached worker tokens.
    /// 401 covers expiry/rejection; the text probes cover the gateway's
    /// typed refusals whose HTTP status is not 401: stale generation and
    /// stale control head surface as 403 "request verification failed",
    /// and reseed freezes as 409 preconditions. All of them mean the
    /// captured mint credentials or the cached token no longer match the
    /// account's state, so the token must be dropped and re-minted from
    /// fresh keystore state rather than retried.
    pub(crate) fn maybe_discard_stale_token(&self, status: u16, text: &str) {
        let text = text.to_ascii_lowercase();
        if status == 401
            || text.contains("generation mismatch")
            || text.contains("request verification failed")
            || text.contains("stale")
            || text.contains("reseed")
        {
            self.discard_worker_token();
        }
    }
}

const RESTORE_PIN_TTL_MS: u64 = 60 * 60 * 1000;
/// Each attempt of the release a dropped pin sends (see
/// `restore_pin_release_on_drop`).
const PIN_RELEASE_ON_DROP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const RESTORE_PIN_RENEW_AFTER_MS: u64 = RESTORE_PIN_TTL_MS * 2 / 3;

fn restore_pin_renew_due(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    last.is_none_or(|previous| {
        now.saturating_duration_since(previous)
            >= std::time::Duration::from_millis(RESTORE_PIN_RENEW_AFTER_MS)
    })
}

/// RAII guard for a cloud restore's explicit object closure. A failed
/// renewal is terminal: callers must stop before reading unpinned data.
#[derive(Clone)]
pub struct CloudRestorePin {
    account_id: [u8; 16],
    device: [u8; 16],
    rank: u64,
    pin_id: [u8; 16],
    /// Monotonic renewal bookkeeping; wall-clock rollback must not delay
    /// renewal of an active restore pin.
    last_renewed: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    released: std::sync::Arc<RestorePinRelease>,
}

struct RestorePinRelease {
    target: Option<CloudTarget>,
    account_id: [u8; 16],
    pin_id: [u8; 16],
    finished: std::sync::atomic::AtomicBool,
}

/// An owned WireRef (client_ops::WireRef borrows nothing but keeping
/// the module's call sites free of lifetime plumbing is worth the
/// sixteen-byte copy).
#[derive(Clone)]
pub struct WireRefOwned {
    pub object_id: [u8; 16],
}

/// The 2026-09-20 bound on head pagination: a 21,126-object publication was
/// still paging 54 minutes after reserve. No completed commit timing was
/// available, so one hour is charged to the minimum 168 commit requests.
const MEASURED_PUBLISH_CEILING_MS: u64 = 60 * 60 * 1_000;

/// Preserve the old twelve-hour minimum for small publications, but never
/// hold abandoned publication bytes against quota longer than two days.
const PUBLICATION_RESERVATION_MIN_TTL_MS: u64 = 12 * 60 * 60 * 1_000;
const PUBLICATION_RESERVATION_MAX_TTL_MS: u64 = 48 * 60 * 60 * 1_000;
const V3_PUBLISH_CLAIM_CAP: usize = 4_096;
/// Double the whole-publication work estimate to allow for variable upload
/// throughput without making the resume admission estimate optimistic.
const PUBLICATION_RESERVATION_SAFETY_FACTOR: u64 = 2;

/// Head-commit requests of the 21,126-object publication that was still paging
/// 54 minutes after reserve. The head commit pages the WHOLE declaration
/// (entries + closure + support edges, see `PublicationDeclaration::len`), and
/// validation requires at least one support edge per closure object, so that
/// declaration held at least 2 x 21,126 = 42,252 records: ceil(42,252 / 256) =
/// 166 HeadCasPage requests, plus HeadCasBegin and HeadCasCommit = 168.
///
/// This is a conservative BOUND, not a measurement of head paging: no v2
/// publication has committed in production yet, so no per-page cost has been
/// observed. It charges the whole ceiling to those 168 requests. If that hour
/// also covered claims or uploads, the real per-request cost is lower and this
/// overestimates the commit, which errs toward refusing a replay. The lower
/// bound on the request count (entries ignored, one edge per object) likewise
/// raises the per-request figure. The estimate can be reduced after v3 commit
/// paging is measured; until then it deliberately overbudgets.
const MEASURED_PAGE_REQUESTS_IN_CEILING: u64 = 168;

/// In production on 2026-09-25, a publication's 256-object claim batches
/// averaged about 220 seconds each, including PUT readbacks.
const UPLOAD_BATCH_REPLAY_COST_MS: u64 = 220_000;

/// Time one head-commit request may take (HeadCasBegin, each HeadCasPage of up
/// to 256 declaration records, HeadCasCommit). These carry no object bytes, so
/// they are costed at the page-request rate, not the upload rate.
/// On 2026-09-20 the only bound was one hour / 168 requests, rounded up
/// to 21,429 ms per request; replace it when commit timing is measured.
const COMMIT_REQUEST_REPLAY_COST_MS: u64 =
    MEASURED_PUBLISH_CEILING_MS.div_ceil(MEASURED_PAGE_REQUESTS_IN_CEILING);

/// Fixed slack on top of the per-unit estimate before a stored reservation is
/// replayed.
///
/// It has to cover the parts of a publish that do not scale with its size: the
/// edge refuses an object PUT whose claim receipt has less than
/// `EDGE_UPLOAD_ADMISSION_MARGIN_MS` (3 min) left, so the last upload must end
/// that far before expiry; HeadCasCommit and the /state readback after it are
/// each bounded by `CLOUD_REQUEST_TIMEOUT_MS` (2 min). That sums to 7 minutes.
/// Ten admission margins (30 min) leaves more than four times that again for
/// client/Worker clock skew, per-object retry backoff and scheduler delay
/// before the replay actually starts.
const PUBLICATION_REPLAY_FLOOR_MS: u64 = 10 * EDGE_UPLOAD_ADMISSION_MARGIN_MS;

/// How much reservation time a resumed publish still needs: every claim batch
/// not yet marked uploaded costs a full upload batch, and the head commit costs
/// one request each for HeadCasBegin, every declaration page and
/// HeadCasCommit. Resume does not persist the head-pagination cursor, so the
/// commit is always costed in full. A fully uploaded publication therefore
/// needs only the commit allowance plus the floor.
const fn publication_replay_required_ms(unuploaded_batches: u64, head_pages: u64) -> u64 {
    let upload_ms = unuploaded_batches.saturating_mul(UPLOAD_BATCH_REPLAY_COST_MS);
    let commit_ms = head_pages
        .saturating_add(2)
        .saturating_mul(COMMIT_REQUEST_REPLAY_COST_MS);
    upload_ms
        .saturating_add(commit_ms)
        .saturating_add(PUBLICATION_REPLAY_FLOOR_MS)
}

/// Budget the whole publication with the same pricing used to admit resume.
/// Refuse impossible estimates before writing a reservation or claiming bytes.
fn publication_reservation_lifetime_ms(batches: u64, pages: u64) -> Result<u64, CloudError> {
    let estimate_ms = publication_replay_required_ms(batches, pages);
    let lifetime_ms = estimate_ms
        .saturating_mul(PUBLICATION_RESERVATION_SAFETY_FACTOR)
        .max(PUBLICATION_RESERVATION_MIN_TTL_MS);
    if lifetime_ms > PUBLICATION_RESERVATION_MAX_TTL_MS {
        return Err(CloudError::PublishRefusal(PublishRefusal {
            kind: PublishRefusalKind::Terminal,
            status: 400,
            code: "reservation_lifetime_exceeds_ceiling".into(),
            detail: format!(
                "publication requires {estimate_ms}ms for {batches} upload batches and {pages} commit pages; lifetime {lifetime_ms}ms exceeds {}ms ceiling",
                PUBLICATION_RESERVATION_MAX_TTL_MS
            ),
            candidate_object_ids: Vec::new(),
        }));
    }
    Ok(lifetime_ms)
}

pub fn purge_cleanup_message(cleanup_until_ms: Option<u64>) -> String {
    // Round up so the displayed minute never precedes the checkpoint deadline.
    if let Some(deadline) = cleanup_until_ms
        .and_then(|value| value.checked_add(59_999))
        .map(|value| value / 60_000 * 60_000)
        .and_then(|value| i64::try_from(value).ok())
        .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
    {
        return format!(
            "Cloud cleanup from the purge can finish after {}; try re-enabling backup after that. Final cleanup can start then, and a retry soon after usually works.",
            deadline.format("%H:%M UTC on %-d %b")
        );
    }
    // Older Workers omit the checkpoint's deadline. Use the 48-hour ceiling
    // PUBLICATION_RESERVATION_MAX_TTL_MS, not the usual 12-hour minimum, plus
    // MAX_EDGE_UPLOAD_MS. Round to hours for the explicitly approximate wording.
    let bound_ms =
        PUBLICATION_RESERVATION_MAX_TTL_MS + engram_core::cloud::v3::decide::MAX_EDGE_UPLOAD_MS;
    let hours = (bound_ms + 30 * 60_000) / (60 * 60_000);
    format!(
        "Cloud cleanup from the purge finishes within about {hours} hours; re-enabling backup works after that."
    )
}

const _: () = assert!(
    COMMIT_REQUEST_REPLAY_COST_MS * MEASURED_PAGE_REQUESTS_IN_CEILING
        >= MEASURED_PUBLISH_CEILING_MS,
    "the commit estimate must cover the bound it was derived from"
);
const _: () = assert!(
    PUBLICATION_REPLAY_FLOOR_MS >= EDGE_UPLOAD_ADMISSION_MARGIN_MS + 2 * CLOUD_REQUEST_TIMEOUT_MS,
    "the floor must outlast the edge's upload admission margin plus the commit \
     and readback requests, or a replay that meets its estimate still lapses"
);

/// Publication progress at the loop's durable transition points. Each event
/// is fired AFTER the corresponding durable fact exists (reservation row
/// written and answered, claim batch row persisted, per-batch upload marker
/// recorded), so a reader that cross-checks the store never finds the report
/// ahead of reality. `generation` is the publishing generation's device
/// sequence (the caller passes it as `rank`), letting a sink ignore events
/// that arrive after a newer publication has taken over the snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishProgress {
    /// The reservation this publish runs under is live: freshly minted, or
    /// replayed from the durable row after a restart, or the fresh one after
    /// a rotation. The batch counters restart at zero here; the batch loop
    /// re-emits every already-durable batch as it walks past it, so a resumed
    /// publish rebuilds its prefix counts instead of inheriting a stale run's.
    Reserved {
        generation: u64,
        expires_at_ms: u64,
        total_batches: u64,
    },
    /// Claim batches 0..claimed are durably claimed (rows in SQLite). Fired
    /// per batch whether this run claimed it or found it from an earlier run.
    Claimed { generation: u64, claimed: u64 },
    /// Claim batches 0..uploaded are confirmed uploaded (the durable
    /// `uploaded_at` marker). Fired only after the marker exists, or when the
    /// walk passes a batch an earlier run already marked.
    Uploaded { generation: u64, uploaded: u64 },
}

pub struct PublishArgs<'a> {
    pub account_id: [u8; 16],
    pub journal_cursor: (u64, [u8; 16]),
    pub commit_hash: [u8; 32],
    pub control_head: [u8; 32],
    pub device_seed: [u8; 32],
    pub device_pseudonym: [u8; 16],
    pub pub_id: [u8; 16],
    pub rank: u64,
    pub declaration: client_ops::PublicationDeclaration,
    /// Closure objects capture resolved to already published objects through
    /// the dedup map (the staging journal's pin set). They are not staged
    /// locally and cost the reservation nothing. Every other claim, the
    /// manifest included, is sealed in the staging directory and uploaded.
    pub reused_object_ids: Vec<[u8; 16]>,
    pub store: &'a engram_store::EngramStore,
    pub staging_dir: std::path::PathBuf,
    pub expected_head: Option<WireRefOwned>,
    pub new_head: WireRefOwned,
    /// Test-only clock arm: expire the initial reservation before its first claim.
    pub test_expire_after_reserve: bool,
    /// Test-only flag that treats the stored reservation as lapsed after a simulated restart.
    pub test_lapse_stored_reservation: bool,
    /// Test-only crash seam after one Upload-classified object is durably PUT.
    pub test_stop_after_first_upload: bool,
    /// Optional sink for durable publish progress. The module wires this to
    /// its in-memory health snapshot; the publish loop is the only caller,
    /// so the health probe path itself never touches the store or the wire.
    pub progress: Option<&'a dyn Fn(PublishProgress)>,
}

/// Blocking publish entry point for the module's blocking-pool arms.
pub fn publish_blocking(
    target: &CloudTarget,
    args: PublishArgs<'_>,
) -> Result<(serde_json::Value, (u64, [u8; 16])), CloudError> {
    let device_key = ed25519_dalek::SigningKey::from_bytes(&args.device_seed);
    target.publish(&device_key, &args)
}

impl CloudTarget {
    /// PUT the recovery wrapper at its locator. Repeating the same bytes is
    /// idempotent, while conflicting bytes at that locator are refused. This
    /// bootstrap route uses the account JWT explicitly; `bearer()` never falls
    /// back to that credential for normal device operations.
    pub fn put_wrapper(&self, locator: &[u8; 32], wire: &[u8]) -> Result<(), CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        // Identical bytes at a bound locator are answered "exists"
        // (wrapper_routes.rs:put_wrapper), so a lost reply is resent as is.
        retry_on_upload(
            "wrapper PUT",
            |_| Ok(()),
            || {
                let mut req = self
                    .client()
                    .put(&url)
                    .bearer_auth(&self.jwt)
                    .body(wire.to_vec());
                if let Some(att) = &self.attestation {
                    req = req.header("x-engram-enable-attestation", att);
                }
                let reply = exchange(req)?;
                if reply.status != 200 {
                    return Err(AttemptError::UploadReply(CloudError::Rejected(
                        reply.status,
                        reply.error_text(),
                    )));
                }
                Ok(())
            },
        )
        .map(|_| ())
    }

    /// GET the recovery wrapper (total-loss path: JWT is the only
    /// credential that exists; the code does the real work locally).
    pub fn get_wrapper(&self, locator: &[u8; 32]) -> Result<Option<Vec<u8>>, CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        retrying("wrapper read", || {
            let reply = exchange(self.client().get(&url).bearer_auth(&self.jwt))?;
            match reply.status {
                200 => Ok(Some(reply.body)),
                404 => Ok(None),
                status => Err(CloudError::Rejected(status, reply.error_text()).into()),
            }
        })
    }

    /// GET the account state view (heads, control head, quota).
    /// The account generation reported by the v2 `/state` family. Missing or
    /// out-of-range data is a protocol error rather than a fabricated zero.
    pub fn current_generation(&self, account_id: &[u8; 16]) -> Result<u32, CloudError> {
        let state = self.get_state(account_id)?;
        state
            .get("account_generation")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(|| {
                CloudError::Http("state response has no valid account_generation".into())
            })
    }

    pub fn get_state(&self, account_id: &[u8; 16]) -> Result<serde_json::Value, CloudError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("/state requires minted device credentials".into()))?;
        self.state_for_device(account_id, &pseudonym, "state read")
    }

    /// The `/state` read as `pseudonym` sees it: the one implementation behind
    /// `get_state` and the publish head readback, so both drop a stale cached
    /// token the same way.
    fn state_for_device(
        &self,
        account_id: &[u8; 16],
        pseudonym: &[u8; 16],
        what: &str,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/state", self.base_url, hex(account_id));
        let reply = retrying(what, || {
            // `/state` is one of the reads the edge admits on an ACCOUNT JWT, and
            // it is the only such read: a device that cannot mint (not yet
            // enrolled, or enrolled in a roster the cloud no longer holds) has
            // nothing else to present. `bearer()` fails closed for device-token
            // routes; here the JWT is a legitimate second arm.
            let bearer = self.bearer_or_account_jwt();
            let reply = exchange(
                self.client()
                    .get(&url)
                    .bearer_auth(bearer)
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
        crate::session::device_lease::observe_account(self, *account_id, *pseudonym, &state);
        Ok(state)
    }

    fn nonce() -> [u8; 24] {
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        nonce
    }

    /// Sign a lifecycle act with the device key at the account's current
    /// chain tip and send it to the lifecycle route under the account JWT.
    ///
    /// The Worker refuses destructive lifecycle operations on the account JWT
    /// alone: each must arrive as a control record signed by a roster device,
    /// whose parent is the current head. The tip is read from the Worker's own
    /// chain (verified from genesis here) rather than the local head, because
    /// another device may have moved it since this one last synced; a record
    /// signed on any other parent is refused, never applied.
    fn post_lifecycle_act(
        &self,
        account_id: &[u8; 16],
        signer: &ed25519_dalek::SigningKey,
        act: engram_core::control::LifecycleAct,
    ) -> Result<serde_json::Value, CloudError> {
        // The whole chain on purpose: the tip is trusted only after a
        // verification from genesis, and the roster fold cannot resume from a
        // saved state. A lifecycle act is a rare, human-started operation.
        let records = self
            .get_chain_with_account_jwt(account_id, 0)?
            .iter()
            .map(|wire| {
                engram_core::control::record_from_bytes(wire)
                    .ok_or_else(|| CloudError::Http("malformed control record in chain".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let roster = engram_core::control::verify_chain(&records)
            .map_err(|error| CloudError::Http(format!("control chain invalid: {error:?}")))?;
        if roster.account_id != *account_id {
            return Err(CloudError::Http(
                "control chain belongs to another account".into(),
            ));
        }
        let record = engram_core::control::sign_record(
            roster.head,
            roster.head_seq + 1,
            signer,
            engram_core::control::RecordBody::Lifecycle(act),
        );
        let record_wire = engram_core::control::record_to_bytes(&record);
        let body = serde_json::to_vec(&serde_json::json!({
            "operation": "signed_act",
            "record": record_wire,
        }))
        .map_err(|error| CloudError::Http(error.to_string()))?;
        // Fenced: the record names the current head as its parent, so a resend
        // after it landed is refused as `control_head_mismatch`
        // (lifecycle_routes.rs:signed_act_effects). The chain at the record's
        // sequence says whether it landed.
        let reply = fenced_write(
            "lifecycle act",
            || self.post_family_with_account_jwt_once(account_id, "lifecycle", body.clone(), None),
            || {
                control_record_landing(
                    self.get_chain_with_account_jwt(account_id, record.seq),
                    &record_wire,
                )
            },
        )?;
        Ok(match reply {
            Fenced::Answered(reply) => reply,
            Fenced::LandedUnanswered => serde_json::json!({ "applied": true }),
        })
    }

    pub fn retention_set(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        keep_generations: u64,
        keep_days: Option<u32>,
    ) -> Result<serde_json::Value, CloudError> {
        if keep_generations == 0 || keep_days == Some(0) {
            return Err(CloudError::Http(
                "retention policy requires keepGenerations >= 1 and keepDays >= 1 when present"
                    .into(),
            ));
        }
        let mutation = self.post_lifecycle_act(
            &account_id,
            &ed25519_dalek::SigningKey::from_bytes(&device_seed),
            engram_core::control::LifecycleAct::RetentionPolicySet {
                keep_generations,
                keep_days,
            },
        );
        settle_by_readback(
            "retention policy",
            "/state",
            mutation,
            self.get_state(&account_id),
            |state| {
                state
                    .get("retention_keep_generations")
                    .and_then(serde_json::Value::as_u64)
                    == Some(keep_generations)
                    && state
                        .get("retention_keep_days")
                        .and_then(serde_json::Value::as_u64)
                        == keep_days.map(u64::from)
                    && (keep_days.is_some()
                        || state
                            .get("retention_keep_days")
                            .is_none_or(serde_json::Value::is_null))
            },
        )
    }

    /// Read every bounded `/chain` page, following only the opaque cursor the
    /// worker returns. Each record remains length-prefixed and is re-verified by
    /// the caller before any control root is persisted.
    pub fn get_chain(
        &self,
        account_id: &[u8; 16],
        from_seq: u64,
    ) -> Result<Vec<Vec<u8>>, CloudError> {
        self.get_chain_as(account_id, from_seq, || self.bearer())
    }

    /// `get_chain` presenting the account JWT instead of a worker token.
    ///
    /// Total-loss recovery reads the chain from a machine that is not on the
    /// roster, so it has no device key to mint a worker token with. The Worker
    /// admits the account JWT on this read-only route for that reason.
    pub fn get_chain_with_account_jwt(
        &self,
        account_id: &[u8; 16],
        from_seq: u64,
    ) -> Result<Vec<Vec<u8>>, CloudError> {
        self.get_chain_as(account_id, from_seq, || Ok(self.jwt.clone()))
    }

    fn get_chain_as(
        &self,
        account_id: &[u8; 16],
        from_seq: u64,
        bearer: impl Fn() -> Result<String, AttemptError>,
    ) -> Result<Vec<Vec<u8>>, CloudError> {
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::HashSet::new();
        let mut records = Vec::new();
        loop {
            let mut url =
                reqwest::Url::parse(&format!("{}/a/{}/chain", self.base_url, hex(account_id)))
                    .map_err(|error| CloudError::Http(format!("invalid chain URL: {error}")))?;
            url.query_pairs_mut()
                .append_pair("from", &from_seq.to_string());
            if let Some(value) = &cursor {
                url.query_pairs_mut().append_pair("cursor", value);
            }
            let response = retrying("control chain read", || {
                let reply = exchange(self.client().get(url.clone()).bearer_auth(bearer()?))?;
                if reply.status != 200 {
                    return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
                }
                Ok(reply)
            })?;
            let next = response
                .headers
                .get("x-engram-next-cursor")
                .map(|value| {
                    value
                        .to_str()
                        .map(str::to_owned)
                        .map_err(|_| CloudError::Http("invalid chain cursor header".into()))
                })
                .transpose()?;
            if let Some(value) = &next {
                if !seen_cursors.insert(value.clone()) {
                    return Err(CloudError::Http(
                        "chain cursor did not advance (cycle)".into(),
                    ));
                }
            }
            let body = response.body;
            let mut at = 0usize;
            while at + 4 <= body.len() {
                let len = u32::from_le_bytes(
                    body[at..at + 4]
                        .try_into()
                        .map_err(|_| CloudError::Http("malformed chain length".into()))?,
                ) as usize;
                at += 4;
                let end = at
                    .checked_add(len)
                    .filter(|end| *end <= body.len())
                    .ok_or_else(|| CloudError::Http("truncated chain response".into()))?;
                records.push(body[at..end].to_vec());
                at = end;
            }
            if at != body.len() {
                return Err(CloudError::Http("trailing bytes in chain response".into()));
            }
            match next {
                Some(next) => cursor = Some(next),
                None => return Ok(records),
            }
        }
    }

    pub fn get_roster(&self, account_id: &[u8; 16]) -> Result<serde_json::Value, CloudError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("/roster requires minted credentials".into()))?;
        let url = format!("{}/a/{}/roster", self.base_url, hex(account_id));
        let reply = retrying("roster read", || {
            let reply = exchange(
                self.client()
                    .get(&url)
                    .bearer_auth(self.bearer()?)
                    .header("x-engram-device-pseudonym", hex(&pseudonym)),
            )?;
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(reply)
        })?;
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad roster response: {error}")))
    }

    pub fn get_generations(
        &self,
        account_id: &[u8; 16],
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("/generations requires minted credentials".into()))?;
        let mut cursor: Option<String> = None;
        // Every cursor this listing has followed. A server that hands back
        // any earlier cursor, not just the one it was given, would otherwise
        // loop the listing forever (A, B, A, B, ...).
        let mut seen_cursors = std::collections::HashSet::new();
        let mut rows = Vec::new();
        loop {
            let url = format!("{}/a/{}/generations", self.base_url, hex(account_id));
            let reply = retrying("generations read", || {
                let mut request = self.client().get(&url);
                if let Some(after) = cursor.as_deref() {
                    request = request.query(&[("after", after)]);
                }
                let reply = exchange(
                    request
                        .bearer_auth(self.bearer()?)
                        .header("x-engram-device-pseudonym", hex(&pseudonym)),
                )?;
                if reply.status != 200 {
                    return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
                }
                Ok(reply)
            })?;
            let page: serde_json::Value = serde_json::from_slice(&reply.body)
                .map_err(|error| CloudError::Http(format!("bad generations page: {error}")))?;
            let mut page_rows = page
                .get("rows")
                .and_then(serde_json::Value::as_array)
                .cloned()
                .ok_or_else(|| CloudError::Http("generations page omitted rows".into()))?;
            let next = match page.get("next") {
                Some(serde_json::Value::String(next)) => Some(next.clone()),
                Some(serde_json::Value::Null) => None,
                _ => {
                    return Err(CloudError::Http(
                        "generations page omitted its opaque next cursor".into(),
                    ))
                }
            };
            rows.append(&mut page_rows);
            match next {
                Some(next) if !seen_cursors.insert(next.clone()) => {
                    return Err(CloudError::Http(
                        "generations cursor did not advance (cycle)".into(),
                    ));
                }
                Some(next) => cursor = Some(next),
                None => return Ok(rows),
            }
        }
    }

    pub fn purge_request(
        &self,
        account_id: [u8; 16],
        signer: &ed25519_dalek::SigningKey,
    ) -> Result<serde_json::Value, CloudError> {
        let mutation = self.post_lifecycle_act(
            &account_id,
            signer,
            engram_core::control::LifecycleAct::PurgeRequest,
        );
        settle_by_readback(
            "purge request",
            "/state",
            mutation,
            self.get_state(&account_id),
            |state| state.get("purging").and_then(serde_json::Value::as_bool) == Some(true),
        )
    }

    /// Append the signed `BackupWipe` act. The Worker sets its wipe flag in
    /// the same transaction, then refuses every other account route,
    /// `/state` included, until its paged alarm finishes. The caller therefore
    /// observes progress and completion by polling `/state`.
    pub fn backup_wipe_request(
        &self,
        account_id: [u8; 16],
        signer: &ed25519_dalek::SigningKey,
    ) -> Result<serde_json::Value, CloudError> {
        self.post_lifecycle_act(
            &account_id,
            signer,
            engram_core::control::LifecycleAct::BackupWipe,
        )
    }

    pub fn quota_adjust(
        &self,
        account_id: [u8; 16],
        signer: &ed25519_dalek::SigningKey,
        new_quota_bytes: u64,
    ) -> Result<serde_json::Value, CloudError> {
        // Raising the quota is a plain account-JWT request. Lowering it can
        // stop every publish, so the Worker takes it only as a device-signed
        // `QuotaLower` record.
        let current = self
            .get_state(&account_id)?
            .get("quota_bytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| CloudError::Http("state response has no quota_bytes".into()))?;
        let mutation = if new_quota_bytes < current {
            self.post_lifecycle_act(
                &account_id,
                signer,
                engram_core::control::LifecycleAct::QuotaLower {
                    quota_bytes: new_quota_bytes,
                },
            )
        } else {
            let body = serde_json::to_vec(&serde_json::json!({
                "operation": "quota_set",
                "quota_bytes": new_quota_bytes,
            }))
            .map_err(|error| CloudError::Http(error.to_string()))?;
            // A replayed raise to the same value is admitted and applied again
            // (lifecycle_routes.rs:lifecycle_effects refuses only a lower
            // quota), so a lost reply is resent as is.
            retrying("quota raise", || {
                self.post_family_with_account_jwt_once(&account_id, "lifecycle", body.clone(), None)
            })
        };
        settle_by_readback(
            "quota mutation",
            "/state",
            mutation,
            self.get_state(&account_id),
            |state| {
                state.get("quota_bytes").and_then(serde_json::Value::as_u64)
                    == Some(new_quota_bytes)
            },
        )
    }

    /// Start or resume one bounded page of the Worker-side deletion job.
    /// `complete: true` acknowledges the account wipe, not the later sweep for
    /// late uploads: the Worker's durable alarm owns that receipt-window cleanup.
    ///
    /// Sends `bearer()` rather than the account JWT directly. The sweep needs
    /// hundreds of invocations on a large account, far outliving a 900s account
    /// JWT, so it must be able to present a self-minted device token; the edge
    /// admits worker tokens here because the route carries no authority of its
    /// own. `bearer()` still falls back to the JWT when no token is available.
    pub fn purge_execute(&self, account_id: [u8; 16]) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/purge", self.base_url, hex(&account_id));
        // Each call deletes the next slice of an account already marked
        // purging and reports progress (purge_routes.rs:dispatch); a resend
        // after a lost reply just continues the drain.
        let reply = retrying("purge slice", || {
            let reply = exchange(
                self.client()
                    .delete(&url)
                    .bearer_auth(self.bearer_or_account_jwt()),
            )?;
            if reply.status != 200 && reply.status != 202 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(reply)
        })?;
        serde_json::from_slice(&reply.body)
            .map_err(|e| CloudError::Http(format!("bad purge response: {e}")))
    }

    /// Poll the deletion job. Uses `bearer()` for the same reason as
    /// `purge_execute`: polling spans the whole sweep, which outlives a JWT.
    pub fn purge_status(&self, account_id: [u8; 16]) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/purge/status", self.base_url, hex(&account_id));
        let reply = retrying("purge status read", || {
            let reply = exchange(
                self.client()
                    .get(&url)
                    .bearer_auth(self.bearer_or_account_jwt()),
            )?;
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(reply)
        })?;
        serde_json::from_slice(&reply.body)
            .map_err(|e| CloudError::Http(format!("bad purge status response: {e}")))
    }

    /// Append a RECOVERY_RESET through the Worker's recovery route under the
    /// account JWT.
    ///
    /// The recovering machine is not on the roster, so the roster CAS (which
    /// only admits roster devices) is closed to it. The Worker verifies the
    /// record is signed by the account's current recovery authority and
    /// extends the current head. The caller confirms the outcome by reading
    /// the chain back, since a lost reply leaves the append uncertain.
    pub fn recovery_reset_append(
        &self,
        account_id: &[u8; 16],
        record_wire: &[u8],
    ) -> Result<serde_json::Value, CloudError> {
        let record = engram_core::control::record_from_bytes(record_wire)
            .ok_or_else(|| CloudError::Http("recovery record is malformed".into()))?;
        let body = serde_json::to_vec(&serde_json::json!({ "record": record_wire }))
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let url = format!("{}/a/{}/recovery", self.base_url, hex(account_id));
        // Fenced: a resend after the reset landed is refused as
        // `control_head_mismatch` (recovery_routes.rs:recovery_effects). The
        // chain at the record's sequence says whether it landed.
        let reply = fenced_write(
            "recovery reset append",
            || {
                let reply = exchange(
                    self.client()
                        .post(&url)
                        .bearer_auth(&self.jwt)
                        .header("content-type", "application/json")
                        .body(body.clone()),
                )?;
                if reply.status != 200 {
                    return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
                }
                serde_json::from_slice(&reply.body)
                    .map_err(|error| CloudError::Http(format!("bad json: {error}")).into())
            },
            || {
                control_record_landing(
                    self.get_chain_with_account_jwt(account_id, record.seq),
                    record_wire,
                )
            },
        )?;
        Ok(match reply {
            Fenced::Answered(reply) => reply,
            Fenced::LandedUnanswered => serde_json::json!({ "applied": true }),
        })
    }

    /// `_device_key` and `_control_head` are not used: the record arrives
    /// signed and names its own parent. They remain only because the four
    /// call sites in main.rs still pass them.
    pub fn control_append(
        &self,
        account_id: [u8; 16],
        _device_key: &ed25519_dalek::SigningKey,
        _control_head: [u8; 32],
        record_wire: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let record = engram_core::control::record_from_bytes(&record_wire)
            .ok_or_else(|| CloudError::Http("control record is malformed".into()))?;
        let expected_head = record.parent;
        // The control head is the record's chain hash: the domain-separated
        // digest of its canonical bytes, signature excluded. The Worker's roster
        // CAS recomputes exactly this and refuses any other value, and the next
        // record names it as its parent.
        let new_head = engram_core::control::record_hash(&record);
        // The whole chain on purpose, as in `post_lifecycle_act`: the device
        // projection below needs the roster folded from genesis, and roster
        // changes are rare, human-started operations.
        let mut chain = self
            .get_chain(&account_id, 0)?
            .into_iter()
            .map(|wire| {
                engram_core::control::record_from_bytes(&wire)
                    .ok_or_else(|| CloudError::Http("cloud chain record is malformed".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if chain.last().map(engram_core::control::record_hash) != Some(expected_head)
            || record.seq != chain.len() as u64
        {
            return Err(CloudError::Http(
                "control append does not extend the current cloud chain".into(),
            ));
        }
        chain.push(record.clone());
        let projection = engram_core::control::verify_chain(&chain)
            .map_err(|error| CloudError::Http(format!("projecting control roster: {error:?}")))?;
        let mut devices: Vec<[u8; 16]> = projection.devices.values().copied().collect();
        devices.sort_unstable();
        devices.dedup();
        let body = serde_json::to_vec(&serde_json::json!({
            "operation": "control_head_cas",
            "expected_head": expected_head,
            "new_head": new_head,
            "seq": record.seq,
            "record": record_wire,
            "devices": devices,
        }))
        .map_err(|error| CloudError::Http(error.to_string()))?;
        // Fenced: the CAS expects the current head, so a resend after it
        // landed is refused as `control_head_mismatch`
        // (roster_routes.rs:roster_effects). The chain at the record's
        // sequence says whether it landed.
        let record_bytes = engram_core::control::record_to_bytes(&record);
        let mutation = fenced_write(
            "control append",
            || self.post_family_once(&account_id, "roster", body.clone()),
            || control_record_landing(self.get_chain(&account_id, record.seq), &record_bytes),
        );
        settle_by_readback(
            "control append",
            "/chain",
            mutation,
            self.get_chain(&account_id, record.seq),
            |wires| wires.first() == Some(&record_bytes),
        )
    }

    /// Send one restore pin operation. After a transport loss the identical
    /// request is resent (`retrying`); what that resend's refusal means depends
    /// on the operation, so `landed_code` names the one refusal code that, on a
    /// resend only, proves the lost attempt already applied.
    fn restore_pin_op(
        &self,
        what: &str,
        account_id: [u8; 16],
        request: &serde_json::Value,
        landed_code: Option<(u16, &str)>,
    ) -> Result<(), CloudError> {
        let mut resent = false;
        let result = retrying(what, || {
            let attempt = self.restore_pin_once(account_id, request);
            if matches!(attempt, Err(AttemptError::Transport(_))) {
                resent = true;
            }
            attempt
        });
        match (result, landed_code) {
            (Err(CloudError::Rejected(status, body)), Some((landed_status, code)))
                if resent
                    && status == landed_status
                    && typed_refusal_code(&body).as_deref() == Some(code) =>
            {
                eprintln!("engram: {what} lost its reply; the resend's `{code}` shows it landed");
                Ok(())
            }
            (result, _) => result,
        }
    }

    fn restore_pin_once(
        &self,
        account_id: [u8; 16],
        request: &serde_json::Value,
    ) -> Result<(), AttemptError> {
        self.restore_pin_once_with_timeout(
            account_id,
            request,
            std::time::Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS),
        )
    }

    fn restore_pin_once_with_timeout(
        &self,
        account_id: [u8; 16],
        request: &serde_json::Value,
        timeout: std::time::Duration,
    ) -> Result<(), AttemptError> {
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| {
                CloudError::Http("/restore requires minted device credentials".into())
            })?;
        let wire =
            serde_json::to_vec(request).map_err(|error| CloudError::Http(error.to_string()))?;
        let reply = exchange(
            self.client()
                .post(format!("{}/a/{}/restore", self.base_url, hex(&account_id)))
                .timeout(timeout)
                .bearer_auth(self.bearer()?)
                .header("content-type", "application/json")
                .header("x-engram-device-pseudonym", hex(&pseudonym))
                .body(wire),
        )?;
        if reply.status != 200 {
            return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
        }
        Ok(())
    }

    pub fn restore_pin_set(
        &self,
        account_id: [u8; 16],
        pin_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        expires_at: u64,
    ) -> Result<(), CloudError> {
        // Idempotent: the same pin_id bound to the same generation is written
        // again (restore_routes.rs:restore_effects, `Set`).
        self.restore_pin_op(
            "restore pin set",
            account_id,
            &serde_json::json!({
                "operation": "pin_set",
                "pin_id": pin_id,
                "device": device,
                "rank": rank,
                "expires_at": expires_at,
            }),
            None,
        )
    }

    pub fn restore_pin_renew(
        &self,
        account_id: [u8; 16],
        pin_id: [u8; 16],
        expires_at: u64,
    ) -> Result<(), CloudError> {
        // Fenced: a renewal must advance the expiry, so the resend of one that
        // landed is refused as `pin_expiry_not_advanced`
        // (restore_routes.rs:restore_effects, `Renew`). That refusal is itself
        // the readback: the stored expiry is already at or past this one.
        self.restore_pin_op(
            "restore pin renew",
            account_id,
            &serde_json::json!({
                "operation": "pin_renew",
                "pin_id": pin_id,
                "expires_at": expires_at,
            }),
            Some((409, "pin_expiry_not_advanced")),
        )
    }

    /// The release a dropped pin sends from its own thread: one resend after a
    /// lost reply, each attempt bounded by `PIN_RELEASE_ON_DROP_TIMEOUT`.
    ///
    /// Sent through `restore_pin_op` it would get the shared bound of eight
    /// two-minute attempts, keeping a detached thread (and its connection) alive
    /// for up to sixteen minutes after the restore finished, for a pin that
    /// expires on its own within `RESTORE_PIN_TTL_MS` anyway.
    fn restore_pin_release_on_drop(
        &self,
        account_id: [u8; 16],
        pin_id: [u8; 16],
    ) -> Result<(), CloudError> {
        let request = serde_json::json!({
            "operation": "pin_release",
            "pin_id": pin_id,
        });
        let mut last = None;
        for attempt in 0..2 {
            match self.restore_pin_once_with_timeout(
                account_id,
                &request,
                PIN_RELEASE_ON_DROP_TIMEOUT,
            ) {
                Ok(()) => return Ok(()),
                // The resend of a release that landed finds no pin: 404 `pin`
                // is the outcome the release asked for.
                Err(AttemptError::Answered(CloudError::Rejected(404, body)))
                    if attempt > 0 && typed_refusal_code(&body).as_deref() == Some("pin") =>
                {
                    return Ok(())
                }
                Err(AttemptError::Transport(detail)) => last = Some(CloudError::Http(detail)),
                Err(AttemptError::Answered(error) | AttemptError::UploadReply(error)) => {
                    return Err(error)
                }
            }
        }
        Err(last.unwrap_or_else(|| CloudError::Http("restore pin release did not run".into())))
    }

    pub fn session_roots_attest(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
        device: [u8; 16],
        roots: Vec<[u8; 16]>,
        token_seq: u64,
    ) -> Result<serde_json::Value, CloudError> {
        if roots.is_empty() {
            return Err(CloudError::Http(
                "session roots attest refuses an empty protection set".into(),
            ));
        }
        self.session_request(
            account_id,
            &serde_json::json!({
                "operation": "session_roots_attest",
                "session_ref": session_ref,
                "device": device,
                "roots": roots,
                "token_seq": token_seq,
            }),
        )
    }

    /// Prepare a renewal-only client: mint once with a five-second deadline,
    /// without control-chain synchronization or transport retry sleeps.
    ///
    /// The renewal target owns its credential and token caches. A clone would
    /// share them with this target, so capturing the renewal's credentials
    /// replaced this target's (a publish running on it would then mint at the
    /// renewal's head) and the renewal's mint replaced its cached token. Only a
    /// token this target already holds for the same credentials is carried
    /// over, so no mint is spent on it.
    pub fn session_renewal_target(
        &self,
        ks: &crate::keystore::Keystore,
    ) -> Result<Self, CloudError> {
        let client = reqwest::blocking::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let creds = MintCreds {
            device_seed: ks.device_seed.into(),
            account_id: ks.account_id,
            control_head: ks.control_head,
            account_generation: ks.account_generation,
            device_pseudonym: ks.device_pseudonym,
        };
        let now = now_ms() / 1000;
        let inherited = self
            .token
            .lock()
            .map_err(|_| CloudError::Http("session token cache poisoned".into()))?
            .as_ref()
            .filter(|state| {
                state.exp_unix >= now.saturating_add(TOKEN_REFRESH_MARGIN_SECS)
                    && state.credentials == creds
            })
            .cloned();
        let cached = inherited.is_some();
        let target = Self {
            base_url: self.base_url.clone(),
            jwt: self.jwt.clone(),
            attestation: self.attestation.clone(),
            client: std::sync::Arc::new(std::sync::OnceLock::from(client)),
            token: std::sync::Arc::new(std::sync::Mutex::new(inherited)),
            share_worker_tokens: false,
            mint_creds: std::sync::Arc::new(std::sync::Mutex::new(Some(creds.clone()))),
            stale_head_resync: std::sync::Arc::new(std::sync::Mutex::new(None)),
            stale_head_resync_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
        };
        if !cached {
            target.mint_worker_token_attempts(&creds, false)?;
        }
        Ok(target)
    }

    /// Send an agent-sync request. Cuts use PUT for first-write-wins receipts;
    /// identity-log and record mutations use POST.
    pub fn agent_sync_request(
        &self,
        account_id: [u8; 16],
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/{}", self.base_url, hex(&account_id), path);
        let request = match body {
            Some(body) => (if path.starts_with("cut/") {
                self.client().put(url)
            } else {
                self.client().post(url)
            })
            .header("content-type", "application/octet-stream")
            .body(body),
            None => self.client().get(url),
        };
        let reply = exchange(
            request
                .timeout(std::time::Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS))
                .bearer_auth(self.bearer().map_err(AttemptError::into_cloud_error)?),
        )
        .map_err(AttemptError::into_cloud_error)?;
        if reply.status != 200 {
            return Err(CloudError::Rejected(reply.status, reply.error_text()));
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad agent-sync response: {error}")))
    }

    /// Send a binary stream request without interpreting its successful response.
    /// A lost append reply is left to the caller to retry at the same sequence.
    pub fn device_stream_request(
        &self,
        account_id: [u8; 16],
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, CloudError> {
        let url = format!("{}/a/{}/{}", self.base_url, hex(&account_id), path);
        let request = match body {
            Some(body) => self
                .client()
                .post(url)
                .header("content-type", "application/octet-stream")
                .body(body),
            None => self.client().get(url),
        };
        let reply = exchange(
            request
                .timeout(std::time::Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS))
                .bearer_auth(self.bearer().map_err(AttemptError::into_cloud_error)?),
        )
        .map_err(AttemptError::into_cloud_error)?;
        if reply.status != 200 {
            return Err(CloudError::Rejected(reply.status, reply.error_text()));
        }
        Ok(reply.body)
    }

    /// Send one `/session` operation. Operations whose exact replay the Worker
    /// answers as success are retried after a transport loss. Lease mutations
    /// reconcile before one resend; other non-replayable operations send once.
    pub fn session_request(
        &self,
        account_id: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, CloudError> {
        let operation = body
            .get("operation")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if operation.starts_with("v3.") {
            return self.v3_session_request(account_id, body);
        }
        if self.session_is_v3(account_id)? {
            if operation == "lease_read" {
                let session = serde_json::from_value::<[u8; 16]>(body["session_ref"].clone())
                    .map_err(|_| CloudError::Http("invalid session reference".into()))?;
                return crate::session::device_lease::status(self, account_id, session);
            }
            return Err(CloudError::Rejected(
                409,
                serde_json::json!({
                    "code":"invalid_input", "operation":operation
                })
                .to_string(),
            ));
        }
        if matches!(operation, "lease_acquire" | "lease_renew" | "lease_release") {
            return self.session_lease_mutation(account_id, body);
        }
        if session_operation_replays(operation) {
            retrying(&format!("session {operation}"), || {
                self.session_once(account_id, body)
            })
        } else {
            self.session_once(account_id, body)
                .map_err(AttemptError::into_cloud_error)
        }
    }

    pub(crate) fn session_runtime(
        &self,
        account: [u8; 16],
    ) -> Result<
        std::sync::Arc<std::sync::Mutex<crate::session::device_lease::DeviceLease>>,
        CloudError,
    > {
        let device = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("credential cache poisoned".into()))?
            .as_ref()
            .map(|c| c.device_pseudonym)
            .ok_or_else(|| CloudError::Http("session requires device credentials".into()))?;
        Ok(crate::session::device_lease::runtime(self, account, device))
    }

    pub(crate) fn session_is_v3(&self, account: [u8; 16]) -> Result<bool, CloudError> {
        self.session_runtime(account)?
            .lock()
            .map_err(|_| CloudError::Http("device lease poisoned".into()))?
            .protocol(self, account)
    }

    /// Replay only operations whose bodies carry their complete identity and
    /// fences. A lost bind response must repeat the original expected head and
    /// generation, not read a newer generation and accidentally bind twice.
    pub(crate) fn v3_session_request(
        &self,
        account: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, CloudError> {
        if body["operation"] == "v3.session_cas" {
            return self
                .session_once(account, body)
                .map_err(AttemptError::into_cloud_error);
        }
        retrying("v3 session request", || self.session_once(account, body))
    }

    fn session_lease_mutation(
        &self,
        account_id: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, CloudError> {
        let read_body = serde_json::json!({
            "operation": "lease_read", "session_ref": body["session_ref"],
        });
        let read_started = std::time::Instant::now();
        let before = self.session_request(account_id, &read_body)?;
        let operation = body["operation"].as_str().unwrap_or_default();
        let mut request = body.clone();
        if matches!(operation, "lease_acquire" | "lease_renew") && request["expires_at"].is_null() {
            let now = before["nowDoMs"]
                .as_u64()
                .ok_or_else(|| CloudError::Http("lease read omitted server time".into()))?;
            request["expires_at"] = serde_json::json!(
                now.saturating_add(engram_core::cloud::session_lease::LEASE_TTL_MS)
            );
        }
        let body = &request;
        // The original five-second attempt left room for readback within the
        // 60-second lease lifetime. Use the server's remaining lifetime instead:
        // a stalled renew must not consume the expiry margin or resend after it.
        let expiry = if operation == "lease_acquire" {
            body["expires_at"].as_u64()
        } else {
            before["expiryDoMs"].as_u64()
        };
        let remaining = expiry
            .zip(before["nowDoMs"].as_u64())
            .map(|(expiry, now)| {
                expiry
                    .saturating_sub(now)
                    .saturating_sub(if operation == "lease_renew" { 2_000 } else { 0 })
                    .saturating_sub(read_started.elapsed().as_millis() as u64)
            })
            .unwrap_or(0);
        // Release is fenced by term, not expiry; an already expired lease can
        // still be released without authorizing any subsequent publication.
        let budget = if operation == "lease_release" {
            30_000
        } else {
            remaining
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(budget);
        eprintln!("session lease mutation operation={operation} session={} at={} server_now={} expiry={} remaining_ms={} budget_ms={} deadline={}", body["session_ref"], now_ms(), before["nowDoMs"], before["expiryDoMs"], expiry.unwrap_or(0).saturating_sub(before["nowDoMs"].as_u64().unwrap_or(0)), budget, now_ms().saturating_add(budget));
        let timeout = || {
            deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .map(|remaining| remaining.min(std::time::Duration::from_secs(15)))
                .ok_or_else(|| {
                    CloudError::Http("lease reconciliation expiry margin exhausted".into())
                })
        };
        let mut landed_status = None;
        let result = fenced_write_bounded(
            &format!("session {operation}"),
            2,
            || {
                let send_at = now_ms();
                let reply = self.session_once_with_timeout(account_id, body, &timeout);
                eprintln!("session lease mutation operation={operation} session={} send_at={send_at} reply_at={} result={:?}", body["session_ref"], now_ms(), reply.as_ref().map(session_lease_diagnostic));
                reply
            },
            || {
                let status = retry_on_transport(
                    "lease mutation readback",
                    |retry_at| {
                        let wait =
                            std::time::Duration::from_millis(retry_at.saturating_sub(now_ms()));
                        if timeout()? <= wait {
                            return Err(CloudError::Http(
                                "lease readback retry would exhaust expiry margin".into(),
                            ));
                        }
                        Ok(())
                    },
                    || self.session_once_with_timeout(account_id, &read_body, &timeout),
                )
                .map(|(status, _)| status)
                .map_err(|error| error.into_cloud_error("lease mutation readback"))?;
                let landing = lease_mutation_landing(body, &before, &status)?;
                if landing == Landing::Landed {
                    landed_status = Some(status);
                }
                Ok(landing)
            },
        )?;
        match result {
            Fenced::Answered(status) => Ok(status),
            Fenced::LandedUnanswered => landed_status
                .ok_or_else(|| CloudError::Http("lease readback omitted landed status".into())),
        }
    }

    fn session_once(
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
    fn session_once_with_timeout(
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
        let request = SESSION_TEST_NOW_MS.with(|clock| match clock.get() {
            Some(now) => request.header("x-engram-test-now-ms", now.to_string()),
            None => request,
        });
        let reply = exchange(request)?;
        if reply.status != 200 {
            return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad session response: {error}")).into())
    }

    pub fn session_status(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        self.session_request(
            account_id,
            &serde_json::json!({
                "operation": "lease_read",
                "session_ref": session_ref,
            }),
        )
    }

    pub fn session_token(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        let mut status = self.session_status(account_id, session_ref)?;
        let Some(object_id) = status
            .get("currentObjectId")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_array)
        else {
            status["current"] = serde_json::Value::Null;
            return Ok(status);
        };
        let wire = self
            .get_object(&object_id)?
            .ok_or_else(|| CloudError::Http("session token head object is absent".into()))?;
        let blob =
            engram_core::cloud::token::TokenBlob::from_wire(object_id, wire).map_err(|error| {
                CloudError::Http(format!("session token blob is malformed: {error:?}"))
            })?;
        status["current"] = hex(&blob.encoded()).into();
        Ok(status)
    }

    /// GET one object's wire bytes (restore path). 404 → None so the
    /// caller distinguishes absent from transport failure.
    pub fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudError> {
        self.get_object_with_restore_pin(object_id, None)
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
    ) -> Result<Option<Vec<u8>>, CloudError> {
        let url = format!("{}/o/{}", self.base_url, hex(object_id));
        // Immutable reads can safely resend server failures, but a typed 503
        // remains an unavailable verdict rather than a lost reply.
        retrying_with_policy(
            "object read",
            || {
                let mut request = self.client().get(&url).bearer_auth(self.bearer()?);
                if let Some(pin) = pin {
                    pin.ensure_valid()?;
                    request = request.header("x-engram-restore-pin", hex(&pin.pin_id));
                }
                let reply = exchange(request)?;
                match reply.status {
                    200 => Ok(Some(reply.body)),
                    404 => Ok(None),
                    status => Err(CloudError::Rejected(status, reply.error_text()).into()),
                }
            },
            |error| error.http_status() != Some(503) && retryable_upload_error(error),
        )
    }
}

pub fn publish_genesis_blocking(
    target: &CloudTarget,
    account_id: [u8; 16],
    device_seed: [u8; 32],
    genesis_wire: Vec<u8>,
    quota_bytes: u64,
) -> Result<serde_json::Value, CloudError> {
    let device_key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
    target.publish_genesis(account_id, &device_key, genesis_wire, quota_bytes)
}

impl CloudRestorePin {
    pub fn acquire_generation(
        target: CloudTarget,
        account_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
    ) -> Result<Self, CloudError> {
        let mut pin_id = [0u8; 16];
        getrandom::getrandom(&mut pin_id).expect("OS CSPRNG");
        let pin = Self {
            released: std::sync::Arc::new(RestorePinRelease {
                target: Some(target),
                account_id,
                pin_id,
                finished: std::sync::atomic::AtomicBool::new(false),
            }),
            account_id,
            device,
            rank,
            pin_id,
            last_renewed: std::sync::Arc::new(std::sync::Mutex::new(None)),
        };
        pin.set(false)?;
        Ok(pin)
    }

    pub fn ensure_valid(&self) -> Result<(), CloudError> {
        if self
            .released
            .finished
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(CloudError::Http("restore pin was released".into()));
        }
        let should_renew = restore_pin_renew_due(
            *self.last_renewed.lock().expect("restore pin mutex"),
            std::time::Instant::now(),
        );
        if should_renew {
            self.set(true)?;
        }
        Ok(())
    }

    fn set(&self, renew: bool) -> Result<(), CloudError> {
        let expires_at = now_ms().saturating_add(RESTORE_PIN_TTL_MS);
        if renew {
            self.released
                .target
                .as_ref()
                .expect("live restore pin target")
                .restore_pin_renew(self.account_id, self.pin_id, expires_at)?;
        } else {
            self.released
                .target
                .as_ref()
                .expect("live restore pin target")
                .restore_pin_set(
                    self.account_id,
                    self.pin_id,
                    self.device,
                    self.rank,
                    expires_at,
                )?;
        }
        *self.last_renewed.lock().expect("restore pin mutex") = Some(std::time::Instant::now());
        Ok(())
    }
}

impl Drop for RestorePinRelease {
    fn drop(&mut self) {
        // Arc drops its payload exactly once, including concurrent final drops.
        // HTTP runs on a detached thread because Drop may run on an async worker.
        self.finished
            .store(true, std::sync::atomic::Ordering::Release);
        let Some(target) = self.target.take() else {
            return;
        };
        let account_id = self.account_id;
        let pin_id = self.pin_id;
        if let Err(error) = std::thread::Builder::new()
            .name("engram-pin-release".into())
            .spawn(move || {
                if let Err(error) = target.restore_pin_release_on_drop(account_id, pin_id) {
                    eprintln!("engram: restore pin release failed (pin will expire): {error:?}");
                }
            })
        {
            eprintln!("engram: restore pin release thread unavailable (pin will expire): {error}");
        }
    }
}

#[derive(Debug)]
pub enum CloudError {
    /// The unauthenticated health preflight reported an older cloud plane (or
    /// no parseable version, which is how the pre-v2 plaintext health reply
    /// presents). This variant is intentionally distinct from the DO-side
    /// pre-cutover marker refusal.
    CloudPlaneVersionMismatch { found: Option<u64> },
    // Payloads surface through Debug formatting in the module's typed errors.
    #[allow(dead_code)]
    Http(String),
    /// A successful state response was malformed, not an unavailable server.
    /// Capture may defer a network read, but must not trust invalid head data.
    InvalidStateReply(#[allow(dead_code)] String),
    /// An immutable PUT exhausted retries after transport or server failures.
    /// Replaying its exact bytes is safe; this is not a terminal publish refusal.
    UploadTransport {
        #[allow(dead_code)]
        attempts: u32,
        #[allow(dead_code)]
        detail: String,
    },
    /// Typed server rejection: (status, body).
    Rejected(u16, #[allow(dead_code)] String),
    /// §7 AMBIGUOUS case 2: the CAS returned success but the readback
    /// shows our head did NOT move to the published commit (still at the
    /// expected/prior value). The publication is NOT durable; never
    /// mark PUBLISHED. Retryable on the same pub_id/attempt.
    CasNotLanded,
    /// §2 rollback/equivocation EVIDENCE: the readback shows our device
    /// head at a value that is neither the commit we published, the head we
    /// expected. Surface it loudly and never silently continue.
    Equivocation(#[allow(dead_code)] String),
    /// A staged wire file could not be read at PUT time (deleted under
    /// us, swept, or never written). Caller maps this to the typed
    /// `staging_missing` route error so the operator re-runs capture.
    StagingMissing(#[allow(dead_code)] String),
    /// A publish operation was refused for a known reason; the module uses this
    /// classification to refresh a reservation, re-plan stale object IDs, or stop.
    PublishRefusal(PublishRefusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishRefusalKind {
    ReservationExpired,
    StaleObjectId,
    UploadNotYetLive,
    /// The account's fixed storage safety ceiling (`quota_bytes`) refused the
    /// reservation. Retrying cannot help until an operator raises it or the
    /// account frees space, so the publish stops with a message saying so.
    StorageCeiling,
    Terminal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishRefusal {
    pub kind: PublishRefusalKind,
    pub status: u16,
    pub code: String,
    pub detail: String,
    pub candidate_object_ids: Vec<[u8; 16]>,
}

impl CloudError {
    /// The HTTP status of a server answer, for the variants that carry one.
    fn http_status(&self) -> Option<u16> {
        match self {
            Self::Rejected(status, _) => Some(*status),
            Self::PublishRefusal(refusal) => Some(refusal.status),
            _ => None,
        }
    }

    fn with_publish_candidates(mut self, candidate_object_ids: Vec<[u8; 16]>) -> Self {
        if let Self::PublishRefusal(ref mut refusal) = self {
            if refusal.candidate_object_ids.is_empty() {
                refusal.candidate_object_ids = candidate_object_ids;
            }
        }
        self
    }

    /// True for the Worker's refusal to mint a worker token because the
    /// request was signed at a control head other than the account's current
    /// one (`auth_routes.rs:prepare_auth`). The device's persisted head is
    /// then behind the cloud's, and a sync is what brings it level.
    pub fn is_stale_head_mint_refusal(&self) -> bool {
        matches!(self, Self::Rejected(409, detail)
            if publish_refusal_token(detail, "device_auth_account_mismatch"))
    }

    /// Only the Worker's explicit membership refusal is terminal. An edge can
    /// also return 403 for unrelated reasons, so status alone cannot prove
    /// that this device has left the roster.
    pub fn is_device_not_enrolled_refusal(&self) -> bool {
        matches!(self, Self::Rejected(403, body)
            if typed_refusal_code(body).as_deref() == Some("device_not_enrolled"))
    }

    /// A completed account wipe still fences re-enrollment while the alarm
    /// removes uploads admitted by receipts issued before the purge.
    pub fn is_purge_followup_pending(&self) -> bool {
        matches!(self, Self::Rejected(409, body)
            if typed_refusal_code(body).as_deref() == Some("purge_followup_pending"))
    }

    pub fn purge_cleanup_until_ms(&self) -> Option<u64> {
        if !self.is_purge_followup_pending() {
            return None;
        }
        let Self::Rejected(_, body) = self else {
            return None;
        };
        serde_json::from_str::<serde_json::Value>(body)
            .ok()?
            .get("cleanupUntilMs")?
            .as_u64()
    }

    /// True when the Worker refused at the account's storage safety ceiling.
    /// Accepts both the current code and the one older Workers send, so a
    /// daemon and a Worker deployed in either order agree.
    pub fn is_storage_ceiling_refusal(&self) -> bool {
        match self {
            Self::Rejected(409, detail) => storage_ceiling_detail(detail),
            Self::PublishRefusal(refusal) => refusal.kind == PublishRefusalKind::StorageCeiling,
            _ => false,
        }
    }
}

fn storage_ceiling_detail(detail: &str) -> bool {
    publish_refusal_token(detail, engram_core::cloud::rows::STORAGE_CEILING_EXCEEDED)
        || publish_refusal_token(
            detail,
            engram_core::cloud::rows::LEGACY_STORAGE_CEILING_EXCEEDED,
        )
}

fn publish_refusal_token(detail: &str, token: &str) -> bool {
    detail
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .any(|part| part == token)
}

/// The Worker's ClaimBatch refusal when the claims it classifies as Upload
/// need more bytes than the publication's reservation has left.
const UPLOADS_EXCEED_RESERVED_BYTES: &str = "publication uploads exceed reserved bytes";

/// Refusal code for a closure object the module planned to reuse (capture
/// resolved it to an already published object) that the Worker nevertheless
/// classified as Upload: the object is no longer in the cloud. The module
/// reserved nothing for it and holds no staged bytes to PUT, so the generation
/// is re-planned the way a reused object pending deletion in the cloud is
/// (the Worker's `delete_pending_reuse` refusal): the id leaves the dedup map
/// and a recapture seals the same bytes under a fresh id.
pub const REUSED_OBJECT_NEEDS_UPLOAD: &str = "reused_object_needs_upload";

pub(crate) fn classify_publish_refusal(status: u16, detail: String) -> PublishRefusal {
    let v3 = [
        "object_exists",
        "object_being_deleted",
        "reuse_not_in_source",
        "reuse_being_deleted",
    ]
    .into_iter()
    .find(|code| publish_refusal_token(&detail, code));
    let (kind, code) = if let Some(code) = v3 {
        (PublishRefusalKind::StaleObjectId, code)
    } else if publish_refusal_token(&detail, "reservation_expired")
        || publish_refusal_token(&detail, "claim_expired")
        || publish_refusal_token(&detail, "claim_receipt_expired")
        || (status == 400 && detail == "invalid input: reservation expiry must be in the future")
    {
        (
            PublishRefusalKind::ReservationExpired,
            "reservation_expired",
        )
    } else if publish_refusal_token(&detail, "delete_pending_reuse") {
        (PublishRefusalKind::StaleObjectId, "delete_pending_reuse")
    } else if publish_refusal_token(&detail, "retired_id") {
        (PublishRefusalKind::StaleObjectId, "retired_id")
    } else if publish_refusal_token(&detail, "upload_not_yet_live") {
        (PublishRefusalKind::UploadNotYetLive, "upload_not_yet_live")
    } else if storage_ceiling_detail(&detail) {
        (
            PublishRefusalKind::StorageCeiling,
            engram_core::cloud::rows::STORAGE_CEILING_EXCEEDED,
        )
    } else if detail.contains(UPLOADS_EXCEED_RESERVED_BYTES) {
        // The reservation covers exactly the objects this publication planned
        // to upload, so the Worker charging more means it classified a planned
        // reuse as Upload. The refusal does not name the object; the ClaimBatch
        // caller fills in the batch's planned reuses as the candidates.
        (
            PublishRefusalKind::StaleObjectId,
            REUSED_OBJECT_NEEDS_UPLOAD,
        )
    } else {
        (PublishRefusalKind::Terminal, "unclassified_publish_refusal")
    };
    let candidate_object_ids = detail
        .split(|character: char| !character.is_ascii_hexdigit())
        .filter_map(hex_to_array)
        .collect();
    PublishRefusal {
        kind,
        status,
        code: code.to_string(),
        detail,
        candidate_object_ids,
    }
}

/// The runtime's text when a connection inside the edge drops mid-request.
const EDGE_NETWORK_LOSS: &str = "Error: Network connection lost.";

/// True when the edge reports that a connection it depended on dropped, which
/// leaves the request's outcome unknown rather than refused.
///
/// The Worker's top-level handler wraps every uncaught error as
/// `edge {method} {path} failed: {error}` (engram-worker/src/lib.rs), so the
/// production body is `edge PUT /o/<id> failed: Error: Network connection
/// lost.`, not the bare runtime text. An exact-equality match on the bare text
/// never fired in production, so every dropped upload ended the publication.
/// The local runtime instead answers the bare text followed by its stack trace
/// (`Error: Network connection lost. at async Object.fetch ...`), which is how
/// a genesis request failed a full gate. Accept the phrase with anything before
/// it and nothing after it but a stack trace, whose frames start with `at `.
/// Any other trailing text is a server message that merely mentions the
/// phrase, and stays an answered refusal.
fn edge_reported_transport_failure(status: u16, detail: &str) -> bool {
    if status != 500 {
        return false;
    }
    // ASCII lowercasing keeps byte offsets, so the slice below is safe.
    let lowered = detail.to_ascii_lowercase();
    let phrase = EDGE_NETWORK_LOSS.to_ascii_lowercase();
    let Some(at) = lowered.rfind(&phrase) else {
        return false;
    };
    let rest = lowered[at + phrase.len()..].trim_start();
    rest.is_empty() || rest.starts_with("at ")
}

fn transport_backoff(retry: u32) -> std::time::Duration {
    let multiplier = 1u64
        .checked_shl(retry.saturating_sub(1))
        .unwrap_or(u64::MAX);
    std::time::Duration::from_millis(
        TRANSPORT_BACKOFF_BASE_MS
            .saturating_mul(multiplier)
            .min(TRANSPORT_BACKOFF_CAP_MS),
    )
}

fn upload_backoff(retry: u32) -> std::time::Duration {
    let base = UPLOAD_BACKOFF_BASE_MS
        .saturating_mul(
            1u64.checked_shl(retry.saturating_sub(1))
                .unwrap_or(u64::MAX),
        )
        .min(UPLOAD_BACKOFF_CAP_MS);
    let mut random = [0; 8];
    // A failed entropy read still gives the bounded base delay. Randomness is
    // only to spread retry traffic, not to establish a security property.
    let _ = getrandom::getrandom(&mut random);
    let jitter = u64::from_le_bytes(random) % (base / 2 + 1);
    std::time::Duration::from_millis(base + jitter)
}

fn retryable_upload_error(error: &CloudError) -> bool {
    let (status, detail) = match error {
        CloudError::Rejected(status, detail) => (*status, detail.as_str()),
        CloudError::PublishRefusal(refusal) => (refusal.status, refusal.detail.as_str()),
        _ => return false,
    };
    // A typed 4xx remains a refusal, particularly object_id_bound_differently:
    // retrying that conflict cannot make the immutable binding valid.
    !(400..500).contains(&status)
        && ((500..600).contains(&status)
            || typed_refusal_code(detail).as_deref() == Some("internal_error"))
}

/// Why one send of a cloud request failed.
///
/// A dropped connection is an UNKNOWN outcome: the Worker may have applied the
/// request before the reply was lost. Whether that may be retried depends on
/// the route, so each caller picks `retrying` (reads, and writes whose exact
/// replay the Worker answers as success), `fenced_write` (writes whose replay
/// the Worker refuses once the first attempt landed), or a single attempt.
#[derive(Debug)]
enum AttemptError {
    /// No verdict arrived: the connection failed or dropped before the reply
    /// was read, or the edge reported that its own connection dropped
    /// (`edge_reported_transport_failure`).
    Transport(String),
    /// The server answered, or its reply could not be used. Immutable object
    /// transfers may retry server failures; typed 4xx refusals are never retried.
    Answered(CloudError),
    /// An answered immutable PUT, not a token mint or claim POST that had to
    /// precede it. Only this boundary admits server-error upload retries.
    UploadReply(CloudError),
}

impl From<CloudError> for AttemptError {
    fn from(error: CloudError) -> Self {
        Self::Answered(error)
    }
}

impl AttemptError {
    /// The error a caller sees when this was the last attempt. A transport
    /// loss stays `CloudError::Http`, the variant callers already treat as
    /// "the question was never answered".
    fn into_cloud_error(self) -> CloudError {
        match self {
            Self::Transport(detail) => CloudError::Http(detail),
            Self::Answered(error) | Self::UploadReply(error) => error,
        }
    }
}

/// How a bounded retry loop ended without a result.
#[derive(Debug)]
enum RetryError {
    Answered(CloudError),
    Exhausted { attempts: u32, detail: String },
}

impl RetryError {
    fn into_cloud_error(self, what: &str) -> CloudError {
        match self {
            Self::Answered(error) => error,
            Self::Exhausted { attempts, detail } => CloudError::Http(format!(
                "{what} received no server verdict after {attempts} attempts: {detail}"
            )),
        }
    }
}

/// The one bounded retry loop for transport losses. `attempt` is called up to
/// `TRANSPORT_ATTEMPTS` times while it reports `AttemptError::Transport`; any
/// verdict ends the loop at once. Before each backoff sleep, `admit_retry` is
/// asked whether a retry starting at that time (ms since the epoch) is still
/// allowed, so a caller with a deadline can stop early with its own error.
/// Returns the result and how many retries it took.
fn retry_on_transport<T>(
    what: &str,
    admit_retry: impl FnMut(u64) -> Result<(), CloudError>,
    attempt: impl FnMut() -> Result<T, AttemptError>,
) -> Result<(T, u32), RetryError> {
    retry_on_failure(what, admit_retry, attempt, false)
}

/// Only immutable object and wrapper PUTs use this policy. A server error says
/// nothing about whether the bytes landed, but exact replay is safe on these
/// routes. Fenced POSTs must retain their readback rules instead.
fn retry_on_upload<T>(
    what: &str,
    admit_retry: impl FnMut(u64) -> Result<(), CloudError>,
    attempt: impl FnMut() -> Result<T, AttemptError>,
) -> Result<(T, u32), CloudError> {
    retry_on_failure(what, admit_retry, attempt, true).map_err(|error| match error {
        RetryError::Answered(error) => error,
        RetryError::Exhausted { attempts, detail } => CloudError::UploadTransport {
            attempts,
            detail: format!("{what} did not confirm storage: {detail}"),
        },
    })
}

fn retry_on_failure<T>(
    what: &str,
    mut admit_retry: impl FnMut(u64) -> Result<(), CloudError>,
    mut attempt: impl FnMut() -> Result<T, AttemptError>,
    retry_uploads: bool,
) -> Result<(T, u32), RetryError> {
    let mut last_transport_detail = String::new();
    let mut server_failures = 0;
    let mut attempts = 0;
    for attempt_number in 1..=TRANSPORT_ATTEMPTS {
        attempts = attempt_number;
        let mut server_failure = false;
        match attempt() {
            Ok(value) => return Ok((value, attempt_number - 1)),
            Err(AttemptError::UploadReply(error))
                if retry_uploads && retryable_upload_error(&error) =>
            {
                server_failure = true;
                server_failures += 1;
                last_transport_detail = format!("{error:?}");
            }
            Err(AttemptError::Answered(error) | AttemptError::UploadReply(error)) => {
                return Err(RetryError::Answered(error));
            }
            Err(AttemptError::Transport(detail)) => last_transport_detail = detail,
        }
        if attempt_number == TRANSPORT_ATTEMPTS || server_failures == UPLOAD_SERVER_ATTEMPTS {
            break;
        }
        let retry = attempt_number;
        let backoff = if server_failure {
            upload_backoff(server_failures)
        } else {
            transport_backoff(retry)
        };
        admit_retry(now_ms().saturating_add(backoff.as_millis() as u64))
            .map_err(RetryError::Answered)?;
        eprintln!(
            "engram: {what} transient failure on attempt {attempt_number}/{TRANSPORT_ATTEMPTS}; retry {retry} in {}ms: {last_transport_detail}",
            backoff.as_millis()
        );
        std::thread::sleep(backoff);
    }
    Err(RetryError::Exhausted {
        attempts,
        detail: last_transport_detail,
    })
}

/// Send a read, or a write whose exact replay the Worker answers as success,
/// retrying transport losses with the shared bound and backoff.
///
/// A 502 or 504 is retried the same way. Those are the edge's gateway errors:
/// the request did not get an answer from the Worker, which is a lost reply by
/// another name, and an operation that may be resent loses nothing by asking
/// again. If every attempt ends that way, the last such answer is returned as
/// is. A 503 stays a verdict: the Worker sends it itself as a typed
/// "unavailable" answer that callers act on (agent-sync falls back to its
/// cached claim, a purge poll reports the follow-up in progress).
fn retrying<T>(
    what: &str,
    attempt: impl FnMut() -> Result<T, AttemptError>,
) -> Result<T, CloudError> {
    retrying_with_policy(what, attempt, |error| {
        error.http_status().is_some_and(gateway_status)
    })
}

fn retrying_with_policy<T>(
    what: &str,
    mut attempt: impl FnMut() -> Result<T, AttemptError>,
    retryable_reply: impl Fn(&CloudError) -> bool,
) -> Result<T, CloudError> {
    let mut last_unavailable = None;
    retry_on_transport(
        what,
        |_| Ok(()),
        || match attempt() {
            Err(AttemptError::Answered(error)) if retryable_reply(&error) => {
                let detail = format!("{error:?}");
                last_unavailable = Some(error);
                Err(AttemptError::Transport(detail))
            }
            outcome => {
                last_unavailable = None;
                outcome
            }
        },
    )
    .map(|(value, _)| value)
    .map_err(|error| match (error, last_unavailable) {
        (RetryError::Exhausted { .. }, Some(unavailable)) => unavailable,
        (error, _) => error.into_cloud_error(what),
    })
}

/// The statuses `retrying` treats as "not answered yet" rather than as a verdict.
fn gateway_status(status: u16) -> bool {
    matches!(status, 502 | 504)
}

/// What a readback says about a fenced write whose reply was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Landing {
    /// The state the write produces is present.
    Landed,
    /// The state proves the write did not apply, so sending it again is safe.
    NotLanded,
}

/// The result of a fenced write.
#[derive(Debug)]
enum Fenced<T> {
    /// The Worker answered the write.
    Answered(T),
    /// The reply was lost, and the readback shows the write applied.
    LandedUnanswered,
}

/// Send a write whose replay the Worker refuses once the first attempt has
/// landed (it is fenced on the state that attempt changes). A transport loss
/// is never answered by resending: `readback` decides from current state
/// whether the lost attempt landed. Landed ends the write as applied; a proof
/// that it did not land allows another send, within the shared bound; a
/// readback that cannot decide ends the write with the transport error, never
/// with a blind resend.
fn fenced_write<T>(
    what: &str,
    mutate: impl FnMut() -> Result<T, AttemptError>,
    readback: impl FnMut() -> Result<Landing, CloudError>,
) -> Result<Fenced<T>, CloudError> {
    fenced_write_bounded(what, TRANSPORT_ATTEMPTS, mutate, readback)
}

fn fenced_write_bounded<T>(
    what: &str,
    attempts: u32,
    mut mutate: impl FnMut() -> Result<T, AttemptError>,
    mut readback: impl FnMut() -> Result<Landing, CloudError>,
) -> Result<Fenced<T>, CloudError> {
    let mut attempt_number = 1;
    loop {
        let detail = match mutate() {
            Ok(reply) => return Ok(Fenced::Answered(reply)),
            Err(AttemptError::Answered(error) | AttemptError::UploadReply(error)) => {
                return Err(error)
            }
            Err(AttemptError::Transport(detail)) => detail,
        };
        match readback() {
            Ok(Landing::Landed) => {
                eprintln!(
                    "engram: {what} lost transport on attempt {attempt_number}, but readback shows it landed: {detail}"
                );
                return Ok(Fenced::LandedUnanswered);
            }
            Ok(Landing::NotLanded) if attempt_number < attempts => {
                let backoff = transport_backoff(attempt_number);
                eprintln!(
                    "engram: {what} lost transport on attempt {attempt_number}/{attempts} and readback shows it did not land; retry in {}ms: {detail}",
                    backoff.as_millis()
                );
                std::thread::sleep(backoff);
                attempt_number += 1;
            }
            Ok(Landing::NotLanded) => {
                return Err(CloudError::Http(format!(
                    "{what} received no server verdict after {attempt_number} attempts, and readback shows it did not land: {detail}"
                )));
            }
            Err(error) => {
                return Err(CloudError::Http(format!(
                    "{what} received no server verdict ({detail}), and readback could not tell whether it landed: {error:?}"
                )));
            }
        }
    }
}

/// A reply read in full, so a connection that drops while the body is still
/// arriving counts as a transport loss rather than a malformed answer.
struct HttpReply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl HttpReply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body as an error detail, bounded like every error body.
    fn error_text(&self) -> String {
        bounded_error_text(self.text())
    }
}

/// Send one request and read its whole reply, classifying the failure.
fn exchange(request: reqwest::blocking::RequestBuilder) -> Result<HttpReply, AttemptError> {
    let response = request.send().map_err(classify_send_error)?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = match response.bytes() {
        Ok(body) => body.to_vec(),
        // An error status is a verdict even when its body is cut off.
        Err(_) if !(200..300).contains(&status) => Vec::new(),
        Err(error) => {
            return Err(AttemptError::Transport(format!(
                "HTTP {status} reply body was lost: {error}"
            )))
        }
    };
    let reply = HttpReply {
        status,
        headers,
        body,
    };
    // Only a 500 can carry the edge's connection-lost report, so only a 500's
    // body is decoded; a successful object read is never copied into text.
    if status == 500 && edge_reported_transport_failure(status, &reply.text()) {
        return Err(AttemptError::Transport(format!(
            "HTTP {status}: {}",
            reply.error_text()
        )));
    }
    Ok(reply)
}

/// Classify a request that got no reply. Most of these are connection losses
/// whose outcome is unknown and worth another attempt. A request that could
/// not be built (a malformed URL or header) or a server certificate that
/// failed verification fails the same way on every attempt, so it is
/// answered at once instead of being sent eight times with backoff.
fn classify_send_error(error: reqwest::Error) -> AttemptError {
    let mut chain = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        chain.push_str(": ");
        chain.push_str(&cause.to_string());
        source = cause.source();
    }
    let deterministic = error.is_builder()
        || chain.contains("invalid peer certificate")
        || chain.contains("certificate verify failed");
    if deterministic {
        AttemptError::Answered(CloudError::Http(chain))
    } else {
        AttemptError::Transport(chain)
    }
}

/// Keep renewal timelines small: token headers and protected roots can grow,
/// but only these fields explain lease ownership and its remaining lifetime.
fn session_lease_diagnostic(status: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "nowDoMs": status["nowDoMs"],
        "expiryDoMs": status["expiryDoMs"],
        "term": status["term"],
        "holder": status["holder"],
        "currentAcquireId": status["currentAcquireId"],
        "unexpired": status["unexpired"],
    })
}

/// Whether a `/session` operation may be resent unchanged after a lost reply.
///
/// Yes for the read and for writes whose exact replay the Worker answers as
/// success: `lease_read` changes nothing (session_sql_state.rs:
/// process_session_request); `token_head_cas` whose exact head is already
/// installed returns no effects; `session_roots_attest` sets the whole root set
/// (reclamation_tasks.rs:session_roots_attest_effects); `session_claim_batch`
/// for an object already claimed with the same binding re-inserts it
/// (engram-core cloud/rows.rs:session_claim).
///
/// Lease mutations (`lease_acquire`, `lease_renew`, `lease_release`) never
/// reach this question: `session_request` sends them through
/// `session_lease_mutation`, which reads back before any resend, so a forced
/// acquire cannot supersede a successor after a lost response. Unknown
/// operations send once.
fn session_operation_replays(operation: &str) -> bool {
    matches!(
        operation,
        "lease_read" | "token_head_cas" | "session_roots_attest" | "session_claim_batch"
    )
}

/// Reconcile only the lease identity and expiry, not changing token/outbox data.
/// Acquire replays are no-ops only for the same ID, holder *and* expiry;
/// renew and release replays are refused once applied by the Worker.
fn lease_mutation_landing(
    body: &serde_json::Value,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Result<Landing, CloudError> {
    let holder = serde_json::from_value::<[u8; 16]>(body["holder"].clone())
        .map(|holder| hex(&holder))
        .map_err(|_| CloudError::Http("invalid lease holder".into()))?;
    let same_identity = after["holder"] == holder && after["term"] == body["term"];
    let landed = match body["operation"].as_str() {
        Some("lease_acquire") => {
            let id = serde_json::from_value::<[u8; 16]>(body["acquire_id"].clone())
                .map(|id| hex(&id))
                .map_err(|_| CloudError::Http("invalid lease acquire ID".into()))?;
            after["currentAcquireId"] == id
                && after["holder"] == holder
                && after["expiryDoMs"] == body["expires_at"]
                && after["unexpired"] == true
        }
        Some("lease_renew") => {
            same_identity
                && after["unexpired"] == true
                && after["currentAcquireId"] == before["currentAcquireId"]
                && after["expiryDoMs"]
                    .as_u64()
                    .zip(body["expires_at"].as_u64())
                    .is_some_and(|(observed, requested)| observed >= requested)
        }
        Some("lease_release") => {
            after["term"] == body["term"]
                && after["currentAcquireId"] == before["currentAcquireId"]
                && after["holder"].is_null()
                && after["expiryDoMs"] == 0
        }
        _ => false,
    };
    if landed {
        return Ok(Landing::Landed);
    }
    let unchanged = ["holder", "term", "currentAcquireId", "expiryDoMs"]
        .iter()
        .all(|field| before.get(field).is_some() && before[field] == after[field]);
    let eligible = match body["operation"].as_str() {
        // The Worker remembers acquire_id only in the current lease row. A
        // forced replay could evict a successor that arrives after this read;
        // reconcile a landed force, but never resend an unconfirmed one.
        Some("lease_acquire") => {
            body["force"] == false
                && body["expires_at"]
                    .as_u64()
                    .zip(after["nowDoMs"].as_u64())
                    .is_some_and(|(expiry, now)| expiry > now)
        }
        Some("lease_renew") => {
            same_identity
                && after["unexpired"] == true
                && after["expiryDoMs"]
                    .as_u64()
                    .zip(body["expires_at"].as_u64())
                    .is_some_and(|(observed, requested)| observed < requested)
        }
        Some("lease_release") => same_identity,
        _ => false,
    };
    if unchanged && eligible {
        Ok(Landing::NotLanded)
    } else {
        Err(CloudError::Http(
            "lease identity or expiry changed; refusing ambiguous resend".into(),
        ))
    }
}

/// The `code` of a typed Worker refusal (`{"code": ...}`), if the body is one.
fn typed_refusal_code(body: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()?
        .get("code")?
        .as_str()
        .map(str::to_owned)
}

/// Decide from a `/chain` read that starts at a control record's sequence
/// whether that record, sent without a reply, is on the chain. An empty read
/// means the chain still ends before that sequence, so the record did not
/// land; any other record there means the chain moved on without it.
fn control_record_landing(
    readback: Result<Vec<Vec<u8>>, CloudError>,
    record_wire: &[u8],
) -> Result<Landing, CloudError> {
    let wires = readback?;
    match wires.first() {
        Some(first) if first == record_wire => Ok(Landing::Landed),
        None => Ok(Landing::NotLanded),
        Some(_) => Err(CloudError::Http(
            "another control record holds the sequence this append targeted".into(),
        )),
    }
}

/// A signed session claim receipt and the claim batch it covers, encoded as
/// the upload headers, with the receipt's expiry.
struct SessionFoldReceipt {
    receipt_header: String,
    batch_header: String,
    expires_at: u64,
}

/// Whether an upload attempt starting at `at_ms` on a session receipt that
/// expires at `expires_at` is certain to end, by its own request timeout,
/// before the receipt does.
fn session_receipt_admits_upload(expires_at: u64, at_ms: u64) -> bool {
    at_ms
        .checked_add(CLOUD_REQUEST_TIMEOUT_MS)
        .is_some_and(|latest_end| latest_end <= expires_at)
}

/// Settle a cloud mutation by what a readback shows, so the readback, not the
/// mutation's reply, decides whether it applied. `landed` says whether the
/// readback shows the mutation's effect: if so it applied, whatever the reply
/// said (a lost reply is common). If not, the mutation's own error explains
/// why, or the unconfirmed success is an error of its own. A failed readback
/// leaves the mutation's error to speak, or names both failures.
fn settle_by_readback<T, R>(
    what: &str,
    source: &str,
    mutation: Result<T, CloudError>,
    readback: Result<R, CloudError>,
    landed: impl FnOnce(&R) -> bool,
) -> Result<serde_json::Value, CloudError> {
    match (readback, mutation) {
        (Ok(observed), _) if landed(&observed) => Ok(serde_json::json!({ "applied": true })),
        (Ok(_), Ok(_)) => Err(CloudError::Http(format!(
            "{what} was not confirmed by {source}"
        ))),
        (Ok(_), Err(error)) => Err(error),
        (Err(readback), Ok(_)) => Err(readback),
        (Err(readback), Err(error)) => Err(CloudError::Http(format!(
            "{what} failed ({error:?}) and {source} readback failed ({readback:?})"
        ))),
    }
}

fn claim_receipt_allows_upload(expires_at: u64, at_ms: u64) -> bool {
    at_ms
        .checked_add(EDGE_UPLOAD_ADMISSION_MARGIN_MS)
        .is_some_and(|latest_start| latest_start <= expires_at)
}

fn expired_upload_receipt(expires_at: u64, at_ms: u64) -> CloudError {
    CloudError::PublishRefusal(classify_publish_refusal(
        409,
        format!(
            "claim_receipt_expired: object retry needs {EDGE_UPLOAD_ADMISSION_MARGIN_MS}ms at {at_ms}, receipt expires at {expires_at}"
        ),
    ))
}

/// What the upload loop did for one publication, split by who did it.
///
/// A publication can be resumed after a restart. Objects with a durable edge
/// upload receipt are not sent again, so this run's transfer
/// and the publication's total upload set are different numbers, and both are
/// reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PublishUploadCounts {
    /// Objects this run PUT and confirmed by an edge upload receipt.
    transferred_objects: u64,
    transferred_bytes: u64,
    /// Upload-classified objects in batches an earlier run of this same
    /// publication confirmed; this run skipped them.
    resumed_objects: u64,
    resumed_bytes: u64,
    /// Objects the cloud already held, so no run uploaded them.
    reused_objects: u64,
    /// Transport retries of this run's PUTs.
    object_upload_retries: u64,
}

fn publish_success_response(rank: u64, counts: PublishUploadCounts) -> serde_json::Value {
    serde_json::json!({
        "ok": "head_cas_committed",
        "rank": rank,
        // The publication's whole upload set, including batches an earlier
        // run confirmed. The caller records this as the generation's upload
        // cost (the saturation numerator), which is a property of the
        // generation, not of whichever run happened to commit it.
        "uploadedObjects": counts.transferred_objects.saturating_add(counts.resumed_objects),
        "uploadedBytes": counts.transferred_bytes.saturating_add(counts.resumed_bytes),
        // The same set split by run: sent now, versus confirmed earlier and
        // skipped. A resumed publish reports its real transfer here.
        "transferredObjects": counts.transferred_objects,
        "transferredBytes": counts.transferred_bytes,
        "resumedObjects": counts.resumed_objects,
        "resumedBytes": counts.resumed_bytes,
        "reusedObjects": counts.reused_objects,
        "objectUploadRetries": counts.object_upload_retries,
    })
}

/// The response body an error carries. Bounded, because the body is
/// logged, latched in SQLite, and shown on backup.status: an upstream
/// that starts echoing request fields or serving HTML error pages must
/// not put kilobytes at rest through the error path. Truncation is
/// marked so a reader knows the tail is missing rather than absent.
fn bounded_error_text(text: String) -> String {
    const MAX_BYTES: usize = 1024;

    if text.len() <= MAX_BYTES {
        return text;
    }

    let total_bytes = text.len();
    let mut cutoff = MAX_BYTES;
    while !text.is_char_boundary(cutoff) {
        cutoff -= 1;
    }
    format!(
        "{} …[truncated, {total_bytes} bytes total]",
        &text[..cutoff]
    )
}

use crate::hex_bytes as hex;

pub(crate) fn hex_decode_public(s: &str) -> Option<Vec<u8>> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect()
}

pub(crate) fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N.checked_mul(2)? {
        return None;
    }
    hex_decode_public(s)?.try_into().ok()
}

fn hex_to_array(s: &str) -> Option<[u8; 16]> {
    hex_array(s)
}

/// The calling device's head as `/state` reports it: manifest id and head hash,
/// each absent when the device has no published head.
type ObservedHead = (Option<[u8; 16]>, Option<[u8; 32]>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadReadbackClassification {
    Landed,
    NotLanded,
    Equivocation,
}

fn classify_head_readback(
    expected_manifest: Option<[u8; 16]>,
    new_manifest: [u8; 16],
    new_hash: [u8; 32],
    observed_manifest: Option<[u8; 16]>,
    observed_hash: Option<[u8; 32]>,
) -> HeadReadbackClassification {
    if observed_manifest == Some(new_manifest) && observed_hash == Some(new_hash) {
        HeadReadbackClassification::Landed
    } else if observed_manifest == expected_manifest {
        HeadReadbackClassification::NotLanded
    } else {
        HeadReadbackClassification::Equivocation
    }
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    hex_array(s)
}

pub(crate) fn base64url_decode(value: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut available = 0u8;
    let mut output = Vec::new();
    for byte in value.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(digit);
        available += 6;
        if available >= 8 {
            available -= 8;
            output.push((bits >> available) as u8);
            bits &= (1u32 << available).saturating_sub(1);
        }
    }
    Some(output)
}

/// Milliseconds since the epoch. A clock set before 1970 reads as zero rather
/// than panicking a request thread: every deadline then reads as already
/// passed, and the request fails closed.
fn now_ms() -> u64 {
    crate::session_wall_now_ms()
}

/// Claim batches of a `total_batches`-batch publication that still lack an
/// upload marker, counting never-claimed batches as unuploaded. A marker at or
/// beyond `total_batches` cannot belong to this declaration's batches, so it
/// is ignored rather than allowed to shrink the estimate.
fn unuploaded_claim_batches(total_batches: u64, uploaded: &std::collections::BTreeSet<u64>) -> u64 {
    total_batches.saturating_sub(uploaded.range(..total_batches).count() as u64)
}

/// The claims a publication PUTs, and the byte total its reservation needs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicationUploadPlan {
    object_ids: std::collections::BTreeSet<[u8; 16]>,
    bytes: u64,
}

fn v3_reservation_matches_plan(bytes: u64, uploads: u64) -> Result<(), CloudError> {
    if bytes == uploads {
        Ok(())
    } else {
        Err(CloudError::Http(
            "reservation differs from upload plan".into(),
        ))
    }
}

/// Split `claims` into the objects this publication uploads and the ones it
/// reuses.
///
/// The Worker debits a reservation's bytes from the account's used bytes for
/// the reservation's whole lifetime, but spends it only on claims it classifies
/// as Upload; a reused object is already counted in used bytes. Reserving the
/// whole closure therefore counted every reused object twice and made a
/// mostly-reused generation need nearly twice its real space. The upload loop
/// PUTs only claims in `object_ids`, so the reserved total and the bytes sent
/// come from this one list and cannot disagree.
fn publication_upload_plan(
    claims: &[client_ops::PublishClaim],
    reused_object_ids: &[[u8; 16]],
) -> Result<PublicationUploadPlan, CloudError> {
    let reused = reused_object_ids
        .iter()
        .collect::<std::collections::BTreeSet<_>>();
    let mut plan = PublicationUploadPlan {
        object_ids: std::collections::BTreeSet::new(),
        bytes: 0,
    };
    for claim in claims {
        if reused.contains(&claim.object_id) || !plan.object_ids.insert(claim.object_id) {
            continue;
        }
        plan.bytes = plan
            .bytes
            .checked_add(claim.wire_len)
            .ok_or_else(|| CloudError::Http("publication byte total overflow".into()))?;
    }
    Ok(plan)
}

/// Replay a stored reservation only if its remaining time covers the work the
/// publication still has left (`publication_replay_required_ms`). Equality
/// replays: the estimate already carries the fixed floor, so a reservation
/// that exactly meets it has every allowance the rule asks for.
fn replayable_publication_reservation(
    reservation: engram_store::PublicationReservationRow,
    now_ms: u64,
    unuploaded_batches: u64,
    head_pages: u64,
) -> Result<engram_store::PublicationReservationRow, CloudError> {
    let remaining_ms = reservation.expires_at.saturating_sub(now_ms);
    let required_ms = publication_replay_required_ms(unuploaded_batches, head_pages);
    if remaining_ms < required_ms {
        return Err(CloudError::PublishRefusal(PublishRefusal {
            kind: PublishRefusalKind::ReservationExpired,
            status: 400,
            code: "reservation_expired".into(),
            detail: format!(
                "stored publication reservation has {remaining_ms}ms remaining; at least {required_ms}ms is required for {unuploaded_batches} unuploaded claim batches and {head_pages} head pages"
            ),
            candidate_object_ids: Vec::new(),
        }));
    }
    Ok(reservation)
}

impl CloudTarget {
    fn client(&self) -> reqwest::blocking::Client {
        self.client
            .get_or_init(|| {
                reqwest::blocking::Client::builder()
                    // A connect that never completes is a publish that never
                    // fails: the total-request timeout does not reliably cover
                    // the connect/pool-checkout phase, so bound it explicitly.
                    .connect_timeout(std::time::Duration::from_secs(20))
                    .timeout(std::time::Duration::from_millis(CLOUD_REQUEST_TIMEOUT_MS))
                    // Pooling is also what keeps a dead socket from outliving
                    // the request that discovered it. A connection killed
                    // without FIN/RST (host sleep/wake) reports nothing, so a
                    // timeout is the only symptom; reqwest returns a connection
                    // to the pool solely on a completed response and drops it
                    // otherwise, so the corpse cannot be handed to the retry.
                    .pool_max_idle_per_host(4)
                    .build()
                    .expect("TLS backend init")
            })
            .clone()
    }

    fn put_publish_object(
        &self,
        object_id: &[u8; 16],
        claim_header: &str,
        wire: Bytes,
        receipt_expires_at: u64,
    ) -> Result<(engram_core::cloud::v3::publish_wire::Stored, u32), CloudError> {
        retry_on_upload(
            &format!("object upload {}", hex(object_id)),
            |at| {
                if claim_receipt_allows_upload(receipt_expires_at, at) {
                    Ok(())
                } else {
                    Err(expired_upload_receipt(receipt_expires_at, at))
                }
            },
            || {
                if !claim_receipt_allows_upload(receipt_expires_at, now_ms()) {
                    return Err(expired_upload_receipt(receipt_expires_at, now_ms()).into());
                }
                let reply = exchange(
                    self.client()
                        .put(format!("{}/o/{}", self.base_url, hex(object_id)))
                        .bearer_auth(self.bearer()?)
                        .header(engram_core::cloud::v3::claim::CLAIM_HEADER, claim_header)
                        .body(wire.clone()),
                )?;
                if reply.status != 200 {
                    let text = reply.error_text();
                    self.maybe_discard_stale_token(reply.status, &text);
                    return Err(AttemptError::UploadReply(
                        CloudError::PublishRefusal(classify_publish_refusal(reply.status, text))
                            .with_publish_candidates(vec![*object_id]),
                    ));
                }
                let stored: engram_core::cloud::v3::publish_wire::Stored =
                    serde_json::from_slice(&reply.body)
                        .map_err(|e| CloudError::Http(format!("invalid upload reply: {e}")))?;
                if !stored.stored {
                    return Err(CloudError::Http("edge did not store object".into()).into());
                }
                Ok(stored)
            },
        )
    }

    /// One send of a device-token POST to an account route family. The caller
    /// decides whether a transport loss may be retried.
    fn post_family_once(
        &self,
        account_id: &[u8; 16],
        family: &str,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, AttemptError> {
        let url = format!("{}/a/{}/{family}", self.base_url, hex(account_id));
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("device route requires minted credentials".into()))?;
        let reply = exchange(
            self.client()
                .post(url)
                .bearer_auth(self.bearer()?)
                .header("content-type", "application/json")
                .header("x-engram-device-pseudonym", hex(&pseudonym))
                .body(body),
        )?;
        if reply.status != 200 {
            let text = reply.error_text();
            self.maybe_discard_stale_token(reply.status, &text);
            return Err(CloudError::Rejected(reply.status, text).into());
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad json: {error}")).into())
    }

    /// One send of an account-JWT POST to an account route family. The caller
    /// decides whether a transport loss may be retried.
    fn post_family_with_account_jwt_once(
        &self,
        account_id: &[u8; 16],
        family: &str,
        body: Vec<u8>,
        attestation: Option<&str>,
    ) -> Result<serde_json::Value, AttemptError> {
        let url = format!("{}/a/{}/{family}", self.base_url, hex(account_id));
        let mut request = self.client().post(url).bearer_auth(&self.jwt).body(body);
        if let Some(attestation) = attestation {
            request = request.header("x-engram-enable-attestation", attestation);
        }
        let reply = exchange(request)?;
        if reply.status != 200 {
            return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| CloudError::Http(format!("bad json: {error}")).into())
    }

    /// Ordinary tail uploads fetch the stored object and compare its exact bytes
    /// with the upload, preserving the tail path's storage verification.
    pub fn put_session_tail(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        upload: crate::session::writer::TailUpload,
    ) -> Result<(), CloudError> {
        if self.session_is_v3(account_id)? {
            return self.put_v3_session_object(account_id, &upload);
        }
        self.put_session_fold_batch(
            account_id,
            account_generation,
            std::slice::from_ref(&upload),
        )?;
        let observed = self
            .get_object(&upload.object_id)?
            .ok_or_else(|| CloudError::Http("session tail PUT readback was absent".into()))?;
        if observed != upload.bytes {
            return Err(CloudError::Equivocation(
                "session tail PUT readback changed the immutable wire binding".into(),
            ));
        }
        Ok(())
    }

    fn put_v3_session_object(
        &self,
        account: [u8; 16],
        upload: &crate::session::writer::TailUpload,
    ) -> Result<(), CloudError> {
        self.put_v3_session_batch(account, std::slice::from_ref(upload), |_| Ok(()))
    }

    fn put_v3_session_batch(
        &self,
        account: [u8; 16],
        uploads: &[crate::session::writer::TailUpload],
        mut accepted: impl FnMut(u64) -> Result<(), CloudError>,
    ) -> Result<(), CloudError> {
        let mut uploads: Vec<_> = uploads.iter().collect();
        uploads.sort_unstable_by_key(|upload| upload.object_id);
        use engram_core::cloud::v3::{
            claim::{ClaimHeader, CLAIM_HEADER},
            session::{Hex, Uploaded},
            session_wire::{Envelope, Reply, Request},
        };
        let runtime = self.session_runtime(account)?;
        let (term, instance) = runtime.lock().expect("device lease").writer()?;
        let session = uploads
            .first()
            .ok_or_else(|| CloudError::Http("empty session batch".into()))?
            .session_ref;
        if uploads.iter().any(|u| u.session_ref != session) {
            return Err(CloudError::Http("mixed session batch".into()));
        }
        let claims = uploads
            .iter()
            .map(|upload| {
                let metadata = engram_core::envelope::parse_header(&upload.bytes)
                    .map_err(|_| CloudError::Http("invalid session object envelope".into()))?;
                Ok(engram_core::client_ops::PublishClaim {
                    object_id: upload.object_id,
                    object_type: metadata.object_type as u8,
                    wire_len: upload.bytes.len() as u64,
                    wire_b3: *blake3::hash(&upload.bytes).as_bytes(),
                })
            })
            .collect::<Result<Vec<_>, CloudError>>()?;
        // Immutable object identities make a lost claim reply replay the same
        // batch, including when the durable fold plan is resumed after restart.
        let mut key = blake3::Hasher::new();
        key.update(b"engram/session-batch/v3");
        key.update(&term.to_le_bytes());
        key.update(&instance);
        for claim in &claims {
            key.update(&claim.object_id);
            key.update(&claim.wire_b3);
        }
        let client_key = key.finalize().as_bytes()[..16].try_into().unwrap();
        let body = serde_json::to_value(Envelope {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            request: Request::ClaimBatch {
                client_key: Hex(client_key),
                claims: claims.clone(),
            },
        })
        .map_err(|e| CloudError::Http(e.to_string()))?;
        let started = std::time::Instant::now();
        let reply: Reply = serde_json::from_value(self.v3_session_request(account, &body)?)
            .map_err(|_| CloudError::Http("invalid session claim reply".into()))?;
        runtime.lock().expect("device lease").traffic(started);
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = reply
        else {
            return Err(CloudError::Http("unexpected claim reply".into()));
        };
        if receipts.len() != uploads.len() {
            return Err(CloudError::Http("invalid claim receipt count".into()));
        }
        accepted(expires_at)?;
        for ((upload, claim), receipt) in uploads.iter().zip(&claims).zip(&receipts) {
            let header = ClaimHeader {
                batch_id: batch_id.0,
                object_type: claim.object_type,
                wire_len: claim.wire_len,
                wire_b3: claim.wire_b3,
                expires_at,
                mac: receipt.0,
            }
            .encode();
            let stored = retrying("v3 session upload", || {
                let reply = exchange(
                    self.client()
                        .put(format!("{}/o/{}", self.base_url, hex(&upload.object_id)))
                        .bearer_auth(self.bearer()?)
                        .header(CLAIM_HEADER, &header)
                        .body(upload.bytes.clone()),
                )?;
                if reply.status != 200 {
                    return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
                }
                serde_json::from_slice::<engram_core::cloud::v3::publish_wire::Stored>(&reply.body)
                    .map_err(|e| CloudError::Http(e.to_string()).into())
            })?;
            if !stored.stored {
                return Err(CloudError::Http("session object was not stored".into()));
            }
            let proof = Uploaded {
                object_id: Hex(upload.object_id),
                batch_id,
                receipt: stored.receipt,
            };
            runtime
                .lock()
                .expect("device lease")
                .receipts
                .insert(upload.object_id, proof);
            let observed = self
                .get_object(&upload.object_id)?
                .ok_or_else(|| CloudError::Http("uploaded session object missing".into()))?;
            if observed != upload.bytes {
                return Err(CloudError::Equivocation(
                    "session object changed during PUT".into(),
                ));
            }
        }
        Ok(())
    }

    /// Renew account claims for the saved object ids, sizes and hashes without
    /// uploading. A fold awaiting publication or settlement must keep its
    /// claims alive so that reclamation cannot remove its objects. Production
    /// renews through `put_session_fold_batch`, which needs the receipt's
    /// expiry too; this header-only form is what the fold tests inspect.
    #[cfg(test)]
    pub fn claim_session_fold_batch(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        uploads: &[crate::session::writer::TailUpload],
    ) -> Result<(String, String), CloudError> {
        self.claim_session_fold_receipt(account_id, account_generation, uploads)
            .map(|receipt| (receipt.receipt_header, receipt.batch_header))
    }

    /// `claim_session_fold_batch`, keeping the receipt's expiry so uploads
    /// can be admitted against it.
    fn claim_session_fold_receipt(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        uploads: &[crate::session::writer::TailUpload],
    ) -> Result<SessionFoldReceipt, CloudError> {
        if self.session_is_v3(account_id)? {
            return Err(CloudError::Rejected(
                409,
                "{\"code\":\"invalid_input\"}".into(),
            ));
        }
        if uploads.is_empty() || uploads.len() > engram_core::cloud::token::MAX_SESSION_CLAIM_BATCH
        {
            return Err(CloudError::Http("session_claim_batch_size_invalid".into()));
        }
        let expires_at = now_ms().saturating_add(10 * 60 * 1000);
        let claims = uploads
            .iter()
            .map(|upload| session_claim_wire(upload, account_generation, expires_at))
            .collect::<Result<Vec<_>, _>>()?;
        let publish_claims: Vec<_> = claims
            .iter()
            .map(|claim| engram_core::client_ops::PublishClaim {
                object_id: claim.object_id,
                object_type: claim.object_type,
                wire_len: claim.wire_len,
                wire_b3: claim.wire_b3,
            })
            .collect();
        let response = self.session_request(
            account_id,
            &serde_json::json!({"operation": "session_claim_batch", "claims": claims}),
        )?;
        let receipt: engram_core::client_ops::ClaimReceipt =
            serde_json::from_value(response.get("claim_receipt").cloned().ok_or_else(|| {
                CloudError::Http("session claim reply omitted claim_receipt".into())
            })?)
            .map_err(|error| {
                CloudError::Http(format!("session claim receipt is malformed: {error}"))
            })?;
        if receipt.domain != engram_core::client_ops::ReceiptDomain::Session
            || receipt.account_id != account_id
            || receipt.account_generation != u64::from(account_generation)
            || receipt.batch_seq != uploads.iter().map(|upload| upload.claim_seq).max().unwrap()
            || receipt.claims_b3 != engram_core::client_ops::publish_claims_digest(&publish_claims)
        {
            return Err(CloudError::Http(
                "session claim receipt does not match the requested fold".into(),
            ));
        }
        Ok(SessionFoldReceipt {
            receipt_header: engram_core::jwt::b64url_encode(
                &serde_json::to_vec(&receipt).map_err(|e| CloudError::Http(e.to_string()))?,
            ),
            batch_header: engram_core::jwt::b64url_encode(
                &serde_json::to_vec(&publish_claims)
                    .map_err(|e| CloudError::Http(e.to_string()))?,
            ),
            expires_at: receipt.expires_at,
        })
    }

    /// Upload a fold's objects without fetching them back. Before making these
    /// objects live, account settlement checks their stored sizes and hashes
    /// with R2 HEAD requests, avoiding redundant record-payload downloads.
    ///
    /// The Worker signs a session receipt for at most three minutes
    /// (`MAX_EDGE_UPLOAD_MS`), and a fold can PUT hundreds of objects, each
    /// allowed a two-minute request and eight attempts, so one receipt cannot
    /// cover them. No attempt starts on a receipt with less than one request's
    /// timeout left: the batch is claimed again first, which renews the claims
    /// and returns a fresh receipt for the same objects (an identical claim is
    /// an idempotent replay). A PUT therefore never dies mid-transfer as
    /// `claim_receipt_expired`.
    pub fn put_session_fold_batch(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        uploads: &[crate::session::writer::TailUpload],
    ) -> Result<(), CloudError> {
        self.put_session_fold_batch_with_acceptance(account_id, account_generation, uploads, |_| {
            Ok(())
        })
    }

    /// Persist accepted claim coverage before the first PUT and every receipt
    /// renewal. A failed upload must not hide its already accepted claims from
    /// recovery's timer. The returned receipt expiry is a conservative lower
    /// bound on claim coverage, even when upload admission is shorter lived.
    pub fn put_session_fold_batch_with_acceptance(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        uploads: &[crate::session::writer::TailUpload],
        mut accepted: impl FnMut(u64) -> Result<(), CloudError>,
    ) -> Result<(), CloudError> {
        if self.session_is_v3(account_id)? {
            return self.put_v3_session_batch(account_id, uploads, accepted);
        }
        let mut receipt =
            self.claim_session_fold_receipt(account_id, account_generation, uploads)?;
        accepted(receipt.expires_at)?;
        for upload in uploads {
            let url = format!("{}/o/{}", self.base_url, hex(&upload.object_id));
            let body = Bytes::copy_from_slice(&upload.bytes);
            retry_on_upload(
                "session fold PUT",
                |_| Ok(()),
                || {
                    if !session_receipt_admits_upload(receipt.expires_at, now_ms()) {
                        receipt = self.claim_session_fold_receipt(
                            account_id,
                            account_generation,
                            uploads,
                        )?;
                        accepted(receipt.expires_at)?;
                        if !session_receipt_admits_upload(receipt.expires_at, now_ms()) {
                            return Err(CloudError::Http(format!(
                            "a fresh session claim receipt expires at {}, too soon for one upload",
                            receipt.expires_at
                        ))
                            .into());
                        }
                    }
                    let reply = exchange(
                        self.client()
                            .put(&url)
                            .bearer_auth(self.bearer()?)
                            .header("x-engram-claim-receipt", &receipt.receipt_header)
                            .header("x-engram-claim-domain", "session")
                            .header("x-engram-claim-batch", &receipt.batch_header)
                            .body(body.clone()),
                    )?;
                    if reply.status != 200 {
                        return Err(AttemptError::UploadReply(CloudError::Rejected(
                            reply.status,
                            reply.error_text(),
                        )));
                    }
                    Ok(())
                },
            )?;
        }
        Ok(())
    }

    pub fn declare_session_index(
        &self,
        ks: &crate::keystore::Keystore,
        session_ref: [u8; 16],
        index_id: [u8; 16],
        index: &engram_core::commit::SessionIndex,
    ) -> Result<(), CloudError> {
        if self.session_is_v3(ks.account_id)? {
            use engram_core::cloud::v3::{
                idset,
                session_wire::{IndexKind, Request},
            };
            // Finalize has an exact replay rule. Probe it first so recovery
            // never re-declares an index finalized before a lost reply.
            if self
                .session_index_v3(
                    ks.account_id,
                    session_ref,
                    Request::IndexFinalize {
                        index_id: engram_core::cloud::v3::session::Hex(index_id),
                    },
                )
                .is_ok()
            {
                return Ok(());
            }
            let runtime = self.session_runtime(ks.account_id)?;
            let runtime = runtime.lock().expect("device lease");
            let proof = runtime
                .receipts
                .get(&index_id)
                .cloned()
                .ok_or_else(|| CloudError::Http("index upload receipt missing".into()))?;
            drop(runtime);
            let mut members: Vec<_> = index.entries.iter().map(|e| e.obj.object_id).collect();
            members.sort_unstable();
            return self.session_index_v3(
                ks.account_id,
                session_ref,
                Request::IndexDeclare {
                    index: proof,
                    kind: match index.level {
                        engram_core::commit::SessionIndexLevel::Leaf => IndexKind::Leaf,
                        engram_core::commit::SessionIndexLevel::Super => IndexKind::Super,
                    },
                    count: members
                        .len()
                        .try_into()
                        .map_err(|_| CloudError::Http("index too large".into()))?,
                    digest: engram_core::cloud::v3::session::Hex(idset::content_digest(&members)),
                },
            );
        }
        use ed25519_dalek::Signer;
        use engram_core::cloud::rows::{IndexLevel, IndexRegistration, SignedIndexDeclaration};
        let mut ids: Vec<_> = index
            .entries
            .iter()
            .map(|entry| entry.obj.object_id)
            .collect();
        ids.sort_unstable();
        if ids.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CloudError::Http("index_child_duplicate".into()));
        }
        let mut digest = blake3::Hasher::new();
        for id in ids {
            digest.update(&id);
        }
        let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut declaration = SignedIndexDeclaration {
            registration: IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id,
                level: match index.level {
                    engram_core::commit::SessionIndexLevel::Leaf => IndexLevel::Leaf,
                    engram_core::commit::SessionIndexLevel::Super => IndexLevel::Super,
                },
                child_count: index.entries.len() as u64,
                set_digest: *digest.finalize().as_bytes(),
                finalized: false,
            },
            signer_pubkey: key.verifying_key().to_bytes(),
            signature: [0; 64],
        };
        declaration.signature = key
            .sign(&declaration.signing_bytes(&ks.account_id, &session_ref))
            .to_bytes();
        self.post_session_index(ks, session_ref, index_id, "declare", declaration.encode())
    }

    pub fn finalize_session_index(
        &self,
        ks: &crate::keystore::Keystore,
        session_ref: [u8; 16],
        index_id: [u8; 16],
        index: &engram_core::commit::SessionIndex,
    ) -> Result<(), CloudError> {
        if self.session_is_v3(ks.account_id)? {
            use engram_core::cloud::v3::{idset, session::Hex, session_wire::Request};
            if self
                .session_index_v3(
                    ks.account_id,
                    session_ref,
                    Request::IndexFinalize {
                        index_id: Hex(index_id),
                    },
                )
                .is_ok()
            {
                return Ok(());
            }
            let mut members: Vec<_> = index.entries.iter().map(|e| e.obj.object_id).collect();
            members.sort_unstable();
            for (chunk, members) in members.chunks(idset::IDSET_CHUNK_IDS).enumerate() {
                let runtime = self.session_runtime(ks.account_id)?;
                let runtime = runtime.lock().expect("device lease");
                let receipts = members
                    .iter()
                    .filter_map(|id| runtime.receipts.get(id).cloned())
                    .collect();
                drop(runtime);
                self.session_index_v3(
                    ks.account_id,
                    session_ref,
                    Request::IndexChunk {
                        index_id: Hex(index_id),
                        chunk: chunk as u32,
                        members: members.iter().copied().map(Hex).collect(),
                        receipts,
                    },
                )?;
            }
            return self.session_index_v3(
                ks.account_id,
                session_ref,
                Request::IndexFinalize {
                    index_id: Hex(index_id),
                },
            );
        }
        use engram_core::cloud::rows::{IndexChild, IndexChildKind, INDEX_ROWS_PER_CHUNK};
        let children: Vec<_> = index
            .entries
            .iter()
            .map(|entry| IndexChild {
                child_id: entry.obj.object_id,
                kind: match entry.kind {
                    engram_core::commit::SessionIndexChildKind::Slab => IndexChildKind::Slab,
                    engram_core::commit::SessionIndexChildKind::HeaderArchive => {
                        IndexChildKind::HeaderArchive
                    }
                    engram_core::commit::SessionIndexChildKind::LeafIndex => {
                        IndexChildKind::LeafIndex
                    }
                },
            })
            .collect();
        for chunk in children.chunks(INDEX_ROWS_PER_CHUNK) {
            self.post_session_index(
                ks,
                session_ref,
                index_id,
                "chunk",
                session_index_chunk(chunk)?,
            )?;
        }
        self.post_session_index(
            ks,
            session_ref,
            index_id,
            "finalize",
            engram_core::cloud::rows::encode_index_finalize(),
        )
    }

    fn session_index_v3(
        &self,
        account: [u8; 16],
        session: [u8; 16],
        request: engram_core::cloud::v3::session_wire::Request,
    ) -> Result<(), CloudError> {
        use engram_core::cloud::v3::{
            session::Hex,
            session_wire::{Envelope, Reply},
        };
        let runtime = self.session_runtime(account)?;
        let (term, instance) = runtime.lock().expect("device lease").writer()?;
        let body = serde_json::to_value(Envelope {
            session_ref: Hex(session),
            term,
            instance_id: Hex(instance),
            request,
        })
        .map_err(|e| CloudError::Http(e.to_string()))?;
        let started = std::time::Instant::now();
        let reply: Reply = serde_json::from_value(self.v3_session_request(account, &body)?)
            .map_err(|e| CloudError::Http(e.to_string()))?;
        if !matches!(
            reply,
            Reply::IndexDeclared | Reply::IndexChunkStored | Reply::IndexFinalized
        ) {
            return Err(CloudError::Http("unexpected index reply".into()));
        }
        runtime.lock().expect("device lease").traffic(started);
        Ok(())
    }

    fn post_session_index(
        &self,
        ks: &crate::keystore::Keystore,
        session: [u8; 16],
        id: [u8; 16],
        operation: &str,
        bytes: Vec<u8>,
    ) -> Result<(), CloudError> {
        let url = format!(
            "{}/a/{}/session-index/{}/{}/{operation}",
            self.base_url,
            hex(&ks.account_id),
            hex(&session),
            hex(&id)
        );
        let bytes = Bytes::from(bytes);
        retrying("session index registration", || {
            let reply = exchange(
                self.client()
                    .post(&url)
                    .bearer_auth(self.bearer()?)
                    .header("content-type", "application/octet-stream")
                    .header("x-engram-device-pseudonym", hex(&ks.device_pseudonym))
                    .body(bytes.clone()),
            )?;
            if reply.status != 200 {
                return Err(CloudError::Rejected(reply.status, reply.error_text()).into());
            }
            Ok(())
        })
    }

    /// Read the calling device's published head (manifest id and head hash)
    /// from `/state`: the readback that decides whether a head commit landed.
    pub fn read_publish_head(
        &self,
        account_id: &[u8; 16],
        device_pseudonym: &[u8; 16],
    ) -> Result<ObservedHead, CloudError> {
        let state = self.state_for_device(account_id, device_pseudonym, "publish head readback")?;
        let observed = state.get("calling_device_head").ok_or_else(|| {
            CloudError::InvalidStateReply("state omitted calling_device_head".into())
        })?;
        if observed.is_null() {
            return Ok((None, None));
        }
        let observed = Some(observed);
        let observed_manifest = observed
            .and_then(|value| value.get("manifest_id"))
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_array);
        let observed_hash = observed
            .and_then(|value| value.get("head_hash"))
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_32);
        if observed_manifest.is_none() || observed_hash.is_none() {
            return Err(CloudError::InvalidStateReply(
                "state carried a malformed device head".into(),
            ));
        }
        Ok((observed_manifest, observed_hash))
    }

    /// Publish only new objects; reuse is proved against the reserved sources.
    /// Exact claim replies and individual upload receipts survive interruption.
    fn publish(
        &self,
        _device_key: &ed25519_dalek::SigningKey,
        p: &PublishArgs<'_>,
    ) -> Result<(serde_json::Value, (u64, [u8; 16])), CloudError> {
        use engram_core::cloud::v3::{
            claim::ClaimHeader,
            publication::{self, Counts, Declaration, Entry, Page, Upload},
            publish_wire::{self, Begin, Envelope, Reply, Request, Source},
            session::Hex,
        };
        let started = std::time::Instant::now();
        let commit_started = std::cell::Cell::new(false);
        let commit_requests = std::cell::Cell::new(0u64);
        let commit_pages = std::cell::Cell::new(0u64);
        let commit_round_trip_ms = std::cell::Cell::new(0u128);
        let log_success = |counts: &PublishUploadCounts| {
            eprintln!("engram: v3 publish committed requests={} pages={} uploaded_bytes={} elapsed_ms={} round_trip_ms={}",
                commit_requests.get(),commit_pages.get(),counts.transferred_bytes,started.elapsed().as_millis(),commit_round_trip_ms.get());
        };
        let invalid = |error: &dyn std::fmt::Display| CloudError::Http(error.to_string());
        let mut declaration = p.declaration.clone();
        declaration.normalize();
        declaration
            .validate()
            .map_err(|e| CloudError::Http(e.into()))?;
        let manifest_wire = std::fs::read(p.staging_dir.join(hex(&p.new_head.object_id)))
            .map_err(|e| CloudError::StagingMissing(e.to_string()))?;
        let mut all_claims = declaration.closure.clone();
        all_claims.push(client_ops::PublishClaim {
            object_id: p.new_head.object_id,
            object_type: engram_core::envelope::ObjectType::Manifest as u8,
            wire_len: manifest_wire.len() as u64,
            wire_b3: *blake3::hash(&manifest_wire).as_bytes(),
        });
        let plan = publication_upload_plan(&all_claims, &p.reused_object_ids)?;
        let mut claims: Vec<_> = all_claims
            .into_iter()
            .filter(|c| plan.object_ids.contains(&c.object_id))
            .collect();
        claims.sort_by_key(|c| c.object_id);
        let batches = claims.len().div_ceil(V3_PUBLISH_CLAIM_CAP) as u64;
        // Upload-receipt data has a fixed-width encoding, so commit work can
        // be calculated before any PUT returns its MAC.
        let head_pages =
            (8 + declaration.entries.len() * 21
                + declaration.support.len() * 16
                + claims.len() * 89)
                .div_ceil(publication::PAGE_MAX - publication::PAGE_HEADER) as u64;
        let mut counts = PublishUploadCounts {
            reused_objects: p.reused_object_ids.len() as u64,
            ..Default::default()
        };
        let head_landing = || {
            let (manifest, hash) = self.read_publish_head(&p.account_id, &p.device_pseudonym)?;
            match classify_head_readback(
                p.expected_head.as_ref().map(|h| h.object_id),
                p.new_head.object_id,
                p.commit_hash,
                manifest,
                hash,
            ) {
                HeadReadbackClassification::Landed => Ok(Landing::Landed),
                HeadReadbackClassification::NotLanded => Ok(Landing::NotLanded),
                HeadReadbackClassification::Equivocation => Err(CloudError::Equivocation(
                    "unexpected publication head".into(),
                )),
            }
        };
        if matches!(head_landing()?, Landing::Landed) {
            counts.resumed_objects = claims.len() as u64;
            counts.resumed_bytes = plan.bytes;
            log_success(&counts);
            return Ok((publish_success_response(p.rank, counts), p.journal_cursor));
        }
        let url = format!("{}/a/{}/publish", self.base_url, hex(&p.account_id));
        let once = |body: Bytes, binary: bool| -> Result<Reply, AttemptError> {
            let mut request = self.client().post(&url).bearer_auth(self.bearer()?);
            request = if binary {
                request
                    .header("content-type", "application/octet-stream")
                    .header(
                        publish_wire::PAGE_OPERATION_HEADER,
                        publish_wire::PAGE_OPERATION,
                    )
            } else {
                request.header("content-type", "application/json")
            };
            let at = std::time::Instant::now();
            let exchanged = exchange(request.body(body));
            if commit_started.get() {
                commit_requests.set(commit_requests.get() + 1);
                commit_pages.set(commit_pages.get() + u64::from(binary));
                commit_round_trip_ms.set(commit_round_trip_ms.get() + at.elapsed().as_millis());
            }
            let reply = exchanged?;
            if reply.status != 200 {
                let text = reply.error_text();
                self.maybe_discard_stale_token(reply.status, &text);
                return Err(CloudError::PublishRefusal(classify_publish_refusal(
                    reply.status,
                    text,
                ))
                .into());
            }
            serde_json::from_slice(&reply.body)
                .map_err(|e| CloudError::Http(format!("invalid v3 publish reply: {e}")).into())
        };
        let encode = |request: Request| {
            serde_json::to_vec(&Envelope {
                control_head: Hex(p.control_head),
                request,
            })
            .map(Bytes::from)
            .map_err(|e| invalid(&e))
        };
        let post = |request: Request| {
            let candidates = match &request {
                Request::ClaimBatch { claims, .. } => claims.iter().map(|c| c.object_id).collect(),
                _ => p.reused_object_ids.clone(),
            };
            let body = encode(request)?;
            retrying("v3 publish", || once(body.clone(), false))
                .map_err(|e| e.with_publish_candidates(candidates))
        };
        let sources: Vec<Source> = match p
            .store
            .publication_sources(p.pub_id)
            .map_err(|e| invalid(&e))?
        {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| invalid(&e))?,
            None => {
                let sources = p
                    .store
                    .newest_publication_head()
                    .map_err(|e| invalid(&e))?
                    .map(|h| Source {
                        device: Hex(p.device_pseudonym),
                        rank: h.device_seq,
                    })
                    .into_iter()
                    .collect::<Vec<_>>();
                p.store
                    .put_publication_sources(
                        p.pub_id,
                        &serde_json::to_vec(&sources).map_err(|e| invalid(&e))?,
                    )
                    .map_err(|e| invalid(&e))?;
                sources
            }
        };
        let reservation = match p
            .store
            .publication_reservation(p.pub_id)
            .map_err(|e| invalid(&e))?
        {
            Some(r) => {
                let uploaded = p
                    .store
                    .publication_uploaded_claim_batches(p.pub_id)
                    .map_err(|e| invalid(&e))?;
                let at = if p.test_lapse_stored_reservation {
                    r.expires_at
                } else {
                    now_ms()
                };
                replayable_publication_reservation(
                    r,
                    at,
                    unuploaded_claim_batches(batches, &uploaded),
                    head_pages,
                )?
            }
            None => {
                let r = engram_store::PublicationReservationRow {
                    pub_id: p.pub_id,
                    bytes: plan.bytes,
                    expires_at: now_ms().saturating_add(if p.test_expire_after_reserve {
                        100
                    } else {
                        publication_reservation_lifetime_ms(batches, head_pages)?
                    }),
                };
                p.store
                    .put_publication_reservation(&r)
                    .map_err(|e| invalid(&e))?;
                r
            }
        };
        v3_reservation_matches_plan(reservation.bytes, plan.bytes)?;
        if !p
            .store
            .publication_reserved(p.pub_id)
            .map_err(|e| invalid(&e))?
        {
            if post(Request::Reserve {
                pub_id: Hex(p.pub_id),
                bytes: reservation.bytes,
                expires_at: reservation.expires_at,
                sources,
            })? != (Reply::Reserved {
                pub_id: Hex(p.pub_id),
            }) {
                return Err(CloudError::Http("invalid reserve reply".into()));
            }
            p.store
                .mark_publication_reserved(p.pub_id)
                .map_err(|e| invalid(&e))?;
        }
        if let Some(progress) = p.progress {
            progress(PublishProgress::Reserved {
                generation: p.rank,
                expires_at_ms: reservation.expires_at,
                total_batches: batches,
            });
        }
        if p.test_expire_after_reserve {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
        let durable = p
            .store
            .publication_claim_batches(p.pub_id)
            .map_err(|e| invalid(&e))?
            .into_iter()
            .map(|b| (b.batch_seq, b))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut receipts = p
            .store
            .publication_upload_receipts(p.pub_id)
            .map_err(|e| invalid(&e))?;
        let mut uploads = Vec::new();
        for (seq, batch) in claims.chunks(V3_PUBLISH_CLAIM_CAP).enumerate() {
            let seq = seq as u64;
            let reply: Reply = if let Some(row) = durable.get(&seq) {
                let saved: Vec<client_ops::PublishClaim> =
                    serde_json::from_slice(&row.claims_json).map_err(|e| invalid(&e))?;
                if saved != batch {
                    return Err(CloudError::Http("durable claims differ from plan".into()));
                }
                serde_json::from_slice(&row.reply_json).map_err(|e| invalid(&e))?
            } else {
                let reply = post(Request::ClaimBatch {
                    pub_id: Hex(p.pub_id),
                    batch_seq: seq,
                    claims: batch.to_vec(),
                })?;
                p.store
                    .put_publication_claim_batch(&engram_store::PublicationClaimBatchRow {
                        pub_id: p.pub_id,
                        batch_seq: seq,
                        claims_json: serde_json::to_vec(batch).map_err(|e| invalid(&e))?,
                        reply_json: serde_json::to_vec(&reply).map_err(|e| invalid(&e))?,
                    })
                    .map_err(|e| invalid(&e))?;
                reply
            };
            let Reply::Claimed {
                batch_id,
                expires_at,
                receipts: claim_receipts,
            } = reply
            else {
                return Err(CloudError::Http("invalid claim reply".into()));
            };
            if claim_receipts.len() != batch.len() {
                return Err(CloudError::Http("claim receipt count differs".into()));
            }
            if let Some(progress) = p.progress {
                progress(PublishProgress::Claimed {
                    generation: p.rank,
                    claimed: seq + 1,
                });
            }
            for (claim, mac) in batch.iter().zip(claim_receipts) {
                let receipt = if let Some(receipt) = receipts.get(&claim.object_id) {
                    counts.resumed_objects += 1;
                    counts.resumed_bytes += claim.wire_len;
                    *receipt
                } else {
                    let wire = if claim.object_id == p.new_head.object_id {
                        manifest_wire.clone()
                    } else {
                        std::fs::read(p.staging_dir.join(hex(&claim.object_id)))
                            .map_err(|e| CloudError::StagingMissing(e.to_string()))?
                    };
                    if wire.len() as u64 != claim.wire_len
                        || blake3::hash(&wire).as_bytes() != &claim.wire_b3
                    {
                        return Err(CloudError::Http("staged object differs from claim".into()));
                    }
                    let wire = Bytes::from(wire);
                    let header = ClaimHeader {
                        batch_id: batch_id.0,
                        object_type: claim.object_type,
                        wire_len: claim.wire_len,
                        wire_b3: claim.wire_b3,
                        expires_at,
                        mac: mac.0,
                    }
                    .encode();
                    let (stored, retries) =
                        self.put_publish_object(&claim.object_id, &header, wire, expires_at)?;
                    p.store
                        .put_publication_upload_receipt(p.pub_id, claim.object_id, stored.receipt.0)
                        .map_err(|e| invalid(&e))?;
                    receipts.insert(claim.object_id, stored.receipt.0);
                    counts.transferred_objects += 1;
                    counts.transferred_bytes += claim.wire_len;
                    counts.object_upload_retries += u64::from(retries);
                    if p.test_stop_after_first_upload {
                        return Err(CloudError::Http(
                            "test stop after first confirmed upload".into(),
                        ));
                    }
                    stored.receipt.0
                };
                uploads.push(Upload {
                    claim: claim.clone(),
                    batch_id: batch_id.0,
                    receipt,
                });
            }
            p.store
                .mark_publication_claim_batch_uploaded(p.pub_id, seq, now_ms())
                .map_err(|e| invalid(&e))?;
            if let Some(progress) = p.progress {
                progress(PublishProgress::Uploaded {
                    generation: p.rank,
                    uploaded: seq + 1,
                });
            }
        }
        uploads.sort_by_key(|u| u.claim.object_id);
        let entries = declaration
            .entries
            .iter()
            .map(|e| {
                let disposition = match &e.disposition {
                    client_ops::PublicationDisposition::Captured => 0,
                    client_ops::PublicationDisposition::Skipped(_) => 1,
                    client_ops::PublicationDisposition::Excluded(_) => 2,
                };
                let mut members: Vec<_> = declaration
                    .support
                    .iter()
                    .filter(|s| s.entry_pseudonym == e.entry_pseudonym)
                    .map(|s| s.object_id)
                    .collect();
                members.sort();
                members.dedup();
                Entry {
                    pseudonym: e.entry_pseudonym,
                    disposition,
                    members,
                }
            })
            .collect::<Vec<_>>();
        let counts_wire = Counts {
            entries: entries.len() as u64,
            members: entries.iter().map(|e| e.members.len() as u64).sum(),
            uploads: uploads.len() as u64,
        };
        let stream = Declaration { entries, uploads }
            .encode()
            .map_err(|_| CloudError::Http("invalid declaration".into()))?;
        let pages = stream
            .chunks(publication::PAGE_MAX - publication::PAGE_HEADER)
            .enumerate()
            .map(|(i, chunk)| {
                Page {
                    pub_id: p.pub_id,
                    page_index: i as u64,
                    control_head: p.control_head,
                    payload: chunk.to_vec(),
                }
                .encode()
                .map_err(|_| CloudError::Http("invalid page".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let commitment = publication::commitment(
            p.pub_id,
            p.device_pseudonym,
            p.rank,
            counts_wire,
            p.control_head,
            &pages,
        )
        .map_err(|_| CloudError::Http("invalid commitment".into()))?;
        commit_started.set(true);
        if post(Request::CommitBegin(Begin {
            pub_id: Hex(p.pub_id),
            device: Hex(p.device_pseudonym),
            rank: p.rank,
            manifest_id: Hex(p.new_head.object_id),
            expected_manifest_id: p.expected_head.as_ref().map(|h| Hex(h.object_id)),
            head_hash: Hex(p.commit_hash),
            entry_count: counts_wire.entries,
            member_count: counts_wire.members,
            upload_count: counts_wire.uploads,
            page_count: pages.len() as u64,
            commitment: Hex(commitment),
        }))? != Reply::Staged
        {
            return Err(CloudError::Http("invalid begin reply".into()));
        }
        for page in pages {
            if retrying("v3 commit page", || once(Bytes::from(page.clone()), true))?
                != Reply::Staged
            {
                return Err(CloudError::Http("invalid page reply".into()));
            }
        }
        let commit = encode(Request::Commit {
            pub_id: Hex(p.pub_id),
            device: Hex(p.device_pseudonym),
            rank: p.rank,
            manifest_id: Hex(p.new_head.object_id),
            head_hash: Hex(p.commit_hash),
        })?;
        match fenced_write("v3 commit", || once(commit.clone(), false), head_landing)
            .map_err(|e| e.with_publish_candidates(p.reused_object_ids.clone()))?
        {
            Fenced::Answered(Reply::HeadCasCommitted { manifest_id, rank })
                if manifest_id.0 == p.new_head.object_id && rank == p.rank => {}
            Fenced::LandedUnanswered => {}
            _ => return Err(CloudError::Http("invalid commit reply".into())),
        }
        if !matches!(head_landing()?, Landing::Landed) {
            return Err(CloudError::CasNotLanded);
        }
        log_success(&counts);
        let mut response = publish_success_response(p.rank, counts);
        response["reservedBytes"] = serde_json::json!(reservation.bytes);
        Ok((response, p.journal_cursor))
    }

    /// Publish the account's genesis record through the human-authorized v2
    /// lifecycle family, then classify the result with the sealed sync read.
    pub fn publish_genesis(
        &self,
        account_id: [u8; 16],
        device_key: &ed25519_dalek::SigningKey,
        genesis_wire: Vec<u8>,
        quota_bytes: u64,
    ) -> Result<serde_json::Value, CloudError> {
        if quota_bytes == 0 {
            return Err(CloudError::Http(
                "genesis quota_bytes must be positive".into(),
            ));
        }
        let record = engram_core::control::record_from_bytes(&genesis_wire)
            .ok_or_else(|| CloudError::Http("genesis control record is malformed".into()))?;
        if record.seq != 0 || record.parent != [0; 32] {
            return Err(CloudError::Http(
                "genesis control record has a non-genesis sequence or parent".into(),
            ));
        }
        let device = match record.body {
            engram_core::control::RecordBody::Genesis {
                account_id: named_account,
                device_pseudonym,
                ..
            } if named_account == account_id => device_pseudonym,
            _ => {
                return Err(CloudError::Http(
                    "genesis control record names a different account".into(),
                ))
            }
        };
        let control_head = engram_core::control::record_hash(&record);
        let body = serde_json::to_vec(&serde_json::json!({
            "operation": "genesis_create",
            "account_generation": 0,
            "quota_bytes": quota_bytes,
            "control_head": control_head,
            "control_record": genesis_wire,
            "device": device,
        }))
        .map_err(|error| CloudError::Http(error.to_string()))?;
        // Fenced: a second genesis is refused as `genesis_exists`
        // (lifecycle_routes.rs:lifecycle_effects). After a lost reply the
        // sealed sync read decides: the genesis head means it landed, and
        // `device_not_enrolled` proves it did not, because genesis binds this
        // device's key and /sync refuses only an unbound key that way
        // (sync_routes.rs:sync).
        let mutation = fenced_write(
            "genesis",
            || {
                self.post_family_with_account_jwt_once(
                    &account_id,
                    "lifecycle",
                    body.clone(),
                    self.attestation.as_deref(),
                )
            },
            || match self.sync_state_for_device(account_id, device_key.to_bytes()) {
                Ok(state) if state.current_head == control_head => Ok(Landing::Landed),
                Ok(_) => Err(CloudError::Http(
                    "sealed sync reports a control head other than this genesis".into(),
                )),
                Err(CloudError::Rejected(403, body))
                    if typed_refusal_code(&body).as_deref() == Some("device_not_enrolled") =>
                {
                    Ok(Landing::NotLanded)
                }
                Err(error) => Err(error),
            },
        );
        settle_by_readback(
            "genesis lifecycle mutation",
            "sealed sync",
            mutation,
            self.sync_state_for_device(account_id, device_key.to_bytes()),
            |state| state.current_head == control_head,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_reservation_bytes_must_match_the_upload_plan() {
        assert!(v3_reservation_matches_plan(100, 100).is_ok());
        assert!(v3_reservation_matches_plan(99, 100).is_err());
        assert!(v3_reservation_matches_plan(101, 100).is_err());
    }

    #[test]
    fn v3_claim_batches_are_bounded_at_4096() {
        let ids = vec![[1u8; 16]; 4097];
        let sizes: Vec<_> = ids.chunks(V3_PUBLISH_CLAIM_CAP).map(<[_]>::len).collect();
        assert_eq!(sizes, vec![4096, 1]);
    }
    use std::io::{Read, Write};
    use std::net::TcpListener;

    enum UploadReply {
        Http(u16, &'static str),
        Disconnect,
    }

    fn read_http_request(stream: &mut std::net::TcpStream) {
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut request = Vec::new();
        let mut content_length = None;
        loop {
            let mut chunk = [0u8; 4096];
            let received = stream.read(&mut chunk).unwrap();
            assert!(received > 0, "the fixture client must send a request");
            request.extend_from_slice(&chunk[..received]);
            if content_length.is_none() {
                if let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&request[..header_end]).unwrap();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    content_length = Some((header_end + 4, length));
                }
            }
            if content_length.is_some_and(|(body_start, length)| {
                request.len() >= body_start.saturating_add(length)
            }) {
                return;
            }
        }
    }

    fn upload_server(replies: Vec<UploadReply>) -> (CloudTarget, std::thread::JoinHandle<usize>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut attempts = 0;
            for reply in replies {
                let mut stream = accept_test_connection(&listener);
                attempts += 1;
                read_http_request(&mut stream);
                match reply {
                    UploadReply::Http(status, body) => {
                        let reason = if status == 200 { "OK" } else { "Failure" };
                        write!(
                            stream,
                            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .unwrap();
                    }
                    UploadReply::Disconnect => {
                        stream.shutdown(std::net::Shutdown::Both).unwrap();
                    }
                }
            }
            attempts
        });
        (
            CloudTarget::new(format!("http://{address}"), "test-jwt".into(), None),
            server,
        )
    }

    #[test]
    fn wrapper_put_preserves_purge_followup_pending_conflict() {
        let (target, server) = upload_server(vec![UploadReply::Http(
            409,
            r#"{"code":"purge_followup_pending","cleanupUntilMs":1704110700000}"#,
        )]);
        let error = target.put_wrapper(&[0xab; 32], b"wrapper").unwrap_err();
        assert!(
            matches!(&error, CloudError::Rejected(409, body)
            if body.contains("purge_followup_pending")),
            "{error:?}"
        );
        assert!(error.is_purge_followup_pending(), "{error:?}");
        assert_eq!(error.purge_cleanup_until_ms(), Some(1_704_110_700_000));
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 1);
    }

    #[test]
    fn purge_cleanup_message_renders_deadline_or_bounded_fallback() {
        assert_eq!(
            purge_cleanup_message(Some(1_704_110_700_000)),
            "Cloud cleanup from the purge can finish after 12:05 UTC on 1 Jan; try re-enabling backup after that. Final cleanup can start then, and a retry soon after usually works."
        );
        assert_eq!(
            purge_cleanup_message(Some(1_704_110_700_001)),
            "Cloud cleanup from the purge can finish after 12:06 UTC on 1 Jan; try re-enabling backup after that. Final cleanup can start then, and a retry soon after usually works."
        );
        let fallback = "Cloud cleanup from the purge finishes within about 48 hours; re-enabling backup works after that.";
        assert_eq!(purge_cleanup_message(None), fallback);
        assert_eq!(purge_cleanup_message(Some(u64::MAX)), fallback);
        let old_worker = CloudError::Rejected(409, r#"{"code":"purge_followup_pending"}"#.into());
        assert!(old_worker.is_purge_followup_pending());
        assert_eq!(
            purge_cleanup_message(old_worker.purge_cleanup_until_ms()),
            fallback
        );
    }

    #[test]
    fn purge_followup_refusal_requires_a_typed_conflict() {
        for (status, body) in [
            (403, r#"{"code":"purge_followup_pending"}"#),
            (409, r#"{"code":"another_conflict"}"#),
            (409, r#"{"detail":"purge_followup_pending"}"#),
            (409, "purge_followup_pending"),
        ] {
            assert!(!CloudError::Rejected(status, body.into()).is_purge_followup_pending());
        }
    }

    #[test]
    fn wrapper_put_retries_internal_error_then_succeeds() {
        let (target, server) = upload_server(vec![
            UploadReply::Http(500, r#"{"code":"internal_error"}"#),
            UploadReply::Http(200, "exists"),
        ]);
        target.put_wrapper(&[0xab; 32], b"wrapper").unwrap();
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 2);
    }

    fn put_test_object(target: &CloudTarget) -> Result<u32, CloudError> {
        target
            .put_publish_object(
                &[0xA1; 16],
                "receipt",
                Bytes::from_static(b"wire"),
                now_ms().saturating_add(EDGE_UPLOAD_ADMISSION_MARGIN_MS + 60_000),
            )
            .map(|(_, retries)| retries)
    }

    /// The reply body as the bounded error text production records, or an
    /// empty string if the body cannot be read.
    fn error_body(response: reqwest::blocking::Response) -> String {
        response.text().map(bounded_error_text).unwrap_or_default()
    }

    fn response_with_body(body: &str) -> reqwest::blocking::Response {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let body = body.as_bytes().to_vec();
        let server = std::thread::spawn(move || {
            let mut stream = accept_test_connection(&listener);
            // The request is read only to drain it; the double answers the same
            // body whatever was asked. A short read is fine here, an empty one
            // means the client never sent anything and the fixture is broken.
            let mut request = [0u8; 1024];
            let received = stream.read(&mut request).unwrap();
            assert!(received > 0, "the fixture client must send a request");
            write!(
                stream,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        });

        let response = reqwest::blocking::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}"))
            .send()
            .unwrap();
        engram_worker_harness::join_test_thread(server).unwrap();
        response
    }

    #[test]
    fn agent_sync_http_contract_binary_mutations_and_reads() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for (method, path, payload, status, response) in [
                (
                    "POST",
                    "identity-log/append",
                    Some(vec![0, 255, 1]),
                    "200 OK",
                    r#"{"position":1,"replayed":false}"#,
                ),
                (
                    "GET",
                    "identity-log?after=0&limit=128",
                    None,
                    "200 OK",
                    r#"{"head":0,"entries":[]}"#,
                ),
                (
                    "POST",
                    "record/cas",
                    Some(vec![4, 0, 255]),
                    "200 OK",
                    r#"{"version":1,"replayed":false}"#,
                ),
                ("GET", "record/abcd", None, "200 OK", r#"{"version":0}"#),
            ] {
                let mut stream = accept_test_connection(&listener);
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let header_end = loop {
                    let mut buffer = [0; 1024];
                    let count = stream.read(&mut buffer).unwrap();
                    assert!(count > 0);
                    request.extend_from_slice(&buffer[..count]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break end + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
                assert!(headers.starts_with(&format!(
                    "{} /a/{}/{} http/1.1",
                    method.to_ascii_lowercase(),
                    hex(&[2; 16]),
                    path
                )));
                assert!(headers.contains("authorization: bearer worker-token"));
                if let Some(payload) = payload {
                    assert!(headers.contains("content-type: application/octet-stream"));
                    while request.len() < header_end + payload.len() {
                        let mut buffer = [0; 1024];
                        let count = stream.read(&mut buffer).unwrap();
                        assert!(count > 0);
                        request.extend_from_slice(&buffer[..count]);
                    }
                    assert_eq!(&request[header_end..], payload);
                }
                write!(stream,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len()).unwrap();
            }
        });
        let target = CloudTarget::new(format!("http://{address}"), "expired-jwt".into(), None);
        let credentials = MintCreds {
            device_seed: [1; 32].into(),
            account_id: [2; 16],
            control_head: [3; 32],
            account_generation: 0,
            device_pseudonym: [3; 16],
        };
        *target.mint_creds.lock().unwrap() = Some(credentials.clone());
        *target.token.lock().unwrap() = Some(TokenState {
            token: "worker-token".into(),
            exp_unix: u64::MAX,
            credentials,
        });
        assert_eq!(
            target
                .agent_sync_request([2; 16], "identity-log/append", Some(vec![0, 255, 1]))
                .unwrap()["position"],
            1
        );
        assert_eq!(
            target
                .agent_sync_request([2; 16], "identity-log?after=0&limit=128", None)
                .unwrap()["head"],
            0
        );
        assert_eq!(
            target
                .agent_sync_request([2; 16], "record/cas", Some(vec![4, 0, 255]))
                .unwrap()["version"],
            1
        );
        assert_eq!(
            target
                .agent_sync_request([2; 16], "record/abcd", None)
                .unwrap()["version"],
            0
        );
        engram_worker_harness::join_test_thread(server).unwrap();
    }

    #[test]
    fn generation_listing_sends_only_route_accepted_parameters() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut targets = Vec::new();
            for body in [
                r#"{"rows":[],"next":"page cursor/+ ="}"#,
                r#"{"rows":[],"next":null}"#,
            ] {
                let mut stream = accept_test_connection(&listener);
                let mut request = [0u8; 8_192];
                let received = stream.read(&mut request).unwrap();
                assert!(received > 0, "the fixture client must send a request");
                let request = std::str::from_utf8(&request[..received]).unwrap();
                targets.push(
                    request
                        .lines()
                        .next()
                        .unwrap()
                        .split_whitespace()
                        .nth(1)
                        .unwrap()
                        .to_string(),
                );
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
            targets
        });

        let target = CloudTarget::new(format!("http://{address}"), "expired-jwt".into(), None);
        let credentials = MintCreds {
            device_seed: [1; 32].into(),
            account_id: [2; 16],
            control_head: [3; 32],
            account_generation: 4,
            device_pseudonym: [5; 16],
        };
        *target.mint_creds.lock().unwrap() = Some(credentials.clone());
        *target.token.lock().unwrap() = Some(TokenState {
            token: "worker-token".into(),
            exp_unix: u64::MAX,
            credentials,
        });

        assert!(target.get_generations(&[0xAB; 16]).unwrap().is_empty());
        let targets = engram_worker_harness::join_test_thread(server).unwrap();
        assert_eq!(targets[0], format!("/a/{}/generations", hex(&[0xAB; 16])));
        let second = reqwest::Url::parse(&format!("http://localhost{}", targets[1])).unwrap();
        let query: Vec<_> = second.query_pairs().into_owned().collect();
        assert_eq!(query, vec![("after".into(), "page cursor/+ =".into())]);
        assert!(query
            .iter()
            .all(|(key, _)| ["after"].contains(&key.as_str())));
    }

    #[test]
    fn error_body_bounds_long_responses_and_preserves_short_ones() {
        let short = "short opaque refusal";
        let short_result = error_body(response_with_body(short));
        assert_eq!(short_result, short);
        assert!(
            !short_result.contains("[truncated"),
            "an under-cap body must not carry a truncation marker"
        );

        let long = "x".repeat(1100);
        let long_result = error_body(response_with_body(&long));
        assert!(
            long_result.len() < long.len(),
            "an over-cap response must be shortened"
        );
        assert_eq!(
            long_result,
            format!("{} …[truncated, 1100 bytes total]", "x".repeat(1024))
        );
    }

    #[test]
    fn error_body_moves_a_mid_character_cap_to_a_valid_boundary() {
        let body = format!("{}é-tail", "a".repeat(1023));
        assert_eq!(body.len(), 1030, "the cap must fall inside the é");
        assert_eq!(
            error_body(response_with_body(&body)),
            format!("{} …[truncated, 1030 bytes total]", "a".repeat(1023))
        );
    }

    #[test]
    fn object_upload_retry_edge_network_loss_then_success_continues_publish() {
        // The exact body the deployed edge returns: its top-level handler
        // prefixes the runtime error with the method and path.
        let (target, server) = upload_server(vec![
            UploadReply::Http(
                500,
                "edge PUT /o/01b4715ee2d6063f076a60c26d06fde7 failed: Error: Network connection lost.",
            ),
            UploadReply::Http(200, r#"{"stored":true,"receipt":"00000000000000000000000000000000"}"#),
        ]);

        assert_eq!(put_test_object(&target).unwrap(), 1);
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 2);
    }

    #[test]
    fn edge_network_loss_classifier_accepts_wrapped_and_bare_forms_only_on_500() {
        let wrapped =
            "edge PUT /o/055f99b97876f120890303a620055be8 failed: Error: Network connection lost.";
        assert!(edge_reported_transport_failure(500, wrapped));
        assert!(edge_reported_transport_failure(500, EDGE_NETWORK_LOSS));
        // The local runtime's form, which ended a full gate during genesis:
        // the bare text followed by its stack trace.
        assert!(edge_reported_transport_failure(
            500,
            "Error: Network connection lost. at async Object.fetch (file:///worker/index.js:12:3)"
        ));
        assert!(edge_reported_transport_failure(
            500,
            "Error: Network connection lost.\n    at async Object.fetch (index.js:1:1)\n    at async jsonError (index.js:2:2)"
        ));
        // Same text on another status is an answered refusal, not a drop.
        assert!(!edge_reported_transport_failure(502, wrapped));
        // A 500 that merely mentions the phrase mid-message is not a drop.
        assert!(!edge_reported_transport_failure(
            500,
            "Error: Network connection lost. then storage failed"
        ));
        assert!(!edge_reported_transport_failure(
            500,
            "publish storage failed: quota"
        ));
    }

    #[test]
    fn object_upload_retry_reqwest_transport_loss_then_success_continues_publish() {
        let (target, server) = upload_server(vec![
            UploadReply::Disconnect,
            UploadReply::Http(
                200,
                r#"{"stored":true,"receipt":"00000000000000000000000000000000"}"#,
            ),
        ]);

        assert_eq!(put_test_object(&target).unwrap(), 1);
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 2);
    }

    #[test]
    fn object_upload_retry_typed_server_refusal_is_not_retried() {
        let (target, server) = upload_server(vec![UploadReply::Http(
            409,
            "conflict: delete_pending_reuse",
        )]);

        let error = put_test_object(&target).unwrap_err();
        assert!(matches!(
            error,
            CloudError::PublishRefusal(PublishRefusal {
                kind: PublishRefusalKind::StaleObjectId,
                ..
            })
        ));
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 1);
    }

    #[test]
    fn object_upload_binding_conflict_is_not_retried() {
        let (target, server) = upload_server(vec![UploadReply::Http(
            409,
            r#"{"code":"object_id_bound_differently"}"#,
        )]);
        assert!(matches!(
            put_test_object(&target),
            Err(CloudError::PublishRefusal(PublishRefusal {
                kind: PublishRefusalKind::Terminal,
                status: 409,
                ..
            }))
        ));
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 1);
    }

    #[test]
    fn object_upload_retries_all_server_errors_and_preserves_4xx() {
        let (target, server) = upload_server(vec![
            UploadReply::Http(
                500,
                "edge PUT /o/id failed: Error: put: internal error (10001)",
            ),
            UploadReply::Http(502, "bad gateway"),
            UploadReply::Http(503, r#"{"code":"unavailable"}"#),
            UploadReply::Http(504, "gateway timeout"),
            UploadReply::Http(599, "storage failed"),
            UploadReply::Http(
                200,
                r#"{"stored":true,"receipt":"00000000000000000000000000000000"}"#,
            ),
        ]);
        assert_eq!(put_test_object(&target).unwrap(), 5);
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 6);
        assert!(retryable_upload_error(&CloudError::Rejected(
            300,
            r#"{"code":"internal_error"}"#.into()
        )));
        assert!(!retryable_upload_error(&CloudError::Rejected(
            403,
            r#"{"code":"internal_error"}"#.into()
        )));
        for retry in 1..=5 {
            let base = UPLOAD_BACKOFF_BASE_MS * (1 << (retry - 1));
            let delay = upload_backoff(retry).as_millis() as u64;
            assert!((base..=base + base / 2).contains(&delay));
        }
    }

    #[test]
    fn object_upload_persistent_internal_error_is_transient_at_six_attempts() {
        let (target, server) = upload_server(
            (0..6)
                .map(|_| UploadReply::Http(500, r#"{"code":"internal_error"}"#))
                .collect(),
        );
        let error = put_test_object(&target).unwrap_err();
        assert!(
            matches!(error, CloudError::UploadTransport { attempts: 6, .. }),
            "{error:?}"
        );
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 6);
    }

    #[test]
    fn object_upload_retry_persistent_drop_stops_at_the_attempt_bound() {
        const EXPECTED_ATTEMPTS: u32 = 8;
        let replies = (0..EXPECTED_ATTEMPTS)
            .map(|_| {
                UploadReply::Http(
                    500,
                    "edge PUT /o/01b4715ee2d6063f076a60c26d06fde7 failed: Error: Network connection lost.",
                )
            })
            .collect();
        let (target, server) = upload_server(replies);

        let error = put_test_object(&target).unwrap_err();
        assert!(matches!(
            error,
            CloudError::UploadTransport {
                attempts: EXPECTED_ATTEMPTS,
                ..
            }
        ));
        assert_eq!(
            engram_worker_harness::join_test_thread(server).unwrap(),
            EXPECTED_ATTEMPTS as usize
        );
    }

    #[test]
    fn object_upload_retry_count_reaches_the_success_response() {
        let response = publish_success_response(
            7,
            PublishUploadCounts {
                object_upload_retries: 3,
                ..PublishUploadCounts::default()
            },
        );
        assert_eq!(response["objectUploadRetries"], 3);
    }

    #[test]
    fn resumed_publish_reports_its_transfer_apart_from_the_upload_set() {
        let response = publish_success_response(
            7,
            PublishUploadCounts {
                transferred_objects: 11,
                transferred_bytes: 1_100,
                resumed_objects: 70,
                resumed_bytes: 7_000,
                reused_objects: 5,
                object_upload_retries: 0,
            },
        );
        assert_eq!(response["transferredObjects"], 11);
        assert_eq!(response["transferredBytes"], 1_100);
        assert_eq!(response["resumedObjects"], 70);
        assert_eq!(response["resumedBytes"], 7_000);
        assert_eq!(response["uploadedObjects"], 81);
        assert_eq!(response["uploadedBytes"], 8_100);
        assert_eq!(response["reusedObjects"], 5);
    }

    #[test]
    fn object_upload_retry_stops_before_the_receipt_admission_window_closes() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let target = CloudTarget::new(format!("http://{address}"), "test-jwt".into(), None);
        let error = target
            .put_publish_object(
                &[0xA1; 16],
                "receipt",
                Bytes::from_static(b"wire"),
                now_ms().saturating_add(EDGE_UPLOAD_ADMISSION_MARGIN_MS - 1),
            )
            .unwrap_err();

        assert!(matches!(
            error,
            CloudError::PublishRefusal(PublishRefusal {
                kind: PublishRefusalKind::ReservationExpired,
                ..
            })
        ));
    }

    #[test]
    fn publish_route_refusals_are_typed_and_never_fall_through_to_retry() {
        for (detail, expected) in [
            (
                "conflict: reservation_expired",
                PublishRefusalKind::ReservationExpired,
            ),
            (
                "conflict: delete_pending_reuse",
                PublishRefusalKind::StaleObjectId,
            ),
            ("conflict: retired_id", PublishRefusalKind::StaleObjectId),
            (
                "conflict: upload_not_yet_live",
                PublishRefusalKind::UploadNotYetLive,
            ),
            ("conflict: something_new", PublishRefusalKind::Terminal),
        ] {
            let refusal = classify_publish_refusal(409, detail.to_string());
            assert_eq!(refusal.kind, expected, "{detail}");
        }
        assert_eq!(
            classify_publish_refusal(403, "claim_receipt_expired".into()).kind,
            PublishRefusalKind::ReservationExpired
        );
        assert_eq!(
            classify_publish_refusal(
                400,
                "invalid input: reservation expiry must be in the future".into(),
            )
            .kind,
            PublishRefusalKind::ReservationExpired
        );
        assert_eq!(
            classify_publish_refusal(400, "invalid input: reservation_expired".into()).kind,
            PublishRefusalKind::ReservationExpired
        );
        assert_eq!(
            classify_publish_refusal(
                409,
                "conflict: retired_id:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1".into(),
            )
            .candidate_object_ids,
            vec![[0xA1; 16]]
        );
    }

    #[test]
    fn storage_ceiling_refusal_is_typed_under_its_current_and_legacy_codes() {
        // A Worker deployed before the code was renamed still answers
        // `quota_exceeded`; the daemon must read both spellings as the same
        // ceiling refusal.
        for body in [
            r#"{"code":"storage_ceiling_exceeded"}"#,
            r#"{"code":"quota_exceeded"}"#,
        ] {
            let refusal = classify_publish_refusal(409, body.to_string());
            assert_eq!(refusal.kind, PublishRefusalKind::StorageCeiling, "{body}");
            assert_eq!(refusal.code, "storage_ceiling_exceeded", "{body}");
            assert!(
                CloudError::Rejected(409, body.to_string()).is_storage_ceiling_refusal(),
                "{body}"
            );
            assert!(CloudError::PublishRefusal(refusal).is_storage_ceiling_refusal());
        }
        // Only the exact code counts, and only on a conflict answer.
        for (status, body) in [
            (409, r#"{"code":"quota_exceeded_soon"}"#),
            (409, r#"{"code":"quota_below_used_bytes"}"#),
            (503, r#"{"code":"storage_ceiling_exceeded"}"#),
        ] {
            assert!(
                !CloudError::Rejected(status, body.to_string()).is_storage_ceiling_refusal(),
                "{status} {body}"
            );
        }
        assert_eq!(
            classify_publish_refusal(409, r#"{"code":"quota_below_used_bytes"}"#.into()).kind,
            PublishRefusalKind::Terminal
        );
    }

    #[test]
    fn stale_object_refusal_carries_the_exact_claim_batch_for_map_repair() {
        let error = CloudError::PublishRefusal(classify_publish_refusal(
            409,
            "conflict: retired_id".into(),
        ))
        .with_publish_candidates(vec![[0xA1; 16], [0xA2; 16]]);
        let CloudError::PublishRefusal(refusal) = error else {
            panic!("expected typed refusal")
        };
        assert_eq!(refusal.candidate_object_ids, vec![[0xA1; 16], [0xA2; 16]]);
    }

    /// Shape of a real production generation whose finished upload was once
    /// discarded because its stored reservation was refused for replay: 29,245 claims
    /// (29,244 closure objects plus the manifest) is ceil(29,245 / 256) = 115
    /// claim batches. The head commit pages the whole declaration: assuming
    /// 19 entries (the current fleet) and one support edge per object, that is
    /// 19 + 29,244 + 29,244 = 58,507 records, ceil(58,507 / 256) = 229 pages.
    const PRODUCTION_BATCHES: u64 = 115;
    const PRODUCTION_PAGES: u64 = 229;
    const HOUR_MS: u64 = 60 * 60 * 1_000;

    fn stored_reservation(expires_at: u64) -> engram_store::PublicationReservationRow {
        engram_store::PublicationReservationRow {
            pub_id: [0xA1; 16],
            bytes: 42,
            expires_at,
        }
    }

    fn assert_refused_as_expired(
        result: Result<engram_store::PublicationReservationRow, CloudError>,
    ) {
        match result {
            Err(CloudError::PublishRefusal(PublishRefusal {
                kind: PublishRefusalKind::ReservationExpired,
                code,
                ..
            })) => assert_eq!(code, "reservation_expired"),
            other => panic!("expected a reservation_expired refusal, got {other:?}"),
        }
    }

    #[test]
    fn fully_uploaded_publication_with_hours_left_is_replayed_not_condemned() {
        // 2.5 h left and every batch uploaded: only the commit remains, which
        // needs 231 commit requests x 21,429 ms + 30 min floor = 6,750,099 ms
        // (about 1 h 52 min). A flat three-hour margin refused this and threw
        // away a finished 15 GB upload.
        let now = 1_000;
        let reservation = stored_reservation(now + 5 * HOUR_MS / 2);
        assert_eq!(
            publication_replay_required_ms(0, PRODUCTION_PAGES),
            6_750_099
        );
        assert_eq!(
            replayable_publication_reservation(reservation.clone(), now, 0, PRODUCTION_PAGES)
                .unwrap(),
            reservation
        );
    }

    #[test]
    fn unclaimed_batches_count_as_unuploaded_and_foreign_markers_are_ignored() {
        let uploaded: std::collections::BTreeSet<u64> = (0..PRODUCTION_BATCHES).collect();
        assert_eq!(unuploaded_claim_batches(PRODUCTION_BATCHES, &uploaded), 0);
        // 15 batches marked, 100 never marked (claimed or not).
        let partial: std::collections::BTreeSet<u64> = (0..15).collect();
        assert_eq!(unuploaded_claim_batches(PRODUCTION_BATCHES, &partial), 100);
        // Markers past the declaration's batch count must not offset real work.
        let stray: std::collections::BTreeSet<u64> = (100..200).collect();
        assert_eq!(unuploaded_claim_batches(PRODUCTION_BATCHES, &stray), 100);
    }

    #[test]
    fn mostly_unuploaded_publication_with_too_little_time_is_refused() {
        // With 2.5 h left and 100 of 115 batches still to upload, the
        // remaining batches alone need over 5 h, so replay would lapse.
        let now = 1_000;
        assert_refused_as_expired(replayable_publication_reservation(
            stored_reservation(now + 5 * HOUR_MS / 2),
            now,
            100,
            PRODUCTION_PAGES,
        ));
    }

    #[test]
    fn lapsed_stored_reservation_is_refused_even_with_nothing_left_to_upload() {
        // The floor is never zero, so a reservation that has actually expired
        // (or expires this instant) is refused however little work remains.
        for expires_at in [999, 1_000] {
            assert_refused_as_expired(replayable_publication_reservation(
                stored_reservation(expires_at),
                1_000,
                0,
                0,
            ));
        }
    }

    #[test]
    fn remaining_time_exactly_equal_to_required_time_is_replayed() {
        // Equality replays: the required time already includes the fixed
        // floor, so meeting it exactly grants every allowance. One millisecond
        // less refuses.
        let now = 1_000;
        let unuploaded = 7;
        let required = publication_replay_required_ms(unuploaded, PRODUCTION_PAGES);
        let exact = stored_reservation(now + required);
        assert_eq!(
            replayable_publication_reservation(exact.clone(), now, unuploaded, PRODUCTION_PAGES)
                .unwrap(),
            exact
        );
        assert_refused_as_expired(replayable_publication_reservation(
            stored_reservation(now + required - 1),
            now,
            unuploaded,
            PRODUCTION_PAGES,
        ));
    }

    #[test]
    fn admission_cap_publication_outlives_its_whole_work_estimate() {
        // 65,536 closure objects make 256 upload batches and at least one
        // support edge per object makes 512 declaration pages.
        let batches = 256;
        let pages = 512;
        let estimate = publication_replay_required_ms(batches, pages);
        let lifetime = publication_reservation_lifetime_ms(batches, pages).unwrap();
        assert!(estimate > PUBLICATION_RESERVATION_MIN_TTL_MS);
        assert!(lifetime > estimate);
        assert!(lifetime <= PUBLICATION_RESERVATION_MAX_TTL_MS);
        // The manifest adds one more claim batch to the actual publish loop.
        assert!(publication_reservation_lifetime_ms(257, pages).unwrap() > estimate);
        let now = 1_000;
        assert!(replayable_publication_reservation(
            stored_reservation(now + lifetime),
            now,
            batches,
            pages
        )
        .is_ok());
        assert_refused_as_expired(replayable_publication_reservation(
            stored_reservation(now + estimate - 1),
            now,
            batches,
            pages,
        ));
    }

    #[test]
    fn oversized_publication_is_refused_before_reservation() {
        let error = publication_reservation_lifetime_ms(400, 800).unwrap_err();
        let CloudError::PublishRefusal(refusal) = error else {
            panic!("expected named admission refusal");
        };
        assert_eq!(refusal.code, "reservation_lifetime_exceeds_ceiling");
        assert_eq!(refusal.kind, PublishRefusalKind::Terminal);
        assert_eq!(
            publication_reservation_lifetime_ms(1, 1).unwrap(),
            PUBLICATION_RESERVATION_MIN_TTL_MS
        );
    }

    /// Read one HTTP/1.1 request and return its method, path and body.
    fn read_http_request_parts(stream: &mut std::net::TcpStream) -> (String, String, Vec<u8>) {
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        loop {
            let mut chunk = [0u8; 8192];
            let received = stream.read(&mut chunk).unwrap();
            assert!(received > 0, "the client closed before a full request");
            request.extend_from_slice(&chunk[..received]);
            let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") else {
                continue;
            };
            let headers = std::str::from_utf8(&request[..header_end])
                .unwrap()
                .to_string();
            let length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if request.len() < header_end + 4 + length {
                continue;
            }
            let mut request_line = headers.lines().next().unwrap().split(' ');
            let method = request_line.next().unwrap().to_string();
            let path = request_line.next().unwrap().to_string();
            let body = request[header_end + 4..header_end + 4 + length].to_vec();
            return (method, path, body);
        }
    }

    #[test]
    fn publish_head_readback_classifies_all_terminal_states() {
        use super::HeadReadbackClassification::{Equivocation, Landed, NotLanded};

        let old = [1u8; 16];
        let new = [2u8; 16];
        let hash = [3u8; 32];
        assert_eq!(
            super::classify_head_readback(Some(old), new, hash, Some(new), Some(hash)),
            Landed
        );
        assert_eq!(
            super::classify_head_readback(Some(old), new, hash, Some(old), Some([9; 32])),
            NotLanded
        );
        assert_eq!(
            super::classify_head_readback(Some(old), new, hash, Some(new), Some([9; 32])),
            Equivocation
        );
        assert_eq!(
            super::classify_head_readback(Some(old), new, hash, Some([4; 16]), Some(hash)),
            Equivocation
        );
    }

    fn assert_cached_worker_token_is_independent_of_account_jwt() {
        let target = super::CloudTarget::new(
            "http://127.0.0.1:9".into(),
            "expired-account-jwt".into(),
            None,
        );
        let credentials = super::MintCreds {
            device_seed: [1; 32].into(),
            account_id: [2; 16],
            control_head: [3; 32],
            account_generation: 4,
            device_pseudonym: [5; 16],
        };
        *target.mint_creds.lock().unwrap() = Some(credentials.clone());
        *target.token.lock().unwrap() = Some(super::TokenState {
            token: "worker-token".into(),
            exp_unix: u64::MAX,
            credentials: credentials.clone(),
        });
        assert_eq!(target.bearer().unwrap(), "worker-token");

        let mut changed = credentials;
        changed.account_generation += 1;
        *target.mint_creds.lock().unwrap() = Some(changed);
        assert_ne!(target.bearer().unwrap_or_default(), "expired-account-jwt");
    }

    /// A worker token the client accepts: its claims expire in the year 2100.
    const FAR_FUTURE_WORKER_TOKEN: &str = "hdr.eyJleHAiOjQxMDI0NDQ4MDB9.sig";
    const STALE_HEAD_REFUSAL: &str = r#"{"code":"device_auth_account_mismatch"}"#;

    fn credentials_at_head(control_head: [u8; 32]) -> super::MintCreds {
        super::MintCreds {
            device_seed: [1; 32].into(),
            account_id: [2; 16],
            control_head,
            account_generation: 4,
            device_pseudonym: [5; 16],
        }
    }

    #[test]
    fn shared_worker_token_cache_mints_again_after_the_control_head_changes() {
        let new_token = FAR_FUTURE_WORKER_TOKEN.replace(".sig", ".new");
        let local_token = FAR_FUTURE_WORKER_TOKEN.replace(".sig", ".local");
        let (target, server) = scripted_server(
            [
                FAR_FUTURE_WORKER_TOKEN,
                new_token.as_str(),
                local_token.as_str(),
            ]
            .into_iter()
            .map(|token| json_step(200, serde_json::json!({"token": token})))
            .collect(),
        );
        let target = target.with_shared_worker_tokens();
        let old_head = keystore_at([3; 32]);
        assert_eq!(
            target.ensure_worker_token(&old_head).unwrap(),
            FAR_FUTURE_WORKER_TOKEN
        );
        let next = CloudTarget::new(target.base_url.clone(), String::new(), None)
            .with_shared_worker_tokens();
        assert_eq!(
            next.ensure_worker_token(&old_head).unwrap(),
            FAR_FUTURE_WORKER_TOKEN
        );
        let changed = CloudTarget::new(target.base_url.clone(), String::new(), None)
            .with_shared_worker_tokens();
        assert_eq!(
            changed.ensure_worker_token(&keystore_at([6; 32])).unwrap(),
            new_token
        );
        let local = CloudTarget::new(target.base_url.clone(), String::new(), None);
        assert_eq!(
            local.ensure_worker_token(&keystore_at([6; 32])).unwrap(),
            local_token
        );
        let seen = engram_worker_harness::join_test_thread(server).unwrap();
        assert_eq!(
            seen.len(),
            3,
            "one mint per shared head, plus the target-local mint"
        );
        assert!(seen
            .iter()
            .all(|(method, path, _)| method == "POST" && path.ends_with("/auth")));
    }

    #[test]
    fn a_mid_run_re_mint_refused_for_a_stale_head_syncs_once_and_uses_the_synced_token() {
        let (target, server) = upload_server(vec![
            UploadReply::Http(409, STALE_HEAD_REFUSAL),
            UploadReply::Http(200, r#"{"token":"hdr.eyJleHAiOjQxMDI0NDQ4MDB9.sig"}"#),
        ]);
        // Captured at the start of the run; no token is cached, as when the
        // first one has expired.
        *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
        let syncs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&syncs);
        target.set_stale_head_resync(std::sync::Arc::new(move |target: &CloudTarget| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // What the module's sync leaves behind: a token minted, and its
            // credentials captured, at the head the cloud now reports.
            let synced = credentials_at_head([6; 32]);
            target
                .mint_worker_token(&synced)
                .map_err(|error| format!("{error:?}"))?;
            *target.mint_creds.lock().unwrap() = Some(synced);
            Ok(())
        }));

        assert_eq!(target.bearer().unwrap(), FAR_FUTURE_WORKER_TOKEN);
        assert_eq!(syncs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            engram_worker_harness::join_test_thread(server).unwrap(),
            2,
            "the refused mint, then the synced one"
        );
        // Later requests reuse the synced token without minting or syncing.
        assert_eq!(target.bearer().unwrap(), FAR_FUTURE_WORKER_TOKEN);
        assert_eq!(syncs.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn a_failed_stale_head_recovery_fails_closed_and_never_starts_a_second_sync() {
        let (target, server) = upload_server(vec![
            UploadReply::Http(409, STALE_HEAD_REFUSAL),
            UploadReply::Http(409, STALE_HEAD_REFUSAL),
        ]);
        *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
        let syncs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&syncs);
        target.set_stale_head_resync(std::sync::Arc::new(move |target: &CloudTarget| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // The module's sync reads the chain through `bearer()`. Its mint is
            // refused again here, and it must not start a sync of its own: it
            // fails with the refusal instead.
            assert!(target.bearer().is_err());
            Err("the chain read failed".into())
        }));

        // No token is presented after a failed recovery; the stale-head
        // refusal that decided it is the error instead.
        assert!(
            matches!(target.bearer(), Err(AttemptError::Answered(ref error)) if error.is_stale_head_mint_refusal()),
            "no token is presented after a failed recovery"
        );
        assert_eq!(syncs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            engram_worker_harness::join_test_thread(server).unwrap(),
            2,
            "the outer mint and the nested one"
        );
    }

    #[test]
    fn status_mints_one_worker_token_for_all_of_its_cloud_reads() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn worker_token_cache_is_bound_to_mint_credentials() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn enroll_approve_survives_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn recovery_confirm_survives_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn revoke_resumes_rotation_wal_with_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn revoke_wrapper_upload_uses_a_worker_token_with_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn session_register_survives_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn session_force_take_survives_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn backup_verify_survives_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn restore_unit_survives_an_expired_account_jwt() {
        assert_cached_worker_token_is_independent_of_account_jwt();
    }

    #[test]
    fn a_failed_head_cas_is_reconciled_by_readback_only_when_the_head_actually_moved() {
        use super::HeadReadbackClassification::{Landed, NotLanded};
        assert_eq!(
            super::classify_head_readback(
                Some([1; 16]),
                [2; 16],
                [3; 32],
                Some([1; 16]),
                Some([9; 32])
            ),
            NotLanded
        );
        assert_eq!(
            super::classify_head_readback(
                Some([1; 16]),
                [2; 16],
                [3; 32],
                Some([2; 16]),
                Some([3; 32])
            ),
            Landed
        );
    }

    #[test]
    fn a_retired_but_landed_head_is_recognized_and_reconciled_not_equivocation() {
        assert_eq!(
            super::classify_head_readback(
                Some([1; 16]),
                [2; 16],
                [3; 32],
                Some([2; 16]),
                Some([3; 32])
            ),
            super::HeadReadbackClassification::Landed
        );
    }

    #[test]
    fn an_observed_head_unknown_to_every_staged_or_retired_generation_still_raises_equivocation() {
        assert_eq!(
            super::classify_head_readback(
                Some([1; 16]),
                [2; 16],
                [3; 32],
                Some([4; 16]),
                Some([5; 32])
            ),
            super::HeadReadbackClassification::Equivocation
        );
    }

    #[test]
    fn an_observed_unpublished_generation_is_adopted_and_every_later_plan_is_retired() {
        assert_eq!(
            super::classify_head_readback(
                Some([1; 16]),
                [2; 16],
                [3; 32],
                Some([2; 16]),
                Some([3; 32])
            ),
            super::HeadReadbackClassification::Landed
        );
    }

    use super::{restore_pin_renew_due, RESTORE_PIN_RENEW_AFTER_MS};
    use std::time::{Duration, Instant};

    #[test]
    fn monotonic_restore_renewal_ignores_wall_clock_rollback() {
        let monotonic_now = Instant::now();
        let last = monotonic_now - Duration::from_millis(RESTORE_PIN_RENEW_AFTER_MS + 1);
        let wall_clock_before = 9_000u64;
        let wall_clock_after = 1u64;
        assert!(
            wall_clock_after < wall_clock_before,
            "test must model rollback"
        );
        assert!(restore_pin_renew_due(Some(last), monotonic_now));
        assert!(restore_pin_renew_due(None, monotonic_now));
    }

    /// One scripted answer of `scripted_server`.
    enum Step {
        Reply(u16, Vec<u8>),
        /// Read the whole request, then close without replying: the client
        /// cannot tell whether the request applied.
        Drop,
    }

    fn json_step(status: u16, body: serde_json::Value) -> Step {
        Step::Reply(status, body.to_string().into_bytes())
    }

    #[test]
    fn retention_probe_refuses_plane_two_but_keeps_legacy_preflight() {
        let (target, server) = scripted_server(vec![
            json_step(200, serde_json::json!({"version": 2})),
            json_step(200, serde_json::json!({"version": 2})),
            json_step(200, serde_json::json!({"version": 3})),
        ]);
        assert_eq!(target.ensure_cloud_plane_version().unwrap(), 2);
        assert!(matches!(target.ensure_session_retention_plane(),
            Err(CloudError::Rejected(409, code)) if code == "plane_version_unsupported"));
        assert_eq!(target.ensure_session_retention_plane().unwrap(), 3);
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(seen
            .iter()
            .all(|(method, path, body)| method == "GET" && path == "/health" && body.is_empty()));
    }

    #[test]
    fn retention_probe_never_infers_support_from_invalid_or_failed_health() {
        for step in [
            json_step(200, serde_json::json!({})),
            json_step(200, serde_json::json!({"version": "3"})),
            json_step(200, serde_json::json!({"version": 1})),
            json_step(403, serde_json::json!({"version": 3})),
        ] {
            let (target, server) = scripted_server(vec![step]);
            assert!(target.ensure_session_retention_plane().is_err());
            assert_eq!(server.join().unwrap().len(), 1);
        }
    }

    #[test]
    fn head_read_malformed_state_is_not_network_unavailability() {
        for body in [
            b"{".to_vec(),
            serde_json::to_vec(&serde_json::json!({})).unwrap(),
            serde_json::to_vec(&serde_json::json!({"calling_device_head": 1})).unwrap(),
            serde_json::to_vec(&serde_json::json!({
                "calling_device_head": {"manifest_id":"invalid", "head_hash":"invalid"}
            }))
            .unwrap(),
        ] {
            let (target, server) = scripted_server(vec![Step::Reply(200, body)]);
            let error = target
                .read_publish_head(&[0xAB; 16], &[0xCD; 16])
                .unwrap_err();
            assert!(
                matches!(error, CloudError::InvalidStateReply(_)),
                "{error:?}"
            );
            assert_eq!(
                engram_worker_harness::join_test_thread(server)
                    .unwrap()
                    .len(),
                1
            );
        }
    }

    #[test]
    fn head_read_transport_and_http_failures_remain_unavailable() {
        let (target, server) = scripted_server(vec![Step::Drop]);
        let error = target
            .read_publish_head(&[0xAB; 16], &[0xCD; 16])
            .unwrap_err();
        assert!(matches!(error, CloudError::Http(_)), "{error:?}");
        assert_eq!(
            engram_worker_harness::join_test_thread(server)
                .unwrap()
                .len(),
            1
        );

        let (target, server) = scripted_server(vec![json_step(
            503,
            serde_json::json!({"code":"unavailable"}),
        )]);
        let error = target
            .read_publish_head(&[0xAB; 16], &[0xCD; 16])
            .unwrap_err();
        assert!(matches!(error, CloudError::Rejected(503, _)), "{error:?}");
        assert_eq!(
            engram_worker_harness::join_test_thread(server)
                .unwrap()
                .len(),
            1
        );
    }

    type SeenRequest = (String, String, Vec<u8>);

    /// A server double that answers each connection with the next step and
    /// records every request it read as (method, path, body). It stops when the
    /// script is spent or no request arrives for two seconds, so a test can
    /// script one step more than it expects and still see a request the
    /// client should never have sent.
    fn scripted_server(
        script: Vec<Step>,
    ) -> (CloudTarget, std::thread::JoinHandle<Vec<SeenRequest>>) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            'script: for step in script {
                let wait_until = std::time::Instant::now() + std::time::Duration::from_secs(2);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(_) if std::time::Instant::now() < wait_until => {
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        Err(_) => break 'script,
                    }
                };
                stream.set_nonblocking(false).unwrap();
                seen.push(read_http_request_parts(&mut stream));
                match step {
                    Step::Reply(status, body) => {
                        write!(
                            stream,
                            "HTTP/1.1 {status} Scripted\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .unwrap();
                        stream.write_all(&body).unwrap();
                    }
                    Step::Drop => stream.shutdown(std::net::Shutdown::Both).unwrap(),
                }
            }
            seen
        });
        (
            CloudTarget::new(format!("http://{address}"), "test-jwt".into(), None),
            server,
        )
    }

    /// Give the target a cached worker token, so device-token routes send it
    /// instead of trying to mint one from the double.
    fn with_cached_worker_token(target: &CloudTarget) {
        let credentials = MintCreds {
            device_seed: [1; 32].into(),
            account_id: [2; 16],
            control_head: [3; 32],
            account_generation: 4,
            device_pseudonym: [5; 16],
        };
        crate::session::device_lease::legacy_fixture(
            target,
            credentials.account_id,
            credentials.device_pseudonym,
        );
        *target.mint_creds.lock().unwrap() = Some(credentials.clone());
        *target.token.lock().unwrap() = Some(TokenState {
            token: "worker-token".into(),
            exp_unix: u64::MAX,
            credentials,
        });
    }

    #[test]
    fn legacy_claim_consumption_does_not_extend_the_v3_refusal_set() {
        use crate::session::writer::{TailUploader, UploadError};
        let target = CloudTarget::new(
            "http://offline-refusal-fixture".into(),
            "fixture".into(),
            None,
        );
        with_cached_worker_token(&target);
        let uploader = crate::session::lease_driver::CloudTailUploader {
            target: target.clone(),
            account_id: [2; 16],
            account_generation: 4,
            keyset_id: [4; 16],
            key_epoch: 0,
            bmk: [5; 32],
        };
        let errors = [
            "retired_id",
            "delete_pending_reuse",
            "object_id_bound_differently",
            "claim_seq_conflict",
        ]
        .map(|code| {
            UploadError::from_status_body(
                409,
                &serde_json::json!({"code":code,"watermark":42}).to_string(),
            )
        });
        assert!(errors
            .iter()
            .all(|e| matches!(e, UploadError::Rejected(_)) && uploader.consumes_pending_claim(e)));
        crate::session::device_lease::observe_account(
            &target,
            [2; 16],
            [5; 16],
            &serde_json::json!({"v3":{}}),
        );
        assert!(errors.iter().all(|e| !uploader.consumes_pending_claim(e)));
    }

    #[test]
    fn session_claim_refusal_is_not_overruled_by_existing_bytes() {
        let context = engram_core::envelope::ObjectContext {
            account_id: [2; 16],
            keyset_id: [3; 16],
            object_id: [4; 16],
            object_type: engram_core::envelope::ObjectType::Slab,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Raw,
        };
        let wire = engram_core::envelope::seal(&[5; 32], &context, &[6; 24], b"record").unwrap();
        for (status, code) in [
            (409, "delete_pending_reuse"),
            (429, "batch_floor"),
            (500, "internal_error"),
        ] {
            let refusal = serde_json::json!({"code": code, "retryAfterDoMs": 20});
            let (target, server) = scripted_server(vec![
                json_step(status, refusal),
                Step::Reply(200, wire.clone()),
            ]);
            with_cached_worker_token(&target);
            let error = target
                .put_session_tail(
                    [2; 16],
                    4,
                    crate::session::writer::TailUpload {
                        object_id: [4; 16],
                        session_ref: [7; 16],
                        claim_seq: 1,
                        first_seq: 1,
                        last_seq: 1,
                        bytes: wire.clone(),
                    },
                )
                .unwrap_err();
            assert!(
                matches!(error, CloudError::Rejected(actual, ref body) if actual == status && body.contains(code)),
                "{error:?}"
            );
            let seen = engram_worker_harness::join_test_thread(server).unwrap();
            assert_eq!(
                seen.len(),
                1,
                "a refused claim must not be replaced by an object GET: {seen:?}"
            );
        }
    }

    #[test]
    fn session_tail_put_retries_internal_error_and_reads_back_exact_bytes() {
        let context = engram_core::envelope::ObjectContext {
            account_id: [2; 16],
            keyset_id: [3; 16],
            object_id: [4; 16],
            object_type: engram_core::envelope::ObjectType::Slab,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Raw,
        };
        let wire = engram_core::envelope::seal(&[5; 32], &context, &[6; 24], b"record").unwrap();
        let claims = [client_ops::PublishClaim {
            object_id: context.object_id,
            object_type: context.object_type as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        }];
        let receipt = serde_json::json!({ "claim_receipt": client_ops::ClaimReceipt {
            domain: client_ops::ReceiptDomain::Session,
            account_id: [2; 16],
            account_generation: 4,
            reservation_token_digest: [0; 32],
            batch_seq: 1,
            claims_b3: client_ops::publish_claims_digest(&claims),
            expires_at: now_ms() + 600_000,
            mac: [0; 32],
        }});
        let (target, server) = scripted_server(vec![
            json_step(200, receipt),
            json_step(500, serde_json::json!({"code":"internal_error"})),
            Step::Reply(200, b"stored".to_vec()),
            Step::Reply(200, wire.clone()),
        ]);
        with_cached_worker_token(&target);
        target
            .put_session_tail(
                [2; 16],
                4,
                crate::session::writer::TailUpload {
                    object_id: [4; 16],
                    session_ref: [7; 16],
                    claim_seq: 1,
                    first_seq: 1,
                    last_seq: 1,
                    bytes: wire,
                },
            )
            .unwrap();
        let seen = engram_worker_harness::join_test_thread(server).unwrap();
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[1], seen[2], "the same immutable PUT must be replayed");
        assert_eq!(seen[3].0, "GET");
    }

    #[test]
    fn transport_retry_read_resends_after_a_dropped_connection() {
        let (target, server) = scripted_server(vec![
            Step::Drop,
            json_step(200, serde_json::json!({ "account_generation": 3 })),
        ]);
        with_cached_worker_token(&target);

        assert_eq!(target.current_generation(&[0xAB; 16]).unwrap(), 3);
        let seen = engram_worker_harness::join_test_thread(server).unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        for (method, path, _) in &seen {
            assert_eq!(method, "GET");
            assert_eq!(path, &format!("/a/{}/state", hex(&[0xAB; 16])));
        }
    }

    #[test]
    fn transport_retry_read_resends_after_the_edge_reports_its_connection_lost() {
        // The local runtime's answer when a connection inside the edge drops:
        // the bare runtime error followed by its stack trace.
        let (target, server) = scripted_server(vec![
            Step::Reply(
                500,
                b"Error: Network connection lost. at async Object.fetch (index.js:1:1)".to_vec(),
            ),
            Step::Reply(200, b"object wire".to_vec()),
        ]);
        with_cached_worker_token(&target);

        assert_eq!(
            target.get_object(&[0x0B; 16]).unwrap().as_deref(),
            Some(&b"object wire"[..])
        );
        assert_eq!(
            engram_worker_harness::join_test_thread(server)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn transport_retry_idempotent_write_resends_the_identical_request() {
        let (target, server) = scripted_server(vec![
            Step::Drop,
            json_step(200, serde_json::json!({ "applied": true })),
        ]);
        with_cached_worker_token(&target);

        target
            .restore_pin_set([0xAB; 16], [0x01; 16], [0x02; 16], 7, u64::MAX / 2)
            .unwrap();
        let seen = engram_worker_harness::join_test_thread(server).unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0], seen[1], "the resend must be the identical request");
        assert!(seen[0].1.ends_with("/restore"), "{seen:?}");
    }

    #[test]
    fn transport_retry_never_resends_an_answered_refusal() {
        // The trailing success would be taken by a resend that should never
        // happen; the double records it if it does.
        let (target, server) = scripted_server(vec![
            json_step(409, serde_json::json!({ "code": "pin_bound_differently" })),
            json_step(200, serde_json::json!({ "applied": true })),
        ]);
        with_cached_worker_token(&target);

        let error = target
            .restore_pin_set([0xAB; 16], [0x01; 16], [0x02; 16], 7, u64::MAX / 2)
            .unwrap_err();
        assert!(
            matches!(&error, CloudError::Rejected(409, body) if body.contains("pin_bound_differently")),
            "{error:?}"
        );
        assert_eq!(
            engram_worker_harness::join_test_thread(server)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn pin_renewal_resend_refused_as_not_advanced_proves_the_lost_renewal_landed() {
        let (target, server) = scripted_server(vec![
            Step::Drop,
            json_step(
                409,
                serde_json::json!({ "code": "pin_expiry_not_advanced" }),
            ),
        ]);
        with_cached_worker_token(&target);
        target
            .restore_pin_renew([0xAB; 16], [0x01; 16], u64::MAX / 2)
            .unwrap();
        assert_eq!(
            engram_worker_harness::join_test_thread(server)
                .unwrap()
                .len(),
            2
        );

        // The same refusal on a FIRST attempt is a real refusal: nothing was
        // lost, so nothing proves an earlier renewal.
        let (target, server) = scripted_server(vec![json_step(
            409,
            serde_json::json!({ "code": "pin_expiry_not_advanced" }),
        )]);
        with_cached_worker_token(&target);
        assert!(matches!(
            target.restore_pin_renew([0xAB; 16], [0x01; 16], u64::MAX / 2),
            Err(CloudError::Rejected(409, _))
        ));
        assert_eq!(
            engram_worker_harness::join_test_thread(server)
                .unwrap()
                .len(),
            1
        );
    }

    /// A signed control record at `seq`, as the chain returns it.
    fn control_record_wire(seq: u64, act: engram_core::control::LifecycleAct) -> Vec<u8> {
        engram_core::control::record_to_bytes(&engram_core::control::sign_record(
            [0x11; 32],
            seq,
            &ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]),
            engram_core::control::RecordBody::Lifecycle(act),
        ))
    }

    /// A `/chain` page body holding `wires`.
    fn chain_page(wires: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for wire in wires {
            body.extend_from_slice(&(wire.len() as u32).to_le_bytes());
            body.extend_from_slice(wire);
        }
        body
    }

    #[test]
    fn fenced_control_append_lost_after_landing_is_read_back_not_resent() {
        let record = control_record_wire(3, engram_core::control::LifecycleAct::PurgeRequest);
        let (target, server) = scripted_server(vec![
            Step::Drop,
            Step::Reply(200, chain_page(&[&record])),
            // The chain read above shows the append landed, so the client must
            // not resend it; this answer exists only to catch such a resend.
            json_step(200, serde_json::json!({ "applied": true })),
        ]);

        let reply = target.recovery_reset_append(&[0xAB; 16], &record).unwrap();
        assert_eq!(reply, serde_json::json!({ "applied": true }));
        let seen = engram_worker_harness::join_test_thread(server).unwrap();
        let requests: Vec<_> = seen
            .iter()
            .map(|(method, path, _)| format!("{method} {path}"))
            .collect();
        let account = hex(&[0xAB; 16]);
        assert_eq!(
            requests,
            [
                format!("POST /a/{account}/recovery"),
                format!("GET /a/{account}/chain?from=3"),
            ]
        );
    }

    #[test]
    fn fenced_control_append_proven_not_landed_is_resent() {
        let record = control_record_wire(3, engram_core::control::LifecycleAct::PurgeRequest);
        let (target, server) = scripted_server(vec![
            Step::Drop,
            Step::Reply(200, chain_page(&[])),
            json_step(200, serde_json::json!({ "applied": true })),
        ]);

        target.recovery_reset_append(&[0xAB; 16], &record).unwrap();
        let seen = engram_worker_harness::join_test_thread(server).unwrap();
        let methods: Vec<_> = seen.iter().map(|(method, ..)| method.as_str()).collect();
        assert_eq!(methods, ["POST", "GET", "POST"]);
        assert_eq!(seen[0], seen[2], "the resend must be the identical append");
    }

    #[test]
    fn fenced_control_append_is_not_resent_when_another_record_holds_its_sequence() {
        let record = control_record_wire(3, engram_core::control::LifecycleAct::PurgeRequest);
        let other = control_record_wire(
            3,
            engram_core::control::LifecycleAct::QuotaLower { quota_bytes: 1 },
        );
        let (target, server) = scripted_server(vec![
            Step::Drop,
            Step::Reply(200, chain_page(&[&other])),
            json_step(200, serde_json::json!({ "applied": true })),
        ]);

        let error = target
            .recovery_reset_append(&[0xAB; 16], &record)
            .unwrap_err();
        assert!(matches!(error, CloudError::Http(_)), "{error:?}");
        assert_eq!(
            engram_worker_harness::join_test_thread(server)
                .unwrap()
                .len(),
            2
        );
    }

    /// A keystore enrolled with the credentials `with_cached_worker_token`
    /// captures, at `control_head`.
    fn keystore_at(control_head: [u8; 32]) -> crate::keystore::Keystore {
        crate::keystore::Keystore {
            account_id: [2; 16],
            keyset_id: [6; 16],
            device_pseudonym: [5; 16],
            device_seed: [1; 32],
            pending_device_seed: None,
            bmks: vec![(0, [7; 32])],
            wrapper_locator: [8; 32],
            control_head,
            control_seq: 1,
            account_generation: 4,
            cloud_quota_bytes: None,
            genesis_wire: Vec::new(),
            wrapper_wire: Vec::new(),
            roster_devices: Vec::new(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            unknown: Default::default(),
        }
    }

    /// The captured credentials and the cached token never print their
    /// secrets, and a clone of the credentials shares the one seed buffer
    /// instead of copying it.
    #[test]
    fn mint_credentials_never_print_or_copy_the_device_seed() {
        let creds = MintCreds {
            device_seed: [0xA7; 32].into(),
            account_id: [2; 16],
            control_head: [3; 32],
            account_generation: 4,
            device_pseudonym: [5; 16],
        };
        let state = TokenState {
            token: "secret-worker-token".into(),
            exp_unix: 1,
            credentials: creds.clone(),
        };
        let rendered = format!("{creds:?} {state:?}");
        assert!(!rendered.contains("167"), "seed bytes printed: {rendered}");
        assert!(!rendered.contains("secret-worker-token"), "{rendered}");
        let clone = creds.clone();
        assert!(std::sync::Arc::ptr_eq(
            &clone.device_seed.0,
            &creds.device_seed.0
        ));
    }

    /// A mint that fails for any reason other than a stale head is the
    /// request's error. The request is not sent with an empty credential,
    /// whose 401 would name the wrong cause.
    #[test]
    fn a_failed_mint_is_the_request_error_not_an_empty_bearer() {
        let (target, server) = scripted_server(vec![
            json_step(403, serde_json::json!({"code": "device_not_enrolled"})),
            json_step(401, serde_json::json!({"code": "unauthorized"})),
        ]);
        *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
        let error = target.get_object(&[0x0B; 16]).unwrap_err();
        assert!(
            matches!(error, CloudError::Rejected(403, ref body) if body.contains("device_not_enrolled")),
            "{error:?}"
        );
        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 1, "only the mint was sent: {seen:?}");
    }

    /// The renewal target owns its credentials and token: preparing it leaves
    /// the target it came from minting at its own head with its own token.
    #[test]
    fn a_renewal_target_never_replaces_its_parents_credentials_or_token() {
        let (target, server) = scripted_server(vec![json_step(
            200,
            serde_json::json!({ "token": FAR_FUTURE_WORKER_TOKEN }),
        )]);
        with_cached_worker_token(&target);
        let renewal = target
            .session_renewal_target(&keystore_at([9; 32]))
            .unwrap();
        assert_eq!(
            target
                .mint_creds
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .control_head,
            [3; 32]
        );
        assert_eq!(target.bearer().unwrap(), "worker-token");
        assert_eq!(
            renewal
                .mint_creds
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .control_head,
            [9; 32]
        );
        assert_eq!(renewal.bearer().unwrap(), FAR_FUTURE_WORKER_TOKEN);
        assert_eq!(server.join().unwrap().len(), 1);
    }

    /// A `/session` request's timeout comes from the deadline as it stands
    /// after the bearer is minted, so a slow mint cannot push the request past
    /// its deadline.
    #[test]
    fn a_session_request_timeout_is_taken_after_the_bearer_mint() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let replies = [
                format!("{{\"token\":\"{FAR_FUTURE_WORKER_TOKEN}\"}}"),
                "{}".to_string(),
            ];
            for body in replies {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                read_http_request(&mut stream);
                std::thread::sleep(std::time::Duration::from_millis(300));
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        let target = CloudTarget::new(format!("http://{address}"), "test-jwt".into(), None);
        *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(450);
        let result = target.session_once_with_timeout(
            [2; 16],
            &serde_json::json!({"operation": "lease_read"}),
            &|| {
                deadline
                    .checked_duration_since(std::time::Instant::now())
                    .filter(|left| !left.is_zero())
                    .ok_or_else(|| CloudError::Http("deadline passed".into()))
            },
        );
        assert!(
            result.is_err(),
            "the request outlived its deadline: {result:?}"
        );
        server.join().unwrap();
    }

    /// A fold whose session receipt has too little time left for one upload
    /// claims the batch again before the PUT, instead of starting a PUT the
    /// edge would refuse mid-transfer as `claim_receipt_expired`.
    #[test]
    fn a_fold_upload_reclaims_before_its_receipt_runs_out() {
        let context = engram_core::envelope::ObjectContext {
            account_id: [2; 16],
            keyset_id: [3; 16],
            object_id: [4; 16],
            object_type: engram_core::envelope::ObjectType::Slab,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Raw,
        };
        let wire = engram_core::envelope::seal(&[5; 32], &context, &[6; 24], b"record").unwrap();
        let claims = [client_ops::PublishClaim {
            object_id: [4; 16],
            object_type: engram_core::envelope::ObjectType::Slab as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        }];
        let receipt = |expires_at: u64| {
            serde_json::json!({ "claim_receipt": client_ops::ClaimReceipt {
                domain: client_ops::ReceiptDomain::Session,
                account_id: [2; 16],
                account_generation: 4,
                reservation_token_digest: [0; 32],
                batch_seq: 1,
                claims_b3: client_ops::publish_claims_digest(&claims),
                expires_at,
                mac: [0; 32],
            }})
        };
        let (target, server) = scripted_server(vec![
            // Thirty seconds left: less than one request's timeout.
            json_step(200, receipt(now_ms() + 30_000)),
            json_step(200, receipt(now_ms() + 180_000)),
            Step::Reply(200, b"stored".to_vec()),
        ]);
        with_cached_worker_token(&target);
        target
            .put_session_fold_batch(
                [2; 16],
                4,
                &[crate::session::writer::TailUpload {
                    object_id: [4; 16],
                    session_ref: [7; 16],
                    claim_seq: 1,
                    first_seq: 1,
                    last_seq: 1,
                    bytes: wire,
                }],
            )
            .unwrap();
        let seen = server.join().unwrap();
        let requests: Vec<_> = seen
            .iter()
            .map(|(method, path, _)| format!("{method} {path}"))
            .collect();
        assert_eq!(
            requests,
            [
                format!("POST /a/{}/session", hex(&[2; 16])),
                format!("POST /a/{}/session", hex(&[2; 16])),
                format!("PUT /o/{}", hex(&[4; 16])),
            ]
        );
    }

    /// The generation listing refuses a cursor it has already followed, not
    /// only an immediate repeat, so an A, B, A server cannot loop it forever.
    #[test]
    fn generations_listing_refuses_a_cursor_cycle() {
        let page = |next: &str| serde_json::json!({ "rows": [], "next": next });
        let (target, server) = scripted_server(vec![
            json_step(200, page("A")),
            json_step(200, page("B")),
            json_step(200, page("A")),
            json_step(200, page("B")),
        ]);
        with_cached_worker_token(&target);
        let error = target.get_generations(&[2; 16]).unwrap_err();
        assert!(
            matches!(error, CloudError::Http(ref message) if message.contains("cycle")),
            "{error:?}"
        );
        assert_eq!(server.join().unwrap().len(), 3);
    }

    /// A request that cannot be built fails the same way every time, so it is
    /// answered at once rather than sent through every retry.
    #[test]
    fn an_unbuildable_request_is_not_retried() {
        let client = reqwest::blocking::Client::new();
        let attempts = std::cell::Cell::new(0);
        let result = retrying("malformed request", || {
            attempts.set(attempts.get() + 1);
            exchange(client.get("http://exa mple.invalid:notaport/"))
        });
        assert!(result.is_err());
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn object_read_retries_internal_error_then_returns_bytes() {
        let (target, server) = scripted_server(vec![
            json_step(500, serde_json::json!({"code": "internal_error"})),
            Step::Reply(200, b"object wire".to_vec()),
        ]);
        with_cached_worker_token(&target);
        let result = target.get_object(&[0x0B; 16]);
        let requests = server.join().unwrap();
        assert_eq!(result.unwrap().as_deref(), Some(&b"object wire"[..]));
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn object_read_preserves_the_last_server_error_after_all_attempts() {
        let bodies = (1..=TRANSPORT_ATTEMPTS)
            .map(|attempt| serde_json::json!({"code": "internal_error", "attempt": attempt}))
            .collect::<Vec<_>>();
        let (target, server) = scripted_server(
            bodies
                .iter()
                .map(|body| json_step(500, body.clone()))
                .collect(),
        );
        with_cached_worker_token(&target);
        let error = target.get_object(&[0x0B; 16]).unwrap_err();
        assert!(
            matches!(&error, CloudError::Rejected(500, body) if body == &bodies.last().unwrap().to_string()),
            "{error:?}"
        );
        assert_eq!(server.join().unwrap().len(), TRANSPORT_ATTEMPTS as usize);
    }

    #[test]
    fn object_read_missing_is_not_retried() {
        let (target, server) = scripted_server(vec![
            json_step(404, serde_json::json!({"code": "not_found"})),
            Step::Reply(200, b"object wire".to_vec()),
        ]);
        with_cached_worker_token(&target);
        assert!(target.get_object(&[0x0B; 16]).unwrap().is_none());
        assert_eq!(server.join().unwrap().len(), 1);
    }

    /// A gateway error on a read says the Worker's answer never arrived, not
    /// that the read was refused, so the read is asked again. The Worker's own
    /// 503 is an answer and is not.
    #[test]
    fn a_read_answered_by_a_gateway_error_is_asked_again() {
        for status in [502, 504] {
            let (target, server) = scripted_server(vec![
                Step::Reply(status, b"<html>bad gateway</html>".to_vec()),
                Step::Reply(200, b"object wire".to_vec()),
            ]);
            with_cached_worker_token(&target);
            assert_eq!(
                target.get_object(&[0x0B; 16]).unwrap().as_deref(),
                Some(&b"object wire"[..])
            );
            assert_eq!(server.join().unwrap().len(), 2, "{status}");
        }
        let (target, server) = scripted_server(vec![
            json_step(503, serde_json::json!({"error": "unavailable"})),
            Step::Reply(200, b"object wire".to_vec()),
        ]);
        with_cached_worker_token(&target);
        assert!(matches!(
            target.get_object(&[0x0B; 16]),
            Err(CloudError::Rejected(503, _))
        ));
        assert_eq!(server.join().unwrap().len(), 1);
    }
}

#[cfg(test)]
mod strict_hex_tests {
    use super::*;
    #[test]
    fn hex_decoders_reject_signs_unicode_and_wrong_lengths() {
        for value in ["+1", "é0", "0é", "GG", "0"] {
            assert_eq!(hex_decode_public(value), None, "accepted {value}");
        }
        for value in [
            format!("0é{}", "0".repeat(29)),
            format!("+1{}", "0".repeat(30)),
        ] {
            assert_eq!(hex_to_array(&value), None);
        }
        assert_eq!(hex_to_array(&"aA".repeat(16)), Some([0xaa; 16]));
        assert_eq!(hex_to_32(&"Ff".repeat(32)), Some([0xff; 32]));
        assert_eq!(hex_to_32(&"00".repeat(31)), None);
    }
    #[test]
    fn hex_decoders_never_slice_through_unicode() {
        assert_eq!(hex_decode_public("0é0"), None);
        assert_eq!(crate::hex_decode("0é0"), None);
        let id = format!("0é{}", "0".repeat(29));
        assert_eq!(hex_to_array(&id), None);
        assert_eq!(crate::hex_to_16(&id), None);
        let hash = format!("0é{}", "0".repeat(61));
        assert_eq!(hex_to_32(&hash), None);
        assert_eq!(crate::hex_to_32(&hash), None);
    }
}

#[cfg(test)]
fn accept_test_connection(listener: &std::net::TcpListener) -> std::net::TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                // Accepted sockets inherit O_NONBLOCK on macOS. I/O deadlines
                // only bound a blocking read; clear the inherited flag first.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "fixture never received its expected HTTP request"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(error) => panic!("fixture accept: {error}"),
        }
    }
}

#[cfg(test)]
mod paging_and_pin_tests {
    use super::*;
    #[test]
    fn product_restore_get_sends_pin_but_plain_object_reads_do_not() {
        use std::io::{Read, Write};
        use std::sync::Arc;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut headers = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                headers.push(String::from_utf8(request).unwrap().to_ascii_lowercase());
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
                    )
                    .unwrap();
            }
            headers
        });
        let target = CloudTarget::new(format!("http://{addr}"), "jwt".into(), None);
        let pin = CloudRestorePin {
            account_id: [1; 16],
            device: [2; 16],
            rank: 1,
            pin_id: [3; 16],
            last_renewed: Arc::new(std::sync::Mutex::new(Some(std::time::Instant::now()))),
            released: Arc::new(RestorePinRelease {
                target: None,
                account_id: [1; 16],
                pin_id: [3; 16],
                finished: false.into(),
            }),
        };
        assert_eq!(target.get_object(&[4; 16]).unwrap(), Some(b"x".to_vec()));
        assert_eq!(
            target
                .get_object_with_restore_pin(&[4; 16], Some(&pin))
                .unwrap(),
            Some(b"x".to_vec())
        );
        let headers = server.join().unwrap();
        assert!(!headers[0].contains("x-engram-restore-pin"));
        assert!(headers[1].contains(&format!("x-engram-restore-pin: {}\r\n", hex(&[3; 16]))));
    }
    use std::io::{Read, Write};
    #[test]
    fn chain_cursor_is_encoded_and_multistep_cycles_are_rejected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for (index, cursor) in ["A&x=1", "B", "A&x=1"].iter().enumerate() {
                let mut stream = accept_test_connection(&listener);
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = [0; 4096];
                let count = stream.read(&mut request).unwrap();
                let request = std::str::from_utf8(&request[..count]).unwrap();
                if index == 1 {
                    assert!(request.contains("cursor=A%26x%3D1"), "{request}");
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\nx-engram-next-cursor: {cursor}\r\n\r\n").unwrap();
            }
        });
        let target = CloudTarget::new(format!("http://{addr}"), "jwt".into(), None);
        let error = target.get_chain_with_account_jwt(&[1; 16], 0).unwrap_err();
        assert!(
            matches!(error, CloudError::Http(ref message) if message.contains("cycle")),
            "{error:?}"
        );
        engram_worker_harness::join_test_thread(server).unwrap();
    }

    #[tokio::test]
    async fn final_restore_pin_drop_releases_once_without_blocking_async_worker() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut requests = 0;
            while std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                            .unwrap();
                        let mut request = [0; 4096];
                        let _ = stream.read(&mut request).unwrap();
                        requests += 1;
                        release_rx
                            .recv_timeout(std::time::Duration::from_secs(5))
                            .expect("test must release the response after drop returns");
                        stream
                            .set_write_timeout(Some(std::time::Duration::from_secs(3)))
                            .unwrap();
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                        sent.send(requests).unwrap();
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5))
                    }
                    Err(error) => panic!("{error}"),
                }
                if requests == 1 {
                    break;
                }
            }
            requests
        });
        let target = CloudTarget::new(format!("http://{addr}"), String::new(), None);
        let credentials = MintCreds {
            device_seed: [4; 32].into(),
            account_id: [1; 16],
            control_head: [5; 32],
            account_generation: 0,
            device_pseudonym: [3; 16],
        };
        *target.mint_creds.lock().unwrap() = Some(credentials.clone());
        *target.token.lock().unwrap() = Some(TokenState {
            token: "test-token".into(),
            exp_unix: u64::MAX,
            credentials,
        });
        let released = std::sync::Arc::new(RestorePinRelease {
            target: Some(target),
            account_id: [1; 16],
            pin_id: [2; 16],
            finished: std::sync::atomic::AtomicBool::new(false),
        });
        let pin = CloudRestorePin {
            account_id: [1; 16],
            device: [3; 16],
            rank: 1,
            pin_id: [2; 16],
            last_renewed: Default::default(),
            released,
        };
        let clone = pin.clone();
        drop(clone);
        assert!(received.try_recv().is_err());
        let (dropped_tx, dropped_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            drop(pin);
            dropped_tx.send(()).unwrap();
        });
        let dropped = tokio::task::spawn_blocking(move || {
            dropped_rx.recv_timeout(std::time::Duration::from_secs(5))
        })
        .await
        .unwrap();
        let _ = release_tx.send(());
        dropped.expect("final pin drop must return before the release HTTP response");
        engram_worker_harness::join_test_thread(dropper).unwrap();
        let count = tokio::task::spawn_blocking(move || {
            received
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
        })
        .await
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(engram_worker_harness::join_test_thread(server).unwrap(), 1);
    }
}

#[cfg(test)]
#[path = "cloud_lease_tests.rs"]
mod lease_tests;

fn session_claim_wire(
    upload: &crate::session::writer::TailUpload,
    generation: u32,
    expiry: u64,
) -> Result<engram_core::cloud::rows::SessionClaimWire, CloudError> {
    use engram_core::cloud::rows::{SessionClaimProvenanceWire, SessionClaimWire};
    let header = engram_core::envelope::parse_header(&upload.bytes)
        .map_err(|_| CloudError::Http("session object envelope is malformed".into()))?;
    Ok(SessionClaimWire {
        object_id: upload.object_id,
        object_type: header.object_type as u8,
        wire_len: upload.bytes.len() as u64,
        wire_b3: *blake3::hash(&upload.bytes).as_bytes(),
        session_provenance: SessionClaimProvenanceWire {
            session_ref: upload.session_ref,
            claim_seq: upload.claim_seq,
            first_seq: upload.first_seq,
            last_seq: upload.last_seq,
            account_generation: u64::from(generation),
            key_epoch: u64::from(header.key_epoch),
        },
        claim_expiry: expiry,
    })
}

fn session_index_chunk(
    children: &[engram_core::cloud::rows::IndexChild],
) -> Result<Vec<u8>, CloudError> {
    engram_core::cloud::rows::encode_index_chunk(children)
        .map_err(|error| CloudError::Http(format!("index chunk: {error}")))
}

#[cfg(test)]
pub(crate) mod fold_test_server {
    use super::*;
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        thread::JoinHandle,
    };
    /// Each recorded request as (method, path, body).
    type RecordedRequests = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;
    pub struct Server {
        pub target: CloudTarget,
        pub objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        pub requests: RecordedRequests,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
        address: std::net::SocketAddr,
    }
    impl Server {
        pub fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let objects = Arc::new(Mutex::new(BTreeMap::<String, Vec<u8>>::new()));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let (stored, seen, stopping) = (objects.clone(), requests.clone(), stop.clone());
            let thread = std::thread::spawn(move || {
                for connection in listener.incoming() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    let mut stream = connection.unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                        .unwrap();
                    let mut request = Vec::new();
                    let (method, path, body) = loop {
                        let mut chunk = [0; 8192];
                        let count = stream.read(&mut chunk).unwrap();
                        assert!(count > 0);
                        request.extend_from_slice(&chunk[..count]);
                        let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n")
                        else {
                            continue;
                        };
                        let headers = std::str::from_utf8(&request[..end]).unwrap();
                        let len = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if request.len() < end + 4 + len {
                            continue;
                        }
                        let mut line = headers.lines().next().unwrap().split_whitespace();
                        break (
                            line.next().unwrap().to_string(),
                            line.next().unwrap().to_string(),
                            request[end + 4..end + 4 + len].to_vec(),
                        );
                    };
                    seen.lock()
                        .unwrap()
                        .push((method.clone(), path.clone(), body.clone()));
                    let (status, reply) = if method == "GET" {
                        match stored.lock().unwrap().get(&path).cloned() {
                            Some(bytes) => (200, bytes),
                            None => (404, Vec::new()),
                        }
                    } else if method == "PUT" {
                        stored.lock().unwrap().insert(path, body);
                        (200, b"{}".to_vec())
                    } else if path.ends_with("/session") {
                        let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let claims: Vec<engram_core::cloud::rows::SessionClaimWire> =
                            serde_json::from_value(request["claims"].clone()).unwrap();
                        let publish: Vec<_> = claims
                            .iter()
                            .map(|claim| client_ops::PublishClaim {
                                object_id: claim.object_id,
                                object_type: claim.object_type,
                                wire_len: claim.wire_len,
                                wire_b3: claim.wire_b3,
                            })
                            .collect();
                        let receipt = client_ops::ClaimReceipt {
                            domain: client_ops::ReceiptDomain::Session,
                            account_id: [1; 16],
                            account_generation: claims[0].session_provenance.account_generation,
                            batch_seq: claims
                                .iter()
                                .map(|claim| claim.session_provenance.claim_seq)
                                .max()
                                .unwrap(),
                            claims_b3: client_ops::publish_claims_digest(&publish),
                            reservation_token_digest: [0; 32],
                            expires_at: claims[0].claim_expiry,
                            mac: [0; 32],
                        };
                        (
                            200,
                            serde_json::to_vec(&serde_json::json!({"claim_receipt":receipt}))
                                .unwrap(),
                        )
                    } else {
                        (200, b"{}".to_vec())
                    };
                    write!(
                        stream,
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        reply.len()
                    )
                    .unwrap();
                    stream.write_all(&reply).unwrap();
                }
            });
            let target = CloudTarget::new(format!("http://{address}"), "test".into(), None);
            let credentials = MintCreds {
                device_seed: [4; 32].into(),
                account_id: [1; 16],
                control_head: [0; 32],
                account_generation: 1,
                device_pseudonym: [3; 16],
            };
            crate::session::device_lease::legacy_fixture(
                &target,
                credentials.account_id,
                credentials.device_pseudonym,
            );
            *target.mint_creds.lock().unwrap() = Some(credentials.clone());
            *target.token.lock().unwrap() = Some(TokenState {
                token: "fixture".into(),
                exp_unix: u64::MAX,
                credentials,
            });
            Self {
                target,
                objects,
                requests,
                stop,
                thread: Some(thread),
                address,
            }
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.address);
            engram_worker_harness::join_test_thread(self.thread.take().unwrap()).unwrap();
        }
    }

    #[test]
    fn maximum_input_fold_uses_binary_rows_and_one_bounded_claim_batch() {
        use engram_core::commit::{
            ObjRef, SessionIndex, SessionIndexChildKind, SessionIndexEntry, SessionIndexLevel,
        };
        let server = Server::new();
        let ks = crate::session::state::tests::keystore();
        let reference = |i: u64| ObjRef {
            object_id: blake3::hash(&i.to_le_bytes()).as_bytes()[..16]
                .try_into()
                .unwrap(),
            digest: [0; 32],
            encoding_id: 0,
            key_epoch: 0,
            raw_len: 0,
            wire_len: 0,
            wire_b3: [0; 32],
        };
        let indexes = [
            SessionIndex {
                level: SessionIndexLevel::Leaf,
                entries: (0..257)
                    .map(|i| SessionIndexEntry {
                        kind: SessionIndexChildKind::Slab,
                        obj: reference(i),
                    })
                    .collect(),
            },
            SessionIndex {
                level: SessionIndexLevel::Super,
                entries: (257..705)
                    .map(|i| SessionIndexEntry {
                        kind: SessionIndexChildKind::LeafIndex,
                        obj: reference(i),
                    })
                    .collect(),
            },
        ];
        for (i, index) in indexes.iter().enumerate() {
            server
                .target
                .declare_session_index(&ks, [5; 16], [i as u8; 16], index)
                .unwrap();
            server
                .target
                .finalize_session_index(&ks, [5; 16], [i as u8; 16], index)
                .unwrap();
        }
        let uploads: Vec<_> = (0u64..262)
            .map(|i| {
                let object_id = reference(i).object_id;
                let context = engram_core::envelope::ObjectContext {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    object_id,
                    object_type: engram_core::envelope::ObjectType::Slab,
                    key_epoch: 0,
                    encoding: engram_core::envelope::Encoding::Raw,
                };
                crate::session::writer::TailUpload {
                    object_id,
                    session_ref: [5; 16],
                    claim_seq: i + 1,
                    first_seq: 0,
                    last_seq: u64::MAX,
                    bytes: engram_core::envelope::seal(&[9; 32], &context, &[0; 24], b"fixture")
                        .unwrap(),
                }
            })
            .collect();
        server
            .target
            .put_session_fold_batch(ks.account_id, 1, &uploads)
            .unwrap();
        let requests = server.requests.lock().unwrap();
        let chunks: Vec<_> = requests
            .iter()
            .filter(|(_, path, _)| path.ends_with("/chunk"))
            .collect();
        let row_bytes: usize = chunks.iter().map(|(_, _, body)| body.len()).sum();
        assert_eq!(
            row_bytes,
            705 * 17,
            "maximum-input registration must send 17-byte rows"
        );
        for (_, _, body) in chunks {
            engram_core::cloud::rows::decode_index_chunk(body).unwrap();
        }
        assert_eq!(
            requests
                .iter()
                .filter(|(_, path, _)| path.ends_with("/session"))
                .count(),
            1
        );
        let claim = requests
            .iter()
            .find(|(_, path, _)| path.ends_with("/session"))
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&claim.2).unwrap();
        assert!(
            body.get("claim").is_none(),
            "all session uploads use the batch wire"
        );
        assert_eq!(body["claims"].as_array().unwrap().len(), uploads.len());
        assert!(claim.2.len() <= 65_536 + 257 * 512);
        assert_eq!(
            requests
                .iter()
                .filter(|(method, _, _)| method == "GET")
                .count(),
            0
        );
    }
}
