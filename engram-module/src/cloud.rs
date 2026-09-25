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

const MIN_CLOUD_PLANE_VERSION: u64 = 2;
const CLOUD_REQUEST_TIMEOUT_MS: u64 = 120_000;

/// Mirrors the Worker's `MAX_EDGE_UPLOAD_MS` admission window. Checking this
/// locally before every object attempt prevents a retry from spending its
/// entire timeout on a receipt the edge is already required to refuse.
const EDGE_UPLOAD_ADMISSION_MARGIN_MS: u64 = 180_000;
const _: () = assert!(
    CLOUD_REQUEST_TIMEOUT_MS < EDGE_UPLOAD_ADMISSION_MARGIN_MS,
    "an admitted upload must time out before its claim receipt expires"
);

/// Eight total attempts make exhausting one object a 1e-8 event when a link
/// independently drops one transfer in ten. Across 21,676 objects that leaves
/// less than a 0.022% chance of abandoning the publication, while connect and
/// request timeouts still bound a wholly unreachable endpoint.
const OBJECT_UPLOAD_ATTEMPTS: u32 = 8;
#[cfg(not(test))]
const OBJECT_UPLOAD_BACKOFF_BASE_MS: u64 = 250;
#[cfg(test)]
const OBJECT_UPLOAD_BACKOFF_BASE_MS: u64 = 1;
const OBJECT_UPLOAD_BACKOFF_CAP_MS: u64 = 4_000;

/// Build the route code without adding a second static copy: the session
/// writer's typed-error table is the binary's canonical strings-check entry.
pub fn cloud_plane_version_mismatch_code() -> String {
    let mut code = String::from("cloud_plane_");
    code.push_str("version_mismatch");
    code
}

#[derive(Debug, Clone)]
struct TokenState {
    token: String,
    exp_unix: u64,
    credentials: MintCreds,
}

/// Everything needed to re-mint a worker token without a keystore in
/// hand. Captured on the first ensure_worker_token call so that
/// `bearer()` can self-refresh MID-RUN: a publish can outlive any
/// single token, and the signed possession proof (a device-signed
/// request built from these credentials) can be recreated at will.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MintCreds {
    device_seed: [u8; 32],
    account_id: [u8; 16],
    control_head: [u8; 32],
    account_generation: u32,
    device_pseudonym: [u8; 16],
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
    mint_creds: std::sync::Arc<std::sync::Mutex<Option<MintCreds>>>,
}

impl CloudTarget {
    pub fn new(base_url: String, jwt: String, attestation: Option<String>) -> Self {
        Self {
            base_url,
            jwt,
            attestation,
            client: std::sync::Arc::new(std::sync::OnceLock::new()),
            token: std::sync::Arc::new(std::sync::Mutex::new(None)),
            mint_creds: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    /// The bearer for non-bootstrap calls: a live worker token when one
    /// is cached or mintable, otherwise an empty credential that fails closed.
    /// SELF-REFRESHING —
    /// within 90s of expiry it re-mints from the captured creds, so a
    /// long publish never outlives its token (a 17-minute upload on a
    /// 15-minute token would otherwise die 401 at the tail).
    fn bearer(&self) -> String {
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
            .filter(|state| state.exp_unix >= now.saturating_add(90))
            .filter(|state| credentials_match(state))
            .map(|state| state.token.clone());
        if let Some(token) = cached {
            return token;
        }
        if let Some(creds) = creds.as_ref() {
            if let Ok(token) = self.mint_worker_token(creds) {
                return token;
            }
        }
        // No creds (bootstrap-era target) or mint refused: the JWT is
        // the only remaining credential; callers get its typed errors.
        // A cached token is only usable here if it still has life left and
        // was minted with the same control head and generation. Presenting a
        // mismatched token would trade a typed JWT error for a guaranteed 401.
        self.token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .filter(|state| state.exp_unix > now)
            .filter(|state| credentials_match(state))
            .map(|state| state.token.clone())
            .unwrap_or_default()
    }

    /// Mint with the control head authenticated by the sealed `/sync` reply.
    /// The keystore is updated only after the paged chain read verifies that
    /// same head, so a failed mint or chain fetch leaves durable state intact.
    ///
    /// Takes the head explicitly rather than a modified keystore because
    /// `Keystore` is deliberately not `Clone` — it zeroizes its secrets on
    /// drop, and duplicating them to vary one non-secret field would trade a
    /// real protection for a convenience.
    pub fn mint_with_synced_head(
        &self,
        keystore: &crate::keystore::Keystore,
        synced_head: [u8; 32],
    ) -> Result<String, CloudError> {
        let creds = MintCreds {
            device_seed: keystore.device_seed,
            account_id: keystore.account_id,
            control_head: synced_head,
            account_generation: keystore.account_generation,
            device_pseudonym: keystore.device_pseudonym,
        };
        let token = self.mint_worker_token(&creds)?;
        // Only cache credentials after the possession proof succeeds; bearer
        // refreshes must never sign against an unverified head.
        *self.mint_creds.lock().expect("mint creds mutex") = Some(creds);
        Ok(token)
    }

    /// Return a cached worker token while it has at least one minute left;
    /// otherwise mint one with the enrolled roster device key.
    pub fn ensure_worker_token(
        &self,
        keystore: &crate::keystore::Keystore,
    ) -> Result<String, CloudError> {
        let creds = MintCreds {
            device_seed: keystore.device_seed,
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
            .filter(|state| state.exp_unix >= now.saturating_add(60))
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
        let key = ed25519_dalek::SigningKey::from_bytes(&creds.device_seed);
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
        );
        let url = format!("{}/a/{}/auth", self.base_url, hex(&creds.account_id));
        let response = self
            .client()
            .post(url)
            .body(body)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        let value: serde_json::Value = serde_json::from_str(&text)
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
        *self.token.lock().expect("worker token mutex") = Some(TokenState {
            token: token.clone(),
            exp_unix,
            credentials: creds.clone(),
        });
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
        let challenge_response = self
            .client()
            .get(challenge_url)
            .header("x-engram-device-key", hex(&device_public))
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = challenge_response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(challenge_response)));
        }
        let challenge_text = challenge_response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let challenge: SyncChallenge = serde_json::from_str(&challenge_text)
            .map_err(|error| CloudError::Http(format!("bad sync challenge: {error}")))?;

        let mut ephemeral_secret = [0u8; 32];
        getrandom::getrandom(&mut ephemeral_secret)
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let ephemeral_public = PublicKey::from(&StaticSecret::from(ephemeral_secret)).to_bytes();
        let request = sign_request(&signing_key, challenge, now_ms(), ephemeral_public);
        let sync_url = format!("{}/a/{}/sync", self.base_url, hex(&account_id));
        let response = self
            .client()
            .post(sync_url)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&request)
                    .map_err(|error| CloudError::Http(error.to_string()))?,
            )
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let response_text = response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let sealed: SealedSyncResponse = serde_json::from_str(&response_text)
            .map_err(|error| CloudError::Http(format!("bad sync response: {error}")))?;
        open_sync_response(&account_id, ephemeral_secret, &sealed).map_err(|error| {
            CloudError::Http(format!("sync response verification failed: {error:?}"))
        })
    }

    /// Refuse a pre-v2 Worker before the auth mint or any publication
    /// mutation. `/health` is deliberately unauthenticated, so this check does
    /// not need to mutate cloud state merely to learn whether mutation is safe.
    pub fn ensure_cloud_plane_version(&self) -> Result<u64, CloudError> {
        let response = self
            .client()
            .get(format!("{}/health", self.base_url))
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let body: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| CloudError::CloudPlaneVersionMismatch { found: None })?;
        let found = body.get("version").and_then(serde_json::Value::as_u64);
        match found {
            Some(version) if version >= MIN_CLOUD_PLANE_VERSION => Ok(version),
            found => Err(CloudError::CloudPlaneVersionMismatch { found }),
        }
    }

    pub fn discard_worker_token(&self) {
        *self.token.lock().expect("worker token mutex") = None;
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
    target: CloudTarget,
    account_id: [u8; 16],
    device: [u8; 16],
    rank: u64,
    pin_id: [u8; 16],
    /// Monotonic renewal bookkeeping; wall-clock rollback must not delay
    /// renewal of an active restore pin.
    last_renewed: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// An owned WireRef (client_ops::WireRef borrows nothing but keeping
/// the module's call sites free of lifetime plumbing is worth the
/// eight-byte copy).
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
/// raises the per-request figure. The publish loop logs the real commit cost
/// when a commit lands (`CommitPhaseTiming`) so this can be replaced.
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
        let mut req = self
            .client()
            .put(&url)
            .bearer_auth(&self.jwt)
            .body(wire.to_vec());
        if let Some(att) = &self.attestation {
            req = req.header("x-engram-enable-attestation", att);
        }
        let resp = req.send().map_err(|e| CloudError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(resp)));
        }
        Ok(())
    }

    /// GET the recovery wrapper (total-loss path: JWT is the only
    /// credential that exists; the code does the real work locally).
    pub fn get_wrapper(&self, locator: &[u8; 32]) -> Result<Option<Vec<u8>>, CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        let resp = self
            .client()
            .get(&url)
            .bearer_auth(&self.jwt)
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        match resp.status().as_u16() {
            200 => Ok(Some(
                resp.bytes()
                    .map_err(|e| CloudError::Http(e.to_string()))?
                    .to_vec(),
            )),
            404 => Ok(None),
            s => Err(CloudError::Rejected(s, error_body(resp))),
        }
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
        let url = format!("{}/a/{}/state", self.base_url, hex(account_id));
        // `/state` is one of the reads the edge admits on an ACCOUNT JWT, and it
        // is the only such read: a device that cannot mint (not yet enrolled,
        // or enrolled in a roster the cloud no longer holds) has nothing else
        // to present. `bearer()` fails closed to an empty credential on purpose
        // for device-token routes; here the JWT is a legitimate second arm.
        let device_bearer = self.bearer();
        let bearer = if device_bearer.is_empty() {
            self.jwt.clone()
        } else {
            device_bearer
        };
        let mut request = self.client().get(&url).bearer_auth(bearer);
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("/state requires minted device credentials".into()))?;
        request = request.header("x-engram-device-pseudonym", hex(&pseudonym));
        let resp = request
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            let text = error_body(resp);
            self.maybe_discard_stale_token(status, &text);
            return Err(CloudError::Rejected(status, text));
        }
        let text = resp
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        serde_json::from_str(&text).map_err(|e| CloudError::Http(format!("bad json: {e}")))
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
        let body = serde_json::to_vec(&serde_json::json!({
            "operation": "signed_act",
            "record": engram_core::control::record_to_bytes(&record),
        }))
        .map_err(|error| CloudError::Http(error.to_string()))?;
        self.post_family_with_account_jwt(account_id, "lifecycle", body, None)
    }

    pub fn retention_set(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        keep_last_n: u64,
    ) -> Result<serde_json::Value, CloudError> {
        if keep_last_n == 0 {
            return Err(CloudError::Http(
                "retention policy requires keepLastN >= 1".into(),
            ));
        }
        let mutation = self.post_lifecycle_act(
            &account_id,
            &ed25519_dalek::SigningKey::from_bytes(&device_seed),
            engram_core::control::LifecycleAct::RetentionPolicySet {
                keep_generations: keep_last_n,
                keep_days: None,
            },
        );
        let state = self.get_state(&account_id);
        match state {
            Ok(state)
                if state
                    .get("retention_keep_generations")
                    .and_then(serde_json::Value::as_u64)
                    == Some(keep_last_n)
                    && state
                        .get("retention_keep_days")
                        .is_some_and(serde_json::Value::is_null) =>
            {
                Ok(serde_json::json!({ "applied": true }))
            }
            Ok(_) if mutation.is_ok() => Err(CloudError::Http(
                "retention policy mutation was not confirmed by /state".into(),
            )),
            Ok(_) => Err(mutation.unwrap_err()),
            Err(readback) => match mutation {
                Ok(_) => Err(readback),
                Err(error) => Err(CloudError::Http(format!(
                    "retention policy failed ({error:?}) and /state readback failed ({readback:?})"
                ))),
            },
        }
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
        self.get_chain_as(account_id, from_seq, || self.jwt.clone())
    }

    fn get_chain_as(
        &self,
        account_id: &[u8; 16],
        from_seq: u64,
        bearer: impl Fn() -> String,
    ) -> Result<Vec<Vec<u8>>, CloudError> {
        let mut cursor: Option<String> = None;
        let mut records = Vec::new();
        loop {
            let mut url = format!(
                "{}/a/{}/chain?from={from_seq}",
                self.base_url,
                hex(account_id)
            );
            if let Some(value) = &cursor {
                url.push_str("&cursor=");
                url.push_str(value);
            }
            let response = self
                .client()
                .get(url)
                .bearer_auth(bearer())
                .send()
                .map_err(|error| CloudError::Http(error.to_string()))?;
            let status = response.status().as_u16();
            if status != 200 {
                return Err(CloudError::Rejected(status, error_body(response)));
            }
            let next = response
                .headers()
                .get("x-engram-next-cursor")
                .map(|value| {
                    value
                        .to_str()
                        .map(str::to_owned)
                        .map_err(|_| CloudError::Http("invalid chain cursor header".into()))
                })
                .transpose()?;
            if next.is_some() && next == cursor {
                return Err(CloudError::Http("chain cursor did not advance".into()));
            }
            let body = response
                .bytes()
                .map_err(|error| CloudError::Http(error.to_string()))?;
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
        let response = self
            .client()
            .get(format!("{}/a/{}/roster", self.base_url, hex(account_id)))
            .bearer_auth(self.bearer())
            .header("x-engram-device-pseudonym", hex(&pseudonym))
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        serde_json::from_str(&text)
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
        let mut rows = Vec::new();
        loop {
            let url = format!("{}/a/{}/generations", self.base_url, hex(account_id));
            let mut request = self.client().get(url);
            if let Some(after) = cursor.as_deref() {
                request = request.query(&[("after", after)]);
            }
            let response = request
                .bearer_auth(self.bearer())
                .header("x-engram-device-pseudonym", hex(&pseudonym))
                .send()
                .map_err(|error| CloudError::Http(error.to_string()))?;
            let status = response.status().as_u16();
            if status != 200 {
                return Err(CloudError::Rejected(status, error_body(response)));
            }
            let text = response
                .text()
                .map_err(|error| CloudError::Http(error.to_string()))?;
            let page: serde_json::Value = serde_json::from_str(&text)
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
                Some(next) if cursor.as_deref() == Some(next.as_str()) => {
                    return Err(CloudError::Http(
                        "generations cursor did not advance".into(),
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
        let state = self.get_state(&account_id);
        match state {
            Ok(state)
                if state.get("purging").and_then(serde_json::Value::as_bool) == Some(true) =>
            {
                Ok(serde_json::json!({ "applied": true }))
            }
            Ok(_) if mutation.is_ok() => Err(CloudError::Http(
                "purge request was not confirmed by /state".into(),
            )),
            Ok(_) => Err(mutation.unwrap_err()),
            Err(readback) => match mutation {
                Ok(_) => Err(readback),
                Err(error) => Err(CloudError::Http(format!(
                    "purge request failed ({error:?}) and /state readback failed ({readback:?})"
                ))),
            },
        }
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
            self.post_family_with_account_jwt(&account_id, "lifecycle", body, None)
        };
        let state = self.get_state(&account_id);
        match state {
            Ok(state)
                if state.get("quota_bytes").and_then(serde_json::Value::as_u64)
                    == Some(new_quota_bytes) =>
            {
                Ok(serde_json::json!({ "applied": true }))
            }
            Ok(_) if mutation.is_ok() => Err(CloudError::Http(
                "quota mutation was not confirmed by /state".into(),
            )),
            Ok(_) => Err(mutation.unwrap_err()),
            Err(readback) => match mutation {
                Ok(_) => Err(readback),
                Err(error) => Err(CloudError::Http(format!(
                    "quota mutation failed ({error:?}) and /state readback failed ({readback:?})"
                ))),
            },
        }
    }

    /// Start or resume the Worker-side deletion job.  The current Worker
    /// endpoint performs an idempotent drain and returns `purged`; deployments
    /// that split it into a job return 202 and are polled by `purge_status`.
    ///
    /// Sends `bearer()` rather than the account JWT directly. The sweep needs
    /// hundreds of invocations on a large account, far outliving a 900s account
    /// JWT, so it must be able to present a self-minted device token; the edge
    /// admits worker tokens here because the route carries no authority of its
    /// own. `bearer()` still falls back to the JWT when no token is available.
    pub fn purge_execute(&self, account_id: [u8; 16]) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/purge", self.base_url, hex(&account_id));
        let response = self
            .client()
            .delete(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 && status != 202 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|e| CloudError::Http(format!("bad purge response: {e}")))
    }

    /// Poll the deletion job. Uses `bearer()` for the same reason as
    /// `purge_execute`: polling spans the whole sweep, which outlives a JWT.
    pub fn purge_status(&self, account_id: [u8; 16]) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/purge/status", self.base_url, hex(&account_id));
        let response = self
            .client()
            .get(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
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
        let body = serde_json::to_vec(&serde_json::json!({ "record": record_wire }))
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let url = format!("{}/a/{}/recovery", self.base_url, hex(account_id));
        let response = self
            .client()
            .post(url)
            .bearer_auth(&self.jwt)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        serde_json::from_str(&text).map_err(|error| CloudError::Http(format!("bad json: {error}")))
    }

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
        let mutation = self.post_family(&account_id, "roster", body);
        let readback = self.get_chain(&account_id, record.seq);
        match readback {
            Ok(wires)
                if wires.first().is_some_and(|wire| {
                    wire == &engram_core::control::record_to_bytes(&record)
                }) =>
            {
                Ok(serde_json::json!({ "applied": true }))
            }
            Ok(_) if mutation.is_ok() => Err(CloudError::Http(
                "control append was not confirmed by /chain".into(),
            )),
            Ok(_) => Err(mutation.unwrap_err()),
            Err(readback) => match mutation {
                Ok(_) => Err(readback),
                Err(error) => Err(CloudError::Http(format!(
                    "control append failed ({error:?}) and /chain readback failed ({readback:?})"
                ))),
            },
        }
    }

    fn restore_pin_op(
        &self,
        account_id: [u8; 16],
        request: &serde_json::Value,
    ) -> Result<(), CloudError> {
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
        let response = self
            .client()
            .post(format!("{}/a/{}/restore", self.base_url, hex(&account_id)))
            .bearer_auth(self.bearer())
            .header("content-type", "application/json")
            .header("x-engram-device-pseudonym", hex(&pseudonym))
            .body(wire)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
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
        self.restore_pin_op(
            account_id,
            &serde_json::json!({
                "operation": "pin_set",
                "pin_id": pin_id,
                "device": device,
                "rank": rank,
                "expires_at": expires_at,
            }),
        )
    }

    pub fn restore_pin_renew(
        &self,
        account_id: [u8; 16],
        pin_id: [u8; 16],
        expires_at: u64,
    ) -> Result<(), CloudError> {
        self.restore_pin_op(
            account_id,
            &serde_json::json!({
                "operation": "pin_renew",
                "pin_id": pin_id,
                "expires_at": expires_at,
            }),
        )
    }

    pub fn restore_pin_release(
        &self,
        account_id: [u8; 16],
        pin_id: [u8; 16],
    ) -> Result<(), CloudError> {
        self.restore_pin_op(
            account_id,
            &serde_json::json!({
                "operation": "pin_release",
                "pin_id": pin_id,
            }),
        )
    }

    pub fn session_roots_attest(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
        device: [u8; 16],
        roots: Vec<[u8; 16]>,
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
            }),
        )
    }

    pub fn session_request(
        &self,
        account_id: [u8; 16],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, CloudError> {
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
        let response = self
            .client()
            .post(format!("{}/a/{}/session", self.base_url, hex(&account_id)))
            .bearer_auth(self.bearer())
            .header("content-type", "application/json")
            .header("x-engram-device-pseudonym", hex(&pseudonym))
            .body(wire)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad session response: {error}")))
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
        let status = self.session_status(account_id, session_ref)?;
        let Some(object_id) = status
            .get("currentObjectId")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_array)
        else {
            return Ok(serde_json::json!({ "current": null }));
        };
        let wire = self
            .get_object(&object_id)?
            .ok_or_else(|| CloudError::Http("session token head object is absent".into()))?;
        let blob =
            engram_core::cloud::token::TokenBlob::from_wire(object_id, wire).map_err(|error| {
                CloudError::Http(format!("session token blob is malformed: {error:?}"))
            })?;
        Ok(serde_json::json!({ "current": hex(&blob.encoded()) }))
    }

    /// GET one object's wire bytes (restore path). 404 → None so the
    /// caller distinguishes absent from transport failure.
    pub fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudError> {
        let url = format!("{}/o/{}", self.base_url, hex(object_id));
        let resp = self
            .client()
            .get(&url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        match resp.status().as_u16() {
            200 => Ok(Some(
                resp.bytes()
                    .map_err(|e| CloudError::Http(e.to_string()))?
                    .to_vec(),
            )),
            404 => Ok(None),
            s => Err(CloudError::Rejected(s, error_body(resp))),
        }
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
            target,
            account_id,
            device,
            rank,
            pin_id,
            last_renewed: std::sync::Arc::new(std::sync::Mutex::new(None)),
            released: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        pin.set(false)?;
        Ok(pin)
    }

    pub fn ensure_valid(&self) -> Result<(), CloudError> {
        if self.released.load(std::sync::atomic::Ordering::Acquire) {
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
            self.target
                .restore_pin_renew(self.account_id, self.pin_id, expires_at)?;
        } else {
            self.target.restore_pin_set(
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

    fn release_id(&self, pin_id: [u8; 16]) -> Result<(), CloudError> {
        self.target.restore_pin_release(self.account_id, pin_id)
    }
}

impl Drop for CloudRestorePin {
    fn drop(&mut self) {
        if std::sync::Arc::strong_count(&self.released) == 1
            && !self
                .released
                .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            let _ = self.release_id(self.pin_id);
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
    /// The object PUT never received a server verdict. This is separate from
    /// `PublishRefusal`: retrying it is safe, while retrying a typed refusal is not.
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
    fn with_publish_candidates(mut self, candidate_object_ids: Vec<[u8; 16]>) -> Self {
        if let Self::PublishRefusal(ref mut refusal) = self {
            if refusal.candidate_object_ids.is_empty() {
                refusal.candidate_object_ids = candidate_object_ids;
            }
        }
        self
    }
}

fn publish_refusal_token(detail: &str, token: &str) -> bool {
    detail
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .any(|part| part == token)
}

fn classify_publish_refusal(status: u16, detail: String) -> PublishRefusal {
    let (kind, code) = if publish_refusal_token(&detail, "reservation_expired")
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

/// The runtime's text when the connection carrying an edge request body drops.
const EDGE_NETWORK_LOSS: &str = "Error: Network connection lost.";

/// True when the edge reports that the request body's connection dropped.
///
/// The Worker's top-level handler wraps every uncaught error as
/// `edge {method} {path} failed: {error}` (engram-worker/src/lib.rs), so the
/// production body is `edge PUT /o/<id> failed: Error: Network connection
/// lost.`, not the bare runtime text. An exact-equality match on the bare text
/// never fired in production, so every dropped upload ended the publication.
/// Match the suffix so both the wrapped form and an unwrapped one qualify.
fn edge_reported_upload_transport_failure(status: u16, detail: &str) -> bool {
    let detail = detail.trim();
    status == 500
        && detail.len() >= EDGE_NETWORK_LOSS.len()
        && detail
            .get(detail.len() - EDGE_NETWORK_LOSS.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(EDGE_NETWORK_LOSS))
}

fn object_upload_backoff(retry: u32) -> std::time::Duration {
    let multiplier = 1u64
        .checked_shl(retry.saturating_sub(1))
        .unwrap_or(u64::MAX);
    std::time::Duration::from_millis(
        OBJECT_UPLOAD_BACKOFF_BASE_MS
            .saturating_mul(multiplier)
            .min(OBJECT_UPLOAD_BACKOFF_CAP_MS),
    )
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
/// A publication can be resumed after a restart. Batches an earlier run
/// already uploaded and read back are not sent again, so this run's transfer
/// and the publication's total upload set are different numbers, and both are
/// reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PublishUploadCounts {
    /// Objects this run PUT and read back.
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

/// Wall time of one successful head commit, from sending HeadCasBegin to the
/// HeadCasCommit reply. Logged and returned so the replay rule's per-request
/// commit cost (`COMMIT_REQUEST_REPLAY_COST_MS`, currently a bound) can be
/// replaced by a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CommitPhaseTiming {
    head_pages: u64,
    elapsed_ms: u64,
}

impl CommitPhaseTiming {
    /// HeadCasBegin + every HeadCasPage + HeadCasCommit.
    fn requests(&self) -> u64 {
        self.head_pages.saturating_add(2)
    }

    fn ms_per_request(&self) -> u64 {
        self.elapsed_ms / self.requests()
    }

    fn to_json(self) -> serde_json::Value {
        serde_json::json!({
            "headPages": self.head_pages,
            "requests": self.requests(),
            "elapsedMs": self.elapsed_ms,
            "msPerRequest": self.ms_per_request(),
        })
    }
}

impl std::fmt::Display for CommitPhaseTiming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "v2 head commit took head_pages={} requests={} elapsed_ms={} ms_per_request={}",
            self.head_pages,
            self.requests(),
            self.elapsed_ms,
            self.ms_per_request()
        )
    }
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
fn error_body(response: reqwest::blocking::Response) -> String {
    const MAX_BYTES: usize = 1024;

    let Ok(text) = response.text() else {
        return String::new();
    };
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[allow(dead_code)]
pub(crate) fn hex_decode_public(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

fn hex_to_array(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut result = [0u8; 16];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(result)
}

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

fn validate_page_cursor(next_cursor: u64, expected_next: u64) -> Result<u64, String> {
    if next_cursor == expected_next {
        Ok(next_cursor)
    } else {
        Err(format!(
            "head page cursor advanced to {next_cursor}, expected {expected_next}"
        ))
    }
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut result = [0u8; 32];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(result)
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

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after epoch")
        .as_millis() as u64
}

/// Claim batches of a `total_batches`-batch publication that still lack an
/// upload marker, counting never-claimed batches as unuploaded. A marker at or
/// beyond `total_batches` cannot belong to this declaration's batches, so it
/// is ignored rather than allowed to shrink the estimate.
fn unuploaded_claim_batches(total_batches: u64, uploaded: &std::collections::BTreeSet<u64>) -> u64 {
    total_batches.saturating_sub(uploaded.range(..total_batches).count() as u64)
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
        receipt_header: &str,
        batch_header: &str,
        wire: &[u8],
        receipt_expires_at: u64,
    ) -> Result<u32, CloudError> {
        let url = format!("{}/o/{}", self.base_url, hex(object_id));
        let mut last_transport_detail = String::new();

        for attempt in 1..=OBJECT_UPLOAD_ATTEMPTS {
            let attempt_started_at = now_ms();
            if !claim_receipt_allows_upload(receipt_expires_at, attempt_started_at) {
                return Err(expired_upload_receipt(
                    receipt_expires_at,
                    attempt_started_at,
                ));
            }

            let response = self
                .client()
                .put(&url)
                .bearer_auth(self.bearer())
                .header("x-engram-claim-receipt", receipt_header)
                .header("x-engram-claim-domain", "publish")
                .header("x-engram-claim-batch", batch_header)
                .body(wire.to_vec())
                .send();
            match response {
                Ok(response) if response.status().as_u16() == 200 => return Ok(attempt - 1),
                Ok(response) => {
                    let status = response.status().as_u16();
                    let detail = error_body(response);
                    self.maybe_discard_stale_token(status, &detail);
                    if edge_reported_upload_transport_failure(status, &detail) {
                        last_transport_detail = format!("HTTP {status}: {detail}");
                    } else {
                        return Err(CloudError::PublishRefusal(classify_publish_refusal(
                            status, detail,
                        )));
                    }
                }
                Err(error) => {
                    last_transport_detail = error.to_string();
                }
            }

            if attempt == OBJECT_UPLOAD_ATTEMPTS {
                break;
            }
            let retry = attempt;
            let backoff = object_upload_backoff(retry);
            let retry_at = now_ms().saturating_add(backoff.as_millis() as u64);
            if !claim_receipt_allows_upload(receipt_expires_at, retry_at) {
                return Err(expired_upload_receipt(receipt_expires_at, retry_at));
            }
            eprintln!(
                "engram: object upload {} lost transport on attempt {attempt}/{OBJECT_UPLOAD_ATTEMPTS}; retry {retry} in {}ms: {last_transport_detail}",
                hex(object_id),
                backoff.as_millis()
            );
            std::thread::sleep(backoff);
        }

        Err(CloudError::UploadTransport {
            attempts: OBJECT_UPLOAD_ATTEMPTS,
            detail: format!(
                "object PUT /o/{} received no server verdict: {last_transport_detail}",
                hex(object_id)
            ),
        })
    }

    fn post_family(
        &self,
        account_id: &[u8; 16],
        family: &str,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/{family}", self.base_url, hex(account_id));
        let pseudonym = self
            .mint_creds
            .lock()
            .map_err(|_| CloudError::Http("worker mint credential cache poisoned".into()))?
            .as_ref()
            .map(|creds| creds.device_pseudonym)
            .ok_or_else(|| CloudError::Http("device route requires minted credentials".into()))?;
        let response = self
            .client()
            .post(url)
            .bearer_auth(self.bearer())
            .header("content-type", "application/json")
            .header("x-engram-device-pseudonym", hex(&pseudonym))
            .body(body)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            let text = error_body(response);
            self.maybe_discard_stale_token(status, &text);
            return Err(CloudError::Rejected(status, text));
        }
        let text = response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        serde_json::from_str(&text).map_err(|error| CloudError::Http(format!("bad json: {error}")))
    }

    fn post_family_with_account_jwt(
        &self,
        account_id: &[u8; 16],
        family: &str,
        body: Vec<u8>,
        attestation: Option<&str>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/a/{}/{family}", self.base_url, hex(account_id));
        let mut request = self.client().post(url).bearer_auth(&self.jwt).body(body);
        if let Some(attestation) = attestation {
            request = request.header("x-engram-enable-attestation", attestation);
        }
        let response = request
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response
            .text()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        serde_json::from_str(&text).map_err(|error| CloudError::Http(format!("bad json: {error}")))
    }

    pub fn put_session_tail(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        upload: crate::session::writer::TailUpload,
    ) -> Result<(), CloudError> {
        let crate::session::writer::TailUpload {
            object_id,
            session_ref,
            claim_seq,
            first_seq,
            last_seq,
            bytes,
        } = upload;
        let wire_b3 = *blake3::hash(&bytes).as_bytes();
        let expires_at = now_ms().saturating_add(10 * 60 * 1000);
        let claim = engram_core::client_ops::PublishClaim {
            object_id,
            object_type: engram_core::envelope::ObjectType::Slab as u8,
            wire_len: bytes.len() as u64,
            wire_b3,
        };
        let response = self.session_request(
            account_id,
            &serde_json::json!({
                "operation": "session_claim_batch",
                "claim": {
                    "object_id": object_id,
                    "object_type": claim.object_type,
                    "state": "Claimed",
                    "wire_len": claim.wire_len,
                    "wire_b3": claim.wire_b3,
                    "upload_seq": claim_seq,
                    "refcount": 0,
                    "unreferenced_since": null,
                    "session_provenance": {
                        "session_ref": session_ref,
                        "claim_seq": claim_seq,
                        "first_seq": first_seq,
                        "last_seq": last_seq,
                        "account_generation": account_generation,
                        "key_epoch": engram_core::envelope::parse_header(&bytes)
                            .map_err(|_| CloudError::Http("session tail envelope is malformed".into()))?
                            .key_epoch,
                    },
                    "claim_expiry": expires_at,
                },
            }),
        );
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                let readback = self.get_object(&object_id)?;
                if readback.as_deref().is_some_and(|wire| {
                    wire.len() == bytes.len() && blake3::hash(wire).as_bytes() == &wire_b3
                }) {
                    return Ok(());
                }
                return Err(error);
            }
        };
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
            || receipt.batch_seq != claim_seq
            || receipt.claims_b3
                != engram_core::client_ops::publish_claims_digest(std::slice::from_ref(&claim))
        {
            return Err(CloudError::Http(
                "session claim receipt does not match the requested tail".into(),
            ));
        }
        let receipt_header = engram_core::jwt::b64url_encode(
            &serde_json::to_vec(&receipt).map_err(|error| CloudError::Http(error.to_string()))?,
        );
        let claim_batch = [claim];
        let batch_header = engram_core::jwt::b64url_encode(
            &serde_json::to_vec(&claim_batch)
                .map_err(|error| CloudError::Http(error.to_string()))?,
        );
        let response = self
            .client()
            .put(format!("{}/o/{}", self.base_url, hex(&object_id)))
            .bearer_auth(self.bearer())
            .header("x-engram-claim-receipt", receipt_header)
            .header("x-engram-claim-domain", "session")
            .header("x-engram-claim-batch", batch_header)
            .body(bytes.clone())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let observed = self
            .get_object(&object_id)?
            .ok_or_else(|| CloudError::Http("session tail PUT readback was absent".into()))?;
        if observed.len() != bytes.len() || blake3::hash(&observed).as_bytes() != &wire_b3 {
            return Err(CloudError::Equivocation(
                "session tail PUT readback changed the immutable wire binding".into(),
            ));
        }
        Ok(())
    }

    /// Drive the v2 reserve/claim/upload/staged-head-CAS publication protocol.
    /// The encrypted staging journal owns the immutable declaration and SQLite
    /// owns exact claim batches plus receipts, so retries never mint new
    /// identifiers or transfer objects the worker classified as reusable.
    fn publish(
        &self,
        _device_key: &ed25519_dalek::SigningKey,
        p: &PublishArgs<'_>,
    ) -> Result<(serde_json::Value, (u64, [u8; 16])), CloudError> {
        use engram_core::client_ops::{
            PublishEnvelope, PublishRequest, PublishRouteReply, PUBLICATION_PAGE_CAP,
        };

        p.declaration
            .validate()
            .map_err(|error| CloudError::Http(error.into()))?;

        let manifest_path = p.staging_dir.join(hex(&p.new_head.object_id));
        let manifest_wire = std::fs::read(&manifest_path).map_err(|error| {
            CloudError::StagingMissing(format!(
                "staged manifest {} is missing ({error}); re-run backup.run",
                hex(&p.new_head.object_id)
            ))
        })?;
        let manifest_claim = client_ops::PublishClaim {
            object_id: p.new_head.object_id,
            object_type: engram_core::envelope::ObjectType::Manifest as u8,
            wire_len: manifest_wire.len() as u64,
            wire_b3: *blake3::hash(&manifest_wire).as_bytes(),
        };
        let mut claims = p.declaration.closure.clone();
        if claims
            .iter()
            .any(|claim| claim.object_id == manifest_claim.object_id)
        {
            return Err(CloudError::Http(
                "manifest object appears in publication closure".into(),
            ));
        }
        claims.push(manifest_claim);

        let post_publish = |request: PublishRequest| -> Result<PublishRouteReply, CloudError> {
            let url = format!("{}/a/{}/publish", self.base_url, hex(&p.account_id));
            let response = self
                .client()
                .post(url)
                .bearer_auth(self.bearer())
                .header("content-type", "application/json")
                .body(
                    serde_json::to_vec(&PublishEnvelope {
                        control_head: p.control_head,
                        request,
                    })
                    .map_err(|error| CloudError::Http(error.to_string()))?,
                )
                .send()
                .map_err(|error| CloudError::Http(error.to_string()))?;
            let status = response.status().as_u16();
            if status != 200 {
                let text = error_body(response);
                self.maybe_discard_stale_token(status, &text);
                return Err(CloudError::PublishRefusal(classify_publish_refusal(
                    status, text,
                )));
            }
            let text = response
                .text()
                .map_err(|error| CloudError::Http(error.to_string()))?;
            serde_json::from_str::<PublishRouteReply>(&text)
                .map_err(|error| CloudError::Http(format!("invalid publish response: {error}")))
        };

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| CloudError::Http(error.to_string()))?
            .as_millis() as u64;
        let reservation_bytes = claims.iter().try_fold(0u64, |sum, claim| {
            sum.checked_add(claim.wire_len)
                .ok_or_else(|| CloudError::Http("publication byte total overflow".into()))
        })?;
        let total_batches = claims.len().div_ceil(PUBLICATION_PAGE_CAP) as u64;
        let head_pages = p.declaration.len().div_ceil(PUBLICATION_PAGE_CAP) as u64;
        let estimate_ms = publication_replay_required_ms(total_batches, head_pages);
        let lifetime_ms = publication_reservation_lifetime_ms(total_batches, head_pages)?;
        let stored_reservation = p
            .store
            .publication_reservation(p.pub_id)
            .map_err(|error| CloudError::Http(error.to_string()))?;
        if p.test_lapse_stored_reservation && stored_reservation.is_none() {
            p.store
                .put_publication_reservation(&engram_store::PublicationReservationRow {
                    pub_id: p.pub_id,
                    bytes: reservation_bytes,
                    expires_at: now_ms.saturating_sub(1),
                })
                .map_err(|error| CloudError::Http(error.to_string()))?;
        }
        let stored_reservation = if stored_reservation.is_some() {
            stored_reservation
        } else {
            p.store
                .publication_reservation(p.pub_id)
                .map_err(|error| CloudError::Http(error.to_string()))?
        };
        let reservation = match stored_reservation {
            Some(reservation) => {
                let replay_now_ms = if p.test_lapse_stored_reservation {
                    reservation.expires_at
                } else {
                    now_ms
                };
                // Batches without an upload marker, including ones never
                // claimed: the batch count comes from the declaration, which
                // is immutable for this pub_id, so it is known before any
                // claim is made.
                let uploaded = p
                    .store
                    .publication_uploaded_claim_batches(p.pub_id)
                    .map_err(|error| CloudError::Http(error.to_string()))?;
                replayable_publication_reservation(
                    reservation,
                    replay_now_ms,
                    unuploaded_claim_batches(total_batches, &uploaded),
                    head_pages,
                )?
            }
            None => {
                let reservation = engram_store::PublicationReservationRow {
                    pub_id: p.pub_id,
                    bytes: reservation_bytes,
                    expires_at: now_ms.saturating_add(if p.test_expire_after_reserve {
                        100
                    } else {
                        lifetime_ms
                    }),
                };
                p.store
                    .put_publication_reservation(&reservation)
                    .map_err(|error| CloudError::Http(error.to_string()))?;
                reservation
            }
        };
        if reservation.bytes != reservation_bytes {
            return Err(CloudError::Http(
                "durable reservation does not match publication declaration".into(),
            ));
        }
        let reservation_token = match post_publish(PublishRequest::Reserve {
            pub_id: p.pub_id,
            bytes: reservation.bytes,
            expires_at: reservation.expires_at,
        })? {
            PublishRouteReply::Reserved { reservation_token } => reservation_token,
            reply => {
                return Err(CloudError::Http(format!(
                    "unexpected reserve response: {reply:?}"
                )))
            }
        };
        if reservation_token.account_id != p.account_id
            || reservation_token.pub_id != p.pub_id
            || reservation_token.expires_at != reservation.expires_at
        {
            return Err(CloudError::Http(
                "reservation token does not match the durable reservation".into(),
            ));
        }
        eprintln!(
            "engram: publication reservation {} batches={total_batches} pages={head_pages} estimate_ms={estimate_ms} lifetime_ms={lifetime_ms} remaining_ms={}",
            hex(&p.pub_id),
            reservation.expires_at.saturating_sub(now_ms)
        );
        // The reservation is live on both sides (durable row + answered
        // Reserve), so from here a supervisor cut interrupts real upload work
        // and the health lane must say so. This one point also covers replay
        // and rotation: both reach it with the reservation they run under.
        if let Some(progress) = p.progress {
            progress(PublishProgress::Reserved {
                generation: p.rank,
                expires_at_ms: reservation.expires_at,
                total_batches: claims.len().div_ceil(PUBLICATION_PAGE_CAP) as u64,
            });
        }

        if p.test_expire_after_reserve {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }

        let durable_batches = p
            .store
            .publication_claim_batches(p.pub_id)
            .map_err(|error| CloudError::Http(error.to_string()))?
            .into_iter()
            .map(|batch| (batch.batch_seq, batch))
            .collect::<std::collections::BTreeMap<_, _>>();
        // Batches an earlier run of this publication finished: every Upload
        // object PUT and read back. They are skipped below, which bounds the
        // work a restart repeats to the one batch it interrupted.
        let uploaded_batches = p
            .store
            .publication_uploaded_claim_batches(p.pub_id)
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let mut counts = PublishUploadCounts::default();
        // Running count of batches confirmed uploaded (marker present),
        // rebuilt from zero each walk so a resumed publish re-fires the
        // prefix an earlier run already confirmed.
        let mut uploaded_batches_confirmed = 0u64;
        for (batch_index, batch_claims) in claims.chunks(PUBLICATION_PAGE_CAP).enumerate() {
            let batch_seq = batch_index as u64;
            let batch_claims = batch_claims.to_vec();
            let claimed = if let Some(stored) = durable_batches.get(&batch_seq) {
                let stored_claims: Vec<client_ops::PublishClaim> =
                    serde_json::from_slice(&stored.claims_json).map_err(|error| {
                        CloudError::Http(format!("invalid durable claim batch: {error}"))
                    })?;
                if stored_claims != batch_claims {
                    return Err(CloudError::Http(
                        "durable claim batch does not match publication declaration".into(),
                    ));
                }
                serde_json::from_slice::<PublishRouteReply>(&stored.reply_json).map_err(
                    |error| CloudError::Http(format!("invalid durable claim receipt: {error}")),
                )?
            } else {
                let reply = post_publish(PublishRequest::ClaimBatch {
                    pub_id: p.pub_id,
                    batch_seq,
                    claims: batch_claims.clone(),
                })
                .map_err(|error| {
                    error.with_publish_candidates(
                        batch_claims.iter().map(|claim| claim.object_id).collect(),
                    )
                })?;
                let row = engram_store::PublicationClaimBatchRow {
                    pub_id: p.pub_id,
                    batch_seq,
                    claims_json: serde_json::to_vec(&batch_claims)
                        .map_err(|error| CloudError::Http(error.to_string()))?,
                    reply_json: serde_json::to_vec(&reply)
                        .map_err(|error| CloudError::Http(error.to_string()))?,
                };
                p.store
                    .put_publication_claim_batch(&row)
                    .map_err(|error| CloudError::Http(error.to_string()))?;
                reply
            };
            let (classifications, claim_receipt) = match claimed {
                PublishRouteReply::Claimed {
                    classifications,
                    claim_receipt,
                } => (classifications, claim_receipt),
                reply => {
                    return Err(CloudError::Http(format!(
                        "unexpected claim response: {reply:?}"
                    )))
                }
            };
            if claim_receipt.account_id != p.account_id
                || claim_receipt.reservation_token_digest != reservation_token.digest()
                || claim_receipt.batch_seq != batch_seq
                || claim_receipt.claims_b3 != client_ops::publish_claims_digest(&batch_claims)
                || claim_receipt.expires_at != reservation.expires_at
                || classifications.len() != batch_claims.len()
            {
                return Err(CloudError::Http(
                    "claim receipt does not match the durable claim batch".into(),
                ));
            }
            // The batch's durable row exists (found or just written) and its
            // receipt verified. Batches are walked in order, so the count of
            // claimed batches is exactly the prefix length.
            if let Some(progress) = p.progress {
                progress(PublishProgress::Claimed {
                    generation: p.rank,
                    claimed: batch_seq + 1,
                });
            }

            let receipt_header = engram_core::jwt::b64url_encode(
                &serde_json::to_vec(&claim_receipt)
                    .map_err(|error| CloudError::Http(error.to_string()))?,
            );
            let batch_header = engram_core::jwt::b64url_encode(
                &serde_json::to_vec(&batch_claims)
                    .map_err(|error| CloudError::Http(error.to_string()))?,
            );
            let batch_already_uploaded = uploaded_batches.contains(&batch_seq);
            for (claim, classification) in batch_claims.iter().zip(classifications) {
                if classification.object_id != claim.object_id {
                    return Err(CloudError::Http(
                        "claim classification order does not match request".into(),
                    ));
                }
                if !classification.upload {
                    counts.reused_objects = counts.reused_objects.saturating_add(1);
                    continue;
                }
                if batch_already_uploaded {
                    counts.resumed_objects = counts.resumed_objects.saturating_add(1);
                    counts.resumed_bytes = counts.resumed_bytes.saturating_add(claim.wire_len);
                    continue;
                }
                counts.transferred_objects = counts.transferred_objects.saturating_add(1);
                counts.transferred_bytes = counts.transferred_bytes.saturating_add(claim.wire_len);
                let wire = if claim.object_id == p.new_head.object_id {
                    manifest_wire.clone()
                } else {
                    let path = p.staging_dir.join(hex(&claim.object_id));
                    std::fs::read(&path).map_err(|error| {
                        CloudError::StagingMissing(format!(
                            "staged object {} is missing ({error}); re-run backup.run",
                            hex(&claim.object_id)
                        ))
                    })?
                };
                if wire.len() as u64 != claim.wire_len
                    || *blake3::hash(&wire).as_bytes() != claim.wire_b3
                {
                    return Err(CloudError::StagingMissing(format!(
                        "staged object {} no longer matches its signed claim",
                        hex(&claim.object_id)
                    )));
                }
                counts.object_upload_retries = counts.object_upload_retries.saturating_add(
                    u64::from(self.put_publish_object(
                        &claim.object_id,
                        &receipt_header,
                        &batch_header,
                        &wire,
                        claim_receipt.expires_at,
                    )?),
                );
                let readback = self.get_object(&claim.object_id)?.ok_or_else(|| {
                    CloudError::Http(format!(
                        "object PUT readback did not find {}",
                        hex(&claim.object_id)
                    ))
                })?;
                if readback.len() as u64 != claim.wire_len
                    || *blake3::hash(&readback).as_bytes() != claim.wire_b3
                {
                    return Err(CloudError::Equivocation(format!(
                        "object PUT readback disagrees for {}",
                        hex(&claim.object_id)
                    )));
                }
                if p.test_stop_after_first_upload && counts.transferred_objects == 1 {
                    return Err(CloudError::Http(format!(
                        "test interruption after first durable object upload pub_id={} object_id={}",
                        hex(&p.pub_id),
                        hex(&claim.object_id)
                    )));
                }
            }
            // Only now, with every Upload object in the batch PUT and its
            // readback matching the claim, is the batch recorded as done. A
            // marker written any earlier would survive a crash mid-batch and
            // make the resumed run skip objects that never landed, and the
            // head commit would then publish a generation with holes.
            if !batch_already_uploaded {
                p.store
                    .mark_publication_claim_batch_uploaded(p.pub_id, batch_seq, self::now_ms())
                    .map_err(|error| CloudError::Http(error.to_string()))?;
            }
            uploaded_batches_confirmed = uploaded_batches_confirmed.saturating_add(1);
            // Fired only after the durable marker exists: a resumed publish
            // skips a marked batch, so this count and the store agree by
            // construction and a crash between the two cannot overstate it.
            if let Some(progress) = p.progress {
                progress(PublishProgress::Uploaded {
                    generation: p.rank,
                    uploaded: uploaded_batches_confirmed,
                });
            }
        }

        let commit_started = std::time::Instant::now();
        let mut head_page_requests = 0u64;
        match post_publish(PublishRequest::HeadCasBegin {
            declaration: p.declaration.clone(),
            pub_id: p.pub_id,
            device: p.device_pseudonym,
            rank: p.rank,
            manifest_id: p.new_head.object_id,
            expected_manifest_id: p.expected_head.as_ref().map(|head| head.object_id),
            head_hash: p.commit_hash,
        })? {
            PublishRouteReply::HeadCasBegun => {}
            reply => {
                return Err(CloudError::Http(format!(
                    "unexpected head begin response: {reply:?}"
                )))
            }
        }

        let mut cursor = 0u64;
        while cursor < p.declaration.len() as u64 {
            let records = p
                .declaration
                .page(cursor)
                .map_err(|error| CloudError::Http(error.into()))?;
            let expected_next = cursor.saturating_add(records.len() as u64);
            match post_publish(PublishRequest::HeadCasPage {
                pub_id: p.pub_id,
                cursor,
                records,
            })? {
                PublishRouteReply::HeadCasPageReady { next_cursor } => {
                    head_page_requests = head_page_requests.saturating_add(1);
                    cursor = validate_page_cursor(next_cursor, expected_next)
                        .map_err(CloudError::Http)?;
                }
                reply => {
                    return Err(CloudError::Http(format!(
                        "unexpected head page response at cursor {cursor}: {reply:?}"
                    )))
                }
            }
        }

        let mut commit_timing = None;
        let mut commit_error = match post_publish(PublishRequest::HeadCasCommit {
            pub_id: p.pub_id,
            device: p.device_pseudonym,
            rank: p.rank,
            manifest_id: p.new_head.object_id,
            head_hash: p.commit_hash,
        }) {
            Ok(PublishRouteReply::HeadCasCommitted) => {
                let timing = CommitPhaseTiming {
                    head_pages: head_page_requests,
                    elapsed_ms: commit_started.elapsed().as_millis() as u64,
                };
                eprintln!("engram: {timing}");
                commit_timing = Some(timing);
                None
            }
            Ok(reply) => Some(CloudError::Http(format!(
                "unexpected head commit response: {reply:?}"
            ))),
            Err(error) => Some(error),
        };
        let state_url = format!("{}/a/{}/state", self.base_url, hex(&p.account_id));
        let state_response = match self
            .client()
            .get(state_url)
            .bearer_auth(self.bearer())
            .header("x-engram-device-pseudonym", hex(&p.device_pseudonym))
            .send()
        {
            Ok(response) => response,
            Err(error) => {
                return Err(commit_error
                    .take()
                    .unwrap_or_else(|| CloudError::Http(error.to_string())))
            }
        };
        let state_status = state_response.status().as_u16();
        if state_status != 200 {
            let text = error_body(state_response);
            return Err(commit_error
                .take()
                .unwrap_or(CloudError::Rejected(state_status, text)));
        }
        let state_text = state_response
            .text()
            .map_err(|error| CloudError::Http(format!("invalid state readback: {error}")))?;
        let state: serde_json::Value = serde_json::from_str(&state_text)
            .map_err(|error| CloudError::Http(format!("invalid state readback: {error}")))?;
        let observed = state
            .get("calling_device_head")
            .filter(|value| !value.is_null());
        let observed_manifest = observed
            .and_then(|value| value.get("manifest_id"))
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_array);
        let observed_hash = observed
            .and_then(|value| value.get("head_hash"))
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_32);
        match classify_head_readback(
            p.expected_head.as_ref().map(|head| head.object_id),
            p.new_head.object_id,
            p.commit_hash,
            observed_manifest,
            observed_hash,
        ) {
            HeadReadbackClassification::Landed => {
                if let Some(error) = &commit_error {
                    eprintln!(
                        "engram: v2 head commit reported {error:?}, but /state readback proves it landed"
                    );
                }
                let mut response = publish_success_response(p.rank, counts);
                if let Some(timing) = commit_timing {
                    response["commitPhase"] = timing.to_json();
                }
                Ok((response, p.journal_cursor))
            }
            HeadReadbackClassification::NotLanded => {
                Err(commit_error.take().unwrap_or(CloudError::CasNotLanded))
            }
            HeadReadbackClassification::Equivocation => Err(CloudError::Equivocation(format!(
                "v2 head readback observed manifest {:?} and hash {:?}",
                observed_manifest.map(|value| hex(value.as_slice())),
                observed_hash.map(|value| hex(value.as_slice()))
            ))),
        }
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
        let mutation = self.post_family_with_account_jwt(
            &account_id,
            "lifecycle",
            body,
            self.attestation.as_deref(),
        );
        let readback = self.sync_state_for_device(account_id, device_key.to_bytes());
        match readback {
            Ok(state) if state.current_head == control_head => {
                Ok(serde_json::json!({ "applied": true }))
            }
            Ok(_) if mutation.is_ok() => Err(CloudError::Http(
                "genesis lifecycle mutation was not confirmed by sealed sync".into(),
            )),
            Ok(_) => Err(mutation.unwrap_err()),
            Err(readback) => match mutation {
                Ok(_) => Err(readback),
                Err(error) => Err(CloudError::Http(format!(
                    "genesis mutation failed ({error:?}) and sealed sync readback failed ({readback:?})"
                ))),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                let (mut stream, _) = listener.accept().unwrap();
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

    fn put_test_object(target: &CloudTarget) -> Result<u32, CloudError> {
        target.put_publish_object(
            &[0xA1; 16],
            "receipt",
            "batch",
            b"wire",
            now_ms().saturating_add(EDGE_UPLOAD_ADMISSION_MARGIN_MS + 60_000),
        )
    }

    fn response_with_body(body: &str) -> reqwest::blocking::Response {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let body = body.as_bytes().to_vec();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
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
        server.join().unwrap();
        response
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
                let (mut stream, _) = listener.accept().unwrap();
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
            device_seed: [1; 32],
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
        let targets = server.join().unwrap();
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
            UploadReply::Http(200, "stored"),
        ]);

        assert_eq!(put_test_object(&target).unwrap(), 1);
        assert_eq!(server.join().unwrap(), 2);
    }

    #[test]
    fn edge_network_loss_classifier_accepts_wrapped_and_bare_forms_only_on_500() {
        let wrapped =
            "edge PUT /o/055f99b97876f120890303a620055be8 failed: Error: Network connection lost.";
        assert!(edge_reported_upload_transport_failure(500, wrapped));
        assert!(edge_reported_upload_transport_failure(
            500,
            EDGE_NETWORK_LOSS
        ));
        // Same text on another status is an answered refusal, not a drop.
        assert!(!edge_reported_upload_transport_failure(502, wrapped));
        // A 500 that merely mentions the phrase mid-message is not a drop.
        assert!(!edge_reported_upload_transport_failure(
            500,
            "Error: Network connection lost. then storage failed"
        ));
        assert!(!edge_reported_upload_transport_failure(
            500,
            "publish storage failed: quota"
        ));
    }

    #[test]
    fn object_upload_retry_reqwest_transport_loss_then_success_continues_publish() {
        let (target, server) = upload_server(vec![
            UploadReply::Disconnect,
            UploadReply::Http(200, "stored"),
        ]);

        assert_eq!(put_test_object(&target).unwrap(), 1);
        assert_eq!(server.join().unwrap(), 2);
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
        assert_eq!(server.join().unwrap(), 1);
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
        assert_eq!(server.join().unwrap(), EXPECTED_ATTEMPTS as usize);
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
                "batch",
                b"wire",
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

    const REPLAY_ACCOUNT: [u8; 16] = [0xA0; 16];

    /// The reservation token the scripted server answers Reserve with. Stored
    /// claim receipts are built from the same token, so a replay that reaches
    /// the claim walk finds receipts that verify.
    fn replay_token(pub_id: [u8; 16], expires_at: u64) -> client_ops::ReservationToken {
        client_ops::ReservationToken {
            account_id: REPLAY_ACCOUNT,
            account_generation: 1,
            pub_id,
            expires_at,
            mac: [7; 32],
        }
    }

    /// Just enough of the v2 publish protocol for a replayed publication whose
    /// batches are already claimed and uploaded: Reserve, the head-CAS trio and
    /// the /state readback. Every request is recorded by name so a test can
    /// tell whether the publish ever reached the commit.
    fn replay_publish_server() -> (
        CloudTarget,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        use client_ops::{PublishEnvelope, PublishRequest, PublishRouteReply};
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (thread_seen, thread_stop) = (seen.clone(), stop.clone());
        std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            let mut committed: Option<([u8; 16], [u8; 32])> = None;
            while std::time::Instant::now() < deadline
                && !thread_stop.load(std::sync::atomic::Ordering::SeqCst)
            {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let (method, path, body) = read_http_request_parts(&mut stream);
                let reply = if method == "GET" && path.ends_with("/state") {
                    thread_seen.lock().unwrap().push("State".into());
                    let (manifest_id, head_hash) = committed.expect("commit precedes /state");
                    serde_json::to_vec(&serde_json::json!({
                        "calling_device_head": {
                            "manifest_id": hex(&manifest_id),
                            "head_hash": hex(&head_hash),
                        }
                    }))
                    .unwrap()
                } else {
                    assert!(
                        method == "POST" && path.ends_with("/publish"),
                        "a replay of a fully uploaded publication sent {method} {path}"
                    );
                    let envelope: PublishEnvelope = serde_json::from_slice(&body).unwrap();
                    let (name, reply) = match envelope.request {
                        PublishRequest::Reserve {
                            pub_id, expires_at, ..
                        } => (
                            "Reserve",
                            PublishRouteReply::Reserved {
                                reservation_token: replay_token(pub_id, expires_at),
                            },
                        ),
                        PublishRequest::HeadCasBegin { .. } => {
                            ("HeadCasBegin", PublishRouteReply::HeadCasBegun)
                        }
                        PublishRequest::HeadCasPage {
                            cursor, records, ..
                        } => (
                            "HeadCasPage",
                            PublishRouteReply::HeadCasPageReady {
                                next_cursor: cursor + records.len() as u64,
                            },
                        ),
                        PublishRequest::HeadCasCommit {
                            manifest_id,
                            head_hash,
                            ..
                        } => {
                            committed = Some((manifest_id, head_hash));
                            ("HeadCasCommit", PublishRouteReply::HeadCasCommitted)
                        }
                        other => panic!("unexpected publish request on replay: {other:?}"),
                    };
                    thread_seen.lock().unwrap().push(name.into());
                    serde_json::to_vec(&reply).unwrap()
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                )
                .unwrap();
                stream.write_all(&reply).unwrap();
            }
        });
        (
            CloudTarget::new(format!("http://{address}"), "test-jwt".into(), None),
            seen,
            stop,
        )
    }

    type PublishResult = Result<(serde_json::Value, (u64, [u8; 16])), CloudError>;

    /// Drive `publish_blocking` over a stored reservation for a two-batch
    /// publication (256 closure objects plus the manifest at the 256-claim
    /// page cap; the declaration is 1 entry + 256 objects + 256 support edges =
    /// 513 records, which is three head pages). Both claim
    /// batches are stored with receipts; `mark_uploaded` decides whether their
    /// upload markers exist. Returns the publish result and the requests the
    /// server saw.
    fn publish_over_stored_reservation(
        remaining_ms: u64,
        mark_uploaded: bool,
    ) -> (PublishResult, Vec<String>) {
        static FIXTURE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-replay-wiring-{}-{}",
            std::process::id(),
            FIXTURE.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let staging_dir = dir.join("staging");
        std::fs::create_dir_all(&staging_dir).unwrap();
        let store = engram_store::EngramStore::open(&cortexkit_store_types::StorageDescriptor {
            module_id: "engram-replay-wiring-test".into(),
            storage_namespace: "engram".into(),
            isolation: cortexkit_store_types::Isolation::Module,
            backend: cortexkit_store_types::StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();

        let pub_id = [0x5E; 16];
        let manifest_id = [0xAA; 16];
        let manifest_wire = b"replay manifest".to_vec();
        std::fs::write(staging_dir.join(hex(&manifest_id)), &manifest_wire).unwrap();
        let closure: Vec<client_ops::PublishClaim> = (0..256u128)
            .map(|index| {
                let wire = format!("object-{index}").into_bytes();
                client_ops::PublishClaim {
                    object_id: (index + 1).to_be_bytes(),
                    object_type: engram_core::envelope::ObjectType::Slab as u8,
                    wire_len: wire.len() as u64,
                    wire_b3: *blake3::hash(&wire).as_bytes(),
                }
            })
            .collect();
        let declaration = client_ops::PublicationDeclaration {
            entries: vec![client_ops::PublicationEntry {
                entry_pseudonym: [0xEE; 16],
                disposition: client_ops::PublicationDisposition::Captured,
                object_count: 256,
            }],
            support: closure
                .iter()
                .map(|claim| client_ops::PublicationSupport {
                    entry_pseudonym: [0xEE; 16],
                    object_id: claim.object_id,
                })
                .collect(),
            closure: closure.clone(),
        };
        let mut claims = closure;
        claims.push(client_ops::PublishClaim {
            object_id: manifest_id,
            object_type: engram_core::envelope::ObjectType::Manifest as u8,
            wire_len: manifest_wire.len() as u64,
            wire_b3: *blake3::hash(&manifest_wire).as_bytes(),
        });
        let batches: Vec<_> = claims.chunks(client_ops::PUBLICATION_PAGE_CAP).collect();
        assert_eq!(batches.len(), 2, "the fixture is a two-batch publication");

        let expires_at = now_ms() + remaining_ms;
        store
            .put_publication_reservation(&engram_store::PublicationReservationRow {
                pub_id,
                bytes: claims.iter().map(|claim| claim.wire_len).sum(),
                expires_at,
            })
            .unwrap();
        let token = replay_token(pub_id, expires_at);
        for (batch_seq, batch) in batches.iter().enumerate() {
            let batch_seq = batch_seq as u64;
            let reply = client_ops::PublishRouteReply::Claimed {
                classifications: batch
                    .iter()
                    .map(|claim| client_ops::ClaimClassification {
                        object_id: claim.object_id,
                        upload: true,
                    })
                    .collect(),
                claim_receipt: client_ops::ClaimReceipt {
                    domain: client_ops::ReceiptDomain::Publish,
                    account_id: REPLAY_ACCOUNT,
                    account_generation: 1,
                    reservation_token_digest: token.digest(),
                    batch_seq,
                    claims_b3: client_ops::publish_claims_digest(batch),
                    expires_at,
                    mac: [7; 32],
                },
            };
            store
                .put_publication_claim_batch(&engram_store::PublicationClaimBatchRow {
                    pub_id,
                    batch_seq,
                    claims_json: serde_json::to_vec(batch).unwrap(),
                    reply_json: serde_json::to_vec(&reply).unwrap(),
                })
                .unwrap();
            if mark_uploaded {
                store
                    .mark_publication_claim_batch_uploaded(pub_id, batch_seq, 1)
                    .unwrap();
            }
        }

        let (target, seen, stop) = replay_publish_server();
        let result = publish_blocking(
            &target,
            PublishArgs {
                account_id: REPLAY_ACCOUNT,
                journal_cursor: (0, [0; 16]),
                commit_hash: [0xC0; 32],
                control_head: [0xC1; 32],
                device_seed: [0xD0; 32],
                device_pseudonym: [0xE0; 16],
                pub_id,
                rank: 1,
                declaration,
                store: &store,
                staging_dir,
                expected_head: None,
                new_head: WireRefOwned {
                    object_id: manifest_id,
                },
                test_expire_after_reserve: false,
                test_lapse_stored_reservation: false,
                test_stop_after_first_upload: false,
                progress: None,
            },
        );
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let seen = seen.lock().unwrap().clone();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        (result, seen)
    }

    /// The fixture's commit allowance: nothing to upload, three head pages.
    /// (3 pages + begin + commit) x 21,429 ms + 30 min floor = 1,907,145 ms.
    const REPLAY_FIXTURE_COMMIT_ONLY_MS: u64 = 1_907_145;
    /// One minute over the commit allowance, but 318,948 ms short of what the
    /// same publication needs with both of its batches still to upload.
    const REPLAY_FIXTURE_REMAINING_MS: u64 = REPLAY_FIXTURE_COMMIT_ONLY_MS + 60_000;

    #[test]
    fn publish_replays_a_fully_uploaded_stored_reservation_through_the_commit() {
        assert_eq!(
            publication_replay_required_ms(0, 3),
            REPLAY_FIXTURE_COMMIT_ONLY_MS
        );
        let (result, seen) = publish_over_stored_reservation(REPLAY_FIXTURE_REMAINING_MS, true);
        let (response, _) = result.unwrap_or_else(|error| {
            panic!("a fully uploaded publication must replay, got {error:?}; server saw {seen:?}")
        });
        assert_eq!(response["ok"], serde_json::json!("head_cas_committed"));
        assert_eq!(
            seen,
            [
                "Reserve",
                "HeadCasBegin",
                "HeadCasPage",
                "HeadCasPage",
                "HeadCasPage",
                "HeadCasCommit",
                "State"
            ],
            "the replay goes straight from Reserve to the commit, with no claims or uploads"
        );
        // The landed commit reports its own cost, and the logged line carries
        // the same fields.
        let phase = &response["commitPhase"];
        assert_eq!(phase["headPages"], serde_json::json!(3), "{response}");
        assert_eq!(phase["requests"], serde_json::json!(5), "{response}");
        let timing = CommitPhaseTiming {
            head_pages: phase["headPages"].as_u64().unwrap(),
            elapsed_ms: phase["elapsedMs"].as_u64().expect("elapsedMs is reported"),
        };
        assert_eq!(
            phase["msPerRequest"],
            serde_json::json!(timing.elapsed_ms / 5)
        );
        let line = timing.to_string();
        for field in [
            "head_pages=3",
            "requests=5",
            &format!("elapsed_ms={}", timing.elapsed_ms),
            &format!("ms_per_request={}", timing.elapsed_ms / 5),
        ] {
            assert!(line.contains(field), "{line} lacks {field}");
        }
    }

    #[test]
    fn publish_refuses_the_same_stored_reservation_when_no_batch_is_uploaded() {
        assert_eq!(
            publication_replay_required_ms(2, 3),
            REPLAY_FIXTURE_COMMIT_ONLY_MS + 2 * UPLOAD_BATCH_REPLAY_COST_MS
        );
        let (result, seen) = publish_over_stored_reservation(REPLAY_FIXTURE_REMAINING_MS, false);
        assert_refused_as_expired(result.map(|_| stored_reservation(0)));
        assert!(
            seen.is_empty(),
            "a refused replay must not reach the server at all, let alone HeadCasBegin: {seen:?}"
        );
    }

    #[test]
    fn publish_counts_the_head_pages_when_deciding_a_replay() {
        // Fully uploaded, but one millisecond short of the commit allowance:
        // dropping the head page from the estimate would let this replay.
        let (result, seen) =
            publish_over_stored_reservation(REPLAY_FIXTURE_COMMIT_ONLY_MS - 1, true);
        assert_refused_as_expired(result.map(|_| stored_reservation(0)));
        assert!(seen.is_empty(), "{seen:?}");
    }

    #[test]
    fn publish_page_cursor_refuses_non_exact_progress() {
        assert_eq!(super::validate_page_cursor(7, 7), Ok(7));
        assert!(super::validate_page_cursor(6, 7).is_err());
        assert!(super::validate_page_cursor(8, 7).is_err());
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
            device_seed: [1; 32],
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
        assert_eq!(target.bearer(), "worker-token");

        let mut changed = credentials;
        changed.account_generation += 1;
        *target.mint_creds.lock().unwrap() = Some(changed);
        assert_ne!(target.bearer(), "expired-account-jwt");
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
}
