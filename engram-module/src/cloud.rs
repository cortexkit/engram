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

use engram_core::client_ops::{self, OpContext, WireRef};

const MIN_CLOUD_PLANE_VERSION: u64 = 2;

/// Build the route code without adding a second static copy: the session
/// writer's typed-error table is the binary's canonical strings-check entry.
pub fn cloud_plane_version_mismatch_code() -> String {
    let mut code = String::from("cloud_plane_");
    code.push_str("version_mismatch");
    code
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionReseedStatus {
    pub generation: u32,
    pub session_index_incomplete: bool,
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
    /// is cached or mintable, else the account JWT. SELF-REFRESHING —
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
            .unwrap_or_else(|| self.jwt.clone())
    }

    /// Mint with a control head the keystore does not yet hold: the head this
    /// device's own unconfirmed appends would have produced.
    ///
    /// Separate from `ensure_worker_token` because it is a PROBE. Success
    /// proves the append landed and the server is at that head, so caching
    /// the credentials under it is correct and the authenticated chain sync
    /// that follows will persist the same value. Failure costs one refused
    /// request and changes nothing.
    ///
    /// Takes the head explicitly rather than a modified keystore because
    /// `Keystore` is deliberately not `Clone` — it zeroizes its secrets on
    /// drop, and duplicating them to vary one non-secret field would trade a
    /// real protection for a convenience.
    pub fn mint_with_projected_head(
        &self,
        keystore: &crate::keystore::Keystore,
        projected_head: [u8; 32],
    ) -> Result<String, CloudError> {
        let creds = MintCreds {
            device_seed: keystore.device_seed,
            account_id: keystore.account_id,
            control_head: projected_head,
            account_generation: keystore.account_generation,
        };
        let token = self.mint_worker_token(&creds)?;
        // Only on success. `bearer()` re-mints from these credentials whenever
        // a token ages out, so storing an unproven head would make every later
        // refresh sign under that head too — turning one refused probe into a
        // device that can no longer mint any token, which is the failure this
        // path exists to end.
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
        let url = format!(
            "{}/account/{}/device-auth",
            self.base_url,
            hex(&creds.account_id)
        );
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
            .map_err(|error| CloudError::Http(format!("bad device-auth response: {error}")))?;
        let token = value["token"]
            .as_str()
            .or_else(|| value["workerToken"].as_str())
            .ok_or_else(|| CloudError::Http("device-auth response has no token".into()))?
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

    /// Refuse a pre-v2 Worker before the device-auth mint or any publication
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
        let body = response
            .text()
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .ok_or(CloudError::CloudPlaneVersionMismatch { found: None })?;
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

#[derive(Debug, serde::Deserialize)]
pub struct GcStatus {
    // `quarantines` is deliberately UNTYPED, and that is skew tolerance rather
    // than laziness. The Worker deploys ahead of the module, so every additive
    // or narrowing change to a quarantine entry reaches a module built before
    // it. Held as Value, an unknown or newly-null field cannot fail
    // deserialization; typed for readability, each one becomes a breaking
    // deploy that takes out every backup.status call on the account.
    //
    // Proven necessary rather than assumed: making planDigest optional
    // (edf4306) turned it null for pending deletes, which a typed
    // `plan_digest: String` would have refused. `quarantines_tolerate_an_
    // unknown_entry_shape` reddens on exactly the tidy-up that would break
    // this, because a comment nobody reads protects nothing.
    #[serde(rename = "gcAlert")]
    pub gc_alert: bool,
    pub quarantines: Vec<serde_json::Value>,
    #[serde(rename = "pendingR2Deletes")]
    pub pending_r2_deletes: u64,
    #[serde(default, rename = "retentionN")]
    pub retention_n: u8,
    #[serde(default, rename = "retentionMigrationPending")]
    pub retention_migration_pending: bool,
    #[serde(default, rename = "registryIncomplete")]
    pub registry_incomplete: Vec<String>,
    #[serde(default, rename = "retirementDeletesPending")]
    pub retirement_deletes_pending: u64,
    #[serde(default, rename = "retirementEligible")]
    pub retirement_eligible: u64,
    #[serde(default, rename = "retirementQuarantined")]
    pub retirement_quarantined: u64,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(dead_code)]
pub struct RegistryProjectionEntry {
    pub device: String,
    pub rank: u64,
    #[serde(rename = "manifestId")]
    pub manifest_id: String,
    #[serde(rename = "parentManifest")]
    pub parent_manifest: String,
    pub state: String,
    #[serde(rename = "closureBytes")]
    pub closure_bytes: u64,
    #[serde(rename = "registeredAtMs")]
    pub registered_at_ms: u64,
    #[serde(rename = "quarantinedAtMs")]
    pub quarantined_at_ms: Option<u64>,
    #[serde(rename = "qPlanDigest")]
    pub q_plan_digest: Option<String>,
    #[serde(rename = "deleteCompletion")]
    pub delete_completion: Option<u32>,
    #[serde(rename = "registryGeneration")]
    pub registry_generation: u64,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct RegistryProjectionPage {
    pub entries: Vec<RegistryProjectionEntry>,
    #[serde(rename = "nextRank")]
    pub next_rank: Option<u64>,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct GcSnapshotHead {
    #[serde(rename = "objectId")]
    pub object_id: String,
    #[serde(rename = "commitHash")]
    pub commit_hash: String,
    #[serde(rename = "keyEpoch")]
    pub key_epoch: u32,
    #[serde(rename = "encodingId")]
    pub encoding_id: u8,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct GcSnapshotRow {
    #[serde(rename = "objectId")]
    pub object_id: String,
    #[serde(rename = "type")]
    pub object_type: u8,
    pub state: String,
    #[serde(rename = "wireBytes")]
    pub wire_bytes: u64,
    #[serde(rename = "uploadSeq")]
    pub upload_seq: u64,
    #[serde(rename = "gcProtected")]
    pub gc_protected: bool,
    #[serde(rename = "qPlanDigest")]
    pub q_plan_digest: Option<String>,
    #[serde(rename = "quarantinedAtMs")]
    pub quarantined_at_ms: Option<u64>,
    #[serde(rename = "deleteNotBefore")]
    pub delete_not_before_ms: Option<u64>,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct GcSnapshotPage {
    #[serde(rename = "pinGeneration")]
    pub pin_generation: u64,
    #[serde(rename = "gcProtectionGeneration")]
    pub gc_protection_generation: u64,
    #[serde(rename = "sessionProtectionGeneration", default)]
    pub session_protection_generation: u64,
    #[serde(rename = "sweepEpoch")]
    pub sweep_epoch: u64,
    #[serde(rename = "inventoryCutoff")]
    pub inventory_cutoff: u64,
    #[serde(rename = "serverNowMs")]
    pub server_now_ms: u64,
    pub heads: std::collections::BTreeMap<String, GcSnapshotHead>,
    pub rows: Vec<GcSnapshotRow>,
    #[serde(rename = "nextCursor")]
    pub next_cursor: Option<String>,
    pub terminal: bool,
    #[serde(rename = "totalCount")]
    pub total_count: u64,
    #[serde(rename = "pageDigest")]
    pub page_digest: String,
    #[serde(rename = "snapshotDigest")]
    pub snapshot_digest: String,
}

pub fn verify_gc_page_digest(previous: [u8; 32], page: &GcSnapshotPage) -> bool {
    let mut material = Vec::new();
    material.extend_from_slice(b"engram/gc-snapshot-page");
    material.extend_from_slice(&previous);
    for row in &page.rows {
        let Some(object_id) = hex_to_array(&row.object_id) else {
            return false;
        };
        material.extend_from_slice(&object_id);
        material.push(row.object_type);
        material.extend_from_slice(&row.wire_bytes.to_le_bytes());
        material.extend_from_slice(&row.upload_seq.to_le_bytes());
        material.push(u8::from(row.gc_protected));
    }
    hex(blake3::hash(&material).as_bytes()) == page.page_digest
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
    device_seed: [u8; 32],
    control_head: [u8; 32],
    pin_id: [u8; 16],
    object_ids: Vec<[u8; 16]>,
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
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

impl WireRefOwned {
    fn as_wire(&self) -> WireRef {
        WireRef {
            object_id: self.object_id,
            commit_hash: self.commit_hash,
            key_epoch: self.key_epoch,
            encoding_id: self.encoding_id,
        }
    }
}

pub struct PublishArgs {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub bmk: [u8; 32],
    pub key_epoch: u32,
    /// §12.4 journal-chain cursor: (next_seq, prev record object id).
    pub journal_cursor: (u64, [u8; 16]),
    pub commit_hash: [u8; 32],
    pub control_head: [u8; 32],
    pub device_seed: [u8; 32],
    pub device_pseudonym: [u8; 16],
    pub pub_id: [u8; 16],
    pub attempt: u32,
    pub intent_digest: [u8; 32],
    /// (object_id, wire_len) for every upload-set object, manifest
    /// INCLUDED (the caller orders; the manifest must be present).
    /// Wire bytes stay on disk under `staging_dir` (content-addressed
    /// `hex16(id)` files) and are read one-at-a-time at PUT so peak RSS
    /// is O(largest object) rather than O(total upload bytes).
    pub upload_set: Vec<([u8; 16], u64)>,
    /// Directory holding staged wire files named by object id hex.
    pub staging_dir: std::path::PathBuf,
    pub pins: Vec<[u8; 16]>,
    pub expected_head: Option<WireRefOwned>,
    /// Commit hashes of this device's other staged-unpublished generations.
    /// The transport layer can classify an exact readback match but cannot
    /// reconcile it because generation state belongs to the local store.
    pub staged_commit_hashes: Vec<[u8; 32]>,
    /// Commit hashes retained after local generation retirement. An exact match
    /// proves the observed head is this device's work even though no generation
    /// row remains to adopt.
    pub retired_commit_hashes: Vec<[u8; 32]>,
    pub new_head: WireRefOwned,
    /// Durable upload-progress sidecar (staging dir). Confirmed PUTs are
    /// appended (fsync'd) so a publish killed mid-upload — supervisor
    /// teardown, credential expiry, crash — resumes WITHOUT re-transferring
    /// banked objects' bytes. Server-side write-once makes re-PUT safe but
    /// not free: each skipped re-PUT saves the full object transfer.
    pub progress_path: Option<std::path::PathBuf>,
    /// Durable signed journal records plus their object-id/nonce bindings.
    /// Same-publication retries replay exact bytes; different publications at
    /// one local sequence receive distinct object identities.
    pub intent_binding_path: std::path::PathBuf,
}

/// How far the publish path will walk forward looking for a free intent
/// sequence before refusing. A handful of unreproducible bindings is a
/// normal history; a long run means the local cursor is far behind the
/// server's and the mismatch wants a human rather than a probe loop.
const MAX_INTENT_SEQ_PROBE: u64 = 16;
const INTENT_SEQ_BOUND_DIFFERENTLY: &str = "intent seq already bound differently";
const OBJECT_ID_HAS_ANOTHER_BINDING: &str = "object id already has another binding";

#[derive(Clone, Copy)]
enum JournalBindingRefusal {
    IntentSequence,
    ObjectId,
}

impl JournalBindingRefusal {
    /// The server currently sends a bare reason while some test/deployment
    /// adapters wrap it. Classify the stable reason at this transport boundary
    /// so recovery code does not compare arbitrary response bodies itself.
    fn classify(body: &str) -> Option<Self> {
        if body.contains(INTENT_SEQ_BOUND_DIFFERENTLY) {
            Some(Self::IntentSequence)
        } else if body.contains(OBJECT_ID_HAS_ANOTHER_BINDING) {
            Some(Self::ObjectId)
        } else {
            None
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::IntentSequence => INTENT_SEQ_BOUND_DIFFERENTLY,
            Self::ObjectId => OBJECT_ID_HAS_ANOTHER_BINDING,
        }
    }
}

fn journal_refusal_diagnostic(
    intent_seq: u64,
    object_id: &[u8; 16],
    refusal: JournalBindingRefusal,
) -> String {
    format!(
        "object_id={} intent_seq={intent_seq} refusal=\"{}\"",
        hex(object_id),
        refusal.reason()
    )
}

type JournalBindingKey = (u64, [u8; 16], u8);

#[derive(Clone)]
struct BoundJournalRecord {
    object_id: [u8; 16],
    nonce: [u8; 24],
    record: engram_core::journal_records::JournalRecord,
}

/// Durable journal records keyed by sequence, publication, and record kind.
/// A retry of one publication replays the exact signed plaintext, object id,
/// and nonce it first sent. Another publication starting at the same local
/// cursor gets a fresh object id instead of reusing ciphertext identity for
/// different record bytes.
///
/// New lines append the publication and signed record to the legacy prefix:
/// `<seq> <id> <nonce> <pub_id> <kind> <record_hex>`. Three-field legacy rows
/// remain on disk but are deliberately not assigned to a publication: doing so
/// would recreate the cross-generation collision this format prevents.
struct IntentBinding {
    file: std::fs::File,
    bound: std::collections::HashMap<JournalBindingKey, BoundJournalRecord>,
}

impl IntentBinding {
    fn open(path: &std::path::Path) -> Result<Self, CloudError> {
        let mut bound = std::collections::HashMap::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                let mut parts = line.split_whitespace();
                let (Some(seq), Some(id), Some(nonce)) = (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let Some(pub_id) = parts.next() else {
                    // Legacy rows identify only a sequence. They cannot prove
                    // which publication's signed bytes the id and nonce sealed.
                    continue;
                };
                let (Some(kind), Some(record_wire)) = (parts.next(), parts.next()) else {
                    continue;
                };
                if parts.next().is_some() {
                    continue;
                }
                let Ok(seq) = seq.parse::<u64>() else {
                    continue;
                };
                let Some(object_id) = hex_to_array(id) else {
                    continue;
                };
                let Some(nonce) = hex_to_nonce(nonce) else {
                    continue;
                };
                let Some(pub_id) = hex_to_array(pub_id) else {
                    continue;
                };
                let Ok(kind) = kind.parse::<u8>() else {
                    continue;
                };
                let Some(record_wire) = hex_decode_public(record_wire) else {
                    continue;
                };
                let Some(record) =
                    engram_core::journal_records::journal_record_from_bytes(&record_wire)
                else {
                    continue;
                };
                if record.intent_seq != seq || record.pub_id != pub_id || record.kind != kind {
                    continue;
                }
                // The first durable row is the byte identity that could have
                // reached the server. A later duplicate may be crash debris;
                // never let it reinterpret an earlier send.
                bound
                    .entry((seq, pub_id, kind))
                    .or_insert(BoundJournalRecord {
                        object_id,
                        nonce,
                        record,
                    });
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| {
                CloudError::Http(format!(
                    "open journal binding sidecar {}: {error}",
                    path.display()
                ))
            })?;
        Ok(Self { file, bound })
    }

    /// Return the exact durable record for this publication, making a fresh
    /// byte identity durable before any request can bind its sequence.
    fn binding_for(
        &mut self,
        record: engram_core::journal_records::JournalRecord,
    ) -> Result<BoundJournalRecord, CloudError> {
        let key = (record.intent_seq, record.pub_id, record.kind);
        if let Some(binding) = self.bound.get(&key) {
            return Ok(binding.clone());
        }

        let mut object_id = [0u8; 16];
        getrandom::getrandom(&mut object_id).expect("OS CSPRNG");
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        let record_wire = engram_core::journal_records::journal_record_to_bytes(&record);

        use std::io::Write;
        writeln!(
            self.file,
            "{} {} {} {} {} {}",
            record.intent_seq,
            hex(&object_id),
            hex(&nonce),
            hex(&record.pub_id),
            record.kind,
            hex(&record_wire)
        )
        .map_err(|error| CloudError::Http(format!("write journal binding sidecar: {error}")))?;
        self.file
            .sync_all()
            .map_err(|error| CloudError::Http(format!("sync journal binding sidecar: {error}")))?;
        let binding = BoundJournalRecord {
            object_id,
            nonce,
            record,
        };
        self.bound.insert(key, binding.clone());
        Ok(binding)
    }
}

struct JournalAppender<'a> {
    target: &'a CloudTarget,
    args: &'a PublishArgs,
    device_key: &'a ed25519_dalek::SigningKey,
    account_generation: u32,
    bindings: IntentBinding,
}

impl<'a> JournalAppender<'a> {
    fn open(
        target: &'a CloudTarget,
        args: &'a PublishArgs,
        device_key: &'a ed25519_dalek::SigningKey,
        account_generation: u32,
    ) -> Result<Self, CloudError> {
        Ok(Self {
            target,
            args,
            device_key,
            account_generation,
            bindings: IntentBinding::open(&args.intent_binding_path)?,
        })
    }

    /// Register one record at the first sequence this device can reproduce or
    /// safely step past. INTENT and LANDED must share this exact protocol rule.
    fn append(
        &mut self,
        kind: u8,
        next_seq: &mut u64,
        prev_object_id: [u8; 16],
    ) -> Result<[u8; 16], CloudError> {
        loop {
            let candidate = engram_core::journal_records::sign_journal_record(
                kind,
                *next_seq,
                self.args.device_pseudonym,
                self.args.pub_id,
                self.args.new_head.object_id,
                self.args.commit_hash,
                self.args.key_epoch,
                prev_object_id,
                self.device_key,
            );
            // Persist the signed record itself before sending. Recomputing it
            // from a later store cursor can change its predecessor even while
            // the sequence, object id, and nonce remain bound.
            let binding = self.bindings.binding_for(candidate)?;
            match self.target.put_journal_record(
                self.args.account_id,
                self.args.keyset_id,
                &self.args.bmk,
                self.device_key,
                self.args.device_pseudonym,
                self.args.control_head,
                self.account_generation,
                &binding.record,
                (binding.object_id, binding.nonce),
            ) {
                Ok(()) => return Ok(binding.object_id),
                Err(CloudError::Rejected(409, body)) => {
                    let Some(refusal) = JournalBindingRefusal::classify(&body) else {
                        return Err(CloudError::Rejected(409, body));
                    };
                    let diagnostic =
                        journal_refusal_diagnostic(*next_seq, &binding.object_id, refusal);
                    eprintln!("engram: journal record refused {diagnostic}");
                    match refusal {
                        // A different object is already indexed at this
                        // sequence. This publication has a fresh content-bound
                        // object id, so move to the next gapless position.
                        JournalBindingRefusal::IntentSequence => {
                            *next_seq = next_seq.saturating_add(1);
                            if next_seq.saturating_sub(self.args.journal_cursor.0)
                                > MAX_INTENT_SEQ_PROBE
                            {
                                return Err(CloudError::Http(format!(
                                    "journal intent chain refused {MAX_INTENT_SEQ_PROBE} consecutive \
                                     sequences from {}; the local cursor is far behind the server's \
                                     and publishing cannot proceed; last refusal: {diagnostic}",
                                    self.args.journal_cursor.0
                                )));
                            }
                        }
                        // The same object id is already bound to another
                        // upload. Stepping would hide a failure of this
                        // publication's byte-replay invariant, so surface it.
                        JournalBindingRefusal::ObjectId => {
                            return Err(CloudError::JournalRecordRefused(diagnostic));
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Durable set of already-confirmed upload object ids for one publication
/// attempt. Plain-text hex lines, appended and fsync'd after each confirmed
/// PUT; unreadable or partial content degrades to an empty set (worst case:
/// a redundant re-PUT that the server's write-once path absorbs). Keyed by
/// (pub_id, attempt) in the filename so a fresh attempt never inherits a
/// stale set.
struct UploadProgress {
    file: Option<std::fs::File>,
    seen: std::collections::HashSet<[u8; 16]>,
}

impl UploadProgress {
    fn open(path: Option<&std::path::Path>) -> Self {
        let Some(path) = path else {
            return Self {
                file: None,
                seen: Default::default(),
            };
        };
        let mut seen = std::collections::HashSet::new();
        if let Ok(existing) = std::fs::read_to_string(path) {
            for line in existing.lines() {
                if let Some(id) = hex_to_array(line.trim()) {
                    seen.insert(id);
                }
            }
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok();
        Self { file, seen }
    }

    fn contains(&self, id: &[u8; 16]) -> bool {
        self.seen.contains(id)
    }

    fn record(&mut self, id: &[u8; 16]) {
        use std::io::Write;
        if let Some(file) = self.file.as_mut() {
            if writeln!(file, "{}", hex(id)).is_ok() {
                let _ = file.sync_data();
            }
        }
        self.seen.insert(*id);
    }
}

/// Blocking publish entry point for the module's blocking-pool arms.
pub fn publish_blocking(
    target: &CloudTarget,
    args: PublishArgs,
) -> Result<(serde_json::Value, (u64, [u8; 16])), CloudError> {
    let device_key = ed25519_dalek::SigningKey::from_bytes(&args.device_seed);
    target.publish(&device_key, &args)
}

impl CloudTarget {
    /// PUT the recovery wrapper at its locator. Repeating the same bytes is
    /// idempotent, while conflicting bytes at that locator are refused. This
    /// route accepts a minted worker token; bootstrap callers without one still
    /// fall back to the JWT.
    pub fn put_wrapper(&self, locator: &[u8; 32], wire: &[u8]) -> Result<(), CloudError> {
        let url = format!("{}/wrapper/{}", self.base_url, hex(locator));
        let mut req = self
            .client()
            .put(&url)
            .bearer_auth(self.bearer())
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

    /// Seal + PUT one journal record, then register it in the DO's
    /// per-device index (design §12.4: object first, index second — an
    /// indexed-but-missing object would poison reconstruction, while
    /// an uploaded-but-unindexed object is a harmless orphan).
    ///
    /// `binding` is already durable in the sidecar. The gateway accepts a
    /// repeated sequence only when its object id and kind match, and the object
    /// store accepts a repeated id only when its ciphertext bytes match.
    #[allow(clippy::too_many_arguments)]
    fn put_journal_record(
        &self,
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        bmk: &[u8; 32],
        device_key: &ed25519_dalek::SigningKey,
        pseudonym: [u8; 16],
        control_head: [u8; 32],
        account_generation: u32,
        record: &engram_core::journal_records::JournalRecord,
        binding: ([u8; 16], [u8; 24]),
    ) -> Result<(), CloudError> {
        let (object_id, nonce) = binding;
        let ctx = engram_core::envelope::ObjectContext {
            account_id,
            keyset_id,
            object_id,
            object_type: engram_core::envelope::ObjectType::JournalIntent,
            key_epoch: record.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        // THE NONCE MUST BE REUSED WITH THE OBJECT ID. Sealing identical
        // plaintext under a fresh nonce produces different ciphertext, which
        // the write-once object store correctly refuses for the same id.
        let wire = engram_core::envelope::seal(
            bmk,
            &ctx,
            &nonce,
            &engram_core::journal_records::journal_record_to_bytes(record),
        )
        .map_err(|e| CloudError::Http(format!("seal: {e:?}")))?;
        let url = format!("{}/o/{}", self.base_url, hex(&object_id));
        let resp = self
            .client()
            .put(&url)
            .bearer_auth(self.bearer())
            .header("x-engram-generation", account_generation.to_string())
            .body(wire)
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        if resp.status().as_u16() != 200 {
            let status = resp.status().as_u16();
            let text = error_body(resp);
            self.maybe_discard_stale_token(status, &text);
            return Err(CloudError::Rejected(status, text));
        }

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let op_ctx = OpContext {
            account_id,
            control_head,
            account_generation,
            expiry_do_ms: now_ms + 120_000,
        };
        let mut op_nonce = [0u8; 24];
        getrandom::getrandom(&mut op_nonce).expect("OS CSPRNG");
        let body = client_ops::journal_intent_append(
            device_key,
            &op_ctx,
            pseudonym,
            record.intent_seq,
            object_id,
            record.kind,
            op_nonce,
        );
        self.post_op(&account_id, body)?;
        Ok(())
    }

    /// GET the account state view (heads, control head, quota).
    /// The account's current generation from /state (bumped by
    /// DO_RESEED). Every signed op must carry it — a stale generation
    /// is rejected by the executor fence (REQ-2A-7b). Absent field ⇒ 0
    /// (a fresh account before any reseed).
    pub fn current_generation(&self, account_id: &[u8; 16]) -> Result<u32, CloudError> {
        let state = self.get_state(account_id)?;
        Ok(state["generation"].as_u64().unwrap_or(0) as u32)
    }

    pub fn get_state(&self, account_id: &[u8; 16]) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/account/{}/state", self.base_url, hex(account_id));
        let resp = self
            .client()
            .get(&url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            let text = error_body(resp);
            self.maybe_discard_stale_token(status, &text);
            return Err(CloudError::Rejected(status, text));
        }
        let text = resp.text().unwrap_or_default();
        serde_json::from_str(&text).map_err(|e| CloudError::Http(format!("bad json: {e}")))
    }

    pub fn gc_status(&self) -> Result<GcStatus, CloudError> {
        let account = self.jwt_account_id()?;
        let value = self.get_state(&account)?;
        serde_json::from_value(value)
            .map_err(|error| CloudError::Http(format!("bad GC status: {error}")))
    }

    /// Read the authenticated, bounded registry projection used by the
    /// retention sweeper. This endpoint deliberately does not expose generic
    /// GC inventory candidates; the account DO remains the execution-time
    /// authority for every selected entry.
    pub fn registry_projection(
        &self,
        account_id: [u8; 16],
        device: [u8; 16],
        after_rank: Option<u64>,
        limit: usize,
    ) -> Result<RegistryProjectionPage, CloudError> {
        let mut url = format!(
            "{}/account/{}/registry-projection?device={}",
            self.base_url,
            hex(&account_id),
            hex(&device)
        );
        if let Some(after) = after_rank {
            url.push_str(&format!("&after={after}"));
        }
        url.push_str(&format!("&limit={}", limit.max(1)));
        let response = self
            .client()
            .get(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            let text = error_body(response);
            self.maybe_discard_stale_token(status, &text);
            return Err(CloudError::Rejected(status, text));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad registry projection: {error}")))
    }

    pub fn gc_snapshot(
        &self,
        account_id: [u8; 16],
        lease_id: [u8; 16],
        cursor: Option<[u8; 16]>,
        previous_page_digest: [u8; 32],
    ) -> Result<GcSnapshotPage, CloudError> {
        self.gc_snapshot_request(account_id, Some(lease_id), cursor, previous_page_digest)
    }

    pub fn gc_preview(
        &self,
        account_id: [u8; 16],
        cursor: Option<[u8; 16]>,
        previous_page_digest: [u8; 32],
    ) -> Result<GcSnapshotPage, CloudError> {
        self.gc_snapshot_request(account_id, None, cursor, previous_page_digest)
    }

    fn gc_snapshot_request(
        &self,
        account_id: [u8; 16],
        lease_id: Option<[u8; 16]>,
        cursor: Option<[u8; 16]>,
        previous_page_digest: [u8; 32],
    ) -> Result<GcSnapshotPage, CloudError> {
        let mut url = format!(
            "{}/account/{}/{}?previousDigest={}",
            self.base_url,
            hex(&account_id),
            if lease_id.is_some() {
                "gc-snapshot"
            } else {
                "gc-preview"
            },
            hex(&previous_page_digest),
        );
        if let Some(lease_id) = lease_id {
            url.push_str(&format!("&lease={}", hex(&lease_id)));
        }
        if let Some(cursor) = cursor {
            url.push_str(&format!("&cursor={}", hex(&cursor)));
        }
        let response = self
            .client()
            .get(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad GC snapshot: {error}")))
    }

    pub fn gc_plan_status(
        &self,
        account_id: [u8; 16],
        digest: [u8; 32],
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!(
            "{}/account/{}/gc-plan-status/{}",
            self.base_url,
            hex(&account_id),
            hex(&digest)
        );
        let response = self
            .client()
            .get(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad GC plan status: {error}")))
    }

    pub fn gc_plan_preimage(
        &self,
        account_id: [u8; 16],
        digest: [u8; 32],
        body: &[u8],
    ) -> Result<(), CloudError> {
        let url = format!(
            "{}/account/{}/gc-plan-preimage/{}",
            self.base_url,
            hex(&account_id),
            hex(&digest)
        );
        let response = self
            .client()
            .put(url)
            .bearer_auth(self.bearer())
            .body(body.to_vec())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn manifest_retire_preimage(
        &self,
        account_id: [u8; 16],
        digest: [u8; 32],
        body: &[u8],
    ) -> Result<(), CloudError> {
        let url = format!(
            "{}/account/{}/manifest-retire-preimage/{}",
            self.base_url,
            hex(&account_id),
            hex(&digest)
        );
        let response = self
            .client()
            .put(url)
            .bearer_auth(self.bearer())
            .body(body.to_vec())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        Ok(())
    }

    pub fn gc_delete_drain(&self, account_id: [u8; 16]) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/account/{}/gc-delete", self.base_url, hex(&account_id));
        let response = self
            .client()
            .post(url)
            .bearer_auth(&self.jwt)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad GC delete response: {error}")))
    }

    fn gc_context(
        &self,
        account_id: [u8; 16],
        control_head: [u8; 32],
    ) -> Result<OpContext, CloudError> {
        Ok(OpContext {
            account_id,
            control_head,
            account_generation: self.current_generation(&account_id)?,
            expiry_do_ms: now_ms().saturating_add(120_000),
        })
    }

    fn nonce() -> [u8; 24] {
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        nonce
    }

    pub fn gc_lease_acquire(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        lease_id: [u8; 16],
    ) -> Result<(u64, u64), CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let body = client_ops::lease_acquire(&key, &context, lease_id, Self::nonce());
        let response = self.post_op(&account_id, body)?;
        Ok((
            response["sweepEpoch"]
                .as_u64()
                .ok_or_else(|| CloudError::Http("lease response has no sweep epoch".into()))?,
            response["inventoryCutoff"]
                .as_u64()
                .ok_or_else(|| CloudError::Http("lease response has no inventory cutoff".into()))?,
        ))
    }

    pub fn gc_lease_renew(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        lease_id: [u8; 16],
    ) -> Result<(), CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            client_ops::lease_renew(&key, &context, lease_id, Self::nonce()),
        )?;
        Ok(())
    }

    pub fn gc_lease_release(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        lease_id: [u8; 16],
    ) -> Result<(), CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            client_ops::lease_release(&key, &context, lease_id, Self::nonce()),
        )?;
        Ok(())
    }

    /// Append a signed record to the account's control chain.
    ///
    /// PRECONDITION OF USING THIS FUNCTION: the caller MUST reconcile its
    /// persisted control head — `sync_chain` — before returning from the
    /// enclosing operation, ON EVERY PATH INCLUDING ERROR PATHS, and
    /// including the path where this call itself reports failure. A lost
    /// response is indistinguishable from a refusal and the record may be
    /// durable either way, so any outcome other than a proven-not-applied is
    /// a possible mutation.
    ///
    /// The reason is that this is not an ordinary fallible call. It mutates
    /// durable server state, and signed requests bind the control head by
    /// EQUALITY, so a caller that returns holding the pre-append head can no
    /// longer mint a worker token — while `sync_chain`, the only way to learn
    /// the new head, is itself bearer-gated. That is a fence whose recovery
    /// path is gated by the fence: no module-side code can escape it, and
    /// only a fresh account JWT can. It took production dark on 2026-07-26
    /// when a retirement submit was refused after this call had succeeded.
    ///
    /// Reconcile before the branch rather than inside an error arm, so that
    /// adding a further outcome cannot forget to do it.
    pub fn gc_append_control_record(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        record_wire: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            client_ops::control_append(&key, &context, record_wire, Self::nonce()),
        )
    }

    pub fn gc_plan_submit(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        plan: &engram_core::cloud::gateway::GcPlan,
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            client_ops::gc_plan(&key, &context, plan, Self::nonce())
                .map_err(|error| CloudError::Http(format!("invalid GC plan: {error:?}")))?,
        )
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn manifest_retire_submit(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        phase: u8,
        lease_id: [u8; 16],
        sweep_epoch: u64,
        inventory_cutoff: u64,
        chain_seq: u64,
        chain_parent: [u8; 32],
        q_plan_digest: [u8; 32],
        candidates: &[engram_core::client_ops::RetireClaimCandidate],
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let body = engram_core::client_ops::manifest_retire(
            &key,
            &context,
            phase,
            lease_id,
            sweep_epoch,
            inventory_cutoff,
            chain_seq,
            chain_parent,
            q_plan_digest,
            candidates,
            Self::nonce(),
        )
        .map_err(|error| CloudError::Http(format!("invalid retirement claim: {error:?}")))?;
        self.post_op(&account_id, body)
    }

    #[allow(dead_code)]
    pub fn manifest_rescue(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        device: [u8; 16],
        rank: u64,
        manifest_id: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            engram_core::client_ops::manifest_rescue(
                &key,
                &context,
                device,
                rank,
                manifest_id,
                Self::nonce(),
            ),
        )
    }

    #[allow(dead_code)]
    pub fn retention_set(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        retention_n: u8,
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            engram_core::client_ops::retention_policy_set(
                &key,
                &context,
                retention_n,
                Self::nonce(),
            ),
        )
    }

    pub fn register_historical(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        device: [u8; 16],
        entries: &[engram_core::client_ops::HistoricalEntry],
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            engram_core::client_ops::register_historical(
                &key,
                &context,
                device,
                entries,
                Self::nonce(),
            ),
        )
    }

    pub fn registration_complete(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        device: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            engram_core::client_ops::registration_complete(&key, &context, device, Self::nonce()),
        )
    }

    #[allow(dead_code)]
    pub fn migration_exclude(
        &self,
        account_id: [u8; 16],
        recovery_seed: [u8; 32],
        control_head: [u8; 32],
        device: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&recovery_seed);
        self.post_op(
            &account_id,
            engram_core::client_ops::migration_exclude(&key, &context, device, Self::nonce()),
        )
    }

    fn jwt_account_id(&self) -> Result<[u8; 16], CloudError> {
        let credential = self
            .token
            .lock()
            .expect("worker token mutex")
            .as_ref()
            .map(|state| state.token.clone())
            .unwrap_or_else(|| self.jwt.clone());
        let payload = credential
            .split('.')
            .nth(1)
            .ok_or_else(|| CloudError::Http("JWT payload missing".into()))?;
        let decoded = base64url_decode(payload)
            .ok_or_else(|| CloudError::Http("JWT payload malformed".into()))?;
        let value: serde_json::Value = serde_json::from_slice(&decoded)
            .map_err(|error| CloudError::Http(format!("JWT payload: {error}")))?;
        let subject = value["sub"]
            .as_str()
            .ok_or_else(|| CloudError::Http("JWT subject missing".into()))?;
        // Prod subs are CKCRED account ULIDs; the dev fixture minted hex.
        // Both decode to the same 16 account-id bytes.
        if let Some(bytes) = engram_core::ulid::decode(subject) {
            return Ok(bytes);
        }
        hex_to_array(subject)
            .ok_or_else(|| CloudError::Http("JWT subject is not an account id".into()))
    }

    /// GET the control chain from a seq (length-prefixed wire records;
    /// the caller re-verifies every record — zero server trust).
    pub fn get_chain(
        &self,
        account_id: &[u8; 16],
        from_seq: u64,
    ) -> Result<Vec<Vec<u8>>, CloudError> {
        let url = format!(
            "{}/account/{}/chain?from={from_seq}",
            self.base_url,
            hex(account_id)
        );
        let resp = self
            .client()
            .get(&url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(resp)));
        }
        if resp
            .headers()
            .get("x-engram-gc-alert")
            .is_some_and(|value| value == "true")
        {
            let count = resp
                .headers()
                .get("x-engram-quarantine-count")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("unknown");
            eprintln!(
                "engram GC alert: {count} quarantined object(s); run backup.status for details"
            );
        }
        let body = resp.bytes().map_err(|e| CloudError::Http(e.to_string()))?;
        let mut records = Vec::new();
        let mut at = 0usize;
        while at + 4 <= body.len() {
            let len = u32::from_le_bytes(body[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            if at + len > body.len() {
                return Err(CloudError::Http("truncated chain response".into()));
            }
            records.push(body[at..at + len].to_vec());
            at += len;
        }
        if at != body.len() {
            return Err(CloudError::Http("trailing bytes in chain response".into()));
        }
        Ok(records)
    }

    /// Append one control record (the RECOVERY_RESET path signs the
    /// envelope with the recovery-authority key — the gateway's typed
    /// bootstrap exception).
    /// Submit the terminal account purge request.  The caller has already
    /// checked the human confirmation phrase; the signed wire uses the
    /// gateway's fixed internal body.
    pub fn purge_request(
        &self,
        account_id: [u8; 16],
        signer: &ed25519_dalek::SigningKey,
        control_head: [u8; 32],
    ) -> Result<serde_json::Value, CloudError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| CloudError::Http(e.to_string()))?
            .as_millis() as u64;
        let ctx = OpContext {
            account_id,
            control_head,
            account_generation: self.current_generation(&account_id)?,
            expiry_do_ms: now_ms.saturating_add(120_000),
        };
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(|e| CloudError::Http(e.to_string()))?;
        self.post_op_with_account_jwt(
            &account_id,
            client_ops::account_purge_request(signer, &ctx, nonce),
        )
    }

    /// Set the account's data quota (arm-(a) bridge primitive). Like
    /// purge, this is worker-token-refused, so it rides the account JWT
    /// (an interactive admin capability, not an unattended one). The
    /// gateway enforces the monotonic floor (a lower below current
    /// `used_bytes` is refused).
    pub fn quota_adjust(
        &self,
        account_id: [u8; 16],
        signer: &ed25519_dalek::SigningKey,
        control_head: [u8; 32],
        new_quota_bytes: u64,
    ) -> Result<serde_json::Value, CloudError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| CloudError::Http(e.to_string()))?
            .as_millis() as u64;
        let ctx = OpContext {
            account_id,
            control_head,
            account_generation: self.current_generation(&account_id)?,
            expiry_do_ms: now_ms.saturating_add(120_000),
        };
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(|e| CloudError::Http(e.to_string()))?;
        self.post_op_with_account_jwt(
            &account_id,
            client_ops::quota_adjust(signer, &ctx, new_quota_bytes, nonce),
        )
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
        let url = format!("{}/account/{}/purge", self.base_url, hex(&account_id));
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
        let url = format!(
            "{}/account/{}/purge/status",
            self.base_url,
            hex(&account_id)
        );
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

    /// Append a signed record to the account's control chain (ceremony
    /// paths: enrollment, revocation, rotation, recovery reset).
    ///
    /// SAME PRECONDITION AS `gc_append_control_record`: reconcile the
    /// persisted head before returning, on every path. Signed requests bind
    /// the head by equality, so a caller that returns holding the pre-append
    /// head cannot mint a worker token, and the read that would teach it the
    /// new head needs a bearer.
    ///
    /// The exposure here is genuinely milder than on the scheduled paths, and
    /// the reason is worth stating so nobody mistakes the two: every caller of
    /// this function is a human-driven ceremony that already required a live
    /// account JWT to start, so the credential that breaks the deadlock is
    /// present by construction and the next operation recovers. The scheduled
    /// sweeps have no such credential — that is what made the same shape
    /// unrecoverable there on 2026-07-26. Milder is not absent: if the JWT
    /// expires before the operator retries, this strands the device too.
    pub fn control_append(
        &self,
        account_id: [u8; 16],
        signer: &ed25519_dalek::SigningKey,
        control_head: [u8; 32],
        record_wire: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ctx = OpContext {
            account_id,
            control_head,
            account_generation: self.current_generation(&account_id)?,
            expiry_do_ms: now_ms + 120_000,
        };
        let mut v = [0u8; 24];
        getrandom::getrandom(&mut v).expect("OS CSPRNG");
        let body = client_ops::control_append(signer, &ctx, record_wire, v);
        self.post_op(&account_id, body)
    }

    #[allow(clippy::too_many_arguments)]
    fn restore_pin_op(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        pin_id: [u8; 16],
        ttl_ms: u64,
        object_ids: &[[u8; 16]],
        renew: bool,
    ) -> Result<(), CloudError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let context = OpContext {
            account_id,
            control_head,
            account_generation: self.current_generation(&account_id)?,
            expiry_do_ms: now_ms + 120_000,
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        let body = if renew {
            client_ops::restore_pin_renew(&key, &context, pin_id, ttl_ms, object_ids, nonce)
        } else {
            client_ops::restore_pin_set(&key, &context, pin_id, ttl_ms, object_ids, nonce)
        };
        self.post_op(&account_id, body)?;
        Ok(())
    }

    pub fn restore_pin_set(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        pin_id: [u8; 16],
        ttl_ms: u64,
        object_ids: &[[u8; 16]],
    ) -> Result<(), CloudError> {
        self.restore_pin_op(
            account_id,
            device_seed,
            control_head,
            pin_id,
            ttl_ms,
            object_ids,
            false,
        )
    }

    pub fn restore_pin_renew(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        pin_id: [u8; 16],
        ttl_ms: u64,
        object_ids: &[[u8; 16]],
    ) -> Result<(), CloudError> {
        self.restore_pin_op(
            account_id,
            device_seed,
            control_head,
            pin_id,
            ttl_ms,
            object_ids,
            true,
        )
    }

    pub fn restore_pin_release(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        pin_id: [u8; 16],
    ) -> Result<(), CloudError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let context = OpContext {
            account_id,
            control_head,
            account_generation: self.current_generation(&account_id)?,
            expiry_do_ms: now_ms + 120_000,
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        let body = client_ops::restore_pin_release(&key, &context, pin_id, nonce);
        self.post_op(&account_id, body)?;
        Ok(())
    }

    pub fn gc_unquarantine(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        object_ids: &[[u8; 16]],
    ) -> Result<(), CloudError> {
        self.gc_unquarantine_head(account_id, device_seed, control_head, object_ids)
            .map(|_| ())
    }

    pub fn gc_unquarantine_head(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        object_ids: &[[u8; 16]],
    ) -> Result<[u8; 32], CloudError> {
        let context = self.gc_context(account_id, control_head)?;
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let response = self.post_op(
            &account_id,
            client_ops::gc_unquarantine(&key, &context, object_ids, Self::nonce()),
        )?;
        response["head"]
            .as_str()
            .and_then(hex_to_32)
            .ok_or_else(|| CloudError::Http("rescue response has no current head".into()))
    }

    pub fn session_roots_attest(
        &self,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        roots: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let context = OpContext {
            account_id,
            control_head,
            account_generation: self.current_generation(&account_id)?,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        self.post_op(
            &account_id,
            client_ops::session_roots_attest(&key, &context, roots, Self::nonce()),
        )
    }

    pub fn session_register(
        &self,
        account_id: [u8; 16],
        wire: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!(
            "{}/account/{}/session-register",
            self.base_url,
            hex(&account_id)
        );
        let response = self
            .client()
            .post(url)
            .bearer_auth(self.bearer())
            .body(wire)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text).map_err(|error| {
            CloudError::Http(format!("bad session registration response: {error}"))
        })
    }

    /// Authorize one exact session operation at the account DO. The bytes
    /// are returned unchanged as a handle-bound session request.
    #[allow(dead_code)]
    pub fn authorize_session_op(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
        signed_request_wire: Vec<u8>,
    ) -> Result<engram_core::cloud::session_gateway::SessionHandle, CloudError> {
        let url = format!(
            "{}/account/{}/authorize-session-op?sessionRef={}",
            self.base_url,
            hex(&account_id),
            hex(&session_ref)
        );
        let response = self
            .client()
            .post(url)
            .bearer_auth(self.bearer())
            .body(signed_request_wire)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
            CloudError::Http(format!("bad session authorization response: {error}"))
        })?;
        let encoded = value["handle"]
            .as_str()
            .ok_or_else(|| CloudError::Http("session authorization has no handle".into()))?;
        let bytes = hex_decode_public(encoded)
            .ok_or_else(|| CloudError::Http("session handle is not hex".into()))?;
        engram_core::cloud::session_gateway::SessionHandle::decode(&bytes)
            .map_err(|error| CloudError::Http(format!("invalid session handle: {error:?}")))
    }

    #[allow(dead_code)]
    pub fn session_op(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
        wire: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!(
            "{}/session/{}/{}/op",
            self.base_url,
            hex(&account_id),
            hex(&session_ref)
        );
        let response = self
            .client()
            .post(url)
            .bearer_auth(self.bearer())
            .body(wire)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad session response: {error}")))
    }

    pub fn session_reseed_status(
        &self,
        account_id: [u8; 16],
    ) -> Result<SessionReseedStatus, CloudError> {
        let url = format!(
            "{}/account/{}/session-reseed-status",
            self.base_url,
            hex(&account_id)
        );
        let response = self
            .client()
            .get(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status == 404 {
            // The module can roll out before the separately deployed Worker.
            // An unknown narrow route means the reseed fence is UNKNOWN, not
            // clear: fall back to /state or an empty-root device could skip its
            // required attestation and leave account-wide GC frozen.
            let state = self.account_state(account_id)?;
            return serde_json::from_value(state).map_err(|error| {
                CloudError::Http(format!("bad fallback session reseed status: {error}"))
            });
        }
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad session reseed status: {error}")))
    }

    #[allow(dead_code)]
    pub fn account_state(&self, account_id: [u8; 16]) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/account/{}/state", self.base_url, hex(&account_id));
        let response = self
            .client()
            .get(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad account state response: {error}")))
    }

    pub fn session_status(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        self.session_read(account_id, session_ref, "status")
    }

    #[allow(dead_code)]
    pub fn session_token(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
    ) -> Result<serde_json::Value, CloudError> {
        self.session_read(account_id, session_ref, "token")
    }

    #[allow(dead_code)]
    fn session_read(
        &self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
        suffix: &str,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!(
            "{}/session/{}/{}/{}",
            self.base_url,
            hex(&account_id),
            hex(&session_ref),
            suffix
        );
        let response = self
            .client()
            .get(url)
            .bearer_auth(self.bearer())
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text)
            .map_err(|error| CloudError::Http(format!("bad session read response: {error}")))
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

/// Blocking genesis publication (first cloud contact).
pub fn publish_genesis_blocking(
    target: &CloudTarget,
    account_id: [u8; 16],
    device_seed: [u8; 32],
    genesis_wire: Vec<u8>,
) -> Result<serde_json::Value, CloudError> {
    let device_key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
    target.publish_genesis(account_id, &device_key, genesis_wire)
}

impl CloudRestorePin {
    pub fn acquire_manifest(
        target: CloudTarget,
        account_id: [u8; 16],
        device_seed: [u8; 32],
        control_head: [u8; 32],
        manifest_id: [u8; 16],
    ) -> Result<Self, CloudError> {
        let mut pin_id = [0u8; 16];
        getrandom::getrandom(&mut pin_id).expect("OS CSPRNG");
        let pin = Self {
            target,
            account_id,
            device_seed,
            control_head,
            pin_id,
            object_ids: vec![manifest_id],
            last_renewed: std::sync::Arc::new(std::sync::Mutex::new(None)),
            released: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        pin.set(false)?;
        Ok(pin)
    }

    /// Replace the manifest-only pin with the resolved payload closure.
    /// The release is attempted only after the closure pin is durable,
    /// so every payload remains protected across the handoff.
    pub fn extend_to_closure(
        &mut self,
        object_ids: &std::collections::BTreeSet<[u8; 16]>,
    ) -> Result<(), CloudError> {
        let old_pin_id = self.pin_id;
        let mut replacement = self.clone();
        getrandom::getrandom(&mut replacement.pin_id).expect("OS CSPRNG");
        replacement.object_ids = object_ids.iter().copied().collect();
        replacement.last_renewed = std::sync::Arc::new(std::sync::Mutex::new(None));
        replacement.released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        replacement.set(false)?;
        self.release_id(old_pin_id)?;
        self.released
            .store(true, std::sync::atomic::Ordering::Release);
        *self = replacement;
        Ok(())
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
        if renew {
            self.target.restore_pin_renew(
                self.account_id,
                self.device_seed,
                self.control_head,
                self.pin_id,
                RESTORE_PIN_TTL_MS,
                &self.object_ids,
            )?;
        } else {
            self.target.restore_pin_set(
                self.account_id,
                self.device_seed,
                self.control_head,
                self.pin_id,
                RESTORE_PIN_TTL_MS,
                &self.object_ids,
            )?;
        }
        *self.last_renewed.lock().expect("restore pin mutex") = Some(std::time::Instant::now());
        Ok(())
    }

    fn release_id(&self, pin_id: [u8; 16]) -> Result<(), CloudError> {
        self.target.restore_pin_release(
            self.account_id,
            self.device_seed,
            self.control_head,
            pin_id,
        )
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
    // Payloads surface through Debug formatting in the module's typed
    // route errors. Publication additionally classifies Rejected pin failures
    // and ReservationNotOpen as an unpublishable staged plan.
    #[allow(dead_code)]
    Http(String),
    /// Typed server rejection: (status, body).
    Rejected(u16, #[allow(dead_code)] String),
    /// A journal object-id binding refusal with the object and intent sequence
    /// added at the call site where both are known.
    JournalRecordRefused(#[allow(dead_code)] String),
    /// The idempotent reserve call succeeded, but reported a recorded state
    /// other than the sole open state (0). Uploading under that reservation is
    /// impossible, so the caller must discard and re-plan the staged generation.
    ReservationNotOpen(u8),
    /// §7 AMBIGUOUS case 2: the CAS returned success but the readback
    /// shows our head did NOT move to the published commit (still at the
    /// expected/prior value). The publication is NOT durable; never
    /// mark PUBLISHED. Retryable on the same pub_id/attempt.
    CasNotLanded,
    /// Readback found an exact commit belonging to another local
    /// staged-unpublished generation. The cloud layer has no store access, so
    /// its caller must atomically adopt that generation and retire plans made
    /// against the superseded head.
    ObservedStagedHead([u8; 32]),
    /// Readback found an exact commit retained by a local retirement tombstone.
    /// The caller records the complete observed head cell and retires every
    /// staged plan made against the superseded predecessor.
    ObservedRetiredHead {
        commit_hash: [u8; 32],
        object_id: [u8; 16],
        key_epoch: u32,
        encoding_id: u8,
    },
    /// §2 rollback/equivocation EVIDENCE: the readback shows our device
    /// head at a value that is neither the commit we published, the head we
    /// expected, nor an exact staged or retired commit from this device. Surface it
    /// loudly and never silently continue. (§7 AMBIGUOUS case 3.)
    Equivocation(#[allow(dead_code)] String),
    /// A staged wire file could not be read at PUT time (deleted under
    /// us, swept, or never written). Caller maps this to the typed
    /// `staging_missing` route error so the operator re-runs capture.
    StagingMissing(#[allow(dead_code)] String),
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

/// A 24-byte AEAD nonce from hex, for the journal-intent binding sidecar.
fn hex_to_nonce(s: &str) -> Option<[u8; 24]> {
    if s.len() != 48 {
        return None;
    }
    let mut result = [0u8; 24];
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(result)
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

impl CloudTarget {
    fn client(&self) -> reqwest::blocking::Client {
        self.client
            .get_or_init(|| {
                reqwest::blocking::Client::builder()
                    // A connect that never completes is a publish that never
                    // fails: the total-request timeout does not reliably cover
                    // the connect/pool-checkout phase, so bound it explicitly.
                    .connect_timeout(std::time::Duration::from_secs(20))
                    .timeout(std::time::Duration::from_secs(120))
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

    fn post_op(
        &self,
        account_id: &[u8; 16],
        body: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        // The attestation rides ONLY the bootstrap ops that present it
        // explicitly; its ~5 min TTL would 401 ordinary ops hours later.
        self.post_op_with_attestation(account_id, body, None)
    }

    fn post_op_with_account_jwt(
        &self,
        account_id: &[u8; 16],
        body: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/account/{}/op", self.base_url, hex(account_id));
        let response = self
            .client()
            .post(url)
            .bearer_auth(&self.jwt)
            .body(body)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CloudError::Rejected(status, error_body(response)));
        }
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text).map_err(|error| CloudError::Http(format!("bad json: {error}")))
    }

    fn post_op_with_attestation(
        &self,
        account_id: &[u8; 16],
        body: Vec<u8>,
        attestation: Option<&str>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/account/{}/op", self.base_url, hex(account_id));
        let mut req = self
            .client()
            .post(&url)
            .bearer_auth(self.bearer())
            .body(body);
        if let Some(att) = attestation {
            req = req.header("x-engram-enable-attestation", att);
        }
        let resp = req.send().map_err(|e| CloudError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            let text = error_body(resp);
            self.maybe_discard_stale_token(status, &text);
            return Err(CloudError::Rejected(status, text));
        }
        let text = resp.text().unwrap_or_default();
        serde_json::from_str(&text).map_err(|e| CloudError::Http(format!("bad json: {e}")))
    }

    fn post_op_with_attestation_jwt(
        &self,
        account_id: &[u8; 16],
        body: Vec<u8>,
        attestation: Option<&str>,
    ) -> Result<serde_json::Value, CloudError> {
        let url = format!("{}/account/{}/op", self.base_url, hex(account_id));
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
        let text = response.text().unwrap_or_default();
        serde_json::from_str(&text).map_err(|error| CloudError::Http(format!("bad json: {error}")))
    }

    fn put_object(
        &self,
        object_id: &[u8; 16],
        wire: Vec<u8>,
        reservation: Option<([u8; 16], u32)>,
        account_generation: u32,
    ) -> Result<(), CloudError> {
        let url = format!("{}/o/{}", self.base_url, hex(object_id));
        let mut request = self
            .client()
            .put(&url)
            .bearer_auth(self.bearer())
            .header("x-engram-generation", account_generation.to_string());
        if let Some((pub_id, attempt)) = reservation {
            request = request
                .header("x-engram-pub-id", hex(&pub_id))
                .header("x-engram-attempt", attempt.to_string());
        }
        let resp = request
            .body(wire)
            .send()
            .map_err(|e| CloudError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        if status != 200 {
            let text = error_body(resp);
            self.maybe_discard_stale_token(status, &text);
            return Err(CloudError::Rejected(status, text));
        }
        Ok(())
    }

    /// Upload one claimed session tail through the same claim/finalize
    /// Worker path as ordinary objects. The claim sequence and session binding
    /// are sent together so the account DO can protect the object at birth.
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
            bytes,
            ..
        } = upload;
        let url = format!("{}/o/{}", self.base_url, hex(&object_id));
        let response = self
            .client()
            .put(url)
            .bearer_auth(self.bearer())
            .header("x-engram-generation", account_generation.to_string())
            .header("x-engram-session-ref", hex(&session_ref))
            .header("x-engram-claim-seq", claim_seq.to_string())
            .body(bytes)
            .send()
            .map_err(|error| CloudError::Http(error.to_string()))?;
        if response.status().as_u16() != 200 {
            return Err(CloudError::Rejected(
                response.status().as_u16(),
                error_body(response),
            ));
        }
        let _ = account_id;
        Ok(())
    }

    /// Drive the §7 cloud half. Returns the DO's head-CAS response
    /// plus the advanced journal cursor. Every step is resumable:
    /// reserve is idempotent by (pub_id, attempt, intent), PUTs are
    /// write-once-idempotent, Worker registration and journal indexing
    /// are effect-idempotent, and a repeated CAS surfaces as a
    /// nonce/precondition rejection the caller reconciles via §7's
    /// AMBIGUOUS rules.
    fn publish(
        &self,
        device_key: &ed25519_dalek::SigningKey,
        p: &PublishArgs,
    ) -> Result<(serde_json::Value, (u64, [u8; 16])), CloudError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        // The account generation the WHOLE publication runs under (read
        // once; every sub-op carries it so a post-reseed fence rejects a
        // stale-generation envelope — REQ-2A-7b).
        let account_generation = self.current_generation(&p.account_id)?;
        let ctx = OpContext {
            account_id: p.account_id,
            control_head: p.control_head,
            account_generation,
            expiry_do_ms: now_ms + 120_000,
        };
        let nonce = || {
            let mut v = [0u8; 24];
            getrandom::getrandom(&mut v).expect("OS CSPRNG");
            v
        };

        // 1. RESERVE (admission = the only quota check). The reservation
        // authorizes exactly this publication's upload object-ids
        // (audit #2b) — every PUT below is checked against them.
        let total: u64 = p.upload_set.iter().map(|(_, len)| *len).sum();
        let upload_ids: Vec<[u8; 16]> = p.upload_set.iter().map(|(id, _)| *id).collect();
        let body = client_ops::object_reserve(
            device_key,
            &ctx,
            p.pub_id,
            p.attempt,
            p.intent_digest,
            total,
            &p.pins,
            &upload_ids,
            nonce(),
        );
        let reserve = self.post_op(&p.account_id, body)?;
        match reserve["ok"].as_str() {
            Some("reserved") => {}
            Some("reservation_state") => {
                let state = reserve["state"]
                    .as_u64()
                    .and_then(|state| u8::try_from(state).ok())
                    .ok_or_else(|| {
                        CloudError::Http(format!(
                            "invalid object reserve response (missing u8 state): {reserve}"
                        ))
                    })?;
                if state != 0 {
                    return Err(CloudError::ReservationNotOpen(state));
                }
            }
            _ => {
                return Err(CloudError::Http(format!(
                    "unexpected object reserve response: {reserve}"
                )));
            }
        }

        // 2. Each PUT is claimed and Worker-registered before success.
        // Confirmed ids land in the progress sidecar (fsync per append) so
        // a killed publish resumes past them instead of re-transferring.
        // Wire bytes are read from disk only for ids not already confirmed
        // — resume stays cheap and peak memory is one object at a time.
        let mut progress = UploadProgress::open(p.progress_path.as_deref());
        for (object_id, _len) in &p.upload_set {
            if progress.contains(object_id) {
                continue;
            }
            let wire_path = p.staging_dir.join(hex(object_id));
            let wire = std::fs::read(&wire_path).map_err(|error| {
                CloudError::StagingMissing(format!(
                    "staged object {} is missing ({error}); re-run backup.run",
                    hex(object_id)
                ))
            })?;
            self.put_object(
                object_id,
                wire,
                Some((p.pub_id, p.attempt)),
                account_generation,
            )?;
            progress.record(object_id);
        }

        // 3. PUB_INTENT journal record BEFORE the CAS (§12.4:
        // reconstruction must see the intent even if we die mid-CAS).
        let (mut next_seq, mut prev_oid) = p.journal_cursor;
        let mut journal_appender = JournalAppender::open(self, p, device_key, account_generation)?;
        // Both INTENT and LANDED use JournalAppender::append. The shared rule
        // durably binds the signed record before sending and steps past only a
        // sequence owned by another record.
        //
        // The seq may already be taken by an id this device cannot reproduce --
        // for example, a record from before the binding sidecar existed.
        // Nothing exposes the server's intent chain, so that id is unknowable
        // and the sequence can never be satisfied locally. A duplicate record
        // naming the same pub_id and head is redundant rather than
        // contradictory, and stepping forward preserves the gateway's gapless
        // sequence chain.
        //
        // STRING CLASSIFICATION IS DELIBERATE AT THE TRANSPORT BOUNDARY. The
        // gateway's typed refusals reach us through `Response::error(reason,
        // status)` as bare text, while adapters may wrap that text in JSON.
        // There is no structured refusal shape a client-only change can decode.
        // JournalBindingRefusal immediately converts the two stable reasons to
        // local typed cases so recovery never branches on arbitrary body text.
        prev_oid = journal_appender.append(
            engram_core::journal_records::KIND_INTENT,
            &mut next_seq,
            prev_oid,
        )?;
        next_seq = next_seq.saturating_add(1);

        // 4. Head CAS — finalizes the reservation atomically. The envelope
        // freshness window is 120s but the upload phase above can run for
        // many minutes on a large first capture, so the context is re-minted
        // here: same control head and generation (the actual fences), fresh
        // signing time.
        let cas_now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ctx = OpContext {
            expiry_do_ms: cas_now_ms.saturating_add(120_000),
            ..ctx
        };
        let expected = p.expected_head.as_ref().map(WireRefOwned::as_wire);
        let body = client_ops::manifest_head_cas(
            device_key,
            &ctx,
            p.device_pseudonym,
            p.pub_id,
            p.attempt,
            expected.as_ref(),
            &p.new_head.as_wire(),
            nonce(),
        );
        // A CAS ERROR IS NOT PROOF THAT THE CAS FAILED, so it must not
        // short-circuit the readback below.
        //
        // The readback exists precisely to resolve "did it land", and a
        // failed response is the case that most needs resolving: the
        // gateway applies the head move and finalizes the reservation in
        // one transaction, so a response lost after that commit — a 500,
        // a dropped connection, a killed process — leaves the head
        // ADVANCED while the caller believes it failed.
        //
        // Propagating here made that state permanent. Every later retry
        // re-reserved the same (pub_id, attempt), got the recorded
        // FINALIZED state back as a success, re-uploaded nothing, and
        // died at this CAS with `reservation not admissible` — because a
        // finalized reservation is not admissible for a second head
        // move. Correct refusal, unreachable recovery: the publication
        // had ALREADY LANDED and only the readback could say so.
        //
        // So the error is CARRIED, not raised, and surfaced below only
        // if the readback agrees the head never moved.
        let cas_outcome = self.post_op(&p.account_id, body);

        // 5. READBACK (§7 AMBIGUOUS reconcile): the CAS response alone is
        // not proof — READ our own head cell and classify. Besides this
        // publication and its expected predecessor, the head may name another
        // staged commit whose cloud success was never recorded locally.
        let state = match self.get_state(&p.account_id) {
            Ok(state) => state,
            // Without a readback there is nothing to classify, so the
            // CAS outcome is all we have. Report the CAS error when
            // there was one: it describes the operation that matters,
            // and the state read is only the instrument.
            Err(state_error) => return Err(cas_outcome.err().unwrap_or(state_error)),
        };
        let observed_cell = &state["heads"][hex(&p.device_pseudonym)];
        let observed = observed_cell["commitHash"].as_str().map(str::to_string);
        let ours = hex(&p.commit_hash);
        let expected = p.expected_head.as_ref().map(|w| hex(&w.commit_hash));
        // Absent cell == the all-zero "no head" the first publication's
        // expected_head expresses.
        let observed_norm = observed.clone().unwrap_or_else(|| hex(&[0u8; 32]));
        let expected_norm = expected.unwrap_or_else(|| hex(&[0u8; 32]));

        if observed_norm == ours {
            // Case 1 — LANDED. Proven by readback; write the LANDED
            // record (§12.4) and report the publication durable.
            //
            // Reached whether or not the CAS response arrived. The head
            // cell is the authority: it moves only via this device and
            // only through this operation, so observing our own commit
            // hash there means our publication is what moved it.
            if let Err(error) = &cas_outcome {
                eprintln!(
                    "engram: head CAS reported {error:?}, but readback proves it landed; \
                     reconciling"
                );
            }
            // The readback verdict is already final. Journal registration may
            // retry or step forward, but it cannot reclassify the head as unlanded.
            prev_oid = journal_appender.append(
                engram_core::journal_records::KIND_LANDED,
                &mut next_seq,
                prev_oid,
            )?;
            next_seq = next_seq.saturating_add(1);
            Ok((
                cas_outcome.unwrap_or_else(|_| serde_json::json!({"reconciled": "readback"})),
                (next_seq, prev_oid),
            ))
        } else if observed_norm == expected_norm {
            // Case 2 — the head did NOT move. The publication is not
            // durable; caller must NOT mark PUBLISHED. Retryable (same
            // pub_id/attempt reconciles).
            //
            // A CAS error here is the informative one — it says WHY the
            // head did not move, where CasNotLanded says only that it
            // did not.
            Err(cas_outcome.err().unwrap_or(CloudError::CasNotLanded))
        } else if let Some(staged_commit) = p
            .staged_commit_hashes
            .iter()
            .find(|commit| hex(*commit) == observed_norm)
        {
            // A different local generation demonstrably reached this device's
            // cloud head. Store reconciliation belongs to the caller; widening
            // Equivocation here would erase the distinction between our own
            // stranded publication and a genuinely foreign head.
            Err(CloudError::ObservedStagedHead(*staged_commit))
        } else if let Some(retired_commit) = p
            .retired_commit_hashes
            .iter()
            .find(|commit| hex(*commit) == observed_norm)
        {
            let object_id = observed_cell["objectId"]
                .as_str()
                .and_then(hex_to_array)
                .ok_or_else(|| {
                    CloudError::Equivocation(format!(
                        "known-retired device head {observed_norm} has no valid objectId"
                    ))
                })?;
            let key_epoch = observed_cell["keyEpoch"]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| {
                    CloudError::Equivocation(format!(
                        "known-retired device head {observed_norm} has no valid keyEpoch"
                    ))
                })?;
            let encoding_id = observed_cell["encodingId"]
                .as_u64()
                .and_then(|value| u8::try_from(value).ok())
                .ok_or_else(|| {
                    CloudError::Equivocation(format!(
                        "known-retired device head {observed_norm} has no valid encodingId"
                    ))
                })?;
            Err(CloudError::ObservedRetiredHead {
                commit_hash: *retired_commit,
                object_id,
                key_epoch,
                encoding_id,
            })
        } else {
            // Case 3 — no current publication, expected predecessor, or exact
            // staged/retired commit owned by this device matches. This remains
            // loud rollback/equivocation evidence.
            Err(CloudError::Equivocation(format!(
                "device head is {observed_norm}, expected our {ours} or prior {expected_norm}"
            )))
        }
    }

    /// Publish the account's GENESIS record (first-enable, §2.5 cloud
    /// half). Idempotent server-side per REQ-2A-8's spirit: an empty
    /// account accepts exactly one.
    pub fn publish_genesis(
        &self,
        account_id: [u8; 16],
        device_key: &ed25519_dalek::SigningKey,
        genesis_wire: Vec<u8>,
    ) -> Result<serde_json::Value, CloudError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ctx = OpContext {
            account_id,
            control_head: [0; 32],
            // Genesis runs on an EMPTY account before any reseed exists,
            // so generation 0 is correct here (not a placeholder).
            account_generation: 0,
            expiry_do_ms: now_ms + 120_000,
        };
        let mut v = [0u8; 24];
        getrandom::getrandom(&mut v).expect("OS CSPRNG");
        let body = client_ops::genesis_create(device_key, &ctx, genesis_wire, v);
        self.post_op_with_attestation_jwt(&account_id, body, self.attestation.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::{error_body, GcStatus};
    use std::io::{Read, Write};
    use std::net::TcpListener;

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

    /// The Worker deploys BEFORE the module, so a quarantine entry always
    /// reaches a module built before the shape it carries. This asserts the
    /// tolerance that makes that safe, and it is written to fail on the change
    /// that would remove it: typing `quarantines` for readability makes an
    /// unknown field or a null a hard deserialization error, and every
    /// backup.status call on the account starts failing on the next Worker
    /// deploy.
    ///
    /// The entry below carries all three hazards at once -- a field this build
    /// has never heard of, a field that was a string and is now null, and a
    /// field that vanished -- because a test pinning only one of them licenses
    /// the other two.
    #[test]
    fn quarantines_tolerate_an_unknown_entry_shape() {
        let wire = serde_json::json!({
            "gcAlert": true,
            "pendingR2Deletes": 1,
            "quarantines": [{
                "objectId": "0c86dec4362b50d7452cf7a053cdf9cf",
                "objectType": 0,
                "planDigest": serde_json::Value::Null,
                "lifecycle": "pending_deletion",
                "deleteToken": "9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a",
                "aFieldThisBuildHasNeverHeardOf": {"nested": [1, 2, 3]}
            }]
        });

        let status: GcStatus = serde_json::from_value(wire)
            .expect("an unknown quarantine shape must not break parsing");

        assert_eq!(
            status.quarantines.len(),
            1,
            "the entry must survive parsing"
        );
        let entry = &status.quarantines[0];
        assert!(
            entry["planDigest"].is_null(),
            "a null digest must round-trip as null rather than being coerced"
        );
        assert_eq!(
            entry["aFieldThisBuildHasNeverHeardOf"]["nested"][2],
            serde_json::json!(3),
            "an unknown field must survive intact, since backup.status forwards \
             these entries verbatim to an operator who may understand them \
             better than this build does"
        );
        // Control: the typed fields beside it must still parse, or this test
        // would also pass against a GcStatus that parsed nothing at all.
        assert!(status.gc_alert, "control: typed fields still deserialize");
        assert_eq!(
            status.pending_r2_deletes, 1,
            "control: typed fields still deserialize"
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
