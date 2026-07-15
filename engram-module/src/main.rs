#![forbid(unsafe_code)]

//! ck-engram — the wire binary for CortexKit's engram module.
//!
//! Lifecycle (the canonical module handshake, same shape as every
//! shipped sibling):
//!   1. `--version` prints and exits BEFORE any runtime setup — the
//!      fleet E2E provenance contract;
//!   2. read `--subc <connection-file>`, HMAC-authenticate to subc;
//!   3. send `HELLO { manifest }` registering a ManagementSurface
//!      (`backup.status` query; `backup.run`, `restore.run` mutates —
//!      wired to engram-core as the capture slices land), await ack;
//!   4. serve channel-0 control (route.bind → ack, PING → PONG,
//!      health.check) and route-channel management requests.
//!
//! All logic lives in engram-core; this binary is wire glue. The
//! design doc (docs/engram-design-v3.md, frozen) governs every op this
//! surface will expose; ops answer honestly from real state or return
//! typed not-implemented errors — never fabricated results.

mod cloud;
mod config;
mod fleet;
mod keystore;
mod signals;

use std::{error::Error, ffi::OsString, fmt, path::PathBuf, sync::Arc};

use serde::Deserialize;
use serde_json::json;
use subc_protocol::{
    manifest::{
        Bindings, IdentityBinding, IdentityScope, ManagementOperation, ManagementOperationKind,
        ModuleManifest, ProviderRole, StorageBinding, StorageKind, StorageScope, TrustTier,
    },
    session::{
        HealthStatus, ModuleControlRequest, ModuleControlResponse, MODULE_CONTROL_OP_HEALTH_CHECK,
    },
    ErrorBody, Flags, Frame, FrameType, ModuleHelloAckBody, ModuleHelloBody, Priority,
    PROTOCOL_VERSION, SUBC_MODULE_ID_ENV,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufWriter},
    net::TcpStream,
    sync::mpsc,
};

const DEFAULT_MODULE_ID: &str = "engram";
const BACKUP_STATUS_OP: &str = "backup.status";
const BACKUP_RUN_OP: &str = "backup.run";
const RESTORE_RUN_OP: &str = "restore.run";
const GC_UNQUARANTINE_OP: &str = "gc.unquarantine";
const ENROLL_OP: &str = "engram.enroll";
const VERIFY_OP: &str = "backup.verify";
const RECOVER_OP: &str = "engram.recover";

/// Store-backed §9 restore journal: every state lands durably in the
/// module store before the corresponding filesystem step.
struct StoreJournal<'a> {
    store: &'a engram_store::EngramStore,
    restore_id: [u8; 16],
}

impl engram_core::restore::RestoreJournal for StoreJournal<'_> {
    fn record(&mut self, entry_id: &str, state: engram_core::restore::RestoreState) {
        use engram_core::restore::RestoreState as S;
        let state_str = match state {
            S::Prepared => "prepared",
            S::Installing => "installing",
            S::Installed => "installed",
            S::ValidatedOffline => "validated_offline",
            S::Committed => "committed",
            S::RolledBack => "rolled_back",
        };
        // A journal write failure must surface loudly — the engine's
        // durability contract is what crash recovery stands on.
        self.store
            .put_restore_state(&engram_store::RestoreRow {
                restore_id: self.restore_id,
                entry_id: entry_id.to_string(),
                state: state_str.to_string(),
                detail_blob: None,
            })
            .expect("restore journal write must be durable");
    }

    fn states(
        &self,
    ) -> std::collections::BTreeMap<String, engram_core::restore::RestoreState> {
        use engram_core::restore::RestoreState as S;
        self.store
            .restore_rows(self.restore_id)
            .map(|rows| {
                rows.into_iter()
                    .filter_map(|r| {
                        let s = match r.state.as_str() {
                            "prepared" => S::Prepared,
                            "installing" => S::Installing,
                            "installed" => S::Installed,
                            "validated_offline" => S::ValidatedOffline,
                            "committed" => S::Committed,
                            "rolled_back" => S::RolledBack,
                            _ => return None,
                        };
                        Some((r.entry_id, s))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Restore chunk source: locally staged objects first, cloud GETs as
/// fallback. Primary lookup is the generation's own staging dir; DEDUP
/// means a manifest may reference objects first staged by an EARLIER
/// publication, so misses walk the sibling staging dirs; a configured
/// cloud target then serves anything local staging no longer holds —
/// which is the entire inventory on a fresh machine.
struct StagingSource {
    staging_dir: std::path::PathBuf,
    staging_root: std::path::PathBuf,
    cloud: Option<cloud::CloudTarget>,
    restore_pin: Option<cloud::CloudRestorePin>,
    bmk: [u8; 32],
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    key_epoch: u32,
}

impl StagingSource {
    fn find(&self, object_id: &[u8; 16], name: &str) -> Option<Vec<u8>> {
        if let Ok(wire) = std::fs::read(self.staging_dir.join(name)) {
            return Some(wire);
        }
        if let Ok(siblings) = std::fs::read_dir(&self.staging_root) {
            for dir in siblings.flatten() {
                if let Ok(wire) = std::fs::read(dir.path().join(name)) {
                    return Some(wire);
                }
            }
        }
        // Cloud fallback — the AEAD open below authenticates; a
        // malicious/corrupt response cannot slip past it (the object
        // key binds account/keyset/object_id/type, design §4.2).
        self.cloud.as_ref()?.get_object(object_id).ok().flatten()
    }
}

impl engram_core::restore::ChunkSource for StagingSource {
    fn fetch(&self, object_id: &[u8; 16]) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        if let Some(pin) = &self.restore_pin {
            pin.ensure_valid().map_err(|error| {
                std::io::Error::other(format!("restore pin renewal failed: {error:?}"))
            })?;
        }
        let name: String = object_id.iter().map(|b| format!("{b:02x}")).collect();
        let wire = self
            .find(object_id, &name)
            .ok_or(engram_core::restore::RestoreError::ObjectCorrupt(*object_id))?;
        let ctx = engram_core::envelope::ObjectContext {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            object_id: *object_id,
            object_type: engram_core::envelope::ObjectType::Chunk,
            key_epoch: self.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        engram_core::envelope::open(&self.bmk, &ctx, &wire)
            .map_err(|_| engram_core::restore::RestoreError::ObjectCorrupt(*object_id))
    }
}
const HELLO_CORR: u64 = 1;
const EGRESS_BUFFER: usize = 64;

fn main() -> Result<(), ModuleError> {
    // Fleet contract: `ck-engram <version>`, one line, exit 0, BEFORE
    // any runtime setup (E2E harnesses probe binary provenance).
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("--version") {
        println!("ck-engram {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| ModuleError::Message(format!("runtime: {e}")))?
        .block_on(async {
            let config = ModuleConfig::from_env()?;
            run(config).await
        })
}

struct ModuleConfig {
    connection_file_path: PathBuf,
    module_id: String,
}

impl ModuleConfig {
    fn from_env() -> Result<Self, ModuleError> {
        let connection_file_path = parse_subc_arg(std::env::args_os().skip(1))?;
        let module_id = std::env::var(SUBC_MODULE_ID_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MODULE_ID.to_string());
        Ok(Self { connection_file_path, module_id })
    }
}

/// Module state served over the wire. The store opens from the
/// HELLO_ACK's resolved descriptor (managed storage, fleet pattern);
/// absent managed storage the module serves status without
/// persistence (still honest — store presence is itself reported).
/// The keystore holds enrollment (device keys, BMKs) in a 0600 file
/// outside every catalog root.
#[derive(Default)]
struct EngramState {
    store: Option<engram_store::EngramStore>,
    keystore: Option<keystore::KeystoreFile>,
    /// One capture at a time — manual backup.run and the §14 scheduler
    /// serialize here (design §7: one publication per device; the
    /// loser reports `busy`, never queues silently).
    capture_busy: std::sync::atomic::AtomicBool,
}

impl EngramState {
    fn enrollment(&self) -> Option<keystore::Keystore> {
        self.keystore.as_ref().and_then(|kf| kf.load().ok().flatten())
    }

    /// `backup.status` — the design's status contract (§13/§15 of
    /// docs/engram-design-v3.md): every field reported from real
    /// state, never aspirational. Staleness is LOUD (§14/§15): a
    /// never-captured or >24h-stale account reads as an error-class
    /// status, not a quiet field.
    fn status(&self, params: &serde_json::Value) -> serde_json::Value {
        let enrollment = self.enrollment();

        // Latest generation + staleness from the ledger.
        let latest = self.store.as_ref().and_then(|s| s.latest_generation().ok().flatten());
        let last_capture_unix =
            self.store.as_ref().and_then(|s| s.latest_capture_unix().ok()).unwrap_or(0);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let staleness = if enrollment.is_none() {
            "not_enrolled"
        } else {
            let i = engram_core::scheduler::SchedulerInputs {
                now_ms: now_unix * 1000,
                on_ac: true,
                network_metered: false,
                metered_upload_optin: false,
                last_full_capture_ms: last_capture_unix * 1000,
                last_any_capture_ms: last_capture_unix * 1000,
                event_trigger_pending: false,
            };
            match engram_core::scheduler::staleness(&i) {
                engram_core::scheduler::Staleness::Fresh => "fresh",
                engram_core::scheduler::Staleness::Behind => "behind",
                engram_core::scheduler::Staleness::StaleLoud => "STALE: no backup within 24h",
            }
        };

        // Fleet view + excluded entries from live discovery (the same
        // walk backup.run uses — status never invents a catalog).
        let mut fleet = Vec::new();
        let mut excluded = Vec::new();
        if let Some(kf) = self.keystore.as_ref() {
            if let Some(data_home) = kf.data_dir().parent() {
                for found in fleet::discover(data_home) {
                    match found {
                        fleet::ModuleCatalog::Enrolled { module_id, plan, .. } => {
                            for (entry_id, class) in &plan.excluded {
                                excluded.push(json!({
                                    "entryId": entry_id,
                                    "class": format!("{class:?}"),
                                }));
                            }
                            fleet.push(json!({
                                "module": module_id,
                                "status": "enrolled",
                                "entries": plan.include.len(),
                            }));
                        }
                        fleet::ModuleCatalog::NotEnrolled { module_id } => {
                            if module_id != "engram" {
                                fleet.push(json!({"module": module_id, "status": "not_enrolled"}));
                            }
                        }
                        fleet::ModuleCatalog::Invalid { module_id, error } => {
                            fleet.push(json!({
                                "module": module_id, "status": "invalid", "error": error,
                            }));
                        }
                    }
                }
            }
        }

        let gc = match (enrollment.as_ref(), cloud_target(params)) {
            (Some(keystore), Some(target)) => match target.gc_status() {
                Ok(status) => json!({
                    "configured": true,
                    "alert": status.gc_alert,
                    "pendingR2Deletes": status.pending_r2_deletes,
                    "quarantines": status.quarantines,
                }),
                Err(error) => json!({
                    "configured": true,
                    "error": format!("{error:?}"),
                    "account": hex16(&keystore.account_id),
                }),
            },
            _ => json!({"configured": false}),
        };

        json!({
            "enrolled": enrollment.is_some(),
            "account": enrollment.as_ref().map(|k| hex16(&k.account_id)),
            "devicePseudonym": enrollment.as_ref().map(|k| hex16(&k.device_pseudonym)),
            "lastGeneration": latest.as_ref().map(|(seq, _, published)| json!({
                "generation": seq,
                "published": published,
                "capturedUnix": last_capture_unix,
            })),
            "staleness": staleness,
            "fleet": fleet,
            "excludedEntries": excluded,
            "gc": gc,
            "storeReady": self.store.is_some(),
            "stage": {
                "backup": match (&enrollment, &latest) {
                    (None, _) => "not_enrolled",
                    (Some(_), Some((_, _, true))) => "cloud_backed",
                    (Some(_), _) => "enrolled_local_only",
                },
                "resume": "not_available",
            },
        })
    }

    /// `engram.enroll` — the §2.5 genesis ceremony, local half: mint
    /// everything, persist the keystore, return the recovery code +
    /// genesis artifacts. The cloud half (GENESIS_CREATE via the
    /// Worker) runs when the deployment exists; until then the
    /// enrollment is honestly local-only (status says so).
    fn enroll(&self) -> Result<serde_json::Value, (String, String)> {
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no managed storage: keystore has no home".into()));
        };
        if kf.exists() {
            return Err(("already_enrolled".into(), "this device already holds an enrollment; unenroll is an explicit destructive operation".into()));
        }
        let rand = |n: usize| {
            let mut v = vec![0u8; n];
            getrandom::getrandom(&mut v).expect("OS CSPRNG");
            v
        };
        let to16 = |v: Vec<u8>| -> [u8; 16] { v.try_into().unwrap() };
        let to32 = |v: Vec<u8>| -> [u8; 32] { v.try_into().unwrap() };
        let account_id = to16(rand(16));
        let entropy = engram_core::account::GenesisEntropy {
            bmk: to32(rand(32)),
            device_seed: to32(rand(32)),
            recovery_seed: to32(rand(32)),
            code: to16(rand(16)),
            device_pseudonym: to16(rand(16)),
            keyset_id: to16(rand(16)),
            wrapper_salt: to16(rand(16)),
            wrapper_nonce: rand(24).try_into().unwrap(),
            locator_salt: to32(rand(32)),
        };
        let keyset_id = entropy.keyset_id;
        let device_pseudonym = entropy.device_pseudonym;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let out = engram_core::account::create_account(
            account_id,
            entropy,
            engram_core::wrapper::ArgonParams::default(),
            ts,
        )
        .map_err(|e| ("ceremony_failed".into(), format!("genesis ceremony: {e:?}")))?;
        let control_head = engram_core::control::record_hash(&out.genesis);
        kf.store_genesis(&out, account_id, keyset_id, device_pseudonym, control_head)
            .map_err(|e| ("keystore_failed".into(), format!("persisting keystore: {e:?}")))?;

        // The recovery code crosses the wire ONCE, here, to the caller
        // who must show it and demand typed re-entry (S0.3 UX contract
        // is the app layer's; this surface's contract is show-once).
        Ok(json!({
            "account": hex16(&account_id),
            "devicePseudonym": hex16(&device_pseudonym),
            "recoveryCode": out.recovery_code,
            "wrapperLocator": out.wrapper_locator.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "cloud": "pending: wrapper + genesis upload run when the cloud plane deploys",
        }))
    }
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Sync the control chain from the cloud before any signed operation
/// (design §2 discipline): fetch, re-verify from genesis, prove our
/// persisted root APPEARS at its seq (a served chain that does not
/// descend from what this device once verified is rollback evidence —
/// hard stop, never adoption), then advance the persisted root and
/// roster snapshot. Returns the verified current head for the ops.
fn sync_chain(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
) -> Result<[u8; 32], (String, String)> {
    let wires = target
        .get_chain(&ks.account_id, 0)
        .map_err(|e| ("cloud_unreachable".to_string(), format!("{e:?}")))?;
    if wires.is_empty() {
        // Empty account (genesis not yet published) — the local head
        // stands; genesis publication follows.
        return Ok(ks.control_head);
    }
    let chain: Vec<engram_core::control::ControlRecord> = wires
        .iter()
        .map(|w| engram_core::control::record_from_bytes(w))
        .collect::<Option<_>>()
        .ok_or(("chain_invalid".to_string(), "undecodable control record".to_string()))?;
    let roster = engram_core::control::verify_chain(&chain)
        .map_err(|e| ("chain_invalid".to_string(), format!("{e:?}")))?;

    // Descent proof: our persisted root must BE the record hash at our
    // persisted seq. Anything else means the server rolled the chain
    // back or swapped it — detection evidence, never tolerated drift
    // (design §2.2).
    let at_our_seq = chain
        .get(ks.control_seq as usize)
        .map(engram_core::control::record_hash);
    if at_our_seq != Some(ks.control_head) {
        return Err((
            "chain_rollback_detected".to_string(),
            format!(
                "the served chain does not contain this device's verified root at seq {} — refusing all cloud operations (possible rollback/equivocation)",
                ks.control_seq
            ),
        ));
    }

    if roster.head_seq > ks.control_seq {
        kf.advance_control_root_with_roster(
            roster.head,
            roster.head_seq,
            roster.devices.iter().map(|(pk, ps)| (*pk, *ps)).collect(),
        )
        .map_err(|e| ("keystore_failed".to_string(), format!("{e:?}")))?;
    }
    Ok(roster.head)
}

/// Pull (manifest_object_id, commit_hash) out of one /state head cell.
fn head_cell(
    heads: &serde_json::Map<String, serde_json::Value>,
    pseudonym: &str,
) -> Option<([u8; 16], [u8; 32])> {
    let cell = heads.get(pseudonym)?;
    let oid = hex_to_16(cell["objectId"].as_str()?)?;
    let hash_hex = cell["commitHash"].as_str()?;
    if hash_hex.len() != 64 {
        return None;
    }
    let mut hash = [0u8; 32];
    for i in 0..32 {
        hash[i] = u8::from_str_radix(&hash_hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some((oid, hash))
}

fn hex_to_16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The genesis record's wire bytes for keystore retention (the cloud
/// half publishes them at first contact).
fn keystore_genesis_wire(out: &engram_core::account::GenesisOutput) -> Vec<u8> {
    engram_core::control::record_to_bytes(&out.genesis)
}

/// Cloud target resolution: explicit params first (tests, targeted
/// runs), else ~/.config/cortexkit/engram.jsonc {workerUrl, jwtPath}.
/// Config errors are LOUD (an error here fails the cloud half, never
/// silently degrades to local-only); a genuinely absent config is
/// honest local-only mode.
fn cloud_target(params: &serde_json::Value) -> Option<cloud::CloudTarget> {
    // §14 stage-only gate (metered network without opt-in): no cloud
    // target this run — capture stages locally, uploads ride the next
    // unmetered (or opted-in) run.
    if params["stageOnly"].as_bool() == Some(true) {
        return None;
    }
    if let (Some(base_url), Some(jwt)) =
        (params["workerUrl"].as_str(), params["accountJwt"].as_str())
    {
        return Some(cloud::CloudTarget {
            base_url: base_url.trim_end_matches('/').to_string(),
            jwt: jwt.to_string(),
        });
    }
    let path = config::default_path()?;
    let cfg = match config::load(&path) {
        Ok(Some(c)) => c,
        Ok(None) => return None,
        Err(e) => {
            // Fail-loud rule: a written-but-broken config must surface.
            eprintln!("engram.jsonc invalid, cloud disabled this run: {e:?}");
            return None;
        }
    };
    let base_url = cfg.worker_url?;
    let jwt = config::read_jwt(&cfg.jwt_path?).ok()?;
    Some(cloud::CloudTarget { base_url, jwt })
}

/// The §7 COMPLETE-intent digest (V18) over the real wire publication:
/// every uploaded object (chunks + manifest) with its wire length, the
/// pin set, the manifest CommitRef, the expected head CommitRef, and
/// the totals — via engram-core's canonical `PublicationIntent::digest`
/// so the module and the schedule-tested gateway model bind the SAME
/// fields. The prior stub hashed only {uploads, pins, commit_hash},
/// omitting the manifest ref, expected head, and totals — so two
/// publications differing only in their target head collided to one
/// digest, defeating the reservation's complete-binding (audit #5).
fn complete_intent(
    uploads: &[([u8; 16], Vec<u8>)],
    pins: &[[u8; 16]],
    manifest_object_id: [u8; 16],
    commit_hash: [u8; 32],
    key_epoch: u32,
    expected_head: &Option<cloud::WireRefOwned>,
) -> engram_core::publish::PublicationIntent {
    let upload_set: Vec<([u8; 16], u64)> =
        uploads.iter().map(|(id, wire)| (*id, wire.len() as u64)).collect();
    let total_bytes = upload_set.iter().map(|(_, l)| l).sum();
    let object_count = upload_set.len() as u64;
    // A first publication (no predecessor) binds the all-zero CommitRef
    // — the same canonical "absent head" the CAS expresses as absent.
    let expected = expected_head
        .as_ref()
        .map(|w| engram_core::commit::CommitRef {
            object_id: w.object_id,
            commit_hash: w.commit_hash,
            key_epoch: w.key_epoch,
            encoding_id: w.encoding_id,
        })
        .unwrap_or(engram_core::commit::CommitRef {
            object_id: [0; 16],
            commit_hash: [0; 32],
            key_epoch: 0,
            encoding_id: 1,
        });
    engram_core::publish::PublicationIntent {
        upload_set,
        pin_set: pins.to_vec(),
        manifest: engram_core::commit::CommitRef {
            object_id: manifest_object_id,
            commit_hash,
            key_epoch,
            encoding_id: 1,
        },
        expected_head: expected,
        total_bytes,
        object_count,
    }
}

impl EngramState {
    /// `backup.verify` — §15 restorability check: for the chosen
    /// generation (latest by default), fetch + AEAD-open + digest-check
    /// EVERY object the manifest references, without writing anything
    /// to any target. `sample` limits per-entry chunk verification for
    /// cheap scheduled runs; the report is labeled with exactly what
    /// was and wasn't checked (§15's scope-label rule — a sampled
    /// verify never claims full coverage).
    fn backup_verify(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let Some(ks) = self.enrollment() else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let seq = params["generation"].as_u64();
        let sample_per_entry = params["sample"].as_u64(); // None = full

        let generation = store
            .generation(seq)
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?
            .ok_or(("not_found".to_string(), "no such generation".to_string()))?;
        let pub_hex: String = generation.pub_id.iter().map(|b| format!("{b:02x}")).collect();
        let staging_dir = kf.data_dir().join("staging").join(&pub_hex);
        let cloud = cloud_target(params);

        // Matched (epoch, BMK) pair for opening — never first()-key with
        // last()-stamp (audit #10). Stage-1 is single-epoch; when
        // KEY_ROTATE lands, per-object epochs (already in the manifest
        // ObjRef) drive bmk_for_epoch at the fetch boundary.
        let (key_epoch, bmk0) = ks
            .write_key()
            .ok_or(("keystore_corrupt".to_string(), "no BMK".to_string()))?;
        let source = StagingSource {
            staging_dir: staging_dir.clone(),
            staging_root: kf.data_dir().join("staging"),
            cloud: cloud_target(params),
            restore_pin: None,
            bmk: bmk0,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch,
        };

        // Manifest: fetch, open, verify signature + body + identity.
        let manifest_name: String =
            generation.manifest_object_id.iter().map(|b| format!("{b:02x}")).collect();
        let manifest_wire = match std::fs::read(staging_dir.join(&manifest_name)) {
            Ok(w) => w,
            Err(_) => cloud
                .as_ref()
                .and_then(|c| c.get_object(&generation.manifest_object_id).ok().flatten())
                .ok_or((
                    "objects_unavailable".to_string(),
                    "manifest neither staged locally nor retrievable from the cloud".to_string(),
                ))?,
        };
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let manifest_plaintext = engram_core::envelope::open(&bmk0, &manifest_ctx, &manifest_wire)
            .map_err(|_| ("object_corrupt".to_string(), "manifest failed to open".to_string()))?;
        let (commit, entries) = engram_core::commit::decode_manifest_plaintext(&manifest_plaintext)
            .ok_or(("object_corrupt".to_string(), "manifest failed to decode".to_string()))?;
        let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut roster_keys: Vec<[u8; 32]> = vec![own_key.verifying_key().to_bytes()];
        roster_keys.extend(ks.roster_devices.iter().map(|(pk, _)| *pk));
        let sig_ok = roster_keys.iter().any(|pk| {
            ed25519_dalek::VerifyingKey::from_bytes(pk)
                .map(|vk| commit.verify(&vk))
                .unwrap_or(false)
        });
        if !sig_ok || !commit.body_matches(&entries) || commit.commit_hash() != generation.commit_hash
        {
            return Err(("object_corrupt".to_string(), "manifest verification failed".to_string()));
        }

        // Chunks: fetch + open + digest-check (ChunkSource::fetch does
        // the AEAD; digest equality proves content identity, §6.0).
        use engram_core::restore::ChunkSource;
        let mut checked = 0u64;
        let mut skipped = 0u64;
        let mut failures: Vec<serde_json::Value> = Vec::new();
        for entry in &entries {
            for item in &entry.items {
                let mut per_item = 0u64;
                for data in &item.data {
                    let obj = match data {
                        engram_core::commit::DataRef::Whole { obj } => obj,
                        engram_core::commit::DataRef::Slice { slab, .. } => slab,
                    };
                    if let Some(limit) = sample_per_entry {
                        if per_item >= limit {
                            skipped += 1;
                            continue;
                        }
                    }
                    per_item += 1;
                    match source.fetch(&obj.object_id) {
                        Ok(plain) => {
                            if *blake3::hash(&plain).as_bytes() != obj.digest {
                                failures.push(json!({
                                    "entry": entry.entry_id,
                                    "path": item.path,
                                    "object": obj.object_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                                    "problem": "digest mismatch",
                                }));
                            }
                            checked += 1;
                        }
                        Err(_) => failures.push(json!({
                            "entry": entry.entry_id,
                            "path": item.path,
                            "object": obj.object_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                            "problem": "unfetchable or failed AEAD",
                        })),
                    }
                }
            }
        }

        let ok = failures.is_empty();
        Ok(json!({
            "generation": generation.device_seq,
            "ok": ok,
            "manifestVerified": true,
            "chunksChecked": checked,
            "chunksSkipped": skipped,
            "scope": if sample_per_entry.is_some() {
                format!("SAMPLED: {checked} checked, {skipped} skipped — not a full-coverage claim")
            } else {
                format!("FULL: every referenced object verified ({checked})")
            },
            "failures": failures,
        }))
    }

    /// `engram.recover` — total-loss recovery (§2.6): this machine
    /// holds NOTHING but {account id + recovery code + cloud access}.
    /// Chain GET → full verification → wrapper GET → code opens it →
    /// cross-checks both directions (genesis hash, BMK commitments,
    /// authority key) → RECOVERY_RESET appended cloud-side → fresh
    /// keystore persisted. Refuses when a keystore already exists
    /// (recovery is for empty machines; enrolled machines use normal
    /// device enrollment).
    fn recover(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no managed storage: keystore has no home".into()));
        };
        if kf.exists() {
            return Err((
                "already_enrolled".into(),
                "this device already holds an enrollment; total-loss recovery is for empty machines".into(),
            ));
        }
        let Some(target) = cloud_target(params) else {
            return Err(("invalid_request".into(), "workerUrl and accountJwt required".into()));
        };
        let account_hex = params["accountId"]
            .as_str()
            .ok_or(("invalid_request".to_string(), "accountId (hex) required".to_string()))?;
        let code = params["recoveryCode"]
            .as_str()
            .ok_or(("invalid_request".to_string(), "recoveryCode required".to_string()))?;
        let account_id = hex_to_16(account_hex)
            .ok_or(("invalid_request".to_string(), "accountId must be 32 hex chars".to_string()))?;

        // 1. Fetch + verify the chain (zero server trust).
        let wires = target
            .get_chain(&account_id, 0)
            .map_err(|e| ("cloud_unreachable".to_string(), format!("{e:?}")))?;
        let chain: Vec<engram_core::control::ControlRecord> = wires
            .iter()
            .map(|w| engram_core::control::record_from_bytes(w))
            .collect::<Option<_>>()
            .ok_or(("chain_invalid".to_string(), "undecodable control record".to_string()))?;
        let roster = engram_core::control::verify_chain(&chain)
            .map_err(|e| ("chain_invalid".to_string(), format!("{e:?}")))?;

        // 2. Fetch the wrapper the CHAIN names (never a caller-supplied
        // locator).
        let wrapper_wire = target
            .get_wrapper(&roster.wrapper_locator)
            .map_err(|e| ("cloud_unreachable".to_string(), format!("{e:?}")))?
            .ok_or((
                "wrapper_missing".to_string(),
                "the chain-named wrapper is not stored cloud-side".to_string(),
            ))?;

        // 3. The full §2.6 client ceremony.
        let mut new_seed = [0u8; 32];
        getrandom::getrandom(&mut new_seed).expect("OS CSPRNG");
        let mut new_pseudonym = [0u8; 16];
        getrandom::getrandom(&mut new_pseudonym).expect("OS CSPRNG");
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let rec = engram_core::account::recover_account(
            &chain,
            &wrapper_wire,
            code,
            account_id,
            new_seed,
            new_pseudonym,
            ts,
        )
        .map_err(|e| ("recovery_rejected".to_string(), format!("{e:?}")))?;

        // 4. Publish the reset record (bootstrap append, signed by the
        // recovery authority whose key just came out of the wrapper).
        let recovery_key =
            ed25519_dalek::SigningKey::from_bytes(&engram_core::account::parse_wrapper_payload(
                &engram_core::wrapper::open_wrapper(
                    code,
                    &account_id,
                    &roster.keyset_id,
                    &wrapper_wire,
                )
                .expect("opened moments ago")
                .1,
            )
            .expect("parsed moments ago")
            .recovery_seed);
        let reset_wire = engram_core::control::record_to_bytes(&rec.reset_record);
        target
            .control_append(account_id, &recovery_key, roster.head, reset_wire)
            .map_err(|e| ("cloud_reset_failed".to_string(), format!("{e:?}")))?;

        // 5. Persist the recovered keystore.
        let ks = keystore::Keystore {
            account_id,
            keyset_id: roster.keyset_id,
            device_pseudonym: new_pseudonym,
            device_seed: new_seed,
            bmks: rec.bmks.clone(),
            wrapper_locator: roster.wrapper_locator,
            control_head: rec.roster_after.head,
            control_seq: rec.roster_after.head_seq,
            genesis_wire: Vec::new(), // genesis already lives cloud-side
            wrapper_wire,             // retained for future re-upload
            roster_devices: rec
                .roster_after
                .devices
                .iter()
                .map(|(pk, ps)| (*pk, *ps))
                .collect(),
        };
        kf.store_recovered(&ks)
            .map_err(|e| ("keystore_failed".to_string(), format!("{e:?}")))?;

        Ok(json!({
            "account": account_hex,
            "devicePseudonym": hex16(&new_pseudonym),
            "recoveredEpochs": rec.bmks.iter().map(|(e, _)| *e).collect::<Vec<u32>>(),
            "controlSeq": rec.roster_after.head_seq,
            "detail": "recovered: keys restored from the wrapper, new device enrolled via RECOVERY_RESET; run restore.run with cloud params to pull data",
        }))
    }

    /// `backup.run` — the LOCAL half of a §7 publication, end to end:
    /// catalog descriptor → capture plan → walk/chunk/seal into
    /// staging → dedup split → signed §6 commit → journals + the
    /// generation ledger in the module store. The cloud half (reserve
    /// → upload → CAS) engages when the Worker deploys; the row stays
    /// published=0 until then and status reports exactly that.
    ///
    /// Params are explicit paths — the design's manifests-are-data
    /// rule (engram-design-v3.md §9) forbids path guessing:
    /// { "descriptorPath": "...", "sourceRoot": "..." }.
    fn backup_run(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        // Serialize captures (manual vs scheduler vs double-send).
        if self
            .capture_busy
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_err()
        {
            return Err(("busy".into(), "a capture is already running".into()));
        }
        let result = self.backup_run_inner(params);
        self.capture_busy.store(false, std::sync::atomic::Ordering::Release);
        result
    }

    fn backup_run_inner(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let Some(ks) = self.enrollment() else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        // Capture set: explicit {descriptorPath, sourceRoot} params
        // (single-module mode, tests and targeted runs), or — absent
        // both — FLEET DISCOVERY (SUBC ruling (a)): walk the daemon
        // data home's module dirs for engram-catalog.json files.
        let mut capture_set: Vec<(String, engram_core::catalog::CapturePlan, std::path::PathBuf)> =
            Vec::new();
        let mut fleet_status: Vec<serde_json::Value> = Vec::new();
        match (params["descriptorPath"].as_str(), params["sourceRoot"].as_str()) {
            (Some(descriptor_path), Some(source_root)) => {
                let descriptor = std::fs::read_to_string(descriptor_path)
                    .map_err(|e| ("capture_failed".to_string(), format!("reading descriptor: {e}")))?;
                let plan = engram_core::catalog::plan(&descriptor).map_err(|e| {
                    ("capture_failed".to_string(), format!("descriptor rejected: {e:?}"))
                })?;
                capture_set.push((
                    plan.module_id.clone(),
                    plan,
                    std::path::PathBuf::from(source_root),
                ));
            }
            (None, None) => {
                // The data home is the keystore dir's parent (the
                // layout is contract: <data_home>/cortexkit/<module>/).
                let data_home = kf
                    .data_dir()
                    .parent()
                    .map(|p| p.to_path_buf())
                    .ok_or(("no_storage".to_string(), "data dir has no parent".to_string()))?;
                for found in fleet::discover(&data_home) {
                    match found {
                        fleet::ModuleCatalog::Enrolled { module_id, data_dir, plan } => {
                            fleet_status.push(json!({"module": module_id, "status": "captured"}));
                            capture_set.push((module_id, plan, data_dir));
                        }
                        fleet::ModuleCatalog::NotEnrolled { module_id } => {
                            if module_id != "engram" {
                                fleet_status.push(
                                    json!({"module": module_id, "status": "not_enrolled"}),
                                );
                            }
                        }
                        fleet::ModuleCatalog::Invalid { module_id, error } => {
                            // Loud but non-blocking: one module's bad
                            // descriptor never stops the fleet backup.
                            fleet_status.push(json!({
                                "module": module_id, "status": "invalid", "error": error,
                            }));
                        }
                    }
                }
                if capture_set.is_empty() {
                    return Err((
                        "nothing_to_capture".to_string(),
                        format!("no enrolled module descriptors found: {fleet_status:?}"),
                    ));
                }
            }
            _ => {
                return Err((
                    "invalid_request".to_string(),
                    "pass BOTH descriptorPath and sourceRoot, or NEITHER (fleet discovery)"
                        .to_string(),
                ));
            }
        }

        // Staging under the keystore's data dir (module-owned space).
        let mut pub_id = [0u8; 16];
        getrandom::getrandom(&mut pub_id).expect("OS CSPRNG");
        let staging_dir = kf.data_dir().join("staging").join(hex16(&pub_id));
        // Seal under the MATCHED (epoch, BMK) pair — never bmk[0]-key
        // with bmk.last()-stamp (audit #10).
        let (write_epoch, write_bmk) = ks
            .write_key()
            .ok_or(("keystore_corrupt".to_string(), "no BMK".to_string()))?;
        let staging = engram_core::staging::Staging {
            bmk: &write_bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: write_epoch,
            dir: staging_dir.clone(),
        };
        let mut mint = || {
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).expect("OS CSPRNG");
            id
        };
        // Capture every module in the set into ONE journal (one
        // generation covers the fleet; entry_ids are already
        // module-prefixed by the descriptor convention). The combined
        // journal is re-written last, making it the resume authority.
        let mut journal = engram_core::staging::Journal {
            module_id: "fleet".to_string(),
            complete: true,
            ..Default::default()
        };
        for (module_id, plan, source_root) in &capture_set {
            let one = staging
                .capture_filetrees(plan, source_root, &mut mint)
                .map_err(|e| {
                    ("capture_failed".to_string(), format!("capture {module_id}: {e:?}"))
                })?;
            for (entry_id, items) in one.entries {
                journal.entries.insert(entry_id, items);
            }
            // Carry every module's skipped entries into the fleet
            // journal so the honesty report is complete across modules.
            for (entry_id, reason) in one.skipped {
                journal.skipped.insert(entry_id, reason);
            }
        }
        staging
            .write_journal(&journal, &mut mint)
            .map_err(|e| ("capture_failed".to_string(), format!("journal: {e:?}")))?;

        // Wire lens of every staged object (upload set input).
        let mut staged_wire: Vec<([u8; 16], u64)> = Vec::new();
        let mut staged_bytes = 0u64;
        for item in journal.entries.values().flatten() {
            for c in &item.chunks {
                let path = staging_dir.join(c.object_id.iter().map(|b| format!("{b:02x}")).collect::<String>());
                let len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                staged_wire.push((c.object_id, len));
                staged_bytes += len;
            }
        }

        // Dedup map from the store blob (fail-open to empty — §5.3:
        // a missing/corrupt cache costs duplicate uploads, never
        // correctness).
        let dedup = store
            .get_dedup_map()
            .ok()
            .flatten()
            .and_then(|(object_id, blob)| {
                let ctx = engram_core::envelope::ObjectContext {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    object_id,
                    object_type: engram_core::envelope::ObjectType::DedupMap,
                    key_epoch: 0, // map rides epoch-0 (BMK-stable, like the gear)
                    encoding: engram_core::envelope::Encoding::Zstd,
                };
                // Dedup map rides epoch-0 (BMK-stable) — open under
                // epoch-0's BMK explicitly, never the write epoch's.
                let body =
                    engram_core::envelope::open(&ks.bmk_for_epoch(0)?, &ctx, &blob).ok()?;
                serde_json::from_slice::<engram_core::dedup::DedupMap>(&body).ok()
            })
            .unwrap_or_default();

        // §6 commit: parents = latest local generation (single-parent
        // chain until cloud sync introduces observed sibling heads).
        let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let latest = store
            .latest_generation()
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;
        let (device_seq, parents) = match &latest {
            Some((seq, hash, _)) => (
                seq + 1,
                vec![engram_core::commit::CommitRef {
                    object_id: [0; 16], // local ledger carries hashes; object ids join with cloud sync
                    commit_hash: *hash,
                    key_epoch: 0,
                    encoding_id: 1,
                }],
            ),
            None => (1, vec![]),
        };
        let header = engram_core::commit::CommitHeader {
            fmt_features: 0,
            writer_device_id: ks.device_pseudonym,
            writer_device_seq: device_seq,
            control_head: ks.control_head,
            parents,
            key_epoch: staging.key_epoch,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: true, // every local-only generation is self-contained
            checkpoint_anchors: vec![],
            header_archives: vec![],
        };
        let mut manifest_object_id = [0u8; 16];
        getrandom::getrandom(&mut manifest_object_id).expect("OS CSPRNG");
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let expected_head = latest
            .as_ref()
            .map(|(_, hash, _)| engram_core::commit::CommitRef {
                object_id: [0; 16],
                commit_hash: *hash,
                key_epoch: 0,
                encoding_id: 1,
            })
            .unwrap_or(engram_core::commit::CommitRef {
                object_id: [0; 16],
                commit_hash: [0; 32],
                key_epoch: 0,
                encoding_id: 1,
            });
        let (commit, split, _intent) = engram_core::publish::build_publication(
            &journal,
            &dedup,
            &staged_wire,
            manifest_object_id,
            header,
            &device_key,
            staging.key_epoch,
            ts,
            expected_head,
        );

        let entry_count = split.entries.len() as u64;
        let commit_hash = commit.commit_hash();

        // Seal the manifest into staging alongside the chunks — it IS
        // one of the publication's upload objects, and the restore
        // path reads it back from here until cloud GETs exist.
        let manifest_plaintext = commit.to_manifest_plaintext(&split.entries);
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: staging.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        // Manifest rides the write epoch (matches manifest_ctx.key_epoch
        // = staging.key_epoch = write_epoch).
        let manifest_wire =
            engram_core::envelope::seal(&write_bmk, &manifest_ctx, &nonce, &manifest_plaintext)
                .map_err(|e| ("capture_failed".to_string(), format!("sealing manifest: {e:?}")))?;
        let manifest_name: String =
            manifest_object_id.iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(staging_dir.join(&manifest_name), &manifest_wire)
            .map_err(|e| ("capture_failed".to_string(), format!("staging manifest: {e}")))?;

        let seq = store
            .record_generation(pub_id, commit_hash, manifest_object_id, entry_count, staged_bytes)
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;

        // Warm the dedup map with this generation's entries and seal it
        // back (best-effort: a failed save costs future duplicate
        // uploads, never this publication).
        let mut dedup = dedup;
        dedup.warm_from_entries(&split.entries);
        let map_body = serde_json::to_vec(&dedup).expect("map serializes");
        let mut map_object_id = [0u8; 16];
        getrandom::getrandom(&mut map_object_id).expect("OS CSPRNG");
        let map_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: map_object_id,
            object_type: engram_core::envelope::ObjectType::DedupMap,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let mut map_nonce = [0u8; 24];
        getrandom::getrandom(&mut map_nonce).expect("OS CSPRNG");
        // The map is sealed under epoch-0 (map_ctx.key_epoch = 0) —
        // open and seal must agree, so use epoch-0's BMK on both sides.
        if let Some(map_bmk) = ks.bmk_for_epoch(0) {
            if let Ok(map_wire) =
                engram_core::envelope::seal(&map_bmk, &map_ctx, &map_nonce, &map_body)
            {
                let _ = store.put_dedup_map(map_object_id, &map_wire);
            }
        }

        // Upload set = staged chunks that missed the map + the sealed
        // manifest; pins = map hits (the cloud half consumes both).
        let total_chunks = staged_wire.len() as u64;
        let upload_objects = split.upload_ids.len() as u64 + 1; // + manifest
        let pinned_objects = split.pin_ids.len() as u64;

        // CLOUD HALF (§7 RESERVED→PUBLISHED) when a target is configured:
        // reserve → upload → commit rows → head CAS (finalizes). Absent
        // config the generation stays published=0, reported honestly.
        let mut published = false;
        let mut cloud_detail = json!(null);
        if let Some(target) = cloud_target(params) {
            let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            // Chain sync FIRST (§2): verify the served chain, prove
            // descent from our persisted root, advance it. A rollback
            // refuses every cloud op below.
            let synced_head = sync_chain(&target, &ks, kf)?;
            let ks_fresh = self.enrollment().ok_or(("keystore_corrupt".to_string(), "keystore vanished mid-run".to_string()))?;
            let ks = &ks_fresh;
            let _ = synced_head;
            // First cloud contact uploads the recovery WRAPPER (the
            // total-loss promise depends on the cloud copy; write-once
            // idempotent) and publishes GENESIS (idempotent: an
            // account that already has it answers 409/precondition,
            // which we treat as already-done only when the state read
            // confirms the chain exists).
            if !ks.wrapper_wire.is_empty() {
                if let Err(e) = target.put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire) {
                    return Err(("cloud_wrapper_failed".to_string(), format!("{e:?}")));
                }
            }
            if !ks.genesis_wire.is_empty() {
                match cloud::publish_genesis_blocking(
                    &target,
                    ks.account_id,
                    ks.device_seed,
                    ks.genesis_wire.clone(),
                ) {
                    Ok(_) => {}
                    Err(cloud::CloudError::Rejected(409, _)) => {
                        // Chain already exists (genesis raced an earlier
                        // successful publish) — proceed; signed ops will
                        // verify against the real head.
                    }
                    Err(e) => {
                        return Err((
                            "cloud_genesis_failed".to_string(),
                            format!("{e:?}"),
                        ));
                    }
                }
            }
            // Uploads: every upload-set chunk + the manifest object.
            let mut uploads: Vec<([u8; 16], Vec<u8>)> = Vec::new();
            for (oid, _) in staged_wire.iter().filter(|(oid, _)| split.upload_ids.contains(oid)) {
                let path = staging_dir.join(hex16(oid));
                let wire = std::fs::read(&path)
                    .map_err(|e| ("staging_read_failed".to_string(), format!("{e}")))?;
                uploads.push((*oid, wire));
            }
            let manifest_wire = std::fs::read(staging_dir.join(hex16(&manifest_object_id)))
                .map_err(|e| ("staging_read_failed".to_string(), format!("{e}")))?;
            uploads.push((manifest_object_id, manifest_wire));

            // Only a PUBLISHED predecessor exists as the cloud cell
            // value; a local-only chain publishes from empty. The cell
            // stores the FULL CommitRef, so the expected value must
            // carry the real manifest object id from the ledger row.
            let expected_head = match &latest {
                Some((seq_prev, _, true)) => store
                    .generation(Some(*seq_prev))
                    .ok()
                    .flatten()
                    .map(|g| cloud::WireRefOwned {
                        object_id: g.manifest_object_id,
                        commit_hash: g.commit_hash,
                        key_epoch: 0,
                        encoding_id: 1,
                    }),
                _ => None,
            };
            // Complete intent bound over the REAL wire set + the SAME
            // expected_head the CAS below checks (V18): the digest and
            // the CAS name one head, so a retry with any different
            // component is refused server-side.
            let intent = complete_intent(
                &uploads,
                &split.pin_ids,
                manifest_object_id,
                commit_hash,
                staging.key_epoch,
                &expected_head,
            )
            .digest();
            let journal_cursor = store
                .journal_cursor()
                .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;
            let result = cloud::publish_blocking(
                &target,
                cloud::PublishArgs {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    bmk: write_bmk,
                    key_epoch: staging.key_epoch,
                    journal_cursor,
                    commit_hash,
                    control_head: ks.control_head,
                    device_seed: ks.device_seed,
                    device_pseudonym: ks.device_pseudonym,
                    pub_id,
                    attempt: 0,
                    intent_digest: intent,
                    uploads,
                    pins: split.pin_ids.clone(),
                    expected_head,
                    new_head: cloud::WireRefOwned {
                        object_id: manifest_object_id,
                        commit_hash,
                        key_epoch: staging.key_epoch,
                        encoding_id: 1,
                    },
                },
            );
            match result {
                Ok((resp, advanced_cursor)) => {
                    store
                        .mark_generation_published(seq)
                        .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;
                    // The journal cursor advances only after the records
                    // are uploaded + indexed (crash-safe: a stale cursor
                    // re-registers idempotently, never gaps).
                    store
                        .advance_journal_cursor(advanced_cursor.0, advanced_cursor.1)
                        .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;
                    published = true;
                    cloud_detail = resp;
                    // Staged-dir retention: once THIS publication is
                    // cloud-acked, older published generations' staging
                    // is redundant (restore falls back to cloud GETs).
                    // The newest published staging stays as a warm
                    // cache. Best-effort: a failed delete costs disk,
                    // never correctness.
                    if let Ok(old) = store.published_pub_ids_before(seq) {
                        for pub_id in old {
                            let dir =
                                kf.data_dir().join("staging").join(hex16(&pub_id));
                            let _ = std::fs::remove_dir_all(dir);
                        }
                    }
                }
                Err(cloud::CloudError::Equivocation(detail)) => {
                    // §2 rollback/equivocation evidence: our device head
                    // moved to a value only server misbehavior could
                    // produce. This is NOT a retry — it is a trust
                    // signal. Stop loudly with a distinct code; staged
                    // data + the local generation stay untouched.
                    return Err((
                        "cloud_equivocation_detected".to_string(),
                        format!("device head anomaly (possible rollback/equivocation): {detail}"),
                    ));
                }
                Err(e) => {
                    // Stop-loudly discipline (design §12.2): a failed
                    // cloud publish never silently drops data — staged
                    // objects + the local generation stay; the caller
                    // sees exactly why and retries by re-running.
                    // CasNotLanded lands here: not durable, not
                    // published, retryable by re-running.
                    return Err(("cloud_publish_failed".to_string(), format!("{e:?}")));
                }
            }
            let _ = device_key; // signing happens inside publish_blocking
        }

        // Surface every skipped entry (owner-export / log-stream not
        // wired here) — a backup that silently omits declared data is
        // dishonest; the caller sees exactly what was NOT captured.
        let skipped: Vec<serde_json::Value> = journal
            .skipped
            .iter()
            .map(|(entry_id, reason)| json!({ "entry": entry_id, "reason": reason }))
            .collect();

        Ok(json!({
            "generation": seq,
            "commitHash": commit_hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "entries": entry_count,
            "stagedBytes": staged_bytes,
            "totalChunks": total_chunks,
            "uploadObjects": upload_objects,
            "pinnedObjects": pinned_objects,
            "published": published,
            "cloud": cloud_detail,
            "fleet": fleet_status,
            "skipped": skipped,
            "detail": if published {
                "captured, committed, and published to the cloud plane"
            } else {
                "captured + committed locally; supply workerUrl/accountJwt params to publish"
            },
        }))
    }

    /// `restore.run` — the §9 canonical recipe over a local generation:
    /// decode + verify the sealed manifest from staging → prepare
    /// (digest-verified temp tree) → install with undo → offline
    /// validate → commit; every state durable in the store journal.
    /// Params: { "generation": u64 (optional, default latest),
    /// "targetRoot": "...", "entry": "..." (optional filter) }.
    fn restore_run(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let Some(ks) = self.enrollment() else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let target_root = params["targetRoot"]
            .as_str()
            .ok_or(("invalid_request".to_string(), "targetRoot required".to_string()))?;
        let seq = params["generation"].as_u64();
        let cloud = cloud_target(params);

        // Generation source: the local ledger, else the CLOUD HEAD
        // CELL — recovered machines have no ledger, which is exactly
        // why head cells carry full CommitRefs (design §6.2): cold
        // traversal starts from the cell alone.
        let local = store
            .generation(seq)
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;
        let (manifest_object_id, expected_commit_hash, pub_hex) = match &local {
            Some(g) => (
                g.manifest_object_id,
                g.commit_hash,
                g.pub_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            ),
            None => {
                let Some(c) = cloud.as_ref() else {
                    return Err(("not_found".to_string(), "no such generation".to_string()));
                };
                if seq.is_some() {
                    // Point-in-time by seq needs the local ledger; the
                    // cloud head is only ever the LATEST generation.
                    return Err((
                        "not_found".to_string(),
                        "no local ledger for that generation; omit 'generation' to restore the cloud head".to_string(),
                    ));
                }
                let state = c
                    .get_state(&ks.account_id)
                    .map_err(|e| ("cloud_unreachable".to_string(), format!("{e:?}")))?;
                let heads = state["heads"].as_object().cloned().unwrap_or_default();
                let (oid, hash) = match params["device"].as_str() {
                    Some(p) => head_cell(&heads, p).ok_or((
                        "not_found".to_string(),
                        format!("no head cell for device {p}"),
                    ))?,
                    None if heads.len() == 1 => {
                        let (p, _) = heads.iter().next().unwrap();
                        head_cell(&heads, p).ok_or((
                            "cloud_unreachable".to_string(),
                            "malformed head cell".to_string(),
                        ))?
                    }
                    None => {
                        let devices: Vec<&str> = heads.keys().map(String::as_str).collect();
                        return Err((
                            "ambiguous".to_string(),
                            format!(
                                "multiple device heads exist; pass 'device' as one of: {}",
                                devices.join(", ")
                            ),
                        ));
                    }
                };
                (oid, hash, "cloud-head".to_string())
            }
        };
        let staging_dir = kf.data_dir().join("staging").join(&pub_hex);
        if !staging_dir.exists() && cloud.is_none() {
            return Err((
                "objects_unavailable".to_string(),
                "generation's staged objects are gone locally; pass workerUrl/accountJwt to restore from the cloud".to_string(),
            ));
        }

        // Matched (epoch, BMK) pair for opening (audit #10).
        let (key_epoch, bmk0) = ks
            .write_key()
            .ok_or(("keystore_corrupt".to_string(), "no BMK".to_string()))?;

        // A cloud restore pins the manifest before its first GET. Once
        // decrypted locally, the pin is extended to the exact payload
        // closure before any chunk or slab can be fetched.
        let mut restore_pin = cloud
            .as_ref()
            .map(|target| {
                cloud::CloudRestorePin::acquire_manifest(
                    target.clone(),
                    ks.account_id,
                    ks.device_seed,
                    ks.control_head,
                    manifest_object_id,
                )
            })
            .transpose()
            .map_err(|error| ("restore_pin_failed".to_string(), format!("{error:?}")))?;

        // Read + open + verify the manifest (decode is parse-only; the
        // verification here is the authority: signature against the
        // device key, body against entries_hash). Local staging first,
        // cloud GET fallback — same policy as chunks.
        let manifest_name: String =
            manifest_object_id.iter().map(|b| format!("{b:02x}")).collect();
        let manifest_wire = match std::fs::read(staging_dir.join(&manifest_name)) {
            Ok(w) => w,
            Err(_) => cloud
                .as_ref()
                .and_then(|c| c.get_object(&manifest_object_id).ok().flatten())
                .ok_or((
                    "objects_unavailable".to_string(),
                    "manifest neither staged locally nor retrievable from the cloud".to_string(),
                ))?,
        };
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let manifest_plaintext = engram_core::envelope::open(&bmk0, &manifest_ctx, &manifest_wire)
            .map_err(|_| ("object_corrupt".to_string(), "manifest failed to open".to_string()))?;
        let (commit, entries) =
            engram_core::commit::decode_manifest_plaintext(&manifest_plaintext)
                .ok_or(("object_corrupt".to_string(), "manifest failed to decode".to_string()))?;
        // Signature verifies against ANY roster device (a recovered
        // machine restores generations signed by the LOST device — the
        // keystore's roster snapshot carries every member's pubkey).
        let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut roster_keys: Vec<[u8; 32]> = vec![own_key.verifying_key().to_bytes()];
        roster_keys.extend(ks.roster_devices.iter().map(|(pk, _)| *pk));
        let verified = roster_keys.iter().any(|pk| {
            ed25519_dalek::VerifyingKey::from_bytes(pk)
                .map(|vk| commit.verify(&vk))
                .unwrap_or(false)
        });
        if !verified {
            return Err(("object_corrupt".to_string(), "manifest signature matches no roster device".to_string()));
        }
        if !commit.body_matches(&entries) {
            return Err(("object_corrupt".to_string(), "manifest body mismatch".to_string()));
        }
        if commit.commit_hash() != expected_commit_hash {
            return Err(("object_corrupt".to_string(), "manifest is not the expected generation".to_string()));
        }
        if let Some(pin) = restore_pin.as_mut() {
            let closure = std::iter::once(manifest_object_id)
                .chain(entries.iter().flat_map(|entry| {
                    entry.items.iter().flat_map(|item| {
                        item.data.iter().map(|data| match data {
                            engram_core::commit::DataRef::Whole { obj } => obj.object_id,
                            engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
                        })
                    })
                }))
                .collect::<std::collections::BTreeSet<_>>();
            pin.extend_to_closure(&closure)
                .map_err(|error| ("restore_pin_failed".to_string(), format!("{error:?}")))?;
        }

        // Optional single-entry filter.
        let entries: Vec<engram_core::commit::Entry> = match params["entry"].as_str() {
            Some(filter) => entries.into_iter().filter(|e| e.entry_id == filter).collect(),
            None => entries,
        };
        if entries.is_empty() {
            return Err(("not_found".to_string(), "no entries match".to_string()));
        }

        let mut restore_id = [0u8; 16];
        getrandom::getrandom(&mut restore_id).expect("OS CSPRNG");
        let source = StagingSource {
            staging_dir,
            staging_root: kf.data_dir().join("staging"),
            cloud: cloud.clone(),
            restore_pin,
            bmk: bmk0,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch,
        };
        let mut targets = std::collections::BTreeMap::new();
        for entry in &entries {
            targets.insert(
                entry.entry_id.clone(),
                std::path::Path::new(target_root).join(entry.entry_id.replace('/', "_")),
            );
        }
        // SAFETY GUARDS (all default-on):
        // - dryRun: prepare + per-file plan, ZERO writes to any target.
        // - overwrite: false → any Replace in the plan refuses the run
        //   with the conflict list (explicit overwrite:true unlocks).
        // - keepBackup: true → pre-restore state retained under
        //   restore-backups/<restore-id>/ even after success.
        let dry_run = params["dryRun"].as_bool().unwrap_or(false);
        let overwrite = params["overwrite"].as_bool().unwrap_or(false);
        let keep_backup = params["keepBackup"].as_bool().unwrap_or(true);
        let restore_hex: String = restore_id.iter().map(|b| format!("{b:02x}")).collect();
        let backup_dir = kf.data_dir().join("restore-backups").join(&restore_hex);

        let run = engram_core::restore::RestoreRun {
            targets,
            work_dir: kf.data_dir().join("restore").join(&restore_hex),
            source: &source,
            retain_backup_dir: keep_backup.then(|| backup_dir.clone()),
        };
        let mut journal = StoreJournal { store, restore_id };

        let report = run
            .prepare(&entries, &mut journal)
            .map_err(|e| ("restore_failed".to_string(), format!("prepare: {e:?}")))?;

        // The plan is always computed — it is the dry-run output AND
        // the overwrite gate's evidence.
        let mut plan = Vec::new();
        for entry in &entries {
            plan.extend(
                run.plan_entry(&entry.entry_id)
                    .map_err(|e| ("restore_failed".to_string(), format!("plan: {e:?}")))?,
            );
        }
        let plan_json: Vec<serde_json::Value> = plan
            .iter()
            .map(|c| {
                json!({
                    "entry": c.entry_id,
                    "path": c.path,
                    "action": match c.action {
                        engram_core::restore::PlannedAction::Add => "add",
                        engram_core::restore::PlannedAction::Replace => "replace",
                        engram_core::restore::PlannedAction::Unchanged => "unchanged",
                    },
                    "bytes": c.bytes,
                })
            })
            .collect();

        let generation_label = local.as_ref().map(|g| g.device_seq).unwrap_or(0);
        if dry_run {
            return Ok(json!({
                "generation": generation_label,
                "dryRun": true,
                "plan": plan_json,
                "report": report,
                "detail": "dry run: nothing was written outside engram's work dir",
            }));
        }

        let conflicts: Vec<&engram_core::restore::PlannedChange> = plan
            .iter()
            .filter(|c| c.action == engram_core::restore::PlannedAction::Replace)
            .collect();
        if !overwrite && !conflicts.is_empty() {
            let list: Vec<String> =
                conflicts.iter().map(|c| format!("{}:{}", c.entry_id, c.path)).collect();
            return Err((
                "would_overwrite".to_string(),
                format!(
                    "{} existing file(s) differ and would be replaced (pass overwrite:true after reviewing a dryRun): {}",
                    list.len(),
                    list.join(", ")
                ),
            ));
        }

        let mut installed = Vec::new();
        for entry in &entries {
            run.install_entry(&entry.entry_id, &mut journal, &|_| Ok(()))
                .map_err(|e| ("restore_failed".to_string(), format!("install {}: {e:?}", entry.entry_id)))?;
            installed.push(entry.entry_id.clone());
        }

        Ok(json!({
            "generation": generation_label,
            "restored": installed,
            "plan": plan_json,
            "report": report,
            "preRestoreBackup": keep_backup.then(|| backup_dir.to_string_lossy().into_owned()),
            "detail": "restored; §9 journal in the module store",
        }))
    }

    fn gc_unquarantine(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let Some(keystore) = self.enrollment() else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let target = cloud_target(params).ok_or((
            "cloud_unconfigured".to_string(),
            "workerUrl and accountJwt are required".to_string(),
        ))?;
        let ids = params["objectIds"].as_array().ok_or((
            "invalid_request".to_string(),
            "objectIds must be an array".to_string(),
        ))?;
        let object_ids = ids
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .and_then(hex_to_16)
                    .ok_or(("invalid_request".to_string(), "object id must be 32 hex chars".to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        target
            .gc_unquarantine(
                keystore.account_id,
                keystore.device_seed,
                keystore.control_head,
                &object_ids,
            )
            .map_err(|error| ("gc_rescue_failed".to_string(), format!("{error:?}")))?;
        Ok(json!({"rescued": object_ids.len()}))
    }
}

async fn run(config: ModuleConfig) -> Result<(), ModuleError> {
    let stream = connect_to_subc(&config.connection_file_path).await?;
    let (mut read_half, write_half) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
    let writer = tokio::spawn(drain_writer(write_half, rx));

    let loop_result = module_loop(&mut read_half, tx.clone(), &config).await;
    drop(tx);

    let writer_result = writer.await.map_err(|e| ModuleError::Message(e.to_string()));
    match (loop_result, writer_result) {
        (Err(loop_err), _) => Err(loop_err),
        (Ok(()), Ok(Ok(()))) => Ok(()),
        (Ok(()), Ok(Err(writer_err))) => Err(ModuleError::Message(writer_err.to_string())),
        (Ok(()), Err(join_err)) => Err(join_err),
    }
}

async fn connect_to_subc(connection_file_path: &PathBuf) -> Result<TcpStream, ModuleError> {
    let conn = connection_file::read(connection_file_path)
        .map_err(|e| ModuleError::Message(format!("reading connection file: {e}")))?;
    let endpoint = conn
        .endpoints
        .first()
        .ok_or_else(|| ModuleError::Message("connection file has no endpoints".into()))?;
    let addr = format!("{}:{}", endpoint.host, endpoint.port);
    let mut stream = TcpStream::connect(&addr)
        .await
        .map_err(|e| ModuleError::Message(format!("connect {addr}: {e}")))?;
    authenticate_client(&mut stream, &conn, std::time::Duration::from_secs(2))
        .await
        .map_err(|e| ModuleError::Message(format!("authenticate: {e}")))?;
    Ok(stream)
}

async fn module_loop<R>(
    read_half: &mut R,
    writer: mpsc::Sender<Frame>,
    config: &ModuleConfig,
) -> Result<(), ModuleError>
where
    R: AsyncRead + Unpin,
{
    send_hello(&writer, config).await?;
    let ack = expect_hello_ack(read_half).await?;

    // Open the module store from the daemon-resolved descriptor
    // (managed storage). A missing descriptor is served honestly as
    // storeReady=false; a FAILING open is a startup error — a module
    // that cannot hold its journals must not pretend otherwise.
    let (store, keystore) = match ack.storage {
        Some(raw) => {
            let descriptor: cortexkit_store_types::StorageDescriptor =
                serde_json::from_value(raw).map_err(ModuleError::Json)?;
            let store = engram_store::EngramStore::open(&descriptor)
                .map_err(|e| ModuleError::Message(format!("open store: {e}")))?;
            // The keystore lives NEXT TO the module store (engram's own
            // data dir) — outside every catalog root by construction.
            let keystore = match &descriptor.backend {
                cortexkit_store_types::StorageBackend::Sqlite { path } => {
                    std::path::Path::new(path)
                        .parent()
                        .map(keystore::KeystoreFile::new)
                }
                // Non-file backends have no adjacent dir; the keystore
                // gains a vault custodian before any such backend ships.
                _ => None,
            };
            (Some(store), keystore)
        }
        None => (None, None),
    };
    let state = Arc::new(EngramState { store, keystore, capture_busy: Default::default() });

    // Boot-time plaintext hygiene sweep (§7): stranded WholeDb
    // snapshots and definite-incomplete staging dirs from a crashed
    // capture are removed BEFORE any new work — not lazily at the next
    // capture, which might never run.
    if let (Some(kf), Some(ks)) = (state.keystore.as_ref(), state.enrollment()) {
        if let Some((key_epoch, bmk0)) = ks.write_key() {
            let removed = engram_core::staging::Staging::sweep_staging_root(
                &kf.data_dir().join("staging"),
                &bmk0,
                ks.account_id,
                ks.keyset_id,
                key_epoch,
            );
            for path in &removed {
                eprintln!("engram: boot sweep removed {}", path.display());
            }
        }
    }

    // §14 scheduler: a background cadence loop sampling OS signals and
    // driving fleet captures. It lives exactly as long as the module
    // loop (its JoinHandle aborts on exit) and shares the state's
    // capture_busy serialization with manual runs.
    let scheduler = tokio::spawn(scheduler_loop(Arc::clone(&state)));

    let result = async {
        loop {
            let Some(frame) = read_frame(read_half)
                .await
                .map_err(|e| ModuleError::Message(e.to_string()))?
            else {
                return Ok(()); // clean EOF: subc closed the connection.
            };
            if !handle_frame(frame, &writer, &state).await? {
                return Ok(());
            }
        }
    }
    .await;
    scheduler.abort();
    result
}

/// The §14 cadence loop: sample → decide → run → sleep. Decisions are
/// engram-core's pure scheduler; this loop only feeds it real inputs
/// (clock, power, network, ledger timestamps) and executes RunFull as
/// a fleet backup.run (RunIncrements is a no-op until log-stream
/// capture ships — there is no increment-only mechanism yet, so
/// battery time simply stays idle within the hard bound, which the
/// bound then overrides at 24h exactly as §14 specifies).
async fn scheduler_loop(state: Arc<EngramState>) {
    const SAMPLE_EVERY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
    loop {
        tokio::time::sleep(SAMPLE_EVERY).await;
        // Enrolled + store present, else nothing to schedule.
        if state.enrollment().is_none() || state.store.is_none() {
            continue;
        }
        let last_full_unix = state
            .store
            .as_ref()
            .and_then(|s| s.latest_capture_unix().ok())
            .unwrap_or(0);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let optin = config::default_path()
            .and_then(|p| config::load(&p).ok().flatten())
            .map(|c| c.metered_upload_optin)
            .unwrap_or(false);
        let (on_ac, metered, optin) = signals::to_scheduler_flags(
            signals::sample_power(),
            signals::sample_network(),
            optin,
        );
        let inputs = engram_core::scheduler::SchedulerInputs {
            now_ms: now_unix * 1000,
            on_ac,
            network_metered: metered,
            metered_upload_optin: optin,
            last_full_capture_ms: last_full_unix * 1000,
            last_any_capture_ms: last_full_unix * 1000,
            event_trigger_pending: false,
        };
        match engram_core::scheduler::decide(&inputs) {
            engram_core::scheduler::Decision::RunFull => {
                let upload = matches!(
                    engram_core::scheduler::upload_gate(&inputs),
                    engram_core::scheduler::UploadGate::Upload
                );
                let state = Arc::clone(&state);
                // Blocking pool — same as the wire-driven path.
                let outcome = tokio::task::spawn_blocking(move || {
                    // Fleet discovery params; the metered gate drops the
                    // cloud half by clearing the config-derived target
                    // (staging still runs — §14's stage-only rule).
                    let params = if upload {
                        serde_json::json!({})
                    } else {
                        serde_json::json!({"stageOnly": true})
                    };
                    state.backup_run(&params)
                })
                .await;
                match outcome {
                    Ok(Ok(r)) => {
                        eprintln!(
                            "engram scheduler: capture ok (generation {}, published {})",
                            r["generation"], r["published"]
                        );
                    }
                    Ok(Err((code, msg))) if code == "busy" => {
                        let _ = msg; // manual run in flight — next tick retries
                    }
                    Ok(Err((code, msg))) => {
                        eprintln!("engram scheduler: capture failed [{code}]: {msg}");
                    }
                    Err(join) => eprintln!("engram scheduler: capture panicked: {join}"),
                }
            }
            engram_core::scheduler::Decision::RunIncrements
            | engram_core::scheduler::Decision::Idle => {}
        }
    }
}

async fn drain_writer<W>(write_half: W, mut rx: mpsc::Receiver<Frame>) -> Result<(), ModuleError>
where
    W: AsyncWrite + Unpin,
{
    let mut writer = BufWriter::new(write_half);
    while let Some(frame) = rx.recv().await {
        write_frame(&mut writer, &frame)
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?;
        while let Ok(frame) = rx.try_recv() {
            write_frame(&mut writer, &frame)
                .await
                .map_err(|e| ModuleError::Message(e.to_string()))?;
        }
        writer.flush().await.map_err(|e| ModuleError::Message(e.to_string()))?;
    }
    writer.flush().await.map_err(|e| ModuleError::Message(e.to_string()))?;
    Ok(())
}

async fn send_hello(writer: &mpsc::Sender<Frame>, config: &ModuleConfig) -> Result<(), ModuleError> {
    let body = serde_json::to_vec(&ModuleHelloBody {
        manifest: manifest(&config.module_id),
        protocol_ver: PROTOCOL_VERSION,
        control_ops: Some(vec![MODULE_CONTROL_OP_HEALTH_CHECK.to_string()]),
        launch_nonce: std::env::var(subc_protocol::SUBC_LAUNCH_NONCE_ENV)
            .ok()
            .filter(|value| !value.is_empty()),
    })
    .map_err(ModuleError::Json)?;
    let frame = Frame::build(FrameType::Hello, control_flags(), 0, 0, HELLO_CORR, body)
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

async fn expect_hello_ack<R>(reader: &mut R) -> Result<ModuleHelloAckBody, ModuleError>
where
    R: AsyncRead + Unpin,
{
    let frame = read_frame(reader)
        .await
        .map_err(|e| ModuleError::Message(e.to_string()))?
        .ok_or_else(|| ModuleError::Message("connection closed before HELLO_ACK".into()))?;
    match frame.header.ty {
        FrameType::HelloAck => serde_json::from_slice(&frame.body).map_err(ModuleError::Json),
        FrameType::Error => {
            let body =
                serde_json::from_slice::<ErrorBody>(&frame.body).map_err(ModuleError::Json)?;
            Err(ModuleError::Message(format!(
                "subc rejected HELLO: {} — {}",
                body.code, body.message
            )))
        }
        ty => Err(ModuleError::Message(format!("unexpected frame {ty:?} awaiting HELLO_ACK"))),
    }
}

/// Returns `Ok(false)` to stop the loop (graceful goodbye / EOF).
async fn handle_frame(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
) -> Result<bool, ModuleError> {
    match frame.header.ty {
        FrameType::Ping if frame.header.channel == 0 => {
            let pong = Frame::build_with_version(
                frame.header.ver,
                FrameType::Pong,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                Vec::new(),
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?;
            send(writer, pong).await?;
            Ok(true)
        }
        FrameType::Goodbye if frame.header.channel == 0 => Ok(false),
        FrameType::Goodbye => Ok(true), // route goodbye: no per-route state to tear down.
        FrameType::Request if frame.header.channel == 0 => {
            handle_control_request(frame, writer).await?;
            Ok(true)
        }
        FrameType::Request => {
            handle_management_request(frame, writer, state).await?;
            Ok(true)
        }
        _ => Ok(true),
    }
}

async fn handle_control_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
) -> Result<(), ModuleError> {
    let request =
        serde_json::from_slice::<ModuleControlRequest>(&frame.body).map_err(ModuleError::Json)?;
    let response_body = match request {
        ModuleControlRequest::RouteBind { .. } => {
            // Project-scoped binds arrive with capture wiring; the spike
            // surface serves the same honest status to every bind.
            ModuleControlResponse::RouteBindAck {}
        }
        ModuleControlRequest::HealthCheck {} => ModuleControlResponse::HealthCheck {
            // Spike resting state: the wire loop is alive (this handler
            // answered) and no capture/publication machinery runs yet, so
            // there is nothing that can be degraded/failing. Domain health
            // (staging disk, cloud reachability, lease states) joins as
            // those subsystems land.
            status: HealthStatus::Ok,
            detail: Some("spike surface: wire loop serving; capture/cloud not yet wired".into()),
            metrics: Some(json!({
                "enrolled": false,
                "capturesRunning": 0,
            })),
        },
    };
    let body = serde_json::to_vec(&response_body).map_err(ModuleError::Json)?;
    let response = Frame::build_with_version(
        frame.header.ver,
        FrameType::Response,
        control_flags(),
        0,
        0,
        frame.header.corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, response).await
}

/// A management request body: `{ "method": "...", "params": {...} }`.
#[derive(Debug, Deserialize)]
struct ManagementRequest {
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

async fn handle_management_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
) -> Result<(), ModuleError> {
    let channel = frame.header.channel;
    let corr = frame.header.corr;
    // The route's binding epoch must echo on every reply, or the daemon
    // drops the frame as belonging to a stale binding of the slot.
    let epoch = frame.header.epoch;
    let ver = frame.header.ver;

    let request: ManagementRequest = match serde_json::from_slice(&frame.body) {
        Ok(r) => r,
        Err(e) => {
            return send_route_error(
                writer,
                ver,
                channel,
                epoch,
                corr,
                "invalid_request",
                &format!("management request body not decodable: {e}"),
            )
            .await;
        }
    };

    match request.method.as_str() {
        BACKUP_STATUS_OP => {
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                tokio::task::spawn_blocking(move || state.status(&params))
                    .await
                    .map_err(|error| ModuleError::Message(error.to_string()))?
            };
            let body =
                serde_json::to_vec(&json!({ "result": result })).map_err(ModuleError::Json)?;
            let response = Frame::build_with_version(
                ver,
                FrameType::Response,
                Flags::new(false, Priority::Interactive, false),
                channel,
                epoch,
                corr,
                body,
            )
            .map_err(|e| ModuleError::Message(e.to_string()))?;
            send(writer, response).await
        }
        ENROLL_OP | RECOVER_OP => {
            // Both ceremonies run floor-cost Argon2id (seconds); keep
            // the frame loop responsive via the blocking pool.
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                let is_recover = request.method == RECOVER_OP;
                tokio::task::spawn_blocking(move || {
                    if is_recover {
                        state.recover(&params)
                    } else {
                        state.enroll()
                    }
                })
                .await
                .map_err(|e| ModuleError::Message(e.to_string()))?
            };
            match result {
                Ok(result) => {
                    let body = serde_json::to_vec(&json!({ "result": result }))
                        .map_err(ModuleError::Json)?;
                    let response = Frame::build_with_version(
                        ver,
                        FrameType::Response,
                        Flags::new(false, Priority::Interactive, false),
                        channel,
                        epoch,
                        corr,
                        body,
                    )
                    .map_err(|e| ModuleError::Message(e.to_string()))?;
                    send(writer, response).await
                }
                Err((code, message)) => {
                    send_route_error(writer, ver, channel, epoch, corr, &code, &message).await
                }
            }
        }
        VERIFY_OP => {
            // Full-coverage verify fetches + decrypts every object —
            // blocking pool, same as capture.
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                tokio::task::spawn_blocking(move || state.backup_verify(&params))
                    .await
                    .map_err(|e| ModuleError::Message(e.to_string()))?
            };
            match result {
                Ok(result) => {
                    let body = serde_json::to_vec(&json!({ "result": result }))
                        .map_err(ModuleError::Json)?;
                    let response = Frame::build_with_version(
                        ver,
                        FrameType::Response,
                        Flags::new(false, Priority::Interactive, false),
                        channel,
                        epoch,
                        corr,
                        body,
                    )
                    .map_err(|e| ModuleError::Message(e.to_string()))?;
                    send(writer, response).await
                }
                Err((code, message)) => {
                    send_route_error(writer, ver, channel, epoch, corr, &code, &message).await
                }
            }
        }
        BACKUP_RUN_OP => {
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                // Capture does real file IO + KDF-free crypto; keep the
                // frame loop responsive (PING) by running it blocking-
                // pool-side.
                tokio::task::spawn_blocking(move || state.backup_run(&params))
                    .await
                    .map_err(|e| ModuleError::Message(e.to_string()))?
            };
            match result {
                Ok(result) => {
                    let body = serde_json::to_vec(&json!({ "result": result }))
                        .map_err(ModuleError::Json)?;
                    let response = Frame::build_with_version(
                        ver,
                        FrameType::Response,
                        Flags::new(false, Priority::Interactive, false),
                        channel,
                        epoch,
                        corr,
                        body,
                    )
                    .map_err(|e| ModuleError::Message(e.to_string()))?;
                    send(writer, response).await
                }
                Err((code, message)) => {
                    send_route_error(writer, ver, channel, epoch, corr, &code, &message).await
                }
            }
        }
        RESTORE_RUN_OP | GC_UNQUARANTINE_OP => {
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                let rescue = request.method == GC_UNQUARANTINE_OP;
                tokio::task::spawn_blocking(move || {
                    if rescue {
                        state.gc_unquarantine(&params)
                    } else {
                        state.restore_run(&params)
                    }
                })
                    .await
                    .map_err(|e| ModuleError::Message(e.to_string()))?
            };
            match result {
                Ok(result) => {
                    let body = serde_json::to_vec(&json!({ "result": result }))
                        .map_err(ModuleError::Json)?;
                    let response = Frame::build_with_version(
                        ver,
                        FrameType::Response,
                        Flags::new(false, Priority::Interactive, false),
                        channel,
                        epoch,
                        corr,
                        body,
                    )
                    .map_err(|e| ModuleError::Message(e.to_string()))?;
                    send(writer, response).await
                }
                Err((code, message)) => {
                    send_route_error(writer, ver, channel, epoch, corr, &code, &message).await
                }
            }
        }
        other => {
            send_route_error(
                writer,
                ver,
                channel,
                epoch,
                corr,
                "unknown_method",
                &format!(
                    "unknown method '{other}', expected one of \
                     '{BACKUP_STATUS_OP}', '{BACKUP_RUN_OP}', '{RESTORE_RUN_OP}', \
                     '{GC_UNQUARANTINE_OP}', '{ENROLL_OP}', '{RECOVER_OP}', '{VERIFY_OP}'"
                ),
            )
            .await
        }
    }
}

async fn send_route_error(
    writer: &mpsc::Sender<Frame>,
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
    code: &str,
    message: &str,
) -> Result<(), ModuleError> {
    let body = serde_json::to_vec(&ErrorBody { code: code.to_string(), message: message.to_string() })
        .map_err(ModuleError::Json)?;
    let frame = Frame::build_with_version(
        ver,
        FrameType::Error,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        corr,
        body,
    )
    .map_err(|e| ModuleError::Message(e.to_string()))?;
    send(writer, frame).await
}

async fn send(writer: &mpsc::Sender<Frame>, frame: Frame) -> Result<(), ModuleError> {
    writer
        .send(frame)
        .await
        .map_err(|_| ModuleError::Message("egress channel closed".into()))
}

fn control_flags() -> Flags {
    Flags::new(false, Priority::Passive, false)
}

/// The module's capability manifest: a ManagementSurface exposing the
/// backup ops. Project-scoped identity (backups are per-project catalog
/// entries; §3 descriptors are read per project root). Storage is the
/// module-owned SQLite the §7/§9 journals and the §5.3 dedup map live
/// in (owns_schema: true — engram defines those tables).
fn manifest(module_id: &str) -> ModuleManifest {
    ModuleManifest {
        module_id: module_id.to_string(),
        module_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol_ver: PROTOCOL_VERSION,
        trust_tier: TrustTier::FirstParty,
        provides: vec![ProviderRole::ManagementSurface {
            operations: vec![
                ManagementOperation {
                    name: BACKUP_STATUS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: BACKUP_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RESTORE_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: GC_UNQUARANTINE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: ENROLL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RECOVER_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: VERIFY_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                },
            ],
            config_schema: json!({ "type": "object" }),
            observability: Vec::new(),
            identity_scope: vec![IdentityScope::Project],
        }],
        consumes: Vec::new(),
        scheduled_tasks: Vec::new(),
        bindings: Bindings {
            storage: StorageBinding {
                kind: StorageKind::Sqlite,
                scope: StorageScope::Project,
                owns_schema: true,
            },
            vault_grants: Vec::new(),
            identity: IdentityBinding { requires: Vec::new(), optional: Vec::new() },
        },
    }
}

fn parse_subc_arg(args: impl IntoIterator<Item = OsString>) -> Result<PathBuf, ModuleError> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--subc" {
            let value = args
                .next()
                .ok_or_else(|| ModuleError::Message("--subc requires a value".into()))?;
            return Ok(PathBuf::from(value));
        }
        if let Some(raw) = arg.to_str().and_then(|a| a.strip_prefix("--subc=")) {
            if raw.is_empty() {
                return Err(ModuleError::Message("--subc= requires a value".into()));
            }
            return Ok(PathBuf::from(raw));
        }
        // Ignore unknown args for forward-compat with supervised launch
        // conventions.
    }
    Err(ModuleError::Message("--subc <connection-file> is required".into()))
}

#[derive(Debug)]
enum ModuleError {
    Message(String),
    Json(serde_json::Error),
}

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(m) => write!(f, "{m}"),
            Self::Json(e) => write!(f, "json: {e}"),
        }
    }
}

impl Error for ModuleError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// V18 complete-intent binding (audit #5): two publications that
    /// differ ONLY in their expected head must produce DIFFERENT intent
    /// digests — the old stub hashed only {uploads, pins, commit_hash}
    /// and collided them, letting a retry bind a different head under a
    /// reserved pub_id. This test would FAIL against the old stub.
    #[test]
    fn complete_intent_binds_expected_head() {
        let uploads = vec![([1u8; 16], vec![0u8; 100]), ([2u8; 16], vec![0u8; 200])];
        let pins = vec![[9u8; 16]];
        let manifest = [7u8; 16];
        let commit = [8u8; 32];

        let head_a = Some(cloud::WireRefOwned {
            object_id: [0xA0; 16],
            commit_hash: [0xA1; 32],
            key_epoch: 0,
            encoding_id: 1,
        });
        let head_b = Some(cloud::WireRefOwned {
            object_id: [0xB0; 16],
            commit_hash: [0xB1; 32],
            key_epoch: 0,
            encoding_id: 1,
        });

        let d_a = complete_intent(&uploads, &pins, manifest, commit, 0, &head_a).digest();
        let d_b = complete_intent(&uploads, &pins, manifest, commit, 0, &head_b).digest();
        assert_ne!(d_a, d_b, "different expected heads must not collide");

        // And it matches engram-core's canonical digest over the same
        // fields (module and gateway model bind identically).
        let intent = complete_intent(&uploads, &pins, manifest, commit, 0, &head_a);
        assert_eq!(intent.digest(), d_a);
        // A first publication (no predecessor) is stable and distinct
        // from any predecessor-bound one.
        let d_first = complete_intent(&uploads, &pins, manifest, commit, 0, &None).digest();
        assert_ne!(d_first, d_a);
    }

    /// Drive the REAL channel-0 handler with health.check and assert
    /// the honest spike resting report.
    #[tokio::test]
    async fn health_check_returns_spike_resting_state() {
        let (tx, mut rx) = mpsc::channel::<Frame>(4);
        let request = ModuleControlRequest::HealthCheck {};
        let frame = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            control_flags(),
            0,
            0,
            42,
            serde_json::to_vec(&request).unwrap(),
        )
        .unwrap();

        handle_control_request(frame, &tx).await.unwrap();

        let response = rx.try_recv().expect("a response frame was sent");
        assert_eq!(response.header.ty, FrameType::Response);
        assert_eq!(response.header.corr, 42);
        let body: ModuleControlResponse = serde_json::from_slice(&response.body).unwrap();
        let ModuleControlResponse::HealthCheck { status, metrics, .. } = body else {
            panic!("expected a HealthCheck response");
        };
        assert_eq!(status, HealthStatus::Ok);
        let metrics = metrics.expect("metrics present");
        assert_eq!(metrics["enrolled"], json!(false));
    }

    /// backup.status answers honestly; backup.run refuses with the
    /// typed not_enrolled error (never a fake success).
    #[tokio::test]
    async fn status_honest_and_mutates_refuse() {
        let state = Arc::new(EngramState::default());
        let (tx, mut rx) = mpsc::channel::<Frame>(4);

        let req = |method: &str, corr: u64| {
            Frame::build_with_version(
                PROTOCOL_VERSION,
                FrameType::Request,
                Flags::new(false, Priority::Interactive, false),
                3,
                0,
                corr,
                serde_json::to_vec(&json!({ "method": method })).unwrap(),
            )
            .unwrap()
        };

        handle_management_request(req(BACKUP_STATUS_OP, 1), &tx, &state).await.unwrap();
        let response = rx.try_recv().unwrap();
        assert_eq!(response.header.ty, FrameType::Response);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["result"]["enrolled"], json!(false));
        assert_eq!(body["result"]["stage"]["backup"], json!("not_enrolled"));

        handle_management_request(req(BACKUP_RUN_OP, 2), &tx, &state).await.unwrap();
        let err = rx.try_recv().unwrap();
        assert_eq!(err.header.ty, FrameType::Error);
        let body: ErrorBody = serde_json::from_slice(&err.body).unwrap();
        assert_eq!(body.code, "not_enrolled");

        handle_management_request(req("bogus.op", 3), &tx, &state).await.unwrap();
        let err = rx.try_recv().unwrap();
        assert_eq!(err.header.ty, FrameType::Error);
        let body: ErrorBody = serde_json::from_slice(&err.body).unwrap();
        assert_eq!(body.code, "unknown_method");
    }

    #[test]
    fn subc_arg_parsing() {
        let ok = parse_subc_arg(vec![OsString::from("--subc"), OsString::from("/tmp/c.json")]);
        assert_eq!(ok.unwrap(), PathBuf::from("/tmp/c.json"));
        let eq = parse_subc_arg(vec![OsString::from("--subc=/tmp/d.json")]);
        assert_eq!(eq.unwrap(), PathBuf::from("/tmp/d.json"));
        assert!(parse_subc_arg(vec![OsString::from("--other")]).is_err());
        assert!(parse_subc_arg(vec![]).is_err());
    }

    /// The manifest declares the complete management surface with the
    /// right kinds — the shape subc's catalog surfaces to consumers.
    #[test]
    fn manifest_shape() {
        let m = manifest("engram");
        assert_eq!(m.trust_tier, TrustTier::FirstParty);
        let ProviderRole::ManagementSurface { operations, identity_scope, .. } = &m.provides[0]
        else {
            panic!("expected ManagementSurface");
        };
        let names: Vec<_> = operations.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                BACKUP_STATUS_OP,
                BACKUP_RUN_OP,
                RESTORE_RUN_OP,
                GC_UNQUARANTINE_OP,
                ENROLL_OP,
                RECOVER_OP,
                VERIFY_OP,
            ]
        );
        assert!(matches!(operations[0].kind, ManagementOperationKind::Query));
        assert!(matches!(operations[1].kind, ManagementOperationKind::Mutate));
        assert_eq!(identity_scope, &vec![IdentityScope::Project]);
        assert!(m.bindings.storage.owns_schema);
    }
}
