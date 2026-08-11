#![forbid(unsafe_code)]

//! ck-engram — the wire binary for CortexKit's engram module.
//!
//! Lifecycle (the canonical module handshake, same shape as every
//! shipped sibling):
//!   1. `--version` prints and exits BEFORE any runtime setup — the
//!      fleet E2E provenance contract;
//!   2. read `--subc <connection-file>`, HMAC-authenticate to subc;
//!   3. send `HELLO { manifest }` registering a ManagementSurface
//!      (`backup.status` query; `backup.run`, `backup.publish`, and
//!      `restore.run` mutates), await ack;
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
mod restore_unit;
mod session;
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
const BACKUP_PUBLISH_OP: &str = "backup.publish";
const RESTORE_RUN_OP: &str = "restore.run";
const RESTORE_UNIT_OP: &str = "restore.unit";
const GC_UNQUARANTINE_OP: &str = "gc.unquarantine";
const GC_RUN_OP: &str = "gc.run";
const RETENTION_SET_OP: &str = "engram.retention_set";
const RETIRE_OP: &str = "engram.retire";
const RESCUE_OP: &str = "engram.rescue";
const ENROLL_OP: &str = "engram.enroll";
const VERIFY_OP: &str = "backup.verify";
const RECOVER_OP: &str = "engram.recover";
const ENROLL_REQUEST_OP: &str = "engram.enroll_request";
const ENROLL_CHALLENGE_OP: &str = "engram.enroll_challenge";
const ENROLL_APPROVE_OP: &str = "engram.enroll_approve";
const ENROLL_COMPLETE_OP: &str = "engram.enroll_complete";
const REVOKE_OP: &str = "engram.revoke";
const RECOVERY_CONFIRM_OP: &str = "engram.recovery_confirm";
const PURGE_OP: &str = "engram.purge";
const QUOTA_SET_OP: &str = "engram.quota_set";
const SESSION_ADMIT_OP: &str = "session.admit";
const SESSION_STOP_EVAL_OP: &str = "session.stop_eval";
const SESSION_SEED_FENCE_OP: &str = "session.seed_fence";
const SESSION_STATUS_OP: &str = "session.status";
const SESSION_REGISTER_OP: &str = "session.register";
const SESSION_HANDOFF_OP: &str = "session.handoff";
const SESSION_FORCE_TAKE_OP: &str = "session.force_take";
const SESSION_PARK_REPAIR_OP: &str = "session.park_repair";
const SESSION_FORK_PUBLISH_OP: &str = "session.fork_publish";
const SESSION_RETIRE_OP: &str = "session.retire";
const ROOTS_OP: &str = "engram.roots";

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreJournalDetail {
    paths: Option<Vec<String>>,
    target_root: PathBuf,
    keep_backup: bool,
}

/// Store-backed §9 restore journal: every state lands durably in the
/// module store before the corresponding filesystem step.
struct StoreJournal<'a> {
    store: &'a engram_store::EngramStore,
    restore_id: [u8; 16],
    detail: RestoreJournalDetail,
}

struct StartupRecoverySource;

struct RecoveredRestoreRun {
    restore_id: [u8; 16],
    rolled_back: Vec<String>,
}

fn validate_restore_journal_rows(
    restore_id: [u8; 16],
    rows: &[engram_store::RestoreRow],
) -> Result<(), ModuleError> {
    engram_core::restore::validate_restore_entry_ids(
        rows.iter().map(|row| row.entry_id.as_str()),
    )
    .map_err(|error| {
        ModuleError::Message(format!(
            "restore run {} has unsafe or aliasing entry IDs; refusing filesystem mutation: {error:?}",
            hex16(&restore_id)
        ))
    })
}

fn restore_undo_root_has_entries(undo_root: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::read_dir(undo_root) {
        Ok(mut entries) => entries.next().transpose().map(|entry| entry.is_some()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

impl engram_core::restore::ChunkSource for StartupRecoverySource {
    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        _object_type: engram_core::envelope::ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        Err(engram_core::restore::RestoreError::ObjectCorrupt(
            object.object_id,
        ))
    }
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
                detail_blob: Some(
                    serde_json::to_vec(&self.detail)
                        .expect("restore recovery metadata must serialize"),
                ),
            })
            .expect("restore journal write must be durable");
    }

    fn states(&self) -> std::collections::BTreeMap<String, engram_core::restore::RestoreState> {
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
    keystore: Arc<keystore::Keystore>,
    missing_cloud_objects: Arc<std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>>,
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
        match self.cloud.as_ref()?.get_object(object_id) {
            Ok(Some(wire)) => Some(wire),
            Ok(None) => {
                if let Ok(mut missing) = self.missing_cloud_objects.lock() {
                    missing.insert(*object_id);
                }
                None
            }
            Err(_) => None,
        }
    }
}

fn parse_restore_paths(
    params: &serde_json::Value,
) -> Result<Option<Vec<String>>, (String, String)> {
    let Some(value) = params.get("paths") else {
        return Ok(None);
    };
    let paths = value.as_array().ok_or((
        "invalid_request".to_string(),
        "paths must be an array of strings".to_string(),
    ))?;
    paths
        .iter()
        .map(|path| {
            path.as_str().map(ToOwned::to_owned).ok_or((
                "invalid_request".to_string(),
                "paths must be an array of strings".to_string(),
            ))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn select_restore_entries(
    entries: Vec<engram_core::commit::Entry>,
    requested_paths: Option<&[String]>,
    entry_filter: Option<&str>,
) -> Result<Vec<engram_core::commit::Entry>, (String, String)> {
    let mut entries = entries;
    if let Some(paths) = requested_paths {
        let unmatched: Vec<&String> = paths
            .iter()
            .filter(|path| !entries.iter().any(|entry| entry.entry_id == **path))
            .collect();
        if paths.is_empty() || !unmatched.is_empty() {
            return Err((
                "restore_paths_unmatched".to_string(),
                format!(
                    "requested paths matched no manifest entries: {}",
                    serde_json::to_string(&unmatched).expect("path list must serialize")
                ),
            ));
        }
        entries.retain(|entry| paths.iter().any(|path| path == &entry.entry_id));
    }
    if let Some(filter) = entry_filter {
        entries.retain(|entry| entry.entry_id == filter);
    }
    if entries.is_empty() {
        return Err(("not_found".to_string(), "no entries match".to_string()));
    }
    Ok(entries)
}

fn restore_pin_closure(
    manifest_object_id: [u8; 16],
    verified_references: &[engram_core::commit::ManifestRef],
    entries: &[engram_core::commit::Entry],
    filtered: bool,
) -> std::collections::BTreeSet<[u8; 16]> {
    if !filtered {
        return std::iter::once(manifest_object_id)
            .chain(
                verified_references
                    .iter()
                    .map(|reference| reference.object_id),
            )
            .collect();
    }

    let mut closure = std::collections::BTreeSet::from([manifest_object_id]);
    for entry in entries {
        entry.visit_refs(&mut |reference| {
            closure.insert(reference.object_id);
        });
    }
    closure
}

fn echo_restore_paths(
    mut result: serde_json::Value,
    requested_paths: Option<&[String]>,
) -> serde_json::Value {
    if let Some(paths) = requested_paths {
        result["paths"] = json!(paths);
    }
    result
}

impl engram_core::restore::ChunkSource for StagingSource {
    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        object_type: engram_core::envelope::ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        if let Some(pin) = &self.restore_pin {
            pin.ensure_valid().map_err(|error| {
                std::io::Error::other(format!("restore pin renewal failed: {error:?}"))
            })?;
        }
        let name: String = object
            .object_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let wire = self.find(&object.object_id, &name).ok_or(
            engram_core::restore::RestoreError::ObjectCorrupt(object.object_id),
        )?;
        let bmk = self.keystore.bmk_for_epoch(object.key_epoch).ok_or(
            engram_core::restore::RestoreError::KeyUnavailable(object.key_epoch),
        )?;
        let encoding = engram_core::envelope::Encoding::from_u8(object.encoding_id).ok_or(
            engram_core::restore::RestoreError::ObjectCorrupt(object.object_id),
        )?;
        let ctx = engram_core::envelope::ObjectContext {
            account_id: self.keystore.account_id,
            keyset_id: self.keystore.keyset_id,
            object_id: object.object_id,
            object_type,
            key_epoch: object.key_epoch,
            encoding,
        };
        engram_core::envelope::open(&bmk, &ctx, &wire)
            .map_err(|_| engram_core::restore::RestoreError::ObjectCorrupt(object.object_id))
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
        Ok(Self {
            connection_file_path,
            module_id,
        })
    }
}

/// Serializes the pending-row and keystore commits so concurrent enrollment
/// requests cannot bind one ceremony's derivation seed to another's keystore.
static GENESIS_CEREMONY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Module state served over the wire. The store opens from the
/// HELLO_ACK's resolved descriptor (managed storage, fleet pattern);
/// absent managed storage the module serves status without
/// persistence (still honest — store presence is itself reported).
/// The keystore holds enrollment (device keys, BMKs) in a 0600 file
/// outside every catalog root.
/// The recovery variant is reserved for boot-time replay before a normal
/// request can be admitted.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunKind {
    Backup,
    Publish,
    Restore,
    GarbageCollection,
    Rescue,
    WalRecovery,
}

impl RunKind {
    fn metric_code(self) -> u8 {
        match self {
            Self::Backup => 1,
            Self::Publish => 2,
            Self::Restore => 3,
            Self::GarbageCollection => 4,
            Self::Rescue => 5,
            Self::WalRecovery => 6,
        }
    }

    /// Names a code read back from the health gauge. Reported on `backup.status`
    /// so an operator seeing a `busy` refusal learns WHICH run holds the guard
    /// rather than only that something does. An unknown code is reported as such
    /// instead of guessed: a wrong name is worse than an honest gap, because it
    /// sends a reader after the wrong subsystem.
    fn name_for_metric_code(code: u8) -> &'static str {
        match code {
            1 => "backup",
            2 => "publish",
            3 => "restore",
            4 => "garbage-collection",
            5 => "rescue",
            6 => "wal-recovery",
            _ => "unknown",
        }
    }
}

/// One module-level guard covers every flow that can change the local or
/// remote restore surface. Holding the mutex for the whole synchronous run
/// prevents scheduler work from interleaving with a manual restore.
/// Serializes engram runs by SLOT VALUE, never by a held lock. The mutex is
/// locked only for microseconds inside acquire/set_kind/drop — holding the
/// MutexGuard across a minutes-long run (the original shape) turned every
/// other `.lock()` caller into a thread parked for the run's duration: the
/// 30s session tick blocked a tokio WORKER THREAD that way, and with upload
/// traffic churning task placement this stranded the frame loop — health
/// probes went unanswered and the supervisor tore the module down mid-run
/// (three production kills with the same ~100s signature: first tick ≤30s
/// in + three ~35s probe deadlines).
struct RunGuard<'a> {
    run_slot: &'a std::sync::Mutex<Option<RunKind>>,
    active_run: &'a std::sync::atomic::AtomicU8,
}

impl<'a> RunGuard<'a> {
    fn acquire(state: &'a EngramState, kind: RunKind) -> Result<Self, (String, String)> {
        // The claim and the guard that releases it are constructed together, so
        // no code can run between writing the slot and owning the Drop that
        // clears it. Nothing fallible sits there today; this removes the
        // dependency on that staying true, since a `?` introduced between the two
        // would strand the claim with no guard in existence to release it, and a
        // stranded claim refuses every later run for the life of the process.
        let guard = {
            let mut slot = state
                .run_slot
                .lock()
                .map_err(|_| ("busy".into(), "run guard is poisoned".into()))?;
            if slot.is_some() {
                return Err(("busy".into(), "another engram run is already active".into()));
            }
            *slot = Some(kind);
            Self {
                run_slot: &state.run_slot,
                active_run: &state.active_run,
            }
            // Lock released here: the slot VALUE carries the claim, and `guard`
            // already owns its release.
        };
        state
            .active_run
            .store(kind.metric_code(), std::sync::atomic::Ordering::Release);
        Ok(guard)
    }

    fn set_kind(&mut self, kind: RunKind) {
        if let Ok(mut slot) = self.run_slot.lock() {
            *slot = Some(kind);
        }
        self.active_run
            .store(kind.metric_code(), std::sync::atomic::Ordering::Release);
    }
}

impl Drop for RunGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.run_slot.lock() {
            *slot = None;
        }
        self.active_run
            .store(0, std::sync::atomic::Ordering::Release);
    }
}

/// Removes an owned scratch directory on scope exit until its caller reaches
/// the durable handoff where later recovery must preserve it. Process
/// termination bypasses `Drop`, so each use that can contain plaintext also
/// needs a startup reclaim based on its durable state.
struct ProvisionalDirectory {
    path: PathBuf,
    armed: bool,
}

#[derive(Debug)]
enum DedupRebuildOutcome {
    Resolved(engram_core::dedup::DedupMap),
    Unreadable,
}

impl ProvisionalDirectory {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProvisionalDirectory {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn commit_generation_after_staging_barrier(
    staging: &engram_core::staging::Staging<'_>,
    journal: &engram_core::staging::Journal,
    mint_object_id: &mut dyn FnMut() -> [u8; 16],
    additional_object_ids: &[[u8; 16]],
    record_generation: impl FnOnce() -> Result<u64, engram_store::EngramStoreError>,
) -> Result<u64, (String, String)> {
    staging
        .write_journal(journal, mint_object_id, additional_object_ids)
        .map_err(|error| {
            (
                "capture_failed".to_string(),
                format!("staging barrier: {error:?}"),
            )
        })?;
    record_generation().map_err(|error| ("store_failed".to_string(), format!("{error}")))
}

/// Releases an unconsumed GC lease on every aborted path. Once the plan is
/// applied the guard is disarmed because the server has already consumed it.
struct GcLeaseGuard<'a> {
    target: &'a cloud::CloudTarget,
    account_id: [u8; 16],
    device_seed: [u8; 32],
    control_head: [u8; 32],
    lease_id: [u8; 16],
    armed: bool,
}

impl GcLeaseGuard<'_> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for GcLeaseGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.target.gc_lease_release(
                self.account_id,
                self.device_seed,
                self.control_head,
                self.lease_id,
            );
        }
    }
}

/// Last-known module state served on the health lane. The supervisor's
/// health probe has a 5s deadline and runs while long operations hold the
/// store, so the health path must NEVER touch SQLite, the keystore file,
/// or config on disk (Health-Path-Rule v2: a busy-but-alive module reads
/// degraded-at-worst, never unresponsive). The cache refreshes at startup,
/// after every run, and on scheduler ticks — all off the probe path.
#[derive(Default, Clone)]
struct HealthSnapshot {
    enrolled: bool,
    staged: u64,
    staged_unpublished: u64,
    last_published: Option<u64>,
    cloud_configured: bool,
    /// Whether the backpressure gate is holding captures. Derived at
    /// refresh time so the probe can report it without a store read.
    /// This is the difference between "behind but progressing" and
    /// "stopped until someone intervenes", and the raw count cannot
    /// carry it: a reader has to already know the cap to tell that 3
    /// means halted while 2 means healthy.
    capture_halted: bool,
    /// When this snapshot was computed. Because the cache refreshes only
    /// when a run RETURNS, every field above is frozen for the whole
    /// duration of a long publish — a multi-hour upload leaves
    /// `last_published` and `staged_unpublished` reading their pre-run
    /// values. Reporting the age lets a reader see that the numbers are
    /// old instead of mistaking them for current, without the probe
    /// touching the store. `None` before the first refresh.
    computed_at: Option<std::time::Instant>,
}

/// The scheduler stops starting new captures once three staged generations
/// are waiting for publication. Status reports that existing gate separately
/// from a saturated publish loop; it must not alter that scheduler decision.
const BACKPRESSURE_CAPTURE_LIMIT: u64 = 3;

fn manifest_object_count(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
) -> Option<u64> {
    let bmk = ks.bmk_for_epoch(row.key_epoch)?;
    let wire = std::fs::read(
        kf.data_dir()
            .join("staging")
            .join(hex16(&row.pub_id))
            .join(hex16(&row.manifest_object_id)),
    )
    .ok()?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: row.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: row.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let plaintext = engram_core::envelope::open(&bmk, &context, &wire).ok()?;
    let (commit, entries) = engram_core::commit::decode_manifest_plaintext(&plaintext)?;
    if commit.commit_hash() != row.commit_hash {
        return None;
    }
    // Publishing costs one claim/PUT/finalize cycle per distinct payload
    // object. Multiple PageDb runs can name one slab, so counting DataRefs
    // would overstate the denominator after sparse churn.
    let mut object_ids = std::collections::BTreeSet::new();
    for entry in &entries {
        for item in &entry.items {
            for data in &item.data {
                let object_id = match data {
                    engram_core::commit::DataRef::Whole { obj } => obj.object_id,
                    engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
                };
                object_ids.insert(object_id);
            }
        }
    }
    Some(object_ids.len() as u64)
}

fn validate_capture_entry_ids<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), (String, String)> {
    let entry_owners = entries.into_iter().collect::<Vec<_>>();
    engram_core::restore::validate_restore_entry_ids(
        entry_owners.iter().map(|(entry_id, _)| *entry_id),
    )
    .map_err(|error| match error {
        engram_core::restore::RestoreError::InvalidEntryId(entry_id) => (
            "capture_failed".to_string(),
            format!(
                "catalog entry_id '{entry_id}' cannot derive a canonical restore filesystem key"
            ),
        ),
        engram_core::restore::RestoreError::EntryKeyCollision { key, first, second } => {
            let mut first_module = None;
            let mut second_module = None;
            for &(candidate, module_id) in &entry_owners {
                if first_module.is_none() && candidate == first.as_str() {
                    first_module = Some(module_id);
                    continue;
                }
                if second_module.is_none() && candidate == second.as_str() {
                    second_module = Some(module_id);
                }
            }
            (
                "capture_failed".to_string(),
                format!(
                    "catalog entry_ids '{first}' from module '{}' and '{second}' from module '{}' \
                     share restore filesystem key '{key}'; refusing an ambiguous fleet capture",
                    first_module.unwrap_or("unknown"),
                    second_module.unwrap_or("unknown"),
                ),
            )
        }
        error => (
            "capture_failed".to_string(),
            format!("restore entry ID validation failed unexpectedly: {error:?}"),
        ),
    })
}

fn saturation_status(
    rows: &[engram_store::GenerationRow],
    capture_gated: bool,
    kf: Option<&keystore::KeystoreFile>,
    ks: Option<&keystore::Keystore>,
) -> serde_json::Value {
    let measurements = rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let is_latest = index + 1 == rows.len();
            if !is_latest {
                // Swept generations are history points only. Their timestamps
                // remain useful for the interval trend, while their byte
                // accounting is intentionally not fed to the predicate.
                return engram_core::saturation::GenerationMeasurement {
                    captured_at: row.created_at,
                    ..Default::default()
                };
            }

            // The newest sample determines the ratio, so its denominator comes
            // from the manifest body itself; when staging is gone or the
            // manifest cannot be opened, None must reach classify unchanged.
            let manifest_objects = kf.zip(ks).and_then(|(kf, ks)| {
                let staging_dir = kf.data_dir().join("staging").join(hex16(&row.pub_id));
                staging_dir
                    .is_dir()
                    .then(|| manifest_object_count(row, kf, ks))
                    .flatten()
            });
            engram_core::saturation::GenerationMeasurement {
                captured_at: row.created_at,
                uploaded_objects: row.uploaded_objects,
                manifest_objects,
                uploaded_bytes: row.uploaded_bytes,
                staged_bytes: Some(row.staged_bytes),
                ..Default::default()
            }
        })
        .collect::<Vec<_>>();
    let report = engram_core::saturation::classify(&measurements, capture_gated);
    json!({
        "state": report.state.as_str(),
        "saturationRatio": report.saturation_ratio,
        "uploadedObjects": report.uploaded_objects,
        "manifestObjects": report.manifest_objects,
        "uploadedBytes": report.uploaded_bytes,
        "stagedBytes": report.staged_bytes,
        "intervalSeconds": report.interval_seconds,
        "intervalTrend": report.interval_trend.as_str(),
        "sampleCount": report.sample_count,
    })
}

/// How many consecutive stale-dedup-plan self-heal recaptures backup.run may
/// take before it stops recapturing and reports a degraded state. Three rides
/// out a transient reserve race (a pin momentarily delete-pending) while still
/// halting a genuinely stale map within a handful of cadence ticks instead of
/// recapturing forever — a backup that quietly recaptures on every attempt is
/// indistinguishable from one that is working, which is the failure this bound
/// exists to prevent.
const MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS: u32 = 3;

type GcDTaskResult = Result<serde_json::Value, (String, String)>;
type GcDTaskHandle = tokio::task::JoinHandle<GcDTaskResult>;

#[derive(Default)]
struct EngramState {
    store: Option<engram_store::EngramStore>,
    keystore: Option<keystore::KeystoreFile>,
    connection_file_path: PathBuf,
    run_slot: std::sync::Mutex<Option<RunKind>>,
    active_run: std::sync::atomic::AtomicU8,
    health_cache: std::sync::RwLock<HealthSnapshot>,
    /// Consecutive stale-dedup-plan self-heal recaptures taken without an
    /// intervening successful publish, bounded by
    /// MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS. Past the bound backup.run stops
    /// recapturing and surfaces a loud degraded state instead of livelocking.
    /// Resets to zero on any successful publish. In-memory only: a restart
    /// re-derives the map from the published head, clearing the stale condition
    /// in every case except a published head that itself references dead cloud
    /// objects — and that deeper fault re-trips the bound within a few ticks of
    /// any restart, so it still surfaces rather than looping silently.
    consecutive_stale_dedup_self_heals: std::sync::atomic::AtomicU32,
    /// Epoch-ms of the last "backlog cannot publish" line, so that reason
    /// is logged at most hourly. The gate is re-evaluated every scheduler
    /// tick and the blocking condition typically persists for hours, so an
    /// unthrottled line would bury the log it exists to make readable.
    last_drain_skip_log: std::sync::atomic::AtomicU64,
    /// The handle is the single-flight witness. If the scheduler waiter is
    /// cancelled, the blocking task and this handle remain paired; a later tick
    /// awaits that same task instead of trusting a flag that panic could leak.
    gc_d_task: tokio::sync::Mutex<Option<GcDTaskHandle>>,
    /// In-flight management ops (corr → method + start instant). Health
    /// reports the oldest entry's age so a wedged op-serving path (e.g.
    /// the 30-minute reqwest connect hang) is visible in `ck health`
    /// instead of being discovered by a waiting client. Microsecond
    /// lock discipline: insert/remove/scan only, never held across work.
    in_flight_ops: std::sync::Mutex<std::collections::HashMap<u64, (String, std::time::Instant)>>,
}

impl EngramState {
    fn enrollment(&self) -> Option<keystore::Keystore> {
        self.keystore
            .as_ref()
            .and_then(|kf| kf.load().ok().flatten())
    }

    /// Health answers from the cached snapshot + atomics ONLY — no store,
    /// keystore, or config I/O. A probe during a long run must return
    /// last-known state within the supervisor's 5s deadline (the overnight
    /// auto-disable and the mid-publish teardown were both health reads
    /// blocking on the store while a publish held it).
    ///
    /// Returns the status alongside the detail, because "answering" and
    /// "working" are different questions and this lane is read as both.
    /// A module held by the backpressure gate is perfectly responsive and
    /// has stopped backing anything up; reporting Ok there is true about
    /// the process and misleading about the service.
    fn health_report(&self) -> (HealthStatus, String, serde_json::Value) {
        let snap = self
            .health_cache
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let captures_running = (self.active_run.load(std::sync::atomic::Ordering::Acquire)
            == RunKind::Backup.metric_code()) as u8;
        // Oldest in-flight management op (name + age). A scan under a
        // microsecond lock — no I/O, safe on the probe path.
        let oldest_op = self.in_flight_ops.lock().ok().and_then(|ops| {
            ops.values()
                .max_by_key(|(_, started)| started.elapsed())
                .map(|(method, started)| (method.clone(), started.elapsed().as_millis() as u64))
        });
        let last_published = snap
            .last_published
            .map(|generation| generation.to_string())
            .unwrap_or_else(|| "none".into());
        // Degraded rather than Failing: the module is healthy and the work is
        // stopped, which is the supervisor's "report, do not restart" case.
        // Restarting would not clear the backlog and would abandon a capture.
        let (status, halt_detail) = if snap.capture_halted {
            (
                HealthStatus::Degraded,
                format!(
                    " capture=HALTED ({} staged generations await publish; \
                     backpressure cap {BACKPRESSURE_CAPTURE_LIMIT})",
                    snap.staged_unpublished
                ),
            )
        } else {
            (HealthStatus::Ok, String::new())
        };
        // A stale gauge under a bare `ok` is the silent form of this surface:
        // `ok` answers "is the process alive and answering", while the snapshot
        // age answers "is the scheduler ticking", and the two are routinely
        // confused. A long publish legitimately holds the tick, so state the
        // cause rather than leaving a reader to infer it from the age alone.
        // Any RunKind holds the guard, not only Backup: `capturesRunning` is
        // Backup-only and reads 0 during a publish, which is precisely the case
        // that produced a stale gauge under a bare `ok`.
        let active_run = self.active_run.load(std::sync::atomic::Ordering::Acquire);
        let tick_detail = match active_run {
            0 => String::new(),
            code => format!(
                " tick=DEFERRED (run kind {code} holds the scheduler; counters are pre-run)"
            ),
        };
        let detail = format!(
            "enrolled={} staged={} lastPublished={} cloudConfigured={}{halt_detail}{tick_detail}",
            if snap.enrolled { "yes" } else { "no" },
            snap.staged,
            last_published,
            if snap.cloud_configured { "yes" } else { "no" },
        );
        let mut metrics = json!({
            "enrolled": snap.enrolled,
            "capturesRunning": captures_running,
            "stagedUnpublished": snap.staged_unpublished,
            "captureHalted": snap.capture_halted,
            // How stale the counters above are. A long publish holds them
            // at their pre-run values, so a large age means "ask
            // backup.status", not "nothing is happening".
            "snapshotAgeMs": snap
                .computed_at
                .map(|at| at.elapsed().as_millis() as u64)
                .unwrap_or(0),
            // WHICH run holds the guard, not merely whether one does. Every
            // refusal a caller sees is `busy`, and without the holder's name a
            // divergence between this and a `busy` log line can only be settled
            // by reconstructing a timeline from timestamps -- which is how a
            // routine boot-time collision was once read as a stranded claim.
            // `null` means the slot is genuinely free at read time.
            "activeRunKind": match active_run {
                0 => serde_json::Value::Null,
                code => json!(RunKind::name_for_metric_code(code)),
            },
        });
        if let Some((method, age_ms)) = oldest_op {
            metrics["oldestOpMethod"] = json!(method);
            metrics["oldestOpAgeMs"] = json!(age_ms);
        }
        (status, detail, metrics)
    }

    /// Recompute the health snapshot from real state. Runs at startup,
    /// after every run completes, and on every scheduler tick — never on
    /// the health probe path.
    ///
    /// The tick refresh is load-bearing, not belt-and-braces: the other two
    /// sites fire only when a run RETURNS, so a module that has stopped
    /// starting runs stops refreshing entirely. That is precisely the
    /// backpressure state, where the gauge would otherwise freeze at the
    /// moment the stall began and report it forever as current.
    fn refresh_health_cache(&self) {
        let enrolled = self.enrollment().is_some();
        let stats = self
            .store
            .as_ref()
            .and_then(|store| store.generation_stats().ok())
            .unwrap_or_default();
        let snapshot = HealthSnapshot {
            enrolled,
            staged: stats.staged,
            staged_unpublished: stats.staged_unpublished,
            last_published: stats.last_published,
            cloud_configured: cloud_configured(&json!({})),
            // Same threshold the scheduler gates on, from the same constant,
            // so the report cannot drift from the behaviour it describes.
            capture_halted: stats.staged_unpublished >= BACKPRESSURE_CAPTURE_LIMIT,
            computed_at: Some(std::time::Instant::now()),
        };
        if let Ok(mut guard) = self.health_cache.write() {
            *guard = snapshot;
        }
    }

    /// `backup.status` — the design's status contract (§13/§15 of
    /// docs/engram-design-v3.md): every field reported from real
    /// state, never aspirational. Staleness is LOUD (§14/§15): a
    /// never-captured or >24h-stale account reads as an error-class
    /// status, not a quiet field.
    fn status(&self, params: &serde_json::Value) -> serde_json::Value {
        let enrollment = self.enrollment();

        // Latest generation + staleness from the ledger.
        let latest = self
            .store
            .as_ref()
            .and_then(|s| s.latest_generation().ok().flatten());
        let latest_row = self
            .store
            .as_ref()
            .and_then(|store| store.generation(None).ok().flatten());
        let page_db_fragmentation = match (
            latest_row.as_ref(),
            self.keystore.as_ref(),
            enrollment.as_ref(),
        ) {
            (Some(row), Some(kf), Some(ks)) => match ks.bmk_for_epoch(row.key_epoch) {
                Some(bmk) => {
                    let staging = engram_core::staging::Staging {
                        bmk: &bmk,
                        account_id: ks.account_id,
                        keyset_id: ks.keyset_id,
                        key_epoch: row.key_epoch,
                        dir: kf.data_dir().join("staging").join(hex16(&row.pub_id)),
                    };
                    match staging.resume() {
                        Ok(journal) => json!({
                            "state": "observed",
                            "entries": journal.page_db.into_iter().map(|(entry_id, status)| json!({
                                "entryId": entry_id,
                                "runCount": status.run_count,
                                "runBudget": status.run_budget,
                                "fallbackToWholeDb": status.fallback_to_whole_db,
                            })).collect::<Vec<_>>(),
                        }),
                        Err(error) => json!({
                            "state": "unknown",
                            "error": format!("latest staging journal is unavailable: {error:?}"),
                        }),
                    }
                }
                None => json!({
                    "state": "unknown",
                    "error": format!("generation {} key epoch is unavailable", row.device_seq),
                }),
            },
            _ => json!({"state": "none", "entries": []}),
        };
        let capture_refusal = match self
            .store
            .as_ref()
            .map(engram_store::EngramStore::capture_refusal_status)
        {
            None | Some(Ok(None)) => serde_json::Value::Null,
            Some(Ok(Some(refusal))) => {
                let resolved = match (
                    refusal.generation_before_refusal,
                    refusal.last_successful_generation,
                ) {
                    (None, Some(_)) => true,
                    (Some(before), Some(last)) => last > before,
                    _ => false,
                };
                json!({
                    "state": if resolved { "resolved" } else { "unresolved" },
                    "count": refusal.count,
                    "lastRefusedUnix": refusal.last_refused_at,
                    "lastRefusalAfterGeneration": refusal.generation_before_refusal,
                    "lastSuccessfulGeneration": refusal.last_successful_generation,
                    "modules": refusal.modules.into_iter().map(|module| json!({
                        "module": module.module_id,
                        "reason": module.reason,
                    })).collect::<Vec<_>>(),
                })
            }
            Some(Err(error)) => json!({
                "state": "unknown",
                "error": format!("reading durable capture refusal: {error}"),
            }),
        };
        let newest_published = self
            .store
            .as_ref()
            .and_then(|store| store.newest_published_generation().ok().flatten());
        // This marker is derived rather than stored so it appears only while
        // a policy transition is pending, disappears when the new policy
        // publishes, and survives a failed recapture without a flag that can
        // be left set.
        let rechunk_reason = match (&latest_row, &newest_published) {
            (Some(newest), Some(published))
                if !newest.published && newest.chunk_policy != published.chunk_policy =>
            {
                Some(format!(
                    "chunk boundary policy changed ({} -> {}); one full re-upload is expected, then dedup resumes",
                    published.chunk_policy.as_str(),
                    newest.chunk_policy.as_str(),
                ))
            }
            _ => None,
        };
        let generation_stats = self
            .store
            .as_ref()
            .and_then(|store| store.generation_stats().ok())
            .unwrap_or_default();
        let published_generations = self
            .store
            .as_ref()
            .and_then(|store| store.list_published_generations().ok())
            .unwrap_or_default();
        let saturation_alarm = saturation_status(
            &published_generations,
            generation_stats.staged_unpublished >= BACKPRESSURE_CAPTURE_LIMIT,
            self.keystore.as_ref(),
            enrollment.as_ref(),
        );
        let last_capture_unix = self
            .store
            .as_ref()
            .and_then(|s| s.latest_capture_unix().ok())
            .unwrap_or(0);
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
        // Modules holding databases that no descriptor covers. Reported
        // separately from the fleet list because that list is dominated by
        // scratch directories, and a finding nobody can pick out of 35 rows is
        // the same as no finding.
        let mut unprotected_modules: Vec<serde_json::Value> = Vec::new();
        let mut excluded = Vec::new();
        let mut uncapturable_entry_count = None;
        let mut invalid_descriptor_count = None;
        if let Some(kf) = self.keystore.as_ref() {
            if let Some(data_home) = kf.data_dir().parent() {
                let discovery = fleet::discover(data_home);
                if discovery.error.is_none() {
                    uncapturable_entry_count = Some(0usize);
                    invalid_descriptor_count = Some(0usize);
                }
                for found in discovery.modules {
                    match found {
                        fleet::ModuleCatalog::Enrolled {
                            module_id, plan, ..
                        } => {
                            for (entry_id, class) in &plan.excluded {
                                excluded.push(json!({
                                    "entryId": entry_id,
                                    "class": format!("{class:?}"),
                                }));
                            }
                            // The included side is ENUMERATED, not counted,
                            // and that symmetry with `excluded` above is the
                            // point.
                            //
                            // Reporting excluded entries per-entry while
                            // reducing included ones to a number made the
                            // surface asymmetrically honest in the wrong
                            // direction: an entry excluded BY CLASS — never
                            // promised, absent by design — was named with its
                            // reason, while an entry that was INCLUDED and
                            // then skipped at capture — a broken promise —
                            // vanished into a count. The surface spoke loudly
                            // about the case that was never promised and
                            // silently about the case that was.
                            //
                            // A count also degrades exactly as the fleet
                            // grows: `entries: 5, capturable: 2` cannot say
                            // WHICH three contribute nothing, while the
                            // excluded side would have named all of its own.
                            // It reads fine at one module and gets worse with
                            // every descriptor that declares a mix.
                            //
                            // `capturable` stays as the at-a-glance
                            // discriminator; `plannedEntries` carries the
                            // detail a reader needs to act.
                            let planned = plan
                                .include
                                .iter()
                                .map(|entry| {
                                    json!({
                                        "entryId": entry.entry_id,
                                        "mechanism": format!("{:?}", entry.mechanism),
                                        "capturable": entry.mechanism.is_implemented(),
                                    })
                                })
                                .collect::<Vec<_>>();
                            let capturable = plan
                                .include
                                .iter()
                                .filter(|entry| entry.mechanism.is_implemented())
                                .count();
                            if let Some(count) = uncapturable_entry_count.as_mut() {
                                *count += plan.include.len() - capturable;
                            }
                            fleet.push(json!({
                                "module": module_id,
                                "status": "enrolled",
                                "entries": plan.include.len(),
                                "capturable": capturable,
                                "plannedEntries": planned,
                            }));
                        }
                        fleet::ModuleCatalog::NotEnrolled { module_id, stores } => {
                            if module_id != "engram" {
                                // A module holding databases with no descriptor is
                                // unprotected data; one holding none is scratch. The
                                // count is what separates them, and reporting the
                                // undifferentiated list is how both a 1.2 GB
                                // write-ahead log and a credential vault stayed
                                // unbacked while this surface read healthy.
                                if stores > 0 {
                                    unprotected_modules.push(json!({
                                        "module": module_id.clone(),
                                        "stores": stores,
                                    }));
                                }
                                fleet.push(json!({
                                    "module": module_id,
                                    "status": "not_enrolled",
                                    "stores": stores,
                                }));
                            }
                        }
                        fleet::ModuleCatalog::Invalid { module_id, error } => {
                            if let Some(count) = invalid_descriptor_count.as_mut() {
                                *count += 1;
                            }
                            fleet.push(json!({
                                "module": module_id, "status": "invalid", "error": error,
                            }));
                        }
                    }
                }
            }
        }

        let wal = self
            .store
            .as_ref()
            .and_then(|store| store.gc_plan_wal_rows().ok())
            .map(|rows| {
                json!({
                    "rows": rows.len(),
                    "orphaned": rows.iter().filter(|row| row.state == engram_store::GcPlanWalState::Orphaned).count(),
                    "abandoned": rows.iter().filter(|row| row.state == engram_store::GcPlanWalState::Abandoned).count(),
                })
            })
            .unwrap_or_else(|| json!({"rows": 0, "orphaned": 0, "abandoned": 0}));
        let last_sweeps = json!({
            "q": self.store.as_ref().and_then(|store| store.latest_gc_sweep(1).ok().flatten()).map(|row| row.completed_at),
            "d": self.store.as_ref().and_then(|store| store.latest_gc_sweep(2).ok().flatten()).map(|row| row.completed_at),
        });
        // The inventory walk takes ~52 slices and several hours on a large
        // account, and GC cannot run until it completes -- so "a walk is in
        // progress" and "a walk is wedged at page 45" look identical without
        // this. `activeRunKind` reports that garbage collection holds the
        // scheduler; nothing reported how far it had got, and a stalled process
        // that reports healthy is the failure this fleet keeps meeting.
        //
        // `sweepEpoch` is the field that distinguishes a RESUMED walk from a
        // restarted one: a resume carries the epoch forward while a fresh walk
        // mints a new one. Absent when no walk is banked, so unmeasured stays
        // distinguishable from zero.
        let preview_walk = self
            .store
            .as_ref()
            .and_then(|store| store.gc_preview_walk().ok().flatten())
            .map(|row| {
                json!({
                    "sweepEpoch": row.sweep_epoch,
                    "pagesFetched": row.pages_fetched,
                    "rowsFetched": row.rows_fetched,
                    "walkElapsedMs": row.elapsed_ms,
                    "updatedAtMs": row.updated_at_ms,
                    "cursorHead": row.next_cursor.map(|cursor| hex16(&cursor)),
                    "terminal": row.next_cursor.is_none(),
                })
            });
        // ONE cloud target for the whole status read. Each construction mints
        // a fresh worker token and opens its own connection pool, and this
        // function performs six-plus cloud round trips (account state, the
        // full control chain, GC status, and a per-session status call in each
        // of two loops). Building a target per read made a single status take
        // 193 seconds on a live account — past every operator's patience and
        // most tool timeouts, so the only operator surface went dark exactly
        // when the module was busy enough to be worth inspecting. Sharing the
        // target keeps the reads live (status must report what the cloud
        // actually holds, so none of this may be cached) while paying for the
        // credential once.
        let worker_target = enrollment
            .as_ref()
            .and_then(|ks| cloud_worker_target(params, ks));
        let account_state = enrollment
            .as_ref()
            .zip(worker_target.as_ref())
            .and_then(|(ks, target)| target.account_state(ks.account_id).ok());
        let cloud_purged = enrollment.as_ref().is_some_and(|ks| ks.cloud_purged)
            || self
                .store
                .as_ref()
                .and_then(|store| store.cloud_purged().ok())
                .unwrap_or(false);
        let degraded_rotation =
            enrollment
                .as_ref()
                .zip(worker_target.as_ref())
                .and_then(|(ks, target)| {
                    target.get_chain(&ks.account_id, 0).ok().and_then(|wires| {
                        let chain = decode_verified_chain(&wires).ok()?;
                        degraded_rotation_blocker(&chain)
                    })
                });
        let settlement_blockers = account_state
            .as_ref()
            .and_then(|state| {
                state
                    .get("pendingAckSessions")
                    .or_else(|| state.get("pendingAckSet"))
            })
            .cloned()
            .unwrap_or_else(|| json!([]));
        let mut session_blockers = json!({
            "pendingReseedAck": settlement_blockers.clone(),
            "undrainedOutbox": [],
            "forcedRetireEligibility": [],
            "reseedIndexIncomplete": false,
            "reseedIndexMissingAttesters": [],
            "reseedIndexGuidance": serde_json::Value::Null,
            "rootsAttests": [],
            "lastRootsAttest": serde_json::Value::Null,
        });
        if let Some(state) = account_state.as_ref() {
            if state["sessionIndexIncomplete"].as_bool() == Some(true) {
                let missing = state
                    .get("missingSessionRootsAttesters")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                session_blockers["reseedIndexIncomplete"] = json!(true);
                session_blockers["reseedIndexMissingAttesters"] = missing.clone();
                session_blockers["reseedIndexGuidance"] = json!(format!(
                    "GC is frozen until roster devices {missing} attest engram.roots and every attested live session re-registers"
                ));
            }
            if let Some(attests) = state.get("sessionRootsAttests") {
                session_blockers["rootsAttests"] = attests.clone();
            }
            if let Some(attest) = state.get("lastSessionRootsAttest") {
                session_blockers["lastRootsAttest"] = attest.clone();
            }
            if let Some(blockers) = state.get("outboxBlockers") {
                session_blockers["undrainedOutbox"] = blockers.clone();
            }
            if let (Some(ks), Some(target), Some(sessions)) = (
                enrollment.as_ref(),
                worker_target.as_ref(),
                state["sessions"].as_array(),
            ) {
                // ONE session_status call per live session. These two blockers
                // were previously computed in separate passes, so every live
                // session paid for two identical round trips returning the same
                // document — the per-session half of the 193-second status read.
                let mut forced = Vec::new();
                let mut undrained = Vec::new();
                for session in sessions
                    .iter()
                    .filter(|session| session["state"].as_str() == Some("live"))
                {
                    let Some(session_ref) = session["sessionRef"].as_str().map(str::to_owned)
                    else {
                        continue;
                    };
                    let Some(session_id) = hex_to_16(&session_ref) else {
                        continue;
                    };
                    let Ok(status) = target.session_status(ks.account_id, session_id) else {
                        continue;
                    };
                    let lease_state = status["leaseState"].as_str().unwrap_or_default();
                    if let Some(expiry) = status["expiryDoMs"].as_u64() {
                        if lease_state != "active" && expiry != 0 {
                            forced.push(json!({
                                "sessionRef": session_ref,
                                "eligibleAtDoMs": expiry.saturating_add(engram_core::cloud::session_gateway::FORCE_RETIRE_DELAY_MS),
                            }));
                        }
                    }
                    let last_settled = session["lastSettledTokenSeq"].as_u64().unwrap_or(0);
                    if let Some(token_seq) = status["tokenSeq"].as_u64() {
                        if token_seq > last_settled {
                            undrained.push(json!({
                                "sessionRef": session_ref,
                                "lastSettledTokenSeq": last_settled,
                                "tokenSeq": token_seq,
                            }));
                        }
                    }
                }
                session_blockers["forcedRetireEligibility"] = json!(forced);
                session_blockers["undrainedOutbox"] = json!(undrained);
            }
        }

        let gc = match (enrollment.as_ref(), worker_target.as_ref()) {
            (Some(keystore), Some(target)) => match target.gc_status() {
                Ok(status) => json!({
                    "configured": true,
                    "alert": status.gc_alert,
                    "pendingR2Deletes": status.pending_r2_deletes,
                        "retentionN": status.retention_n,
                        "retentionWindow": status.retention_n,
                        "retentionMigrationPending": status.retention_migration_pending,
                        "registryIncomplete": status.registry_incomplete,
                        "retirementEligible": status.retirement_eligible,
                        "retirementQuarantined": status.retirement_quarantined,
                        "eligibleCount": status.retirement_eligible,
                        "quarantinedCount": status.retirement_quarantined,
                        "retirementDeletesPending": status.retirement_deletes_pending,
                        "retirement_deletes_pending": status.retirement_deletes_pending,
                        "quarantines": status.quarantines,
                    "wal": wal.clone(),
                    "lastSweeps": last_sweeps.clone(),
                    "previewWalk": preview_walk.clone(),
                }),
                Err(error) => json!({
                        "configured": true,
                        "error": format!("{error:?}"),
                        "account": hex16(&keystore.account_id),
                        "retentionN": 0,
                        "retentionWindow": 0,
                        "retentionMigrationPending": false,
                        "registryIncomplete": [],
                        "retirementEligible": 0,
                        "retirementQuarantined": 0,
                        "eligibleCount": 0,
                        "quarantinedCount": 0,
                        "retirementDeletesPending": 0,
                        "retirement_deletes_pending": 0,
                        "wal": wal.clone(),
                        "lastSweeps": last_sweeps.clone(),
                        "previewWalk": preview_walk.clone(),
                }),
            },
            _ => json!({
                "configured": false,
                "retentionN": 0,
                "retentionWindow": 0,
                "retentionMigrationPending": false,
                "registryIncomplete": [],
                "retirementEligible": 0,
                "retirementQuarantined": 0,
                "eligibleCount": 0,
                "quarantinedCount": 0,
                "retirementDeletesPending": 0,
                "retirement_deletes_pending": 0,
                "wal": wal.clone(),
                "lastSweeps": last_sweeps,
            }),
        };

        let mut last_generation = latest.as_ref().map(|(seq, _, published)| {
            json!({
                "generation": seq,
                "published": published,
                "capturedUnix": last_capture_unix,
            })
        });
        if let (Some(reason), Some(last_generation)) = (rechunk_reason, last_generation.as_mut()) {
            if let Some(object) = last_generation.as_object_mut() {
                object.insert("rechunkReason".into(), json!(reason));
            }
        }

        json!({
            "enrolled": enrollment.is_some(),
            "cloudPurged": cloud_purged,
            "account": enrollment.as_ref().map(|k| hex16(&k.account_id)),
            "devicePseudonym": enrollment.as_ref().map(|k| hex16(&k.device_pseudonym)),
            "lastGeneration": last_generation,
            "staleness": staleness,
            "captureRefusal": capture_refusal,
            "pageDbFragmentation": page_db_fragmentation,
            "uncapturableEntries": uncapturable_entry_count,
            "unprotectedModules": unprotected_modules,
            "invalidDescriptors": invalid_descriptor_count,
            "fleet": fleet,
            "excludedEntries": excluded,
            "gc": gc,
            "saturationAlarm": saturation_alarm,
            "settlementBlockers": settlement_blockers,
            "sessionBlockers": session_blockers,
            "storeReady": self.store.is_some(),
            "lifecycleBlockers": degraded_rotation.into_iter().collect::<Vec<_>>(),
            "stage": {
                "backup": if cloud_purged {
                    "purged_local_only"
                } else {
                    match (&enrollment, &latest) {
                        (None, _) => "not_enrolled",
                        (Some(_), Some((_, _, true))) => "cloud_backed",
                        (Some(_), _) => "enrolled_local_only",
                    }
                },
                "resume": if generation_stats.staged_unpublished > 0 {
                    "backup.publish"
                } else {
                    "nothing_to_publish"
                },
            },
        })
    }

    fn retention_set(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::GarbageCollection)?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let retention_n = params["retentionN"]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .ok_or((
                "invalid_request".into(),
                "retentionN must be an integer in the range 0..=8".into(),
            ))?;
        if retention_n > engram_core::cloud::gateway::MAX_RETENTION_N {
            return Err((
                "invalid_request".into(),
                "retentionN must be in the range 0..=8".into(),
            ));
        }
        let target = cloud_target(params).ok_or((
            "cloud_unconfigured".into(),
            "workerUrl and accountJwt are required".into(),
        ))?;
        signed_op_fresh(self, &target, kf, |target, current| {
            target.retention_set(
                current.account_id,
                current.device_seed,
                current.control_head,
                retention_n,
            )
        })
    }

    fn rescue(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Rescue)?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let device = params["device"].as_str().and_then(hex_to_16).ok_or((
            "invalid_request".into(),
            "device must be 16-byte hex".into(),
        ))?;
        let rank = params["rank"].as_u64().ok_or((
            "invalid_request".into(),
            "rank must be an unsigned integer".into(),
        ))?;
        let manifest_id = params["manifestId"].as_str().and_then(hex_to_16).ok_or((
            "invalid_request".into(),
            "manifestId must be 16-byte hex".into(),
        ))?;
        let target = cloud_target(params).ok_or((
            "cloud_unconfigured".into(),
            "workerUrl and accountJwt are required".into(),
        ))?;
        signed_op_fresh(self, &target, kf, |target, current| {
            target.manifest_rescue(
                current.account_id,
                current.device_seed,
                current.control_head,
                device,
                rank,
                manifest_id,
            )
        })
    }

    fn retire(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::GarbageCollection)?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let target = cloud_target(params)
            .ok_or(("cloud_unconfigured".into(), "workerUrl is required".into()))?;
        sync_and_mint(self, &target, kf)?;
        self.retire_registry(&target, params)
    }

    /// `engram.enroll` — the §2.5 genesis ceremony, local half: mint
    /// everything, persist the keystore, return the recovery code +
    /// genesis artifacts. The account identity is ADOPTED from the
    /// CKCRED account JWT's `sub` (the account ULID): the Worker edge
    /// binds every operation to `sub == account`, so a self-minted id
    /// could never write. `localOnly: true` (tests/dev, no cloud)
    /// self-mints explicitly instead.
    fn enroll(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let Some(kf) = self.keystore.as_ref() else {
            return Err((
                "no_storage".into(),
                "no managed storage: keystore has no home".into(),
            ));
        };
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let _ceremony_guard = GENESIS_CEREMONY_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = store.pending_recovery_confirm().map_err(store_error)?;
        if let Some(ks) = kf
            .load()
            .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?
        {
            if ks.genesis_recovery_confirmed {
                if pending
                    .as_ref()
                    .is_some_and(|row| row.account_id == ks.account_id && row.key_epoch == 0)
                {
                    store
                        .clear_pending_recovery_confirm()
                        .map_err(store_error)?;
                }
                return Err(("already_enrolled".into(), "this device already holds a confirmed enrollment; unenroll is an explicit destructive operation".into()));
            }
            return match pending {
                Some(ref row) if row.account_id == ks.account_id && row.key_epoch == 0 => {
                    pending_genesis_response(&ks, row)
                }
                Some(_) => Err((
                    "already_enrolled".into(),
                    "this device already holds an enrollment with a different recovery confirmation pending".into(),
                )),
                None => Err((
                    "recovery_confirmation_pending".into(),
                    "this legacy enrollment has no journalled derivation seed, so its recovery code cannot be displayed again; confirm only from the originally recorded code"
                        .into(),
                )),
            };
        }

        // A pending row without a keystore has no durable wrapper to preserve.
        // It is the harmless pre-commit side of a crashed ceremony, so a fresh
        // attempt may replace it before choosing its own device-keyed material.
        if pending.is_some() {
            store
                .clear_pending_recovery_confirm()
                .map_err(store_error)?;
        }
        let adopted_account = if params["localOnly"].as_bool() == Some(true) {
            None
        } else {
            let jwt = params["accountJwt"]
                .as_str()
                .map(str::to_string)
                .or_else(|| {
                    let cfg = config::load(&config::default_path()?).ok().flatten()?;
                    config::read_jwt(&cfg.jwt_path?).ok()
                })
                .ok_or((
                    "account_jwt_required".into(),
                    "enrollment adopts the CKCRED account identity from the account JWT; \
                     pass accountJwt (or configure jwtPath), or set localOnly:true for a \
                     cloud-less enrollment"
                        .into(),
                ))?;
            Some(account_id_from_jwt_sub(&jwt)?)
        };
        let rand = |n: usize| {
            let mut value = vec![0u8; n];
            getrandom::getrandom(&mut value).expect("OS CSPRNG");
            value
        };
        let to16 = |value: Vec<u8>| -> [u8; 16] { value.try_into().unwrap() };
        let to32 = |value: Vec<u8>| -> [u8; 32] { value.try_into().unwrap() };
        let account_id = adopted_account.unwrap_or_else(|| to16(rand(16)));
        let keyset_id = to16(rand(16));
        let device_seed = to32(rand(32));
        let derivation_seed = to32(rand(32));
        let code = derive_device_keyed_bytes(
            GENESIS_DERIVATION_CONTEXT,
            &device_seed,
            &account_id,
            &keyset_id,
            &derivation_seed,
            0,
            b"recovery-code",
        );
        let entropy = engram_core::account::GenesisEntropy {
            bmk: to32(rand(32)),
            device_seed,
            recovery_seed: to32(rand(32)),
            code,
            device_pseudonym: to16(rand(16)),
            keyset_id,
            wrapper_salt: to16(rand(16)),
            wrapper_nonce: rand(24).try_into().unwrap(),
            locator_salt: to32(rand(32)),
        };
        let device_pseudonym = entropy.device_pseudonym;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_micros() as u64)
            .unwrap_or(0);
        let out = engram_core::account::create_account(
            account_id,
            entropy,
            engram_core::wrapper::ArgonParams::default(),
            ts,
        )
        .map_err(|error| {
            (
                "ceremony_failed".into(),
                format!("genesis ceremony: {error:?}"),
            )
        })?;
        let normalized =
            engram_core::wrapper::normalize_code(&out.recovery_code).map_err(|error| {
                (
                    "ceremony_failed".into(),
                    format!("recovery code: {error:?}"),
                )
            })?;
        let pending = engram_store::PendingRecoveryConfirm {
            account_id,
            code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
            key_epoch: 0,
            derivation_seed: Some(derivation_seed),
        };

        // During enrollment, SQLite records only a non-secret PRF input;
        // the keystore's device seed supplies the key for deriving the code.
        // The pending row must commit first so a crash after the keystore write
        // can reproduce the exact code needed to open the durable wrapper.
        store
            .put_pending_recovery_confirm(&pending)
            .map_err(store_error)?;
        let control_head = engram_core::control::record_hash(&out.genesis);
        kf.store_genesis(&out, account_id, keyset_id, device_pseudonym, control_head)
            .map_err(|error| {
                (
                    "keystore_failed".into(),
                    format!("persisting keystore: {error:?}"),
                )
            })?;
        let ks = kf
            .load()
            .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?
            .ok_or((
                "keystore_failed".into(),
                "persisted enrollment disappeared".into(),
            ))?;
        pending_genesis_response(&ks, &pending)
    }
    fn enroll_request(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if self.enrollment().is_some() {
            return Err((
                "already_enrolled".into(),
                "this device already holds an enrollment".into(),
            ));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let account_id = params["accountId"].as_str().and_then(hex_to_16).ok_or((
            "invalid_request".into(),
            "accountId must be 32 hex chars".into(),
        ))?;
        if let Some(pending) = store.pending_enrollment().map_err(store_error)? {
            if pending.account_id == account_id {
                return Ok(json!({
                    "account": hex16(&account_id),
                    "requestBlob": engram_core::jwt::b64url_encode(&pending.request_blob),
                    "requestDigest": engram_core::jwt::b64url_encode(&pending.request_digest),
                    "detail": "an enrollment request is already active; resume with this request blob",
                }));
            }
            return Err((
                "enrollment_pending".into(),
                "an enrollment request is already active for another account".into(),
            ));
        }
        let mut device_seed = [0u8; 32];
        let mut ephemeral_secret = [0u8; 32];
        getrandom::getrandom(&mut device_seed)
            .map_err(|e| ("entropy_failed".into(), e.to_string()))?;
        getrandom::getrandom(&mut ephemeral_secret)
            .map_err(|e| ("entropy_failed".into(), e.to_string()))?;
        let device_key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
        let ephemeral = x25519_dalek::StaticSecret::from(ephemeral_secret);
        let request = engram_core::enrollment::EnrollmentRequest::new(
            account_id,
            device_key.verifying_key().to_bytes(),
            x25519_dalek::PublicKey::from(&ephemeral).to_bytes(),
        );
        let request_blob = request.encode();
        let digest = engram_core::enrollment::EnrollmentRequest::digest(&request_blob);
        store
            .put_pending_enrollment(&engram_store::PendingEnrollmentRow {
                account_id,
                request_digest: digest,
                request_blob: request_blob.clone(),
                ephemeral_secret,
                device_seed,
            })
            .map_err(store_error)?;
        Ok(json!({
            "account": hex16(&account_id),
            "requestBlob": engram_core::jwt::b64url_encode(&request_blob),
            "requestDigest": engram_core::jwt::b64url_encode(&digest),
            "detail": "copy this request blob to an enrolled device; it will return a challenge SAS",
        }))
    }

    fn enroll_challenge(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let ks = self.enrollment().ok_or((
            "not_enrolled".into(),
            "an enrolled device must issue the enrollment challenge".into(),
        ))?;
        let request_blob = decode_blob(params, "requestBlob")?;
        let request = engram_core::enrollment::EnrollmentRequest::decode(&request_blob)
            .map_err(|e| ("invalid_request".into(), format!("request blob: {e}")))?;
        if request.account_id != ks.account_id {
            return Err((
                "account_mismatch".into(),
                "request belongs to another account".into(),
            ));
        }
        let request_digest = engram_core::enrollment::EnrollmentRequest::digest(&request_blob);
        if let Some(existing) = store
            .enrollment_challenge_for_request(request_digest)
            .map_err(store_error)?
        {
            let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let material = engram_core::enrollment::build_challenge(
                &existing.request_blob,
                device_key.verifying_key().to_bytes(),
                existing.responder_ephemeral_secret,
            )
            .map_err(|e| {
                (
                    "challenge_invalid".into(),
                    format!("persisted challenge: {e}"),
                )
            })?;
            if material.challenge_wire != existing.challenge_blob
                || material.transcript_hash != existing.transcript_hash
            {
                return Err((
                    "challenge_invalid".into(),
                    "persisted challenge cannot be re-derived".into(),
                ));
            }
            return Ok(json!({
                "account": hex16(&request.account_id),
                "challengeId": engram_core::jwt::b64url_encode(&existing.challenge_id),
                "challengeBlob": engram_core::jwt::b64url_encode(&existing.challenge_blob),
                "sas": material.sas,
                "sasDisplay": material.sas_display(),
                "detail": "resume by comparing this persisted SAS with the new device",
            }));
        }
        let mut responder_ephemeral_secret = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *responder_ephemeral_secret)
            .map_err(|e| ("entropy_failed".into(), e.to_string()))?;
        let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let material = engram_core::enrollment::build_challenge(
            &request_blob,
            device_key.verifying_key().to_bytes(),
            *responder_ephemeral_secret,
        )
        .map_err(|e| ("challenge_rejected".into(), format!("{e}")))?;
        let now = (now_micros() / 1_000_000) as i64;
        store
            .put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
                challenge_id: material.challenge_digest,
                account_id: request.account_id,
                request_digest: engram_core::enrollment::EnrollmentRequest::digest(&request_blob),
                request_blob: request_blob.clone(),
                challenge_blob: material.challenge_wire.clone(),
                responder_ephemeral_secret: *responder_ephemeral_secret,
                transcript_hash: material.transcript_hash,
                responder_signing_public: device_key.verifying_key().to_bytes(),
                created_at: now,
                expires_at: now + 15 * 60,
            })
            .map_err(store_error)?;
        Ok(json!({
            "account": hex16(&request.account_id),
            "challengeId": engram_core::jwt::b64url_encode(&material.challenge_digest),
            "challengeBlob": engram_core::jwt::b64url_encode(&material.challenge_wire),
            "sas": material.sas,
            "sasDisplay": material.sas_display(),
            "detail": "compare this SAS with the new device before confirming enrollment",
        }))
    }

    fn enroll_approve(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if params["confirm"].as_bool() != Some(true) {
            return Err((
                "confirmation_required".into(),
                "confirm:true is required only after both devices display the same SAS".into(),
            ));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let ks = self.enrollment().ok_or((
            "not_enrolled".into(),
            "an enrolled device must approve this enrollment".into(),
        ))?;
        let challenge_id = decode_fixed_blob(params, "challengeId")?;

        // A confirmed intent is the only resumability proof.  Do not infer
        // intent from roster membership: a crash can leave a roster record
        // committed before the approval blob reaches the new device.
        let existing_intent = store.enrollment_intent(challenge_id).map_err(store_error)?;
        let intent = if let Some(intent) = existing_intent {
            if intent.account_id != ks.account_id {
                return Err((
                    "account_mismatch".into(),
                    "persisted enrollment intent belongs to another account".into(),
                ));
            }
            let request_digest =
                engram_core::enrollment::EnrollmentRequest::digest(&intent.request_blob);
            let challenge_digest =
                engram_core::enrollment::EnrollmentChallenge::digest(&intent.challenge_blob);
            let transcript_hash = engram_core::enrollment::transcript_hash(
                &intent.request_blob,
                &intent.challenge_blob,
            )
            .map_err(|e| {
                (
                    "intent_invalid".into(),
                    format!("persisted transcript: {e}"),
                )
            })?;
            if intent.challenge_id != challenge_digest
                || intent.request_digest != request_digest
                || intent.transcript_hash != transcript_hash
            {
                return Err((
                    "intent_invalid".into(),
                    "persisted enrollment intent does not match its immutable blobs".into(),
                ));
            }
            intent
        } else {
            let challenge = store
                .enrollment_challenge(challenge_id)
                .map_err(store_error)?
                .ok_or((
                    "enrollment_expired".into(),
                    "the enrollment challenge is missing or expired".into(),
                ))?;
            let request =
                engram_core::enrollment::EnrollmentRequest::decode(&challenge.request_blob)
                    .map_err(|e| ("invalid_request".into(), format!("persisted request: {e}")))?;
            let parsed_challenge =
                engram_core::enrollment::EnrollmentChallenge::decode(&challenge.challenge_blob)
                    .map_err(|e| {
                        (
                            "challenge_invalid".into(),
                            format!("persisted challenge: {e}"),
                        )
                    })?;
            if engram_core::enrollment::EnrollmentChallenge::digest(&challenge.challenge_blob)
                != challenge.challenge_id
                || parsed_challenge.request_digest
                    != engram_core::enrollment::EnrollmentRequest::digest(&challenge.request_blob)
                || challenge.transcript_hash
                    != engram_core::enrollment::transcript_hash(
                        &challenge.request_blob,
                        &challenge.challenge_blob,
                    )
                    .map_err(|e| ("challenge_invalid".into(), format!("transcript: {e}")))?
            {
                return Err((
                    "challenge_invalid".into(),
                    "persisted challenge transcript does not match its request".into(),
                ));
            }
            if parsed_challenge.responder_signing_public
                != ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
                    .verifying_key()
                    .to_bytes()
            {
                return Err((
                    "challenge_invalid".into(),
                    "challenge was not issued by this device".into(),
                ));
            }
            let Some(target) = cloud_target(params) else {
                return Err((
                    "cloud_required".into(),
                    "enrollment approval requires the cloud control plane".into(),
                ));
            };
            let wires = target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)?;
            if wires.is_empty() {
                return Err((
                    "genesis_unresolved".into(),
                    "enrollment is refused until genesis is resolved".into(),
                ));
            }
            let chain = decode_verified_chain(&wires)?;
            let roster = engram_core::control::verify_chain(&chain)
                .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
            if roster.account_id != ks.account_id {
                return Err((
                    "account_mismatch".into(),
                    "served control chain names another account".into(),
                ));
            }
            // A key already in the roster with NO persisted intent is not a
            // resumable ceremony (amendment E: never infer intent from roster
            // membership). Refuse before any append — re-appending would be a
            // duplicate ROSTER_ADD, and without the persisted intent this
            // ceremony cannot prove it authored the existing record, so it
            // must not re-deliver a transfer either.
            if roster
                .devices
                .contains_key(&request.initiator_signing_public)
            {
                return Err((
                    "already_enrolled".into(),
                    "this device key is already on the roster and no matching enrollment intent \
                     exists to resume; start a fresh enrollment"
                        .into(),
                ));
            }
            let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let pseudonym = fresh_pseudonym(&roster.devices);
            let add = engram_core::control::sign_record(
                roster.head,
                roster.head_seq + 1,
                &device_key,
                engram_core::control::RecordBody::RosterAdd {
                    new_pubkey: request.initiator_signing_public,
                    device_pseudonym: pseudonym,
                    ts: now_micros(),
                },
            );
            let now = (now_micros() / 1_000_000) as i64;
            let intent = engram_store::EnrollmentIntentRow {
                challenge_id,
                account_id: ks.account_id,
                request_digest: engram_core::enrollment::EnrollmentRequest::digest(
                    &challenge.request_blob,
                ),
                request_blob: challenge.request_blob.clone(),
                challenge_blob: challenge.challenge_blob.clone(),
                responder_ephemeral_secret: challenge.responder_ephemeral_secret,
                transcript_hash: challenge.transcript_hash,
                responder_signing_public: parsed_challenge.responder_signing_public,
                initiator_signing_public: request.initiator_signing_public,
                initiator_ephemeral_public: request.initiator_ephemeral_public,
                expected_head: roster.head,
                expected_seq: roster.head_seq,
                new_pseudonym: pseudonym,
                record_wire: engram_core::control::record_to_bytes(&add),
                created_at: now,
                expires_at: now + 15 * 60,
            };
            store.put_enrollment_intent(&intent).map_err(store_error)?;
            intent
        };

        let Some(target) = cloud_target(params) else {
            return Err((
                "cloud_required".into(),
                "enrollment approval requires the cloud control plane".into(),
            ));
        };
        let wires = target
            .get_chain(&ks.account_id, 0)
            .map_err(cloud_route_error)?;
        let chain = decode_verified_chain(&wires)?;
        let roster = engram_core::control::verify_chain(&chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        if roster.account_id != ks.account_id {
            return Err((
                "account_mismatch".into(),
                "served control chain names another account".into(),
            ));
        }
        let intended = engram_core::control::record_from_bytes(&intent.record_wire).ok_or((
            "intent_invalid".into(),
            "persisted ROSTER_ADD is undecodable".into(),
        ))?;
        let committed = chain
            .iter()
            .any(|record| engram_core::control::record_to_bytes(record) == intent.record_wire);
        if !committed {
            if roster.head != intent.expected_head || roster.head_seq != intent.expected_seq {
                return Err((
                    "enrollment_conflict".into(),
                    "the confirmed enrollment intent no longer names the cloud head".into(),
                ));
            }
            let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            target
                .control_append(
                    ks.account_id,
                    &device_key,
                    intent.expected_head,
                    intent.record_wire.clone(),
                )
                .map_err(cloud_route_error)?;
        }
        let fresh_wires = target
            .get_chain(&ks.account_id, 0)
            .map_err(cloud_route_error)?;
        let fresh_chain = decode_verified_chain(&fresh_wires)?;
        if !fresh_chain
            .iter()
            .any(|record| engram_core::control::record_to_bytes(record) == intent.record_wire)
        {
            return Err((
                "enrollment_conflict".into(),
                "the intended ROSTER_ADD is not present in the cloud chain".into(),
            ));
        }
        let fresh_roster = engram_core::control::verify_chain(&fresh_chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        let intended_new_key = match intended.body {
            engram_core::control::RecordBody::RosterAdd { new_pubkey, .. } => new_pubkey,
            _ => {
                return Err((
                    "intent_invalid".into(),
                    "enrollment intent is not a ROSTER_ADD".into(),
                ))
            }
        };
        if fresh_roster.devices.get(&intended_new_key) != Some(&intent.new_pseudonym) {
            return Err((
                "enrollment_conflict".into(),
                "the committed ROSTER_ADD has unexpected roster data".into(),
            ));
        }
        kf.advance_control_root_with_roster(
            fresh_roster.head,
            fresh_roster.head_seq,
            fresh_roster
                .devices
                .iter()
                .map(|(pk, ps)| (*pk, *ps))
                .collect(),
        )
        .map_err(|e| ("keystore_failed".into(), format!("{e:?}")))?;
        let data_root = local_root_set(store)?
            .canonical_bytes()
            .map_err(|e| ("roots_invalid".into(), format!("{e:?}")))?;
        let transfer = engram_core::enrollment::EnrollmentTransfer {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            bmks: ks.bmks.clone(),
            genesis_wire: fresh_chain
                .first()
                .map(engram_core::control::record_to_bytes)
                .unwrap_or_default(),
            control_records: fresh_chain
                .iter()
                .map(engram_core::control::record_to_bytes)
                .collect(),
            last_data_root: data_root,
            last_control_root: fresh_roster.head,
            token_roots: local_token_roots(store).map_err(store_error)?,
            retired_terminal_roots: local_retired_roots(store).map_err(store_error)?,
        };
        let approve_blob = engram_core::enrollment::seal_approve_blob(
            &intent.request_blob,
            &intent.challenge_blob,
            intent.responder_ephemeral_secret,
            &transfer,
        )
        .map_err(|e| ("transfer_failed".into(), format!("{e}")))?;
        Ok(json!({
            "account": hex16(&ks.account_id),
            "devicePseudonym": hex16(&intent.new_pseudonym),
            "challengeId": engram_core::jwt::b64url_encode(&intent.challenge_id),
            "approveBlob": engram_core::jwt::b64url_encode(&approve_blob),
            "detail": "copy this approval blob back to the new device; it is bound to the displayed challenge",
        }))
    }

    fn enroll_complete(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if self.enrollment().is_some() {
            return Err((
                "already_enrolled".into(),
                "this device already holds an enrollment".into(),
            ));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let pending = store.pending_enrollment().map_err(store_error)?.ok_or((
            "enrollment_missing".into(),
            "no pending enrollment request".into(),
        ))?;
        let request = engram_core::enrollment::EnrollmentRequest::decode(&pending.request_blob)
            .map_err(|e| ("enrollment_invalid".into(), format!("pending request: {e}")))?;
        if engram_core::enrollment::EnrollmentRequest::digest(&pending.request_blob)
            != pending.request_digest
        {
            return Err((
                "enrollment_invalid".into(),
                "pending request digest changed".into(),
            ));
        }
        let challenge_blob = decode_blob(params, "challengeBlob")?;
        let challenge = engram_core::enrollment::open_challenge(
            &pending.request_blob,
            pending.ephemeral_secret,
            &challenge_blob,
        )
        .map_err(|e| ("challenge_rejected".into(), format!("challenge: {e}")))?;
        let Some(approve_blob_value) = params["approveBlob"].as_str() else {
            return Ok(json!({
                "challengeId": engram_core::jwt::b64url_encode(&challenge.challenge_digest),
                "sas": challenge.sas,
                "sasDisplay": challenge.sas_display(),
                "detail": "compare this SAS with the approver before submitting the approval blob",
            }));
        };
        let approve_blob = engram_core::jwt::b64url_decode(approve_blob_value).ok_or((
            "invalid_request".into(),
            "approveBlob is not valid base64url".into(),
        ))?;
        let transfer = engram_core::enrollment::open_approve_blob(
            &pending.request_blob,
            pending.ephemeral_secret,
            &challenge_blob,
            &approve_blob,
        )
        .map_err(|e| {
            (
                "transfer_rejected".into(),
                format!("approval authentication: {e}"),
            )
        })?;
        if challenge.transcript_hash
            != engram_core::enrollment::transcript_hash(&pending.request_blob, &challenge_blob)
                .map_err(|e| ("challenge_invalid".into(), format!("transcript: {e}")))?
        {
            return Err((
                "challenge_invalid".into(),
                "challenge transcript changed during approval".into(),
            ));
        }
        if transfer.account_id != pending.account_id || transfer.keyset_id == [0u8; 16] {
            return Err((
                "transfer_invalid".into(),
                "approval account or keyset binding failed".into(),
            ));
        }
        let device_key = ed25519_dalek::SigningKey::from_bytes(&pending.device_seed);
        if request.initiator_signing_public != device_key.verifying_key().to_bytes() {
            return Err((
                "enrollment_invalid".into(),
                "pending signing key does not match request".into(),
            ));
        }
        let transferred_chain = decode_verified_chain(&transfer.control_records)?;
        let transferred_roster = engram_core::control::verify_chain(&transferred_chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        let genesis_wire = transferred_chain
            .first()
            .map(engram_core::control::record_to_bytes)
            .ok_or(("chain_invalid".into(), "empty control chain".into()))?;
        if transfer.genesis_wire != genesis_wire
            || transfer.last_control_root != transferred_roster.head
        {
            return Err((
                "chain_invalid".into(),
                "transfer genesis or control root does not match the verified chain".into(),
            ));
        }
        if transferred_roster.account_id != transfer.account_id
            || transferred_roster.keyset_id != transfer.keyset_id
        {
            return Err((
                "account_mismatch".into(),
                "transferred chain identity does not match the transfer".into(),
            ));
        }

        // The approver is not a trust anchor for the control chain.  Fetch the
        // account chain from the cloud and require the transferred chain to be
        // its exact prefix; a valid-looking shadow/forked chain is rejected.
        let target = cloud_target(params).ok_or((
            "cloud_required".into(),
            "enrollment completion requires the cloud control plane".into(),
        ))?;
        let cloud_wires = target
            .get_chain(&pending.account_id, 0)
            .map_err(cloud_route_error)?;
        let cloud_chain = decode_verified_chain(&cloud_wires)?;
        if cloud_chain.len() < transferred_chain.len()
            || transferred_chain
                .iter()
                .zip(cloud_chain.iter())
                .any(|(left, right)| {
                    engram_core::control::record_to_bytes(left)
                        != engram_core::control::record_to_bytes(right)
                })
        {
            return Err((
                "chain_fork".into(),
                "approval chain is not a prefix of the cloud-served control chain".into(),
            ));
        }
        let cloud_roster = engram_core::control::verify_chain(&cloud_chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        if cloud_roster.account_id != pending.account_id
            || cloud_roster.keyset_id != transfer.keyset_id
        {
            return Err((
                "account_mismatch".into(),
                "cloud chain identity does not match the enrollment".into(),
            ));
        }
        engram_core::account::verify_transferred_bmks(&cloud_roster, &transfer.bmks)
            .map_err(|e| ("bmk_mismatch".into(), format!("{e:?}")))?;
        let device_pseudonym = cloud_roster
            .devices
            .get(&device_key.verifying_key().to_bytes())
            .copied()
            .ok_or((
                "enrollment_rejected".into(),
                "the cloud control chain does not contain this device at its head".into(),
            ))?;
        engram_core::roots::RootSet::decode(&transfer.last_data_root).map_err(|e| {
            (
                "roots_invalid".into(),
                format!("transferred data roots: {e:?}"),
            )
        })?;
        let ks = keystore::Keystore {
            account_id: transfer.account_id,
            keyset_id: transfer.keyset_id,
            device_pseudonym,
            device_seed: pending.device_seed,
            pending_device_seed: None,
            bmks: transfer.bmks.clone(),
            wrapper_locator: cloud_roster.wrapper_locator,
            control_head: cloud_roster.head,
            control_seq: cloud_roster.head_seq,
            genesis_wire,
            wrapper_wire: Vec::new(),
            roster_devices: cloud_roster
                .devices
                .iter()
                .map(|(pk, ps)| (*pk, *ps))
                .collect(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
        };
        kf.store_recovered(&ks)
            .map_err(|e| ("keystore_failed".into(), format!("{e:?}")))?;
        store
            .put_root_set(&transfer.last_data_root)
            .map_err(store_error)?;
        store
            .clear_pending_enrollment(pending.request_digest)
            .map_err(store_error)?;
        Ok(json!({
            "account": hex16(&transfer.account_id),
            "devicePseudonym": hex16(&device_pseudonym),
            "enrolled": true,
            "epochs": transfer.bmks.iter().map(|(epoch, _)| *epoch).collect::<Vec<_>>(),
            "sas": challenge.sas,
        }))
    }

    fn revoke(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        if params["confirm"].as_bool() != Some(true) {
            return Err((
                "confirmation_required".into(),
                "confirm:true is required".into(),
            ));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let ks = self
            .enrollment()
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        if let Some(wal) = store.rotation_wal().map_err(store_error)? {
            let target = cloud_target(params).ok_or((
                "cloud_required".into(),
                "resuming key rotation requires the cloud control plane".into(),
            ))?;
            let result = self.resume_rotation(&ks, kf, store, &target, wal);
            if result.is_ok() {
                let control_seq = self
                    .enrollment()
                    .ok_or((
                        "keystore_failed".into(),
                        "keystore disappeared after key rotation".into(),
                    ))?
                    .control_seq;
                settle_pending_control_appends(store, control_seq)?;
            }
            return result;
        }
        if let Some(pending) = store.pending_recovery_confirm().map_err(store_error)? {
            let witnesses = store.pending_control_appends().map_err(store_error)?;
            if pending_recovery_reset_witness(&witnesses).is_some() {
                return Err((
                    "recovery_confirmation_pending".into(),
                    "re-enter the recovery code with cloud parameters before using the recovered device"
                        .into(),
                ));
            }
            if pending.key_epoch == 0 {
                return Err((
                    "recovery_confirmation_pending".into(),
                    "confirm the genesis recovery code before rotating account keys".into(),
                ));
            }
            settle_pending_control_appends(store, ks.control_seq)?;
            return pending_rotation_response(&ks, &pending);
        }
        if ks.cloud_purged && cloud_target(params).is_some() {
            return Err((
                "cloud_purged".into(),
                "cloud backups were purged; this operation is local-only".into(),
            ));
        }
        let pseudonym = params["devicePseudonym"]
            .as_str()
            .and_then(hex_to_16)
            .ok_or((
                "invalid_request".into(),
                "devicePseudonym must be 32 hex chars".into(),
            ))?;
        let target = cloud_target(params).ok_or((
            "cloud_credential_failed".into(),
            "revocation requires the cloud control plane".into(),
        ))?;
        // A landed append can move the server past the keystore's head. The
        // durable pending chain is the only safe alternate head to present.
        let mut worker_token_ready = target.ensure_worker_token(&ks).is_ok();
        if !worker_token_ready {
            if let Some(projected) = projected_control_head(store, &ks) {
                worker_token_ready = target.mint_with_projected_head(&ks, projected).is_ok();
            }
        }

        let mut chain = decode_verified_chain(
            &target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)?,
        )?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        // A confirmed revoke removes the target from the current roster. Resume
        // that state only when an exact durable record identifies the operation;
        // its parent roster proves which pseudonym the removed key belonged to.
        let pending_revoke = store
            .pending_control_appends()
            .map_err(store_error)?
            .into_iter()
            .find_map(|(seq, wire)| {
                let record = engram_core::control::record_from_bytes(&wire)?;
                let revoked_pubkey = match record.body {
                    engram_core::control::RecordBody::RosterRevoke { revoked_pubkey, .. } => {
                        revoked_pubkey
                    }
                    _ => return None,
                };
                if record.seq != seq {
                    return None;
                }
                let before = engram_core::control::roster_at(&chain, record.parent).ok()?;
                (before.devices.get(&revoked_pubkey) == Some(&pseudonym)).then_some((
                    record,
                    wire,
                    revoked_pubkey,
                ))
            });
        let revoked_pubkey = pending_revoke
            .as_ref()
            .map(|(_, _, revoked_pubkey)| *revoked_pubkey)
            .or_else(|| {
                roster
                    .devices
                    .iter()
                    .find(|(_, value)| **value == pseudonym)
                    .map(|(key, _)| *key)
            })
            .ok_or((
                "device_not_found".into(),
                "device pseudonym is not in the current roster".into(),
            ))?;
        let current_pubkey = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        if revoked_pubkey == current_pubkey {
            return Err((
                "invalid_request".into(),
                "a remaining device cannot revoke itself".into(),
            ));
        }
        let mut prior_revoke = chain.iter().find_map(|record| match record.body {
            engram_core::control::RecordBody::RosterRevoke {
                revoked_pubkey: key,
                ..
            } if key == revoked_pubkey => Some(record.seq),
            _ => None,
        });
        let witnessed_revoke_landed = pending_revoke.as_ref().is_some_and(|(_, wire, _)| {
            chain
                .iter()
                .any(|record| engram_core::control::record_to_bytes(record) == *wire)
        });

        if prior_revoke.is_none() || (pending_revoke.is_some() && !witnessed_revoke_landed) {
            if !worker_token_ready {
                return Err((
                    "cloud_credential_failed".into(),
                    "revocation requires a worker token".into(),
                ));
            }
            let (revoke, revoke_wire) = if let Some((record, wire, _)) = pending_revoke {
                (record, wire)
            } else {
                let reason_class = params["reasonClass"]
                    .as_u64()
                    .unwrap_or(1)
                    .min(u8::MAX as u64) as u8;
                let record = engram_core::control::sign_record(
                    roster.head,
                    roster.head_seq + 1,
                    &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                    engram_core::control::RecordBody::RosterRevoke {
                        revoked_pubkey,
                        reason_class,
                        ts: now_micros(),
                    },
                );
                let wire = engram_core::control::record_to_bytes(&record);
                // Persist the exact revoke record before sending. If transport
                // fails, this saved record is what identifies the uncertain append.
                store
                    .put_pending_control_append(record.seq, &wire)
                    .map_err(store_error)?;
                (record, wire)
            };
            // Read back after every send outcome. Rotation is permitted only by
            // the verified chain, never by an HTTP success or failure alone.
            let append_error = target
                .control_append(
                    ks.account_id,
                    &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                    revoke.parent,
                    revoke_wire.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));
            let reconciliation = target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)
                .and_then(|wires| {
                    let chain = decode_verified_chain(&wires)?;
                    let roster = engram_core::control::verify_chain(&chain)
                        .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
                    Ok((chain, roster))
                });
            let (fresh_chain, fresh_roster) = reconciliation.map_err(|error| {
                (
                    "revoke_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "ROSTER_REVOKE send was uncertain ({append}) and chain readback failed: {}: {}",
                            error.0, error.1
                        ),
                        None => format!(
                            "ROSTER_REVOKE send succeeded but chain readback failed: {}: {}",
                            error.0, error.1
                        ),
                    },
                )
            })?;
            chain = fresh_chain;
            roster = fresh_roster;
            let landed = chain
                .iter()
                .any(|record| engram_core::control::record_to_bytes(record) == revoke_wire);
            if !landed {
                if roster.head_seq > ks.control_seq {
                    kf.advance_control_root_with_roster(
                        roster.head,
                        roster.head_seq,
                        roster
                            .devices
                            .iter()
                            .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                            .collect(),
                    )
                    .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
                }
                settle_pending_control_appends(store, roster.head_seq)?;
                return Err((
                    "revoke_not_committed".into(),
                    append_error.map_or_else(
                        || {
                            "the server acknowledged ROSTER_REVOKE but verified chain readback did not contain it"
                                .into()
                        },
                        |append| {
                            format!(
                                "ROSTER_REVOKE send failed ({append}) and verified chain readback confirms it did not land"
                            )
                        },
                    ),
                ));
            }
            prior_revoke = Some(revoke.seq);
        }

        let rotation_after = prior_revoke.is_some_and(|seq| {
            chain.iter().any(|record| {
                record.seq > seq
                    && matches!(
                        record.body,
                        engram_core::control::RecordBody::KeyRotate { .. }
                    )
            })
        });
        if params["declineRotation"].as_bool() == Some(true) || rotation_after {
            kf.advance_control_root_with_roster(
                roster.head,
                roster.head_seq,
                roster
                    .devices
                    .iter()
                    .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                    .collect(),
            )
            .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
            settle_pending_control_appends(store, roster.head_seq)?;
            if params["declineRotation"].as_bool() == Some(true) {
                return Ok(json!({
                    "revoked": true,
                    "rotationDeclined": true,
                    "complete": true,
                    "degraded": "revoked device may retain pre-rotation keys; rotate to restore full protection",
                    "controlSeq": roster.head_seq,
                }));
            }
            return Ok(
                json!({ "revoked": true, "rotation": "already_complete", "complete": true }),
            );
        }

        let result = self.rotate_after_revoke(&ks, kf, store, &target, &chain, &roster);
        if result.is_ok() {
            let control_seq = self
                .enrollment()
                .ok_or((
                    "keystore_failed".into(),
                    "keystore disappeared after key rotation".into(),
                ))?
                .control_seq;
            settle_pending_control_appends(store, control_seq)?;
        }
        result
    }

    fn rotate_after_revoke(
        &self,
        ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        chain: &[engram_core::control::ControlRecord],
        roster: &engram_core::control::RosterState,
    ) -> Result<serde_json::Value, (String, String)> {
        let new_epoch = roster
            .key_epoch
            .checked_add(1)
            .ok_or(("rotation_failed".into(), "key epoch is exhausted".into()))?;
        let mut derivation_seed = [0u8; 32];
        getrandom::getrandom(&mut derivation_seed)
            .map_err(|error| ("entropy_failed".into(), error.to_string()))?;
        let derived = derive_rotation_payload(ks, chain, &derivation_seed, new_epoch)?;
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let rotate = engram_core::control::sign_record(
            roster.head,
            roster.head_seq + 1,
            &signer,
            engram_core::control::RecordBody::KeyRotate {
                new_key_epoch: new_epoch,
                new_wrapper_locator: derived.wrapper_locator,
                new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
                new_recovery_authority_pubkey: derived.recovery_authority,
                bmk_commitment: engram_core::control::bmk_commitment(
                    &ks.keyset_id,
                    new_epoch,
                    &derived.bmk,
                ),
                ts: now_micros(),
            },
        );
        let wal = engram_store::RotationWalRow {
            derivation_seed,
            new_epoch,
            control_record: engram_core::control::record_to_bytes(&rotate),
            state: engram_store::RotationWalState::Prepared,
        };
        // The current keystore is a 0600 plaintext custodian, not encryption
        // under a separate device key, so putting a BMK or recovery code in
        // SQLite would create another plaintext secret copy. The WAL stores
        // only a random, non-secret PRF input; reproducing the rotation also
        // requires the device signing seed already held by the keystore.
        store.put_rotation_wal(&wal).map_err(store_error)?;
        drop(derived);
        self.resume_rotation(ks, kf, store, target, wal)
    }

    fn resume_rotation(
        &self,
        ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        mut wal: engram_store::RotationWalRow,
    ) -> Result<serde_json::Value, (String, String)> {
        let mut chain = decode_verified_chain(
            &target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)?,
        )?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        let material = rotation_material_from_wal(ks, &chain, &wal)?;
        let stored = engram_core::control::record_from_bytes(&material.control_record).ok_or((
            "rotation_wal_invalid".into(),
            "stored KEY_ROTATE record is undecodable".into(),
        ))?;
        let mut landed = chain
            .iter()
            .any(|record| engram_core::control::record_to_bytes(record) == material.control_record);

        if !landed && wal.state == engram_store::RotationWalState::Prepared {
            if roster.head != stored.parent || roster.head_seq + 1 != stored.seq {
                kf.advance_control_root_with_roster(
                    roster.head,
                    roster.head_seq,
                    roster
                        .devices
                        .iter()
                        .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                        .collect(),
                )
                .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
                store
                    .clear_rotation_wal(wal.derivation_seed)
                    .map_err(store_error)?;
                return Err((
                    "rotation_conflict".into(),
                    "the prepared KEY_ROTATE no longer names the cloud head; no rotation landed"
                        .into(),
                ));
            }
            target
                .put_wrapper(&material.wrapper_locator, &material.wrapper_wire)
                .map_err(cloud_route_error)?;
            let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            let append_error = target
                .control_append(
                    ks.account_id,
                    &signer,
                    stored.parent,
                    material.control_record.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));

            let readback = target.get_chain(&ks.account_id, 0).map_err(|error| {
                (
                    "rotation_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "KEY_ROTATE send was uncertain ({append}) and chain readback failed: {error:?}"
                        ),
                        None => format!(
                            "KEY_ROTATE send succeeded but chain readback failed: {error:?}"
                        ),
                    },
                )
            })?;
            chain = decode_verified_chain(&readback)?;
            roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            landed = chain.iter().any(|record| {
                engram_core::control::record_to_bytes(record) == material.control_record
            });
            if !landed {
                kf.advance_control_root_with_roster(
                    roster.head,
                    roster.head_seq,
                    roster
                        .devices
                        .iter()
                        .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                        .collect(),
                )
                .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
                return Err((
                    "rotation_not_committed".into(),
                    append_error.unwrap_or_else(|| {
                        "the server acknowledged KEY_ROTATE but readback did not contain it".into()
                    }),
                ));
            }
        }

        if !landed {
            return Err((
                "rotation_wal_invalid".into(),
                "rotation WAL says the record committed, but chain readback does not contain it"
                    .into(),
            ));
        }
        if wal.state == engram_store::RotationWalState::Prepared {
            store
                .advance_rotation_wal(
                    wal.derivation_seed,
                    engram_store::RotationWalState::RecordCommitted,
                )
                .map_err(store_error)?;
            wal.state = engram_store::RotationWalState::RecordCommitted;
        }

        #[cfg(test)]
        {
            let mut crash = ROTATION_CRASH_AFTER_APPEND_ACCOUNT.lock().unwrap();
            if *crash == Some(ks.account_id) {
                *crash = None;
                return Err((
                    "injected_rotation_crash".into(),
                    "rotation stopped after durable append".into(),
                ));
            }
        }

        kf.update_after_rotation(
            wal.new_epoch,
            material.bmk,
            material.wrapper_locator,
            material.wrapper_wire.clone(),
            roster.head,
            roster.head_seq,
            roster
                .devices
                .iter()
                .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                .collect(),
        )
        .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
        let normalized = engram_core::wrapper::normalize_code(&material.code)
            .map_err(|error| ("rotation_failed".into(), format!("{error:?}")))?;
        store
            .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                account_id: ks.account_id,
                code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
                key_epoch: wal.new_epoch,
                derivation_seed: Some(wal.derivation_seed),
            })
            .map_err(store_error)?;
        if wal.state != engram_store::RotationWalState::Applied {
            store
                .advance_rotation_wal(wal.derivation_seed, engram_store::RotationWalState::Applied)
                .map_err(store_error)?;
        }
        store
            .clear_rotation_wal(wal.derivation_seed)
            .map_err(store_error)?;

        Ok(json!({
            "revoked": true,
            "rotation": "landed",
            "keyEpoch": wal.new_epoch,
            "recoveryCode": material.code,
            "complete": false,
            "recoveryConfirmationRequired": true,
            "detail": "type the recovery code again with engram.recovery_confirm before treating rotation as complete",
        }))
    }

    fn recovery_confirm(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _ceremony_guard = GENESIS_CEREMONY_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let value = params["code"]
            .as_str()
            .or_else(|| params["recoveryCode"].as_str())
            .ok_or(("invalid_request".into(), "code is required".into()))?;
        let normalized = engram_core::wrapper::normalize_code(value)
            .map_err(|error| ("recovery_code_invalid".into(), format!("{error:?}")))?;
        let pending = store.pending_recovery_confirm().map_err(store_error)?;
        let ks = kf
            .load()
            .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;

        let Some(pending) = pending else {
            let Some(ks) = ks else {
                return Err((
                    "no_confirmation_pending".into(),
                    "no recovery-code confirmation is pending".into(),
                ));
            };
            if ks.genesis_recovery_confirmed {
                return Err((
                    "no_confirmation_pending".into(),
                    "no recovery-code confirmation is pending".into(),
                ));
            }
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the legacy genesis wrapper; enrollment remains unconfirmed"
                        .into(),
                )
            })?;
            kf.confirm_genesis_recovery(ks.account_id)
                .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
            return Ok(json!({
                "complete": true,
                "keyEpoch": 0,
                "detail": "genesis recovery code confirmed",
            }));
        };

        if *blake3::hash(normalized.as_bytes()).as_bytes() != pending.code_hash {
            return Err((
                "recovery_code_mismatch".into(),
                "recovery code re-entry did not match; recovery remains unconfirmed".into(),
            ));
        }
        let witnesses = store.pending_control_appends().map_err(store_error)?;
        let recovery_reset = pending_recovery_reset_witness(&witnesses);
        if let Some((reset, reset_wire)) = recovery_reset {
            let ks = ks.ok_or((
                "enrollment_state_invalid".into(),
                "recovery confirmation exists without its keystore".into(),
            ))?;
            if ks.account_id != pending.account_id {
                return Err((
                    "enrollment_state_invalid".into(),
                    "recovery confirmation belongs to another account".into(),
                ));
            }
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the recovery wrapper; recovery remains unconfirmed"
                        .into(),
                )
            })?;
            let target = cloud_target(params).ok_or((
                "cloud_required".into(),
                "confirming a recovered device requires workerUrl and accountJwt so its bootstrap key can be replaced"
                    .into(),
            ))?;
            return self.finish_recovery_rekey(
                store,
                kf,
                &target,
                ks,
                reset,
                reset_wire,
                &witnesses,
                pending.key_epoch,
            );
        }

        if pending.key_epoch == 0 {
            let ks = ks.ok_or((
                "enrollment_state_invalid".into(),
                "genesis confirmation exists without its keystore".into(),
            ))?;
            if ks.account_id != pending.account_id {
                return Err((
                    "enrollment_state_invalid".into(),
                    "genesis confirmation belongs to another account".into(),
                ));
            }
            engram_core::wrapper::open_wrapper(
                value,
                &ks.account_id,
                &ks.keyset_id,
                &ks.wrapper_wire,
            )
            .map_err(|_| {
                (
                    "recovery_code_mismatch".into(),
                    "recovery code re-entry did not open the genesis wrapper; enrollment remains unconfirmed"
                        .into(),
                )
            })?;
            // Write the durable confirmation marker first. If SQLite cleanup
            // fails, re-entry is idempotent and can finish deleting the row.
            kf.confirm_genesis_recovery(ks.account_id)
                .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
        }
        store
            .clear_pending_recovery_confirm()
            .map_err(store_error)?;
        Ok(json!({
            "complete": true,
            "keyEpoch": pending.key_epoch,
            "detail": if pending.key_epoch == 0 {
                "genesis recovery code confirmed"
            } else {
                "revocation and key rotation confirmed"
            },
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_recovery_rekey(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        target: &cloud::CloudTarget,
        ks: keystore::Keystore,
        reset: engram_core::control::ControlRecord,
        reset_wire: Vec<u8>,
        witnesses: &[(u64, Vec<u8>)],
        key_epoch: u32,
    ) -> Result<serde_json::Value, (String, String)> {
        let (bootstrap_pubkey, pseudonym) = match reset.body {
            engram_core::control::RecordBody::RecoveryReset {
                new_device_pubkey,
                device_pseudonym,
                ..
            } => (new_device_pubkey, device_pseudonym),
            _ => unreachable!("caller selected a RECOVERY_RESET"),
        };
        if ks.device_pseudonym != pseudonym {
            return Err((
                "recovery_rekey_invalid".into(),
                "the recovery witness pseudonym does not match the keystore".into(),
            ));
        }

        let mut chain = decode_verified_chain(
            &target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)?,
        )?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        if !chain
            .iter()
            .any(|record| engram_core::control::record_to_bytes(record) == reset_wire)
        {
            return Err((
                "recovery_reset_conflict".into(),
                "the exact witnessed RECOVERY_RESET is absent from the verified chain".into(),
            ));
        }

        let witnessed_rekey = witnesses.iter().find_map(|(seq, wire)| {
            let record = engram_core::control::record_from_bytes(wire)?;
            let matches_reset = matches!(
                record.body,
                engram_core::control::RecordBody::RosterRekey {
                    old_pubkey,
                    device_pseudonym,
                    ..
                } if old_pubkey == bootstrap_pubkey && device_pseudonym == pseudonym
            );
            (record.seq == *seq && matches_reset).then_some((record, wire.clone()))
        });

        let current_pubkey = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        let (rekey, rekey_wire, operational_seed) = if let Some((record, wire)) = witnessed_rekey {
            let new_pubkey = match record.body {
                engram_core::control::RecordBody::RosterRekey { new_pubkey, .. } => new_pubkey,
                _ => unreachable!("witness was filtered by type"),
            };
            let seed = ks
                .pending_device_seed
                .filter(|seed| {
                    ed25519_dalek::SigningKey::from_bytes(seed)
                        .verifying_key()
                        .to_bytes()
                        == new_pubkey
                })
                .or_else(|| (current_pubkey == new_pubkey).then_some(ks.device_seed))
                .ok_or((
                    "recovery_rekey_invalid".into(),
                    "the witnessed operational public key has no private seed in the keystore"
                        .into(),
                ))?;
            (record, wire, seed)
        } else {
            if current_pubkey != bootstrap_pubkey
                || roster.devices.get(&bootstrap_pubkey) != Some(&pseudonym)
            {
                return Err((
                    "recovery_rekey_invalid".into(),
                    "the derived bootstrap key is not the active recovered device".into(),
                ));
            }
            let operational_seed = if let Some(seed) = ks.pending_device_seed {
                seed
            } else {
                let mut seed = [0u8; 32];
                getrandom::getrandom(&mut seed)
                    .map_err(|error| ("entropy_failed".into(), error.to_string()))?;
                kf.prepare_device_rekey(ks.device_seed, seed)
                    .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
                seed
            };
            let operational_key = ed25519_dalek::SigningKey::from_bytes(&operational_seed);
            let record = engram_core::control::sign_record(
                roster.head,
                roster.head_seq + 1,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                engram_core::control::RecordBody::RosterRekey {
                    old_pubkey: bootstrap_pubkey,
                    new_pubkey: operational_key.verifying_key().to_bytes(),
                    device_pseudonym: pseudonym,
                    ts: now_micros(),
                },
            );
            let wire = engram_core::control::record_to_bytes(&record);
            // The public record is witnessed only after the fresh private seed is
            // safely in the keystore, and always before the server mutation.
            store
                .put_pending_control_append(record.seq, &wire)
                .map_err(store_error)?;
            (record, wire, operational_seed)
        };

        let mut exact_landed = chain
            .iter()
            .any(|record| engram_core::control::record_to_bytes(record) == rekey_wire);
        if !exact_landed {
            if roster.head != rekey.parent || roster.head_seq + 1 != rekey.seq {
                return Err((
                    "recovery_rekey_conflict".into(),
                    "a different control record occupies the witnessed ROSTER_REKEY position"
                        .into(),
                ));
            }
            let append_error = target
                .control_append(
                    ks.account_id,
                    &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                    rekey.parent,
                    rekey_wire.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));
            let readback = target.get_chain(&ks.account_id, 0).map_err(|error| {
                (
                    "recovery_rekey_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "ROSTER_REKEY send was uncertain ({append}) and chain readback failed: {error:?}"
                        ),
                        None => format!(
                            "ROSTER_REKEY send succeeded but chain readback failed: {error:?}"
                        ),
                    },
                )
            })?;
            chain = decode_verified_chain(&readback)?;
            roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            exact_landed = chain
                .iter()
                .any(|record| engram_core::control::record_to_bytes(record) == rekey_wire);
            if !exact_landed {
                let foreign_at_position = chain.iter().any(|record| record.seq == rekey.seq);
                return Err((
                    if foreign_at_position {
                        "recovery_rekey_conflict"
                    } else {
                        "recovery_rekey_not_committed"
                    }
                    .into(),
                    if foreign_at_position {
                        "a different control record occupies the witnessed ROSTER_REKEY sequence"
                            .into()
                    } else {
                        append_error.unwrap_or_else(|| {
                            "the server acknowledged ROSTER_REKEY but exact readback did not contain it"
                                .into()
                        })
                    },
                ));
            }
        }

        let operational_pubkey = ed25519_dalek::SigningKey::from_bytes(&operational_seed)
            .verifying_key()
            .to_bytes();
        if roster.devices.get(&operational_pubkey) != Some(&pseudonym)
            || roster.devices.contains_key(&bootstrap_pubkey)
        {
            return Err((
                "recovery_rekey_invalid".into(),
                "exact ROSTER_REKEY readback did not replace the bootstrap roster key".into(),
            ));
        }
        // If interruption happens before this promotion, the keystore still
        // holds both the enrolled bootstrap key and the prepared random key, and
        // the operator still holds the code. A retry reconciles the exact record;
        // it never costs account access or creates another roster identity.
        kf.complete_device_rekey(
            bootstrap_pubkey,
            operational_seed,
            roster.head,
            roster.head_seq,
            roster
                .devices
                .iter()
                .map(|(pubkey, device_pseudonym)| (*pubkey, *device_pseudonym))
                .collect(),
        )
        .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
        store
            .complete_recovery_confirmation(rekey.seq)
            .map_err(store_error)?;

        Ok(json!({
            "complete": true,
            "keyEpoch": key_epoch,
            "controlSeq": roster.head_seq,
            "detail": "recovery confirmed; the derived bootstrap key was replaced by a fresh operational key",
        }))
    }

    fn purge(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        const REQUIRED: &str = "delete my cloud backups permanently";
        if params["confirmPhrase"].as_str() != Some(REQUIRED) {
            return Err((
                "confirmation_required".into(),
                format!("confirmPhrase must exactly equal {REQUIRED:?}"),
            ));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let mut ks = self
            .enrollment()
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        let target = cloud_target(params).ok_or((
            "cloud_required".into(),
            "purge requires the cloud control plane".into(),
        ))?;

        let pending = store.pending_purge().map_err(store_error)?;
        if let Some(pending) = pending {
            if pending.account_id != ks.account_id {
                return Err((
                    "store_failed".into(),
                    "pending purge belongs to another account".into(),
                ));
            }
            // With a dispatched intent, an absent account means PURGED. Without
            // that intent, the same observation means NOT ENROLLED. The local
            // intent is the only witness because successful deletion destroys
            // the server-side purge flag and roster.
            if purge_account_absent(&target, ks.account_id).map_err(cloud_route_error)? {
                return complete_local_purge(
                    kf,
                    store,
                    ks.account_id,
                    json!({"ok":"purged","reconciled":true}),
                );
            }
        } else {
            sync_chain(&target, &ks, kf)?;
            ks = self.enrollment().ok_or((
                "keystore_failed".into(),
                "keystore disappeared during purge preflight".into(),
            ))?;
            let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            target
                .purge_request(ks.account_id, &signer, ks.control_head)
                .map_err(cloud_route_error)?;
            store
                .put_pending_purge(engram_store::PendingPurge {
                    account_id: ks.account_id,
                })
                .map_err(store_error)?;
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let result = match target.purge_execute(ks.account_id) {
                Ok(result) => result,
                Err(cloud::CloudError::Rejected(412, _)) => {
                    return complete_local_purge(
                        kf,
                        store,
                        ks.account_id,
                        json!({"ok":"purged","reconciled":true,"evidence":"purge_fence"}),
                    );
                }
                Err(error) => match purge_account_absent(&target, ks.account_id) {
                    Ok(true) => {
                        return complete_local_purge(
                            kf,
                            store,
                            ks.account_id,
                            json!({"ok":"purged","reconciled":true}),
                        );
                    }
                    Ok(false) | Err(_) => return Err(cloud_route_error(error)),
                },
            };
            let terminal = result["ok"].as_str() == Some("purged")
                || result["status"].as_str() == Some("purged")
                || result["terminal"].as_bool() == Some(true);
            if terminal {
                return complete_local_purge(kf, store, ks.account_id, result);
            }
            let status = match target.purge_status(ks.account_id) {
                Ok(status) => status,
                Err(cloud::CloudError::Rejected(404, _)) => result.clone(),
                Err(error) => return Err(cloud_route_error(error)),
            };
            if std::time::Instant::now() >= deadline {
                return Ok(
                    json!({ "purged": false, "complete": false, "status": "in_progress", "resume": "re-run engram.purge with the same confirmation phrase to resume polling", "job": status }),
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    /// `engram.quota_set` — set the account's data quota (arm-(a) bridge
    /// primitive). Params: `{quotaBytes: <u64>}`. Roster-device-signed and
    /// worker-token-refused, so it rides the account JWT (interactive admin
    /// capability). The gateway enforces the monotonic floor: a lower below
    /// current `used_bytes` is refused, so this can never strand the account
    /// over-quota.
    fn quota_set(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let new_quota = params["quotaBytes"].as_u64().ok_or((
            "invalid_request".into(),
            "quotaBytes must be a non-negative integer byte count".into(),
        ))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let ks = self
            .enrollment()
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        let target = cloud_target(params).ok_or((
            "cloud_required".into(),
            "quota_set requires the cloud control plane".into(),
        ))?;
        sync_chain(&target, &ks, kf)?;
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared during quota_set preflight".into(),
        ))?;
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let result = target
            .quota_adjust(ks.account_id, &signer, ks.control_head, new_quota)
            .map_err(cloud_route_error)?;
        Ok(json!({
            "ok": true,
            "quotaBytes": result["quotaBytes"],
            "detail": "account data quota updated",
        }))
    }

    fn session_ref(params: &serde_json::Value) -> Result<[u8; 16], (String, String)> {
        params
            .get("sessionRef")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_16)
            .ok_or((
                "invalid_request".into(),
                "sessionRef must be a 16-byte hex value".into(),
            ))
    }

    fn session_admit(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session admission requires the module store".into(),
        ))?;
        let row = store.get_lease_state(session_ref).map_err(store_error)?;
        let row = match row {
            Some(row) => row,
            None => {
                let row = engram_store::LeaseRow {
                    session_ref,
                    state: engram_store::LeaseState::Inactive,
                    classification_blob: None,
                    classification_term: Some(0),
                    classification_token_hash: Some([0; 32]),
                    classification_cloud_durable: Some(false),
                    pub_ok: engram_store::LeasePubOk::QuotaBlocked,
                    last_token_hash: Some([0; 32]),
                    acquire_id: None,
                    ack_through_seq: 0,
                    renewal_deadline_unix_ms: None,
                };
                store.put_lease_state(&row).map_err(store_error)?;
                row
            }
        };
        // Broca supplies the just-fsynced turn increment as hexadecimal
        // bytes; SQLite commits it before the writer may read its watermark.
        let admitted_wal_seq = params
            .get("walBytes")
            .and_then(serde_json::Value::as_str)
            .map(|encoded| {
                let bytes = hex_decode(encoded).ok_or((
                    "invalid_request".to_string(),
                    "walBytes must be hexadecimal".to_string(),
                ))?;
                store
                    .append_session_wal(session_ref, &bytes)
                    .map_err(store_error)
            })
            .transpose()?;
        let token_seq = store
            .session_root(session_ref)
            .map_err(store_error)?
            .map(|root| root.token_seq)
            .unwrap_or(0);
        let watermark = store.durable_watermark(session_ref).map_err(store_error)?;
        let cloud = self.enrollment().zip(cloud_target(params));
        let worker_token = cloud
            .as_ref()
            .map(|(ks, target)| target.ensure_worker_token(ks));
        let token_last_seq = cloud
            .as_ref()
            .and_then(|(ks, target)| read_session_token_fields(target, ks, session_ref).ok())
            .map(|(_, last_seq)| last_seq);
        // token_seq is a chain counter and is not comparable to the local
        // write-ahead log's sequence. Only the decrypted token's last_seq is
        // in that domain.
        let covered = match (watermark, token_last_seq) {
            (None, _) => true,
            (Some(watermark), Some(last_seq)) => last_seq >= watermark,
            (Some(_), None) => false,
        };
        let wall_clock_expired = cloud
            .as_ref()
            .map(|(ks, target)| {
                // Instant drives the renewal cadence. This one admission-only
                // wall-clock check prevents a suspended process from claiming
                // ACTIVE after the cloud lease has already expired.
                target
                    .session_status(ks.account_id, session_ref)
                    .ok()
                    .and_then(|view| view["expiryDoMs"].as_u64())
                    .is_some_and(|expiry| expiry != 0 && expiry <= session_wall_now_ms())
            })
            .unwrap_or(false);
        let cloud_durable = row.state == engram_store::LeaseState::Active
            && row.pub_ok == engram_store::LeasePubOk::Ok
            && covered
            && !wall_clock_expired;
        let term = row.classification_term.unwrap_or(0);
        let base_token_hash = row
            .classification_token_hash
            .or(row.last_token_hash)
            .unwrap_or([0; 32]);
        let pub_ok = if row.pub_ok == engram_store::LeasePubOk::EntitlementBlocked {
            // Preserve the existing admission transition: an entitlement lapse
            // clears here, while quota and corruption blocks remain durable.
            engram_store::LeasePubOk::Ok
        } else {
            row.pub_ok
        };
        store
            .put_classification_axis(session_ref, term, base_token_hash, pub_ok, cloud_durable)
            .map_err(store_error)?;
        let writer_upload = match (cloud, worker_token) {
            (Some((ks, target)), Some(Ok(_))) => {
                match self.drive_session_writer(&target, &ks, session_ref, false) {
                    Ok(uploaded) => json!({"uploaded": uploaded}),
                    Err((code, detail)) => json!({"error": code, "detail": detail}),
                }
            }
            (Some(_), Some(Err(error))) => {
                json!({"error": "cloud_credential_failed", "detail": format!("{error:?}")})
            }
            _ => json!({"uploaded": 0, "deferred": "cloud_unconfigured"}),
        };
        let durable_watermark = store.durable_watermark(session_ref).map_err(store_error)?;
        let token_seq = store
            .session_root(session_ref)
            .map_err(store_error)?
            .map(|root| root.token_seq)
            .unwrap_or(token_seq);
        Ok(json!({
            "sessionRef": hex16(&session_ref),
            "classification": { "term": term, "baseTokenHash": hex32(&base_token_hash), "cloudDurable": cloud_durable },
            "durableWatermark": durable_watermark,
            "tokenSeq": token_seq,
            "admittedWalSeq": admitted_wal_seq,
            "writerUpload": writer_upload,
        }))
    }

    /// `force_fold` drives a final fold CAS even when no new tail bytes are
    /// pending — the handoff path requires the LAST CAS to be a fold, and
    /// waiting for the fold triggers would strand an idle handoff forever.
    fn drive_session_writer(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
    ) -> Result<usize, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session writer requires the module store".into(),
        ))?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        if row.state != engram_store::LeaseState::Active
            || row.pub_ok != engram_store::LeasePubOk::Ok
        {
            return Ok(0);
        }
        reconcile_pending_fold(store, target, ks, session_ref)
            .map_err(|error| ("writer_fold_failed".into(), error))?;
        let account_generation = target
            .current_generation(&ks.account_id)
            .map_err(|error| ("writer_cloud_failed".into(), format!("{error:?}")))?;
        let (key_epoch, bmk) = ks
            .write_key()
            .ok_or(("keystore_corrupt".into(), "no BMK".into()))?;
        let wal = session::writer::StoreWalSource::new(store, session_ref);
        let uploader = session::lease_driver::CloudTailUploader {
            target: target.clone(),
            account_id: ks.account_id,
            account_generation,
            keyset_id: ks.keyset_id,
            key_epoch,
            bmk,
        };
        let last_claim_seq = session::writer::WriterLoop::<
            session::writer::StoreWalSource<'_>,
            session::lease_driver::CloudTailUploader,
        >::load_claim_seq(store, session_ref)
        .map_err(store_error)?;
        let uploaded_through = session::writer::WriterLoop::<
            session::writer::StoreWalSource<'_>,
            session::lease_driver::CloudTailUploader,
        >::load_uploaded_through(store, session_ref)
        .map_err(store_error)?;
        let fold_state = session::writer::WriterLoop::<
            session::writer::StoreWalSource<'_>,
            session::lease_driver::CloudTailUploader,
        >::load_fold_state(store, session_ref)
        .map_err(store_error)?;
        let now = std::time::Instant::now();
        let mut writer = session::writer::WriterLoop::new_with_fold_state(
            session_ref,
            wal,
            uploader,
            now,
            last_claim_seq,
            uploaded_through,
            fold_state,
        );
        writer
            .barrier()
            .map_err(|error| ("writer_barrier_failed".into(), error.to_string()))?;
        writer.persist_watermark(store).map_err(store_error)?;
        let uploaded = writer
            .upload_after_barrier(now)
            .map_err(|error| ("writer_upload_failed".into(), error.to_string()))?;
        let completed = writer.take_completed_uploads();
        if completed.is_empty() && !force_fold {
            writer.persist_fold_state(store).map_err(store_error)?;
            return Ok(uploaded);
        }

        let status = target
            .session_status(ks.account_id, session_ref)
            .map_err(|error| ("writer_cloud_failed".into(), format!("{error:?}")))?;
        let term = status["term"].as_u64().ok_or((
            "writer_cloud_failed".into(),
            "session status has no term".into(),
        ))?;
        let current = read_current_session_token(target, ks, session_ref)
            .map_err(|error| ("writer_token_failed".into(), error))?;
        let expected_blob_b3 = current.as_ref().map_or([0; 32], |(blob, _)| blob.wire_b3());
        let predecessor_header_hash = match current.as_ref() {
            Some(_) => status["currentHeaderHash"]
                .as_str()
                .and_then(hex_to_32)
                .ok_or((
                    "writer_cloud_failed".into(),
                    "session status has no current header hash".into(),
                ))?,
            None => [0; 32],
        };
        let holder_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut body = match current {
            Some((_, signed)) => {
                let mut body = signed.body;
                let predecessor = body
                    .plaintext_hash()
                    .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
                body.predecessor_token_hash = predecessor;
                body.token_seq = body.token_seq.saturating_add(1);
                body
            }
            None => engram_core::cloud::token::TokenBody {
                fmt: engram_core::cloud::token::TOKEN_FMT,
                account_id: ks.account_id,
                session_ref,
                term,
                account_generation,
                holder: ks.device_pseudonym,
                token_seq: 1,
                predecessor_token_hash: [0; 32],
                control_head: ks.control_head,
                lineage_id: session_ref,
                last_seq: 0,
                fence_epoch: term,
                folded_commit: None,
                tails: Vec::new(),
                hints: engram_core::cloud::token::TokenHints {
                    segment_id: session_ref,
                    end_offset: 0,
                    end_hash: [0; 32],
                },
            },
        };
        body.term = term;
        body.account_generation = account_generation;
        body.holder = ks.device_pseudonym;
        body.control_head = ks.control_head;
        body.last_seq = writer.durable_watermark();
        for upload in &completed {
            body.tails.push(engram_core::cloud::token::ObjRef {
                object_id: upload.object_id,
                digest: upload.digest,
                encoding_id: engram_core::envelope::Encoding::Raw as u8,
                key_epoch,
                raw_len: upload.len,
            });
        }
        if let Some(last) = completed.last() {
            body.hints.segment_id = last.object_id;
            body.hints.end_offset = last.last_seq;
            body.hints.end_hash = last.digest;
        }
        let root_hash = body
            .plaintext_hash()
            .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
        let token_seq = body.token_seq;
        let build_context = session::writer::TokenBuildContext {
            account_id: ks.account_id,
            session_ref,
            keyset_id: ks.keyset_id,
            key_epoch,
            bmk,
            holder: ks.device_pseudonym,
            predecessor_header_hash,
        };
        let mut fold_marker = None;
        if writer.fold_due(now) || force_fold {
            let header_interval = read_session_header_interval(target, ks.account_id, session_ref)
                .map_err(|error| ("writer_fold_failed".into(), error))?;
            // A fold archives only previous headers. The current fold header
            // begins the next live interval, so the first token has no archive
            // to seal yet and remains eligible for the following fold.
            if !header_interval.is_empty() {
                let archive = engram_core::cloud::token::encode_header_archive(&header_interval);
                let server_ids = session_archive_ids(&status)
                    .map_err(|error| ("writer_fold_failed".into(), error))?;
                let stored_index = store
                    .writer_cumulative_archive_index(session_ref)
                    .map_err(store_error)?
                    .unwrap_or_default();
                let mut cumulative_index = decode_cumulative_archive_index(&stored_index)
                    .map_err(|error| ("writer_fold_failed".into(), error))?;
                let stored_ids: Vec<_> = cumulative_index
                    .iter()
                    .map(|reference| reference.object_id)
                    .collect();
                if stored_ids != server_ids {
                    if !stored_ids.is_empty() {
                        return Err((
                            "writer_fold_failed".into(),
                            "local cumulative archive index disagrees with the session status"
                                .into(),
                        ));
                    }
                    cumulative_index = reconstruct_archive_index(target, &server_ids)
                        .map_err(|error| ("writer_fold_failed".into(), error))?;
                    store
                        .put_writer_cumulative_archive_index(
                            session_ref,
                            &encode_cumulative_archive_index(&cumulative_index)
                                .map_err(|error| ("writer_fold_failed".into(), error))?,
                        )
                        .map_err(store_error)?;
                }

                let claim_seq = writer.consume_claim_seq();
                let (archive_upload, archive_ref) = prepare_header_archive_upload(
                    ks.account_id,
                    ks.keyset_id,
                    key_epoch,
                    bmk,
                    session_ref,
                    claim_seq,
                    &archive,
                )
                .map_err(|error| ("writer_fold_failed".into(), error))?;
                cumulative_index.push(archive_ref.clone());
                cumulative_index.sort_by_key(|reference| reference.object_id);
                let encoded_index = encode_cumulative_archive_index(&cumulative_index)
                    .map_err(|error| ("writer_fold_failed".into(), error))?;
                if let Some(pending) = store
                    .pending_writer_fold(session_ref)
                    .map_err(store_error)?
                {
                    if pending.claim_seq != claim_seq || pending.archive_index != encoded_index {
                        return Err((
                            "writer_fold_failed".into(),
                            "pending fold cannot be reproduced from the current session state"
                                .into(),
                        ));
                    }
                } else {
                    store
                        .put_pending_writer_fold(session_ref, claim_seq, &encoded_index)
                        .map_err(store_error)?;
                }
                target
                    .put_session_tail(ks.account_id, account_generation, archive_upload)
                    .map_err(|error| ("writer_fold_failed".into(), format!("{error:?}")))?;
                fold_marker = Some(
                    engram_core::cloud::token::FoldMarker::new(archive_ref, cumulative_index)
                        .map_err(|error| ("writer_fold_failed".into(), format!("{error:?}")))?,
                );
            }
        }
        let token = session::writer::build_checkpoint_token(
            &build_context,
            body,
            &holder_key,
            fold_marker.as_ref(),
        )
        .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
        let protected_union =
            engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
                &token.body,
                fold_marker.as_ref(),
            )
            .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
        let request = session::writer::token_cas_request(
            term,
            expected_blob_b3,
            token,
            fold_marker.clone(),
            protected_union,
        );
        let mut publisher = session::lease_driver::CloudTokenCasPublisher {
            store,
            target: target.clone(),
            account_id: ks.account_id,
            session_ref,
            device_seed: ks.device_seed,
            control_head: ks.control_head,
            account_generation,
        };
        writer
            .cas_token(&mut publisher, request, row.ack_through_seq, now)
            .map_err(|error| ("writer_token_failed".into(), error.to_string()))?;
        store
            .put_session_root(&engram_store::SessionRootRow {
                session_ref,
                last_verified_token_hash: root_hash,
                token_seq,
            })
            .map_err(store_error)?;
        writer.persist_claim_seq(store).map_err(store_error)?;
        writer
            .persist_uploaded_through(store)
            .map_err(store_error)?;
        if fold_marker.is_some() {
            writer.mark_fold_published(now);
            store
                .commit_pending_writer_fold(session_ref)
                .map_err(store_error)?;
        }
        writer.persist_fold_state(store).map_err(store_error)?;
        Ok(uploaded)
    }

    fn session_stop_eval(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session stop evaluation requires the module store".into(),
        ))?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        let classification =
            if let (Some(ks), Some(target)) = (self.enrollment(), cloud_target(params)) {
                target
                    .ensure_worker_token(&ks)
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                let generation = target
                    .current_generation(&ks.account_id)
                    .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
                let transport = session::lease_driver::CloudLeaseTransport {
                    target,
                    account_id: ks.account_id,
                    session_ref,
                    device_seed: ks.device_seed,
                    holder: ks.device_pseudonym,
                    control_head: ks.control_head,
                    account_generation: generation,
                };
                let mut driver =
                    session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                        .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
                Some(
                    driver
                        .stop_eval()
                        .map_err(|error| ("stop_eval_failed".into(), format!("{error:?}")))?,
                )
            } else {
                None
            };
        let state = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .unwrap_or(row);
        Ok(json!({
            "sessionRef": hex16(&session_ref),
            "evaluated": true,
            "leaseState": state.state.as_str(),
            "classification": classification.map(|value| json!({
                "term": value.term,
                "baseTokenHash": hex32(&value.base_token_hash),
                "cloudDurable": value.cloud_durable,
            })),
        }))
    }

    fn session_seed_fence(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session seed requires the module store".into(),
        ))?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        let (ks, target) = match (self.enrollment(), cloud_target(params)) {
            (Some(ks), Some(target)) => {
                target
                    .ensure_worker_token(&ks)
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                (ks, target)
            }
            _ => {
                return Err((
                    "cloud_target_required".into(),
                    "session.seed_fence requires the current cloud token".into(),
                ))
            }
        };
        let token_fence_epoch = read_session_fence_epoch(&target, &ks, session_ref)
            .map_err(|error| ("token_read_failed".into(), error))?;
        let fence_epoch = token_fence_epoch.saturating_add(1);
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "fenceEpoch": fence_epoch, "cloudTerm": row.classification_term.unwrap_or(0) }),
        )
    }

    fn session_status(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session status requires the module store".into(),
        ))?;
        let requested = params
            .get("sessionRef")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_16);
        let rows = store.lease_states().map_err(store_error)?;
        let mut sessions = Vec::new();
        for row in rows
            .into_iter()
            .filter(|row| requested.is_none_or(|value| value == row.session_ref))
        {
            let root = store.session_root(row.session_ref).map_err(store_error)?;
            let watermark = store
                .durable_watermark(row.session_ref)
                .map_err(store_error)?;
            sessions.push(json!({
                "sessionRef": hex16(&row.session_ref),
                "leaseState": row.state.as_str(),
                "pubOk": row.pub_ok.as_str(),
                "term": row.classification_term.unwrap_or(0),
                "tokenLastSeq": root.as_ref().map(|root| root.token_seq).unwrap_or(0),
                "tokenLastHash": root.as_ref().map(|root| hex32(&root.last_verified_token_hash)),
                "durableWatermark": watermark,
                "ackThroughSeq": row.ack_through_seq,
                "acquireId": row.acquire_id.map(|value| hex16(&value)),
            }));
        }
        Ok(json!({ "sessions": sessions }))
    }

    fn session_register(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session registration requires the module store".into(),
        ))?;
        if store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .is_some()
        {
            return Err((
                "already_registered".into(),
                "sessionRef is already present in the live or retired root store".into(),
            ));
        }
        let mut publication = "pending_cloud_registration";
        if let (Some(ks), Some(target)) = (self.enrollment(), cloud_target(params)) {
            let generation = target
                .current_generation(&ks.account_id)
                .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
            let context = engram_core::client_ops::OpContext {
                account_id: ks.account_id,
                control_head: ks.control_head,
                account_generation: generation,
                expiry_do_ms: session_wall_now_ms().saturating_add(120_000),
            };
            let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            target
                .session_register(
                    ks.account_id,
                    engram_core::client_ops::session_register(
                        &key,
                        &context,
                        session_ref,
                        session_nonce(),
                    ),
                )
                .map_err(|error| ("cloud_registration_failed".into(), format!("{error:?}")))?;
            publication = "cloud_registered";
        }
        store
            .put_lease_state(&engram_store::LeaseRow {
                session_ref,
                state: engram_store::LeaseState::Inactive,
                classification_blob: None,
                classification_term: Some(0),
                classification_token_hash: Some([0; 32]),
                classification_cloud_durable: Some(false),
                pub_ok: engram_store::LeasePubOk::QuotaBlocked,
                last_token_hash: Some([0; 32]),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: None,
            })
            .map_err(store_error)?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "registered": true, "publication": publication }),
        )
    }

    fn session_handoff(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session handoff requires the module store".into(),
        ))?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        let starting_handoff = row.state == engram_store::LeaseState::Active;
        if !matches!(
            row.state,
            engram_store::LeaseState::Active
                | engram_store::LeaseState::Handoff
                | engram_store::LeaseState::Ambiguous
        ) {
            return Err((
                "invalid_state".into(),
                "only an active or release-ambiguous holder may hand off".into(),
            ));
        }
        let (ks, target) = match (self.enrollment(), cloud_target(params)) {
            (Some(ks), Some(target)) => {
                target
                    .ensure_worker_token(&ks)
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                (ks, target)
            }
            _ => {
                return Err((
                    "cloud_target_required".into(),
                    "session handoff must complete the cloud lease protocol".into(),
                ))
            }
        };
        if starting_handoff {
            let status = target
                .session_status(ks.account_id, session_ref)
                .map_err(|error| ("session_status_failed".into(), format!("{error:?}")))?;
            if status["lastCasWasFold"] != serde_json::Value::Bool(true) {
                // Drive the final fold now rather than refusing: handoff is the
                // one caller allowed to fold on demand (§16.4 requires the
                // released head to carry a fold so the successor seeds from a
                // complete archive index).
                self.drive_session_writer(&target, &ks, session_ref, true)?;
                let refreshed = target
                    .session_status(ks.account_id, session_ref)
                    .map_err(|error| ("session_status_failed".into(), format!("{error:?}")))?;
                if refreshed["lastCasWasFold"] != serde_json::Value::Bool(true) {
                    return Err((
                        "final_fold_required".into(),
                        "session handoff requires a final token fold".into(),
                    ));
                }
            }
        }
        let generation = target
            .current_generation(&ks.account_id)
            .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
        let transport = session::lease_driver::CloudLeaseTransport {
            target,
            account_id: ks.account_id,
            session_ref,
            device_seed: ks.device_seed,
            holder: ks.device_pseudonym,
            control_head: ks.control_head,
            account_generation: generation,
        };
        let mut driver = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        driver
            .release()
            .map_err(|error| ("handoff_failed".into(), format!("{error:?}")))?;
        let state = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or((
                "not_found".into(),
                "session disappeared during handoff".into(),
            ))?;
        Ok(json!({
            "sessionRef": hex16(&session_ref),
            "leaseState": state.state.as_str(),
            "finalFoldRequired": true,
        }))
    }

    fn session_force_take(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if params.get("confirm") != Some(&serde_json::Value::Bool(true)) {
            return Err((
                "confirmation_required".into(),
                "session.force_take requires confirm:true".into(),
            ));
        }
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session force take requires the module store".into(),
        ))?;
        let mut row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        if let (Some(ks), Some(target)) = (self.enrollment(), cloud_target(params)) {
            // The explicit operator confirmation is the only path that sets
            // FORCE. The driver persists the takeover state and acquire id
            // before the signed account/session request is issued.
            let target_for_verify = target.clone();
            let generation = target
                .current_generation(&ks.account_id)
                .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
            let transport = session::lease_driver::CloudLeaseTransport {
                target,
                account_id: ks.account_id,
                session_ref,
                device_seed: ks.device_seed,
                holder: ks.device_pseudonym,
                control_head: ks.control_head,
                account_generation: generation,
            };
            let mut driver =
                session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                    .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            let reply = driver
                .acquire(true)
                .map_err(|error| ("force_take_failed".into(), format!("{error:?}")))?;
            // The acquire lands in TAKEOVER_VERIFY; §16.4 verification is
            // what makes the lease ACTIVE and opens the publication axis.
            self.complete_takeover_verify(&target_for_verify, &ks, session_ref)?;
            let lease_state = store
                .get_lease_state(session_ref)
                .map_err(store_error)?
                .map(|row| row.state.as_str())
                .unwrap_or("takeover_verify");
            return Ok(
                json!({ "sessionRef": hex16(&session_ref), "leaseState": lease_state, "term": reply.term, "force": true }),
            );
        }
        row.state = engram_store::LeaseState::TakeoverVerify;
        let mut acquire_id = [0u8; 16];
        getrandom::getrandom(&mut acquire_id).expect("OS CSPRNG");
        row.acquire_id = Some(acquire_id);
        store.put_lease_state(&row).map_err(store_error)?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "leaseState": row.state.as_str(), "acquireId": hex16(&acquire_id), "force": true, "publication": "pending_cloud_takeover" }),
        )
    }

    fn session_park_repair(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let retry = params
            .get("retryGeneration")
            .and_then(serde_json::Value::as_u64);
        let abandon = params
            .get("abandon")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if retry.is_none() && !abandon {
            return Err((
                "invalid_request".into(),
                "provide retryGeneration or abandon:true".into(),
            ));
        }
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "park repair requires the module store".into(),
        ))?;
        let mut row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        if row.state != engram_store::LeaseState::Parked {
            return Err((
                "invalid_state".into(),
                "only PARKED sessions accept repair commands".into(),
            ));
        }
        let (ks, target) = match (self.enrollment(), cloud_target(params)) {
            (Some(ks), Some(target)) => {
                target
                    .ensure_worker_token(&ks)
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                (ks, target)
            }
            _ => {
                return Err((
                    "cloud_target_required".into(),
                    "park repair must drive the session lease protocol".into(),
                ))
            }
        };
        let target_for_verify = target.clone();
        let generation = retry
            .map(|_| target.current_generation(&ks.account_id))
            .transpose()
            .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?
            .unwrap_or(0);
        let transport = session::lease_driver::CloudLeaseTransport {
            target,
            account_id: ks.account_id,
            session_ref,
            device_seed: ks.device_seed,
            holder: ks.device_pseudonym,
            control_head: ks.control_head,
            account_generation: generation,
        };
        let mut driver = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        if retry.is_some() {
            driver
                .operator_retry()
                .and_then(|_| driver.acquire_takeover(false).map(|_| ()))
                .map_err(|error| ("park_retry_failed".into(), format!("{error:?}")))?;
            self.complete_takeover_verify(&target_for_verify, &ks, session_ref)?;
        } else {
            driver
                .operator_abandon()
                .map_err(|error| ("park_abandon_failed".into(), format!("{error:?}")))?;
        }
        row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or((
                "not_found".into(),
                "session disappeared during repair".into(),
            ))?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "leaseState": row.state.as_str(), "retryGeneration": retry, "abandoned": abandon }),
        )
    }

    fn session_fork_publish(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let base = params
            .get("baseTokenHash")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_32)
            .ok_or((
                "invalid_request".into(),
                "baseTokenHash must be 32-byte hex".into(),
            ))?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "fork publication requires the module store".into(),
        ))?;
        let nonce = store.fork_nonce(session_ref, base).map_err(store_error)?;
        let mut material = Vec::with_capacity(16 + 32 + 16 + 16);
        material.extend_from_slice(b"engram/v1/fork");
        material.extend_from_slice(&session_ref);
        material.extend_from_slice(&base);
        material.extend_from_slice(&nonce);
        let digest = blake3::hash(&material);
        let mut identity = [0u8; 16];
        identity.copy_from_slice(&digest.as_bytes()[..16]);
        let already_registered = store
            .get_lease_state(identity)
            .map_err(store_error)?
            .is_some();
        let mut registered = already_registered;
        let mut publication = if already_registered {
            "registered_pending_publication"
        } else {
            "pending_cloud_registration"
        };
        if !already_registered {
            if let (Some(ks), Some(target)) = (self.enrollment(), cloud_target(params)) {
                target
                    .ensure_worker_token(&ks)
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                let generation = target
                    .current_generation(&ks.account_id)
                    .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
                let context = engram_core::client_ops::OpContext {
                    account_id: ks.account_id,
                    control_head: ks.control_head,
                    account_generation: generation,
                    expiry_do_ms: session_wall_now_ms().saturating_add(120_000),
                };
                let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
                target
                    .session_register(
                        ks.account_id,
                        engram_core::client_ops::session_register(
                            &key,
                            &context,
                            identity,
                            session_nonce(),
                        ),
                    )
                    .map_err(|error| ("cloud_registration_failed".into(), format!("{error:?}")))?;
                registered = true;
                publication = "registered_pending_publication";
            }
        }
        store
            .put_lease_state(&engram_store::LeaseRow {
                session_ref: identity,
                state: engram_store::LeaseState::Inactive,
                classification_blob: None,
                classification_term: Some(0),
                classification_token_hash: Some(base),
                classification_cloud_durable: Some(false),
                pub_ok: engram_store::LeasePubOk::QuotaBlocked,
                last_token_hash: Some(base),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: None,
            })
            .map_err(store_error)?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "forkSessionRef": hex16(&identity), "forkNonce": hex16(&nonce), "registered": registered, "publication": publication }),
        )
    }

    fn session_retire(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session retirement requires the module store".into(),
        ))?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        if row.state != engram_store::LeaseState::Active
            && row.state != engram_store::LeaseState::Handoff
        {
            return Err((
                "invalid_state".into(),
                "retirement requires an active holder or handoff".into(),
            ));
        }

        let (ks, target) = match (self.enrollment(), cloud_target(params)) {
            (Some(ks), Some(target)) => {
                target
                    .ensure_worker_token(&ks)
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                (ks, target)
            }
            _ => {
                return Err((
                    "cloud_target_required".into(),
                    "session retirement must be finalized by the session DO".into(),
                ))
            }
        };
        let status = target
            .session_status(ks.account_id, session_ref)
            .map_err(|error| ("session_status_failed".into(), format!("{error:?}")))?;
        if status["lastCasWasFold"] != serde_json::Value::Bool(true) {
            return Err((
                "final_fold_required".into(),
                "session retirement requires a final token fold".into(),
            ));
        }
        let terminal_header_hash = status["currentHeaderHash"]
            .as_str()
            .and_then(hex_to_32)
            .ok_or((
                "session_status_invalid".into(),
                "session status has no current header hash".into(),
            ))?;
        let term = status["term"].as_u64().ok_or((
            "session_status_invalid".into(),
            "session status has no lease term".into(),
        ))?;
        let token_seq = status["tokenSeq"].as_u64().ok_or((
            "session_status_invalid".into(),
            "session status has no token sequence".into(),
        ))?;
        let archive_index = status["cumulativeArchiveIndex"]
            .as_array()
            .ok_or((
                "session_status_invalid".into(),
                "session status has no archive index".into(),
            ))?
            .iter()
            .map(|value| {
                value.as_str().and_then(hex_to_16).ok_or((
                    "session_status_invalid".into(),
                    "session status contains a malformed archive id".into(),
                ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut retire_body =
            vec![engram_core::signed_req::TokenHeadCasSubtype::VoluntaryRetire as u8];
        retire_body.extend_from_slice(&term.to_le_bytes());
        retire_body.extend_from_slice(&terminal_header_hash);
        retire_body.extend_from_slice(&(archive_index.len() as u32).to_le_bytes());
        for archive in archive_index {
            retire_body.extend_from_slice(&archive);
        }
        let generation = target
            .current_generation(&ks.account_id)
            .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
        let context = engram_core::client_ops::OpContext {
            account_id: ks.account_id,
            control_head: ks.control_head,
            account_generation: generation,
            expiry_do_ms: session_wall_now_ms().saturating_add(120_000),
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let signed =
            engram_core::client_ops::token_head_cas(&key, &context, retire_body, session_nonce());
        let req_len = u32::from_le_bytes(signed[..4].try_into().map_err(|_| {
            (
                "session_retire_failed".into(),
                "malformed signed request".into(),
            )
        })?) as usize;
        let req_wire = signed.get(4..4 + req_len).ok_or((
            "session_retire_failed".into(),
            "malformed signed request".into(),
        ))?;
        let op_body = signed.get(4 + req_len..).ok_or((
            "session_retire_failed".into(),
            "malformed signed operation".into(),
        ))?;
        let req = engram_core::signed_req::req_from_bytes(req_wire).ok_or((
            "session_retire_failed".into(),
            "malformed signed request".into(),
        ))?;
        let handle = target
            .authorize_session_op(ks.account_id, session_ref, signed.clone())
            .map_err(|error| ("session_retire_failed".into(), format!("{error:?}")))?;
        target
            .session_op(
                ks.account_id,
                session_ref,
                engram_core::cloud::session_gateway::request_wire(&req, &handle, op_body),
            )
            .map_err(|error| ("session_retire_failed".into(), format!("{error:?}")))?;

        let transport = session::lease_driver::CloudLeaseTransport {
            target,
            account_id: ks.account_id,
            session_ref,
            device_seed: ks.device_seed,
            holder: ks.device_pseudonym,
            control_head: ks.control_head,
            account_generation: generation,
        };
        let mut driver = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        driver
            .release()
            .map_err(|error| ("session_retire_release_failed".into(), format!("{error:?}")))?;

        let mut updated = row;
        updated.state = engram_store::LeaseState::Inactive;
        updated.acquire_id = None;
        store.put_lease_state(&updated).map_err(store_error)?;
        store
            .put_retired_root(&engram_store::RetiredRootRow {
                session_ref,
                terminal_header_hash,
                terminal_token_seq: token_seq,
            })
            .map_err(store_error)?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "retired": true, "terminalRootPreserved": true }),
        )
    }

    /// §16.4 steps 2-3, run after every successful acquire: verify the
    /// cloud head (or accept an empty session), then check publication
    /// headroom. The lease only becomes ACTIVE — and the writer gate only
    /// opens — when both succeed; verification failure parks the lease.
    fn complete_takeover_verify(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
    ) -> Result<(), (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "takeover verification requires the module store".into(),
        ))?;
        let verified = match read_current_session_token(target, ks, session_ref) {
            // Empty session: nothing to verify — a fresh lineage's first
            // holder is trivially at the head.
            Ok(None) => true,
            Ok(Some((_, token))) => {
                let roster_ok = ks.roster_devices.iter().any(|(pubkey, _)| {
                    ed25519_dalek::VerifyingKey::from_bytes(pubkey)
                        .map(|key| token.verify(&key))
                        .unwrap_or(false)
                });
                roster_ok && token.body.session_ref == session_ref
            }
            // An unreadable/undecryptable head is a verification FAILURE
            // (fail closed), not a transport hiccup to retry through.
            Err(_) => false,
        };
        let generation = target
            .current_generation(&ks.account_id)
            .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
        let transport = session::lease_driver::CloudLeaseTransport {
            target: target.clone(),
            account_id: ks.account_id,
            session_ref,
            device_seed: ks.device_seed,
            holder: ks.device_pseudonym,
            control_head: ks.control_head,
            account_generation: generation,
        };
        let mut driver = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        if !verified {
            driver
                .takeover_failed()
                .map_err(|error| ("takeover_park_failed".into(), format!("{error:?}")))?;
            return Err((
                "takeover_verification_failed".into(),
                "the cloud head did not verify against the roster; the lease is parked".into(),
            ));
        }
        driver
            .takeover_verified()
            .map_err(|error| ("takeover_verify_failed".into(), format!("{error:?}")))?;
        // Publication axis: quota headroom from the account state. The DO
        // enforces authoritatively at reserve time; this merely opens the
        // client-side gate.
        let state = target
            .account_state(ks.account_id)
            .map_err(|error| ("cloud_unreachable".into(), format!("{error:?}")))?;
        let used = state["usedBytes"].as_u64().unwrap_or(0);
        let quota = state["quotaBytes"].as_u64().unwrap_or(0);
        if used < quota {
            driver
                .publication_cleared()
                .map_err(|error| ("publication_axis_failed".into(), format!("{error:?}")))?;
        } else {
            driver
                .publication_quota_blocked()
                .map_err(|error| ("publication_axis_failed".into(), format!("{error:?}")))?;
        }
        Ok(())
    }

    fn session_scheduler_tick(&self) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        let Ok(_guard) = RunGuard::acquire(self, RunKind::Backup) else {
            return;
        };
        let rows = match store.lease_states() {
            Ok(rows) => rows,
            Err(_) => return,
        };
        let Some(path) = config::default_path() else {
            return;
        };
        let Ok(Some(cfg)) = config::load(&path) else {
            return;
        };
        let (Some(worker_url), Some(jwt_path)) = (cfg.worker_url, cfg.jwt_path) else {
            return;
        };
        let Ok(jwt) = config::read_jwt(&jwt_path) else {
            return;
        };
        let target = cloud::CloudTarget::new(worker_url, jwt, None);
        self.drive_session_scheduler_tick(store, rows, &target);
    }

    #[cfg(test)]
    fn session_scheduler_tick_with_target(&self, target: &cloud::CloudTarget) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        let Ok(_guard) = RunGuard::acquire(self, RunKind::Backup) else {
            return;
        };
        let rows = match store.lease_states() {
            Ok(rows) => rows,
            Err(_) => return,
        };
        self.drive_session_scheduler_tick(store, rows, target);
    }

    fn drive_session_scheduler_tick(
        &self,
        store: &engram_store::EngramStore,
        rows: Vec<engram_store::LeaseRow>,
        target: &cloud::CloudTarget,
    ) {
        let Some(ks) = self.enrollment() else {
            return;
        };
        let account_generation = self
            .attest_reseed_session_index(target)
            .or_else(|_| {
                target
                    .current_generation(&ks.account_id)
                    .map_err(|error| ("generation_unavailable".to_string(), format!("{error:?}")))
            })
            .ok();
        for row in rows.into_iter().filter(|row| {
            matches!(
                row.state,
                engram_store::LeaseState::Active | engram_store::LeaseState::Uncertain
            )
        }) {
            let Some(generation) = account_generation.or_else(|| {
                (row.state == engram_store::LeaseState::Uncertain).then_some(ks.account_generation)
            }) else {
                continue;
            };
            let transport = session::lease_driver::CloudLeaseTransport {
                target: target.clone(),
                account_id: ks.account_id,
                session_ref: row.session_ref,
                device_seed: ks.device_seed,
                holder: ks.device_pseudonym,
                control_head: ks.control_head,
                account_generation: generation,
            };
            if let Ok(mut driver) =
                session::lease_driver::LeaseDriver::load(store, row.session_ref, transport)
            {
                let now_unix_ms = session_wall_now_ms();
                let renewal = match row.state {
                    engram_store::LeaseState::Active => driver.renew(now_unix_ms),
                    engram_store::LeaseState::Uncertain => driver.resume_renewal(now_unix_ms),
                    _ => unreachable!("scheduler filter admits only renewable lease states"),
                };
                if renewal.is_ok()
                    && driver.state().lease == engram_core::cloud::session_lease::LeaseState::Active
                {
                    let _ = self.drive_session_writer(target, &ks, row.session_ref, false);
                }
            }
        }
    }

    fn attest_reseed_session_index(
        &self,
        target: &cloud::CloudTarget,
    ) -> Result<u32, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session root attestation requires the module store".into(),
        ))?;
        let kf = self.keystore.as_ref().ok_or((
            "no_storage".into(),
            "session root attestation requires the keystore".into(),
        ))?;
        let ks = self
            .enrollment()
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        let status = target
            .session_reseed_status(ks.account_id)
            .map_err(|error| ("reseed_attest_failed".into(), format!("{error:?}")))?;
        if !status.session_index_incomplete {
            return Ok(status.generation);
        }

        sync_chain(target, &ks, kf)?;
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared after chain sync".into(),
        ))?;
        let roots = local_root_set(store)?;
        let encoded = roots
            .canonical_bytes()
            .map_err(|_| ("roots_invalid".into(), "root set exceeds its bound".into()))?;
        target
            .session_roots_attest(ks.account_id, ks.device_seed, ks.control_head, encoded)
            .map_err(|error| ("reseed_attest_failed".into(), format!("{error:?}")))?;

        // The attestation mutates account state, so only a post-attestation
        // generation may authorize the session registrations and lease work.
        let generation = target
            .current_generation(&ks.account_id)
            .map_err(|error| ("reseed_attest_failed".into(), format!("{error:?}")))?;
        let context = engram_core::client_ops::OpContext {
            account_id: ks.account_id,
            control_head: ks.control_head,
            account_generation: generation,
            expiry_do_ms: session_wall_now_ms().saturating_add(120_000),
        };
        let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        for root in roots.live {
            let wire = engram_core::client_ops::session_register(
                &key,
                &context,
                root.session_ref,
                session_nonce(),
            );
            target
                .session_register(ks.account_id, wire)
                .map_err(|error| ("reseed_attest_failed".into(), format!("{error:?}")))?;
        }
        Ok(generation)
    }

    fn roots(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "root service requires the module store".into(),
        ))?;
        let roots = local_root_set(store)?;
        if let Some(peer) = params.get("peerRoots").and_then(serde_json::Value::as_str) {
            let peer = hex_decode(peer)
                .ok_or(("invalid_request".into(), "peerRoots must be hex".into()))?;
            let peer = engram_core::roots::RootSet::decode(&peer)
                .map_err(|_| ("roots_invalid".into(), "peer root set is invalid".into()))?;
            if roots.compare_monotonic(&peer).is_err() {
                return Err((
                    "root_equivocation".into(),
                    "peer root set regressed or continued a retired chain".into(),
                ));
            }
        }
        let encoded = roots
            .canonical_bytes()
            .map_err(|_| ("roots_invalid".into(), "root set exceeds its bound".into()))?;
        store.put_root_set(&encoded).map_err(store_error)?;
        Ok(
            json!({ "version": engram_core::roots::ROOTS_VERSION, "encoded": hex_bytes(&encoded), "live": roots.live.iter().map(|root| json!({ "sessionRef": hex16(&root.session_ref), "tokenHash": hex32(&root.token_hash), "tokenSeq": root.token_seq })).collect::<Vec<_>>(), "retired": roots.retired.iter().map(|root| json!({ "sessionRef": hex16(&root.session_ref), "terminalHeaderHash": hex32(&root.terminal_header_hash), "terminalTokenSeq": root.terminal_token_seq })).collect::<Vec<_>>() }),
        )
    }
}

const GENESIS_DERIVATION_CONTEXT: &str = "engram/v1/device-keyed-genesis-resume";
const ROTATION_DERIVATION_CONTEXT: &str = "engram/v1/device-keyed-rotation-resume";

struct RotationMaterial {
    bmk: [u8; 32],
    code: String,
    wrapper_locator: [u8; 32],
    wrapper_wire: Vec<u8>,
    control_record: Vec<u8>,
}

impl Drop for RotationMaterial {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bmk.zeroize();
        self.code.zeroize();
    }
}

fn derive_device_keyed_bytes<const N: usize>(
    context: &str,
    device_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    derivation_seed: &[u8; 32],
    key_epoch: u32,
    label: &[u8],
) -> [u8; N] {
    let mut key = blake3::derive_key(context, device_seed);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    use zeroize::Zeroize;
    key.zeroize();
    hasher.update(account_id);
    hasher.update(keyset_id);
    hasher.update(&key_epoch.to_le_bytes());
    hasher.update(derivation_seed);
    hasher.update(label);
    let mut output = [0u8; N];
    hasher.finalize_xof().fill(&mut output);
    output
}

fn derived_genesis_code(
    device_seed: &[u8; 32],
    account_id: &[u8; 16],
    keyset_id: &[u8; 16],
    derivation_seed: &[u8; 32],
) -> String {
    engram_core::wrapper::generate_code(&derive_device_keyed_bytes(
        GENESIS_DERIVATION_CONTEXT,
        device_seed,
        account_id,
        keyset_id,
        derivation_seed,
        0,
        b"recovery-code",
    ))
}

fn pending_genesis_response(
    ks: &keystore::Keystore,
    pending: &engram_store::PendingRecoveryConfirm,
) -> Result<serde_json::Value, (String, String)> {
    if pending.account_id != ks.account_id || pending.key_epoch != 0 {
        return Err((
            "enrollment_state_invalid".into(),
            "pending recovery confirmation does not belong to this genesis ceremony".into(),
        ));
    }
    let seed = pending.derivation_seed.ok_or((
        "recovery_confirmation_pending".into(),
        "the legacy enrollment recovery code was never journalled and cannot be displayed again"
            .into(),
    ))?;
    let code = derived_genesis_code(&ks.device_seed, &ks.account_id, &ks.keyset_id, &seed);
    let normalized = engram_core::wrapper::normalize_code(&code)
        .map_err(|error| ("enrollment_state_invalid".into(), format!("{error:?}")))?;
    if *blake3::hash(normalized.as_bytes()).as_bytes() != pending.code_hash {
        return Err((
            "enrollment_state_invalid".into(),
            "pending recovery code no longer matches its device-keyed derivation".into(),
        ));
    }
    let wrapper_ct_hash = blake3::hash(&ks.wrapper_wire);
    Ok(json!({
        "account": hex16(&ks.account_id),
        "accountUlid": engram_core::ulid::encode(ks.account_id),
        "engramBinding": {
            "wrapper_locator": engram_core::jwt::b64url_encode(&ks.wrapper_locator),
            "wrapper_ct_hash": engram_core::jwt::b64url_encode(wrapper_ct_hash.as_bytes()),
            "genesis_hash": engram_core::jwt::b64url_encode(&ks.control_head),
        },
        "devicePseudonym": hex16(&ks.device_pseudonym),
        "recoveryCode": code,
        "wrapperLocator": hex32(&ks.wrapper_locator),
        "cloud": "pending: wrapper + genesis upload run when the cloud plane deploys",
        "complete": false,
        "recoveryConfirmationRequired": true,
        "detail": "type the recovery code again with engram.recovery_confirm before treating enrollment as complete",
    }))
}

fn derive_rotation_bytes<const N: usize>(
    ks: &keystore::Keystore,
    derivation_seed: &[u8; 32],
    new_epoch: u32,
    label: &[u8],
) -> [u8; N] {
    derive_device_keyed_bytes(
        ROTATION_DERIVATION_CONTEXT,
        &ks.device_seed,
        &ks.account_id,
        &ks.keyset_id,
        derivation_seed,
        new_epoch,
        label,
    )
}

fn derived_rotation_code(
    ks: &keystore::Keystore,
    derivation_seed: &[u8; 32],
    new_epoch: u32,
) -> String {
    engram_core::wrapper::generate_code(&derive_rotation_bytes(
        ks,
        derivation_seed,
        new_epoch,
        b"recovery-code",
    ))
}

fn pending_rotation_response(
    ks: &keystore::Keystore,
    pending: &engram_store::PendingRecoveryConfirm,
) -> Result<serde_json::Value, (String, String)> {
    if pending.account_id != ks.account_id {
        return Err((
            "rotation_state_invalid".into(),
            "pending recovery confirmation belongs to another account".into(),
        ));
    }
    let mut response = json!({
        "revoked": true,
        "rotation": "landed",
        "keyEpoch": pending.key_epoch,
        "complete": false,
        "recoveryConfirmationRequired": true,
        "detail": "type the recovery code again with engram.recovery_confirm before treating rotation as complete",
    });
    if let Some(seed) = pending.derivation_seed {
        let code = derived_rotation_code(ks, &seed, pending.key_epoch);
        let normalized = engram_core::wrapper::normalize_code(&code)
            .map_err(|error| ("rotation_state_invalid".into(), format!("{error:?}")))?;
        if *blake3::hash(normalized.as_bytes()).as_bytes() != pending.code_hash {
            return Err((
                "rotation_state_invalid".into(),
                "pending recovery code no longer matches its derivation".into(),
            ));
        }
        response["recoveryCode"] = json!(code);
    }
    Ok(response)
}

struct DerivedRotationPayload {
    bmk: [u8; 32],
    code: String,
    recovery_authority: [u8; 32],
    wrapper_locator: [u8; 32],
    wrapper_wire: Vec<u8>,
}

impl Drop for DerivedRotationPayload {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bmk.zeroize();
        self.code.zeroize();
    }
}

fn derive_rotation_payload(
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    derivation_seed: &[u8; 32],
    new_epoch: u32,
) -> Result<DerivedRotationPayload, (String, String)> {
    let genesis_hash = chain
        .first()
        .map(engram_core::control::record_hash)
        .ok_or(("chain_invalid".into(), "empty chain".into()))?;
    let bmk = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"backup-master-key");
    let mut recovery_seed =
        derive_rotation_bytes(ks, derivation_seed, new_epoch, b"recovery-signing-seed");
    let code = derived_rotation_code(ks, derivation_seed, new_epoch);
    let wrapper_salt = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-salt");
    let wrapper_nonce = derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-nonce");
    let locator_salt: [u8; 32] =
        derive_rotation_bytes(ks, derivation_seed, new_epoch, b"wrapper-locator");
    let recovery_key = ed25519_dalek::SigningKey::from_bytes(&recovery_seed);
    use zeroize::Zeroize;
    recovery_seed.zeroize();

    let mut bmks = ks
        .bmks
        .iter()
        .filter(|(epoch, _)| *epoch < new_epoch)
        .copied()
        .collect::<Vec<_>>();
    bmks.push((new_epoch, bmk));
    let mut payload = engram_core::account::build_wrapper_payload(
        &ks.keyset_id,
        &bmks,
        &recovery_key,
        &genesis_hash,
    );
    let wrapper_result = engram_core::wrapper::seal_wrapper(
        &code,
        &ks.account_id,
        &ks.keyset_id,
        new_epoch,
        engram_core::wrapper::ArgonParams::default(),
        wrapper_salt,
        wrapper_nonce,
        &payload,
    );
    payload.zeroize();
    for (_, stored_bmk) in &mut bmks {
        stored_bmk.zeroize();
    }
    let wrapper_wire = wrapper_result
        .map_err(|error| ("rotation_failed".into(), format!("wrapper: {error:?}")))?;
    let mut locator_material = Vec::with_capacity(48);
    locator_material.extend_from_slice(&locator_salt);
    locator_material.extend_from_slice(b"engram/v1/wrapper");

    Ok(DerivedRotationPayload {
        bmk,
        code,
        recovery_authority: recovery_key.verifying_key().to_bytes(),
        wrapper_locator: *blake3::hash(&locator_material).as_bytes(),
        wrapper_wire,
    })
}

fn rotation_material_from_wal(
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    row: &engram_store::RotationWalRow,
) -> Result<RotationMaterial, (String, String)> {
    let derived = derive_rotation_payload(ks, chain, &row.derivation_seed, row.new_epoch)?;
    let stored = engram_core::control::record_from_bytes(&row.control_record).ok_or((
        "rotation_wal_invalid".into(),
        "stored KEY_ROTATE record is undecodable".into(),
    ))?;
    let ts = match stored.body {
        engram_core::control::RecordBody::KeyRotate {
            new_key_epoch,
            new_wrapper_locator,
            new_wrapper_ct_hash,
            new_recovery_authority_pubkey,
            bmk_commitment,
            ts,
        } if new_key_epoch == row.new_epoch
            && new_wrapper_locator == derived.wrapper_locator
            && new_wrapper_ct_hash == *blake3::hash(&derived.wrapper_wire).as_bytes()
            && new_recovery_authority_pubkey == derived.recovery_authority
            && bmk_commitment
                == engram_core::control::bmk_commitment(
                    &ks.keyset_id,
                    row.new_epoch,
                    &derived.bmk,
                ) =>
        {
            ts
        }
        _ => {
            return Err((
                "rotation_wal_invalid".into(),
                "stored KEY_ROTATE does not match its device-keyed derivation".into(),
            ))
        }
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let expected = engram_core::control::sign_record(
        stored.parent,
        stored.seq,
        &signer,
        engram_core::control::RecordBody::KeyRotate {
            new_key_epoch: row.new_epoch,
            new_wrapper_locator: derived.wrapper_locator,
            new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
            new_recovery_authority_pubkey: derived.recovery_authority,
            bmk_commitment: engram_core::control::bmk_commitment(
                &ks.keyset_id,
                row.new_epoch,
                &derived.bmk,
            ),
            ts,
        },
    );
    if engram_core::control::record_to_bytes(&expected) != row.control_record {
        return Err((
            "rotation_wal_invalid".into(),
            "stored KEY_ROTATE signature or chain position changed".into(),
        ));
    }

    Ok(RotationMaterial {
        bmk: derived.bmk,
        code: derived.code.clone(),
        wrapper_locator: derived.wrapper_locator,
        wrapper_wire: derived.wrapper_wire.clone(),
        control_record: row.control_record.clone(),
    })
}

#[cfg(test)]
static ROTATION_CRASH_AFTER_APPEND_ACCOUNT: std::sync::Mutex<Option<[u8; 16]>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
static ROTATION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
fn inject_rotation_crash_after_append(account_id: [u8; 16]) {
    *ROTATION_CRASH_AFTER_APPEND_ACCOUNT.lock().unwrap() = Some(account_id);
}

fn degraded_rotation_blocker(
    chain: &[engram_core::control::ControlRecord],
) -> Option<serde_json::Value> {
    let mut latest_revoke = None;
    for record in chain {
        if let engram_core::control::RecordBody::RosterRevoke { .. } = record.body {
            latest_revoke = Some(record.seq);
        }
    }
    let revoke_seq = latest_revoke?;
    let rotated = chain.iter().any(|record| {
        record.seq > revoke_seq
            && matches!(
                record.body,
                engram_core::control::RecordBody::KeyRotate { .. }
            )
    });
    (!rotated).then(|| json!({
        "name": "revocation_rotation_required",
        "severity": "loud",
        "message": "revoked device may retain pre-rotation keys; rotate to restore full protection",
        "revokeSeq": revoke_seq,
    }))
}

fn decode_blob(params: &serde_json::Value, field: &str) -> Result<Vec<u8>, (String, String)> {
    let value = params[field].as_str().ok_or((
        "invalid_request".into(),
        format!("{field} must be base64url"),
    ))?;
    engram_core::jwt::b64url_decode(value).ok_or((
        "invalid_request".into(),
        format!("{field} is not valid base64url"),
    ))
}

fn decode_fixed_blob(
    params: &serde_json::Value,
    field: &str,
) -> Result<[u8; 32], (String, String)> {
    let value = decode_blob(params, field)?;
    value.try_into().map_err(|_| {
        (
            "invalid_request".into(),
            format!("{field} must decode to 32 bytes"),
        )
    })
}

fn decode_verified_chain(
    wires: &[Vec<u8>],
) -> Result<Vec<engram_core::control::ControlRecord>, (String, String)> {
    let chain = wires
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire))
        .collect::<Option<Vec<_>>>()
        .ok_or(("chain_invalid".into(), "undecodable control record".into()))?;
    engram_core::control::verify_chain(&chain)
        .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
    Ok(chain)
}

fn fetch_verified_control_chain(
    target: Option<&cloud::CloudTarget>,
    account_id: &[u8; 16],
) -> Result<Option<Vec<engram_core::control::ControlRecord>>, (String, String)> {
    target
        .map(|target| {
            let wires = target
                .get_chain(account_id, 0)
                .map_err(|error| ("cloud_unreachable".to_string(), format!("{error:?}")))?;
            decode_verified_chain(&wires)
        })
        .transpose()
}

/// A verified chain authorizes the signer at the manifest's own control head.
/// Without that history, a signer missing from today's roster is unknown rather
/// than corrupt; body and CommitRef failures remain corruption in either mode.
fn verify_manifest_with_available_chain(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &engram_core::commit::CommitRef,
    chain: Option<&[engram_core::control::ControlRecord]>,
    keystore: &keystore::Keystore,
) -> Result<engram_core::commit::VerifiedManifest, (String, String)> {
    let verification = match chain {
        Some(chain) => engram_core::commit::verify_manifest_object_at_chain(
            object_id, plaintext, expected, None, chain,
        ),
        None => {
            let own_key = ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed);
            let mut roster_keys = vec![own_key.verifying_key()];
            roster_keys.extend(
                keystore
                    .roster_devices
                    .iter()
                    .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
            );
            engram_core::commit::verify_manifest_object(
                object_id,
                plaintext,
                expected,
                None,
                &roster_keys,
            )
        }
    };

    match verification {
        Err(engram_core::commit::ManifestResolveError::UnauthorizedSignature) if chain.is_none() => {
            Err((
                "authorization_unavailable_offline".into(),
                "manifest signer is not in the current roster; connect to the cloud to verify its historical authorization".into(),
            ))
        }
        Err(error) => Err((
            "object_corrupt".into(),
            format!("manifest resolver: {error}"),
        )),
        Ok(verified) => Ok(verified),
    }
}

fn cloud_route_error(error: cloud::CloudError) -> (String, String) {
    match error {
        cloud::CloudError::Rejected(status, detail) => (
            "gateway_refused".into(),
            format!("gateway rejected operation ({status}): {detail}"),
        ),
        other => ("cloud_unreachable".into(), format!("{other:?}")),
    }
}

fn purge_account_absent(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
) -> Result<bool, cloud::CloudError> {
    match target.get_chain(&account_id, 0) {
        Ok(chain) => Ok(chain.is_empty()),
        Err(cloud::CloudError::Rejected(404, _)) => Ok(true),
        Err(error) => Err(error),
    }
}

fn complete_local_purge(
    keystore: &keystore::KeystoreFile,
    store: &engram_store::EngramStore,
    account_id: [u8; 16],
    result: serde_json::Value,
) -> Result<serde_json::Value, (String, String)> {
    keystore
        .mark_cloud_purged()
        .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
    store
        .complete_pending_purge(account_id)
        .map_err(store_error)?;
    Ok(
        json!({ "purged": true, "complete": true, "status": "purged", "detail": "cloud state deleted; local staged data remains available in local-only mode", "job": result }),
    )
}

fn fresh_pseudonym(devices: &std::collections::BTreeMap<[u8; 32], [u8; 16]>) -> [u8; 16] {
    loop {
        let mut candidate = [0u8; 16];
        getrandom::getrandom(&mut candidate).expect("OS CSPRNG");
        if !devices.values().any(|value| value == &candidate) {
            return candidate;
        }
    }
}

fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(0)
}

fn local_token_roots(
    store: &engram_store::EngramStore,
) -> Result<Vec<engram_core::enrollment::EnrollmentTokenRoot>, engram_store::EngramStoreError> {
    let mut roots = Vec::new();
    for lease in store.lease_states()? {
        if let Some(root) = store.session_root(lease.session_ref)? {
            roots.push(engram_core::enrollment::EnrollmentTokenRoot {
                session_ref: root.session_ref,
                token_hash: root.last_verified_token_hash,
                token_seq: root.token_seq,
            });
        }
    }
    Ok(roots)
}

fn local_retired_roots(
    store: &engram_store::EngramStore,
) -> Result<Vec<engram_core::enrollment::EnrollmentRetiredRoot>, engram_store::EngramStoreError> {
    Ok(store
        .retired_roots()?
        .into_iter()
        .map(|root| engram_core::enrollment::EnrollmentRetiredRoot {
            session_ref: root.session_ref,
            terminal_header_hash: root.terminal_header_hash,
            terminal_token_seq: root.terminal_token_seq,
        })
        .collect())
}

fn local_root_set(
    store: &engram_store::EngramStore,
) -> Result<engram_core::roots::RootSet, (String, String)> {
    let retired_rows = store.retired_roots().map_err(store_error)?;
    let retired_refs: std::collections::BTreeSet<_> =
        retired_rows.iter().map(|root| root.session_ref).collect();
    let mut live = Vec::new();
    for row in store.lease_states().map_err(store_error)? {
        if retired_refs.contains(&row.session_ref) {
            continue;
        }
        if let Some(root) = store.session_root(row.session_ref).map_err(store_error)? {
            live.push(engram_core::roots::TokenRoot {
                session_ref: root.session_ref,
                token_hash: root.last_verified_token_hash,
                token_seq: root.token_seq,
            });
        }
    }
    if live.is_empty() && retired_rows.is_empty() {
        match store.root_set().map_err(store_error)? {
            Some(blob) => engram_core::roots::RootSet::decode(&blob).map_err(|_| {
                (
                    "roots_invalid".into(),
                    "persisted root set is invalid".into(),
                )
            }),
            None => Ok(engram_core::roots::RootSet::default()),
        }
    } else {
        Ok(engram_core::roots::RootSet {
            live,
            retired: retired_rows
                .into_iter()
                .map(|root| engram_core::roots::RetiredTokenRoot {
                    session_ref: root.session_ref,
                    terminal_header_hash: root.terminal_header_hash,
                    terminal_token_seq: root.terminal_token_seq,
                })
                .collect(),
        })
    }
}

fn session_nonce() -> [u8; 24] {
    let mut value = [0; 24];
    getrandom::getrandom(&mut value).expect("OS CSPRNG");
    value
}
fn session_wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

fn store_error(error: engram_store::EngramStoreError) -> (String, String) {
    ("store_error".into(), format!("{error:?}"))
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    (0..value.len() / 2)
        .map(|i| u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).ok())
        .collect()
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
    sync_chain_settling(target, ks, kf, None)
}

fn pending_recovery_reset_witness(
    witnesses: &[(u64, Vec<u8>)],
) -> Option<(engram_core::control::ControlRecord, Vec<u8>)> {
    witnesses.iter().rev().find_map(|(seq, wire)| {
        let record = engram_core::control::record_from_bytes(wire)?;
        (record.seq == *seq
            && matches!(
                record.body,
                engram_core::control::RecordBody::RecoveryReset { .. }
            ))
        .then_some((record, wire.clone()))
    })
}

fn settle_pending_control_appends(
    store: &engram_store::EngramStore,
    through_seq: u64,
) -> Result<(), (String, String)> {
    let preserve_from = if store
        .pending_recovery_confirm()
        .map_err(store_error)?
        .is_some()
    {
        let witnesses = store.pending_control_appends().map_err(store_error)?;
        pending_recovery_reset_witness(&witnesses).map(|(record, _)| record.seq)
    } else {
        None
    };
    store
        .clear_pending_control_appends_preserving_from(through_seq, preserve_from)
        .map_err(store_error)
}

/// `sync_chain`, plus settlement of any pending control appends against what
/// the server actually holds.
///
/// The verified chain is the only evidence that decides whether an append
/// landed, so pending rows are cleared here and nowhere else: a device that
/// dropped them on a hopeful signal would lose the record it needs precisely
/// in the case where the append did not land.
fn sync_chain_settling(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
    store: Option<&engram_store::EngramStore>,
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
        .ok_or((
            "chain_invalid".to_string(),
            "undecodable control record".to_string(),
        ))?;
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
    // Best-effort generation persistence: the worker-token mint signs
    // with the keystore's persisted generation (the §2A fence demands
    // equality), so learn reseed bumps here — the one chokepoint every
    // cloud op sequence passes through. A failed read is fine; the
    // persisted value stands until a credentialed read succeeds.
    if let Ok(generation) = target.current_generation(&ks.account_id) {
        let _ = kf.advance_account_generation(generation);
    }
    // Settle by POSITION rather than by outcome: everything at or below the
    // server's head seq is decided, landed or not, because the served chain is
    // authoritative about what that position holds. Anything above it is still
    // genuinely unknown and stays.
    if let Some(store) = store {
        let _ = settle_pending_control_appends(store, roster.head_seq);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RestoreDurabilityLabel {
    historical_restore: bool,
    durability: &'static str,
}

fn restore_durability_label(
    requested: ([u8; 16], [u8; 32]),
    heads: &[cloud::GcSnapshotHead],
) -> Option<RestoreDurabilityLabel> {
    let is_current_head = heads.iter().any(|head| {
        hex_to_16(&head.object_id) == Some(requested.0)
            && hex_to_32(&head.commit_hash) == Some(requested.1)
    });
    (!is_current_head).then_some(RestoreDurabilityLabel {
        historical_restore: true,
        durability: "best-effort: non-head generations may be partially garbage-collected",
    })
}

fn label_restore_result(
    mut result: serde_json::Value,
    label: Option<RestoreDurabilityLabel>,
) -> serde_json::Value {
    if let Some(label) = label {
        result["historicalRestore"] = json!(label.historical_restore);
        result["durability"] = json!(label.durability);
    }
    result
}

fn hex_to_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

const OBJ_REF_WIRE_BYTES: usize = 16 + 32 + 1 + 4 + 8;

/// Encode locally persisted archive references. The session status endpoint
/// exposes only object ids, so the writer retains the authenticated
/// references required by its next fold marker.
fn encode_cumulative_archive_index(
    references: &[engram_core::cloud::token::ObjRef],
) -> Result<Vec<u8>, String> {
    if references.len() > engram_core::cloud::token::MAX_CUMULATIVE_ARCHIVES {
        return Err("cumulative archive index exceeds the protocol cap".into());
    }
    let mut bytes = Vec::with_capacity(4 + OBJ_REF_WIRE_BYTES * references.len());
    bytes.extend_from_slice(&(references.len() as u32).to_le_bytes());
    for reference in references {
        bytes.extend_from_slice(&reference.object_id);
        bytes.extend_from_slice(&reference.digest);
        bytes.push(reference.encoding_id);
        bytes.extend_from_slice(&reference.key_epoch.to_le_bytes());
        bytes.extend_from_slice(&reference.raw_len.to_le_bytes());
    }
    Ok(bytes)
}

fn decode_cumulative_archive_index(
    bytes: &[u8],
) -> Result<Vec<engram_core::cloud::token::ObjRef>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let count_bytes: [u8; 4] = bytes
        .get(..4)
        .ok_or_else(|| "cumulative archive index is truncated".to_string())?
        .try_into()
        .map_err(|_| "cumulative archive index is malformed".to_string())?;
    let count = u32::from_le_bytes(count_bytes) as usize;
    if count > engram_core::cloud::token::MAX_CUMULATIVE_ARCHIVES
        || bytes.len() != 4 + count * OBJ_REF_WIRE_BYTES
    {
        return Err("cumulative archive index is malformed".into());
    }
    let mut references = Vec::with_capacity(count);
    let mut at = 4;
    for _ in 0..count {
        let object_id = bytes[at..at + 16]
            .try_into()
            .map_err(|_| "cumulative archive index is malformed".to_string())?;
        at += 16;
        let digest = bytes[at..at + 32]
            .try_into()
            .map_err(|_| "cumulative archive index is malformed".to_string())?;
        at += 32;
        let encoding_id = bytes[at];
        at += 1;
        let key_epoch = u32::from_le_bytes(
            bytes[at..at + 4]
                .try_into()
                .map_err(|_| "cumulative archive index is malformed".to_string())?,
        );
        at += 4;
        let raw_len = u64::from_le_bytes(
            bytes[at..at + 8]
                .try_into()
                .map_err(|_| "cumulative archive index is malformed".to_string())?,
        );
        at += 8;
        references.push(engram_core::cloud::token::ObjRef {
            object_id,
            digest,
            encoding_id,
            key_epoch,
            raw_len,
        });
    }
    if references
        .windows(2)
        .any(|pair| pair[0].object_id >= pair[1].object_id)
    {
        return Err("cumulative archive index is not canonical".into());
    }
    Ok(references)
}

fn session_archive_ids(status: &serde_json::Value) -> Result<Vec<[u8; 16]>, String> {
    status["cumulativeArchiveIndex"]
        .as_array()
        .ok_or_else(|| "session status has no cumulative archive index".to_string())?
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(hex_to_16)
                .ok_or_else(|| "session status contains an invalid archive id".to_string())
        })
        .collect()
}

fn read_session_header_interval(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
    session_ref: [u8; 16],
) -> Result<Vec<Vec<u8>>, String> {
    let token = target
        .session_token(account_id, session_ref)
        .map_err(|error| format!("session token read failed: {error:?}"))?;
    token["headerInterval"]
        .as_array()
        .ok_or_else(|| "session token has no header interval".to_string())?
        .iter()
        .map(|value| {
            let bytes = value
                .as_str()
                .and_then(hex_decode)
                .ok_or_else(|| "session token contains an invalid header".to_string())?;
            engram_core::cloud::token::AncestryHeader::decode(&bytes)
                .map_err(|error| format!("session token header is malformed: {error:?}"))?;
            Ok(bytes)
        })
        .collect()
}

fn header_archive_object_id(session_ref: [u8; 16], claim_seq: u64, archive: &[u8]) -> [u8; 16] {
    let mut material = Vec::with_capacity(16 + 8 + 32 + 24);
    material.extend_from_slice(b"engram/v1/header-archive");
    material.extend_from_slice(&session_ref);
    material.extend_from_slice(&claim_seq.to_le_bytes());
    material.extend_from_slice(blake3::hash(archive).as_bytes());
    blake3::hash(&material).as_bytes()[..16].try_into().unwrap()
}

fn prepare_header_archive_upload(
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    key_epoch: u32,
    bmk: [u8; 32],
    session_ref: [u8; 16],
    claim_seq: u64,
    archive: &[u8],
) -> Result<
    (
        session::writer::TailUpload,
        engram_core::cloud::token::ObjRef,
    ),
    String,
> {
    let object_id = header_archive_object_id(session_ref, claim_seq, archive);
    let context = engram_core::envelope::ObjectContext {
        account_id,
        keyset_id,
        object_id,
        object_type: engram_core::envelope::ObjectType::TokenHeaderArchive,
        key_epoch,
        encoding: engram_core::envelope::Encoding::Raw,
    };
    let mut nonce_material = Vec::with_capacity(51);
    nonce_material.extend_from_slice(b"engram/header-archive-nonce");
    nonce_material.extend_from_slice(&object_id);
    nonce_material.extend_from_slice(&claim_seq.to_le_bytes());
    let nonce: [u8; 24] = blake3::hash(&nonce_material).as_bytes()[..24]
        .try_into()
        .unwrap();
    let sealed = engram_core::envelope::seal(&bmk, &context, &nonce, archive)
        .map_err(|error| format!("header archive sealing failed: {error:?}"))?;
    let reference = engram_core::cloud::token::ObjRef {
        object_id,
        digest: *blake3::hash(&sealed).as_bytes(),
        encoding_id: engram_core::envelope::Encoding::Raw as u8,
        key_epoch,
        raw_len: sealed.len() as u64,
    };
    Ok((
        session::writer::TailUpload {
            object_id,
            session_ref,
            claim_seq,
            first_seq: 0,
            last_seq: 0,
            bytes: sealed,
        },
        reference,
    ))
}

fn reconstruct_archive_index(
    target: &cloud::CloudTarget,
    archive_ids: &[[u8; 16]],
) -> Result<Vec<engram_core::cloud::token::ObjRef>, String> {
    let mut references = Vec::with_capacity(archive_ids.len());
    for object_id in archive_ids {
        let wire = target
            .get_object(object_id)
            .map_err(|error| format!("header archive fetch failed: {error:?}"))?
            .ok_or_else(|| "header archive is absent from object storage".to_string())?;
        let header = engram_core::envelope::parse_header(&wire)
            .map_err(|_| "header archive envelope is malformed".to_string())?;
        if header.object_type != engram_core::envelope::ObjectType::TokenHeaderArchive
            || header.encoding != engram_core::envelope::Encoding::Raw
        {
            return Err("header archive has an unexpected envelope context".into());
        }
        references.push(engram_core::cloud::token::ObjRef {
            object_id: *object_id,
            digest: *blake3::hash(&wire).as_bytes(),
            encoding_id: header.encoding as u8,
            key_epoch: header.key_epoch,
            raw_len: wire.len() as u64,
        });
    }
    references.sort_by_key(|reference| reference.object_id);
    Ok(references)
}

fn reconcile_pending_fold(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
) -> Result<(), String> {
    let Some(pending) = store
        .pending_writer_fold(session_ref)
        .map_err(|error| format!("pending fold read failed: {error:?}"))?
    else {
        return Ok(());
    };
    let expected_index = decode_cumulative_archive_index(&pending.archive_index)?;
    let status = target
        .session_status(ks.account_id, session_ref)
        .map_err(|error| format!("session status read failed: {error:?}"))?;
    let status_ids = session_archive_ids(&status)?;
    let expected_ids: Vec<_> = expected_index
        .iter()
        .map(|reference| reference.object_id)
        .collect();
    if status["lastCasWasFold"] != serde_json::Value::Bool(true) || status_ids != expected_ids {
        return Ok(());
    }
    let token_seq = status["tokenSeq"]
        .as_u64()
        .ok_or_else(|| "session status has no token sequence".to_string())?;
    let (_, token) = read_current_session_token(target, ks, session_ref)?
        .ok_or_else(|| "fold reconciliation found no current token".to_string())?;
    if token.body.token_seq != token_seq {
        return Err("fold reconciliation observed inconsistent token sequence".into());
    }
    store
        .put_session_root(&engram_store::SessionRootRow {
            session_ref,
            last_verified_token_hash: token
                .body
                .plaintext_hash()
                .map_err(|error| format!("fold reconciliation token hash failed: {error:?}"))?,
            token_seq,
        })
        .map_err(|error| format!("fold reconciliation root write failed: {error:?}"))?;
    store
        .put_writer_claim_seq(session_ref, pending.claim_seq)
        .map_err(|error| format!("fold reconciliation claim write failed: {error:?}"))?;
    store
        .put_writer_uploaded_through(session_ref, token.body.last_seq)
        .map_err(|error| format!("fold reconciliation watermark write failed: {error:?}"))?;
    store
        .commit_pending_writer_fold(session_ref)
        .map_err(|error| format!("fold reconciliation index write failed: {error:?}"))?;
    store
        .put_writer_fold_state(&engram_store::WriterFoldState {
            session_ref,
            barrier_count: 0,
            tail_bytes: 0,
            last_fold_unix_ms: session_wall_now_ms(),
        })
        .map_err(|error| format!("fold reconciliation state write failed: {error:?}"))?;
    Ok(())
}

fn gc_snapshot_pages(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
    lease_id: [u8; 16],
) -> Result<(Vec<cloud::GcSnapshotRow>, cloud::GcSnapshotPage), String> {
    let mut cursor = None;
    let mut previous = [0u8; 32];
    let mut previous_cursor = None;
    let mut rows = Vec::new();
    let mut first = None;
    let mut snapshot_digest = None;
    loop {
        let page = target
            .gc_snapshot(account_id, lease_id, cursor, previous)
            .map_err(|error| format!("{error:?}"))?;
        if !cloud::verify_gc_page_digest(previous, &page) {
            return Err("GC snapshot page digest mismatch".into());
        }
        if snapshot_digest.get_or_insert_with(|| page.snapshot_digest.clone())
            != &page.snapshot_digest
        {
            return Err("GC snapshot digest changed between pages".into());
        }
        if first.is_none() {
            first = Some(page.clone());
        }
        rows.extend(page.rows.clone());
        previous = hex_to_32(&page.page_digest).ok_or("invalid snapshot page digest")?;
        let next = match page.next_cursor.as_deref() {
            Some(value) => Some(hex_to_16(value).ok_or("invalid snapshot cursor")?),
            None => None,
        };
        if let Some(next) = next {
            if previous_cursor.is_some_and(|old| next <= old) {
                return Err("snapshot cursor is not strictly monotone".into());
            }
            previous_cursor = Some(next);
        }
        if page.terminal {
            if next.is_some() || rows.len() as u64 != page.total_count {
                return Err("GC snapshot terminated before all rows arrived".into());
            }
            return Ok((rows, first.unwrap_or(page)));
        }
        if next.is_none() {
            return Err("GC snapshot page omitted terminal cursor".into());
        }
        cursor = next;
    }
}

/// One minute of inventory work leaves at least two minutes for a worst-case
/// 120-second cloud request plus the retirement and capture work in a five-minute tick.
const GC_PREVIEW_SLICE_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);
/// At 256 rows per page this admits inventories above one million objects while
/// still turning a cursor cycle into a finite, diagnostic refusal.
const GC_PREVIEW_PAGE_CAP: u64 = 4_096;
/// A completed inventory is refreshed every 30 minutes. An unfinished walk still
/// resumes every five-minute scheduler tick, independently of this completion cadence.
const GC_PREVIEW_COMPLETED_WALK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(30 * 60);

#[derive(Clone, Copy)]
struct GcPreviewWalkLimits {
    slice_budget: std::time::Duration,
    page_cap: u64,
}

#[derive(Debug)]
enum GcPreviewWalkOutcome {
    Complete(Vec<cloud::GcSnapshotRow>, cloud::GcSnapshotPage),
    Sliced {
        /// Cumulative across every resumed slice of this walk.
        pages_fetched: u64,
        cursor: [u8; 16],
        /// Cumulative across every resumed slice of this walk.
        elapsed_ms: u64,
        /// This slice alone. Carried separately because the slice budget is a
        /// per-slice limit, so the cumulative figures cannot show whether the
        /// bound honoured it -- and a total printed next to a per-slice budget
        /// invites being divided by it.
        slice_pages: u64,
        slice_elapsed_ms: u64,
    },
}

fn gc_preview_pages(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
) -> Result<GcPreviewWalkOutcome, String> {
    let started = std::time::Instant::now();
    gc_preview_pages_with(
        store,
        GcPreviewWalkLimits {
            slice_budget: GC_PREVIEW_SLICE_BUDGET,
            page_cap: GC_PREVIEW_PAGE_CAP,
        },
        |cursor, previous| {
            target
                .gc_preview(account_id, cursor, previous)
                .map_err(|error| format!("{error:?}"))
        },
        || started.elapsed(),
    )
}

fn gc_preview_pages_with<F, N>(
    store: &engram_store::EngramStore,
    limits: GcPreviewWalkLimits,
    mut fetch: F,
    mut slice_elapsed: N,
) -> Result<GcPreviewWalkOutcome, String>
where
    F: FnMut(Option<[u8; 16]>, [u8; 32]) -> Result<cloud::GcSnapshotPage, String>,
    N: FnMut() -> std::time::Duration,
{
    if limits.page_cap == 0 {
        return Err("GC preview page cap must be positive".into());
    }
    let persisted = store
        .gc_preview_walk()
        .map_err(|error| format!("GC preview state read failed: {error}"))?;
    if let Some(state) = persisted
        .as_ref()
        .filter(|state| state.next_cursor.is_none())
    {
        return load_completed_gc_preview(store, state);
    }

    let mut cursor = persisted.as_ref().and_then(|state| state.next_cursor);
    let mut previous = persisted
        .as_ref()
        .map(|state| state.previous_page_digest)
        .unwrap_or([0; 32]);
    let mut identity = persisted
        .as_ref()
        .map(|state| (state.sweep_epoch, state.snapshot_digest));
    let mut pages_fetched = persisted
        .as_ref()
        .map(|state| state.pages_fetched)
        .unwrap_or(0);
    let mut rows_fetched = persisted
        .as_ref()
        .map(|state| state.rows_fetched)
        .unwrap_or(0);
    let mut elapsed_before_slice = persisted
        .as_ref()
        .map(|state| state.elapsed_ms)
        .unwrap_or(0);
    // Baseline for the slice-local page figure. Held separately from the running
    // total so the per-slice number is a derivation of it, not a parallel count.
    let pages_before_slice = pages_fetched;

    loop {
        let elapsed_ms = elapsed_before_slice
            .saturating_add(u64::try_from(slice_elapsed().as_millis()).unwrap_or(u64::MAX));
        if pages_fetched >= limits.page_cap {
            let cursor_detail = cursor
                .as_ref()
                .map(hex16)
                .unwrap_or_else(|| "<start>".into());
            store
                .clear_gc_preview_walk()
                .map_err(|error| format!("GC preview state clear failed: {error}"))?;
            return Err(format!(
                "GC preview page cap hit: pages_fetched={pages_fetched} \
                 page_cap={} cursor={cursor_detail} elapsed_ms={elapsed_ms}",
                limits.page_cap
            ));
        }
        if pages_fetched != 0 && slice_elapsed() >= limits.slice_budget {
            return Ok(GcPreviewWalkOutcome::Sliced {
                pages_fetched,
                cursor: cursor.expect("a persisted non-terminal preview has a cursor"),
                elapsed_ms,
                // Subtracted from the persisted baseline rather than counted
                // separately, so the slice figure cannot drift from the total it
                // is derived from.
                slice_pages: pages_fetched.saturating_sub(pages_before_slice),
                slice_elapsed_ms: u64::try_from(slice_elapsed().as_millis()).unwrap_or(u64::MAX),
            });
        }

        let page = fetch(cursor, previous)?;
        if !cloud::verify_gc_page_digest(previous, &page) {
            return Err(format!(
                "GC preview page digest mismatch: pages_fetched={pages_fetched} \
                 cursor={} elapsed_ms={elapsed_ms}",
                cursor
                    .as_ref()
                    .map(hex16)
                    .unwrap_or_else(|| "<start>".into())
            ));
        }
        let page_snapshot_digest =
            hex_to_32(&page.snapshot_digest).ok_or("invalid GC preview snapshot digest")?;
        let page_identity = (page.sweep_epoch, page_snapshot_digest);
        if identity.is_some_and(|stored| stored != page_identity) {
            // The resumed request itself is discarded: its cursor belonged to the
            // prior identity. Restart at page one before any new rows are admitted.
            store
                .clear_gc_preview_walk()
                .map_err(|error| format!("GC preview stale-state clear failed: {error}"))?;
            cursor = None;
            previous = [0; 32];
            identity = None;
            pages_fetched = 0;
            rows_fetched = 0;
            elapsed_before_slice = 0;
            continue;
        }
        identity.get_or_insert(page_identity);

        let next = page
            .next_cursor
            .as_deref()
            .map(|value| hex_to_16(value).ok_or("invalid preview cursor"))
            .transpose()?;
        let page_digest = hex_to_32(&page.page_digest).ok_or("invalid GC preview page digest")?;
        let next_pages_fetched = pages_fetched.saturating_add(1);
        let next_rows_fetched = rows_fetched.saturating_add(page.rows.len() as u64);
        let elapsed_ms = elapsed_before_slice
            .saturating_add(u64::try_from(slice_elapsed().as_millis()).unwrap_or(u64::MAX));

        if cursor.is_some() && next == cursor {
            let repeated = cursor.expect("cursor equality checked");
            store
                .clear_gc_preview_walk()
                .map_err(|error| format!("GC preview state clear failed: {error}"))?;
            return Err(format!(
                "GC preview cursor did not advance: pages_fetched={next_pages_fetched} \
                 cursor={} elapsed_ms={elapsed_ms}",
                hex16(&repeated)
            ));
        }
        if page.terminal {
            if next.is_some() || next_rows_fetched != page.total_count {
                return Err(format!(
                    "incomplete GC preview: pages_fetched={next_pages_fetched} \
                     rows_fetched={next_rows_fetched} total_count={} elapsed_ms={elapsed_ms}",
                    page.total_count
                ));
            }
        } else if next.is_none() {
            return Err(format!(
                "non-terminal GC preview omitted cursor: \
                 pages_fetched={next_pages_fetched} elapsed_ms={elapsed_ms}"
            ));
        }

        let page_json = serde_json::to_vec(&page)
            .map_err(|error| format!("GC preview page encoding failed: {error}"))?;
        let (sweep_epoch, snapshot_digest) = identity.expect("page identity initialized");
        let state = engram_store::GcPreviewWalkRow {
            sweep_epoch,
            snapshot_digest,
            next_cursor: next,
            previous_page_digest: page_digest,
            pages_fetched: next_pages_fetched,
            rows_fetched: next_rows_fetched,
            elapsed_ms,
            updated_at_ms: wall_now_ms(),
        };
        store
            .append_gc_preview_page(
                &state,
                &page_json,
                page.terminal.then_some(state.updated_at_ms),
            )
            .map_err(|error| format!("GC preview state write failed: {error}"))?;
        if page.terminal {
            return load_completed_gc_preview(store, &state);
        }

        cursor = next;
        previous = page_digest;
        pages_fetched = next_pages_fetched;
        rows_fetched = next_rows_fetched;
    }
}

fn load_completed_gc_preview(
    store: &engram_store::EngramStore,
    state: &engram_store::GcPreviewWalkRow,
) -> Result<GcPreviewWalkOutcome, String> {
    let blobs = store
        .gc_preview_page_blobs()
        .map_err(|error| format!("GC preview pages read failed: {error}"))?;
    if blobs.len() as u64 != state.pages_fetched {
        return Err(format!(
            "GC preview durable page count mismatch: state={} stored={}",
            state.pages_fetched,
            blobs.len()
        ));
    }
    let mut rows = Vec::new();
    let mut first = None;
    let mut terminal = None;
    for blob in blobs {
        let page: cloud::GcSnapshotPage = serde_json::from_slice(&blob)
            .map_err(|error| format!("GC preview page decoding failed: {error}"))?;
        if first.is_none() {
            first = Some(page.clone());
        }
        rows.extend(page.rows.clone());
        terminal = Some(page);
    }
    let terminal = terminal.ok_or("completed GC preview has no durable pages")?;
    if !terminal.terminal
        || terminal.next_cursor.is_some()
        || rows.len() as u64 != state.rows_fetched
        || state.rows_fetched != terminal.total_count
    {
        return Err(format!(
            "completed GC preview is inconsistent: pages_fetched={} rows_fetched={} \
             terminal={} total_count={}",
            state.pages_fetched, state.rows_fetched, terminal.terminal, terminal.total_count
        ));
    }
    Ok(GcPreviewWalkOutcome::Complete(
        rows,
        first.expect("a terminal preview has a first page"),
    ))
}

fn wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn registry_projection_pages(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
    device: [u8; 16],
) -> Result<Vec<cloud::RegistryProjectionEntry>, String> {
    let mut after_rank = None;
    let mut entries = Vec::new();
    loop {
        let page = target
            .registry_projection(
                account_id,
                device,
                after_rank,
                engram_core::cloud::gateway::MAX_RETIRE_BATCH,
            )
            .map_err(|error| format!("{error:?}"))?;
        entries.extend(page.entries);
        match page.next_rank {
            Some(next) if Some(next) != after_rank => after_rank = Some(next),
            Some(_) => return Err("registry projection cursor did not advance".into()),
            None => return Ok(entries),
        }
    }
}

fn select_retire_candidates(
    entries: &mut [cloud::RegistryProjectionEntry],
    phase: u8,
    now_ms: u64,
) -> Result<Vec<engram_core::client_ops::RetireClaimCandidate>, String> {
    entries.sort_by_key(|entry| entry.rank);
    let mut selected = Vec::new();
    if phase == 1 {
        for entry in entries
            .iter()
            .filter(|entry| entry.state == "retirement_eligible")
            .take(engram_core::cloud::gateway::MAX_RETIRE_BATCH)
        {
            selected.push(engram_core::client_ops::RetireClaimCandidate {
                device: hex_to_16(&entry.device).ok_or("invalid registry device")?,
                rank: entry.rank,
                manifest_id: hex_to_16(&entry.manifest_id).ok_or("invalid registry manifest")?,
                quarantined_at_ms: 0,
                q_plan_digest: [0; 32],
                registry_generation: entry.registry_generation,
            });
        }
        return Ok(selected);
    }
    if phase != 2 {
        return Err("retirement phase must be 1 or 2".into());
    }
    let eligible = entries.iter().filter(|entry| {
        entry.state == "quarantined"
            && entry.quarantined_at_ms.is_some_and(|at| {
                at.saturating_add(engram_core::cloud::gateway::GC_GRACE_MS) <= now_ms
            })
    });
    let Some(first) = eligible.clone().next() else {
        return Ok(selected);
    };
    let q_digest = first
        .q_plan_digest
        .as_deref()
        .and_then(hex_to_32)
        .ok_or("quarantined registry entry has no Q digest")?;
    for entry in eligible
        .filter(|entry| entry.q_plan_digest.as_deref().and_then(hex_to_32) == Some(q_digest))
        .take(engram_core::cloud::gateway::MAX_RETIRE_BATCH)
    {
        selected.push(engram_core::client_ops::RetireClaimCandidate {
            device: hex_to_16(&entry.device).ok_or("invalid registry device")?,
            rank: entry.rank,
            manifest_id: hex_to_16(&entry.manifest_id).ok_or("invalid registry manifest")?,
            quarantined_at_ms: entry
                .quarantined_at_ms
                .ok_or("quarantined registry entry has no timestamp")?,
            q_plan_digest: q_digest,
            registry_generation: entry.registry_generation,
        });
    }
    Ok(selected)
}

#[allow(clippy::too_many_arguments)]
fn retire_plan_digest(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    phase: u8,
    lease_id: [u8; 16],
    sweep_epoch: u64,
    inventory_cutoff: u64,
    chain_seq: u64,
    chain_parent: [u8; 32],
    q_plan_digest: [u8; 32],
    candidates: &[engram_core::client_ops::RetireClaimCandidate],
) -> Result<[u8; 32], String> {
    let account_generation = target
        .current_generation(&ks.account_id)
        .map_err(|error| format!("account generation unavailable: {error:?}"))?;
    let context = engram_core::client_ops::OpContext {
        account_id: ks.account_id,
        control_head: ks.control_head,
        account_generation,
        expiry_do_ms: wall_now_ms().saturating_add(120_000),
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
    let wire = engram_core::client_ops::manifest_retire(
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
        nonce,
    )
    .map_err(|error| format!("retirement claim encoding failed: {error:?}"))?;
    let request_len = u32::from_le_bytes(
        wire.get(..4)
            .ok_or("retirement claim omitted request length")?
            .try_into()
            .map_err(|_| "retirement claim request length is malformed")?,
    ) as usize;
    let request = wire
        .get(4..4 + request_len)
        .and_then(engram_core::signed_req::req_from_bytes)
        .ok_or("retirement claim request is malformed")?;
    Ok(request.resource_id)
}

/// Build one retention-registry entry for a published generation, or `None`
/// when the generation's closure is not fully present in the cloud (honest
/// pre-spec exposure: an incomplete generation is omitted, never registered
/// with synthesized membership).
///
/// `inventory` is the set of object ids the account holds, read once for the
/// whole migration walk. Membership answers the closure question without
/// transferring bytes: fetching each referenced object to test existence cost
/// a full R2 GET per reference, so one generation of a few thousand chunks
/// downloaded the whole generation, and a walk over every published
/// generation downloaded the account's entire history.
fn historical_entry(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    chain: &[engram_core::control::ControlRecord],
    generation: &engram_store::GenerationRow,
    parent_manifest: [u8; 16],
    inventory: &std::collections::BTreeSet<[u8; 16]>,
) -> Result<Option<engram_core::client_ops::HistoricalEntry>, String> {
    let Some(wire) = target
        .get_object(&generation.manifest_object_id)
        .map_err(|error| format!("manifest fetch failed: {error:?}"))?
    else {
        return Ok(None);
    };
    let header = engram_core::envelope::parse_header(&wire)
        .map_err(|_| "historical manifest envelope is invalid")?;
    if header.object_type != engram_core::envelope::ObjectType::Manifest
        || header.key_epoch != generation.key_epoch
    {
        return Err("historical manifest envelope does not match the local ledger".into());
    }
    let bmk = ks
        .bmk_for_epoch(header.key_epoch)
        .ok_or("historical manifest key epoch is unavailable")?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: generation.manifest_object_id,
        object_type: header.object_type,
        key_epoch: header.key_epoch,
        encoding: header.encoding,
    };
    let plaintext = engram_core::envelope::open(&bmk, &context, &wire)
        .map_err(|_| "historical manifest failed authenticated open")?;
    let expected = engram_core::commit::CommitRef {
        object_id: generation.manifest_object_id,
        commit_hash: generation.commit_hash,
        key_epoch: generation.key_epoch,
        encoding_id: header.encoding as u8,
    };
    let verified = engram_core::commit::verify_manifest_object_at_chain(
        generation.manifest_object_id,
        &plaintext,
        &expected,
        None,
        chain,
    )
    .map_err(|error| format!("historical manifest verification failed: {error}"))?;
    let mut closure = std::collections::BTreeSet::new();
    closure.insert(generation.manifest_object_id);
    for reference in verified.references {
        if !inventory.contains(&reference.object_id) {
            return Ok(None);
        }
        closure.insert(reference.object_id);
    }
    Ok(Some(engram_core::client_ops::HistoricalEntry {
        manifest_id: generation.manifest_object_id,
        parent_manifest,
        closure: closure.into_iter().collect(),
    }))
}

fn resolve_live_set(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    page: &cloud::GcSnapshotPage,
) -> Result<std::collections::BTreeSet<[u8; 16]>, String> {
    let wires = target
        .get_chain(&ks.account_id, 0)
        .map_err(|error| format!("control chain fetch failed: {error:?}"))?;
    let chain: Vec<engram_core::control::ControlRecord> = wires
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire))
        .collect::<Option<_>>()
        .ok_or("control chain contains an undecodable record")?;
    engram_core::control::verify_chain(&chain)
        .map_err(|error| format!("control chain verification failed: {error:?}"))?;
    let mut live = std::collections::BTreeSet::new();
    let mut metadata = std::collections::BTreeMap::new();
    for head in page.heads.values() {
        let object_id = hex_to_16(&head.object_id).ok_or("invalid manifest object id")?;
        let commit_hash = hex_to_32(&head.commit_hash).ok_or("invalid manifest commit hash")?;
        let wire = target
            .get_object(&object_id)
            .map_err(|error| format!("manifest fetch failed: {error:?}"))?
            .ok_or("manifest object is unavailable")?;
        let header = engram_core::envelope::parse_header(&wire)
            .map_err(|_| "manifest envelope header is invalid")?;
        if header.object_type != engram_core::envelope::ObjectType::Manifest
            || header.key_epoch != head.key_epoch
            || header.encoding as u8 != head.encoding_id
        {
            return Err("head CommitRef does not bind the manifest envelope".into());
        }
        let bmk = ks
            .bmk_for_epoch(header.key_epoch)
            .ok_or("manifest key epoch is not present in the keystore")?;
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: header.key_epoch,
            object_type: header.object_type,
            object_id,
            encoding: header.encoding,
        };
        let plaintext = engram_core::envelope::open(&bmk, &context, &wire)
            .map_err(|_| "manifest failed authenticated open")?;
        let expected = engram_core::commit::CommitRef {
            object_id,
            commit_hash,
            key_epoch: head.key_epoch,
            encoding_id: head.encoding_id,
        };
        // The DO head cell remains the primary authority; this signature
        // check is defense-in-depth against bad ciphertext or a maliciously
        // served object.
        let verified = engram_core::commit::verify_manifest_object_at_chain(
            object_id, &plaintext, &expected, None, &chain,
        )
        .map_err(|error| format!("manifest resolver rejected head: {error}"))?;
        live.insert(object_id);
        for reference in verified.references {
            if let Some(previous) = metadata.insert(reference.object_id, reference.clone()) {
                if previous != reference {
                    return Err("conflicting metadata for one manifest reference".into());
                }
            }
            // The manifest was AEAD-opened under the account's own key and
            // signature-verified against the roster at its control head above,
            // so its reference ids are authenticated statements by an
            // authorized device about what its generation references. Liveness
            // is the question of which ids are referenced, and the manifest is
            // the authority on that, so insert them directly. Whether the
            // referenced ciphertext is currently readable is an integrity
            // question, not a liveness one, and already has a home in
            // backup.verify (the user-facing restorability check). Re-answering
            // it here would download, decrypt and hash the entire live dataset
            // on a path that runs every few minutes. A referenced object that
            // is missing or corrupt stays in the live set, so GC can never
            // propose deleting it: that is the conservative direction, and an
            // object absent from cloud storage cannot be deleted again anyway.
            live.insert(reference.object_id);
        }
    }
    // The account ledger is conservative for the server, but the
    // decrypted token closure is the authoritative client superset.
    // Enumerate it from the account's reconstructed session index so a
    // GC pass cannot sweep an object referenced only by a session token.
    let account_state = target
        .account_state(ks.account_id)
        .map_err(|error| format!("account session index fetch failed: {error:?}"))?;
    if let Some(sessions) = account_state["sessions"].as_array() {
        add_indexed_session_roots(
            &mut live,
            ks,
            sessions,
            |session_ref| {
                target
                    .session_token(ks.account_id, session_ref)
                    .map_err(|error| format!("session token read failed: {error:?}"))
            },
            |session_ref| {
                target
                    .session_status(ks.account_id, session_ref)
                    .map_err(|error| format!("session status read failed: {error:?}"))
            },
        )?;
    }
    Ok(live)
}

fn add_indexed_session_roots<T, S>(
    live: &mut std::collections::BTreeSet<[u8; 16]>,
    ks: &keystore::Keystore,
    sessions: &[serde_json::Value],
    mut read_token: T,
    mut read_status: S,
) -> Result<(), String>
where
    T: FnMut([u8; 16]) -> Result<serde_json::Value, String>,
    S: FnMut([u8; 16]) -> Result<serde_json::Value, String>,
{
    for session in sessions {
        let Some(session_ref) = session["sessionRef"].as_str().and_then(hex_to_16) else {
            return Err("account session index contains an invalid session_ref".into());
        };
        let retired = session["state"].as_str() == Some("retired");
        let mut last_error = String::from("unknown session read failure");
        let mut resolved = false;
        for _attempt in 0..3 {
            let token_value = match read_token(session_ref) {
                Ok(value) => value,
                Err(error) => {
                    last_error = error;
                    continue;
                }
            };
            let status = match read_status(session_ref) {
                Ok(value) => value,
                Err(error) => {
                    last_error = error;
                    continue;
                }
            };
            let mut candidate = live.clone();
            let closure_result =
                add_session_token_closure(&mut candidate, ks, &token_value, &session_ref);
            let archive_result = status["cumulativeArchiveIndex"]
                .as_array()
                .ok_or_else(|| "session status has no archive index".to_string())
                .and_then(|index| {
                    index.iter().try_for_each(|value| {
                        value
                            .as_str()
                            .and_then(hex_to_16)
                            .map(|id| {
                                candidate.insert(id);
                            })
                            .ok_or_else(|| {
                                "session status contains an invalid archive id".to_string()
                            })
                    })
                });
            match closure_result.and(archive_result) {
                Ok(()) => {
                    *live = candidate;
                    resolved = true;
                    break;
                }
                Err(error) => last_error = error,
            }
        }
        if !resolved && !retired {
            return Err(format!(
                "live session {} could not be read/decrypted after 3 retries: {}",
                hex16(&session_ref),
                last_error
            ));
        }
        // Retired terminal archives stay rooted in the account ledger, so an
        // unreadable retired session does not make the sweep unsafe.
    }
    Ok(())
}

fn add_session_token_closure(
    live: &mut std::collections::BTreeSet<[u8; 16]>,
    ks: &keystore::Keystore,
    value: &serde_json::Value,
    session_ref: &[u8; 16],
) -> Result<(), String> {
    for key in ["current", "predecessor"] {
        let Some(encoded) = value[key].as_str() else {
            continue;
        };
        let bytes = cloud::hex_decode_public(encoded)
            .ok_or_else(|| format!("{key} token blob is not valid hex"))?;
        let blob = engram_core::cloud::token::TokenBlob::decode(&bytes)
            .map_err(|error| format!("{key} token blob is malformed: {error:?}"))?;
        let header = engram_core::envelope::parse_header(&blob.wire)
            .map_err(|_| format!("{key} token envelope header is malformed"))?;
        let bmk = ks
            .bmk_for_epoch(header.key_epoch)
            .ok_or_else(|| format!("{key} token key epoch is unavailable"))?;
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: blob.object_id,
            object_type: header.object_type,
            key_epoch: header.key_epoch,
            encoding: header.encoding,
        };
        let signed = blob
            .open(&bmk, &context)
            .map_err(|error| format!("{key} token authenticated open failed: {error:?}"))?;
        if signed.body.session_ref != *session_ref {
            return Err(format!("{key} token names a different session"));
        }
        live.insert(blob.object_id);
        live.extend(
            signed
                .body
                .tails
                .iter()
                .map(|reference| reference.object_id),
        );
        if let Some(commit) = signed.body.folded_commit {
            live.insert(commit.object_id);
        }
    }
    Ok(())
}

fn read_session_fence_epoch(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
) -> Result<u64, String> {
    Ok(read_session_token_fields(target, ks, session_ref)?.0)
}

fn read_current_session_token(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
) -> Result<
    Option<(
        engram_core::cloud::token::TokenBlob,
        engram_core::cloud::token::SignedToken,
    )>,
    String,
> {
    let value = target
        .session_token(ks.account_id, session_ref)
        .map_err(|error| format!("session token read failed: {error:?}"))?;
    let Some(encoded) = value["current"].as_str() else {
        return Ok(None);
    };
    let bytes = cloud::hex_decode_public(encoded)
        .ok_or_else(|| "current token blob is not valid hex".to_string())?;
    let blob = engram_core::cloud::token::TokenBlob::decode(&bytes)
        .map_err(|error| format!("current token is malformed: {error:?}"))?;
    let header = engram_core::envelope::parse_header(&blob.wire)
        .map_err(|_| "current token envelope header is malformed".to_string())?;
    let bmk = ks
        .bmk_for_epoch(header.key_epoch)
        .ok_or_else(|| "current token key epoch is unavailable".to_string())?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: blob.object_id,
        object_type: header.object_type,
        key_epoch: header.key_epoch,
        encoding: header.encoding,
    };
    let token = blob
        .open(&bmk, &context)
        .map_err(|error| format!("current token authenticated open failed: {error:?}"))?;
    if token.body.session_ref != session_ref {
        return Err("current token names a different session".into());
    }
    Ok(Some((blob, token)))
}

fn read_session_token_fields(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
) -> Result<(u64, u64), String> {
    let (_, token) = read_current_session_token(target, ks, session_ref)?
        .ok_or_else(|| "session has no current token".to_string())?;
    Ok((token.body.fence_epoch, token.body.last_seq))
}

fn live_set_digest(live: &std::collections::BTreeSet<[u8; 16]>) -> [u8; 32] {
    let mut material = Vec::with_capacity(16 * live.len() + 24);
    material.extend_from_slice(b"engram/gc-live-set");
    for object_id in live {
        material.extend_from_slice(object_id);
    }
    *blake3::hash(&material).as_bytes()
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
/// Extract the account identity from an account JWT's `sub` claim —
/// CKCRED's account ULID (26-char Crockford) or the dev fixture's 32-char
/// hex. No signature verification here: the module cannot and need not
/// judge the token (the Worker edge does); this only READS the identity
/// the enrollment must adopt so that edge binding can ever pass.
fn account_id_from_jwt_sub(jwt: &str) -> Result<[u8; 16], (String, String)> {
    let payload = jwt.split('.').nth(1).ok_or((
        "account_jwt_invalid".to_string(),
        "the account JWT is not a JWS (expected three dot-separated parts)".to_string(),
    ))?;
    let bytes = engram_core::jwt::b64url_decode(payload).ok_or((
        "account_jwt_invalid".to_string(),
        "the account JWT payload is not valid base64url".to_string(),
    ))?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        (
            "account_jwt_invalid".to_string(),
            format!("the account JWT payload is not JSON: {error}"),
        )
    })?;
    let sub = claims["sub"].as_str().ok_or((
        "account_jwt_invalid".to_string(),
        "the account JWT carries no sub claim".to_string(),
    ))?;
    if sub.len() == 32 && sub.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return hex_to_16(sub).ok_or((
            "account_jwt_invalid".to_string(),
            "the account JWT sub is not a valid hex account id".to_string(),
        ));
    }
    engram_core::ulid::decode(sub).ok_or((
        "account_jwt_invalid".to_string(),
        format!("the account JWT sub is neither an account ULID nor 32-char hex: {sub:?}"),
    ))
}

fn cloud_target(params: &serde_json::Value) -> Option<cloud::CloudTarget> {
    match cloud_target_for_publish(params) {
        Ok(target) => target,
        Err((code, detail)) => {
            eprintln!("engram cloud config unavailable [{code}]: {detail}");
            None
        }
    }
}

fn cloud_worker_target(
    params: &serde_json::Value,
    keystore: &keystore::Keystore,
) -> Option<cloud::CloudTarget> {
    let target = cloud_target(params)?;
    target.ensure_worker_token(keystore).ok().map(|_| target)
}

/// Construct a cloud target at the point a cloud operation starts. In
/// particular, this is the only backup-publication path that reads jwtPath;
/// capture never mints or caches a credential that can expire while staging.
fn cloud_target_for_publish(
    params: &serde_json::Value,
) -> Result<Option<cloud::CloudTarget>, (String, String)> {
    // §14 stage-only and the explicit offline capture gate suppress cloud
    // construction entirely. The staged generation remains publishable later.
    if params["stageOnly"].as_bool() == Some(true) || params["captureOnly"].as_bool() == Some(true)
    {
        return Ok(None);
    }
    match (
        params["workerUrl"].as_str(),
        params["accountJwt"].as_str(),
        params["jwtPath"].as_str(),
    ) {
        (Some(base_url), Some(jwt), None) => {
            return Ok(Some(cloud::CloudTarget::new(
                base_url.trim_end_matches('/').to_string(),
                jwt.to_string(),
                params["enableAttestation"].as_str().map(str::to_string),
            )));
        }
        (Some(base_url), None, Some(jwt_path)) => {
            // A missing/unreadable JWT file is NOT fatal: the device-auth
            // mint covers every non-bootstrap op, so the target starts with
            // an empty bearer and only bootstrap-class calls (which read
            // the jwt field directly) fail — typed, at their call site.
            let jwt = config::read_jwt(std::path::Path::new(jwt_path)).unwrap_or_default();
            return Ok(Some(cloud::CloudTarget::new(
                base_url.trim_end_matches('/').to_string(),
                jwt,
                params["enableAttestation"].as_str().map(str::to_string),
            )));
        }
        // Worker-token-only deployments have no account JWT path at all.
        // The caller must mint before its first bearer-authenticated read.
        (Some(base_url), None, None) => {
            return Ok(Some(cloud::CloudTarget::new(
                base_url.trim_end_matches('/').to_string(),
                String::new(),
                params["enableAttestation"].as_str().map(str::to_string),
            )));
        }
        (None, None, None) => {}
        _ => {
            return Err((
                "cloud_config_invalid".into(),
                "workerUrl accepts at most one of accountJwt or jwtPath".into(),
            ));
        }
    }
    let Some(path) = config::default_path() else {
        return Ok(None);
    };
    let Some(cfg) = config::load(&path)
        .map_err(|error| ("cloud_config_invalid".into(), format!("{error:?}")))?
    else {
        return Ok(None);
    };
    let Some(base_url) = cfg.worker_url else {
        return Ok(None);
    };
    // A configured worker URL is sufficient for standing worker-token auth.
    // If a JWT path is present, use it only for the bootstrap paths that need
    // an account JWT.
    let jwt = cfg
        .jwt_path
        .as_deref()
        .and_then(|jwt_path| config::read_jwt(jwt_path).ok())
        .unwrap_or_default();
    Ok(Some(cloud::CloudTarget::new(
        base_url.trim_end_matches('/').to_string(),
        jwt,
        params["enableAttestation"].as_str().map(str::to_string),
    )))
}

fn cloud_configured(params: &serde_json::Value) -> bool {
    if params["stageOnly"].as_bool() == Some(true) || params["captureOnly"].as_bool() == Some(true)
    {
        return false;
    }
    if params["workerUrl"].as_str().is_some()
        || params["accountJwt"].as_str().is_some()
        || params["jwtPath"].as_str().is_some()
    {
        return params["workerUrl"].as_str().is_some()
            && !(params["accountJwt"].as_str().is_some() && params["jwtPath"].as_str().is_some());
    }
    config::default_path()
        .and_then(|path| config::load(&path).ok().flatten())
        .is_some_and(|cfg| cfg.worker_url.is_some())
}

fn publish_phase_error(error: (String, String)) -> (String, String) {
    let (code, detail) = error;
    if code == "nothing_to_publish"
        || code == "staging_missing"
        || code == "stale_dedup_plan"
        || code.starts_with("publish_")
    {
        (code, detail)
    } else {
        (format!("publish_{code}"), detail)
    }
}

fn stale_publication_plan_reason(error: &cloud::CloudError) -> Option<String> {
    match error {
        cloud::CloudError::ReservationNotOpen(state) => Some(format!(
            "the cloud reports reservation state {state}, but only state 0 is open"
        )),
        cloud::CloudError::Rejected(409, detail) => {
            let detail = detail.to_ascii_lowercase();
            (detail.contains("pin refused") || detail.contains("delete_pending_reuse"))
                .then(|| "the reserve refused an object selected by the dedup plan".to_string())
        }
        _ => None,
    }
}

fn finish_staged_plan_retirement(
    kf: &keystore::KeystoreFile,
    device_seq: u64,
    pub_id: [u8; 16],
    reason: &str,
) {
    let staging_dir = kf.data_dir().join("staging").join(hex16(&pub_id));
    match std::fs::remove_dir_all(&staging_dir) {
        Ok(()) => eprintln!(
            "engram: retired stale staged generation {device_seq} (pub_id {}) ({reason})",
            hex16(&pub_id)
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => eprintln!(
            "engram: retired stale staged generation {device_seq} (pub_id {}) ({reason}; staging was already absent)",
            hex16(&pub_id)
        ),
        Err(error) => eprintln!(
            "engram: retired stale staged generation {device_seq} (pub_id {}) ({reason}; staging cleanup failed: {error})",
            hex16(&pub_id)
        ),
    }
}

/// The head this device's own unconfirmed appends would produce, if it has
/// any and if they form an unbroken chain from the head it already trusts.
///
/// `None` whenever the answer would be a guess: nothing pending, an
/// undecodable row, or a gap the pending set cannot account for (which means
/// another writer's record sits in between and its bytes are not held here).
fn projected_control_head(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Option<[u8; 32]> {
    let pending = store.pending_control_appends().ok()?;
    let records = pending
        .iter()
        .map(|(_, wire)| engram_core::control::record_from_bytes(wire))
        .collect::<Option<Vec<_>>>()?;
    engram_core::control::projected_head(&ks.control_head, ks.control_seq, &records)
}

/// Refresh the persisted control state before minting a worker token. Reads
/// that precede a signed operation need this because the account JWT may be
/// absent after bootstrap.
///
/// MINT BEFORE THE CHAIN READ. `sync_chain`'s GET is itself bearer-gated at
/// the edge, so reading first makes the whole helper depend on the account
/// JWT: on a fresh `CloudTarget` no token is cached and no mint credentials
/// are captured yet, `bearer()` falls back to that JWT, and once it expires
/// the read 401s and returns before the mint it was supposed to reach. That
/// is unrecoverable by construction — the credential that would fix it is
/// minted on the line the failure skips — and it silently disabled GC and
/// retention for a day while publishing (which mints first) stayed healthy.
///
/// The mint uses the persisted control head, which is current whenever this
/// device is its own chain's only writer. If the chain advanced elsewhere the
/// gateway refuses the stale head, and the JWT-first order is still the right
/// fallback: it is the only way to learn the new head, and the bootstrap and
/// recovery paths that legitimately hold a fresh JWT depend on it.
fn sync_and_mint(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
) -> Result<keystore::Keystore, (String, String)> {
    let ks = state
        .enrollment()
        .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
    let mut minted = target.ensure_worker_token(&ks).is_ok();
    if !minted {
        // The mint is fenced on the persisted head, so a device whose append
        // landed without advancing that head is refused here — and the read
        // below that would teach it the current head is itself gated by a
        // credential it can no longer obtain. It signed those records though,
        // so it can derive the head they produce and present that instead.
        //
        // Gated on a pending record EXISTING, which is what bounds it: a
        // divergence this device did not cause leaves nothing pending and
        // costs zero extra requests, so there is no retry loop to run away.
        // The projected head is presented, never persisted — if it is wrong
        // the mint fails exactly as it does today, and only the authenticated
        // sync below may advance the stored root.
        if let Some(projected) = state
            .store
            .as_ref()
            .and_then(|store| projected_control_head(store, &ks))
        {
            minted = target.mint_with_projected_head(&ks, projected).is_ok();
        }
    }
    sync_chain_settling(target, &ks, kf, state.store.as_ref()).map_err(|error| {
        if minted {
            error
        } else {
            // The mint was refused AND the JWT-authenticated read failed, so
            // there is no usable credential at all. Report the credential
            // failure rather than the read's symptom, which reads as a cloud
            // outage and sends the reader hunting the wrong system.
            (
                "cloud_credential_failed".into(),
                format!(
                    "no worker token could be minted and the account JWT was refused: {}",
                    error.1
                ),
            )
        }
    })?;
    let current = state.enrollment().ok_or((
        "keystore_failed".into(),
        "keystore disappeared during cloud credential refresh".into(),
    ))?;
    // Cheap when the head did not move (the cached token is returned); mints
    // once more when `sync_chain` advanced the head, which invalidates the
    // credentials the first mint was bound to.
    target.ensure_worker_token(&current).map_err(|error| {
        (
            "cloud_credential_failed".into(),
            format!("worker token minting failed: {error:?}"),
        )
    })?;
    Ok(current)
}

/// Build and submit a normal signed operation from a verified current chain
/// and generation. Only a HeadStale response is retried, and only once;
/// chain-position-bound GC-plan records intentionally do not use this helper.
fn signed_op_fresh<T, F>(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
    mut build: F,
) -> Result<T, (String, String)>
where
    F: FnMut(&cloud::CloudTarget, &keystore::Keystore) -> Result<T, cloud::CloudError>,
{
    for attempt in 0..=1 {
        let current = sync_and_mint(state, target, kf)?;
        match build(target, &current) {
            Ok(value) => return Ok(value),
            Err(cloud::CloudError::Rejected(status, detail))
                if attempt == 0
                    && status == 409
                    && (detail.to_ascii_lowercase().contains("head")
                        || detail.to_ascii_lowercase().contains("stale")) => {}
            Err(error) => return Err(("signed_operation_failed".into(), format!("{error:?}"))),
        }
    }
    Err((
        "signed_operation_stale".into(),
        "operation remained stale after one fresh-head retry".into(),
    ))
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
    upload_set: &[([u8; 16], u64)],
    pins: &[[u8; 16]],
    manifest_object_id: [u8; 16],
    commit_hash: [u8; 32],
    key_epoch: u32,
    expected_head: &Option<cloud::WireRefOwned>,
) -> engram_core::publish::PublicationIntent {
    let upload_set = upload_set.to_vec();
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
        let ks = Arc::new(ks);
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
        let pub_hex: String = generation
            .pub_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let staging_dir = kf.data_dir().join("staging").join(&pub_hex);
        let cloud = cloud_target(params);
        let control_chain = fetch_verified_control_chain(cloud.as_ref(), &ks.account_id)?;

        // Match the generation's recorded epoch to its BMK so verification
        // remains able to open historical generations after key rotation.
        let key_epoch = generation.key_epoch;
        let bmk0 = ks.bmk_for_epoch(key_epoch).ok_or((
            "keystore_corrupt".to_string(),
            "generation BMK is unavailable".to_string(),
        ))?;
        let source = StagingSource {
            staging_dir: staging_dir.clone(),
            staging_root: kf.data_dir().join("staging"),
            cloud: cloud.clone(),
            restore_pin: None,
            keystore: Arc::clone(&ks),
            missing_cloud_objects: Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
        };

        // Manifest: fetch, open, verify signature + body + identity.
        let manifest_name: String = generation
            .manifest_object_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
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
            .map_err(|_| {
                (
                    "object_corrupt".to_string(),
                    "manifest failed to open".to_string(),
                )
            })?;
        let expected = engram_core::commit::CommitRef {
            object_id: generation.manifest_object_id,
            commit_hash: generation.commit_hash,
            key_epoch,
            encoding_id: manifest_ctx.encoding as u8,
        };
        let entries = verify_manifest_with_available_chain(
            generation.manifest_object_id,
            &manifest_plaintext,
            &expected,
            control_chain.as_deref(),
            &ks,
        )?
        .entries;

        // Chunks: fetch + open + digest-check (ChunkSource::fetch does
        // the AEAD; digest equality proves content identity, §6.0).
        use engram_core::restore::ChunkSource;
        let mut referenced = 0u64;
        let mut checked = 0u64;
        let mut skipped = 0u64;
        let mut failures: Vec<serde_json::Value> = Vec::new();
        for entry in &entries {
            for item in &entry.items {
                let mut per_item = 0u64;
                for data in &item.data {
                    let (obj, object_type) = match data {
                        engram_core::commit::DataRef::Whole { obj } => {
                            (obj, engram_core::envelope::ObjectType::Chunk)
                        }
                        engram_core::commit::DataRef::Slice { slab, .. } => {
                            (slab, engram_core::envelope::ObjectType::Slab)
                        }
                    };
                    referenced += 1;
                    if let Some(limit) = sample_per_entry {
                        if per_item >= limit {
                            skipped += 1;
                            continue;
                        }
                    }
                    per_item += 1;
                    match source.fetch(obj, object_type) {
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

        // A generation with no data references is fully verified, but one with
        // references needs at least one successful object check. Otherwise an empty
        // failure list would turn a verify that skipped every reference into a false success.
        let has_verification_coverage = referenced == 0 || checked > 0;
        let ok = failures.is_empty() && has_verification_coverage;
        let scope = if referenced == 0 {
            "EMPTY: generation contains no data references".to_string()
        } else if checked == 0 && failures.is_empty() {
            format!("INCONCLUSIVE: {referenced} data references existed, but none were checked")
        } else if sample_per_entry.is_some() {
            format!("SAMPLED: {checked} checked, {skipped} skipped — not a full-coverage claim")
        } else {
            format!("FULL: every referenced object verified ({checked})")
        };
        Ok(json!({
            "generation": generation.device_seq,
            "ok": ok,
            "manifestVerified": true,
            "chunksChecked": checked,
            "chunksSkipped": skipped,
            "scope": scope,
            "failures": failures,
        }))
    }

    /// `engram.recover` — total-loss recovery (§2.6). The bootstrap device
    /// identity is derived from the wrapper's recovery seed and public chain
    /// position, so response-loss retries and fresh machines reproduce it.
    fn recover(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let _ceremony_guard = GENESIS_CEREMONY_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self.keystore.as_ref().ok_or((
            "no_storage".into(),
            "no managed storage: keystore has no home".into(),
        ))?;
        let existing_keystore = kf
            .load()
            .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
        let target = cloud_target(params).ok_or((
            "invalid_request".into(),
            "workerUrl and accountJwt required".into(),
        ))?;
        let account_hex = params["accountId"].as_str().ok_or((
            "invalid_request".to_string(),
            "accountId (hex) required".to_string(),
        ))?;
        let code = params["recoveryCode"].as_str().ok_or((
            "invalid_request".to_string(),
            "recoveryCode required".to_string(),
        ))?;
        let account_id = hex_to_16(account_hex).ok_or((
            "invalid_request".to_string(),
            "accountId must be 32 hex chars".to_string(),
        ))?;

        let witnesses = store.pending_control_appends().map_err(store_error)?;
        let pending_reset = pending_recovery_reset_witness(&witnesses);
        let pending_confirmation = store.pending_recovery_confirm().map_err(store_error)?;
        if existing_keystore.is_some()
            && (pending_reset.is_none()
                || pending_confirmation
                    .as_ref()
                    .is_none_or(|pending| pending.account_id != account_id))
        {
            return Err((
                "already_enrolled".into(),
                "this device already holds an enrollment; total-loss recovery is for empty machines"
                    .into(),
            ));
        }

        let mut chain = decode_verified_chain(
            &target
                .get_chain(&account_id, 0)
                .map_err(cloud_route_error)?,
        )?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
        let wrapper_wire = target
            .get_wrapper(&roster.wrapper_locator)
            .map_err(cloud_route_error)?
            .ok_or((
                "wrapper_missing".into(),
                "the chain-named wrapper is not stored cloud-side".into(),
            ))?;
        let mut recovered = engram_core::account::recover_account(
            &chain,
            &wrapper_wire,
            code,
            account_id,
            pending_reset.as_ref().map(|(record, _)| record),
            now_micros(),
        )
        .map_err(|error| ("recovery_rejected".into(), format!("{error:?}")))?;
        let reset_wire = engram_core::control::record_to_bytes(&recovered.reset_record);

        if pending_reset.is_none() {
            // The exact signed bytes are durable before the request enters the
            // ambiguous server-commit/client-response window. A fresh store that
            // found the derived record on-chain adopts the same exact witness.
            store
                .put_pending_control_append(recovered.reset_record.seq, &reset_wire)
                .map_err(store_error)?;
        }
        if !recovered.reset_already_landed {
            let parsed = engram_core::account::parse_wrapper_payload(
                &engram_core::wrapper::open_wrapper(
                    code,
                    &account_id,
                    &roster.keyset_id,
                    &wrapper_wire,
                )
                .map_err(|_| {
                    (
                        "recovery_rejected".into(),
                        "recovery wrapper could not be reopened".into(),
                    )
                })?
                .1,
            )
            .ok_or((
                "recovery_rejected".into(),
                "recovery wrapper payload is invalid".into(),
            ))?;
            let recovery_key = ed25519_dalek::SigningKey::from_bytes(&parsed.recovery_seed);
            let append_error = target
                .control_append(
                    account_id,
                    &recovery_key,
                    recovered.reset_record.parent,
                    reset_wire.clone(),
                )
                .err()
                .map(|error| format!("{error:?}"));

            let readback = target.get_chain(&account_id, 0).map_err(|error| {
                (
                    "recovery_reset_reconcile_failed".into(),
                    match append_error.as_deref() {
                        Some(append) => format!(
                            "RECOVERY_RESET send was uncertain ({append}) and chain readback failed: {error:?}"
                        ),
                        None => format!(
                            "RECOVERY_RESET send succeeded but chain readback failed: {error:?}"
                        ),
                    },
                )
            })?;
            chain = decode_verified_chain(&readback)?;
            roster = engram_core::control::verify_chain(&chain)
                .map_err(|error| ("chain_invalid".into(), format!("{error:?}")))?;
            let exact_landed = chain
                .iter()
                .any(|record| engram_core::control::record_to_bytes(record) == reset_wire);
            if !exact_landed {
                let foreign_at_position = chain
                    .iter()
                    .any(|record| record.seq == recovered.reset_record.seq);
                return Err((
                    if foreign_at_position {
                        "recovery_reset_conflict"
                    } else {
                        "recovery_reset_not_committed"
                    }
                    .into(),
                    if foreign_at_position {
                        "a different control record occupies the witnessed RECOVERY_RESET sequence"
                            .into()
                    } else {
                        append_error.unwrap_or_else(|| {
                            "the server acknowledged RECOVERY_RESET but exact readback did not contain it"
                                .into()
                        })
                    },
                ));
            }
            recovered.roster_after = roster.clone();
            recovered.reset_already_landed = true;
        }

        let recovered_pubkey = recovered.device_key.verifying_key().to_bytes();
        if recovered.roster_after.devices.get(&recovered_pubkey)
            != Some(&recovered.device_pseudonym)
        {
            return Err((
                "recovery_reset_conflict".into(),
                "the exact RECOVERY_RESET landed but its bootstrap device is no longer active"
                    .into(),
            ));
        }
        let normalized = engram_core::wrapper::normalize_code(code)
            .map_err(|error| ("recovery_rejected".into(), format!("{error:?}")))?;
        store
            .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                account_id,
                code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
                key_epoch: recovered.roster_after.key_epoch,
                derivation_seed: None,
            })
            .map_err(store_error)?;

        let ks = keystore::Keystore {
            account_id,
            keyset_id: recovered.roster_after.keyset_id,
            device_pseudonym: recovered.device_pseudonym,
            device_seed: recovered.device_key.to_bytes(),
            pending_device_seed: None,
            bmks: recovered.bmks.clone(),
            wrapper_locator: recovered.roster_after.wrapper_locator,
            control_head: recovered.roster_after.head,
            control_seq: recovered.roster_after.head_seq,
            genesis_wire: Vec::new(),
            wrapper_wire,
            roster_devices: recovered
                .roster_after
                .devices
                .iter()
                .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
                .collect(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
        };
        if let Some(existing) = existing_keystore {
            if existing.account_id != ks.account_id
                || existing.keyset_id != ks.keyset_id
                || existing.device_seed != ks.device_seed
                || existing.device_pseudonym != ks.device_pseudonym
            {
                return Err((
                    "already_enrolled".into(),
                    "the existing enrollment is not the witnessed recovery identity".into(),
                ));
            }
        } else {
            kf.store_recovered(&ks)
                .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
        }

        Ok(json!({
            "account": account_hex,
            "devicePseudonym": hex16(&recovered.device_pseudonym),
            "recoveredEpochs": recovered.bmks.iter().map(|(epoch, _)| *epoch).collect::<Vec<u32>>(),
            "controlSeq": recovered.roster_after.head_seq,
            "complete": false,
            "recoveryConfirmationRequired": true,
            "detail": "recovered with a derived bootstrap key; re-enter the recovery code with cloud parameters in engram.recovery_confirm to install a fresh operational key",
        }))
    }

    /// `backup.run` captures and durably stages one generation before it
    /// considers cloud publication. `captureOnly:true` stops at that barrier;
    /// otherwise a configured cloud target is read fresh and the shared
    /// publication pipeline runs.
    fn backup_run(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Backup)?;
        let result = self.backup_run_inner(params);
        // Health serves from a cache (never a store read on the probe
        // lane); fold this run's outcome in while we still hold the guard.
        self.refresh_health_cache();
        result
    }

    /// `backup.publish` resumes the cloud half for an unpublished staged
    /// generation without walking or chunking any source path.
    fn backup_publish(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Publish)?;
        let result = self.backup_publish_inner(params);
        self.refresh_health_cache();
        result
    }

    fn backup_publish_inner(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if self.enrollment().is_none() {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let requested = match params.get("generation") {
            Some(value) if !value.is_null() => Some(value.as_u64().ok_or((
                "invalid_request".into(),
                "generation must be an unsigned integer".into(),
            ))?),
            _ => None,
        };
        let generation = store
            .unpublished_generation(requested)
            .map_err(store_error)?
            .ok_or((
                "nothing_to_publish".into(),
                "no staged unpublished generation is available".into(),
            ))?;
        let cloud = self
            .publish_generation(params, &generation)
            .map_err(publish_phase_error)?
            .ok_or((
                "publish_cloud_not_configured".into(),
                "configure workerUrl/accountJwt or jwtPath before backup.publish".into(),
            ))?;
        Ok(json!({
            "generation": generation.device_seq,
            "commitHash": hex32(&generation.commit_hash),
            "published": true,
            "cloud": cloud,
            "detail": "published the existing staged generation without recapturing",
        }))
    }

    fn backup_run_inner(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if self.enrollment().is_none() {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        }
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared during backup preflight".into(),
        ))?;
        // Capture set: explicit {descriptorPath, sourceRoot} params
        // (single-module mode, tests and targeted runs), or — absent
        // both — FLEET DISCOVERY (SUBC ruling (a)): walk the daemon
        // data home's module dirs for engram-catalog.json files.
        let mut capture_set: Vec<(
            String,
            engram_core::catalog::CapturePlan,
            std::path::PathBuf,
        )> = Vec::new();
        let mut fleet_status: Vec<serde_json::Value> = Vec::new();
        match (
            params["descriptorPath"].as_str(),
            params["sourceRoot"].as_str(),
        ) {
            (Some(descriptor_path), Some(source_root)) => {
                let descriptor = std::fs::read_to_string(descriptor_path).map_err(|e| {
                    (
                        "capture_failed".to_string(),
                        format!("reading descriptor: {e}"),
                    )
                })?;
                let plan = engram_core::catalog::plan(&descriptor).map_err(|e| {
                    (
                        "capture_failed".to_string(),
                        format!("descriptor rejected: {e:?}"),
                    )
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
                let data_home = kf.data_dir().parent().map(|p| p.to_path_buf()).ok_or((
                    "no_storage".to_string(),
                    "data dir has no parent".to_string(),
                ))?;
                let discovery = fleet::discover(&data_home);
                if let Some(error) = discovery.error {
                    return Err(("capture_failed".to_string(), error));
                }
                let mut invalid_descriptors = Vec::new();
                for found in discovery.modules {
                    match found {
                        fleet::ModuleCatalog::Enrolled {
                            module_id,
                            data_dir,
                            plan,
                        } => {
                            fleet_status.push(json!({"module": module_id, "status": "captured"}));
                            capture_set.push((module_id, plan, data_dir));
                        }
                        fleet::ModuleCatalog::NotEnrolled { module_id, stores } => {
                            if module_id != "engram" {
                                fleet_status.push(json!({
                                    "module": module_id,
                                    "status": "not_enrolled",
                                    "stores": stores,
                                }));
                            }
                        }
                        fleet::ModuleCatalog::Invalid { module_id, error } => {
                            eprintln!(
                                "engram: rejected fleet descriptor for module {module_id}: {error}"
                            );
                            fleet_status.push(json!({
                                "module": module_id, "status": "invalid", "error": error,
                            }));
                            invalid_descriptors.push((module_id, error));
                        }
                    }
                }
                if !invalid_descriptors.is_empty() {
                    let details = invalid_descriptors
                        .iter()
                        .map(|(module_id, error)| format!("{module_id}: {error}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    if let Err(error) = store.record_capture_refusal(&invalid_descriptors) {
                        return Err((
                            "capture_failed".to_string(),
                            format!(
                                "fleet capture refused because descriptor discovery failed: \
                                 {details}; durable refusal alarm failed: {error}"
                            ),
                        ));
                    }
                    return Err((
                        "capture_failed".to_string(),
                        format!(
                            "fleet capture refused because descriptor discovery failed: {details}"
                        ),
                    ));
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

        // Per-catalog planning cannot see cross-module collisions. Discovery has
        // now assembled every planned entry ID, making this the earliest point
        // where the complete capture set can be checked before staging exists.
        validate_capture_entry_ids(capture_set.iter().flat_map(|(module_id, plan, _)| {
            plan.include
                .iter()
                .map(move |entry| (entry.entry_id.as_str(), module_id.as_str()))
        }))?;

        // Staging under the keystore's data dir (module-owned space).
        // This legacy generation column records the stream-chunk boundary policy:
        // Filetree and WholeDb remain CDC, while PageDb's page/slab layout is
        // explicit in its manifest refs and fragmentation status.
        let chunk_policy = engram_store::ChunkPolicy::ContentDefined;
        let mut pub_id = [0u8; 16];
        getrandom::getrandom(&mut pub_id).expect("OS CSPRNG");
        let staging_dir = kf.data_dir().join("staging").join(hex16(&pub_id));
        std::fs::create_dir_all(&staging_dir).map_err(|error| {
            (
                "capture_failed".to_string(),
                format!("creating staging directory: {error}"),
            )
        })?;
        let mut staging_cleanup = ProvisionalDirectory::new(staging_dir.clone());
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

        // Dedup map from the store blob (fail-open to empty — §5.3:
        // a missing/corrupt cache costs duplicate uploads, never
        // correctness).
        let mut dedup = store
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
                let body = engram_core::envelope::open(&ks.bmk_for_epoch(0)?, &ctx, &blob).ok()?;
                serde_json::from_slice::<engram_core::dedup::DedupMap>(&body).ok()
            })
            .unwrap_or_default();
        // Capture-time dedup truth: ALWAYS reset the map to the newest
        // published head's manifest entries before capture. The map is warmed
        // with this capture's own just-minted object ids and persisted BEFORE
        // the publish runs; if that publish then fails for any reason other
        // than stale_dedup_plan (e.g. quota exceeded, transient network),
        // those unpublished ids stay in the map and poison the next capture
        // (pin refused at reserve). Resetting to published truth every capture
        // makes the map reflect ONLY cloud-live objects, so a failed publish
        // can never corrupt the next one. The cost is one local manifest read
        // per capture; the lost cross-unpublished-generation dedup is
        // acceptable (duplicate uploads are waste, never incorrect). No
        // published head (never-published account): keep the loaded map.
        //
        // This reset (and the load above) runs BEFORE capture so the SAME map
        // value can be threaded into capture — where a hit skips sealing — and
        // then into the publication build. The publication plan is built from
        // the very object that made the skips; nothing reloads the map between
        // the skip decision and journal_to_entries. The cloud manifest read
        // here mints a credential that is released when `rebuild_target`
        // drops at the end of this preamble — capture never holds a credential
        // handle that could expire while staging.
        let published_head = store.newest_published_generation().ok().flatten();
        if let Some(newest) = published_head.as_ref() {
            let rebuild_target = cloud_target_for_publish(params).ok().flatten();
            match self.rebuild_dedup_map_from_published(
                store,
                kf,
                &ks,
                newest,
                rebuild_target.as_ref(),
            ) {
                DedupRebuildOutcome::Resolved(map) => {
                    eprintln!(
                        "engram: reset dedup map to published generation {} ({} reusable objects)",
                        newest.device_seq,
                        map.rows.len()
                    );
                    dedup = map;
                }
                // Refusal is about RESOLUTION, not emptiness: a readable
                // zero-object manifest legitimately produces an empty map, while
                // an unresolved manifest leaves the reusable set unknown even if
                // an old cache happens to contain rows.
                DedupRebuildOutcome::Unreadable => {
                    return Err((
                        "dedup_map_unreadable".to_string(),
                        format!(
                            "published generation {} exists but its manifest could not be read \
                             from cloud or staging. Refusing to capture, which would re-upload \
                             the entire catalog.",
                            newest.device_seq
                        ),
                    ));
                }
            }
        }

        // Capture every module in the set into ONE journal (one
        // generation covers the fleet; entry_ids are already
        // module-prefixed by the descriptor convention). The combined
        // journal is re-written last, making it the resume authority.
        let mut journal = engram_core::staging::Journal {
            module_id: "fleet".to_string(),
            ..Default::default()
        };
        let config_home = config::config_home();
        for (module_id, plan, source_root) in &capture_set {
            let roots =
                engram_core::staging::CaptureRoots::new(source_root, config_home.as_deref());
            let one = staging
                .capture_filetrees_uncommitted(plan, roots, &mut mint, Some(&dedup))
                .map_err(|e| {
                    (
                        "capture_failed".to_string(),
                        format!("capture {module_id}: {e:?}"),
                    )
                })?;
            for (entry_id, items) in one.entries {
                journal.entries.insert(entry_id, items);
            }
            for (entry_id, status) in one.page_db {
                journal.page_db.insert(entry_id, status);
            }
            // Carry every module's skipped entries into the fleet
            // journal so the honesty report is complete across modules.
            for (entry_id, reason) in one.skipped {
                journal.skipped.insert(entry_id, reason);
            }
        }
        // Wire lengths for every distinct payload object, including dedup hits.
        // PageDb can publish many logical runs into one slab; object accounting
        // must count that slab once rather than once per manifest DataRef.
        let mut payload_objects = std::collections::BTreeMap::new();
        for item in journal.entries.values().flatten() {
            for reference in &item.chunks {
                payload_objects
                    .entry(reference.object_id)
                    .or_insert(reference);
            }
        }
        let mut staged_wire: Vec<([u8; 16], u64)> = Vec::new();
        let mut staged_lengths = Vec::new();
        let mut staged_bytes = 0u64;
        let mut staged_accounting_complete = true;
        for (object_id, reference) in payload_objects {
            let len = if reference.staged_locally {
                std::fs::metadata(staging_dir.join(hex16(&object_id)))
                    .ok()
                    .map(|metadata| metadata.len())
            } else {
                reference.wire_len
            };
            match len {
                Some(len) => staged_lengths.push(len),
                None => staged_accounting_complete = false,
            }
            staged_wire.push((object_id, len.unwrap_or(0)));
        }

        if staged_accounting_complete {
            staged_bytes = engram_core::saturation::sum_wire_lengths(&staged_lengths);
        }

        // Reserve the signed identity before building the commit. The same
        // fenced read snapshots the newest surviving parent, while the durable
        // watermark retains sequences of swept generations. A swept manifest
        // therefore leaves a sequence gap but never a dangling parent reference.
        let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let reservation = store
            .reserve_generation()
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;
        let device_seq = reservation.device_seq();
        let parent_commit_hash = reservation.parent_commit_hash();
        let parents = parent_commit_hash
            .map(|commit_hash| {
                vec![engram_core::commit::CommitRef {
                    object_id: [0; 16], // local ledger carries hashes; object ids join with cloud sync
                    commit_hash,
                    key_epoch: 0,
                    encoding_id: 1,
                }]
            })
            .unwrap_or_default();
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
        let expected_head = parent_commit_hash
            .map(|commit_hash| engram_core::commit::CommitRef {
                object_id: [0; 16],
                commit_hash,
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
        let planned_expected_head = store
            .published_generation_before(device_seq)
            .map_err(store_error)?
            .map(|previous| engram_core::staging::StagedCommitRef {
                object_id: previous.manifest_object_id,
                commit_hash: previous.commit_hash,
                key_epoch: previous.key_epoch,
                encoding_id: 1,
            });
        journal.publication = Some(engram_core::staging::PublicationPlan {
            upload_ids: split.upload_ids.clone(),
            pin_ids: split.pin_ids.clone(),
            expected_head: planned_expected_head,
        });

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
                .map_err(|e| {
                    (
                        "capture_failed".to_string(),
                        format!("sealing manifest: {e:?}"),
                    )
                })?;
        let manifest_name: String = manifest_object_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        {
            use std::io::Write as _;
            let mut manifest_file = std::fs::File::create(staging_dir.join(&manifest_name))
                .map_err(|error| {
                    (
                        "capture_failed".to_string(),
                        format!("creating staged manifest: {error}"),
                    )
                })?;
            manifest_file.write_all(&manifest_wire).map_err(|error| {
                (
                    "capture_failed".to_string(),
                    format!("writing staged manifest: {error}"),
                )
            })?;
        }
        // The manifest is part of the generation's staged wire inventory;
        // including it keeps the numerator and denominator on the same wire
        // byte basis when the publication is fully novel. An incomplete
        // reused-object inventory stays explicitly unknown.
        if staged_accounting_complete {
            staged_bytes = staged_bytes.saturating_add(manifest_wire.len() as u64);
        } else {
            staged_bytes = 0;
        }
        journal.complete = true;
        // Durable local commit order (completing the staged-object barrier):
        // 1. every locally staged chunk and the manifest are synced as one batch;
        // 2. the final journal bytes and id are written and synced;
        // 3. the staging directory is synced so every new name is durable;
        // 4. only then may the SQLite row make this generation selectable.
        // Future staged artifacts must join the additional-object list below,
        // before the shared barrier, rather than adding another fsync sequence.
        let seq = commit_generation_after_staging_barrier(
            &staging,
            &journal,
            &mut mint,
            &[manifest_object_id],
            || {
                store.record_generation(
                    reservation,
                    pub_id,
                    commit_hash,
                    manifest_object_id,
                    staging.key_epoch,
                    chunk_policy,
                    entry_count,
                    staged_bytes,
                )
            },
        )?;
        staging_cleanup.disarm();

        // Warm the dedup map with this generation's entries and seal it
        // back (best-effort: a failed save costs future duplicate
        // uploads, never this publication).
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

        // Publication starts only after the generation and its complete resume
        // journal are durable. The helper reads the credential once, now.
        let generation = engram_store::GenerationRow {
            device_seq: seq,
            pub_id,
            commit_hash,
            manifest_object_id,
            key_epoch: staging.key_epoch,
            chunk_policy,
            entry_count,
            staged_bytes,
            uploaded_bytes: None,
            uploaded_objects: None,
            created_at: 0,
            published: false,
        };
        let cloud_result = match self.publish_generation(params, &generation) {
            Ok(result) => result,
            Err((code, message))
                if code == "stale_dedup_plan" && params["staleDedupRetry"] != true =>
            {
                // A typed delete-pending/pin refusal invalidates the staged
                // plan. publish_generation has already removed that row and
                // its staging files; recapture so backup.run repairs the
                // cache in the same management request instead of requiring a
                // second operator invocation. The staleDedupRetry flag bounds
                // recursion within a single request to one recapture.
                //
                // Bound the CONSECUTIVE self-heals across attempts too: a map
                // that stays stale past MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS
                // recaptures is a livelock (recapture, refuse, recapture) that
                // presents as CPU with no progress, so stop recapturing and
                // surface a loud degraded state carrying the reason. The count
                // resets on any successful publish.
                let attempt = self
                    .consecutive_stale_dedup_self_heals
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                    + 1;
                if attempt > MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
                    return Err((
                        "stale_dedup_plan_degraded".into(),
                        format!(
                            "the dedup map has stayed stale for {attempt} consecutive \
                             capture attempts (latest: {message}); recapture is stopped \
                             to avoid a livelock. The cloud may no longer hold objects \
                             the published head references. Investigate the published \
                             head and cloud store, then publish a healthy generation \
                             to clear this degraded state."
                        ),
                    ));
                }
                let mut retry_params = params.clone();
                retry_params["staleDedupRetry"] = json!(true);
                eprintln!(
                    "engram: stale dedup plan; recapturing (attempt {attempt}/{}): {message}",
                    MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS
                );
                return self.backup_run_inner(&retry_params);
            }
            Err(error) => return Err(publish_phase_error(error)),
        };
        let published = cloud_result.is_some();
        let cloud_detail = cloud_result.unwrap_or(serde_json::Value::Null);

        // Surface every skipped entry (owner-export / log-stream not
        // wired here) — a backup that silently omits declared data is
        // dishonest; the caller sees exactly what was NOT captured.
        let skipped: Vec<serde_json::Value> = journal
            .skipped
            .iter()
            .map(|(entry_id, reason)| json!({ "entry": entry_id, "reason": reason }))
            .collect();
        let page_db = journal
            .page_db
            .iter()
            .map(|(entry_id, status)| {
                json!({
                    "entry": entry_id,
                    "runCount": status.run_count,
                    "runBudget": status.run_budget,
                    "fallbackToWholeDb": status.fallback_to_whole_db,
                })
            })
            .collect::<Vec<_>>();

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
            "pageDb": page_db,
            "detail": if published {
                "captured, committed, and published to the cloud plane"
            } else if params["captureOnly"].as_bool() == Some(true) {
                "captured + committed locally; captureOnly skipped publication"
            } else if params["stageOnly"].as_bool() == Some(true) {
                "captured + committed locally; stageOnly deferred publication"
            } else {
                "captured + committed locally; run backup.publish after configuring cloud credentials"
            },
        }))
    }

    fn retire_registry(
        &self,
        target: &cloud::CloudTarget,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        match params["phase"].as_str().unwrap_or("auto") {
            "q" => self.retire_registry_phase(target, 1),
            "d" => self.retire_registry_phase(target, 2),
            "auto" => {
                let q = self.retire_registry_phase(target, 1)?;
                let d = self.retire_registry_phase(target, 2)?;
                Ok(json!({"phase":"auto", "q":q, "d":d}))
            }
            _ => Err((
                "invalid_request".into(),
                "phase must be auto, q, or d".into(),
            )),
        }
    }

    fn retire_registry_phase(
        &self,
        target: &cloud::CloudTarget,
        phase: u8,
    ) -> Result<serde_json::Value, (String, String)> {
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared during retention sweep".into(),
        ))?;
        let mut entries = registry_projection_pages(target, ks.account_id, ks.device_pseudonym)
            .map_err(|error| ("registry_projection_failed".into(), error))?;
        let now = wall_now_ms();
        let candidates = select_retire_candidates(&mut entries, phase, now).map_err(|error| {
            (
                "registry_projection_failed".into(),
                format!("invalid authenticated registry projection: {error}"),
            )
        })?;
        if candidates.is_empty() {
            return Ok(json!({
                "phase": if phase == 1 { "q" } else { "d" },
                "planned": 0,
                "source": "authenticated_registry_projection",
            }));
        }

        let mut lease_id = [0u8; 16];
        getrandom::getrandom(&mut lease_id).expect("OS CSPRNG");
        let (sweep_epoch, inventory_cutoff) =
            signed_op_fresh(self, target, kf, |target, current| {
                target.gc_lease_acquire(
                    current.account_id,
                    current.device_seed,
                    current.control_head,
                    lease_id,
                )
            })
            .map_err(|(code, message)| {
                ("retire_lease_failed".into(), format!("{code}: {message}"))
            })?;

        // Re-read after lease acquisition. The projection is authenticated,
        // but claims still bind the exact rows and device generation observed
        // at construction; the gateway performs the final revalidation.
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared after retention lease".into(),
        ))?;
        entries = registry_projection_pages(target, ks.account_id, ks.device_pseudonym)
            .map_err(|error| ("registry_projection_failed".into(), error))?;
        let candidates = match select_retire_candidates(&mut entries, phase, wall_now_ms()) {
            Ok(candidates) if !candidates.is_empty() => candidates,
            Ok(_) => {
                let _ = target.gc_lease_release(
                    ks.account_id,
                    ks.device_seed,
                    ks.control_head,
                    lease_id,
                );
                return Ok(json!({
                    "phase": if phase == 1 { "q" } else { "d" },
                    "planned": 0,
                    "source": "authenticated_registry_projection",
                }));
            }
            Err(error) => {
                let _ = target.gc_lease_release(
                    ks.account_id,
                    ks.device_seed,
                    ks.control_head,
                    lease_id,
                );
                return Err((
                    "registry_projection_failed".into(),
                    format!("invalid authenticated registry projection: {error}"),
                ));
            }
        };
        let q_plan_digest = candidates
            .first()
            .map(|candidate| candidate.q_plan_digest)
            .unwrap_or([0; 32]);
        let chain = target
            .get_chain(&ks.account_id, 0)
            .map_err(|error| ("chain_unreachable".into(), format!("{error:?}")))?;
        let records = chain
            .iter()
            .map(|wire| engram_core::control::record_from_bytes(wire))
            .collect::<Option<Vec<_>>>()
            .ok_or(("chain_invalid".into(), "undecodable control record".into()))?;
        let chain_seq = records.len() as u64;
        let chain_parent = records
            .last()
            .map(engram_core::control::record_hash)
            .unwrap_or([0; 32]);
        let plan_digest = retire_plan_digest(
            target,
            &ks,
            phase,
            lease_id,
            sweep_epoch,
            inventory_cutoff,
            chain_seq,
            chain_parent,
            q_plan_digest,
            &candidates,
        )
        .map_err(|error| ("retire_plan_failed".into(), error))?;
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let control_wire =
            engram_core::control::record_to_bytes(&engram_core::control::sign_record(
                chain_parent,
                chain_seq,
                &signer,
                engram_core::control::RecordBody::GcPlan {
                    plan_digest,
                    sweep_epoch,
                    ts: wall_now_ms(),
                },
            ));
        // Durable BEFORE the append, because everything it protects against
        // happens once the append is already in flight. A device whose record
        // lands but whose local head does not advance is refused on every
        // signed request, and the read that would teach it the new head needs
        // the credential it can no longer mint. Holding the record it signed
        // lets it derive that head itself. It also means the append leaves
        // local evidence: without this row the only trace lives on the server,
        // behind the credential the failure just invalidated.
        if let Some(store) = self.store.as_ref() {
            store
                .put_pending_control_append(chain_seq, &control_wire)
                .map_err(|error| ("retire_record_failed".into(), format!("{error:?}")))?;
        }
        let append = match target.gc_append_control_record(
            ks.account_id,
            ks.device_seed,
            ks.control_head,
            control_wire,
        ) {
            Ok(append) => append,
            Err(error) => {
                let _ = target.gc_lease_release(
                    ks.account_id,
                    ks.device_seed,
                    ks.control_head,
                    lease_id,
                );
                return Err(("retire_record_failed".into(), format!("{error:?}")));
            }
        };
        let new_head = append["head"].as_str().and_then(hex_to_32).ok_or_else(|| {
            let _ =
                target.gc_lease_release(ks.account_id, ks.device_seed, ks.control_head, lease_id);
            (
                "retire_record_failed".into(),
                "append response has no control head".into(),
            )
        })?;
        // THE APPEND ABOVE IS ALREADY DURABLE SERVER-SIDE, so the persisted
        // head must advance whatever happens next. Signed requests bind the
        // control head by EQUALITY, so a module holding a stale head cannot
        // mint a worker token — and `sync_chain`, the only way to learn the
        // new head, is itself bearer-gated. Returning early on a submit
        // failure therefore does not just abandon the sweep, it strands the
        // device with no usable credential and no path back to one, which is
        // a deadlock only a fresh account JWT can break. That is exactly what
        // happened in production on 2026-07-26: a submit refused by the
        // credential policy left the chain advanced, the keystore stale, and
        // publishing dark until a human logged in.
        let submitted = target.manifest_retire_submit(
            ks.account_id,
            ks.device_seed,
            new_head,
            phase,
            lease_id,
            sweep_epoch,
            inventory_cutoff,
            chain_seq,
            chain_parent,
            q_plan_digest,
            &candidates,
        );
        let synced = sync_chain(target, &ks, kf);
        let result = match submitted {
            Ok(result) => result,
            Err(error) => {
                let ks = self.enrollment().unwrap_or(ks);
                let _ = target.gc_lease_release(
                    ks.account_id,
                    ks.device_seed,
                    ks.control_head,
                    lease_id,
                );
                // Report the sync failure too when it happened: the submit
                // error alone would hide the state divergence, which is the
                // more serious of the two.
                return Err(match synced {
                    Ok(_) => ("retire_submit_failed".into(), format!("{error:?}")),
                    Err((code, detail)) => (
                        "retire_submit_failed".into(),
                        format!(
                            "{error:?}; control-chain sync also failed ({code}: {detail}) \
                             — the persisted head may be stale"
                        ),
                    ),
                });
            }
        };
        if let Err(error) = synced {
            return Err((
                "retire_sync_failed".into(),
                format!("retirement applied but control-chain sync failed: {error:?}"),
            ));
        }
        let drain = if phase == 2 {
            target.gc_delete_drain(ks.account_id).ok()
        } else {
            None
        };
        if let Some(store) = self.store.as_ref() {
            store
                .record_gc_sweep(phase, plan_digest, plan_digest)
                .map_err(|error| ("retire_sweep_failed".into(), format!("{error}")))?;
        }
        Ok(json!({
            "phase": if phase == 1 { "q" } else { "d" },
            "planned": candidates.len(),
            "planDigest": hex32(&plan_digest),
            "source": "authenticated_registry_projection",
            "gateway": result,
            "deleteDrain": drain,
        }))
    }

    /// Register the local published history before the first post-upgrade
    /// publication. The walker attests only manifests and closures it can
    /// authenticate; a missing historical generation is omitted rather than
    /// inventing provenance, and the gateway remains the final validator.
    fn migrate_retention(
        &self,
        target: &cloud::CloudTarget,
        kf: &keystore::KeystoreFile,
        initial_ks: &keystore::Keystore,
    ) -> Result<serde_json::Value, (String, String)> {
        let state = target
            .get_state(&initial_ks.account_id)
            .map_err(|error| ("retention_migration_failed".into(), format!("{error:?}")))?;
        let migration_pending = state["retentionMigrationPending"]
            .as_bool()
            .unwrap_or(false);
        let registry_entries = state["registryEntries"].as_u64().unwrap_or(0);
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let generations = store.list_published_generations().map_err(|error| {
            (
                "retention_migration_failed".into(),
                format!("published generation ledger: {error}"),
            )
        })?;
        if !migration_pending && (registry_entries != 0 || generations.is_empty()) {
            return Ok(json!({"migration": "not_pending", "registered": 0}));
        }
        if generations.is_empty() {
            return Err((
                "retention_migration_failed".into(),
                "the cloud requests migration but no local published history is available".into(),
            ));
        }
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared during retention migration".into(),
        ))?;
        sync_chain(target, &ks, kf)?;
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared after migration chain sync".into(),
        ))?;
        let wires = target
            .get_chain(&ks.account_id, 0)
            .map_err(|error| ("retention_migration_failed".into(), format!("{error:?}")))?;
        let chain = wires
            .iter()
            .map(|wire| engram_core::control::record_from_bytes(wire))
            .collect::<Option<Vec<_>>>()
            .ok_or((
                "retention_migration_failed".into(),
                "control chain contains an undecodable record".into(),
            ))?;
        engram_core::control::verify_chain(&chain).map_err(|error| {
            (
                "retention_migration_failed".into(),
                format!("control chain verification failed: {error:?}"),
            )
        })?;
        let projection = registry_projection_pages(target, ks.account_id, ks.device_pseudonym)
            .map_err(|error| ("retention_migration_failed".into(), error))?;
        let mut registered_by_manifest = std::collections::BTreeMap::<[u8; 16], usize>::new();
        for entry in projection {
            let manifest = hex_to_16(&entry.manifest_id).ok_or((
                "retention_migration_failed".into(),
                "registry projection contains an invalid manifest id".into(),
            ))?;
            *registered_by_manifest.entry(manifest).or_default() += 1;
        }
        let current_head = state["heads"][&hex16(&ks.device_pseudonym)]["objectId"]
            .as_str()
            .and_then(hex_to_16)
            .ok_or((
                "retention_migration_failed".into(),
                "cloud state has no current head for this device".into(),
            ))?;
        // One inventory read for the whole walk. Closure membership is
        // answered from this set instead of a full object GET per reference,
        // and re-reading it per generation would just move the cost rather
        // than remove it. The lease-free preview path is deliberate: the
        // migration holds no GC lease and must not take one.
        //
        // A snapshot can only be stale in the safe direction here. The one
        // path that deletes closure members is retirement, retirement is
        // refused while `retention_migration_pending` is set, and the first
        // RegisterHistorical of this walk sets that flag -- so a deletion
        // cannot race a walk in progress. An id missing from the snapshot
        // omits its generation, which leaves that history unregistered and
        // still protected.
        let inventory_outcome =
            gc_preview_pages(store, target, ks.account_id).map_err(|error| {
                (
                    "retention_migration_failed".into(),
                    format!("object inventory read failed: {error}"),
                )
            })?;
        let (inventory_rows, _) = match inventory_outcome {
            GcPreviewWalkOutcome::Complete(rows, page) => {
                store.clear_gc_preview_walk().map_err(|error| {
                    (
                        "retention_migration_failed".into(),
                        format!("completed object inventory cleanup failed: {error}"),
                    )
                })?;
                (rows, page)
            }
            GcPreviewWalkOutcome::Sliced {
                pages_fetched,
                cursor,
                elapsed_ms,
                ..
            } => {
                return Err((
                    "retention_migration_failed".into(),
                    format!(
                        "object inventory slice exhausted after {pages_fetched} pages at \
                         cursor {} ({elapsed_ms} ms); retry resumes this walk",
                        hex16(&cursor)
                    ),
                ))
            }
        };
        let inventory = inventory_rows
            .iter()
            .map(|row| {
                hex_to_16(&row.object_id).ok_or((
                    "retention_migration_failed".into(),
                    "object inventory contains an invalid object id".to_string(),
                ))
            })
            .collect::<Result<std::collections::BTreeSet<_>, _>>()?;
        let mut historical = Vec::new();
        let mut parent_manifest = [0u8; 16];
        let mut omitted = 0u64;
        let mut already_registered = 0u64;
        for generation in &generations {
            let manifest_id = generation.manifest_object_id;
            if let Some(count) = registered_by_manifest.get_mut(&manifest_id) {
                if *count > 0 {
                    *count -= 1;
                    parent_manifest = manifest_id;
                    already_registered = already_registered.saturating_add(1);
                    continue;
                }
            }
            match historical_entry(target, &ks, &chain, generation, parent_manifest, &inventory) {
                Ok(Some(entry)) => {
                    parent_manifest = entry.manifest_id;
                    historical.push(entry);
                }
                Ok(None) => {
                    // If a manifest or one of its referenced objects is
                    // missing, record the gap rather than fabricating history.
                    // Set this manifest as the parent of the next submitted
                    // entry so the missing generation is explicitly skipped.
                    parent_manifest = manifest_id;
                    omitted = omitted.saturating_add(1);
                }
                Err(error) => {
                    return Err(("retention_migration_failed".into(), error));
                }
            }
        }
        let current_covered = parent_manifest == current_head
            || historical
                .iter()
                .any(|entry| entry.manifest_id == current_head);
        if !current_covered {
            return Err((
                "retention_migration_failed".into(),
                "the current head could not be authenticated from local history; migration remains incomplete".into(),
            ));
        }
        if already_registered != 0 && !historical.is_empty() {
            return Err((
                "retention_migration_failed".into(),
                "migration has a partial server registration; resume requires the complete oldest-first batch".into(),
            ));
        }
        let mut registered = 0u64;
        if !historical.is_empty() {
            let batch = historical.clone();
            let result = signed_op_fresh(self, target, kf, |target, current| {
                target.register_historical(
                    current.account_id,
                    current.device_seed,
                    current.control_head,
                    current.device_pseudonym,
                    &batch,
                )
            })
            .map_err(|(code, message)| {
                (
                    "retention_migration_failed".into(),
                    format!("{code}: {message}"),
                )
            })?;
            registered = result["registered"]
                .as_u64()
                .unwrap_or(historical.len() as u64);
        }
        let result = signed_op_fresh(self, target, kf, |target, current| {
            target.registration_complete(
                current.account_id,
                current.device_seed,
                current.control_head,
                current.device_pseudonym,
            )
        })
        .map_err(|(code, message)| {
            (
                "retention_migration_failed".into(),
                format!("{code}: {message}"),
            )
        })?;
        Ok(json!({
            "migration": "completed",
            "registered": registered,
            "alreadyRegistered": already_registered,
            "omitted": omitted,
            "migrationComplete": result["migrationComplete"].as_bool().unwrap_or(false),
        }))
    }

    /// Run the single cloud publication pipeline shared by backup.run and
    /// backup.publish. The target (and therefore jwtPath) is constructed once,
    /// after all local staging validation has completed.
    fn publish_generation(
        &self,
        params: &serde_json::Value,
        generation: &engram_store::GenerationRow,
    ) -> Result<Option<serde_json::Value>, (String, String)> {
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let mut ks = self
            .enrollment()
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        let bmk = ks.bmk_for_epoch(generation.key_epoch).ok_or((
            "keystore_corrupt".into(),
            format!("generation {} BMK is unavailable", generation.device_seq),
        ))?;
        let staging_dir = kf
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id));
        if !staging_dir.is_dir() {
            return Err((
                "staging_missing".into(),
                format!(
                    "staging for generation {} is missing or was swept; re-run backup.run to capture it again",
                    generation.device_seq
                ),
            ));
        }
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: staging_dir.clone(),
        };
        let journal = staging.resume().map_err(|error| {
            (
                "staging_missing".into(),
                format!(
                    "staging for generation {} cannot be resumed ({error:?}); re-run backup.run to capture it again",
                    generation.device_seq
                ),
            )
        })?;

        // Journals written before resume-publish persisted no cloud plan.
        // Uploading every local chunk is the safe compatibility fallback;
        // current journals reuse their immutable split and expected CAS head.
        let (upload_ids, pin_ids, expected_head) = match &journal.publication {
            Some(plan) => (
                plan.upload_ids.clone(),
                plan.pin_ids.clone(),
                plan.expected_head.as_ref().map(|head| cloud::WireRefOwned {
                    object_id: head.object_id,
                    commit_hash: head.commit_hash,
                    key_epoch: head.key_epoch,
                    encoding_id: head.encoding_id,
                }),
            ),
            None => {
                let mut ids = journal
                    .entries
                    .values()
                    .flatten()
                    .flat_map(|item| item.chunks.iter().map(|chunk| chunk.object_id))
                    .collect::<Vec<_>>();
                ids.sort();
                ids.dedup();
                let expected = store
                    .published_generation_before(generation.device_seq)
                    .map_err(store_error)?
                    .map(|previous| cloud::WireRefOwned {
                        object_id: previous.manifest_object_id,
                        commit_hash: previous.commit_hash,
                        key_epoch: previous.key_epoch,
                        encoding_id: 1,
                    });
                (ids, Vec::new(), expected)
            }
        };

        // This is the credential cutover point. Everything above is local;
        // the attestation below is the first possible HTTP request.
        let Some(target) = cloud_target_for_publish(params)? else {
            return Ok(None);
        };
        if ks.cloud_purged {
            return Err((
                "cloud_purged".into(),
                "cloud backups were purged; captureOnly remains available for local staging".into(),
            ));
        }
        // Mint before any non-bootstrap call. An already enrolled account can
        // therefore publish with a stale or empty account JWT; the signed
        // device-auth request is the only credential needed for the normal
        // cloud path.
        //
        // KEEP THE MINT'S OWN REFUSAL. When the mint fails every later call
        // falls back to the account JWT, so the error that reaches the
        // operator is the JWT's — and the two failures tell completely
        // different stories. A stale control head is refused 403 "request
        // verification failed" here while the JWT fallback reports 401
        // "invalid token", so a durable state divergence between this device
        // and the server presents as an ordinary expired credential. That
        // cost hours: the mint's reason existed nowhere, and the only way to
        // recover it was to rebuild the request by hand and POST it.
        let mint_refusal = target.ensure_worker_token(&ks).err();
        let mut token_ready = mint_refusal.is_none();
        if !token_ready {
            let chain = target.get_chain(&ks.account_id, 0).map_err(|error| {
                (
                    "cloud_credential_failed".into(),
                    match &mint_refusal {
                        // Both credentials failed: name both, mint first. The
                        // mint's refusal is the diagnostic one — the JWT's is
                        // a symptom of having fallen back to it.
                        Some(mint) => format!(
                            "worker token mint refused ({mint:?}) and the \
                             account JWT read failed ({error:?})"
                        ),
                        None => format!("{error:?}"),
                    },
                )
            })?;
            if chain.is_empty() {
                if !ks.wrapper_wire.is_empty() {
                    target
                        .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
                        .map_err(|error| ("cloud_wrapper_failed".into(), format!("{error:?}")))?;
                }
                if !ks.genesis_wire.is_empty() {
                    match cloud::publish_genesis_blocking(
                        &target,
                        ks.account_id,
                        ks.device_seed,
                        ks.genesis_wire.clone(),
                    ) {
                        Ok(_) | Err(cloud::CloudError::Rejected(409, _)) => {}
                        Err(error) => {
                            return Err(("cloud_genesis_failed".into(), format!("{error:?}")));
                        }
                    }
                }
                token_ready = target.ensure_worker_token(&ks).is_ok();
            }
        }
        if !token_ready {
            return Err((
                "cloud_credential_failed".into(),
                match &mint_refusal {
                    Some(mint) => format!(
                        "worker token mint refused ({mint:?}) and no usable account JWT \
                         is available"
                    ),
                    None => "worker token minting failed and no usable account JWT is \
                             available"
                        .into(),
                },
            ));
        }
        self.migrate_retention(&target, kf, &ks)?;
        ks = self.enrollment().ok_or((
            "keystore_corrupt".into(),
            "keystore vanished after publication attestation".into(),
        ))?;
        sync_chain(&target, &ks, kf)?;
        ks = self.enrollment().ok_or((
            "keystore_corrupt".into(),
            "keystore vanished during publication chain sync".into(),
        ))?;

        // Lengths only — wire bytes stay on disk and are streamed one
        // object at a time inside CloudTarget::publish at PUT time.
        let mut upload_set = Vec::with_capacity(upload_ids.len() + 1);
        for object_id in &upload_ids {
            let path = staging_dir.join(hex16(object_id));
            let len = std::fs::metadata(&path).map(|m| m.len()).map_err(|error| {
                (
                    "staging_missing".into(),
                    format!(
                        "staged object {} for generation {} is missing ({error}); re-run backup.run",
                        hex16(object_id),
                        generation.device_seq
                    ),
                )
            })?;
            upload_set.push((*object_id, len));
        }
        let manifest_path = staging_dir.join(hex16(&generation.manifest_object_id));
        let manifest_len = std::fs::metadata(&manifest_path)
            .map(|m| m.len())
            .map_err(|error| {
                (
                    "staging_missing".into(),
                    format!(
                        "staged manifest for generation {} is missing ({error}); re-run backup.run",
                        generation.device_seq
                    ),
                )
            })?;
        upload_set.push((generation.manifest_object_id, manifest_len));

        let intent = complete_intent(
            &upload_set,
            &pin_ids,
            generation.manifest_object_id,
            generation.commit_hash,
            generation.key_epoch,
            &expected_head,
        )
        .digest();
        // Measure the complete publication upload set, not only objects that
        // this retry transferred after its progress sidecar was opened. The
        // latter would make a resumed expensive generation look artificially
        // cheap to the saturation alarm.
        let upload_lengths = upload_set
            .iter()
            .map(|(_, wire_len)| (*wire_len, false))
            .collect::<Vec<_>>();
        let uploaded_bytes = engram_core::saturation::sum_declared_upload_lengths(&upload_lengths);
        // The generation's declared upload set, not a count of successful PUT
        // callbacks: on resume, the progress sidecar records objects an earlier
        // attempt already transferred and the loop skips them, but they remain
        // part of this generation's per-object publication cost.
        let uploaded_objects = upload_set.len() as u64;
        let journal_cursor = store.journal_cursor().map_err(store_error)?;
        // CloudTarget owns only transport classification. Give it the exact
        // staged-unpublished commit set, while retaining the rows here so an
        // observed match can be reconciled through the local store.
        let staged_generations = store.list_unpublished_generations().map_err(store_error)?;
        let staged_commit_hashes = staged_generations
            .iter()
            .filter(|row| row.device_seq != generation.device_seq)
            .map(|row| row.commit_hash)
            .collect();
        let bmk = ks.bmk_for_epoch(generation.key_epoch).ok_or((
            "keystore_corrupt".into(),
            format!("generation {} BMK is unavailable", generation.device_seq),
        ))?;
        let result = cloud::publish_blocking(
            &target,
            cloud::PublishArgs {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                bmk,
                key_epoch: generation.key_epoch,
                journal_cursor,
                commit_hash: generation.commit_hash,
                control_head: ks.control_head,
                device_seed: ks.device_seed,
                device_pseudonym: ks.device_pseudonym,
                pub_id: generation.pub_id,
                attempt: 0,
                intent_digest: intent,
                upload_set,
                staging_dir: staging_dir.clone(),
                pins: pin_ids,
                expected_head,
                staged_commit_hashes,
                new_head: cloud::WireRefOwned {
                    object_id: generation.manifest_object_id,
                    commit_hash: generation.commit_hash,
                    key_epoch: generation.key_epoch,
                    encoding_id: 1,
                },
                progress_path: Some(upload_progress_path(kf, &generation.pub_id, 0)),
                // Survives the staging dir, unlike the upload sidecar: the
                // binding is what a LATER attempt needs, and an attempt can
                // begin after the directory has been swept.
                intent_binding_path: kf.data_dir().join(format!(
                    "intent-binding-{}.txt",
                    hex16(&ks.device_pseudonym)
                )),
            },
        );

        if result.is_err() {
            match target.get_state(&ks.account_id) {
                Ok(st) => eprintln!(
                    "engram: publish-failure cloud quota usedBytes={} quotaBytes={}",
                    st["usedBytes"].as_u64().unwrap_or(0),
                    st["quotaBytes"].as_u64().unwrap_or(0)
                ),
                Err(e) => eprintln!("engram: publish-failure quota read failed: {e:?}"),
            }
        }
        let (response, advanced_cursor) = match result {
            Ok(result) => result,
            Err(cloud::CloudError::StagingMissing(detail)) => {
                return Err(("staging_missing".into(), detail));
            }
            Err(cloud::CloudError::ObservedStagedHead(commit_hash)) => {
                let adopted = staged_generations
                    .iter()
                    .find(|row| row.commit_hash == commit_hash)
                    .ok_or_else(|| {
                        (
                            "cloud_equivocation_detected".into(),
                            format!(
                                "cloud classified staged commit {}, but no exact local staged row remains",
                                hex32(&commit_hash)
                            ),
                        )
                    })?;
                // expected_head is part of the immutable reservation digest, so
                // later plans cannot be retargeted safely. One fenced store
                // transaction adopts the exact observed row and retires every
                // later staged plan. A crash before commit changes nothing; a
                // crash after commit leaves only unindexed staging directories,
                // which startup reclaim removes.
                let retired = store
                    .reconcile_observed_staged_head(adopted.device_seq, commit_hash)
                    .map_err(store_error)?;
                let _ = store.clear_dedup_map();
                eprintln!(
                    "engram: RECONCILIATION adopted staged generation {} commit {}: \
                     this exact device head was observed in the cloud, not confirmed by our own CAS",
                    adopted.device_seq,
                    hex32(&commit_hash)
                );
                for (retired_seq, retired_pub_id) in &retired {
                    finish_staged_plan_retirement(
                        kf,
                        *retired_seq,
                        *retired_pub_id,
                        &format!(
                            "RECONCILIATION after adopting generation {}; immutable expected_head is superseded and fresh capture will re-plan",
                            adopted.device_seq
                        ),
                    );
                }
                return Err((
                    "stale_dedup_plan".into(),
                    format!(
                        "RECONCILIATION adopted staged generation {} after observing its exact commit in the cloud; retired {} later immutable publication plan(s). Re-run backup.run to capture with fresh publication identities",
                        adopted.device_seq,
                        retired.len()
                    ),
                ));
            }
            Err(cloud::CloudError::Equivocation(detail)) => {
                return Err((
                    "cloud_equivocation_detected".into(),
                    format!("device head anomaly (possible rollback/equivocation): {detail}"),
                ));
            }
            Err(error) => {
                let Some(reason) = stale_publication_plan_reason(&error) else {
                    return Err(("cloud_publish_failed".into(), format!("{error:?}")));
                };
                // Pin refusal and a terminal reservation have the same local
                // consequence: the sealed upload/pin plan is no longer
                // admissible. Reuse the existing self-heal so both clear the
                // cache and retire the unpublishable generation.
                let _ = store.clear_dedup_map();
                // Removing the row and staging directory lets the scheduler
                // continue past this generation and makes the next capture
                // mint a fresh plan. Source data and already-live cloud objects
                // remain intact; re-planning can only cause duplicate uploads.
                let broken_seq = generation.device_seq;
                if store.delete_generation(broken_seq).is_ok() {
                    finish_staged_plan_retirement(
                        kf,
                        broken_seq,
                        generation.pub_id,
                        &format!("{reason}; re-capture will re-plan"),
                    );
                }
                return Err((
                    "stale_dedup_plan".into(),
                    format!(
                        "the staged cloud publication plan is no longer admissible ({reason}); \
                         the local dedup map and broken staged generation have been deleted. \
                         Re-run backup.run to re-capture with a fresh plan"
                    ),
                ));
            }
        };
        store
            .complete_publication(
                generation.device_seq,
                uploaded_bytes,
                uploaded_objects,
                advanced_cursor.0,
                advanced_cursor.1,
            )
            .map_err(store_error)?;
        // A successful publish proves the dedup plan was sound, so clear the
        // consecutive-self-heal count; any degraded state lifts and the next
        // stale plan starts its bound from zero.
        self.consecutive_stale_dedup_self_heals
            .store(0, std::sync::atomic::Ordering::Release);

        // A published predecessor no longer needs its local cache. The newest
        // published generation remains warm for restore.
        if let Ok(old) = store.published_pub_ids_before(generation.device_seq) {
            for pub_id in old {
                let _ = std::fs::remove_dir_all(kf.data_dir().join("staging").join(hex16(&pub_id)));
            }
        }

        // Post-publish hygiene (Bug 1): every OTHER unpublished generation is
        // re-evaluated against the new head. Captures and publishes are
        // RunGuard-serialized, so anything staged before this publish that
        // does not chain onto the new head is dead — its expected_head no
        // longer matches (head CAS would refuse) and its pins may reference
        // objects that never reached the cloud. Sweep those rows + dirs now.
        self.sweep_stale_generations(store, kf);

        // Post-publish dedup truth (Bug 2a): rebuild the dedup map from
        // EXACTLY the just-published generation's manifest entries. Manifests
        // are full snapshots, so the newest published generation's entries are
        // the complete cloud-live reusable set. This REPLACES (not merges) the
        // previous map, which was warmed at capture time from every staged
        // generation — including ones that never publish.
        let _ = self.rebuild_dedup_map_from_published(store, kf, &ks, generation, Some(&target));

        Ok(Some(response))
    }

    /// The staleness predicate (Bug 1). A staged UNPUBLISHED generation is
    /// STALE iff its sealed journal's planned `expected_head` does not match
    /// the CURRENT local published head:
    /// - `plan.expected_head = None`  matches "no published generation exists";
    /// - `plan.expected_head = Some(ref)` matches "newest published
    ///   generation's manifest_object_id == ref.object_id";
    /// - a legacy journal with NO plan (`publication: None`) is NEVER stale
    ///   by this predicate (its publish path recomputes expected_head fresh;
    ///   compat fallback, none exist in prod);
    /// - a journal that is definitively absent, incomplete, or corrupt counts
    ///   as STALE — it can never publish anyway (publish would fail with
    ///   `staging_missing`) — but ONLY when at least one published generation
    ///   exists; the sweep does not call this predicate when an I/O failure
    ///   leaves the published-head or journal state unknown.
    ///
    /// Returns true when the generation should be swept.
    fn generation_is_stale(
        journal: Option<&engram_core::staging::Journal>,
        newest_published: Option<&engram_store::GenerationRow>,
    ) -> bool {
        match journal {
            None => {
                // Definitively unusable journal: stale only if something has published
                // (fail-safe: never destroy on a never-published account).
                newest_published.is_some()
            }
            Some(journal) => match &journal.publication {
                None => false, // legacy journal: never stale by this predicate
                Some(plan) => match (&plan.expected_head, newest_published) {
                    (None, None) => false,   // planned against empty head, still empty → matches
                    (None, Some(_)) => true, // planned against empty head, now a head exists → stale
                    (Some(_), None) => true, // planned against a head, none exists now → stale
                    (Some(planned), Some(pub_row)) => {
                        planned.object_id != pub_row.manifest_object_id
                    }
                },
            },
        }
    }

    /// Remove restore scratch trees that cannot contain parked live data. An
    /// empty journal means preparation died before its first Prepared record;
    /// Prepared-only rows mean installation never began. Keeping this policy in
    /// the module avoids weakening the engine's deliberate rule that `recover`
    /// never mutates a Prepared entry.
    fn reclaim_preinstall_restore_work_dirs(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let restore_root = kf.data_dir().join("restore");
        let Ok(entries) = std::fs::read_dir(&restore_root) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            let Some(restore_id) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(hex_to_16)
            else {
                continue;
            };
            let Ok(rows) = store.restore_rows(restore_id) else {
                // If the journal cannot be read completely, the restore state
                // is unknown and this directory may contain parked live data.
                continue;
            };
            if validate_restore_journal_rows(restore_id, &rows).is_err() {
                // Invalid Prepared-only runs never touched live data. Leaving
                // their scratch intact is safer than deriving a deletion path.
                continue;
            }
            if rows.iter().all(|row| row.state == "prepared")
                && std::fs::remove_dir_all(&path).is_ok()
            {
                removed.push(path);
            }
        }
        removed
    }

    /// Remove each durably Prepared entry's temp tree without touching its run's
    /// undo tree or any sibling path. Unlike the whole-run reclaim above, this
    /// remains safe when installation has started for another entry.
    fn reclaim_prepared_restore_entry_temp_dirs(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let restore_root = kf.data_dir().join("restore");
        let Ok(entries) = std::fs::read_dir(&restore_root) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let work_dir = entry.path();
            let Some(restore_id) = work_dir
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(hex_to_16)
            else {
                continue;
            };
            let Ok(rows) = store.restore_rows(restore_id) else {
                // A partial journal view cannot authorize any deletion.
                continue;
            };
            if validate_restore_journal_rows(restore_id, &rows).is_err() {
                // Validate the complete run before acting on one row because a
                // sibling may alias the same derived filesystem key.
                continue;
            }
            for row in rows.into_iter().filter(|row| row.state == "prepared") {
                if let Ok(Some(path)) =
                    engram_core::restore::reclaim_prepared_temp_root(&work_dir, &row.entry_id)
                {
                    removed.push(path);
                }
            }
        }
        removed
    }

    fn recover_pending_restore_runs(&self) -> Result<Vec<RecoveredRestoreRun>, ModuleError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(Vec::new());
        };
        let candidates = store.restore_recovery_candidates().map_err(|error| {
            ModuleError::Message(format!("list restore recovery runs: {error}"))
        })?;
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let data_dir = self
            .keystore
            .as_ref()
            .ok_or_else(|| {
                ModuleError::Message(
                    "restore recovery requires the managed store's adjacent data directory".into(),
                )
            })?
            .data_dir();
        let source = StartupRecoverySource;
        let mut recovered = Vec::new();

        for restore_id in candidates {
            let rows = store.restore_rows(restore_id).map_err(|error| {
                ModuleError::Message(format!(
                    "read restore run {} for recovery: {error}",
                    hex16(&restore_id)
                ))
            })?;
            let work_dir = data_dir.join("restore").join(hex16(&restore_id));
            let needs_rollback = rows.iter().any(|row| {
                matches!(
                    row.state.as_str(),
                    "installing" | "installed" | "validated_offline"
                )
            });
            if !needs_rollback {
                // Validate IDs only when rollback or undo cleanup must act on
                // per-entry paths. A missing undo directory, or one that can be
                // listed and is empty, has no committed cleanup to perform.
                match restore_undo_root_has_entries(&work_dir.join("undo")) {
                    Ok(false) => continue,
                    Ok(true) => {}
                    Err(error) => {
                        validate_restore_journal_rows(restore_id, &rows)?;
                        return Err(ModuleError::Message(format!(
                            "inspect restore run {} undo root for recovery: {error}",
                            hex16(&restore_id)
                        )));
                    }
                }
            }

            // If a run requiring action contains an entry ID that cannot be
            // converted safely into a filesystem key, recovery might select the
            // wrong live or undo path. Halt startup and leave every tree intact.
            validate_restore_journal_rows(restore_id, &rows)?;

            let mut details = rows.iter().map(|row| {
                row.detail_blob
                    .as_deref()
                    .ok_or_else(|| {
                        ModuleError::Message(format!(
                            "restore run {} lacks recovery metadata",
                            hex16(&restore_id)
                        ))
                    })
                    .and_then(|blob| {
                        serde_json::from_slice::<RestoreJournalDetail>(blob).map_err(|error| {
                            ModuleError::Message(format!(
                                "decode restore run {} recovery metadata: {error}",
                                hex16(&restore_id)
                            ))
                        })
                    })
            });
            let detail = details.next().transpose()?.ok_or_else(|| {
                ModuleError::Message(format!(
                    "restore run {} has no journal rows",
                    hex16(&restore_id)
                ))
            })?;
            for other in details {
                if other? != detail {
                    return Err(ModuleError::Message(format!(
                        "restore run {} has inconsistent recovery metadata",
                        hex16(&restore_id)
                    )));
                }
            }

            let targets = rows
                .iter()
                .map(|row| {
                    (
                        row.entry_id.clone(),
                        detail.target_root.join(
                            engram_core::restore::restore_entry_key(&row.entry_id)
                                .expect("journal entry IDs were validated"),
                        ),
                    )
                })
                .collect();
            let backup_dir = data_dir.join("restore-backups").join(hex16(&restore_id));
            let run = engram_core::restore::RestoreRun {
                targets,
                work_dir,
                source: &source,
                retain_backup_dir: detail.keep_backup.then_some(backup_dir),
            };
            let mut journal = StoreJournal {
                store,
                restore_id,
                detail,
            };
            let rolled_back = run.recover(&mut journal).map_err(|error| {
                ModuleError::Message(format!(
                    "recover restore run {}: {error:?}",
                    hex16(&restore_id)
                ))
            })?;
            recovered.push(RecoveredRestoreRun {
                restore_id,
                rolled_back,
            });
        }
        Ok(recovered)
    }

    /// At boot, remove generation-shaped staging directories that no ledger
    /// row can reach. Generation rows are committed only after the complete
    /// journal, so a missing row proves capture never crossed its commit point.
    /// Non-generation namespaces such as `restore-unit` are left untouched.
    fn reclaim_unindexed_staging(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        let (Ok(published), Ok(unpublished)) = (
            store.list_published_generations(),
            store.list_unpublished_generations(),
        ) else {
            // A partial view of the ledger cannot authorize deletion.
            return Vec::new();
        };
        let indexed: std::collections::BTreeSet<[u8; 16]> = published
            .into_iter()
            .chain(unpublished)
            .map(|generation| generation.pub_id)
            .collect();
        let staging_root = kf.data_dir().join("staging");
        let Ok(entries) = std::fs::read_dir(&staging_root) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let path = entry.path();
            let Some(pub_id) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(hex_to_16)
            else {
                continue;
            };
            if indexed.contains(&pub_id) {
                continue;
            }
            if std::fs::remove_dir_all(&path).is_ok() {
                removed.push(path);
            }
        }
        removed
    }

    /// Sweep every STALE staged-unpublished generation: DELETE the
    /// generations row + its store-level dependents (staging_journal,
    /// restore_unit_runs) and remove the on-disk staging dir. Logs one line
    /// per swept generation (eprintln, matching the boot plaintext sweep
    /// style). Called after successful publication and on every scheduler tick.
    fn sweep_stale_generations(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
    ) {
        let Some(ks) = self.enrollment() else {
            return;
        };
        let newest_published = match store.newest_published_generation() {
            Ok(generation) => generation,
            Err(error) => {
                eprintln!(
                    "engram: skipped stale staged-generation sweep: published head is unknown \
                     ({error})"
                );
                return;
            }
        };
        let unpublished = match store.list_unpublished_generations() {
            Ok(rows) => rows,
            Err(_) => return,
        };
        for generation in &unpublished {
            // Read the sealed staging journal the same way publish_generation
            // does: resume under the generation's capture-time BMK + epoch.
            let staging_dir = kf
                .data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id));
            let journal = match ks.bmk_for_epoch(generation.key_epoch) {
                None => None,
                Some(bmk) => {
                    let staging = engram_core::staging::Staging {
                        bmk: &bmk,
                        account_id: ks.account_id,
                        keyset_id: ks.keyset_id,
                        key_epoch: generation.key_epoch,
                        dir: staging_dir.clone(),
                    };
                    match staging.resume() {
                        Ok(journal) => Some(journal),
                        Err(engram_core::staging::StageError::Incomplete)
                        | Err(engram_core::staging::StageError::Envelope(_)) => None,
                        Err(error) => {
                            // A scheduler or post-publish sweep must keep making
                            // progress, but an unknown journal state cannot justify deletion.
                            eprintln!(
                                "engram: skipped stale staged generation {} (pub_id {}): \
                                 staging journal state is unknown ({error:?})",
                                generation.device_seq,
                                hex16(&generation.pub_id)
                            );
                            continue;
                        }
                    }
                }
            };
            if !Self::generation_is_stale(journal.as_ref(), newest_published.as_ref()) {
                continue;
            }
            // Stale: retire the row, its store dependents, and the staging dir.
            if store.delete_generation(generation.device_seq).is_ok() {
                let _ = std::fs::remove_dir_all(&staging_dir);
                eprintln!(
                    "engram: swept stale staged generation {} (pub_id {})",
                    generation.device_seq,
                    hex16(&generation.pub_id)
                );
            }
        }
    }

    /// Rebuild the dedup map from EXACTLY the just-published generation's
    /// manifest entries (Bug 2a). Manifests are full snapshots, so the newest
    /// published generation's entries are the complete cloud-live reusable
    /// set. This REPLACES (not merges) the previous map. The returned outcome
    /// preserves whether the manifest resolved even when the authoritative map
    /// has zero rows. Saving remains best-effort: a failed save costs future
    /// duplicate uploads, never this publication (the map is a cache, §5.3).
    fn rebuild_dedup_map_from_published(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
        target: Option<&cloud::CloudTarget>,
    ) -> DedupRebuildOutcome {
        let Some(bmk) = ks.bmk_for_epoch(generation.key_epoch) else {
            return DedupRebuildOutcome::Unreadable;
        };
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        // Resolve the published manifest to its decoded entries. CLOUD (R2) is
        // the canonical source whenever a target is available; the local
        // staging copy is a fallback used only when cloud is unreachable OR
        // returns something that does not decode (a transient R2 error or a
        // mock that answers 200 with a non-manifest body). Validating the
        // cloud body by actually decoding it — before trusting it — is what
        // keeps cloud-as-truth sound: a garbage/error body falls through to
        // staging instead of poisoning the map or leaving it empty. The
        // published head's staging is always retained (warm cache), so the
        // fallback is complete, not partial.
        let decode = |wire: &Vec<u8>| -> Option<Vec<engram_core::commit::Entry>> {
            let plaintext = engram_core::envelope::open(&bmk, &manifest_ctx, wire).ok()?;
            engram_core::commit::decode_manifest_plaintext(&plaintext).map(|(_c, e)| e)
        };
        let cloud_entries = target
            .and_then(|t| t.get_object(&generation.manifest_object_id).ok().flatten())
            .and_then(|wire| decode(&wire));
        let entries = match cloud_entries {
            Some(entries) => entries,
            None => {
                let staging_dir = kf
                    .data_dir()
                    .join("staging")
                    .join(hex16(&generation.pub_id));
                let manifest_name: String = generation
                    .manifest_object_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let wire = match std::fs::read(staging_dir.join(&manifest_name)) {
                    Ok(w) => w,
                    // Neither the cloud response nor the local staging copy
                    // yielded a readable manifest, so leave the existing map
                    // unchanged rather than replacing it with incomplete data.
                    Err(_) => return DedupRebuildOutcome::Unreadable,
                };
                match decode(&wire) {
                    Some(entries) => entries,
                    None => return DedupRebuildOutcome::Unreadable,
                }
            }
        };
        // Fresh map from EXACTLY this generation's entries (replaces, not merges).
        // Preserve wire lengths learned for references that were published by
        // an earlier generation; those objects no longer have a local staging
        // file after the predecessor sweep.
        let prior_wire_lengths = store
            .get_dedup_map()
            .ok()
            .flatten()
            .and_then(|(object_id, blob)| {
                let bmk0 = ks.bmk_for_epoch(0)?;
                let context = engram_core::envelope::ObjectContext {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    object_id,
                    object_type: engram_core::envelope::ObjectType::DedupMap,
                    key_epoch: 0,
                    encoding: engram_core::envelope::Encoding::Zstd,
                };
                let body = engram_core::envelope::open(&bmk0, &context, &blob).ok()?;
                let map = serde_json::from_slice::<engram_core::dedup::DedupMap>(&body).ok()?;
                Some(
                    map.rows
                        .values()
                        .filter_map(|row| row.wire_len.map(|length| (row.object_id, length)))
                        .collect::<std::collections::HashMap<_, _>>(),
                )
            })
            .unwrap_or_default();
        let staging_dir = kf
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id));
        let mut dedup = engram_core::dedup::DedupMap::default();
        dedup.warm_from_entries(&entries);
        let staging_root = kf.data_dir().join("staging");
        let mut resolve_slab = |slab: &engram_core::commit::ObjRef| -> Option<Vec<u8>> {
            let name = hex16(&slab.object_id);
            let local_wire = read_staged_object(&staging_dir, &staging_root, &name);
            let cloud_wire = if local_wire.is_some() {
                None
            } else {
                target.and_then(|cloud| cloud.get_object(&slab.object_id).ok().flatten())
            };
            let encoding = engram_core::envelope::Encoding::from_u8(slab.encoding_id)?;
            let slab_bmk = ks.bmk_for_epoch(slab.key_epoch)?;
            let context = engram_core::envelope::ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id: slab.object_id,
                object_type: engram_core::envelope::ObjectType::Slab,
                key_epoch: slab.key_epoch,
                encoding,
            };
            // The AEAD open authenticates whichever wire won: the object key binds
            // account, keyset, object id and type, so a wrong-but-present sibling
            // file cannot be mistaken for the slab being resolved.
            local_wire
                .into_iter()
                .chain(cloud_wire)
                .find_map(|wire| engram_core::envelope::open(&slab_bmk, &context, &wire).ok())
        };
        if let Err(error) = dedup.warm_page_db_slices(&entries, &mut resolve_slab) {
            eprintln!("engram: published PageDb references could not warm the dedup map: {error}");
            return DedupRebuildOutcome::Unreadable;
        }
        dedup.set_wire_lengths(&prior_wire_lengths);
        // The manifest carries raw lengths but not sealed wire lengths. The
        // retained staging directory is the independent source for objects
        // uploaded by this generation; preserving those lengths prevents a
        // later dedup hit from becoming a false zero-byte denominator.
        let mut wire_lengths = std::collections::HashMap::new();
        for entry in &entries {
            for item in &entry.items {
                for data in &item.data {
                    let object_id = match data {
                        engram_core::commit::DataRef::Whole { obj } => obj.object_id,
                        engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
                    };
                    if let Ok(length) = std::fs::metadata(staging_dir.join(hex16(&object_id)))
                        .map(|metadata| metadata.len())
                    {
                        wire_lengths.insert(object_id, length);
                    }
                }
            }
        }
        dedup.set_wire_lengths(&wire_lengths);
        let map_body = serde_json::to_vec(&dedup).ok();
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
        // The map is sealed under epoch-0 (map_ctx.key_epoch = 0) — open and
        // seal must agree, so use epoch-0's BMK on both sides.
        if let (Some(map_bmk), Some(map_body)) = (ks.bmk_for_epoch(0), map_body) {
            if let Ok(map_wire) =
                engram_core::envelope::seal(&map_bmk, &map_ctx, &map_nonce, &map_body)
            {
                let _ = store.put_dedup_map(map_object_id, &map_wire);
            }
        }
        DedupRebuildOutcome::Resolved(dedup)
    }

    /// Resolve the BMK recorded with a generation rather than today's write
    /// key. Historical manifests remain readable after KEY_ROTATE while the
    /// corresponding epoch is still held locally.
    fn restore_generation_key(
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
    ) -> Result<(u32, [u8; 32]), (String, String)> {
        let key_epoch = generation.key_epoch;
        let bmk = ks.bmk_for_epoch(key_epoch).ok_or((
            "keystore_corrupt".into(),
            "generation BMK is unavailable".into(),
        ))?;
        Ok((key_epoch, bmk))
    }

    /// Load one verified generation for `restore.unit`. Every participant is
    /// materialized from the same manifest and the same source instance.
    fn restore_unit_generation(
        &self,
        params: &serde_json::Value,
    ) -> Result<
        (
            engram_store::GenerationRow,
            Vec<engram_core::commit::Entry>,
            StagingSource,
        ),
        (String, String),
    > {
        let Some(ks) = self.enrollment() else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let ks = Arc::new(ks);
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let generation_number = params["generation"]
            .as_u64()
            .ok_or(("invalid_request".into(), "generation required".into()))?;
        let generation = store
            .generation(Some(generation_number))
            .map_err(|error| ("store_failed".into(), error.to_string()))?
            .ok_or((
                "not_found".into(),
                format!("no such generation {generation_number}"),
            ))?;
        let staging_dir = kf
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id));
        let cloud = cloud_target(params);
        let control_chain = fetch_verified_control_chain(cloud.as_ref(), &ks.account_id)?;
        let (key_epoch, bmk) = Self::restore_generation_key(&ks, &generation)?;
        let manifest_wire =
            match std::fs::read(staging_dir.join(hex16(&generation.manifest_object_id))) {
                Ok(wire) => wire,
                Err(_) => cloud
                    .as_ref()
                    .and_then(|target| {
                        target
                            .get_object(&generation.manifest_object_id)
                            .ok()
                            .flatten()
                    })
                    .ok_or((
                        "objects_unavailable".into(),
                        "generation manifest is not staged and cloud retrieval is unavailable"
                            .into(),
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
        let plaintext = engram_core::envelope::open(&bmk, &manifest_ctx, &manifest_wire)
            .map_err(|_| ("object_corrupt".into(), "manifest failed to open".into()))?;
        let expected = engram_core::commit::CommitRef {
            object_id: generation.manifest_object_id,
            commit_hash: generation.commit_hash,
            key_epoch,
            encoding_id: manifest_ctx.encoding as u8,
        };
        let verified = verify_manifest_with_available_chain(
            generation.manifest_object_id,
            &plaintext,
            &expected,
            control_chain.as_deref(),
            &ks,
        )?;
        let source = StagingSource {
            staging_dir: staging_dir.clone(),
            staging_root: kf.data_dir().join("staging"),
            cloud,
            restore_pin: None,
            keystore: Arc::clone(&ks),
            missing_cloud_objects: Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
        };
        Ok((generation, verified.entries, source))
    }

    /// `restore.unit` — restore every configured owner from one generation,
    /// then report each owner's independent import outcome.
    fn restore_unit(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Restore)?;
        let cfg = config::default_path()
            .map(|path| config::load(&path))
            .transpose()
            .map_err(|error| ("config_invalid".into(), format!("{error:?}")))?
            .flatten()
            .unwrap_or_default();
        let kind = params["kind"]
            .as_str()
            .ok_or(("invalid_request".into(), "kind required".into()))?;
        let id = params["id"]
            .as_str()
            .ok_or(("invalid_request".into(), "id required".into()))?;
        restore_unit::sanitize_unit_id(id).map_err(|error| ("id_invalid".into(), error))?;
        if !cfg.restore_kinds.contains_key(kind) {
            return Err((
                "unknown_kind".into(),
                format!("restore kind '{kind}' is not configured"),
            ));
        }
        let (generation, entries, source) = self.restore_unit_generation(params)?;
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        restore_unit::execute(
            params,
            &cfg,
            &entries,
            &source,
            &kf.data_dir().join("staging"),
            self.store
                .as_ref()
                .ok_or(("no_storage".into(), "no managed storage".into()))?,
            &self.connection_file_path,
        )
        .map(|mut result| {
            result["generation"] = json!(generation.device_seq);
            result
        })
    }

    /// `restore.run` — the §9 canonical recipe over a local generation:
    /// decode + verify the sealed manifest from staging → prepare
    /// (digest-verified temp tree) → install with undo → offline
    /// validate → commit; every state durable in the store journal.
    /// Params: { "generation": u64 (optional, default latest),
    /// "targetRoot": "...", "paths": ["..."] (optional exact entry filter),
    /// "entry": "..." (legacy optional filter) }.
    fn restore_run(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Restore)?;
        let Some(ks) = self.enrollment() else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let ks = Arc::new(ks);
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let target_root = params["targetRoot"].as_str().ok_or((
            "invalid_request".to_string(),
            "targetRoot required".to_string(),
        ))?;
        let requested_paths = parse_restore_paths(params)?;
        let seq = params["generation"].as_u64();
        let cloud = cloud_target(params);
        let (control_chain, cloud_heads, cloud_state) = if let Some(target) = cloud.as_ref() {
            let chain = fetch_verified_control_chain(Some(target), &ks.account_id)?
                .expect("a cloud target always yields a chain result");
            let state = target
                .get_state(&ks.account_id)
                .map_err(|error| ("cloud_unreachable".to_string(), format!("{error:?}")))?;
            let heads = state["heads"].as_object().cloned().unwrap_or_default();
            let cloud_heads = heads
                .values()
                .cloned()
                .map(serde_json::from_value)
                .collect::<Result<Vec<cloud::GcSnapshotHead>, _>>()
                .map_err(|error| {
                    (
                        "cloud_unreachable".to_string(),
                        format!("bad head cell: {error}"),
                    )
                })?;
            (Some(chain), cloud_heads, Some(state))
        } else {
            (None, Vec::new(), None)
        };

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
                g.pub_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            ),
            None => {
                let Some(_c) = cloud.as_ref() else {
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
                let state = cloud_state.as_ref().ok_or((
                    "cloud_unreachable".to_string(),
                    "cloud head state is unavailable".to_string(),
                ))?;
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
        let durability_label =
            restore_durability_label((manifest_object_id, expected_commit_hash), &cloud_heads);
        let staging_dir = kf.data_dir().join("staging").join(&pub_hex);
        if !staging_dir.exists() && cloud.is_none() {
            return Err((
                "objects_unavailable".to_string(),
                "generation's staged objects are gone locally; pass workerUrl/accountJwt to restore from the cloud".to_string(),
            ));
        }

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
        let manifest_name: String = manifest_object_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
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
        let manifest_header =
            engram_core::envelope::parse_header(&manifest_wire).map_err(|_| {
                (
                    "object_corrupt".to_string(),
                    "manifest envelope header is invalid".to_string(),
                )
            })?;
        if manifest_header.object_type != engram_core::envelope::ObjectType::Manifest
            || manifest_header.encoding != engram_core::envelope::Encoding::Zstd
        {
            return Err((
                "object_corrupt".to_string(),
                "manifest envelope has the wrong object type or encoding".to_string(),
            ));
        }
        let key_epoch = local
            .as_ref()
            .map(|generation| generation.key_epoch)
            .unwrap_or(manifest_header.key_epoch);
        if manifest_header.key_epoch != key_epoch {
            return Err((
                "object_corrupt".to_string(),
                "manifest epoch does not match its generation record".to_string(),
            ));
        }
        let bmk0 = ks.bmk_for_epoch(key_epoch).ok_or((
            "keystore_corrupt".to_string(),
            "generation BMK is unavailable".to_string(),
        ))?;
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let manifest_plaintext = engram_core::envelope::open(&bmk0, &manifest_ctx, &manifest_wire)
            .map_err(|_| {
                (
                    "object_corrupt".to_string(),
                    "manifest failed to open".to_string(),
                )
            })?;
        // Restore and GC share the same authenticated, exhaustive resolver:
        // the pin must cover every reference the format can carry, not only
        // today's file-data fields.
        let expected = engram_core::commit::CommitRef {
            object_id: manifest_object_id,
            commit_hash: expected_commit_hash,
            key_epoch,
            encoding_id: manifest_ctx.encoding as u8,
        };
        let verified = verify_manifest_with_available_chain(
            manifest_object_id,
            &manifest_plaintext,
            &expected,
            control_chain.as_deref(),
            &ks,
        )?;
        let verified_entries = verified.entries;
        let verified_references = verified.references;
        let entry_filter = params["entry"].as_str();
        let entries =
            select_restore_entries(verified_entries, requested_paths.as_deref(), entry_filter)?;
        engram_core::restore::validate_restore_entry_ids(
            entries.iter().map(|entry| entry.entry_id.as_str()),
        )
        .map_err(|error| {
            (
                "restore_failed".to_string(),
                format!("restore entry IDs cannot derive unique filesystem keys: {error:?}"),
            )
        })?;
        if let Some(pin) = restore_pin.as_mut() {
            let closure = restore_pin_closure(
                manifest_object_id,
                &verified_references,
                &entries,
                requested_paths.is_some() || entry_filter.is_some(),
            );
            pin.extend_to_closure(&closure)
                .map_err(|error| ("restore_pin_failed".to_string(), format!("{error:?}")))?;
        }

        let mut restore_id = [0u8; 16];
        getrandom::getrandom(&mut restore_id).expect("OS CSPRNG");
        let source = StagingSource {
            staging_dir,
            staging_root: kf.data_dir().join("staging"),
            cloud: cloud.clone(),
            restore_pin,
            keystore: Arc::clone(&ks),
            missing_cloud_objects: Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
        };
        let mut targets = std::collections::BTreeMap::new();
        for entry in &entries {
            let key =
                engram_core::restore::restore_entry_key(&entry.entry_id).map_err(|error| {
                    (
                        "restore_failed".to_string(),
                        format!("restore entry ID is unsafe: {error:?}"),
                    )
                })?;
            targets.insert(
                entry.entry_id.clone(),
                std::path::Path::new(target_root).join(key),
            );
        }
        // SAFETY GUARDS (all default-on):
        // - dryRun: prepare + per-file plan, ZERO writes to any target.
        // - overwrite: false → any Replace or Delete in the plan refuses
        //   the run with a consequence-specific conflict list (explicit
        //   overwrite:true unlocks).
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
        let mut work_cleanup = ProvisionalDirectory::new(run.work_dir.clone());
        let mut journal = StoreJournal {
            store,
            restore_id,
            detail: RestoreJournalDetail {
                paths: requested_paths.clone(),
                target_root: target_root.into(),
                keep_backup,
            },
        };

        let report = match run.prepare(&entries, &mut journal) {
            Ok(report) => report,
            Err(error) => {
                let missing_count = source
                    .missing_cloud_objects
                    .lock()
                    .map(|objects| objects.len())
                    .unwrap_or(0);
                if let Some(label) = durability_label.filter(|_| missing_count > 0) {
                    return Err((
                        "historical_chunks_collected".to_string(),
                        format!(
                            "{missing_count} chunk object(s) were collected by GC; {}",
                            serde_json::json!({
                                "historicalRestore": label.historical_restore,
                                "durability": label.durability,
                            })
                        ),
                    ));
                }
                return Err(("restore_failed".to_string(), format!("prepare: {error:?}")));
            }
        };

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
                        engram_core::restore::PlannedAction::Delete => "delete",
                        engram_core::restore::PlannedAction::Unchanged => "unchanged",
                    },
                    "bytes": c.bytes,
                })
            })
            .collect();

        let generation_label = local.as_ref().map(|g| g.device_seq).unwrap_or(0);
        if dry_run {
            return Ok(label_restore_result(
                echo_restore_paths(
                    json!({
                        "generation": generation_label,
                        "dryRun": true,
                        "plan": plan_json,
                        "report": report,
                        "detail": "dry run: nothing was written outside engram's work dir",
                    }),
                    requested_paths.as_deref(),
                ),
                durability_label,
            ));
        }

        let replacements: Vec<&engram_core::restore::PlannedChange> = plan
            .iter()
            .filter(|c| c.action == engram_core::restore::PlannedAction::Replace)
            .collect();
        let deletions: Vec<&engram_core::restore::PlannedChange> = plan
            .iter()
            .filter(|c| c.action == engram_core::restore::PlannedAction::Delete)
            .collect();
        if !overwrite && (!replacements.is_empty() || !deletions.is_empty()) {
            let mut consequences = Vec::new();
            if !replacements.is_empty() {
                consequences.push(format!(
                    "{} existing file(s) will be replaced: {}",
                    replacements.len(),
                    replacements
                        .iter()
                        .map(|c| format!("{}:{}", c.entry_id, c.path))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !deletions.is_empty() {
                consequences.push(format!(
                    "{} live-only file(s) will be deleted: {}",
                    deletions.len(),
                    deletions
                        .iter()
                        .map(|c| format!("{}:{}", c.entry_id, c.path))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            return Err((
                "would_overwrite".to_string(),
                format!(
                    "restore would modify live data (pass overwrite:true after reviewing a dryRun): {}",
                    consequences.join("; ")
                ),
            ));
        }

        let mut installed = Vec::new();
        // Installing is the durable handoff: from its first journal transition,
        // the work directory may hold the only pre-restore copy while recovery
        // repairs an interrupted swap. Disarm immediately before that transition
        // so every earlier return still removes prepared plaintext.
        work_cleanup.disarm();
        for entry in &entries {
            run.install_entry(&entry.entry_id, &mut journal, &|_| Ok(()))
                .map_err(|e| {
                    (
                        "restore_failed".to_string(),
                        format!("install {}: {e:?}", entry.entry_id),
                    )
                })?;
            installed.push(entry.entry_id.clone());
        }

        Ok(label_restore_result(
            echo_restore_paths(
                json!({
                    "generation": generation_label,
                    "restored": installed,
                    "plan": plan_json,
                    "report": report,
                    "preRestoreBackup": keep_backup.then(|| backup_dir.to_string_lossy().into_owned()),
                    "detail": "restored; §9 journal in the module store",
                }),
                requested_paths.as_deref(),
            ),
            durability_label,
        ))
    }

    fn gc_unquarantine(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Rescue)?;
        let Some(keystore) = self.enrollment() else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let target = cloud_worker_target(params, &keystore).ok_or((
            "cloud_credential_failed".to_string(),
            "worker token minting failed".to_string(),
        ))?;
        if params["objectIds"].is_null() {
            let kf = self
                .keystore
                .as_ref()
                .ok_or(("no_storage".into(), "no keystore home".into()))?;
            let rescued = self.gc_rescue_account_wide(&target, &keystore, kf, None)?;
            return Ok(json!({"rescued": rescued, "scope": "account"}));
        }
        let ids = params["objectIds"].as_array().ok_or((
            "invalid_request".to_string(),
            "objectIds must be an array".to_string(),
        ))?;
        let object_ids = ids
            .iter()
            .map(|value| {
                value.as_str().and_then(hex_to_16).ok_or((
                    "invalid_request".to_string(),
                    "object id must be 32 hex chars".to_string(),
                ))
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

    fn gc_run(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        let mut guard = RunGuard::acquire(self, RunKind::GarbageCollection)?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let target = cloud_target(params).ok_or((
            "cloud_unconfigured".to_string(),
            "workerUrl is required".to_string(),
        ))?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let mut ks = sync_and_mint(self, &target, kf)?;
        let dry_run = params["dryRun"].as_bool().unwrap_or(false);
        let phase = match params["phase"].as_str().unwrap_or("auto") {
            "auto" => "auto",
            "q" => "q",
            "d" => "d",
            _ => {
                return Err((
                    "invalid_request".into(),
                    "phase must be auto, q, or d".into(),
                ))
            }
        };
        let preflight = if phase == "d" || phase == "auto" || dry_run {
            match gc_preview_pages(store, &target, ks.account_id)
                .map_err(|error| ("gc_preview_failed".into(), error))?
            {
                GcPreviewWalkOutcome::Complete(rows, page) => {
                    store.clear_gc_preview_walk().map_err(|error| {
                        (
                            "gc_preview_failed".into(),
                            format!("completed walk cleanup: {error}"),
                        )
                    })?;
                    Some((rows, page))
                }
                GcPreviewWalkOutcome::Sliced {
                    pages_fetched,
                    cursor,
                    elapsed_ms,
                    slice_pages,
                    slice_elapsed_ms,
                } => {
                    return Ok(json!({
                        "phase": phase,
                        "preview": "in_progress",
                        // Totals are cumulative across every resumed slice; the
                        // slice figures are this slice alone. Only the slice
                        // elapsed is comparable to sliceBudgetMs, so both scopes
                        // are named rather than leaving a reader to divide a
                        // total by a per-slice limit.
                        "pagesFetched": pages_fetched,
                        "cursor": hex16(&cursor),
                        "elapsedMs": elapsed_ms,
                        "slicePages": slice_pages,
                        "sliceElapsedMs": slice_elapsed_ms,
                        "sliceBudgetMs": GC_PREVIEW_SLICE_BUDGET.as_millis() as u64,
                        "pageCap": GC_PREVIEW_PAGE_CAP,
                    }));
                }
            }
        } else {
            None
        };
        let d_eligible = preflight.as_ref().is_some_and(|(rows, page)| {
            rows.iter().any(|row| {
                row.state == "quarantined"
                    && row
                        .delete_not_before_ms
                        .is_some_and(|at| page.server_now_ms >= at)
            })
        });
        if phase == "d" && !d_eligible {
            let drained = (!dry_run)
                .then(|| target.gc_delete_drain(ks.account_id).ok())
                .flatten();
            return Ok(json!({"phase":"d", "planned": 0, "eligible": false, "drain": drained}));
        }
        if dry_run {
            // Preview is deliberately the only source for dryRun. The shared
            // preflight has already refreshed the credentials required to read
            // it, but dryRun never acquires a lease or creates a local WAL row.
            let (rows, page) = preflight
                .as_ref()
                .expect("dry-run always performs a preview preflight");
            let live_set = resolve_live_set(&target, &ks, page)
                .map_err(|error| ("gc_resolver_failed".into(), error))?;
            let candidates = rows
                .iter()
                .filter(|row| {
                    row.state == "live"
                        && !row.gc_protected
                        && engram_core::envelope::ObjectType::is_gc_collectible_u8(row.object_type)
                        && hex_to_16(&row.object_id).is_some_and(|id| !live_set.contains(&id))
                })
                .count();
            return Ok(json!({
                "dryRun": true,
                "phase": phase,
                "serverNowMs": page.server_now_ms,
                "sweepEpoch": page.sweep_epoch,
                "inventoryCutoff": page.inventory_cutoff,
                "snapshotDigest": page.snapshot_digest,
                "rows": rows.len(),
                "candidates": candidates,
            }));
        }
        let alert = target
            .gc_status()
            .map_err(|error| ("gc_status_failed".into(), format!("{error:?}")))?;
        if !alert.quarantines.is_empty() {
            guard.set_kind(RunKind::Rescue);
            let rescued = self.gc_rescue_account_wide(&target, &ks, kf, preflight.as_ref())?;
            guard.set_kind(RunKind::GarbageCollection);
            if rescued != 0 {
                let _ = sync_chain(&target, &ks, kf)?;
                ks = self.enrollment().ok_or((
                    "keystore_failed".into(),
                    "keystore disappeared after rescue".into(),
                ))?;
            }
        }
        guard.set_kind(RunKind::WalRecovery);
        self.gc_recover_wal(&target, &ks)?;
        guard.set_kind(RunKind::GarbageCollection);
        let run_phase = match phase {
            "q" => 1,
            "d" => 2,
            _ if d_eligible => 2,
            _ => 1,
        };
        let mut total_planned = 0u64;
        let mut last = serde_json::json!({"phase": if run_phase == 1 { "q" } else { "d" }});
        loop {
            last = self.gc_run_phase(&target, &ks, kf, run_phase)?;
            let planned = last["planned"].as_u64().unwrap_or(0);
            total_planned = total_planned.saturating_add(planned);
            if planned < engram_core::cloud::gateway::MAX_GC_CANDIDATES as u64 {
                break;
            }
            let _ = sync_chain(&target, &ks, kf)?;
            ks = self.enrollment().ok_or((
                "keystore_failed".into(),
                "keystore disappeared between GC cycles".into(),
            ))?;
        }
        if let Some(object) = last.as_object_mut() {
            object.insert("plannedTotal".into(), json!(total_planned));
        }
        Ok(last)
    }

    fn gc_rescue_account_wide(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        inventory: Option<&(Vec<cloud::GcSnapshotRow>, cloud::GcSnapshotPage)>,
    ) -> Result<usize, (String, String)> {
        let owned_inventory;
        let (rows, page) = if let Some(inventory) = inventory {
            (&inventory.0, &inventory.1)
        } else {
            let store = self
                .store
                .as_ref()
                .ok_or(("no_storage".into(), "no managed storage".into()))?;
            owned_inventory = match gc_preview_pages(store, target, ks.account_id)
                .map_err(|error| ("gc_rescue_failed".into(), error))?
            {
                GcPreviewWalkOutcome::Complete(rows, page) => {
                    store.clear_gc_preview_walk().map_err(|error| {
                        (
                            "gc_rescue_failed".into(),
                            format!("completed walk cleanup: {error}"),
                        )
                    })?;
                    (rows, page)
                }
                GcPreviewWalkOutcome::Sliced {
                    pages_fetched,
                    cursor,
                    elapsed_ms,
                    ..
                } => {
                    return Err((
                        "gc_rescue_deferred".into(),
                        format!(
                            "account rescue inventory slice exhausted after {pages_fetched} pages \
                             at cursor {} ({elapsed_ms} ms); retry resumes this walk",
                            hex16(&cursor)
                        ),
                    ))
                }
            };
            (&owned_inventory.0, &owned_inventory.1)
        };
        let live = resolve_live_set(target, ks, page);
        let ids = match live {
            Ok(live) => rows
                .iter()
                .filter(|row| row.state == "quarantined")
                .filter_map(|row| {
                    let id = hex_to_16(&row.object_id)?;
                    live.contains(&id).then_some(id)
                })
                .collect::<Vec<_>>(),
            Err(_) => rows
                .iter()
                .filter(|row| row.state == "quarantined")
                .filter_map(|row| hex_to_16(&row.object_id))
                .collect::<Vec<_>>(),
        };
        let mut rescued = 0;
        for batch in ids.chunks(engram_core::cloud::gateway::MAX_GC_CANDIDATES) {
            signed_op_fresh(self, target, kf, |target, current| {
                target.gc_unquarantine_head(
                    current.account_id,
                    current.device_seed,
                    current.control_head,
                    batch,
                )
            })
            .map_err(|(code, message)| ("gc_rescue_failed".into(), format!("{code}: {message}")))?;
            rescued += batch.len();
        }
        Ok(rescued)
    }

    fn gc_recover_wal(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
    ) -> Result<(), (String, String)> {
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        for row in store
            .gc_plan_wal_rows()
            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?
        {
            match row.state {
                engram_store::GcPlanWalState::Prepared => {
                    target
                        .gc_plan_preimage(ks.account_id, row.plan_digest, &row.plan_body)
                        .map_err(|error| {
                            ("gc_preimage_failed".into(), format!("recovery: {error:?}"))
                        })?;
                    store
                        .advance_gc_plan_wal(
                            row.plan_digest,
                            engram_store::GcPlanWalState::PreimageStored,
                        )
                        .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                }
                engram_store::GcPlanWalState::PreimageStored => {
                    let plan = engram_core::cloud::gateway::GcPlan::from_body(&row.plan_body)
                        .map_err(|error| {
                            ("gc_wal_failed".into(), format!("bad plan: {error:?}"))
                        })?;
                    let chain = target
                        .get_chain(&ks.account_id, 0)
                        .map_err(|error| ("chain_unreachable".into(), format!("{error:?}")))?;
                    if chain
                        .get(plan.chain_seq as usize)
                        .is_some_and(|wire| wire == &row.control_record)
                    {
                        store
                            .advance_gc_plan_wal(
                                row.plan_digest,
                                engram_store::GcPlanWalState::RecordCommitted,
                            )
                            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                    } else if chain.len() as u64 == plan.chain_seq {
                        let current_head = chain
                            .last()
                            .and_then(|wire| engram_core::control::record_from_bytes(wire))
                            .map(|record| engram_core::control::record_hash(&record))
                            .unwrap_or([0; 32]);
                        if current_head != plan.chain_parent {
                            store
                                .advance_gc_plan_wal(
                                    row.plan_digest,
                                    engram_store::GcPlanWalState::Abandoned,
                                )
                                .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                        } else {
                            let appended = target
                                .gc_append_control_record(
                                    ks.account_id,
                                    ks.device_seed,
                                    current_head,
                                    row.control_record.clone(),
                                )
                                .map_err(|error| {
                                    ("gc_record_failed".into(), format!("recovery: {error:?}"))
                                });
                            // Reconcile whether or not the append reported
                            // success: a response lost in transit still leaves
                            // the record durable server-side, and returning on
                            // a stale head costs the ability to mint at all.
                            let synced = sync_chain(target, ks, kf);
                            appended?;
                            synced.map_err(|(code, detail)| {
                                (
                                    "gc_record_failed".into(),
                                    format!(
                                        "recovery appended the plan record but \
                                         control-chain sync failed ({code}: {detail})"
                                    ),
                                )
                            })?;
                            store
                                .advance_gc_plan_wal(
                                    row.plan_digest,
                                    engram_store::GcPlanWalState::RecordCommitted,
                                )
                                .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                        }
                    } else {
                        store
                            .advance_gc_plan_wal(
                                row.plan_digest,
                                engram_store::GcPlanWalState::Abandoned,
                            )
                            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                    }
                }
                engram_store::GcPlanWalState::RecordCommitted => {
                    let status = target
                        .gc_plan_status(ks.account_id, row.plan_digest)
                        .map_err(|error| ("gc_status_failed".into(), format!("{error:?}")))?;
                    if status["status"] == "applied" {
                        store
                            .advance_gc_plan_wal(
                                row.plan_digest,
                                engram_store::GcPlanWalState::Applied,
                            )
                            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                        continue;
                    }
                    let plan = engram_core::cloud::gateway::GcPlan::from_body(&row.plan_body)
                        .map_err(|error| {
                            ("gc_wal_failed".into(), format!("bad plan: {error:?}"))
                        })?;
                    let chain = target
                        .get_chain(&ks.account_id, 0)
                        .map_err(|error| ("chain_unreachable".into(), format!("{error:?}")))?;
                    let current_head = chain
                        .last()
                        .and_then(|wire| engram_core::control::record_from_bytes(wire))
                        .map(|record| engram_core::control::record_hash(&record))
                        .unwrap_or([0; 32]);
                    match target.gc_plan_submit(ks.account_id, ks.device_seed, current_head, &plan)
                    {
                        Ok(_) => {
                            store
                                .advance_gc_plan_wal(
                                    row.plan_digest,
                                    engram_store::GcPlanWalState::Applied,
                                )
                                .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                        }
                        // Only a DEFINITIVE gateway rejection orphans the
                        // plan: 400 (malformed wire) and 409 (typed
                        // precondition: lease dead, epoch moved, snapshot
                        // mismatch — the plan can never apply). Auth
                        // failures, routing errors, 429s, 5xx, and
                        // transport errors are all transient: the row
                        // stays RECORD_COMMITTED and the run ABORTS so no
                        // new plan is built beside a non-terminal one.
                        Err(cloud::CloudError::Rejected(status, _))
                            if status == 400 || status == 409 =>
                        {
                            store
                                .advance_gc_plan_wal(
                                    row.plan_digest,
                                    engram_store::GcPlanWalState::Orphaned,
                                )
                                .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
                        }
                        Err(error) => {
                            return Err((
                                "gc_wal_blocked".into(),
                                format!(
                                    "plan {} submit is transiently failing; retry later: {error:?}",
                                    row.plan_digest.map(|byte| format!("{byte:02x}")).join("")
                                ),
                            ));
                        }
                    }
                }
                engram_store::GcPlanWalState::Applied
                | engram_store::GcPlanWalState::Orphaned
                | engram_store::GcPlanWalState::Abandoned => {}
            }
        }
        Ok(())
    }

    fn gc_run_phase(
        &self,
        target: &cloud::CloudTarget,
        _ks: &keystore::Keystore,
        kf: &keystore::KeystoreFile,
        phase: u8,
    ) -> Result<serde_json::Value, (String, String)> {
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let mut lease_id = [0u8; 16];
        getrandom::getrandom(&mut lease_id).expect("OS CSPRNG");
        let (sweep_epoch, cutoff) = signed_op_fresh(self, target, kf, |target, current| {
            target.gc_lease_acquire(
                current.account_id,
                current.device_seed,
                current.control_head,
                lease_id,
            )
        })
        .map_err(|(code, message)| ("gc_lease_failed".into(), format!("{code}: {message}")))?;
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared after lease acquisition".into(),
        ))?;
        let mut lease_guard = GcLeaseGuard {
            target,
            account_id: ks.account_id,
            device_seed: ks.device_seed,
            control_head: ks.control_head,
            lease_id,
            armed: true,
        };
        let snapshot = match gc_snapshot_pages(target, ks.account_id, lease_id) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                return Err(("gc_snapshot_failed".into(), error));
            }
        };
        let live_set = match resolve_live_set(target, &ks, &snapshot.1) {
            Ok(set) => set,
            Err(error) => {
                return Err(("gc_resolver_failed".into(), error));
            }
        };
        let d_cycle = if phase == 2 {
            snapshot.0.iter().find_map(|row| {
                if row.state == "quarantined"
                    && !row.gc_protected
                    && row
                        .delete_not_before_ms
                        .is_some_and(|at| snapshot.1.server_now_ms >= at)
                {
                    Some((
                        row.q_plan_digest.as_deref().and_then(hex_to_32)?,
                        row.quarantined_at_ms?,
                    ))
                } else {
                    None
                }
            })
        } else {
            None
        };
        let candidates = snapshot
            .0
            .iter()
            .filter_map(|row| {
                let id = hex_to_16(&row.object_id)?;
                if phase == 1 {
                    (row.state == "live"
                        && engram_core::envelope::ObjectType::is_gc_collectible_u8(row.object_type)
                        && !row.gc_protected
                        && !live_set.contains(&id)
                        && row.upload_seq <= cutoff)
                        .then_some(engram_core::cloud::gateway::GcCandidate {
                            object_id: id,
                            object_type: row.object_type,
                            upload_seq: row.upload_seq,
                            quarantined_at_ms: None,
                            q_plan_digest: None,
                        })
                } else {
                    let eligible = row.state == "quarantined"
                        && !row.gc_protected
                        && !live_set.contains(&id)
                        && row
                            .delete_not_before_ms
                            .is_some_and(|at| snapshot.1.server_now_ms >= at)
                        && d_cycle.as_ref().is_some_and(|(digest, at)| {
                            row.q_plan_digest.as_deref().and_then(hex_to_32) == Some(*digest)
                                && row.quarantined_at_ms == Some(*at)
                        });
                    eligible.then_some(engram_core::cloud::gateway::GcCandidate {
                        object_id: id,
                        object_type: row.object_type,
                        upload_seq: row.upload_seq,
                        quarantined_at_ms: row.quarantined_at_ms,
                        q_plan_digest: row.q_plan_digest.as_deref().and_then(hex_to_32),
                    })
                }
            })
            .take(engram_core::cloud::gateway::MAX_GC_CANDIDATES)
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            if phase == 2 {
                let _ = target.gc_delete_drain(ks.account_id);
            }
            lease_guard.disarm();
            let _ =
                target.gc_lease_release(ks.account_id, ks.device_seed, ks.control_head, lease_id);
            return Ok(json!({"phase": if phase == 1 { "q" } else { "d" }, "planned": 0}));
        }
        signed_op_fresh(self, target, kf, |target, current| {
            target.gc_lease_renew(
                current.account_id,
                current.device_seed,
                current.control_head,
                lease_id,
            )
        })
        .map_err(|(code, message)| ("gc_lease_failed".into(), format!("{code}: {message}")))?;
        let ks = self.enrollment().ok_or((
            "keystore_failed".into(),
            "keystore disappeared after lease renewal".into(),
        ))?;
        lease_guard.control_head = ks.control_head;
        lease_guard.device_seed = ks.device_seed;
        let chain = target
            .get_chain(&ks.account_id, 0)
            .map_err(|error| ("chain_unreachable".into(), format!("{error:?}")))?;
        let records = chain
            .iter()
            .map(|wire| engram_core::control::record_from_bytes(wire))
            .collect::<Option<Vec<_>>>()
            .ok_or(("chain_invalid".into(), "undecodable control record".into()))?;
        let chain_seq = records.len() as u64;
        let chain_parent = records
            .last()
            .map(engram_core::control::record_hash)
            .unwrap_or([0; 32]);
        let mut expected_heads = std::collections::BTreeMap::new();
        for (device, head) in &snapshot.1.heads {
            let device = hex_to_16(device).ok_or((
                "gc_snapshot_invalid".into(),
                "invalid snapshot head device id".into(),
            ))?;
            expected_heads.insert(
                device,
                (
                    hex_to_16(&head.object_id).ok_or((
                        "gc_snapshot_invalid".into(),
                        "invalid head object id".into(),
                    ))?,
                    hex_to_32(&head.commit_hash)
                        .ok_or(("gc_snapshot_invalid".into(), "invalid head hash".into()))?,
                    head.key_epoch,
                    head.encoding_id,
                ),
            );
        }
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut plan = engram_core::cloud::gateway::GcPlan {
            snapshot_digest: hex_to_32(&snapshot.1.snapshot_digest).ok_or((
                "gc_snapshot_invalid".into(),
                "invalid snapshot digest".into(),
            ))?,
            phase,
            lease_id,
            sweep_epoch,
            inventory_cutoff: cutoff,
            chain_seq,
            chain_parent,
            gc_protection_generation: snapshot.1.gc_protection_generation,
            session_protection_generation: snapshot.1.session_protection_generation,
            expected_pin_generation: snapshot.1.pin_generation,
            expected_heads,
            candidates,
            client_live_set_digest: live_set_digest(&live_set),
            q_plan_digest: d_cycle.map(|(digest, _)| digest),
            plan_digest: [0; 32],
        };
        let generation = target
            .current_generation(&ks.account_id)
            .map_err(|error| ("generation_unavailable".into(), format!("{error:?}")))?;
        plan.plan_digest = plan
            .compute_digest(ks.account_id, generation, signer.verifying_key().to_bytes())
            .map_err(|error| ("gc_plan_invalid".into(), format!("{error:?}")))?;
        let body = plan
            .to_body()
            .map_err(|error| ("gc_plan_invalid".into(), format!("{error:?}")))?;
        let record = engram_core::control::sign_record(
            chain_parent,
            chain_seq,
            &signer,
            engram_core::control::RecordBody::GcPlan {
                plan_digest: plan.plan_digest,
                sweep_epoch,
                ts: snapshot.1.server_now_ms,
            },
        );
        let control_wire = engram_core::control::record_to_bytes(&record);
        // See the note in `retire_registry_phase`: durable before the append,
        // so a device whose record lands without advancing its local head can
        // derive the resulting head instead of needing a credential it can no
        // longer mint. The GC WAL row below carries the same bytes, but it is
        // keyed by plan digest and scoped to the sweep state machine; this one
        // is keyed by chain position, which is what the projection folds over.
        store
            .put_pending_control_append(chain_seq, &control_wire)
            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
        store
            .put_gc_plan_wal(&engram_store::GcPlanWalRow {
                plan_digest: plan.plan_digest,
                phase,
                plan_body: body.clone(),
                control_record: control_wire.clone(),
                state: engram_store::GcPlanWalState::Prepared,
            })
            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
        target
            .gc_plan_preimage(ks.account_id, plan.plan_digest, &body)
            .map_err(|error| ("gc_preimage_failed".into(), format!("{error:?}")))?;
        store
            .advance_gc_plan_wal(
                plan.plan_digest,
                engram_store::GcPlanWalState::PreimageStored,
            )
            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
        let append = target
            .gc_append_control_record(ks.account_id, ks.device_seed, ks.control_head, control_wire)
            .map_err(|error| ("gc_record_failed".into(), format!("{error:?}")))?;
        store
            .advance_gc_plan_wal(
                plan.plan_digest,
                engram_store::GcPlanWalState::RecordCommitted,
            )
            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
        let new_head = append["head"].as_str().and_then(hex_to_32).ok_or((
            "gc_record_failed".into(),
            "append response has no head".into(),
        ))?;
        lease_guard.control_head = new_head;
        // The append above is durable server-side, so the persisted head must
        // advance before anything below can fail out. Signed requests bind the
        // head by equality and `sync_chain` is itself bearer-gated, so a device
        // that returns here holding a stale head can no longer mint a worker
        // token and has no way to learn the head that would let it — a fence
        // whose recovery path is gated by the fence. The retirement sweep hit
        // exactly this in production on 2026-07-26; this is the same sequence.
        let synced = sync_chain(target, &ks, kf);
        let submitted = target
            .gc_plan_submit(ks.account_id, ks.device_seed, new_head, &plan)
            .map_err(|error| ("gc_submit_failed".into(), format!("{error:?}")));
        if let Err((code, detail)) = submitted {
            return Err(match synced {
                Ok(_) => (code, detail),
                Err((sync_code, sync_detail)) => (
                    code,
                    format!(
                        "{detail}; control-chain sync also failed \
                         ({sync_code}: {sync_detail}) — the persisted head may be stale"
                    ),
                ),
            });
        }
        synced.map_err(|(code, detail)| {
            (
                "gc_sync_failed".into(),
                format!("plan submitted but control-chain sync failed ({code}: {detail})"),
            )
        })?;
        let receipt = target
            .gc_plan_status(ks.account_id, plan.plan_digest)
            .map_err(|error| ("gc_status_failed".into(), format!("{error:?}")))?;
        if receipt["status"] != "applied" {
            return Err((
                "gc_submit_failed".into(),
                "server did not return an applied receipt".into(),
            ));
        }
        store
            .advance_gc_plan_wal(plan.plan_digest, engram_store::GcPlanWalState::Applied)
            .map_err(|error| ("gc_wal_failed".into(), format!("{error:?}")))?;
        store
            .record_gc_sweep(phase, plan.plan_digest, plan.plan_digest)
            .map_err(|error| ("gc_sweep_failed".into(), format!("{error:?}")))?;
        lease_guard.disarm();
        if phase == 2 {
            let _ = target.gc_delete_drain(ks.account_id);
        }
        Ok(json!({
            "phase": if phase == 1 { "q" } else { "d" },
            "planned": plan.candidates.len(),
            "planDigest": plan.plan_digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "snapshotDigest": snapshot.1.snapshot_digest,
        }))
    }
}

async fn run(config: ModuleConfig) -> Result<(), ModuleError> {
    let stream = connect_to_subc(&config.connection_file_path).await?;
    let (mut read_half, write_half) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
    let writer = tokio::spawn(drain_writer(write_half, rx));

    let loop_result = module_loop(&mut read_half, tx.clone(), &config).await;
    drop(tx);

    let writer_result = writer
        .await
        .map_err(|e| ModuleError::Message(e.to_string()));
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
    let state = Arc::new(EngramState {
        store,
        keystore,
        connection_file_path: config.connection_file_path.clone(),
        run_slot: Default::default(),
        active_run: Default::default(),
        health_cache: Default::default(),
        in_flight_ops: Default::default(),
        consecutive_stale_dedup_self_heals: Default::default(),
        last_drain_skip_log: Default::default(),
        gc_d_task: Default::default(),
    });
    state.refresh_health_cache();

    // Recovery runs before request handling or either scheduler starts, so no
    // capture or publish can run while pending journal entries are reconciled
    // with the filesystem.
    for path in state.reclaim_preinstall_restore_work_dirs() {
        eprintln!(
            "engram: boot reclaim removed pre-install restore work {}",
            path.display()
        );
    }
    // Reclaim on both sides of recovery. The first pass reaches runs recovery
    // skips, such as Committed plus Prepared with no undo tree. The second pass
    // re-reads states after rollback transforms Installing into RolledBack and
    // retries any Prepared temp tree left by a transient filesystem failure.
    for path in state.reclaim_prepared_restore_entry_temp_dirs() {
        eprintln!(
            "engram: boot reclaim removed prepared restore entry temp {}",
            path.display()
        );
    }
    for recovered in state.recover_pending_restore_runs()? {
        eprintln!(
            "engram: recovered restore run {} (rolled back: {})",
            hex16(&recovered.restore_id),
            recovered.rolled_back.join(", ")
        );
    }
    for path in state.reclaim_prepared_restore_entry_temp_dirs() {
        eprintln!(
            "engram: boot reclaim removed prepared restore entry temp {}",
            path.display()
        );
    }

    // No request or scheduler task exists yet, so a generation-shaped
    // directory without a ledger row cannot be an in-flight capture.
    for path in state.reclaim_unindexed_staging() {
        eprintln!(
            "engram: boot reclaim removed unindexed staging {}",
            path.display()
        );
    }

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

    // Boot-time stale-generation sweep (Bug 1, recovery): a publish that
    // landed on a binary WITHOUT this fix leaves previously staged
    // generations stranded — their expected_head no longer matches the new
    // published head and their pins may reference objects that never reached
    // the cloud. Boot on the fixed binary reconciles: re-evaluate every
    // staged-unpublished generation against the current published head and
    // retire the stale ones (row + dependents + staging dir). On a
    // never-published account nothing is swept (fail-safe).
    if let (Some(store), Some(kf)) = (state.store.as_ref(), state.keystore.as_ref()) {
        state.sweep_stale_generations(store, kf);
    }

    // §14 scheduler: a background cadence loop sampling OS signals and
    // driving fleet captures. It lives exactly as long as the module
    // loop (its JoinHandle aborts on exit) and shares the state's
    // capture_busy serialization with manual runs.
    let scheduler = tokio::spawn(scheduler_loop(Arc::clone(&state)));
    let session_scheduler = tokio::spawn(session_scheduler_loop(Arc::clone(&state)));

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
    session_scheduler.abort();
    result
}

async fn session_scheduler_loop(state: Arc<EngramState>) {
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
    let mut ticks = 0u32;
    loop {
        ticker.tick().await;
        ticks = ticks.wrapping_add(1);
        // The tick does store reads and possibly blocking HTTP
        // (takeover-verify). Never run that on an async worker thread —
        // a blocked worker is exactly the starvation class that let
        // health probes miss their 5s deadline under load.
        let tick_state = Arc::clone(&state);
        let _ = tokio::task::spawn_blocking(move || tick_state.session_scheduler_tick()).await;
        if ticks.is_multiple_of(20) {
            // A live writer consumes this sweep through its fold trigger; the
            // scheduler only wakes the session lane and never invents a fold.
            let _ = state
                .store
                .as_ref()
                .and_then(|store| store.lease_states().ok());
        }
    }
}

/// The §14 cadence loop: sample → decide → run → sleep. Decisions are
/// engram-core's pure scheduler; this loop only feeds it real inputs
/// (clock, power, network, ledger timestamps) and executes RunFull as
/// a fleet backup.run (RunIncrements is a no-op until log-stream
/// capture ships — there is no increment-only mechanism yet, so
/// battery time simply stays idle within the hard bound, which the
/// bound then overrides at 24h exactly as §14 specifies).
/// Log the account's cloud quota (usedBytes / quotaBytes) to stderr.
/// Diagnostic for "quota exceeded" publish failures: surfaces the real
/// numbers in the supervisor log instead of guessing whether the account
/// is genuinely full or the reserve is inflated by duplicate objects from
/// an empty-map capture.
fn log_cloud_quota(state: &EngramState) {
    let Some(ks) = state.enrollment() else {
        eprintln!("engram: quota diagnostic skipped (not enrolled)");
        return;
    };
    let Some(target) = cloud_target(&json!({})) else {
        eprintln!("engram: quota diagnostic skipped (no cloud target configured)");
        return;
    };
    match target.get_state(&ks.account_id) {
        Ok(st) => eprintln!(
            "engram: cloud quota usedBytes={} quotaBytes={}",
            st["usedBytes"].as_u64().unwrap_or(0),
            st["quotaBytes"].as_u64().unwrap_or(0)
        ),
        Err(e) => eprintln!("engram: quota diagnostic failed: {e:?}"),
    }
}
const GC_QUARANTINE_INTERVAL_SECS: u64 = 7 * 24 * 60 * 60;

fn gc_quarantine_due(now_unix: u64, completed_at_unix: i64) -> bool {
    now_unix.saturating_sub(completed_at_unix as u64) >= GC_QUARANTINE_INTERVAL_SECS
}

/// Finds a staged object by name, searching this generation's staging directory
/// first and then its siblings.
///
/// A PageDb item is a set of slices INTO slabs, and a deduped slice names a slab
/// that an EARLIER generation published. That slab is staged under the pub_id of
/// the generation that uploaded it, not under the one being rebuilt, so a search
/// confined to one directory finds nothing the moment dedup starts hitting. A
/// first PageDb capture has nothing to dedup against and so can never show this;
/// the second one always will.
///
/// Same own-dir-then-siblings order as `StagingSource::find`. Callers try this
/// before any cloud GET because a local read needs no credential: a slab that is
/// on disk must not become unreachable because a token expired. Whatever is
/// returned is still authenticated by the AEAD open at the call site, so a
/// same-named file from an unrelated generation cannot be mistaken for the slab.
fn read_staged_object(
    staging_dir: &std::path::Path,
    staging_root: &std::path::Path,
    name: &str,
) -> Option<Vec<u8>> {
    if let Ok(wire) = std::fs::read(staging_dir.join(name)) {
        return Some(wire);
    }
    std::fs::read_dir(staging_root).ok().and_then(|siblings| {
        siblings
            .flatten()
            .find_map(|dir| std::fs::read(dir.path().join(name)).ok())
    })
}

fn upload_progress_path(
    keystore: &keystore::KeystoreFile,
    pub_id: &[u8; 16],
    attempt: u32,
) -> PathBuf {
    let pub_id = hex16(pub_id);
    keystore
        .data_dir()
        .join("staging")
        .join(&pub_id)
        .join(format!("uploaded-{pub_id}-{attempt}.hex"))
}

/// Maximum consecutive five-minute ticks without upload progress before a due
/// capture resumes. Three idle ticks times five minutes is a 15-minute stall
/// budget. Any advancing tick resets this budget, so a healthy upload is not
/// interrupted merely because it is slow.
///
/// A second, independent ceiling bounds continuous capture suppression at 144
/// ticks times five minutes, or 12 hours. The largest measured healthy upload
/// takes about 3.5 hours; 12 hours is an order-of-magnitude backstop chosen far
/// above that observation, not a completion estimate derived from an object rate.
/// The stalled-time bound catches a dead upload quickly, while this absolute bound
/// catches a dying upload that makes negligible progress forever.
///
/// A projected-completion predicate would react more sharply to a trickle, but
/// its observed rate is unstable enough to move materially between consecutive
/// readings. These ceilings need only tick counts and do not inherit that unstable
/// rate. The cost is explicit: while capture is suppressed, no new data is
/// protected. A dead upload can delay capture by at most three idle ticks (15
/// minutes), and a continuously trickling upload by at most 144 ticks (12 hours).
///
/// Drain the newest snapshot first because publishing an older snapshot can
/// also remove a newer snapshot that covers additional entries. This ordering
/// preserves coverage, but it does not account for upload progress: after many
/// objects have been confirmed, snapshots are no longer interchangeable. Keep
/// capture gating tied to that progress; any future drain policy should consider
/// confirmed progress rather than simply reversing the order.
const MAX_CONSECUTIVE_STALLED_UPLOAD_TICKS: u32 = 3;
const MAX_CONTINUOUS_UPLOAD_SUPPRESSION_TICKS: u32 = 144;

/// Sidecar line counts observed on the previous scheduler tick, keyed by the
/// publication identity that owns the sidecar.
#[derive(Default)]
struct StagedUploadProgress {
    line_counts: std::collections::HashMap<[u8; 16], u64>,
    consecutive_stalled_ticks: u32,
    continuous_suppression_ticks: u32,
    ceiling_reached: bool,
    last_published_generation: Option<u64>,
}

impl StagedUploadProgress {
    fn should_defer_capture(&mut self, state: &EngramState) -> bool {
        let Some(store) = state.store.as_ref() else {
            self.line_counts.clear();
            self.consecutive_stalled_ticks = 0;
            self.continuous_suppression_ticks = 0;
            self.ceiling_reached = false;
            self.last_published_generation = None;
            return false;
        };
        let Ok(stats) = store.generation_stats() else {
            self.line_counts.clear();
            self.consecutive_stalled_ticks = 0;
            self.continuous_suppression_ticks = 0;
            self.ceiling_reached = false;
            return false;
        };
        if stats.last_published != self.last_published_generation {
            self.consecutive_stalled_ticks = 0;
            self.continuous_suppression_ticks = 0;
            self.ceiling_reached = false;
            self.last_published_generation = stats.last_published;
        }
        let Some(keystore) = state.keystore.as_ref() else {
            self.line_counts.clear();
            self.consecutive_stalled_ticks = 0;
            self.continuous_suppression_ticks = 0;
            self.ceiling_reached = false;
            return false;
        };
        let Ok(generations) = store.list_unpublished_generations() else {
            self.line_counts.clear();
            self.consecutive_stalled_ticks = 0;
            self.continuous_suppression_ticks = 0;
            self.ceiling_reached = false;
            return false;
        };
        let current = generations
            .into_iter()
            .map(|generation| {
                let count =
                    std::fs::read_to_string(upload_progress_path(keystore, &generation.pub_id, 0))
                        .map(|contents| contents.lines().count() as u64)
                        .unwrap_or(0);
                (generation.pub_id, count)
            })
            .collect::<std::collections::HashMap<_, _>>();
        let advanced = current.iter().any(|(pub_id, count)| {
            self.line_counts
                .get(pub_id)
                .is_some_and(|previous| count > previous)
        });
        self.line_counts = current;
        if self.ceiling_reached {
            // After either limit is reached, keep capture open until a publish
            // advances last_published_generation. Clearing this latch on a
            // non-advancing tick would let later trickle progress suppress
            // capture for another full window.
            return false;
        }
        if advanced {
            self.consecutive_stalled_ticks = 0;
        } else {
            if !self.line_counts.values().any(|count| *count > 0) {
                self.consecutive_stalled_ticks = 0;
                self.continuous_suppression_ticks = 0;
                return false;
            }
            self.consecutive_stalled_ticks += 1;
            if self.consecutive_stalled_ticks >= MAX_CONSECUTIVE_STALLED_UPLOAD_TICKS {
                self.ceiling_reached = true;
                return false;
            }
        }
        self.continuous_suppression_ticks += 1;
        if self.continuous_suppression_ticks >= MAX_CONTINUOUS_UPLOAD_SUPPRESSION_TICKS {
            self.ceiling_reached = true;
            return false;
        }
        true
    }
}

/// Publish at most one healthy staged generation, preferring the freshest
/// snapshot while continuing past plans that delete themselves as unpublishable.
/// Keeping the walk here makes the queue progress rule directly testable without
/// waiting for the five-minute ticker.
async fn drain_staged_backlog(state: Arc<EngramState>, publish_params: serde_json::Value) {
    let unpublished = state
        .store
        .as_ref()
        .and_then(|store| store.list_unpublished_generations().ok())
        .unwrap_or_default();
    // The store API stays oldest-first for its sweep and inspection callers.
    // Reverse only this recovery walk so a successful publish preserves the
    // freshest sibling, while typed self-healing failures still expose older
    // viable work instead of pinning the backpressure gate.
    for row in unpublished.into_iter().rev() {
        let drain_state = Arc::clone(&state);
        let seq = row.device_seq;
        let mut params = publish_params.clone();
        params["generation"] = json!(seq);
        let outcome =
            tokio::task::spawn_blocking(move || drain_state.backup_publish(&params)).await;
        match outcome {
            Ok(Ok(response)) => {
                eprintln!(
                    "engram scheduler: drained backlog generation {} (published)",
                    response["generation"]
                );
                break;
            }
            Ok(Err((code, message))) => {
                eprintln!("engram scheduler: backlog drain gen {seq} failed [{code}]: {message}");
                // CloudTarget uses reqwest's blocking client. Keep its quota
                // diagnostic on the blocking pool too; dropping that client's
                // private runtime on this async task panics and kills the drain.
                let quota_state = Arc::clone(&state);
                let _ = tokio::task::spawn_blocking(move || log_cloud_quota(&quota_state)).await;
                if code != "stale_dedup_plan" {
                    break;
                }
            }
            Err(join) => {
                eprintln!("engram scheduler: backlog drain panicked: {join}");
                break;
            }
        }
    }
}

async fn capture_scheduler_tick<F>(
    state: Arc<EngramState>,
    inputs: &engram_core::scheduler::SchedulerInputs,
    q_due: bool,
    upload_progress: &mut StagedUploadProgress,
    capture_params: F,
) where
    F: FnOnce(bool) -> serde_json::Value + Send + 'static,
{
    // Check upload progress on every scheduler tick, including ticks when no
    // capture is due: progress resets the stalled-tick counter, while no progress
    // consumes it. After the budget permits capture, the latch stays open until
    // a successful publication advances last_published.
    let defer_for_upload = upload_progress.should_defer_capture(&state);
    match engram_core::scheduler::decide(inputs) {
        engram_core::scheduler::Decision::RunFull if defer_for_upload => {
            eprintln!(
                "engram scheduler: staged upload is within its capture-suppression bounds; \
                 skipping this capture while publication can still advance"
            );
        }
        engram_core::scheduler::Decision::RunFull => {
            let network_upload = matches!(
                engram_core::scheduler::upload_gate(inputs),
                engram_core::scheduler::UploadGate::Upload
            );
            let upload = network_upload
                && cloud_target(&json!({}))
                    .zip(state.enrollment())
                    .is_some_and(|(target, ks)| target.ensure_worker_token(&ks).is_ok());
            let run_state = Arc::clone(&state);
            // backup_run performs blocking filesystem and network work, so run
            // it on Tokio's blocking pool rather than the async runtime.
            let outcome =
                tokio::task::spawn_blocking(move || run_state.backup_run(&capture_params(upload)))
                    .await;
            match outcome {
                Ok(Ok(r)) => {
                    eprintln!(
                        "engram scheduler: capture ok (generation {}, published {})",
                        r["generation"], r["published"]
                    );
                    if q_due
                        && r["published"] == true
                        && upload
                        && cloud_target(&json!({"phase":"q"})).is_some()
                    {
                        let state = Arc::clone(&state);
                        let _ = tokio::task::spawn_blocking({
                            let state = Arc::clone(&state);
                            move || state.gc_run(&json!({"phase":"q"}))
                        })
                        .await;
                        let _ = tokio::task::spawn_blocking({
                            let state = Arc::clone(&state);
                            move || state.retire(&json!({"phase":"q"}))
                        })
                        .await;
                    }
                }
                Ok(Err((code, msg))) if code == "busy" => {
                    let _ = msg; // manual run in flight — next tick retries
                }
                Ok(Err((code, msg))) => {
                    eprintln!("engram scheduler: capture failed [{code}]: {msg}");
                    log_cloud_quota(&state);
                }
                Err(join) => eprintln!("engram scheduler: capture panicked: {join}"),
            }
        }
        engram_core::scheduler::Decision::RunIncrements
        | engram_core::scheduler::Decision::Idle => {}
    }
}

fn gc_preview_walk_due(
    store: &engram_store::EngramStore,
    now_ms: u64,
) -> Result<bool, engram_store::EngramStoreError> {
    if store.gc_preview_walk()?.is_some() {
        return Ok(true);
    }
    Ok(store
        .latest_gc_preview_completed_ms()?
        .is_none_or(|completed| {
            now_ms.saturating_sub(completed)
                >= u64::try_from(GC_PREVIEW_COMPLETED_WALK_INTERVAL.as_millis()).unwrap_or(u64::MAX)
        }))
}

async fn run_scheduler_gc_d_single_flight(
    state: &Arc<EngramState>,
) -> Result<GcDTaskResult, tokio::task::JoinError> {
    let mut task = state.gc_d_task.lock().await;
    if task.is_none() {
        let gc_state = Arc::clone(state);
        *task = Some(tokio::task::spawn_blocking(move || {
            gc_state.gc_run(&json!({"phase":"d"}))
        }));
    }
    let outcome = task
        .as_mut()
        .expect("the GC task is installed before it is awaited")
        .await;
    task.take();
    outcome
}

async fn scheduler_loop(state: Arc<EngramState>) {
    const SAMPLE_EVERY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
    let mut upload_progress = StagedUploadProgress::default();
    loop {
        tokio::time::sleep(SAMPLE_EVERY).await;
        // Enrolled + store present, else nothing to schedule.
        if state.enrollment().is_none() || state.store.is_none() {
            continue;
        }
        // Restamp the health gauge every tick. The other refresh sites fire
        // only when a run RETURNS, so a module held by the backpressure gate
        // — which starts no runs by design — would freeze its snapshot at the
        // instant of the stall and serve those numbers indefinitely. The one
        // field that reveals the stall is then the field the stall prevents
        // from updating. A store read here is safe: this is the scheduler
        // task, not the probe path.
        {
            let refresh_state = Arc::clone(&state);
            let _ = tokio::task::spawn_blocking(move || refresh_state.refresh_health_cache()).await;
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
        let (on_ac, metered, optin) =
            signals::to_scheduler_flags(signals::sample_power(), signals::sample_network(), optin);
        let q_due = state
            .store
            .as_ref()
            .and_then(|store| store.latest_gc_sweep(1).ok().flatten())
            .map(|row| gc_quarantine_due(now_unix, row.completed_at))
            .unwrap_or(true);
        let inputs = engram_core::scheduler::SchedulerInputs {
            now_ms: now_unix * 1000,
            on_ac,
            network_metered: metered,
            metered_upload_optin: optin,
            last_full_capture_ms: last_full_unix * 1000,
            last_any_capture_ms: last_full_unix * 1000,
            event_trigger_pending: false,
        };
        // The scheduled garbage-collection inventory is checked on every tick,
        // independently of capture cadence. An active inventory resumes every
        // tick; only a fully completed walk waits for
        // GC_PREVIEW_COMPLETED_WALK_INTERVAL. The per-tick work limit is the
        // separate GC_PREVIEW_SLICE_BUDGET.
        if matches!(
            engram_core::scheduler::upload_gate(&inputs),
            engram_core::scheduler::UploadGate::Upload
        ) && cloud_target(&json!({"phase":"d"})).is_some()
        {
            let task_present = state.gc_d_task.lock().await.is_some();
            let walk_due = task_present
                || state.store.as_ref().is_some_and(|store| {
                    gc_preview_walk_due(store, now_unix.saturating_mul(1000)).unwrap_or_else(
                        |error| {
                            eprintln!("engram scheduler: GC preview cadence read failed: {error}");
                            true
                        },
                    )
                });
            if walk_due {
                match run_scheduler_gc_d_single_flight(&state).await {
                    Ok(Err((code, message)))
                        if code != "gc_snapshot_failed"
                            && code != "gc_resolver_failed"
                            && code != "cloud_credential_failed" =>
                    {
                        eprintln!("engram scheduler: D pass failed [{code}]: {message}");
                    }
                    Err(join) => eprintln!("engram scheduler: D pass panicked: {join}"),
                    // Log every tick that ran a walk, sliced or complete. Without
                    // a line here the bounded path's success is unobservable --
                    // only its refusals speak -- so a walk making steady progress
                    // and a walk that never started produce identical output, and
                    // "the halt cleared" cannot be attributed to the bound.
                    //
                    // Logging ONLY the sliced case would leave the same ambiguity
                    // one step over: a fast completion and a walk that never ran
                    // would again be indistinguishable.
                    Ok(Ok(report)) => {
                        if report["preview"] == "in_progress" {
                            // pagesFetched and elapsedMs are CUMULATIVE across
                            // resumed slices; the budget and cap are per-slice and
                            // total respectively. Printing a cumulative elapsed
                            // beside a per-slice budget invites dividing one by the
                            // other and reading a healthy walk as a 3x overrun --
                            // which is exactly what I did to my own log line. Name
                            // the scope in the field, since a number whose scope is
                            // not in its name gets compared to whatever looks
                            // compatible.
                            eprintln!(
                                "engram scheduler: GC preview sliced: slice_pages={} slice_elapsed_ms={} slice_budget_ms={} total_pages={} total_elapsed_ms={} page_cap={}",
                                report["slicePages"],
                                report["sliceElapsedMs"],
                                report["sliceBudgetMs"],
                                report["pagesFetched"],
                                report["elapsedMs"],
                                report["pageCap"],
                            );
                        } else {
                            eprintln!("engram scheduler: GC preview walk completed");
                        }
                    }
                    _ => {}
                }
            }
            let retire_state = Arc::clone(&state);
            let outcome =
                tokio::task::spawn_blocking(move || retire_state.retire(&json!({"phase":"d"})))
                    .await;
            if let Ok(Err((code, message))) = outcome {
                if code != "registry_projection_failed" {
                    eprintln!("engram scheduler: retention D pass failed [{code}]: {message}");
                }
            }
        }
        // Backpressure: a publish outage must not turn the hourly cadence
        // into an unbounded staging pile (each capture of the MC catalog
        // stages ~1.1 GB). One staged-unpublished generation is the normal
        // pipeline state; at 3+ the scheduler captures nothing further and
        // says so, until publishes drain the backlog (backup.publish) or
        // the operator sweeps it.
        // Sweep stale staged generations on every tick, BEFORE the count:
        // the post-publish + boot sweeps miss generations staged after the
        // last boot that never published (a publish outage), which would pin
        // the count at >=3 and deadlock the scheduler. Never destroys on a
        // never-published account.
        if let (Some(store), Some(kf)) = (state.store.as_ref(), state.keystore.as_ref()) {
            state.sweep_stale_generations(store, kf);
        }
        let staged_backlog = state
            .store
            .as_ref()
            .and_then(|s| s.unpublished_count().ok())
            .unwrap_or(0);
        // Drain ANY backlog (>=1) every tick, newest-first, independently of
        // the capture-backpressure threshold. A generation that staged but did
        // not publish inline (a transient publish failure, or one stranded by a
        // publish outage) would otherwise wait for the next cadence-driven
        // capture — and at a count below the backpressure threshold nothing
        // would ever publish it (the count=2 idle deadlock). Gated on
        // upload/mint so an offline box just waits.
        if staged_backlog >= 1 {
            // SAY WHY THE DRAIN WAS SKIPPED. This gate used to be a bare
            // `if can_publish` with no else, so a credential failure stopped
            // every publish while logging nothing at all: no sidecar was
            // created, no error appeared, captures continued on cadence, and
            // health kept reading ok. From outside, a drain that refuses on
            // every tick and a dead scheduler are the same observation — and
            // once the backlog reaches the cap, capture stops too and even
            // the "captures are still running" liveness signal disappears.
            // A publish path that halts must name its reason somewhere.
            let metered = !matches!(
                engram_core::scheduler::upload_gate(&inputs),
                engram_core::scheduler::UploadGate::Upload
            );
            let credential = cloud_target(&json!({}))
                .zip(state.enrollment())
                .map(|(target, ks)| target.ensure_worker_token(&ks));
            let can_publish = !metered && matches!(credential, Some(Ok(_)));
            if !can_publish {
                // Rate-limited to once per hour: this fires every tick while
                // the condition holds, and an unthrottled line would bury the
                // log it is meant to make readable.
                let now_ms = now_unix.saturating_mul(1000);
                let last = state
                    .last_drain_skip_log
                    .load(std::sync::atomic::Ordering::Acquire);
                if now_ms.saturating_sub(last) >= 60 * 60 * 1000 {
                    state
                        .last_drain_skip_log
                        .store(now_ms, std::sync::atomic::Ordering::Release);
                    let why = if metered {
                        "the network is metered and metered uploads are not opted in".to_string()
                    } else {
                        match &credential {
                            None => "no cloud target is configured".to_string(),
                            Some(Err(error)) => {
                                format!("no worker token could be minted: {error:?}")
                            }
                            Some(Ok(_)) => unreachable!("can_publish would be true"),
                        }
                    };
                    eprintln!(
                        "engram scheduler: {staged_backlog} staged generation(s) cannot \
                         publish — {why}"
                    );
                }
            }
            if can_publish {
                // Prefer the freshest complete snapshot: publishing any sibling
                // makes the others stale, so starting newest-first prevents an
                // outage recovery from discarding data captured later. A bare
                // newest-only retry can still wedge behind an unpublishable plan,
                // so the drain continues past typed stale_dedup_plan failures
                // after their existing self-heal removes the broken generation.
                // A successful publish or any transient failure stops this tick.
                drain_staged_backlog(Arc::clone(&state), json!({})).await;
            }
            // Re-check after draining: capture stays gated at >=3 (backpressure
            // against an unbounded staging pile). Below that, fall through to
            // the normal cadence capture.
            let staged_backlog = state
                .store
                .as_ref()
                .and_then(|s| s.unpublished_count().ok())
                .unwrap_or(0);
            if staged_backlog >= 3 {
                eprintln!(
                    "engram scheduler: {staged_backlog} staged generations await publish; \
                     skipping capture until the backlog drains"
                );
                continue;
            }
        }

        capture_scheduler_tick(
            Arc::clone(&state),
            &inputs,
            q_due,
            &mut upload_progress,
            |upload| {
                // Fleet discovery params; the metered gate drops the cloud half
                // by clearing the config-derived target (staging still runs —
                // §14's stage-only rule).
                if upload {
                    serde_json::json!({})
                } else {
                    serde_json::json!({"stageOnly": true})
                }
            },
        )
        .await;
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
        writer
            .flush()
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| ModuleError::Message(e.to_string()))?;
    Ok(())
}

async fn send_hello(
    writer: &mpsc::Sender<Frame>,
    config: &ModuleConfig,
) -> Result<(), ModuleError> {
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
        ty => Err(ModuleError::Message(format!(
            "unexpected frame {ty:?} awaiting HELLO_ACK"
        ))),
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
            handle_control_request(frame, writer, state).await?;
            Ok(true)
        }
        FrameType::Request => {
            // Dispatch management requests CONCURRENTLY: a wire-driven
            // backup/publish/restore runs for minutes, and awaiting it here
            // parks the frame read loop — channel-0 health probes are never
            // read, three consecutive 5s probe deadlines blow, and the
            // supervisor tears the module down mid-run (observed twice at
            // ~100s into a publish: exactly three ~35s probe cycles).
            // Responses carry corr ids through the shared writer, so
            // concurrent completion is wire-safe; RunGuard still serializes
            // the runs themselves.
            let writer = writer.clone();
            let state = Arc::clone(state);
            tokio::spawn(async move {
                if let Err(error) = handle_management_request(frame, &writer, &state).await {
                    eprintln!("engram: management request handling failed: {error}");
                }
            });
            Ok(true)
        }
        _ => Ok(true),
    }
}

async fn handle_control_request(
    frame: Frame,
    writer: &mpsc::Sender<Frame>,
    state: &Arc<EngramState>,
) -> Result<(), ModuleError> {
    let request =
        serde_json::from_slice::<ModuleControlRequest>(&frame.body).map_err(ModuleError::Json)?;
    let response_body = match request {
        ModuleControlRequest::RouteBind { .. } => {
            // Project-scoped binds arrive with capture wiring; the spike
            // surface serves the same honest status to every bind.
            ModuleControlResponse::RouteBindAck {}
        }
        ModuleControlRequest::HealthCheck {} => {
            let (status, detail, metrics) = state.health_report();
            ModuleControlResponse::HealthCheck {
                status,
                detail: Some(detail),
                metrics: Some(metrics),
            }
        }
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

/// RAII registration of an in-flight management op in the health
/// metrics. Keyed by corr id (unique per outstanding request on the
/// wire); removal on drop covers every exit path.
struct InFlightOp<'a> {
    state: &'a EngramState,
    corr: u64,
}

impl<'a> InFlightOp<'a> {
    fn track(state: &'a Arc<EngramState>, corr: u64, method: &str) -> Self {
        if let Ok(mut ops) = state.in_flight_ops.lock() {
            ops.insert(corr, (method.to_string(), std::time::Instant::now()));
        }
        Self { state, corr }
    }
}

impl Drop for InFlightOp<'_> {
    fn drop(&mut self) {
        if let Ok(mut ops) = self.state.in_flight_ops.lock() {
            ops.remove(&self.corr);
        }
    }
}

fn session_mutation(
    state: &EngramState,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (String, String)> {
    let _guard = RunGuard::acquire(state, RunKind::Backup)?;
    match method {
        SESSION_ADMIT_OP => state.session_admit(params),
        SESSION_STOP_EVAL_OP => state.session_stop_eval(params),
        SESSION_SEED_FENCE_OP => state.session_seed_fence(params),
        SESSION_REGISTER_OP => state.session_register(params),
        SESSION_HANDOFF_OP => state.session_handoff(params),
        SESSION_FORCE_TAKE_OP => state.session_force_take(params),
        SESSION_PARK_REPAIR_OP => state.session_park_repair(params),
        SESSION_FORK_PUBLISH_OP => state.session_fork_publish(params),
        SESSION_RETIRE_OP => state.session_retire(params),
        _ => Err(("unknown_method".into(), "unknown session mutation".into())),
    }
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

    // Track this op for the health lane's oldest-in-flight metric; the
    // guard drops on every return path (including early errors).
    let _in_flight = InFlightOp::track(state, corr, &request.method);

    match request.method.as_str() {
        SESSION_STATUS_OP | ROOTS_OP => {
            let state = Arc::clone(state);
            let params = request.params.clone();
            let method = request.method.clone();
            let result = tokio::task::spawn_blocking(move || {
                if method == SESSION_STATUS_OP {
                    state.session_status(&params)
                } else {
                    state.roots(&params)
                }
            })
            .await
            .map_err(|error| ModuleError::Message(error.to_string()))?;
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
        SESSION_ADMIT_OP
        | SESSION_STOP_EVAL_OP
        | SESSION_SEED_FENCE_OP
        | SESSION_REGISTER_OP
        | SESSION_HANDOFF_OP
        | SESSION_FORCE_TAKE_OP
        | SESSION_PARK_REPAIR_OP
        | SESSION_FORK_PUBLISH_OP
        | SESSION_RETIRE_OP => {
            let state = Arc::clone(state);
            let params = request.params.clone();
            let method = request.method.clone();
            let result =
                tokio::task::spawn_blocking(move || session_mutation(&state, &method, &params))
                    .await
                    .map_err(|error| ModuleError::Message(error.to_string()))?;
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
        RETENTION_SET_OP | RETIRE_OP | RESCUE_OP => {
            let state = Arc::clone(state);
            let params = request.params.clone();
            let method = request.method.clone();
            let result = tokio::task::spawn_blocking(move || match method.as_str() {
                RETENTION_SET_OP => state.retention_set(&params),
                RETIRE_OP => state.retire(&params),
                RESCUE_OP => state.rescue(&params),
                _ => unreachable!("retention method matched above"),
            })
            .await
            .map_err(|error| ModuleError::Message(error.to_string()))?;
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
                    .map_err(|error| ModuleError::Message(error.to_string()))?;
                    send(writer, response).await
                }
                Err((code, message)) => send_route_error(
                    writer, ver, channel, epoch, corr, &code, &message,
                )
                .await,
            }
        }
        ENROLL_REQUEST_OP | ENROLL_CHALLENGE_OP | ENROLL_APPROVE_OP | ENROLL_COMPLETE_OP
        | REVOKE_OP | RECOVERY_CONFIRM_OP | PURGE_OP | QUOTA_SET_OP => {
            let state = Arc::clone(state);
            let params = request.params.clone();
            let method = request.method.clone();
            let result = tokio::task::spawn_blocking(move || match method.as_str() {
                ENROLL_REQUEST_OP => state.enroll_request(&params),
                ENROLL_CHALLENGE_OP => state.enroll_challenge(&params),
                ENROLL_APPROVE_OP => state.enroll_approve(&params),
                ENROLL_COMPLETE_OP => state.enroll_complete(&params),
                REVOKE_OP => state.revoke(&params),
                RECOVERY_CONFIRM_OP => state.recovery_confirm(&params),
                PURGE_OP => state.purge(&params),
                QUOTA_SET_OP => state.quota_set(&params),
                _ => unreachable!("lifecycle method matched above"),
            })
            .await
            .map_err(|e| ModuleError::Message(e.to_string()))?;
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
                        state.enroll(&params)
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
        BACKUP_RUN_OP | BACKUP_PUBLISH_OP => {
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                let publish_only = request.method == BACKUP_PUBLISH_OP;
                // Capture and publication both perform blocking file and HTTP
                // IO; keep the frame loop responsive on the blocking pool.
                tokio::task::spawn_blocking(move || {
                    if publish_only {
                        state.backup_publish(&params)
                    } else {
                        state.backup_run(&params)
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
        RESTORE_RUN_OP | RESTORE_UNIT_OP | GC_UNQUARANTINE_OP | GC_RUN_OP => {
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                let rescue = request.method == GC_UNQUARANTINE_OP;
                let gc = request.method == GC_RUN_OP;
                let unit = request.method == RESTORE_UNIT_OP;
                tokio::task::spawn_blocking(move || {
                    if rescue {
                        state.gc_unquarantine(&params)
                    } else if gc {
                        state.gc_run(&params)
                    } else if unit {
                        state.restore_unit(&params)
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
                     '{BACKUP_STATUS_OP}', '{BACKUP_RUN_OP}', '{BACKUP_PUBLISH_OP}', '{RESTORE_RUN_OP}', \
                     '{RESTORE_UNIT_OP}', '{GC_UNQUARANTINE_OP}', '{GC_RUN_OP}', \
                     '{ENROLL_OP}', '{RECOVER_OP}', '{ENROLL_REQUEST_OP}', \
                     '{ENROLL_CHALLENGE_OP}', '{ENROLL_APPROVE_OP}', \
                     '{ENROLL_COMPLETE_OP}', '{REVOKE_OP}', \
                     '{RECOVERY_CONFIRM_OP}', '{PURGE_OP}', '{VERIFY_OP}'"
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
    let body = serde_json::to_vec(&ErrorBody {
        code: code.to_string(),
        message: message.to_string(),
    })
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
                    name: BACKUP_PUBLISH_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RESTORE_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RESTORE_UNIT_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: GC_UNQUARANTINE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: GC_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RETENTION_SET_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RETIRE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RESCUE_OP.to_string(),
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
                    name: ENROLL_REQUEST_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: ENROLL_CHALLENGE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: ENROLL_APPROVE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: ENROLL_COMPLETE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: REVOKE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: RECOVERY_CONFIRM_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: PURGE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: VERIFY_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: SESSION_ADMIT_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_STOP_EVAL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_SEED_FENCE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_STATUS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                },
                ManagementOperation {
                    name: SESSION_REGISTER_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_HANDOFF_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_FORCE_TAKE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_PARK_REPAIR_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_FORK_PUBLISH_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: SESSION_RETIRE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                },
                ManagementOperation {
                    name: ROOTS_OP.to_string(),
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
            identity: IdentityBinding {
                requires: Vec::new(),
                optional: Vec::new(),
            },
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
    Err(ModuleError::Message(
        "--subc <connection-file> is required".into(),
    ))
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

    #[test]
    fn phase_q_due_uses_sweep_age_in_seconds() {
        let now_unix = 1_800_000_000u64;
        let completed_at = |days_ago: i64| now_unix as i64 - days_ago * 24 * 60 * 60;

        assert!(
            !gc_quarantine_due(now_unix, completed_at(0)),
            "a sweep recorded now is not due"
        );
        assert!(
            gc_quarantine_due(now_unix, completed_at(8)),
            "a sweep recorded eight days ago is due"
        );
    }

    fn gc_preview_test_page(
        row_id: [u8; 16],
        next_cursor: Option<[u8; 16]>,
        terminal: bool,
        total_count: u64,
        sweep_epoch: u64,
        snapshot_digest: [u8; 32],
        previous_page_digest: [u8; 32],
    ) -> cloud::GcSnapshotPage {
        let row = cloud::GcSnapshotRow {
            object_id: hex16(&row_id),
            object_type: engram_core::envelope::ObjectType::Chunk as u8,
            state: "live".into(),
            wire_bytes: 1,
            upload_seq: u64::from(row_id[0]),
            gc_protected: false,
            q_plan_digest: None,
            quarantined_at_ms: None,
            delete_not_before_ms: None,
        };
        let mut digest_material = Vec::new();
        digest_material.extend_from_slice(b"engram/gc-snapshot-page");
        digest_material.extend_from_slice(&previous_page_digest);
        digest_material.extend_from_slice(&row_id);
        digest_material.push(row.object_type);
        digest_material.extend_from_slice(&row.wire_bytes.to_le_bytes());
        digest_material.extend_from_slice(&row.upload_seq.to_le_bytes());
        digest_material.push(u8::from(row.gc_protected));
        cloud::GcSnapshotPage {
            pin_generation: 1,
            gc_protection_generation: 1,
            session_protection_generation: 1,
            sweep_epoch,
            inventory_cutoff: total_count,
            server_now_ms: 10_000,
            heads: std::collections::BTreeMap::new(),
            rows: vec![row],
            next_cursor: next_cursor.map(|cursor| hex16(&cursor)),
            terminal,
            total_count,
            page_digest: hex32(blake3::hash(&digest_material).as_bytes()),
            snapshot_digest: hex32(&snapshot_digest),
        }
    }

    fn linear_gc_preview_test_page(
        cursor: Option<[u8; 16]>,
        previous: [u8; 32],
        pages: u8,
        sweep_epoch: u64,
        snapshot_digest: [u8; 32],
    ) -> cloud::GcSnapshotPage {
        let index = cursor.map(|cursor| cursor[0]).unwrap_or(0);
        let page_number = index.saturating_add(1);
        let terminal = page_number == pages;
        gc_preview_test_page(
            [page_number; 16],
            (!terminal).then_some([page_number; 16]),
            terminal,
            u64::from(pages),
            sweep_epoch,
            snapshot_digest,
            previous,
        )
    }

    #[test]
    fn gc_preview_never_terminal_refuses_at_named_page_cap() {
        let path = ceremony_test_dir();
        let store =
            engram_store::EngramStore::open(&ceremony_test_storage_descriptor(&path)).unwrap();
        let requests = std::cell::RefCell::new(Vec::new());
        let error = gc_preview_pages_with(
            &store,
            GcPreviewWalkLimits {
                slice_budget: std::time::Duration::from_secs(60),
                page_cap: 3,
            },
            |cursor, previous| {
                requests.borrow_mut().push(cursor);
                let page_number = u8::try_from(requests.borrow().len()).unwrap();
                Ok(gc_preview_test_page(
                    [page_number; 16],
                    Some([page_number; 16]),
                    false,
                    u64::MAX,
                    1,
                    [7; 32],
                    previous,
                ))
            },
            || std::time::Duration::ZERO,
        )
        .unwrap_err();

        assert!(error.contains("GC preview page cap hit"), "{error}");
        assert!(error.contains("pages_fetched=3"), "{error}");
        assert!(error.contains("page_cap=3"), "{error}");
        assert!(error.contains("cursor="), "{error}");
        assert!(error.contains("elapsed_ms="), "{error}");
        assert_eq!(requests.borrow().len(), 3);
        assert_eq!(store.gc_preview_walk().unwrap(), None);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn gc_preview_cursor_cycle_hits_page_cap_not_advance_assertion() {
        let path = ceremony_test_dir();
        let store =
            engram_store::EngramStore::open(&ceremony_test_storage_descriptor(&path)).unwrap();
        let calls = std::cell::Cell::new(0u8);
        let error = gc_preview_pages_with(
            &store,
            GcPreviewWalkLimits {
                slice_budget: std::time::Duration::from_secs(60),
                page_cap: 4,
            },
            |cursor, previous| {
                let call = calls.get().saturating_add(1);
                calls.set(call);
                assert!(call <= 4, "cursor cycle escaped the configured page cap");
                let next = match cursor {
                    None => [0xA; 16],
                    Some(value) if value == [0xA; 16] => [0xB; 16],
                    Some(value) if value == [0xB; 16] => [0xC; 16],
                    Some(value) if value == [0xC; 16] => [0xA; 16],
                    Some(other) => panic!("unexpected cursor {}", hex16(&other)),
                };
                Ok(gc_preview_test_page(
                    [call; 16],
                    Some(next),
                    false,
                    99,
                    2,
                    [8; 32],
                    previous,
                ))
            },
            || std::time::Duration::ZERO,
        )
        .unwrap_err();

        assert!(error.contains("page cap hit"), "{error}");
        assert!(!error.contains("did not advance"), "{error}");
        assert_eq!(calls.get(), 4);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn gc_preview_cursor_repeat_hits_advance_assertion_before_page_cap() {
        let path = ceremony_test_dir();
        let store =
            engram_store::EngramStore::open(&ceremony_test_storage_descriptor(&path)).unwrap();
        let calls = std::cell::Cell::new(0u8);
        let error = gc_preview_pages_with(
            &store,
            GcPreviewWalkLimits {
                slice_budget: std::time::Duration::from_secs(60),
                page_cap: 4,
            },
            |cursor, previous| {
                calls.set(calls.get().saturating_add(1));
                let next = match cursor {
                    None => [0xA; 16],
                    Some(value) if value == [0xA; 16] => [0xA; 16],
                    Some(other) => panic!("unexpected cursor {}", hex16(&other)),
                };
                Ok(gc_preview_test_page(
                    [calls.get(); 16],
                    Some(next),
                    false,
                    99,
                    3,
                    [9; 32],
                    previous,
                ))
            },
            || std::time::Duration::ZERO,
        )
        .unwrap_err();

        assert!(error.contains("cursor did not advance"), "{error}");
        assert!(error.contains("pages_fetched=2"), "{error}");
        assert!(!error.contains("page cap hit"), "{error}");
        assert_eq!(calls.get(), 2);
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    /// A walk that slices TWICE, which is the only shape where the slice-local
    /// figures and the cumulative totals must differ. The first slice has no
    /// baseline so both scopes coincide there; on the SECOND slice the totals
    /// carry the first slice's work and the slice figures must not. Without this,
    /// an implementation that reports totals in the slice fields passes every
    /// existing test, and the sliced log line silently invites a reader to
    /// compare an accumulated elapsed against a per-slice budget -- which is
    /// exactly the false overrun reading it was renamed to prevent.
    #[test]
    fn a_second_slice_reports_its_own_pages_not_the_running_total() {
        let path = ceremony_test_dir();
        let descriptor = ceremony_test_storage_descriptor(&path);
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        // Six pages against a two-page-per-slice budget: slice one takes pages
        // 1-2, slice two takes 3-4, so the second slice's own count is 2 while
        // the running total is 4.
        let run = |slice_pages_budget: u64| {
            let clock = std::cell::Cell::new(0u64);
            gc_preview_pages_with(
                &store,
                GcPreviewWalkLimits {
                    slice_budget: std::time::Duration::from_millis(10),
                    page_cap: 32,
                },
                |cursor, previous| {
                    clock.set(clock.get().saturating_add(6));
                    Ok(linear_gc_preview_test_page(
                        cursor, previous, 6, 4, [0xB7; 32],
                    ))
                },
                || std::time::Duration::from_millis(clock.get()),
            )
            .map(|outcome| (outcome, slice_pages_budget))
        };

        let (first, _) = run(2).unwrap();
        let first_total = match first {
            GcPreviewWalkOutcome::Sliced {
                pages_fetched,
                slice_pages,
                ..
            } => {
                assert_eq!(
                    slice_pages, pages_fetched,
                    "a first slice has no baseline, so its own count IS the total"
                );
                pages_fetched
            }
            other => panic!("first walk should slice, got {other:?}"),
        };

        let (second, _) = run(2).unwrap();
        match second {
            GcPreviewWalkOutcome::Sliced {
                pages_fetched,
                slice_pages,
                slice_elapsed_ms,
                elapsed_ms,
                ..
            } => {
                assert!(
                    pages_fetched > first_total,
                    "the total must carry the first slice's work: {pages_fetched} vs {first_total}"
                );
                assert_eq!(
                    slice_pages,
                    pages_fetched - first_total,
                    "the slice figure must be this slice's own pages, not the running total"
                );
                assert!(
                    slice_elapsed_ms < elapsed_ms,
                    "a resumed slice's own elapsed must be less than the accumulated total: \
                     slice {slice_elapsed_ms} vs total {elapsed_ms}"
                );
            }
            other => panic!("second walk should also slice, got {other:?}"),
        }
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn gc_preview_resumes_durable_cursor_and_fetches_each_page_once_across_two_slices() {
        let path = ceremony_test_dir();
        let descriptor = ceremony_test_storage_descriptor(&path);
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        let requests = std::cell::RefCell::new(Vec::new());
        let first_clock = std::cell::Cell::new(0u64);
        let first = gc_preview_pages_with(
            &store,
            GcPreviewWalkLimits {
                slice_budget: std::time::Duration::from_millis(10),
                page_cap: 8,
            },
            |cursor, previous| {
                requests.borrow_mut().push(cursor);
                first_clock.set(first_clock.get().saturating_add(6));
                Ok(linear_gc_preview_test_page(
                    cursor, previous, 4, 4, [0xA4; 32],
                ))
            },
            || std::time::Duration::from_millis(first_clock.get()),
        )
        .unwrap();
        match first {
            GcPreviewWalkOutcome::Sliced {
                pages_fetched,
                cursor,
                slice_pages,
                ..
            } => {
                assert_eq!(pages_fetched, 2);
                assert_eq!(cursor, [2; 16]);
                // On a FIRST slice the totals and the slice figures coincide, so
                // this arm cannot tell them apart. It is asserted anyway as the
                // control: the second slice below is where they must diverge, and
                // without this arm a bug that reports totals as slice figures
                // would still pass there by accident on a one-slice walk.
                assert_eq!(
                    slice_pages, 2,
                    "a first slice's own pages equal the total, having no baseline"
                );
            }
            other => panic!("first walk should slice, got {other:?}"),
        }

        // Reopening the SQLite store proves the boundary is process-durable,
        // not an in-memory cursor accidentally shared by the two calls.
        drop(store);
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        let second_clock = std::cell::Cell::new(0u64);
        let second = gc_preview_pages_with(
            &store,
            GcPreviewWalkLimits {
                slice_budget: std::time::Duration::from_millis(10),
                page_cap: 8,
            },
            |cursor, previous| {
                requests.borrow_mut().push(cursor);
                second_clock.set(second_clock.get().saturating_add(6));
                Ok(linear_gc_preview_test_page(
                    cursor, previous, 4, 4, [0xA4; 32],
                ))
            },
            || std::time::Duration::from_millis(second_clock.get()),
        )
        .unwrap();
        match second {
            GcPreviewWalkOutcome::Complete(rows, page) => {
                assert_eq!(rows.len(), 4);
                assert_eq!(page.sweep_epoch, 4);
            }
            other => panic!("second walk should finish, got {other:?}"),
        }
        assert_eq!(
            requests.into_inner(),
            vec![None, Some([1; 16]), Some([2; 16]), Some([3; 16])],
            "two slices must fetch exactly the same pages as one uninterrupted walk"
        );
        store.clear_gc_preview_walk().unwrap();
        let completed = store.latest_gc_preview_completed_ms().unwrap().unwrap();
        assert!(!gc_preview_walk_due(&store, completed).unwrap());
        assert!(gc_preview_walk_due(
            &store,
            completed + u64::try_from(GC_PREVIEW_COMPLETED_WALK_INTERVAL.as_millis()).unwrap()
        )
        .unwrap());
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[tokio::test]
    async fn cancelled_scheduler_waiter_keeps_join_handle_as_single_flight_state() {
        let state = Arc::new(EngramState::default());
        let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let task_calls = Arc::clone(&calls);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let handle = tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            task_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(json!({"completed": true}))
        });
        *state.gc_d_task.lock().await = Some(handle);

        let waiting_state = Arc::clone(&state);
        let waiter =
            tokio::spawn(async move { run_scheduler_gc_d_single_flight(&waiting_state).await });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert!(state.gc_d_task.lock().await.is_some());

        release_tx.send(()).unwrap();
        let outcome = run_scheduler_gc_d_single_flight(&state)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(outcome, json!({"completed": true}));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(state.gc_d_task.lock().await.is_none());
    }

    #[test]
    fn changed_snapshot_digest_or_sweep_epoch_discards_stale_gc_preview_cursor() {
        for (fresh_epoch, fresh_digest) in [(5u64, [0xB5; 32]), (6u64, [0xA5; 32])] {
            let path = ceremony_test_dir();
            let store =
                engram_store::EngramStore::open(&ceremony_test_storage_descriptor(&path)).unwrap();
            let seed_clock = std::cell::Cell::new(0u64);
            let seed = gc_preview_pages_with(
                &store,
                GcPreviewWalkLimits {
                    slice_budget: std::time::Duration::from_millis(5),
                    page_cap: 8,
                },
                |cursor, previous| {
                    seed_clock.set(6);
                    Ok(linear_gc_preview_test_page(
                        cursor, previous, 3, 5, [0xA5; 32],
                    ))
                },
                || std::time::Duration::from_millis(seed_clock.get()),
            )
            .unwrap();
            assert!(matches!(seed, GcPreviewWalkOutcome::Sliced { .. }));

            let requests = std::cell::RefCell::new(Vec::new());
            let restart_clock = std::cell::Cell::new(0u64);
            let restarted = gc_preview_pages_with(
                &store,
                GcPreviewWalkLimits {
                    slice_budget: std::time::Duration::from_millis(5),
                    page_cap: 8,
                },
                |cursor, previous| {
                    requests.borrow_mut().push(cursor);
                    restart_clock.set(restart_clock.get().saturating_add(3));
                    Ok(linear_gc_preview_test_page(
                        cursor,
                        previous,
                        3,
                        fresh_epoch,
                        fresh_digest,
                    ))
                },
                || std::time::Duration::from_millis(restart_clock.get()),
            )
            .unwrap();
            match restarted {
                GcPreviewWalkOutcome::Sliced {
                    pages_fetched,
                    cursor,
                    ..
                } => {
                    assert_eq!(pages_fetched, 1);
                    assert_eq!(cursor, [1; 16]);
                }
                other => panic!("changed identity should restart then slice, got {other:?}"),
            }
            assert_eq!(
                requests.into_inner(),
                vec![Some([1; 16]), None],
                "the stale resumed response must be discarded before page one restarts"
            );
            let persisted = store.gc_preview_walk().unwrap().unwrap();
            assert_eq!(persisted.sweep_epoch, fresh_epoch);
            assert_eq!(persisted.snapshot_digest, fresh_digest);
            assert_eq!(persisted.pages_fetched, 1);
            drop(store);
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn saturation_status_renders_insufficient_data_as_unknown_not_zero() {
        let rows = [engram_store::GenerationRow {
            device_seq: 1,
            pub_id: [1; 16],
            commit_hash: [2; 32],
            manifest_object_id: [3; 16],
            key_epoch: 0,
            chunk_policy: engram_store::ChunkPolicy::ContentDefined,
            entry_count: 1,
            staged_bytes: 100,
            uploaded_bytes: None,
            uploaded_objects: None,
            created_at: 1,
            published: true,
        }];
        assert_eq!(
            saturation_status(&rows, false, None, None),
            json!({
                "state": "unknown",
                "saturationRatio": null,
                "uploadedObjects": null,
                "manifestObjects": null,
                "uploadedBytes": null,
                "stagedBytes": null,
                "intervalSeconds": null,
                "intervalTrend": "unknown",
                "sampleCount": 0,
            })
        );
    }

    #[test]
    fn saturation_classification_reports_saturated_and_gated_states() {
        let samples = [
            engram_core::saturation::GenerationMeasurement {
                captured_at: 0,
                uploaded_objects: Some(28),
                manifest_objects: Some(100),
                ..Default::default()
            },
            engram_core::saturation::GenerationMeasurement {
                captured_at: 100,
                uploaded_objects: Some(41),
                manifest_objects: Some(100),
                ..Default::default()
            },
            engram_core::saturation::GenerationMeasurement {
                captured_at: 300,
                uploaded_objects: Some(92),
                manifest_objects: Some(100),
                ..Default::default()
            },
        ];
        assert_eq!(
            engram_core::saturation::classify(&samples, false).state,
            engram_core::saturation::SaturationState::Saturated
        );
        assert_eq!(
            engram_core::saturation::classify(&samples, true).state,
            engram_core::saturation::SaturationState::Gated
        );
    }

    #[test]
    fn saturation_status_does_not_fallback_when_latest_manifest_is_swept() {
        let (path, state) = three_published_generations();
        let mut rows = state
            .store
            .as_ref()
            .unwrap()
            .list_published_generations()
            .unwrap();
        for (index, row) in rows.iter_mut().enumerate() {
            row.created_at = (index as u64) * 100;
            row.staged_bytes = 100;
            row.uploaded_bytes = Some(92);
        }
        let latest = rows.last().unwrap();
        std::fs::remove_dir_all(path.join("staging").join(hex16(&latest.pub_id))).unwrap();
        let ks = state.enrollment().unwrap();
        let kf = state.keystore.as_ref().unwrap();
        let report = saturation_status(&rows, false, Some(kf), Some(&ks));
        assert_eq!(report["state"], "unknown");
        assert_eq!(report["saturationRatio"], serde_json::Value::Null);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn saturation_status_uses_swept_history_when_latest_manifest_is_readable() {
        let (path, state) = three_published_generations();
        let mut rows = state
            .store
            .as_ref()
            .unwrap()
            .list_published_generations()
            .unwrap();
        let row_count = rows.len();
        for (index, row) in rows.iter_mut().enumerate() {
            row.created_at = (index as u64) * 100;
            row.staged_bytes = 100;
            row.uploaded_bytes = Some(92);
            assert!(
                index == row_count - 1 || !path.join("staging").join(hex16(&row.pub_id)).exists(),
                "older published staging must be swept"
            );
        }
        let ks = state.enrollment().unwrap();
        let kf = state.keystore.as_ref().unwrap();
        assert!(
            manifest_object_count(rows.last().unwrap(), kf, &ks).is_some(),
            "latest staging must contain a readable manifest"
        );
        let report = saturation_status(&rows, false, Some(kf), Some(&ks));
        assert!(
            report["state"] == "healthy" || report["state"] == "saturated",
            "readable latest plus swept history must remain classifiable: {report}"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The enrollment adopts the CKCRED account identity: the JWT sub is
    /// the source of the crypto account id, in both prod (ULID) and dev
    /// fixture (hex) encodings, and garbage fails closed.
    #[test]
    fn account_identity_is_adopted_from_jwt_sub() {
        let payload = |sub: &str| {
            let body = serde_json::json!({ "sub": sub }).to_string();
            format!("h.{}.s", engram_core::jwt::b64url_encode(body.as_bytes()))
        };
        // Prod shape: a production-format ULID decodes to 16 raw bytes
        // and round-trips through the encoder.
        let ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let adopted = account_id_from_jwt_sub(&payload(ulid)).unwrap();
        assert_eq!(engram_core::ulid::encode(adopted), ulid);
        // Dev fixture shape: 32-char hex round-trips.
        let adopted = account_id_from_jwt_sub(&payload(&"ab".repeat(16))).unwrap();
        assert_eq!(adopted, [0xAB; 16]);
        // A malformed sub (the CKCRED sample fixture's fake, which is 27
        // chars and contains excluded letters) is refused.
        assert!(account_id_from_jwt_sub(&payload("01SAMPLEACCOUNTID0000000000")).is_err());
        assert!(account_id_from_jwt_sub("not-a-jwt").is_err());
    }

    /// V18 complete-intent binding (audit #5): two publications that
    /// differ ONLY in their expected head must produce DIFFERENT intent
    /// digests — the old stub hashed only {uploads, pins, commit_hash}
    /// and collided them, letting a retry bind a different head under a
    /// reserved pub_id. This test would FAIL against the old stub.
    #[test]
    fn complete_intent_binds_expected_head() {
        let upload_set = vec![([1u8; 16], 100u64), ([2u8; 16], 200u64)];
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

        let d_a = complete_intent(&upload_set, &pins, manifest, commit, 0, &head_a).digest();
        let d_b = complete_intent(&upload_set, &pins, manifest, commit, 0, &head_b).digest();
        assert_ne!(d_a, d_b, "different expected heads must not collide");

        // And it matches engram-core's canonical digest over the same
        // fields (module and gateway model bind identically).
        let intent = complete_intent(&upload_set, &pins, manifest, commit, 0, &head_a);
        assert_eq!(intent.digest(), d_a);
        // A first publication (no predecessor) is stable and distinct
        // from any predecessor-bound one.
        let d_first = complete_intent(&upload_set, &pins, manifest, commit, 0, &None).digest();
        assert_ne!(d_first, d_a);
    }

    /// Drive the real channel-0 handler and assert its store-backed health
    /// metrics rather than a hardcoded startup string.
    #[tokio::test]
    async fn health_check_returns_store_backed_state() {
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

        let state = Arc::new(EngramState::default());
        state.active_run.store(
            RunKind::Backup.metric_code(),
            std::sync::atomic::Ordering::Release,
        );
        handle_control_request(frame, &tx, &state).await.unwrap();

        let response = rx.try_recv().expect("a response frame was sent");
        assert_eq!(response.header.ty, FrameType::Response);
        assert_eq!(response.header.corr, 42);
        let body: ModuleControlResponse = serde_json::from_slice(&response.body).unwrap();
        let ModuleControlResponse::HealthCheck {
            status, metrics, ..
        } = body
        else {
            panic!("expected a HealthCheck response");
        };
        assert_eq!(status, HealthStatus::Ok);
        let metrics = metrics.expect("metrics present");
        assert_eq!(metrics["enrolled"], json!(false));
        assert_eq!(metrics["capturesRunning"], json!(1));
        assert_eq!(metrics["stagedUnpublished"], json!(0));
        // The counters are a snapshot, so the probe reports how old they
        // are: a reader seeing a large age knows to ask backup.status
        // rather than reading the frozen numbers as current.
        assert!(
            metrics["snapshotAgeMs"].is_u64(),
            "health metrics must carry the snapshot age: {metrics}"
        );
    }

    /// A module held by the backpressure gate is responsive and has stopped
    /// backing anything up. Health must distinguish that from healthy: it
    /// read `ok` for 6.6 hours on 2026-07-26 while captures were halted, and
    /// the raw count cannot carry the distinction — a reader has to already
    /// know the cap to tell that 3 means stopped while 2 means fine.
    ///
    /// Both arms run against one fixture so the backlog depth is the only
    /// variable. Without the below-cap arm, the halted assertion could pass
    /// on a module that was degraded for some unrelated reason.
    /// The case that stopped production captures for four hours: a PageDb slice
    /// deduped against an earlier generation names a slab staged under THAT
    /// generation's pub_id. Searching only the current generation's directory
    /// cannot find it, the dedup rebuild reports the slab unavailable, and the
    /// capture guard then refuses every capture.
    ///
    /// The three arms share one directory layout so the only variable is WHERE
    /// the bytes sit. The absent arm is the control: without it, a helper that
    /// returned some fixed value would satisfy both positive arms.
    #[test]
    fn staged_object_lookup_reaches_a_sibling_generation_directory() {
        let root = ceremony_test_dir();
        let staging_root = root.join("staging");
        let own = staging_root.join("aa".repeat(16));
        let sibling = staging_root.join("bb".repeat(16));
        std::fs::create_dir_all(&own).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        std::fs::write(own.join("1111"), b"own-generation-slab").unwrap();
        std::fs::write(sibling.join("2222"), b"earlier-generation-slab").unwrap();

        assert_eq!(
            read_staged_object(&own, &staging_root, "1111").as_deref(),
            Some(b"own-generation-slab".as_slice()),
            "an object in this generation's own directory must resolve"
        );
        assert_eq!(
            read_staged_object(&own, &staging_root, "2222").as_deref(),
            Some(b"earlier-generation-slab".as_slice()),
            "a slab published by an earlier generation must resolve from its sibling directory"
        );
        assert!(
            read_staged_object(&own, &staging_root, "3333").is_none(),
            "an object staged nowhere must stay absent rather than resolving to something"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn health_reports_degraded_only_when_the_backpressure_gate_halts_capture() {
        let (path, state) = ceremony_test_state();
        let store = state.store.as_ref().expect("fixture store");
        let stage = |seq: u64| {
            store
                .record_generation(
                    store.reserve_generation().expect("reserve a generation"),
                    [seq as u8; 16],
                    [seq as u8; 32],
                    [seq as u8; 16],
                    0,
                    engram_store::ChunkPolicy::ContentDefined,
                    1,
                    1,
                )
                .expect("stage a generation");
        };

        // Below the cap: behind, but the scheduler still captures.
        for seq in 1..BACKPRESSURE_CAPTURE_LIMIT {
            stage(seq);
        }
        state.refresh_health_cache();
        let (status, detail, metrics) = state.health_report();
        assert_eq!(
            status,
            HealthStatus::Ok,
            "a drainable backlog is not degraded: {detail}"
        );
        assert_eq!(metrics["captureHalted"], json!(false));

        // At the cap the scheduler stops capturing, so health must say so.
        stage(BACKPRESSURE_CAPTURE_LIMIT);
        state.refresh_health_cache();
        let (status, detail, metrics) = state.health_report();
        assert_eq!(
            status,
            HealthStatus::Degraded,
            "capture halted must not report ok: {detail}"
        );
        assert_eq!(metrics["captureHalted"], json!(true));
        assert!(
            detail.contains("capture=HALTED"),
            "the detail must name the halt in words, got {detail}"
        );

        // A run of ANY kind holds the scheduler, so the counters above go stale
        // while the surface stays truthful about the process being alive. The
        // detail must say WHY the tick is old: a stale gauge under a bare `ok` is
        // read as "nothing is happening" when the real answer is "a publish is
        // running". Publish is used deliberately rather than Backup, because the
        // `capturesRunning` metric is Backup-only and reads 0 during a publish --
        // which is exactly the case that produced the silent stale gauge.
        // The reverse map is a second spelling of metric_code, so it can drift
        // silently: a wrong name sends a reader after the wrong subsystem, which
        // is worse than no name. Pin every variant against its own code.
        for kind in [
            RunKind::Backup,
            RunKind::Publish,
            RunKind::Restore,
            RunKind::GarbageCollection,
            RunKind::Rescue,
            RunKind::WalRecovery,
        ] {
            let name = RunKind::name_for_metric_code(kind.metric_code());
            assert_ne!(
                name, "unknown",
                "{kind:?} has a metric code the reverse map does not name"
            );
        }

        assert!(
            !detail.contains("tick=DEFERRED"),
            "no run is active, so nothing defers the tick: {detail}"
        );
        state.active_run.store(
            RunKind::Publish.metric_code(),
            std::sync::atomic::Ordering::Release,
        );
        let (_, detail, metrics) = state.health_report();
        assert!(
            detail.contains("tick=DEFERRED"),
            "a publish holding the guard must be named in the detail, got {detail}"
        );
        assert_eq!(
            metrics["capturesRunning"],
            json!(0),
            "capturesRunning is Backup-only: it cannot report a publish, which is why \
             the detail carries the cause instead"
        );
        state
            .active_run
            .store(0, std::sync::atomic::Ordering::Release);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The health snapshot's reported age grows with real time and resets
    /// when the cache is recomputed, so a stale gauge announces itself
    /// instead of looking current. Non-vacuous: it fails if the age is
    /// hard-coded or the refresh stops restamping.
    #[test]
    fn health_snapshot_age_tracks_staleness_and_resets_on_refresh() {
        let state = EngramState::default();
        state.refresh_health_cache();
        std::thread::sleep(std::time::Duration::from_millis(30));
        let (_, _, aged) = state.health_report();
        let aged_ms = aged["snapshotAgeMs"].as_u64().expect("age reported");
        assert!(
            aged_ms >= 25,
            "a snapshot left to sit must report its age, got {aged_ms}ms"
        );
        state.refresh_health_cache();
        let (_, _, fresh) = state.health_report();
        let fresh_ms = fresh["snapshotAgeMs"].as_u64().expect("age reported");
        assert!(
            fresh_ms < aged_ms,
            "recomputing the cache must restamp it: {fresh_ms}ms is not below {aged_ms}ms"
        );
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

        handle_management_request(req(BACKUP_STATUS_OP, 1), &tx, &state)
            .await
            .unwrap();
        let response = rx.try_recv().unwrap();
        assert_eq!(response.header.ty, FrameType::Response);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["result"]["enrolled"], json!(false));
        assert_eq!(body["result"]["stage"]["backup"], json!("not_enrolled"));

        handle_management_request(req(BACKUP_RUN_OP, 2), &tx, &state)
            .await
            .unwrap();
        let err = rx.try_recv().unwrap();
        assert_eq!(err.header.ty, FrameType::Error);
        let body: ErrorBody = serde_json::from_slice(&err.body).unwrap();
        assert_eq!(body.code, "not_enrolled");

        handle_management_request(req("bogus.op", 3), &tx, &state)
            .await
            .unwrap();
        let err = rx.try_recv().unwrap();
        assert_eq!(err.header.ty, FrameType::Error);
        let body: ErrorBody = serde_json::from_slice(&err.body).unwrap();
        assert_eq!(body.code, "unknown_method");
    }

    #[test]
    fn status_derives_rechunk_marker_until_fixed_policy_publishes() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let store = state.store.as_ref().unwrap();
        let record = |fill: u8, policy| {
            store
                .record_generation(
                    store.reserve_generation().unwrap(),
                    [fill; 16],
                    [fill; 32],
                    [fill.wrapping_add(1); 16],
                    0,
                    policy,
                    1,
                    0,
                )
                .unwrap()
        };

        let first = record(1, engram_store::ChunkPolicy::ContentDefined);
        store.complete_publication(first, 0, 0, 1, [1; 16]).unwrap();
        let same_policy = record(2, engram_store::ChunkPolicy::ContentDefined);
        let same_status = state.status(&json!({}));
        assert!(
            same_status["lastGeneration"].get("rechunkReason").is_none(),
            "matching policies must not report a rechunk marker"
        );
        store
            .complete_publication(same_policy, 0, 0, 2, [2; 16])
            .unwrap();

        let transition = record(3, engram_store::ChunkPolicy::Fixed256K);
        let pending_status = state.status(&json!({}));
        let reason = pending_status["lastGeneration"]["rechunkReason"]
            .as_str()
            .expect("a pending policy change must explain itself");
        assert_eq!(
            reason,
            "chunk boundary policy changed (cdc -> fixed-256k); one full re-upload is expected, then dedup resumes"
        );

        store
            .complete_publication(transition, 0, 0, 3, [3; 16])
            .unwrap();
        let published_status = state.status(&json!({}));
        assert!(
            published_status["lastGeneration"]
                .get("rechunkReason")
                .is_none(),
            "publishing the new policy must clear the derived marker"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// `backup.status` performs several independent cloud reads. Each
    /// `CloudTarget` it builds mints its own worker token, so building one per
    /// read made a single status call cost six mints plus a chain download and
    /// took 193 seconds against the live account — long enough that the only
    /// operator surface read as a transport failure whenever the module was
    /// busy. The reads must stay live (status reports what the cloud actually
    /// holds, so none of it may be cached); what must not repeat is the
    /// credential.
    ///
    /// Both bounds are asserted, and the lower one is what makes the upper one
    /// meaningful: a status call that reached the cloud must mint at least
    /// once, so "exactly one" alone would also pass on a status that never
    /// talked to the cloud at all. A `params` shape that suppresses cloud
    /// construction produces precisely that, and it looks identical to a
    /// perfectly shared target.
    /// The inventory walk gates GC and takes hours across ~52 slices, so an
    /// operator needs to tell "progressing" from "wedged at page 45". Before
    /// this the only way to know was to open the SQLite file directly, which is
    /// how the resumption after an unplanned restart had to be verified.
    ///
    /// Two arms over one fixture. The absent arm is the control and it carries
    /// the real risk: reporting zeroes for a walk that has never run would make
    /// "not started" and "started, no progress" identical, which is the
    /// unmeasured-versus-measured-zero confusion this store has been bitten by
    /// before.
    #[test]
    fn status_reports_inventory_walk_progress_and_absence() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let params = json!({ "workerUrl": cloud.base_url.clone() });

        // Control: no walk banked yet.
        let status = state.status(&params);
        assert_eq!(
            status["gc"]["configured"],
            json!(true),
            "control: the status call must have reached the cloud at all"
        );
        // Name the arm. Both the success and error arms of the gc block carry
        // previewWalk, so an assertion about the field cannot tell which one
        // produced it -- and a fixture whose cloud read fails would exercise
        // only the error arm while looking like full coverage. Removing the
        // field from the success arm left this test green, which is how the
        // ambiguity surfaced.
        let arm_error = status["gc"]["error"].as_str();
        assert!(
            arm_error.is_none(),
            "this test must exercise the SUCCESS arm; the cloud read failed with: {arm_error:?}"
        );
        assert!(
            status["gc"]["previewWalk"].is_null(),
            "a walk that has never run must report absent, not a zeroed walk: {}",
            status["gc"]["previewWalk"]
        );

        // Bank a walk exactly as the production slice does.
        state
            .store
            .as_ref()
            .expect("store")
            .append_gc_preview_page(
                &engram_store::GcPreviewWalkRow {
                    sweep_epoch: 14,
                    snapshot_digest: [0x11; 32],
                    next_cursor: Some([0xAB; 16]),
                    previous_page_digest: [0x22; 32],
                    // Page 1: the writer enforces walk continuity (a page may
                    // only follow its predecessor), so a fixture cannot jump to
                    // an arbitrary page number. That refusal is the walk's own
                    // guarantee that a resumed walk cannot skip a page.
                    pages_fetched: 1,
                    rows_fetched: 256,
                    elapsed_ms: 186_755,
                    updated_at_ms: 1_786_407_273_581,
                },
                b"{\"rows\":[]}",
                None,
            )
            .expect("bank a walk");

        let status = state.status(&params);
        let walk = &status["gc"]["previewWalk"];
        assert_eq!(walk["pagesFetched"], json!(1), "walk progress must surface");
        assert_eq!(walk["rowsFetched"], json!(256));
        assert_eq!(
            walk["sweepEpoch"],
            json!(14),
            "the epoch distinguishes a resumed walk from a restarted one"
        );
        assert_eq!(
            walk["terminal"],
            json!(false),
            "a walk holding a cursor is not terminal"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn status_mints_one_worker_token_for_all_of_its_cloud_reads() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);

        let status = state.status(&json!({ "workerUrl": cloud.base_url.clone() }));
        assert_eq!(
            status["gc"]["configured"],
            json!(true),
            "control: the status call must have reached the cloud at all"
        );
        let mints = cloud.mint_count();
        assert!(
            mints >= 1,
            "control: a cloud-reaching status must mint at least once, got {mints}"
        );
        assert_eq!(
            mints, 1,
            "every cloud read in status must share one target, so exactly one \
             worker token is minted; got {mints}"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn session_admit_reuses_one_worker_target_for_active_wal() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let session_ref = [0x4F; 16];
        state
            .store
            .as_ref()
            .unwrap()
            .put_lease_state(&engram_store::LeaseRow {
                session_ref,
                state: engram_store::LeaseState::Active,
                classification_blob: None,
                classification_term: Some(3),
                classification_token_hash: Some([0x51; 32]),
                classification_cloud_durable: Some(true),
                pub_ok: engram_store::LeasePubOk::Ok,
                last_token_hash: Some([0x51; 32]),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: Some(session_wall_now_ms().saturating_add(30_000)),
            })
            .unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        cloud.expire_account_jwt();
        for _ in 0..2 {
            cloud.queue_session_status(
                200,
                json!({
                    "term": 3,
                    "expiryDoMs": session_wall_now_ms().saturating_add(30_000),
                }),
            );
        }

        let result = state
            .session_admit(&json!({
                "sessionRef": hex16(&session_ref),
                "workerUrl": cloud.base_url.clone(),
                "walBytes": "0102",
            }))
            .unwrap();

        assert_eq!(result["admittedWalSeq"], json!(1));
        assert_eq!(
            cloud.session_status_request_count(),
            2,
            "both live status reads must use the operation's worker-authenticated target"
        );
        let mints = cloud.mint_count();
        assert!(
            mints >= 1,
            "control: active WAL admission must reach worker-token minting, got {mints}"
        );
        assert!(
            mints <= 1,
            "one admission must reuse one worker token across its cloud reads, got {mints} mints"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn session_admit_skips_dead_account_state_but_keeps_expiry_read() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let session_ref = [0x50; 16];
        state
            .store
            .as_ref()
            .unwrap()
            .put_lease_state(&engram_store::LeaseRow {
                session_ref,
                state: engram_store::LeaseState::Active,
                classification_blob: None,
                classification_term: Some(3),
                classification_token_hash: Some([0x51; 32]),
                classification_cloud_durable: Some(true),
                pub_ok: engram_store::LeasePubOk::Ok,
                last_token_hash: Some([0x51; 32]),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: Some(session_wall_now_ms().saturating_add(30_000)),
            })
            .unwrap();
        // With no control chain, worker-token minting fails before the writer's
        // generation lookup. The queued session status still lets admission check
        // lease expiry, so this call needs one status read and no account-state read.
        let cloud = SimCloud::new(Vec::new());
        cloud.queue_session_status(
            200,
            json!({"expiryDoMs": session_wall_now_ms().saturating_add(30_000)}),
        );
        let result = state
            .session_admit(&json!({
                "sessionRef": hex16(&session_ref),
                "workerUrl": cloud.base_url.clone(),
                "accountJwt": "sim-test-jwt",
            }))
            .unwrap();

        assert_eq!(
            result["classification"]["cloudDurable"],
            json!(true),
            "removing the dead entitlement probe must not change normal admission classification"
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .get_lease_state(session_ref)
                .unwrap()
                .unwrap()
                .pub_ok,
            engram_store::LeasePubOk::Ok,
            "removing the dead probe must not change the persisted publication axis"
        );
        assert_eq!(
            cloud.state_request_count(),
            0,
            "session admission must not request the account-wide state view"
        );
        let status_requests = cloud.session_status_request_count();
        assert!(
            status_requests >= 1,
            "control: admission must still check the server lease expiry"
        );
        assert_eq!(
            status_requests, 1,
            "admission must issue exactly one session-status expiry check"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn session_scheduler_tick_uses_narrow_reseed_status_with_zero_sessions() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        cloud.set_generation(7);
        let target = cloud::CloudTarget::new(cloud.base_url.clone(), "sim-test-jwt".into(), None);

        state.session_scheduler_tick_with_target(&target);

        assert_eq!(
            cloud.session_reseed_status_request_count(),
            1,
            "the empty-session tick must still check the reseed fence once"
        );
        assert_eq!(
            cloud.state_request_count(),
            0,
            "an available narrow route must avoid the full account state view"
        );

        drop(target);
        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn session_scheduler_narrow_404_falls_back_and_attests_empty_root_set() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        cloud.set_generation(7);
        cloud.set_session_index_incomplete(true);
        cloud.set_session_reseed_status_available(false);
        let target = cloud::CloudTarget::new(cloud.base_url.clone(), "sim-test-jwt".into(), None);

        state.session_scheduler_tick_with_target(&target);

        assert_eq!(
            cloud.session_reseed_status_request_count(),
            1,
            "the module must try the narrow route before falling back"
        );
        assert_eq!(
            cloud.session_roots_attest_count(),
            1,
            "a zero-session device still owes an empty-root attestation after fallback"
        );
        assert!(
            cloud.state_request_count() >= 1,
            "a 404 narrow route must fall back to the deployed /state contract"
        );

        drop(target);
        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn session_scheduler_tick_drives_leases_with_post_attestation_generation() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let session_ref = [0x51; 16];
        state
            .store
            .as_ref()
            .unwrap()
            .put_lease_state(&engram_store::LeaseRow {
                session_ref,
                state: engram_store::LeaseState::Active,
                classification_blob: None,
                classification_term: Some(3),
                classification_token_hash: Some([0x52; 32]),
                classification_cloud_durable: Some(true),
                pub_ok: engram_store::LeasePubOk::Ok,
                last_token_hash: Some([0x52; 32]),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: Some(session_wall_now_ms().saturating_add(30_000)),
            })
            .unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        cloud.set_generation(41);
        cloud.set_session_index_incomplete(true);
        let target = cloud::CloudTarget::new(cloud.base_url.clone(), "sim-test-jwt".into(), None);

        state.session_scheduler_tick_with_target(&target);

        assert_eq!(
            cloud.session_roots_attest_count(),
            1,
            "an incomplete session index must still be attested"
        );
        assert_eq!(
            cloud.lease_generations(),
            vec![42],
            "lease renewal must use the generation after attestation mutates account state"
        );

        drop(target);
        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Every arm starts with the same failed renewal send and differs only in
    /// signed readback. Driving the production scheduler entry is essential:
    /// a driver-only test would not catch an Active-only scheduler filter that
    /// leaves the durable Uncertain recovery transition unreachable.
    #[test]
    fn session_scheduler_reconciles_failed_renewals_and_durable_deadlines() {
        fn active_row(session_ref: [u8; 16], term: u64) -> engram_store::LeaseRow {
            engram_store::LeaseRow {
                session_ref,
                state: engram_store::LeaseState::Active,
                classification_blob: None,
                classification_term: Some(term),
                classification_token_hash: Some([0x62; 32]),
                classification_cloud_durable: Some(true),
                pub_ok: engram_store::LeasePubOk::Ok,
                last_token_hash: Some([0x62; 32]),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: Some(session_wall_now_ms().saturating_add(30_000)),
            }
        }

        fn status(holder: [u8; 16], term: u64, expiry_do_ms: u64) -> serde_json::Value {
            json!({
                "term": term,
                "holder": hex16(&holder),
                "expiryDoMs": expiry_do_ms,
                "currentAcquireId": null,
                "tokenSeq": 0,
                "currentBlobB3": hex32(&[0; 32]),
            })
        }

        // ARM 1: the renewal landed and only its response was lost. An expiry
        // beyond the durable deadline restores Active, so the writer runs on
        // this tick and remains schedulable on the next one.
        {
            let (path, state) = ceremony_test_state();
            state.enroll(&json!({"localOnly": true})).unwrap();
            let ks = state.enrollment().unwrap();
            let store = state.store.as_ref().unwrap();
            let session_ref = [0x61; 16];
            store.put_lease_state(&active_row(session_ref, 3)).unwrap();
            let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
            cloud.set_generation(7);
            let target =
                cloud::CloudTarget::new(cloud.base_url.clone(), "sim-test-jwt".into(), None);
            cloud.queue_session_status(200, status(ks.device_pseudonym, 3, u64::MAX / 4));

            state.session_scheduler_tick_with_target(&target);
            let first = store.get_lease_state(session_ref).unwrap().unwrap();
            assert_eq!(first.state, engram_store::LeaseState::Active);
            assert_eq!(first.renewal_deadline_unix_ms, Some(u64::MAX / 4));
            assert_eq!(
                cloud.state_request_count(),
                1,
                "the reconciled Active lease must drive the writer after renewal"
            );
            assert_eq!(cloud.session_reseed_status_request_count(), 1);

            cloud.queue_session_status(200, status(ks.device_pseudonym, 3, u64::MAX / 2));
            state.session_scheduler_tick_with_target(&target);
            assert_eq!(
                cloud.state_request_count(),
                2,
                "an Active lease restored by readback must be driven again next tick"
            );
            assert_eq!(cloud.session_reseed_status_request_count(), 2);
            assert_eq!(cloud.session_status_request_count(), 2);

            drop(target);
            drop(cloud);
            drop(state);
            let _ = std::fs::remove_dir_all(path);
        }

        // ARM 2 -- THE CONTROL: a higher term held by another writer proves
        // this module lost authority. Restoring Active here would resurrect a
        // stale writer, so the only safe transition is LocalOnly.
        {
            let (path, state) = ceremony_test_state();
            state.enroll(&json!({"localOnly": true})).unwrap();
            let ks = state.enrollment().unwrap();
            let store = state.store.as_ref().unwrap();
            let session_ref = [0x63; 16];
            store.put_lease_state(&active_row(session_ref, 4)).unwrap();
            let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
            cloud.set_generation(8);
            let target =
                cloud::CloudTarget::new(cloud.base_url.clone(), "sim-test-jwt".into(), None);
            cloud.queue_session_status(200, status([0x64; 16], 5, u64::MAX / 2));

            state.session_scheduler_tick_with_target(&target);
            let row = store.get_lease_state(session_ref).unwrap().unwrap();
            assert_eq!(row.state, engram_store::LeaseState::LocalOnly);
            assert_eq!(row.renewal_deadline_unix_ms, None);
            assert_eq!(
                cloud.state_request_count(),
                0,
                "a writer that lost the lease must not enter the cloud writer"
            );
            assert_eq!(cloud.session_reseed_status_request_count(), 1);

            drop(target);
            drop(cloud);
            drop(state);
            let _ = std::fs::remove_dir_all(path);
        }

        // ARM 3: when both send and readback fail, uncertainty remains until
        // the durable TTL deadline. The next scheduler tick reloads a fresh
        // driver from the store, proving the deadline survives that restart.
        {
            let (path, state) = ceremony_test_state();
            state.enroll(&json!({"localOnly": true})).unwrap();
            let ks = state.enrollment().unwrap();
            let store = state.store.as_ref().unwrap();
            let session_ref = [0x65; 16];
            store.put_lease_state(&active_row(session_ref, 6)).unwrap();
            let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
            cloud.set_generation(9);
            let target =
                cloud::CloudTarget::new(cloud.base_url.clone(), "sim-test-jwt".into(), None);

            state.session_scheduler_tick_with_target(&target);
            let uncertain = store.get_lease_state(session_ref).unwrap().unwrap();
            let deadline = uncertain
                .renewal_deadline_unix_ms
                .expect("failed renewal must persist its TTL deadline");
            assert_eq!(uncertain.state, engram_store::LeaseState::Uncertain);
            assert!(deadline > session_wall_now_ms());

            state.session_scheduler_tick_with_target(&target);
            let reloaded = store.get_lease_state(session_ref).unwrap().unwrap();
            assert_eq!(reloaded.state, engram_store::LeaseState::Uncertain);
            assert_eq!(reloaded.renewal_deadline_unix_ms, Some(deadline));
            assert_eq!(cloud.session_status_request_count(), 2);

            let mut expired = reloaded;
            expired.renewal_deadline_unix_ms = Some(session_wall_now_ms().saturating_sub(1));
            store.put_lease_state(&expired).unwrap();
            state.session_scheduler_tick_with_target(&target);
            let local = store.get_lease_state(session_ref).unwrap().unwrap();
            assert_eq!(local.state, engram_store::LeaseState::LocalOnly);
            assert_eq!(local.renewal_deadline_unix_ms, None);
            assert_eq!(cloud.session_status_request_count(), 3);

            drop(target);
            drop(cloud);
            drop(state);
            let _ = std::fs::remove_dir_all(path);
        }
    }

    fn chain_with_remote_advance(ks: &keystore::Keystore) -> (Vec<Vec<u8>>, [u8; 32]) {
        let genesis = engram_core::control::record_from_bytes(&ks.genesis_wire).unwrap();
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let advanced = engram_core::control::sign_record(
            engram_core::control::record_hash(&genesis),
            1,
            &signer,
            engram_core::control::RecordBody::GcPlan {
                plan_digest: [0xA5; 32],
                sweep_epoch: 1,
                ts: 1,
            },
        );
        let head = engram_core::control::record_hash(&advanced);
        (
            vec![
                ks.genesis_wire.clone(),
                engram_core::control::record_to_bytes(&advanced),
            ],
            head,
        )
    }

    /// The production defect this pins: `sync_and_mint` read the control
    /// chain before minting, but that read is bearer-gated at the edge. With
    /// no token cached the bearer falls back to the account JWT, so once the
    /// JWT expired every GC and retention pass 401'd and returned BEFORE the
    /// mint that would have fixed it — unrecoverable by construction, and
    /// silent for a day because publishing mints first and stayed healthy.
    ///
    /// The control arm matters as much as the refusal arm: with a live JWT
    /// the same call must succeed, so a failure here cannot be mistaken for
    /// the sweep being broken for an unrelated reason.
    /// THE INVARIANT: any operation that mutates durable server state must
    /// reconcile local state before returning, ON EVERY PATH INCLUDING ERROR
    /// PATHS. Retirement appends a signed control record and only then submits
    /// the claim; the submit can be refused for reasons that have nothing to
    /// do with the append, which is already durable. Returning early there
    /// leaves the server's chain advanced and the module's persisted head
    /// behind — and because signed requests bind the head by EQUALITY, the
    /// module can no longer mint a worker token, while the only way to learn
    /// the new head is a bearer-gated read. A fence whose recovery path is
    /// gated by the fence: no module-side code can escape it, only a fresh
    /// account JWT. This stranded production on 2026-07-26.
    ///
    /// The assertion is the RECONCILIATION, not the absence of the symptom:
    /// forcing the submit to fail must still advance the persisted head. A
    /// test asserting "no error" could be satisfied by making the submit stop
    /// failing, which would prove nothing about the error path.
    ///
    /// It also asserts the PENDING RECORD was written. Reconciliation and the
    /// pending row are two independent defences against the same failure — an
    /// append that lands while the device fails before persisting the new head
    /// — and the head assertion above exercises only the first. The recovery
    /// test seeds its row directly, deliberately, so that it measures the
    /// recovery rather than the writer; that leaves this as the only place the
    /// PRODUCTION write path is observed at all.
    #[test]
    fn a_refused_retirement_still_reconciles_the_advanced_control_head() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        // One eligible row, so the sweep proceeds past its empty-set return
        // and reaches the append-then-submit sequence under test.
        cloud.set_projection_eligible(ks.device_pseudonym, [7u8; 16]);
        // Refuse ONLY ManifestRetire(22). Every other op — the lease acquire
        // and the control append — succeeds, which is precisely the
        // interleaving that strands the head. A blanket reject would fail the
        // append too and never reach the window under test.
        cloud.reject_operation(22, 403, r#"{"code":"worker_token_forbidden"}"#);

        let before = state.enrollment().unwrap().control_head;
        let result = state.retire(&json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "phase": "q",
        }));
        assert!(
            result.is_err(),
            "the refused submit must surface as an error: {result:?}"
        );
        let after = state.enrollment().unwrap().control_head;
        assert_ne!(
            before, after,
            "the control record was appended server-side, so the persisted \
             head MUST advance even though the submit was refused"
        );
        let served = cloud.chain();
        let server_head = served
            .last()
            .and_then(|wire| engram_core::control::record_from_bytes(wire))
            .map(|record| engram_core::control::record_hash(&record))
            .expect("served chain has a head");
        assert_eq!(
            after, server_head,
            "the persisted head must equal the server's head, or the next \
             mint is refused with no way back"
        );
        // The record must have been persisted BEFORE the append, so a device
        // that fails anywhere after it can still derive the resulting head.
        // Nothing above observes this: the head assertion passes whether or
        // not the row was ever written.
        let pending = state
            .store
            .as_ref()
            .unwrap()
            .pending_control_appends()
            .unwrap();
        assert!(
            pending
                .iter()
                .any(
                    |(_, wire)| engram_core::control::record_from_bytes(wire).is_some_and(
                        |record| engram_core::control::record_hash(&record) == server_head
                    )
                ),
            "the appended record must be persisted locally before the append, \
             or a device that never learns the outcome has no way to derive \
             the head and no local evidence the append happened at all"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A device stranded on a stale head recovers WITHOUT any human
    /// credential, by presenting the head its own unconfirmed append produced.
    ///
    /// This is the state that took production dark twice: the append lands,
    /// the step after it fails, the local head stays behind, and from then on
    /// every mint is refused while the only read that would teach the device
    /// the new head needs the account JWT it no longer has. Nothing in the
    /// module could escape it.
    ///
    /// The two arms differ in ONE variable — whether the pending record
    /// survived — so the recovery cannot be explained by the JWT still
    /// working or by the sweep failing for an unrelated reason. Arm 2 is what
    /// makes arm 1 mean something: with the record dropped, the SAME state and
    /// the SAME expired JWT must still be stuck.
    #[test]
    fn a_stranded_device_recovers_from_its_own_pending_append_without_a_jwt() {
        // Build the strand directly rather than by rolling the keystore back:
        // `advance_control_root` REFUSES a seq regression, which is the
        // rollback guard doing its job. The real state is not a rolled-back
        // device, it is a device that never learned — server ahead by one
        // record the device signed, local head still at the position before it.
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let appended = engram_core::control::sign_record(
            ks.control_head,
            ks.control_seq + 1,
            &signer,
            engram_core::control::RecordBody::GcPlan {
                plan_digest: [0x5A; 32],
                sweep_epoch: 9,
                ts: 1_700_000_000_000,
            },
        );
        let appended_wire = engram_core::control::record_to_bytes(&appended);
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone(), appended_wire.clone()]);
        cloud.set_projection_eligible(ks.device_pseudonym, [7u8; 16]);
        // SEEDED DELIBERATELY, AND THIS TEST DOES NOT COVER THE WRITER.
        // Seeding isolates the recovery: the row is the fixture, not the
        // subject. The production write path — `put_pending_control_append`
        // called before the append in `retire_registry_phase` and
        // `gc_run_phase` — is asserted in exactly ONE place, and it is
        // `a_refused_retirement_still_reconciles_the_advanced_control_head`.
        // Delete that assertion and removing persist-before-append kills
        // nothing anywhere, while this test keeps passing on its own seed.
        state
            .store
            .as_ref()
            .unwrap()
            .put_pending_control_append(ks.control_seq + 1, &appended_wire)
            .unwrap();
        assert_ne!(
            engram_core::control::record_hash(&appended),
            ks.control_head,
            "the fixture must leave the server AHEAD of the device, or there \
             is no strand to recover from"
        );

        // From here the account JWT is dead, exactly as on the live box.
        cloud.expire_account_jwt();

        // ARM 1 — the pending record survived. The device derives the head its
        // own append produced, mints against it, and recovers unattended.
        let recovered = state.retire(&json!({
            "workerUrl": cloud.base_url,
            "phase": "q",
        }));
        assert!(
            !matches!(&recovered, Err((code, _)) if code == "cloud_credential_failed"),
            "a device holding its own pending append must recover without a \
             human credential, got {recovered:?}"
        );
        assert_eq!(
            state.enrollment().unwrap().control_head,
            cloud
                .chain()
                .last()
                .and_then(|wire| engram_core::control::record_from_bytes(wire))
                .map(|record| engram_core::control::record_hash(&record))
                .unwrap(),
            "recovery must end with the persisted head EQUAL to the server's, \
             reached through the authenticated sync rather than adopted"
        );

        // Settlement resolves by POSITION, and the distinction only becomes
        // observable once a row exists at a seq the served chain does not
        // cover. Added AFTER recovery on purpose: the projection folds over
        // the pending set and refuses across a gap, so seeding this row
        // earlier would suppress the very recovery being measured above.
        let future_seq = state.enrollment().unwrap().control_seq + 5;
        let future = engram_core::control::sign_record(
            [0x77; 32],
            future_seq,
            &signer,
            engram_core::control::RecordBody::GcPlan {
                plan_digest: [0x6B; 32],
                sweep_epoch: 11,
                ts: 1_700_000_001_000,
            },
        );
        state
            .store
            .as_ref()
            .unwrap()
            .put_pending_control_append(future_seq, &engram_core::control::record_to_bytes(&future))
            .unwrap();
        let _ = state.retire(&json!({
            "workerUrl": cloud.base_url,
            "phase": "q",
        }));
        let survived = state
            .store
            .as_ref()
            .unwrap()
            .pending_control_appends()
            .unwrap();
        assert!(
            survived.iter().any(|(seq, _)| *seq == future_seq),
            "an append above the server's head seq is still undecided and must \
             survive settlement; only positions the served chain covers are \
             resolved, got {:?}",
            survived.iter().map(|(seq, _)| *seq).collect::<Vec<_>>()
        );

        // ARM 2 — same strand, same dead JWT, but the pending record is gone.
        // Nothing local can derive the head, so the device must stay stuck:
        // this is what proves arm 1 recovered BECAUSE of the pending record.
        let (path2, state2) = ceremony_test_state();
        state2.enroll(&json!({"localOnly": true})).unwrap();
        let ks2 = state2.enrollment().unwrap();
        let signer2 = ed25519_dalek::SigningKey::from_bytes(&ks2.device_seed);
        let appended2 = engram_core::control::sign_record(
            ks2.control_head,
            ks2.control_seq + 1,
            &signer2,
            engram_core::control::RecordBody::GcPlan {
                plan_digest: [0x5A; 32],
                sweep_epoch: 9,
                ts: 1_700_000_000_000,
            },
        );
        let cloud2 = SimCloud::new(vec![
            ks2.genesis_wire.clone(),
            engram_core::control::record_to_bytes(&appended2),
        ]);
        cloud2.set_projection_eligible(ks2.device_pseudonym, [7u8; 16]);
        // The ONLY difference from arm 1: no pending row was persisted.
        cloud2.expire_account_jwt();
        let stuck = state2.retire(&json!({
            "workerUrl": cloud2.base_url,
            "phase": "q",
        }));
        assert!(
            matches!(&stuck, Err((code, _)) if code == "cloud_credential_failed"),
            "without the pending record there is nothing to derive the head \
             from, so the device must remain stranded: {stuck:?}"
        );

        drop(cloud);
        drop(cloud2);
        drop(state);
        drop(state2);
        let _ = std::fs::remove_dir_all(path);
        let _ = std::fs::remove_dir_all(path2);
    }

    #[test]
    fn retention_survives_an_expired_account_jwt() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();

        // Control arm: a live account JWT. This one passes under EITHER
        // ordering — that is the point. It isolates the expiry as the only
        // variable, so the treatment arm's failure cannot be blamed on the
        // sweep being broken for some unrelated reason.
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let live = state.retire(&json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "phase": "q",
        }));
        assert!(
            live.is_ok(),
            "control arm: retention must work with a live JWT: {live:?}"
        );
        drop(cloud);

        // Treatment arm: the JWT is refused, exactly as production has done
        // since it expired. Only the self-minted worker token can authorize,
        // so the helper must mint BEFORE its first bearer-gated read.
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        cloud.expire_account_jwt();
        let expired = state.retire(&json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "phase": "q",
        }));
        assert!(
            expired.is_ok(),
            "retention must self-mint past an expired account JWT: {expired:?}"
        );
        assert!(
            cloud.bearers().iter().any(|bearer| bearer
                .split('.')
                .next()
                .and_then(engram_core::jwt::b64url_decode)
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .and_then(|header| header["typ"].as_str().map(str::to_string))
                .as_deref()
                == Some(engram_core::worker_token::WORKER_TOKEN_TYP)),
            "the chain read must carry a minted worker token, not the dead JWT"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn retention_set_syncs_before_minting_worker_token() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let stale = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![stale.genesis_wire.clone()]);
        let (chain, remote_head) = chain_with_remote_advance(&stale);
        cloud.set_chain(chain);
        cloud.set_generation(1);

        let result = state.retention_set(&json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "retentionN": 1,
        }));
        assert!(
            result.is_ok(),
            "stale device must sync before DeviceAuth: {result:?}"
        );
        let current = state.enrollment().unwrap();
        assert_eq!(current.control_head, remote_head);
        assert_eq!(current.account_generation, 1);

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn retire_projection_uses_worker_token_without_account_jwt() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);

        let result = state.retire(&json!({
            "workerUrl": cloud.base_url,
            "phase": "q",
        }));
        assert!(
            result.is_ok(),
            "worker-token-only retire must reach projection: {result:?}"
        );
        assert!(
            cloud.bearers().iter().any(|bearer| !bearer.is_empty()),
            "registry projection must receive a minted worker bearer"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn worker_token_cache_is_bound_to_mint_credentials() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let initial = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![initial.genesis_wire.clone()]);
        let target = cloud_target(&cloud.params()).unwrap();
        let first = target.ensure_worker_token(&initial).unwrap();

        let (chain, remote_head) = chain_with_remote_advance(&initial);
        cloud.set_chain(chain);
        cloud.set_generation(1);
        let keystore = state.keystore.as_ref().unwrap();
        keystore
            .advance_control_root_with_roster(remote_head, 1, Vec::new())
            .unwrap();
        keystore.advance_account_generation(1).unwrap();
        let updated = state.enrollment().unwrap();
        let requests_before_remint = cloud.request_count();

        let second = target.ensure_worker_token(&updated).unwrap();
        assert_eq!(cloud.request_count(), requests_before_remint + 1);
        assert_ne!(
            first, second,
            "the changed generation must mint a new token"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn backup_test_fixture() -> (
        std::path::PathBuf,
        EngramState,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let source = path.join("capture-source");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/data.bin"), vec![0x5a; 96_000]).unwrap();
        let descriptor = path.join("capture-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        (path, state, source, descriptor)
    }

    fn backup_verification_fixture() -> (std::path::PathBuf, EngramState, u64, u64) {
        let (path, state, source, descriptor) = backup_test_fixture();
        let captured = state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let total_chunks = captured["totalChunks"].as_u64().unwrap();
        assert!(
            total_chunks > 0,
            "verification fixture needs data references"
        );
        let generation = captured["generation"].as_u64().unwrap();
        (path, state, generation, total_chunks)
    }

    fn restore_safety_fixture(
        include_live_only_file: bool,
    ) -> (
        std::path::PathBuf,
        EngramState,
        u64,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let target_root = path.join("restore-target");
        let live_entry = target_root.join("configs_tree");
        std::fs::create_dir_all(&live_entry).unwrap();
        std::fs::write(live_entry.join("data.bin"), vec![0x5a; 96_000]).unwrap();
        if include_live_only_file {
            std::fs::write(live_entry.join("extra"), b"newer live data").unwrap();
        }
        (path, state, generation.device_seq, target_root, live_entry)
    }

    fn empty_restore_safety_fixture() -> (
        std::path::PathBuf,
        EngramState,
        u64,
        std::path::PathBuf,
        std::path::PathBuf,
    ) {
        let (path, state, source, descriptor) = backup_test_fixture();
        std::fs::remove_file(source.join("tree/data.bin")).unwrap();
        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let target_root = path.join("restore-target");
        let live_entry = target_root.join("configs_tree");
        std::fs::create_dir_all(&live_entry).unwrap();
        std::fs::write(live_entry.join("extra"), b"newer live data").unwrap();
        (path, state, generation.device_seq, target_root, live_entry)
    }

    struct PublishedHeadReadFault {
        database_path: std::path::PathBuf,
        armed: bool,
    }

    impl PublishedHeadReadFault {
        fn new(database_path: &std::path::Path) -> Self {
            let connection = rusqlite::Connection::open(database_path).unwrap();
            connection
                .execute_batch(
                    "ALTER TABLE generations RENAME TO readable_generations;
                     CREATE VIEW generations AS
                     SELECT CASE WHEN published = 1
                                 THEN CAST(device_seq AS TEXT)
                                 ELSE device_seq
                            END AS device_seq,
                            readable_generations.*
                     FROM readable_generations;
                     CREATE TRIGGER delete_generations_fault_view
                     INSTEAD OF DELETE ON generations
                     BEGIN
                         DELETE FROM readable_generations
                         WHERE device_seq = OLD.device_seq;
                     END;",
                )
                .unwrap();
            Self {
                database_path: database_path.to_path_buf(),
                armed: true,
            }
        }

        fn restore(&mut self) {
            if self.armed {
                let connection = rusqlite::Connection::open(&self.database_path).unwrap();
                connection
                    .execute_batch(
                        "DROP TRIGGER delete_generations_fault_view;
                         DROP VIEW generations;
                         ALTER TABLE readable_generations RENAME TO generations;",
                    )
                    .unwrap();
                self.armed = false;
            }
        }
    }

    impl Drop for PublishedHeadReadFault {
        fn drop(&mut self) {
            self.restore();
        }
    }

    #[cfg(unix)]
    struct UnreadablePathGuard {
        path: std::path::PathBuf,
        permissions: Option<std::fs::Permissions>,
    }

    #[cfg(unix)]
    impl UnreadablePathGuard {
        fn new(path: &std::path::Path) -> Self {
            use std::os::unix::fs::PermissionsExt;

            assert!(
                !rustix::process::geteuid().is_root(),
                "permission tests require non-root"
            );
            let permissions = std::fs::metadata(path).unwrap().permissions();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
            Self {
                path: path.to_path_buf(),
                permissions: Some(permissions),
            }
        }

        fn restore(&mut self) {
            if let Some(permissions) = self.permissions.take() {
                std::fs::set_permissions(&self.path, permissions).unwrap();
            }
        }
    }

    #[cfg(unix)]
    impl Drop for UnreadablePathGuard {
        fn drop(&mut self) {
            if let Some(permissions) = self.permissions.take() {
                let _ = std::fs::set_permissions(&self.path, permissions);
            }
        }
    }

    #[cfg(unix)]
    fn assert_unreadable_target_error(error: &(String, String), target: &std::path::Path) {
        assert_eq!(error.0, "restore_failed");
        assert!(error.1.contains("TargetRead"), "{}", error.1);
        assert!(
            error.1.contains(&target.to_string_lossy().into_owned()),
            "unreadable target path missing from refusal: {}",
            error.1
        );
        assert!(
            error.1.contains("PermissionDenied"),
            "underlying I/O reason missing from refusal: {}",
            error.1
        );
    }

    fn assert_restore_work_root_empty(data_dir: &std::path::Path) {
        let restore_root = data_dir.join("restore");
        let entries = std::fs::read_dir(&restore_root)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.path())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        assert!(
            entries.is_empty(),
            "restore work root retained scratch entries: {entries:?}"
        );
    }

    fn restore_journal_row_count(data_dir: &std::path::Path) -> i64 {
        let connection = rusqlite::Connection::open(data_dir.join("store.db")).unwrap();
        connection
            .query_row("SELECT COUNT(*) FROM restore_journal", [], |row| row.get(0))
            .unwrap()
    }

    fn stage_historical_colliding_manifest(state: &EngramState) -> engram_store::GenerationRow {
        // Capture now rejects the colliding entry IDs `a/b` and `a_b`, but
        // restore must still defend against signed generations produced before
        // capture adopted restore's derived-key collision rule.
        let entries = ["a/b", "a_b"].map(|entry_id| engram_core::commit::Entry {
            entry_id: entry_id.to_string(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![],
        });
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        let reservation = store.reserve_generation().unwrap();
        let device_seq = reservation.device_seq();
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let commit = engram_core::commit::SignedCommit::build(
            engram_core::commit::CommitHeader {
                fmt_features: 0,
                writer_device_id: ks.device_pseudonym,
                writer_device_seq: device_seq,
                control_head: ks.control_head,
                parents: vec![],
                key_epoch: 0,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: false,
                checkpoint_anchors: vec![],
                header_archives: vec![],
            },
            &entries,
            &signer,
        );
        let pub_id = [0xb1; 16];
        let manifest_object_id = [0xb2; 16];
        let plaintext = commit.to_manifest_plaintext(&entries);
        let manifest_context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let wire = engram_core::envelope::seal(
            &ks.bmk_for_epoch(0).unwrap(),
            &manifest_context,
            &[0xb3; 24],
            &plaintext,
        )
        .unwrap();
        let staging_dir = state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&pub_id));
        std::fs::create_dir_all(&staging_dir).unwrap();
        std::fs::write(staging_dir.join(hex16(&manifest_object_id)), &wire).unwrap();
        store
            .record_generation(
                reservation,
                pub_id,
                commit.commit_hash(),
                manifest_object_id,
                0,
                engram_store::ChunkPolicy::ContentDefined,
                entries.len() as u64,
                wire.len() as u64,
            )
            .unwrap();
        store.generation(Some(device_seq)).unwrap().unwrap()
    }

    #[test]
    fn restore_refuses_colliding_normalized_keys_before_work_or_journal() {
        let (data_home, state) = fleet_backup_test_fixture();
        let generation = stage_historical_colliding_manifest(&state);
        let data_dir = state.keystore.as_ref().unwrap().data_dir();
        let target_root = data_home.join("restore-target");
        assert_eq!(restore_journal_row_count(&data_dir), 0);
        assert!(!data_dir.join("restore").exists());

        let error = state
            .restore_run(&json!({
                "generation": generation.device_seq,
                "targetRoot": target_root,
                "captureOnly": true,
            }))
            .unwrap_err();

        assert_eq!(error.0, "restore_failed", "{}", error.1);
        assert!(error.1.contains("EntryKeyCollision"));
        assert!(error.1.contains("a/b") && error.1.contains("a_b"));
        assert!(
            !target_root.exists(),
            "an unrepresentable generation must not create a live target"
        );
        assert!(
            !data_dir.join("restore").exists(),
            "validation must precede restore work-directory creation"
        );
        assert!(
            !data_dir.join("restore-backups").exists(),
            "validation must precede retained-backup creation"
        );
        assert_eq!(
            restore_journal_row_count(&data_dir),
            0,
            "validation must precede every restore journal write"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn live_entry_id_shapes_complete_an_ordinary_multi_entry_restore() {
        let (data_home, state) = fleet_backup_test_fixture();
        let entries = [
            ("broca-wals", "broca/session-wals", 0x11),
            ("broca-index", "broca/run-index", 0x22),
            ("magic-db", "magic-context/context-db", 0x33),
            ("magic-store", "magic-context/module-store", 0x44),
        ];
        for (module_id, entry_id, byte) in entries {
            write_fleet_module(&data_home, module_id, entry_id, byte);
        }
        state.backup_run(&json!({"captureOnly": true})).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let target_root = data_home.join("restore-target");

        let result = state
            .restore_run(&json!({
                "generation": generation.device_seq,
                "targetRoot": target_root,
                "captureOnly": true,
            }))
            .unwrap();

        let mut restored = result["restored"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_str().unwrap())
            .collect::<Vec<_>>();
        restored.sort_unstable();
        let mut expected = entries.map(|(_, entry_id, _)| entry_id).to_vec();
        expected.sort_unstable();
        assert_eq!(restored, expected);
        for (_, entry_id, byte) in entries {
            let key = engram_core::restore::restore_entry_key(entry_id).unwrap();
            assert_eq!(
                std::fs::read(target_root.join(key).join("data.bin")).unwrap(),
                vec![byte; 96_000],
                "entry {entry_id} must restore through its derived key"
            );
        }

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_existing_target_refuses_restore_and_preserves_original_bytes() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
        let target = live_entry.join("data.bin");
        let original = b"the user's only original";
        std::fs::write(&target, original).unwrap();
        let mut unreadable = UnreadablePathGuard::new(&target);

        let error = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "keepBackup": false,
                "captureOnly": true,
            }))
            .expect_err("an unreadable live target must stop restore before installation");
        unreadable.restore();

        assert_unreadable_target_error(&error, &target);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            original,
            "planning refusal must preserve the user's original bytes"
        );
        assert_restore_work_root_empty(&path);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_existing_target_makes_dry_run_fail_with_path_and_reason() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
        let target = live_entry.join("data.bin");
        let original = b"the user's dry-run original";
        std::fs::write(&target, original).unwrap();
        let mut unreadable = UnreadablePathGuard::new(&target);

        let error = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "dryRun": true,
                "captureOnly": true,
            }))
            .expect_err("a dry run cannot report a plan for an unreadable live target");
        unreadable.restore();

        assert_unreadable_target_error(&error, &target);
        assert_eq!(std::fs::read(&target).unwrap(), original);
        assert_restore_work_root_empty(&path);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_live_tree_refuses_restore_and_preserves_live_only_bytes() {
        let (path, state, generation, target_root, live_entry) = empty_restore_safety_fixture();
        let live_only = live_entry.join("extra");
        let mut unreadable = UnreadablePathGuard::new(&target_root);

        let error = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "keepBackup": false,
                "captureOnly": true,
            }))
            .expect_err("unknown live-tree metadata must stop restore before installation");
        unreadable.restore();

        assert_unreadable_target_error(&error, &live_entry);
        assert_eq!(
            std::fs::read(&live_only).unwrap(),
            b"newer live data",
            "planning refusal must preserve the live-only bytes"
        );
        assert_restore_work_root_empty(&path);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_live_tree_makes_dry_run_fail_with_path_and_reason() {
        let (path, state, generation, target_root, live_entry) = empty_restore_safety_fixture();
        let live_only = live_entry.join("extra");
        let mut unreadable = UnreadablePathGuard::new(&target_root);

        let error = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "dryRun": true,
                "captureOnly": true,
            }))
            .expect_err("a dry run cannot report a plan for unknown live-tree metadata");
        unreadable.restore();

        assert_unreadable_target_error(&error, &live_entry);
        assert_eq!(std::fs::read(&live_only).unwrap(), b"newer live data");
        assert_restore_work_root_empty(&path);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn absent_live_tree_restores_without_overwrite_or_delete_plan() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
        std::fs::remove_dir_all(&target_root).unwrap();

        let result = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "captureOnly": true,
            }))
            .unwrap();

        assert_eq!(
            result["plan"],
            json!([{
                "entry": "configs/tree",
                "path": "data.bin",
                "action": "add",
                "bytes": 96_000,
            }]),
            "an absent live tree plans the restored file as an addition"
        );
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            vec![0x5a; 96_000],
            "the ordinary first restore must install without overwrite consent"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn preinstall_overwrite_refusal_preserves_conflicts_and_removes_work_tree() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(true);
        std::fs::write(live_entry.join("data.bin"), b"newer backed-up path").unwrap();

        let error = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "captureOnly": true,
            }))
            .unwrap_err();

        assert_eq!(error.0, "would_overwrite");
        assert!(
            error
                .1
                .contains("1 existing file(s) will be replaced: configs/tree:data.bin"),
            "replacement consequence missing from conflict list: {}",
            error.1
        );
        assert!(
            error
                .1
                .contains("1 live-only file(s) will be deleted: configs/tree:extra"),
            "deletion consequence missing from conflict list: {}",
            error.1
        );
        assert_eq!(
            std::fs::read(live_entry.join("extra")).unwrap(),
            b"newer live data",
            "a refused restore must leave the live-only file intact"
        );
        assert_restore_work_root_empty(&path);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn preinstall_dry_run_preserves_report_and_removes_work_tree() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(true);

        let result = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "dryRun": true,
                "captureOnly": true,
            }))
            .unwrap();
        let deletion = result["plan"]
            .as_array()
            .unwrap()
            .iter()
            .find(|change| change["path"] == json!("extra"))
            .expect("the live-only path must appear in the dry-run plan");

        assert_eq!(deletion["entry"], json!("configs/tree"));
        assert_eq!(deletion["action"], json!("delete"));
        assert_eq!(deletion["bytes"], json!(15));
        assert_eq!(
            result["report"],
            json!([]),
            "the prepared generation still produces its complete dry-run report"
        );
        assert_eq!(
            std::fs::read(live_entry.join("extra")).unwrap(),
            b"newer live data",
            "a dry run reports the deletion without applying it"
        );
        assert_restore_work_root_empty(&path);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn explicit_overwrite_without_backup_permanently_deletes_live_only_file() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(true);

        let result = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "overwrite": true,
                "keepBackup": false,
                "captureOnly": true,
            }))
            .unwrap();

        assert!(result["plan"].as_array().unwrap().iter().any(|change| {
            change["path"] == json!("extra") && change["action"] == json!("delete")
        }));
        assert!(
            !live_entry.join("extra").exists(),
            "explicit overwrite consent authorizes the planned deletion"
        );
        assert!(result["preRestoreBackup"].is_null());

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn real_restore_error_after_install_preserves_work_directory_and_undo_tree() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);
        let original = b"the only pre-restore copy";
        std::fs::write(live_entry.join("data.bin"), original).unwrap();
        std::fs::write(path.join("restore-backups"), b"blocks backup retirement").unwrap();

        let error = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "overwrite": true,
                "captureOnly": true,
            }))
            .unwrap_err();

        assert_eq!(error.0, "restore_failed");
        assert!(error.1.contains("install configs/tree"), "{}", error.1);
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            vec![0x5a; 96_000],
            "the failure happens after the prepared tree is installed"
        );
        let work_dirs = std::fs::read_dir(path.join("restore"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(work_dirs.len(), 1);
        assert_eq!(
            std::fs::read(work_dirs[0].join("undo/configs_tree/data.bin")).unwrap(),
            original,
            "an install-phase failure must preserve the parked original for recovery"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn real_restore_preserves_work_directory_and_pre_restore_backup() {
        let (path, state, generation, target_root, live_entry) = restore_safety_fixture(false);

        let result = state
            .restore_run(&json!({
                "generation": generation,
                "targetRoot": target_root,
                "captureOnly": true,
            }))
            .unwrap();

        assert_eq!(result["restored"], json!(["configs/tree"]));
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            vec![0x5a; 96_000]
        );
        let backup_dir = std::path::PathBuf::from(
            result["preRestoreBackup"]
                .as_str()
                .expect("default restore retains the pre-restore backup"),
        );
        assert_eq!(
            std::fs::read(backup_dir.join("configs_tree/data.bin")).unwrap(),
            vec![0x5a; 96_000],
            "the retained undo tree keeps the pre-restore bytes"
        );
        let work_dir = path
            .join("restore")
            .join(backup_dir.file_name().expect("backup path has restore id"));
        assert!(
            work_dir.join("tmp").is_dir() && work_dir.join("undo").is_dir(),
            "the cleanup guard must be disarmed before installation can rely on the work tree"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn startup_restore_fixture(
        restore_id: [u8; 16],
        state: &str,
        park_original: bool,
        valid_detail: bool,
    ) -> (
        std::path::PathBuf,
        cortexkit_store_types::StorageDescriptor,
        std::path::PathBuf,
    ) {
        use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

        let path = ceremony_test_dir();
        std::fs::create_dir_all(&path).unwrap();
        let descriptor = StorageDescriptor {
            module_id: "engram-startup-restore-test".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        let entry_id = "configs/tree";
        let live_entry = path.join("restore-target").join("configs_tree");
        std::fs::create_dir_all(&live_entry).unwrap();
        std::fs::write(live_entry.join("data.bin"), b"restored data").unwrap();
        if park_original {
            let undo_entry = path
                .join("restore")
                .join(hex16(&restore_id))
                .join("undo")
                .join("configs_tree");
            std::fs::create_dir_all(&undo_entry).unwrap();
            std::fs::write(undo_entry.join("data.bin"), b"pre-restore data").unwrap();
        }
        let detail_blob = if valid_detail {
            Some(
                serde_json::to_vec(&RestoreJournalDetail {
                    paths: None,
                    target_root: path.join("restore-target"),
                    keep_backup: true,
                })
                .unwrap(),
            )
        } else {
            Some(b"invalid".to_vec())
        };
        store
            .put_restore_state(&engram_store::RestoreRow {
                restore_id,
                entry_id: entry_id.into(),
                state: state.into(),
                detail_blob,
            })
            .unwrap();
        drop(store);
        (path, descriptor, live_entry)
    }

    fn add_startup_restore_row(
        descriptor: &cortexkit_store_types::StorageDescriptor,
        restore_id: [u8; 16],
        entry_id: &str,
        state: &str,
    ) {
        let store = engram_store::EngramStore::open(descriptor).unwrap();
        let detail_blob = store
            .restore_rows(restore_id)
            .unwrap()
            .into_iter()
            .next()
            .expect("the startup fixture must create the first row")
            .detail_blob;
        store
            .put_restore_state(&engram_store::RestoreRow {
                restore_id,
                entry_id: entry_id.into(),
                state: state.into(),
                detail_blob,
            })
            .unwrap();
    }

    fn startup_restore_state(
        path: &std::path::Path,
        descriptor: &cortexkit_store_types::StorageDescriptor,
    ) -> EngramState {
        EngramState {
            store: Some(engram_store::EngramStore::open(descriptor).unwrap()),
            keystore: Some(keystore::KeystoreFile::new(path)),
            ..Default::default()
        }
    }

    async fn production_startup_result(
        descriptor: &cortexkit_store_types::StorageDescriptor,
    ) -> Result<(), ModuleError> {
        let ack_body = serde_json::to_vec(&json!({
            "negotiated_ver": PROTOCOL_VERSION,
            "subc_ops": [],
            "subc_capabilities": [],
            "storage": serde_json::to_value(descriptor).unwrap(),
        }))
        .unwrap();
        let ack = Frame::build(
            FrameType::HelloAck,
            control_flags(),
            0,
            0,
            HELLO_CORR,
            ack_body,
        )
        .unwrap();
        let (mut module_side, mut subc_side) = tokio::io::duplex(64 * 1024);
        write_frame(&mut subc_side, &ack).await.unwrap();
        subc_side.shutdown().await.unwrap();
        let (writer, _reader) = mpsc::channel(EGRESS_BUFFER);
        let config = ModuleConfig {
            connection_file_path: std::path::PathBuf::from("unused-in-startup-test"),
            module_id: DEFAULT_MODULE_ID.into(),
        };

        module_loop(&mut module_side, writer, &config).await
    }

    async fn drive_production_startup(descriptor: &cortexkit_store_types::StorageDescriptor) {
        production_startup_result(descriptor).await.unwrap();
    }

    fn production_startup_result_blocking(
        descriptor: &cortexkit_store_types::StorageDescriptor,
    ) -> Result<(), ModuleError> {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(production_startup_result(descriptor))
    }

    fn drive_production_startup_blocking(descriptor: &cortexkit_store_types::StorageDescriptor) {
        production_startup_result_blocking(descriptor).unwrap();
    }

    #[tokio::test]
    async fn startup_removes_prepared_and_unjournaled_restore_work_trees() {
        let restore_id = [0xA0; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "prepared", false, true);
        let prepared_work = path.join("restore").join(hex16(&restore_id));
        let prepared_file = prepared_work.join("tmp/configs_tree/data.bin");
        std::fs::create_dir_all(prepared_file.parent().unwrap()).unwrap();
        std::fs::write(&prepared_file, b"decrypted prepared data").unwrap();
        let unjournaled_work = path.join("restore").join(hex16(&[0xA4; 16]));
        std::fs::create_dir_all(unjournaled_work.join("tmp/configs_tree")).unwrap();
        std::fs::write(
            unjournaled_work.join("tmp/configs_tree/partial"),
            b"decrypted partial data",
        )
        .unwrap();
        let live_before = std::fs::read(live_entry.join("data.bin")).unwrap();

        drive_production_startup(&descriptor).await;

        assert!(
            !prepared_work.exists() && !unjournaled_work.exists(),
            "startup must remove work trees that never reached Installing"
        );
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            live_before,
            "reclaiming pre-install scratch must not modify the live target"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_reclaims_prepared_sibling_and_recovers_installing_entry() {
        let restore_id = [0xA5; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "installing", true, true);
        let prepared_entry = "secrets/second";
        add_startup_restore_row(&descriptor, restore_id, prepared_entry, "prepared");
        let work_dir = path.join("restore").join(hex16(&restore_id));
        let prepared_temp_root = work_dir.join("tmp/secrets_second");
        let prepared_temp = prepared_temp_root.join("data.bin");
        std::fs::create_dir_all(&prepared_temp_root).unwrap();
        std::fs::write(&prepared_temp, b"decrypted second entry").unwrap();
        let installing_undo = work_dir.join("undo/configs_tree");
        assert_eq!(
            std::fs::read(installing_undo.join("data.bin")).unwrap(),
            b"pre-restore data"
        );

        drive_production_startup(&descriptor).await;

        assert!(
            !prepared_temp_root.exists(),
            "startup must reclaim the Prepared sibling's entire decrypted temp tree"
        );
        assert!(
            !live_entry.parent().unwrap().join("secrets_second").exists(),
            "reclaim must not install the Prepared sibling"
        );
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"pre-restore data",
            "the Installing sibling must still roll back to its parked original"
        );
        assert!(
            !installing_undo.exists(),
            "successful rollback must return the parked original to the live tree"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_reclaims_prepared_sibling_when_committed_entry_skips_recovery() {
        let restore_id = [0xA6; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "committed", false, true);
        let prepared_entry = "secrets/second";
        add_startup_restore_row(&descriptor, restore_id, prepared_entry, "prepared");
        let work_dir = path.join("restore").join(hex16(&restore_id));
        let prepared_temp_root = work_dir.join("tmp/secrets_second");
        let prepared_temp = prepared_temp_root.join("data.bin");
        std::fs::create_dir_all(&prepared_temp_root).unwrap();
        std::fs::write(&prepared_temp, b"decrypted second entry").unwrap();
        let retained_backup = path
            .join("restore-backups")
            .join(hex16(&restore_id))
            .join("configs_tree/data.bin");
        std::fs::create_dir_all(retained_backup.parent().unwrap()).unwrap();
        std::fs::write(&retained_backup, b"retired pre-restore data").unwrap();

        drive_production_startup(&descriptor).await;

        assert!(
            !prepared_temp_root.exists(),
            "startup must reclaim the Prepared temp tree even when recovery skips the run"
        );
        assert!(
            work_dir.is_dir(),
            "per-entry reclaim must not remove the mixed run directory"
        );
        assert_eq!(
            std::fs::read(&retained_backup).unwrap(),
            b"retired pre-restore data",
            "the committed sibling's retained backup must remain untouched"
        );
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "the committed sibling must remain live"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn prepared_entry_reclaim_preserves_mid_install_work_and_undo() {
        let restore_id = [0xA7; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "installing", true, true);
        let work_dir = path.join("restore").join(hex16(&restore_id));
        std::fs::remove_dir_all(&live_entry).unwrap();
        let installing_temp = work_dir.join("tmp/configs_tree/data.bin");
        std::fs::create_dir_all(installing_temp.parent().unwrap()).unwrap();
        std::fs::write(&installing_temp, b"prepared replacement").unwrap();
        let installing_undo = work_dir.join("undo/configs_tree/data.bin");
        let state = startup_restore_state(&path, &descriptor);

        assert!(state.reclaim_preinstall_restore_work_dirs().is_empty());
        assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
        assert!(work_dir.is_dir(), "mid-install work must remain reachable");
        assert_eq!(
            std::fs::read(&installing_temp).unwrap(),
            b"prepared replacement",
            "Installing is not safe to reclaim even while its temp tree exists"
        );
        assert_eq!(
            std::fs::read(&installing_undo).unwrap(),
            b"pre-restore data",
            "the parked original may be the user's only pre-restore copy"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_skips_committed_legacy_invalid_run_with_no_undo_root() {
        let restore_id = [0xAA; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "rolled_back", false, false);
        add_startup_restore_row(&descriptor, restore_id, "legacy\\entry", "committed");
        let work_dir = path.join("restore").join(hex16(&restore_id));
        let witness = work_dir.join("recovery-witness");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::write(&witness, b"must remain untouched").unwrap();
        let live_before = std::fs::read(live_entry.join("data.bin")).unwrap();

        production_startup_result(&descriptor).await.unwrap();

        assert!(
            !work_dir.join("undo").exists(),
            "the fixture must keep the undo root absent"
        );
        assert_eq!(std::fs::read(&witness).unwrap(), b"must remain untouched");
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            live_before,
            "a committed run with no undo must not touch the live tree"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_still_halts_for_active_run_with_legacy_invalid_entry_id() {
        let restore_id = [0xAB; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "rolled_back", false, true);
        add_startup_restore_row(&descriptor, restore_id, "legacy\\entry", "installing");
        let work_dir = path.join("restore").join(hex16(&restore_id));
        let witness = work_dir.join("recovery-witness");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::write(&witness, b"must remain quarantined").unwrap();

        let error = production_startup_result(&descriptor).await.unwrap_err();

        assert!(error.to_string().contains("unsafe or aliasing entry IDs"));
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "an invalid active row must halt before rollback"
        );
        assert_eq!(std::fs::read(&witness).unwrap(), b"must remain quarantined");
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_still_halts_for_committed_invalid_run_with_nonempty_undo_root() {
        let restore_id = [0xAC; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "rolled_back", false, true);
        add_startup_restore_row(&descriptor, restore_id, "legacy\\entry", "committed");
        let undo_witness = path
            .join("restore")
            .join(hex16(&restore_id))
            .join("undo/legacy-witness/data.bin");
        std::fs::create_dir_all(undo_witness.parent().unwrap()).unwrap();
        std::fs::write(&undo_witness, b"parked data").unwrap();

        let error = production_startup_result(&descriptor).await.unwrap_err();

        assert!(error.to_string().contains("unsafe or aliasing entry IDs"));
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "an invalid committed row with undo must halt before cleanup"
        );
        assert_eq!(std::fs::read(&undo_witness).unwrap(), b"parked data");
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_refuses_committed_run_when_undo_root_cannot_be_enumerated() {
        let restore_id = [0xAD; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "committed", false, true);
        let undo_root = path.join("restore").join(hex16(&restore_id)).join("undo");
        std::fs::create_dir_all(undo_root.parent().unwrap()).unwrap();
        std::fs::write(&undo_root, b"not a directory").unwrap();

        let error = production_startup_result(&descriptor).await.unwrap_err();

        assert!(error
            .to_string()
            .contains("inspect restore run adadadadadadadadadadadadadadadad undo root"));
        assert_eq!(std::fs::read(&undo_root).unwrap(), b"not a directory");
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "an uninspectable undo root must fail closed before cleanup"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_refuses_hostile_journal_rows_before_reclaim_or_recovery() {
        let restore_id = [0xA8; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "installing", true, true);
        add_startup_restore_row(&descriptor, restore_id, "..", "prepared");
        let work_dir = path.join("restore").join(hex16(&restore_id));
        let undo = work_dir.join("undo/configs_tree/data.bin");
        let scratch = work_dir.join("tmp/hostile-row-witness");
        std::fs::create_dir_all(scratch.parent().unwrap()).unwrap();
        std::fs::write(&scratch, b"must remain quarantined").unwrap();
        let state = startup_restore_state(&path, &descriptor);

        assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
        let error = match state.recover_pending_restore_runs() {
            Err(error) => error,
            Ok(_) => panic!("unsafe journal rows must refuse recovery"),
        };

        assert!(error.to_string().contains("unsafe or aliasing entry IDs"));
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "invalid legacy rows must block rather than start rollback"
        );
        assert_eq!(std::fs::read(&undo).unwrap(), b"pre-restore data");
        assert_eq!(std::fs::read(&scratch).unwrap(), b"must remain quarantined");

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_refuses_aliasing_journal_rows_before_reclaim_or_recovery() {
        let restore_id = [0xA9; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "installing", true, true);
        add_startup_restore_row(&descriptor, restore_id, "configs_tree", "prepared");
        let work_dir = path.join("restore").join(hex16(&restore_id));
        let undo = work_dir.join("undo/configs_tree/data.bin");
        let shared_temp = work_dir.join("tmp/configs_tree/data.bin");
        std::fs::create_dir_all(shared_temp.parent().unwrap()).unwrap();
        std::fs::write(&shared_temp, b"ambiguous prepared data").unwrap();
        let state = startup_restore_state(&path, &descriptor);

        assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
        let error = match state.recover_pending_restore_runs() {
            Err(error) => error,
            Ok(_) => panic!("unsafe journal rows must refuse recovery"),
        };

        assert!(error.to_string().contains("EntryKeyCollision"));
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "an aliasing legacy run must not partially recover"
        );
        assert_eq!(std::fs::read(&undo).unwrap(), b"pre-restore data");
        assert_eq!(
            std::fs::read(&shared_temp).unwrap(),
            b"ambiguous prepared data"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_refuses_case_folded_journal_rows_before_reclaim_or_recovery() {
        let restore_id = [0xAA; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "installing", true, true);
        add_startup_restore_row(&descriptor, restore_id, "Case/Entry", "prepared");
        add_startup_restore_row(&descriptor, restore_id, "case/entry", "prepared");
        let work_dir = path.join("restore").join(hex16(&restore_id));
        let undo = work_dir.join("undo/configs_tree/data.bin");
        let prepared_witness = work_dir.join("tmp/Case_Entry/data.bin");
        std::fs::create_dir_all(prepared_witness.parent().unwrap()).unwrap();
        std::fs::write(&prepared_witness, b"must remain quarantined").unwrap();
        let state = startup_restore_state(&path, &descriptor);

        assert!(state.reclaim_prepared_restore_entry_temp_dirs().is_empty());
        let error = match state.recover_pending_restore_runs() {
            Err(error) => error,
            Ok(_) => panic!("case-folded journal rows must refuse recovery"),
        };

        let message = error.to_string();
        assert!(message.contains("EntryKeyCollision"), "{message}");
        assert!(
            message.contains("Case/Entry") && message.contains("case/entry"),
            "the folded-key refusal must name both journal rows: {message}"
        );
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "validation must run before rollback mutates the live tree"
        );
        assert_eq!(std::fs::read(&undo).unwrap(), b"pre-restore data");
        assert_eq!(
            std::fs::read(&prepared_witness).unwrap(),
            b"must remain quarantined",
            "validation must run before Prepared temp reclamation"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_rolls_back_installed_restore_to_pre_restore_bytes() {
        let restore_id = [0xA1; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "installed", true, true);

        drive_production_startup(&descriptor).await;

        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"pre-restore data",
            "startup must put the parked pre-restore bytes back in the live tree"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_keeps_committed_restore_bytes_live() {
        let restore_id = [0xA2; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "committed", true, true);

        drive_production_startup(&descriptor).await;

        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "startup must never roll back a restore whose commit record is durable"
        );
        assert_eq!(
            std::fs::read(
                path.join("restore-backups")
                    .join(hex16(&restore_id))
                    .join("configs_tree")
                    .join("data.bin")
            )
            .unwrap(),
            b"pre-restore data",
            "startup must finish retiring the committed run's undo tree"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn startup_without_pending_restore_runs_leaves_completed_data_untouched() {
        let restore_id = [0xA3; 16];
        let (path, descriptor, live_entry) =
            startup_restore_fixture(restore_id, "committed", false, false);
        let before = std::fs::read(live_entry.join("data.bin")).unwrap();

        drive_production_startup(&descriptor).await;

        assert_eq!(std::fs::read(live_entry.join("data.bin")).unwrap(), before);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_retires_stale_generation_before_serving() {
        let (path, state, cloud, ks, generation) = staged_successor_after_published_head();
        let descriptor = ceremony_test_storage_descriptor(&path);
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        make_staged_generation_stale(&path, &state, &ks, &generation);
        drop(state);

        drive_production_startup_blocking(&descriptor);

        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        assert!(
            store
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_none(),
            "startup must retire the stale durable row without waiting for a scheduler tick"
        );
        assert!(
            !staging_dir.exists(),
            "startup must remove the retired generation's staging directory"
        );

        drop(store);
        drop(cloud);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_preserves_valid_generation_and_it_remains_publishable() {
        let (path, state, cloud, ks, generation) = staged_successor_after_published_head();
        let descriptor = ceremony_test_storage_descriptor(&path);
        drop(state);

        drive_production_startup_blocking(&descriptor);

        let (_, restarted) = ceremony_test_state_at(path.clone());
        assert!(
            restarted
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some(),
            "a generation chained to the current published head must survive startup"
        );
        let published_head = restarted
            .store
            .as_ref()
            .unwrap()
            .newest_published_generation()
            .unwrap()
            .unwrap();
        cloud.set_projection_eligible(ks.device_pseudonym, published_head.manifest_object_id);
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);
        let published = restarted
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "accountJwt": "startup-valid-generation-test",
                "generation": generation.device_seq,
            }))
            .unwrap();
        assert_eq!(published["published"], json!(true));
        assert_eq!(published["generation"], json!(generation.device_seq));

        drop(restarted);
        drop(cloud);
        let _ = std::fs::remove_dir_all(path);
    }

    #[cfg(unix)]
    #[test]
    fn startup_io_uncertainty_preserves_generation_and_does_not_block_module() {
        let (path, state, cloud, ks, generation) = staged_successor_after_published_head();
        let descriptor = ceremony_test_storage_descriptor(&path);
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        let expected_journal = make_staged_generation_stale(&path, &state, &ks, &generation);
        drop(state);
        let mut unreadable = UnreadablePathGuard::new(&staging_dir);
        let fault = std::fs::read_dir(&staging_dir)
            .expect_err("mode 000 must make the staging directory unreadable");
        assert_eq!(fault.kind(), std::io::ErrorKind::PermissionDenied);

        let startup = production_startup_result_blocking(&descriptor);

        assert!(
            startup.is_ok(),
            "an uncertain staging read must not prevent module startup: {startup:?}"
        );
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        assert!(
            store
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some(),
            "I/O uncertainty must not authorize durable row deletion at startup"
        );
        unreadable.restore();
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: staging_dir,
        };
        assert_eq!(
            staging.resume().unwrap(),
            expected_journal,
            "startup deferral must preserve the exact staged journal"
        );

        drop(store);
        drop(cloud);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_sweeps_nothing_for_never_published_account() {
        let (path, state, source, catalog_descriptor) = backup_test_fixture();
        state
            .backup_run(&json!({
                "descriptorPath": catalog_descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let descriptor = ceremony_test_storage_descriptor(&path);
        drop(state);

        drive_production_startup_blocking(&descriptor);

        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        assert!(
            store
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some(),
            "startup must sweep nothing until the account has a published head"
        );

        drop(store);
        let _ = std::fs::remove_dir_all(path);
    }

    fn staged_manifest_commit(
        state: &EngramState,
        generation: &engram_store::GenerationRow,
    ) -> engram_core::commit::SignedCommit {
        let ks = state.enrollment().unwrap();
        let manifest_wire = std::fs::read(
            state
                .keystore
                .as_ref()
                .unwrap()
                .data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id))
                .join(hex16(&generation.manifest_object_id)),
        )
        .unwrap();
        let manifest_context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let plaintext =
            engram_core::envelope::open(&bmk, &manifest_context, &manifest_wire).unwrap();
        let (commit, entries) = engram_core::commit::decode_manifest_plaintext(&plaintext).unwrap();
        let verifying_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed).verifying_key();
        assert!(
            commit.verify(&verifying_key),
            "manifest signature must verify"
        );
        assert!(
            commit.body_matches(&entries),
            "manifest body must match its signed header"
        );
        assert_eq!(
            commit.commit_hash(),
            generation.commit_hash,
            "staged manifest must be the generation ledger commit"
        );
        commit
    }

    struct HistoricalManifestFixture {
        path: std::path::PathBuf,
        state: EngramState,
        cloud: SimCloud,
        generation: engram_store::GenerationRow,
        manifest_commit_hash: [u8; 32],
    }

    impl HistoricalManifestFixture {
        fn cloud_params(&self) -> serde_json::Value {
            let mut params = self.cloud.params();
            params["generation"] = json!(self.generation.device_seq);
            params
        }

        fn offline_params(&self) -> serde_json::Value {
            json!({
                "generation": self.generation.device_seq,
                "captureOnly": true,
            })
        }

        fn cleanup(self) {
            drop(self.cloud);
            drop(self.state);
            let _ = std::fs::remove_dir_all(self.path);
        }
    }

    fn historical_manifest_fixture(wrong_commit_hash: bool) -> HistoricalManifestFixture {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let current_signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let historical_signer = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
        let historical_pubkey = historical_signer.verifying_key().to_bytes();
        let historical_pseudonym = [0x92; 16];
        let genesis = engram_core::control::record_from_bytes(&ks.genesis_wire).unwrap();
        let add = engram_core::control::sign_record(
            engram_core::control::record_hash(&genesis),
            1,
            &current_signer,
            engram_core::control::RecordBody::RosterAdd {
                new_pubkey: historical_pubkey,
                device_pseudonym: historical_pseudonym,
                ts: 1,
            },
        );
        let add_head = engram_core::control::record_hash(&add);
        let revoke = engram_core::control::sign_record(
            add_head,
            2,
            &current_signer,
            engram_core::control::RecordBody::RosterRevoke {
                revoked_pubkey: historical_pubkey,
                reason_class: 1,
                ts: 2,
            },
        );
        let revoke_head = engram_core::control::record_hash(&revoke);
        let chain = vec![genesis, add, revoke];
        engram_core::control::verify_chain(&chain).unwrap();
        assert!(engram_core::control::roster_at(&chain, add_head)
            .unwrap()
            .devices
            .contains_key(&historical_pubkey));
        assert!(!engram_core::control::roster_at(&chain, revoke_head)
            .unwrap()
            .devices
            .contains_key(&historical_pubkey));

        let pub_id = [0x93; 16];
        let manifest_object_id = [0x94; 16];
        let header = engram_core::commit::CommitHeader {
            fmt_features: 0,
            writer_device_id: historical_pseudonym,
            writer_device_seq: 1,
            control_head: add_head,
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        };
        let commit = engram_core::commit::SignedCommit::build(header, &[], &historical_signer);
        let manifest_commit_hash = commit.commit_hash();
        let plaintext = commit.to_manifest_plaintext(&[]);
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let wire = engram_core::envelope::seal(
            &ks.bmk_for_epoch(0).unwrap(),
            &context,
            &[0x95; 24],
            &plaintext,
        )
        .unwrap();
        let staging_dir = path.join("staging").join(hex16(&pub_id));
        std::fs::create_dir_all(&staging_dir).unwrap();
        std::fs::write(staging_dir.join(hex16(&manifest_object_id)), &wire).unwrap();

        let mut recorded_commit_hash = manifest_commit_hash;
        if wrong_commit_hash {
            recorded_commit_hash[0] ^= 0xff;
        }
        let store = state.store.as_ref().unwrap();
        let reservation = store.reserve_generation().unwrap();
        let device_seq = store
            .record_generation(
                reservation,
                pub_id,
                recorded_commit_hash,
                manifest_object_id,
                0,
                engram_store::ChunkPolicy::ContentDefined,
                0,
                wire.len() as u64,
            )
            .unwrap();
        let generation = store.generation(Some(device_seq)).unwrap().unwrap();
        let cloud = SimCloud::new(
            chain
                .iter()
                .map(engram_core::control::record_to_bytes)
                .collect(),
        );

        HistoricalManifestFixture {
            path,
            state,
            cloud,
            generation,
            manifest_commit_hash,
        }
    }

    fn fleet_backup_test_fixture() -> (std::path::PathBuf, EngramState) {
        let data_home = ceremony_test_dir();
        let (_, state) = ceremony_test_state_at(data_home.join("engram"));
        state.enroll(&json!({"localOnly": true})).unwrap();
        (data_home, state)
    }

    fn write_fleet_module(data_home: &std::path::Path, module_id: &str, entry_id: &str, byte: u8) {
        write_fleet_module_entries(data_home, module_id, &[(entry_id, "tree", byte)]);
    }

    fn write_fleet_module_entries(
        data_home: &std::path::Path,
        module_id: &str,
        entries: &[(&str, &str, u8)],
    ) {
        let module_dir = data_home.join(module_id);
        let declarations = entries
            .iter()
            .map(|(entry_id, path, byte)| {
                std::fs::create_dir_all(module_dir.join(path)).unwrap();
                std::fs::write(module_dir.join(path).join("data.bin"), vec![*byte; 96_000])
                    .unwrap();
                format!(
                    r#"{{"entry_id":"{entry_id}","class":"portable","mechanism":"filetree","path":"{path}"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        std::fs::write(
            module_dir.join("engram-catalog.json"),
            format!(
                r#"{{"schema_version":1,"module_id":"{module_id}","entries":[{declarations}]}}"#
            ),
        )
        .unwrap();
    }

    fn write_fleet_descriptor(data_home: &std::path::Path, directory: &str, descriptor: &str) {
        let module_dir = data_home.join(directory);
        std::fs::create_dir_all(&module_dir).unwrap();
        std::fs::write(module_dir.join("engram-catalog.json"), descriptor).unwrap();
    }

    #[test]
    fn backup_status_rolls_up_broca_log_stream_as_uncapturable_and_keeps_plan_detail() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_descriptor(
            &data_home,
            "broca",
            r#"{"schema_version":1,"module_id":"broca","entries":[
                {"entry_id":"broca/wal","class":"portable","mechanism":"log-stream",
                 "path":"wal","cursor_authority":"seq"}
            ]}"#,
        );

        let status = state.status(&json!({}));
        assert_eq!(status["uncapturableEntries"], json!(1));
        assert_eq!(status["invalidDescriptors"], json!(0));
        let broca = status["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == "broca")
            .unwrap();
        assert_eq!(broca["entries"], json!(1));
        assert_eq!(broca["capturable"], json!(0));
        assert_eq!(
            broca["plannedEntries"],
            json!([{
                "entryId": "broca/wal",
                "mechanism": "LogStream",
                "capturable": false,
            }])
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn backup_status_surfaces_page_db_run_budget_before_fallback() {
        let (data_home, state) = fleet_backup_test_fixture();
        let source = data_home.join("page-source");
        std::fs::create_dir_all(&source).unwrap();
        let database = source.join("state.db");
        let connection = rusqlite::Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
            )
            .unwrap();
        let transaction = connection.unchecked_transaction().unwrap();
        for id in 0..1_000u32 {
            transaction
                .execute("INSERT INTO t (v) VALUES (?1)", [vec![id as u8; 512]])
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();

        let descriptor = data_home.join("page-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"page-test","entries":[
                {"entry_id":"page-test/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}
            ]}"#,
        )
        .unwrap();
        let run = state
            .backup_run_inner(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        assert_eq!(run["pageDb"][0]["entry"], json!("page-test/db"));
        assert!(run["pageDb"][0]["runCount"].as_u64().unwrap() > 0);
        assert_eq!(
            run["pageDb"][0]["runBudget"],
            json!(engram_core::capture_db::PAGE_DB_RUN_BUDGET)
        );
        assert_eq!(run["pageDb"][0]["fallbackToWholeDb"], json!(false));

        let status = state.status(&json!({}));
        assert_eq!(status["pageDbFragmentation"]["state"], json!("observed"));
        let observed = &status["pageDbFragmentation"]["entries"][0];
        assert_eq!(observed["entryId"], json!("page-test/db"));
        assert_eq!(observed["runCount"], run["pageDb"][0]["runCount"]);
        assert_eq!(observed["runBudget"], run["pageDb"][0]["runBudget"]);

        drop(connection);
        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn backup_status_rolls_up_rejected_descriptor_module_id_mismatches() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_descriptor(
            &data_home,
            "llm-runner-state",
            r#"{"schema_version":1,"module_id":"broca","entries":[]}"#,
        );

        let status = state.status(&json!({}));
        assert_eq!(status["uncapturableEntries"], json!(0));
        assert_eq!(status["invalidDescriptors"], json!(1));
        let invalid = status["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == "llm-runner-state")
            .unwrap();
        assert_eq!(invalid["status"], json!("invalid"));
        assert!(invalid["error"]
            .as_str()
            .unwrap()
            .contains("descriptor module_id 'broca' does not match directory 'llm-runner-state'"));

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn backup_status_reports_zero_problem_counts_for_a_healthy_fleet() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);

        let status = state.status(&json!({}));
        let status_object = status.as_object().unwrap();
        assert_eq!(status_object.get("uncapturableEntries").unwrap(), &json!(0));
        assert_eq!(status_object.get("invalidDescriptors").unwrap(), &json!(0));
        let alpha = status["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == "alpha")
            .unwrap();
        assert_eq!(alpha["entries"], json!(1));
        assert_eq!(alpha["capturable"], json!(1));

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn a_successful_healthy_fleet_keeps_the_capture_refusal_field_present_and_null() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);

        state
            .backup_run(&json!({"captureOnly": true}))
            .expect("healthy fleet capture");
        let status = state.status(&json!({}));
        assert_eq!(
            status
                .as_object()
                .unwrap()
                .get("captureRefusal")
                .expect("captureRefusal must remain present when it is null"),
            &serde_json::Value::Null
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn an_unresolved_capture_refusal_survives_a_store_reopen_with_its_diagnosis() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_descriptor(&data_home, "beta", "{");

        for expected_count in 1..=2 {
            let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();
            assert_eq!(error.0, "capture_failed");
            assert!(error.1.contains("beta"), "{}", error.1);
            assert_eq!(
                state.status(&json!({}))["captureRefusal"]["count"],
                json!(expected_count)
            );
        }
        let before_reopen = state
            .status(&json!({}))
            .as_object()
            .unwrap()
            .get("captureRefusal")
            .expect("captureRefusal status field")
            .clone();
        assert_eq!(before_reopen["state"], json!("unresolved"));
        assert_eq!(before_reopen["lastRefusalAfterGeneration"], json!(null));
        assert_eq!(before_reopen["lastSuccessfulGeneration"], json!(null));
        assert!(before_reopen["lastRefusedUnix"].as_i64().unwrap() > 0);
        assert_eq!(before_reopen["modules"][0]["module"], json!("beta"));
        assert!(before_reopen["modules"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("descriptor rejected"));

        drop(state);
        let (_, reopened) = ceremony_test_state_at(data_home.join("engram"));
        assert_eq!(
            reopened
                .status(&json!({}))
                .as_object()
                .unwrap()
                .get("captureRefusal")
                .expect("reopened captureRefusal status field"),
            &before_reopen
        );

        drop(reopened);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn a_successful_generation_resolves_but_does_not_clear_the_capture_refusal_latch() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        let before = state
            .backup_run(&json!({"captureOnly": true}))
            .expect("initial healthy capture")["generation"]
            .as_u64()
            .unwrap();
        write_fleet_descriptor(&data_home, "beta", "{");

        state
            .backup_run(&json!({"captureOnly": true}))
            .expect_err("malformed beta descriptor must refuse the fleet");
        let unresolved = &state.status(&json!({}))["captureRefusal"];
        assert_eq!(unresolved["state"], json!("unresolved"));
        assert_eq!(unresolved["lastRefusalAfterGeneration"], json!(before));
        assert_eq!(unresolved["lastSuccessfulGeneration"], json!(before));

        write_fleet_module(&data_home, "beta", "beta/state", 0x22);
        let after = state
            .backup_run(&json!({"captureOnly": true}))
            .expect("fixed fleet capture")["generation"]
            .as_u64()
            .unwrap();
        assert!(after > before);
        let status = state.status(&json!({}));
        let resolved = status
            .as_object()
            .unwrap()
            .get("captureRefusal")
            .expect("resolved captureRefusal remains present");
        assert_eq!(resolved["state"], json!("resolved"));
        assert_eq!(resolved["count"], json!(1));
        assert_eq!(resolved["lastRefusalAfterGeneration"], json!(before));
        assert_eq!(resolved["lastSuccessfulGeneration"], json!(after));
        assert_eq!(resolved["modules"][0]["module"], json!("beta"));
        assert!(resolved["modules"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("descriptor rejected"));

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn backup_status_marks_fleet_counts_unmeasured_without_a_discovery_root() {
        let status = EngramState::default().status(&json!({}));
        let status_object = status.as_object().unwrap();
        assert_eq!(
            status_object.get("uncapturableEntries").unwrap(),
            &serde_json::Value::Null
        );
        assert_eq!(
            status_object.get("invalidDescriptors").unwrap(),
            &serde_json::Value::Null
        );
    }

    #[test]
    fn duplicate_portable_entry_id_fails_before_staging() {
        let (path, state, source, descriptor) = backup_test_fixture();
        std::fs::create_dir_all(source.join("other-tree")).unwrap();
        std::fs::write(source.join("other-tree/data.bin"), vec![0x6b; 96_000]).unwrap();
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/shared","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/shared","class":"portable","mechanism":"filetree","path":"other-tree"}
            ]}"#,
        )
        .unwrap();

        let error = state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("PortableEntryIdCollision"));
        assert!(error.1.contains("configs/shared"));
        assert!(error.1.contains("configs_shared"));
        assert!(
            !path.join("staging").exists(),
            "catalog validation must fail before staging is created"
        );
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap()
            .is_empty());

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn malformed_descriptor_in_two_module_fleet_refuses_before_staging_or_generation() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_descriptor(&data_home, "beta", "{");

        let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("beta"), "{}", error.1);
        assert!(error.1.contains("descriptor rejected"), "{}", error.1);
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .is_none());
        let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
        assert_eq!(
            std::fs::read_dir(staging_root)
                .map(|entries| entries.count())
                .unwrap_or(0),
            0,
            "descriptor refusal must happen before staging plaintext exists"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_descriptor_metadata_is_invalid_and_refuses_fleet_capture() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_module(&data_home, "beta", "beta/state", 0x22);
        let beta_dir = data_home.join("beta");
        let mut unreadable = UnreadablePathGuard::new(&beta_dir);

        let discovery = fleet::discover(&data_home);
        assert_eq!(discovery.error, None);
        assert!(
            discovery.modules.iter().any(|module| matches!(
                module,
                fleet::ModuleCatalog::Invalid { module_id, error }
                    if module_id == "beta" && error.contains("descriptor metadata")
            )),
            "permission uncertainty must be invalid, not not-enrolled: {:?}",
            discovery.modules
        );

        let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("beta"), "{}", error.1);
        assert!(error.1.contains("descriptor metadata"), "{}", error.1);
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .is_none());
        let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
        assert_eq!(
            std::fs::read_dir(staging_root)
                .map(|entries| entries.count())
                .unwrap_or(0),
            0,
            "descriptor refusal must happen before staging plaintext exists"
        );

        unreadable.restore();
        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn module_without_descriptor_is_skipped_without_refusing_healthy_fleet() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        std::fs::create_dir_all(data_home.join("bare")).unwrap();

        let result = state.backup_run(&json!({"captureOnly": true})).unwrap();
        assert_eq!(result["entries"], json!(1));
        assert!(result["fleet"].as_array().unwrap().iter().any(|module| {
            module["module"] == json!("bare") && module["status"] == json!("not_enrolled")
        }));
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .list_unpublished_generations()
                .unwrap()
                .len(),
            1
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn failed_second_fleet_module_removes_provisional_staging() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_module(&data_home, "beta", "beta/state", 0x22);
        std::fs::remove_dir_all(data_home.join("beta/tree")).unwrap();

        let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("capture beta"));
        let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
        assert_eq!(
            std::fs::read_dir(&staging_root)
                .map(|entries| entries.count())
                .unwrap_or(0),
            0,
            "a fleet error after the first module commits its journal must remove the provisional generation"
        );
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap()
            .is_empty());

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn fleet_entry_id_collision_names_both_modules_and_fails_generation() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "shared/state", 0x11);
        write_fleet_module(&data_home, "beta", "shared/state", 0x22);

        let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("shared/state"));
        assert!(error.1.contains("alpha"));
        assert!(error.1.contains("beta"));
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .list_unpublished_generations()
                .unwrap()
                .is_empty(),
            "a colliding fleet must not record a generation"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn fleet_refuses_restore_derived_entry_key_collision_before_staging_or_generation() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "probe/a/b", 0x11);
        write_fleet_module(&data_home, "beta", "probe/a_b", 0x22);

        let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();

        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("probe/a/b"));
        assert!(error.1.contains("probe/a_b"));
        assert!(error.1.contains("probe_a_b"));
        assert!(error.1.contains("alpha"));
        assert!(error.1.contains("beta"));
        let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
        assert!(
            !staging_root.exists(),
            "the complete entry-ID set must be refused before staging is created"
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .list_unpublished_generations()
                .unwrap()
                .is_empty(),
            "a restore-key collision must not record a generation"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn fleet_refuses_case_folded_entry_id_collision_before_recording_generation() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "Case/Entry", 0x11);
        write_fleet_module(&data_home, "beta", "case/entry", 0x22);

        let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();

        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("Case/Entry"));
        assert!(error.1.contains("case/entry"));
        assert!(error.1.contains("alpha"));
        assert!(error.1.contains("beta"));
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .list_unpublished_generations()
                .unwrap()
                .is_empty(),
            "a path-colliding fleet must not record a generation"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn fleet_refuses_canonically_equivalent_entry_id_collision() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "caf\u{e9}/entry", 0x11);
        write_fleet_module(&data_home, "beta", "cafe\u{301}/entry", 0x22);

        let error = state.backup_run(&json!({"captureOnly": true})).unwrap_err();

        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("caf\u{e9}/entry"));
        assert!(error.1.contains("cafe\u{301}/entry"));
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .list_unpublished_generations()
                .unwrap()
                .is_empty(),
            "a canonically equivalent fleet must not record a generation"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn distinct_fleet_entry_ids_capture_every_module() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_module(&data_home, "beta", "beta/state", 0x22);

        let result = state.backup_run(&json!({"captureOnly": true})).unwrap();
        assert_eq!(result["entries"], json!(2));
        let generations = state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap();
        assert_eq!(generations.len(), 1);
        assert_eq!(generations[0].entry_count, 2);
        let staging_dir = state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&generations[0].pub_id));
        assert!(
            staging_dir.is_dir(),
            "a successfully recorded generation must disarm provisional cleanup"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn declared_live_fleet_entry_ids_capture_every_module() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module_entries(
            &data_home,
            "broca",
            &[
                ("broca/session-wals", "session-wals", 0x11),
                ("broca/run-index", "run-index", 0x22),
                ("broca/leases", "leases", 0x33),
                ("broca/request-dumps", "request-dumps", 0x44),
            ],
        );
        write_fleet_module_entries(
            &data_home,
            "magic-context",
            &[
                ("magic-context/context-db", "context-db", 0x55),
                ("magic-context/module-store", "module-store", 0x66),
                ("magic-context/embedding-models", "embedding-models", 0x77),
                ("magic-context/rpc", "rpc", 0x88),
            ],
        );

        let result = state.backup_run(&json!({"captureOnly": true})).unwrap();
        assert_eq!(result["entries"], json!(8));
        let generations = state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap();
        assert_eq!(generations.len(), 1);
        assert_eq!(generations[0].entry_count, 8);

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn boot_reclaim_removes_only_unindexed_generation_directories() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let (key_epoch, bmk) = ks.write_key().unwrap();
        let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
        let orphan_pub_id = [0x31; 16];
        let indexed_pub_id = [0x32; 16];
        let journal = engram_core::staging::Journal {
            module_id: "fleet".into(),
            complete: true,
            ..Default::default()
        };
        for (pub_id, journal_id) in [(orphan_pub_id, [0x41; 16]), (indexed_pub_id, [0x42; 16])] {
            let dir = staging_root.join(hex16(&pub_id));
            std::fs::create_dir_all(&dir).unwrap();
            let staging = engram_core::staging::Staging {
                bmk: &bmk,
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch,
                dir,
            };
            let mut mint = || journal_id;
            staging.write_journal(&journal, &mut mint, &[]).unwrap();
        }
        state
            .store
            .as_ref()
            .unwrap()
            .record_generation(
                state.store.as_ref().unwrap().reserve_generation().unwrap(),
                indexed_pub_id,
                [0x51; 32],
                [0x52; 16],
                key_epoch,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                1,
            )
            .unwrap();

        let removed = state.reclaim_unindexed_staging();
        let orphan_dir = staging_root.join(hex16(&orphan_pub_id));
        let indexed_dir = staging_root.join(hex16(&indexed_pub_id));
        assert_eq!(removed, vec![orphan_dir.clone()]);
        assert!(
            !orphan_dir.exists(),
            "a complete journal without a generation row is unreachable and must be reclaimed"
        );
        assert!(
            indexed_dir.is_dir(),
            "a generation row must protect its complete staging directory"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn three_published_generations() -> (std::path::PathBuf, EngramState) {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        for _ in 0..3 {
            state.backup_run(&capture).unwrap();
        }
        let store = state.store.as_ref().unwrap();
        let generations = store.list_unpublished_generations().unwrap();
        assert_eq!(generations.len(), 3);
        for (index, generation) in generations.iter().enumerate() {
            store
                .complete_publication(
                    generation.device_seq,
                    generation.staged_bytes,
                    generation.entry_count,
                    (index + 1) as u64,
                    [index as u8 + 1; 16],
                )
                .unwrap();
        }
        for generation in &generations[..generations.len() - 1] {
            std::fs::remove_dir_all(path.join("staging").join(hex16(&generation.pub_id))).unwrap();
        }
        (path, state)
    }

    fn staging_snapshot(
        dir: &std::path::Path,
    ) -> std::collections::BTreeMap<String, (u64, std::time::SystemTime)> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let metadata = entry.metadata().unwrap();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    (metadata.len(), metadata.modified().unwrap()),
                )
            })
            // The upload-progress sidecar is publish bookkeeping, not
            // staged data; its append during publish is expected.
            .filter(|(name, _)| !name.starts_with("uploaded-"))
            .collect()
    }

    #[test]
    fn manifest_barrier_precedes_generation_record_callback() {
        let path = ceremony_test_dir();
        let staging = engram_core::staging::Staging {
            bmk: &[0x31; 32],
            account_id: [0x32; 16],
            keyset_id: [0x33; 16],
            key_epoch: 0,
            dir: path.clone(),
        };
        let journal = engram_core::staging::Journal {
            module_id: "ordering".into(),
            complete: true,
            ..Default::default()
        };
        let manifest_id = [0x34; 16];
        let mut next_id = 0u128;
        let mut mint = || {
            next_id += 1;
            next_id.to_le_bytes()
        };
        let record_called = std::cell::Cell::new(false);

        let error = commit_generation_after_staging_barrier(
            &staging,
            &journal,
            &mut mint,
            &[manifest_id],
            || {
                record_called.set(true);
                Ok(1)
            },
        )
        .unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(
            !record_called.get(),
            "the ledger callback must not run before the manifest joins the barrier"
        );

        std::fs::write(path.join(hex16(&manifest_id)), b"manifest").unwrap();
        let sequence = commit_generation_after_staging_barrier(
            &staging,
            &journal,
            &mut mint,
            &[manifest_id],
            || {
                record_called.set(true);
                Ok(41)
            },
        )
        .unwrap();
        assert_eq!(sequence, 41);
        assert!(record_called.get());
        assert_eq!(staging.resume().unwrap(), journal);

        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn capture_only_is_offline_and_publish_resumes_with_fresh_jwt() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "stale-at-capture").unwrap();
        let mut params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        let captured = state.backup_run(&params).unwrap();
        assert_eq!(captured["published"], json!(false));
        assert_eq!(cloud.request_count(), 0, "captureOnly must perform no HTTP");
        let (_, health_detail, health_metrics) = state.health_report();
        assert_eq!(health_metrics["enrolled"], json!(true));
        assert_eq!(health_metrics["stagedUnpublished"], json!(1));
        assert!(health_detail.contains("staged=1"));
        assert!(health_detail.contains("lastPublished=none"));
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        let before = staging_snapshot(&staging_dir);

        std::fs::write(&jwt_path, "fresh-at-publish").unwrap();
        params["captureOnly"] = json!(false);
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);
        let published = state.backup_publish(&params).unwrap();
        assert_eq!(published["generation"], json!(generation.device_seq));
        assert_eq!(published["published"], json!(true));
        assert_eq!(
            staging_snapshot(&staging_dir),
            before,
            "publish must not restage chunks"
        );
        assert!(cloud.request_count() > 0);
        assert!(
            cloud
                .bearers()
                .iter()
                .any(|bearer| bearer != "fresh-at-publish"),
            "publication should switch from the interactive JWT to a worker token"
        );
        let stats = state.store.as_ref().unwrap().generation_stats().unwrap();
        assert_eq!(stats.staged, 1, "resume publish must not recapture");
        assert_eq!(stats.staged_unpublished, 0);
        assert_eq!(
            state.backup_publish(&params).unwrap_err().0,
            "nothing_to_publish"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn staged_sim_publication() -> (
        std::path::PathBuf,
        EngramState,
        SimCloud,
        serde_json::Value,
        engram_store::GenerationRow,
        [u8; 16],
    ) {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "workerUrl": cloud.base_url,
                "accountJwt": "sim-test-jwt",
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let publish = json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
        });
        (path, state, cloud, publish, generation, ks.device_pseudonym)
    }

    fn journal_binding_path(path: &std::path::Path, pseudonym: &[u8; 16]) -> std::path::PathBuf {
        path.join(format!("intent-binding-{}.txt", hex16(pseudonym)))
    }

    fn journal_binding_text(path: &std::path::Path, pseudonym: &[u8; 16]) -> String {
        std::fs::read_to_string(journal_binding_path(path, pseudonym)).unwrap()
    }

    fn direct_journal_publish_args(
        path: &std::path::Path,
        keystore: &keystore::Keystore,
        pub_id: [u8; 16],
        manifest_object_id: [u8; 16],
        commit_hash: [u8; 32],
        journal_cursor: (u64, [u8; 16]),
    ) -> cloud::PublishArgs {
        let staging_dir = path.join("direct-journal-staging");
        std::fs::create_dir_all(&staging_dir).unwrap();
        cloud::PublishArgs {
            account_id: keystore.account_id,
            keyset_id: keystore.keyset_id,
            bmk: keystore.bmk_for_epoch(0).unwrap(),
            key_epoch: 0,
            journal_cursor,
            commit_hash,
            control_head: keystore.control_head,
            device_seed: keystore.device_seed,
            device_pseudonym: keystore.device_pseudonym,
            pub_id,
            attempt: 0,
            intent_digest: commit_hash,
            upload_set: Vec::new(),
            staging_dir,
            pins: Vec::new(),
            expected_head: None,
            staged_commit_hashes: Vec::new(),
            new_head: cloud::WireRefOwned {
                object_id: manifest_object_id,
                commit_hash,
                key_epoch: 0,
                encoding_id: 1,
            },
            progress_path: None,
            intent_binding_path: journal_binding_path(path, &keystore.device_pseudonym),
        }
    }

    fn direct_cloud_target(cloud: &SimCloud) -> cloud::CloudTarget {
        cloud::CloudTarget::new(cloud.base_url.clone(), "sim-test-jwt".into(), None)
    }

    fn assert_local_publication_complete(
        state: &EngramState,
        generation: &engram_store::GenerationRow,
        next_seq: u64,
        previous_object_id: [u8; 16],
    ) {
        let store = state.store.as_ref().unwrap();
        assert!(
            store
                .generation(Some(generation.device_seq))
                .unwrap()
                .unwrap()
                .published,
            "the cloud-proven generation must be marked published locally"
        );
        assert_eq!(
            store.journal_cursor().unwrap(),
            (next_seq, previous_object_id),
            "publication completion must advance the local journal cursor"
        );
    }

    #[test]
    fn ordinary_first_attempt_publish_records_intent_and_landed() {
        let (path, state, _, _) = backup_test_fixture();
        let keystore = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![keystore.genesis_wire.clone()]);
        let target = direct_cloud_target(&cloud);
        let commit_hash = [0x51; 32];
        cloud.set_head(keystore.device_pseudonym, commit_hash);

        let (_, cursor) = cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                [0x31; 16],
                [0x41; 16],
                commit_hash,
                (0, [0; 16]),
            ),
        )
        .unwrap();

        let chain = cloud.intent_bindings();
        assert_eq!(chain.len(), 2, "first publish records INTENT and LANDED");
        assert!(chain.contains_key(&0));
        assert!(chain.contains_key(&1));
        assert_eq!(cursor, (2, chain[&1]));

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn same_publication_retry_with_moved_cursor_replays_identical_journal_bytes() {
        let (path, state, _, _) = backup_test_fixture();
        let keystore = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![keystore.genesis_wire.clone()]);
        let target = direct_cloud_target(&cloud);
        let pub_id = [0x32; 16];
        let manifest_id = [0x42; 16];
        let commit_hash = [0x52; 32];
        cloud.reject_operation(
            engram_core::signed_req::Operation::ManifestHeadCas as u8,
            500,
            "head CAS response lost",
        );

        let first = cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                pub_id,
                manifest_id,
                commit_hash,
                (0, [0; 16]),
            ),
        );
        assert!(first.is_err(), "attempt one must stop after binding INTENT");
        let first_id = cloud.intent_bindings()[&0];
        let first_wire = cloud
            .object_wire(&first_id)
            .expect("attempt one stored the bound journal wire");

        cloud.clear_reject_operation();
        cloud.set_head(keystore.device_pseudonym, commit_hash);
        let (_, cursor) = cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                pub_id,
                manifest_id,
                commit_hash,
                (0, [0xA5; 16]),
            ),
        )
        .unwrap();

        let chain = cloud.intent_bindings();
        assert_eq!(chain.len(), 2, "the retry reuses seq 0; LANDED uses seq 1");
        assert_eq!(chain[&0], first_id);
        assert_eq!(cursor, (2, chain[&1]));
        assert_eq!(
            cloud.object_wire(&first_id).unwrap(),
            first_wire,
            "a moved local predecessor must not change bytes already sent for this publication"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn different_publication_at_same_sequence_gets_fresh_binding_and_converges() {
        let (path, state, _, _) = backup_test_fixture();
        let keystore = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![keystore.genesis_wire.clone()]);
        let target = direct_cloud_target(&cloud);
        cloud.reject_operation(
            engram_core::signed_req::Operation::ManifestHeadCas as u8,
            500,
            "head CAS response lost",
        );

        assert!(cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                [0x33; 16],
                [0x43; 16],
                [0x53; 32],
                (0, [0; 16]),
            ),
        )
        .is_err());
        let earlier_id = cloud.intent_bindings()[&0];

        cloud.clear_reject_operation();
        cloud.set_head(keystore.device_pseudonym, [0x54; 32]);
        let (_, cursor) = cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                [0x34; 16],
                [0x44; 16],
                [0x54; 32],
                (0, [0; 16]),
            ),
        )
        .unwrap();

        let chain = cloud.intent_bindings();
        assert_eq!(chain[&0], earlier_id);
        assert_eq!(chain.len(), 3, "conflicting seq 0, new INTENT, then LANDED");
        assert!(chain.contains_key(&1));
        assert!(chain.contains_key(&2));
        assert_eq!(cursor, (3, chain[&2]));
        let seq_zero_ids = journal_binding_text(&path, &keystore.device_pseudonym)
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                (parts.next()? == "0").then(|| parts.next().unwrap().to_string())
            })
            .collect::<Vec<_>>();
        assert_eq!(seq_zero_ids.len(), 2);
        assert_ne!(
            seq_zero_ids[0], seq_zero_ids[1],
            "two publications at one sequence must never share an object id"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn legacy_sequence_only_binding_is_not_assigned_to_a_new_publication() {
        let (path, state, _, _) = backup_test_fixture();
        let keystore = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![keystore.genesis_wire.clone()]);
        let target = direct_cloud_target(&cloud);
        let legacy_id = [0xE1; 16];
        let legacy_nonce = [0xE2; 24];
        std::fs::write(
            journal_binding_path(&path, &keystore.device_pseudonym),
            format!("0 {} {}\n", hex16(&legacy_id), hex_bytes(&legacy_nonce)),
        )
        .unwrap();
        cloud.replace_object(
            legacy_id,
            b"ciphertext from an unknown publication".to_vec(),
        );
        let commit_hash = [0x55; 32];
        cloud.set_head(keystore.device_pseudonym, commit_hash);

        cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                [0x35; 16],
                [0x45; 16],
                commit_hash,
                (0, [0; 16]),
            ),
        )
        .unwrap();

        assert_ne!(
            cloud.intent_bindings()[&0],
            legacy_id,
            "a legacy row cannot identify which publication owns its bytes"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn journal_object_binding_refusal_names_object_sequence_and_reason() {
        let (path, state, _, _) = backup_test_fixture();
        let keystore = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![keystore.genesis_wire.clone()]);
        let target = direct_cloud_target(&cloud);
        let pub_id = [0x36; 16];
        let manifest_id = [0x46; 16];
        let commit_hash = [0x56; 32];
        cloud.reject_operation(
            engram_core::signed_req::Operation::ManifestHeadCas as u8,
            500,
            "head CAS response lost",
        );
        assert!(cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                pub_id,
                manifest_id,
                commit_hash,
                (0, [0; 16]),
            ),
        )
        .is_err());
        let object_id = cloud.intent_bindings()[&0];
        cloud.replace_object(object_id, b"a different upload binding".to_vec());
        cloud.clear_reject_operation();

        let error = cloud::publish_blocking(
            &target,
            direct_journal_publish_args(
                &path,
                &keystore,
                pub_id,
                manifest_id,
                commit_hash,
                (0, [0; 16]),
            ),
        )
        .unwrap_err();
        let diagnostic = format!("{error:?}");
        assert!(diagnostic.contains(&format!("object_id={}", hex16(&object_id))));
        assert!(diagnostic.contains("intent_seq=0"));
        assert!(diagnostic.contains("object id already has another binding"));

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn lost_landed_response_retries_same_binding_and_completes_publication() {
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        cloud.set_head(pseudonym, generation.commit_hash);
        cloud.drop_next_journal_response(engram_core::journal_records::KIND_LANDED);

        let first = state.backup_publish(&publish);
        assert!(
            first.is_err(),
            "a lost LANDED response is still ambiguous during the first attempt"
        );
        let after_loss = cloud.intent_bindings();
        let (&landed_seq, &landed_id) = after_loss.iter().max_by_key(|(seq, _)| *seq).unwrap();
        assert_eq!(
            landed_seq, 1,
            "the dropped response follows the committed LANDED record"
        );
        assert!(
            journal_binding_text(&path, &pseudonym)
                .lines()
                .any(|line| line.starts_with(&format!("{landed_seq} {} ", hex16(&landed_id)))),
            "the exact LANDED binding must be durable before its response can be lost"
        );
        assert!(
            !state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .unwrap()
                .published,
            "an ambiguous first attempt must not complete locally"
        );

        let retried = state.backup_publish(&publish).unwrap();
        assert_eq!(retried["published"], json!(true));
        assert_local_publication_complete(&state, &generation, landed_seq + 1, landed_id);

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn landed_record_steps_past_a_different_binding_and_records_new_sequence() {
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        cloud.set_head(pseudonym, generation.commit_hash);
        cloud.conflict_next_journal_record(engram_core::journal_records::KIND_LANDED);

        let published = state.backup_publish(&publish).unwrap();
        assert_eq!(published["published"], json!(true));
        let chain = cloud.intent_bindings();
        assert_eq!(chain.len(), 3, "INTENT, conflicting binding, then LANDED");
        assert_eq!(chain.get(&1), Some(&[0xED; 16]));
        let landed_id = *chain.get(&2).expect("LANDED must step to sequence 2");
        assert_ne!(landed_id, [0xED; 16]);
        assert!(
            journal_binding_text(&path, &pseudonym)
                .lines()
                .any(|line| line.starts_with(&format!("2 {} ", hex16(&landed_id)))),
            "the successful stepped-forward binding must be recorded locally"
        );
        assert_local_publication_complete(&state, &generation, 3, landed_id);

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn landed_record_step_forward_refuses_other_409s_and_probe_exhaustion() {
        // A different 409 is a real protocol failure, not permission to skip.
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        cloud.set_head(pseudonym, generation.commit_hash);
        cloud.reject_journal_record(
            engram_core::journal_records::KIND_LANDED,
            409,
            "intent seq gap (chain is gapless)",
            false,
        );
        let wrong_409 = state.backup_publish(&publish).unwrap_err();
        assert_eq!(wrong_409.0, "publish_cloud_publish_failed");
        assert!(wrong_409.1.contains("intent seq gap"));
        assert!(
            !state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .unwrap()
                .published
        );
        assert_eq!(state.store.as_ref().unwrap().journal_cursor().unwrap().0, 0);
        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);

        // Even the recoverable refusal is bounded against the original cursor.
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        cloud.set_head(pseudonym, generation.commit_hash);
        cloud.reject_journal_record(
            engram_core::journal_records::KIND_LANDED,
            409,
            "intent seq already bound differently",
            true,
        );
        let exhausted = state.backup_publish(&publish).unwrap_err();
        assert_eq!(exhausted.0, "publish_cloud_publish_failed");
        assert!(
            exhausted
                .1
                .contains("journal intent chain refused 16 consecutive sequences from 0"),
            "probe exhaustion must fail loudly: {exhausted:?}"
        );
        let binding_text = journal_binding_text(&path, &pseudonym);
        let highest_binding = binding_text
            .lines()
            .filter_map(|line| {
                let mut parts = line.split_whitespace();
                Some((
                    parts.next()?.parse::<u64>().ok()?,
                    parts.next()?.to_string(),
                ))
            })
            .max_by_key(|(seq, _)| *seq)
            .unwrap();
        assert_eq!(
            highest_binding.0, 16,
            "the probe must stop at the shared bound"
        );
        assert!(
            exhausted
                .1
                .contains(&format!("object_id={}", highest_binding.1)),
            "probe exhaustion must name the last refused object: {exhausted:?}"
        );
        assert!(exhausted.1.contains("intent_seq=16"));
        assert!(exhausted.1.contains("intent seq already bound differently"));
        assert!(
            !state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .unwrap()
                .published
        );
        assert_eq!(state.store.as_ref().unwrap().journal_cursor().unwrap().0, 0);

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn reconciled_head_cas_survives_a_lost_landed_response() {
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        cloud.reject_operation(
            engram_core::signed_req::Operation::ManifestHeadCas as u8,
            500,
            r#"{"code":"INTERNAL SERVER ERROR"}"#,
        );
        cloud.set_head(pseudonym, generation.commit_hash);
        cloud.drop_next_journal_response(engram_core::journal_records::KIND_LANDED);

        assert!(
            state.backup_publish(&publish).is_err(),
            "the first attempt loses the post-commit LANDED response"
        );
        let chain = cloud.intent_bindings();
        let (&landed_seq, &landed_id) = chain.iter().max_by_key(|(seq, _)| *seq).unwrap();
        let retried = state.backup_publish(&publish).unwrap();
        assert_eq!(retried["published"], json!(true));
        assert_eq!(
            retried["cloud"]["reconciled"],
            json!("readback"),
            "the head-CAS verdict must remain the readback's LANDED classification"
        );
        assert_local_publication_complete(&state, &generation, landed_seq + 1, landed_id);

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A publish that dies AFTER binding its journal intent must converge on
    /// retry rather than deadlock.
    ///
    /// The gateway's intent chain is gapless per device, and a repeat of an
    /// already-bound sequence is idempotent ONLY when the object id matches.
    /// The publish path used to mint a fresh random object id on every
    /// attempt, so a retry was guaranteed to differ in exactly the field the
    /// idempotency check compares: every attempt refused "already bound
    /// differently", forever. That took a live generation dark for hours
    /// after its first attempt bound a sequence and then failed at the head
    /// CAS.
    ///
    /// Arm 1 is the convergence: attempt 1 binds the sequence and fails at
    /// the CAS; attempt 2 must reuse the SAME object id and publish.
    /// Arm 2 is the control that gives arm 1 meaning: with the binding
    /// unavailable — the state of every attempt made before it was recorded
    /// — the sequence cannot be satisfied, and publishing must still complete
    /// by stepping to the next sequence rather than looping on a refusal it
    /// can never clear.
    #[test]
    fn a_publish_retry_reuses_its_bound_intent_object_and_steps_past_an_unreproducible_one() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "captureOnly": true,
        });
        state.backup_run(&params).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let publish = json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
        });

        // ATTEMPT 1 — the intent binds, then the head CAS is refused. This is
        // the exact interleaving that stranded production: the sequence is
        // taken server-side while the publish reports failure.
        cloud.reject_operation(2, 500, r#"{"code":"INTERNAL SERVER ERROR"}"#);
        assert!(
            state.backup_publish(&publish).is_err(),
            "the refused CAS must fail the publish"
        );
        let bound = cloud.intent_bindings();
        assert!(
            !bound.is_empty(),
            "attempt 1 must have bound an intent sequence, or there is no \
             deadlock to converge out of"
        );
        let (&seq, _) = bound.iter().next().unwrap();

        // ATTEMPT 2 — same generation, CAS now succeeds.
        cloud.clear_reject_operation();
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);
        let published = state.backup_publish(&publish).unwrap();
        assert_eq!(published["published"], json!(true));

        // THE SEQUENCE IS THE SUBJECT, NOT THE BINDING. Asserting that seq's
        // stored object id is unchanged proves nothing: the harness never
        // overwrites a bound sequence, so that holds even when the retry
        // presents a different id and is refused. What discriminates is
        // WHICH SEQUENCE the publication ended on. Reusing the bound id makes
        // the retry idempotent, so the intent lands on `seq` and the LANDED
        // record takes seq+1. Minting a fresh id forces a 409, the loop steps
        // forward, and both records land higher.
        let chain = cloud.intent_bindings();
        let highest = chain.keys().copied().max().unwrap();
        assert_eq!(
            highest,
            seq + 1,
            "a converged retry reuses seq {seq} and lands its LANDED record at \
             {}, so the chain must end there; a higher tail means the retry \
             minted a fresh id, was refused as already-bound, and stepped past \
             a sequence it could have satisfied. chain: {:?}",
            seq + 1,
            {
                let mut seqs = chain.keys().copied().collect::<Vec<_>>();
                seqs.sort_unstable();
                seqs
            }
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);

        // ARM 2 — THE BINDING IS UNREPRODUCIBLE. This is the state of every
        // attempt made before the sidecar existed, including the live account
        // that prompted this fix: a sequence bound server-side to an id
        // nothing local can name, with no route exposing the server's intent
        // chain to recover it. Publishing must still complete by stepping
        // past that sequence. Without the step the retry presents an id it
        // can never reproduce and the generation never publishes again.
        //
        // A separate fixture rather than a second generation on the first:
        // publishing twice drags in the retention migration walk, whose
        // failure would be indistinguishable from the one under test.
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "captureOnly": true,
        });
        state.backup_run(&params).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let publish = json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
        });

        cloud.reject_operation(2, 500, r#"{"code":"INTERNAL SERVER ERROR"}"#);
        assert!(state.backup_publish(&publish).is_err());
        let stranded = cloud.intent_bindings().keys().copied().max().unwrap();

        // Erase the local memory of what was bound, leaving exactly the
        // unrecoverable state the live account is in.
        let binding_path = path.join(format!(
            "intent-binding-{}.txt",
            hex16(&ks.device_pseudonym)
        ));
        std::fs::remove_file(&binding_path).expect("the binding sidecar must exist to be removed");

        cloud.clear_reject_operation();
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);
        let recovered = state.backup_publish(&publish);
        assert!(
            recovered.is_ok(),
            "a sequence bound to an unreproducible id must be stepped past, \
             not retried forever: {recovered:?}"
        );
        assert!(
            cloud.intent_bindings().keys().copied().max().unwrap() > stranded,
            "the publication must have moved onto a later sequence than the \
             one it could not satisfy"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// False-positive regression: an exact staged commit is local publication
    /// evidence, so reconciliation adopts that generation and retires every
    /// later plan that is immutably bound to the superseded head.
    #[test]
    fn an_observed_unpublished_generation_is_adopted_and_every_later_plan_is_retired() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "captureOnly": true,
        });
        for _ in 0..3 {
            state.backup_run(&capture).unwrap();
        }
        let staged = state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap();
        assert_eq!(staged.len(), 3);
        let adopted = staged[0].clone();
        let later = staged[1..].to_vec();
        let later_dirs = later
            .iter()
            .map(|generation| path.join("staging").join(hex16(&generation.pub_id)))
            .collect::<Vec<_>>();

        // SimCloud can model a cloud head owned by an unpublished local row
        // independently of the generation this publish attempt is draining.
        cloud.set_head(ks.device_pseudonym, adopted.commit_hash);
        let outcome = state.backup_publish(&cloud.params()).unwrap_err();
        assert_eq!(
            outcome.0, "stale_dedup_plan",
            "the attempted newer plan is stale after adoption: {outcome:?}"
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(adopted.device_seq))
                .unwrap()
                .is_some_and(|generation| generation.published),
            "the exact staged commit observed in the cloud must become published locally"
        );
        for (generation, staging_dir) in later.iter().zip(later_dirs) {
            assert!(
                state
                    .store
                    .as_ref()
                    .unwrap()
                    .generation(Some(generation.device_seq))
                    .unwrap()
                    .is_none(),
                "later generation {} retained its stale immutable plan",
                generation.device_seq
            );
            assert!(
                !staging_dir.exists(),
                "later generation {} retained its staging directory",
                generation.device_seq
            );
        }

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Detector control: a cloud head with no exact staged commit match remains
    /// rollback/equivocation evidence and must not mutate the local ledger.
    #[test]
    fn an_observed_head_unknown_to_every_staged_generation_still_raises_equivocation() {
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        let mut unknown = [0xA5; 32];
        if unknown == generation.commit_hash {
            unknown[0] ^= 0xff;
        }
        cloud.set_head(pseudonym, unknown);

        let error = state.backup_publish(&publish).unwrap_err();
        assert_eq!(error.0, "publish_cloud_equivocation_detected", "{error:?}");
        assert!(error.1.contains("possible rollback/equivocation"));
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some_and(|generation| !generation.published),
            "an unknown cloud head must not mark any staged generation published"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A FAILED HEAD-CAS RESPONSE IS NOT PROOF THE CAS FAILED, and
    /// treating it as proof made a landed publication permanently
    /// unpublishable.
    ///
    /// The gateway moves the head and finalizes the reservation in one
    /// transaction, so a response lost after that commit leaves the head
    /// ADVANCED while the caller sees an error. Propagating that error
    /// skipped the readback whose entire job is deciding which happened.
    /// Every later retry then re-reserved the same (pub_id, attempt),
    /// got the FINALIZED state back as a success, and died at the CAS
    /// with `reservation not admissible` — a correct refusal with no
    /// reachable recovery, because the publication had already landed.
    ///
    /// THE TWO ARMS DIFFER IN ONE FACT: whether the head moved. Both
    /// see the identical CAS error, so nothing but the readback can
    /// separate them — which is exactly the claim under test.
    #[test]
    fn a_failed_head_cas_is_reconciled_by_readback_only_when_the_head_actually_moved() {
        // ARM 1 — the CAS applied and its response was lost. The head
        // names our commit, so the publication is durable and must be
        // reported published despite the error.
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "captureOnly": true,
        });
        state.backup_run(&params).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let publish = json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
        });

        cloud.reject_operation(2, 500, r#"{"code":"INTERNAL SERVER ERROR"}"#);
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);
        let landed = state.backup_publish(&publish);
        assert!(
            landed.is_ok(),
            "the head names our commit, so the publication landed and the lost \
             response must be reconciled rather than raised: {landed:?}"
        );
        assert_eq!(landed.unwrap()["published"], json!(true));
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .unpublished_generation(None)
                .unwrap()
                .is_none(),
            "a reconciled publication must be marked published locally, or the \
             scheduler retries a generation that is already durable"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);

        // ARM 2 — THE CONTROL. Identical CAS error, but the head never
        // moved. Without this arm, arm 1 passes under a module that
        // ignores CAS failures entirely and reports every publication
        // durable — the opposite defect, and a far worse one.
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "captureOnly": true,
        });
        state.backup_run(&params).unwrap();
        let publish = json!({
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
        });

        cloud.reject_operation(2, 500, r#"{"code":"INTERNAL SERVER ERROR"}"#);
        let not_landed = state.backup_publish(&publish);
        assert!(
            not_landed.is_err(),
            "the head did not move, so the publication is NOT durable and must \
             not be reported published"
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .unpublished_generation(None)
                .unwrap()
                .is_some(),
            "an unlanded publication must stay staged for a later attempt"
        );
        let _ = ks;

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn backup_run_publish_failure_is_prefixed_and_leaves_staged_generation() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let dead_address = listener.local_addr().unwrap();
        drop(listener);
        let error = state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "workerUrl": format!("http://{dead_address}"),
                "accountJwt": "unreachable-test",
            }))
            .unwrap_err();
        assert!(
            error.0.starts_with("publish_"),
            "unexpected code: {error:?}"
        );
        let status = state.status(&json!({"captureOnly": true}));
        assert_eq!(status["lastGeneration"]["published"], json!(false));
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation_stats()
                .unwrap()
                .staged_unpublished,
            1
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn backup_publish_reports_missing_staging_with_recapture_guidance() {
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        std::fs::remove_dir_all(path.join("staging").join(hex16(&generation.pub_id))).unwrap();
        let (code, detail) = state.backup_publish(&json!({})).unwrap_err();
        assert_eq!(code, "staging_missing");
        assert!(detail.contains("re-run backup.run"));

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn backup_publish_reports_committed_generation_missing_manifest() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let store = state.store.as_ref().unwrap();
        let generation = store.unpublished_generation(None).unwrap().unwrap();
        let manifest = path
            .join("staging")
            .join(hex16(&generation.pub_id))
            .join(hex16(&generation.manifest_object_id));
        std::fs::remove_file(manifest).unwrap();
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);

        let (code, detail) = state.backup_publish(&cloud.params()).unwrap_err();
        assert_eq!(code, "staging_missing");
        assert!(detail.contains("staged manifest"), "detail={detail}");
        assert!(detail.contains("re-run backup.run"), "detail={detail}");
        assert_eq!(
            store.unpublished_generation(None).unwrap(),
            Some(generation),
            "a missing manifest does not erase the committed ledger row"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A publish blocked by a stale control head must say SO, rather than
    /// reporting the account JWT's refusal that follows it.
    ///
    /// The production failure this pins: the mint is fenced on the persisted
    /// control head, so a device whose head has fallen behind is refused 403
    /// "request verification failed". Publish then falls back to the account
    /// JWT, which on this deployment is long expired, and the operator sees
    /// 401 "invalid token" — an expired-credential story for what is really
    /// a durable state divergence between device and server. Backups stopped
    /// for hours while the only visible error pointed at the wrong system,
    /// and recovering the real reason meant rebuilding the mint request by
    /// hand and POSTing it.
    ///
    /// The control arm is what makes this non-vacuous: the SAME publish with
    /// a current head must succeed past the credential gate, so the failure
    /// arm cannot pass on a publish that was broken for any other reason.
    #[test]
    fn publish_names_the_mint_refusal_not_the_jwt_fallback() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();

        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();

        // TREATMENT FIRST, deliberately: a refused publish leaves the
        // generation staged, so the control arm can then run against the
        // SAME generation. Running the control first would publish it and
        // leave the treatment arm nothing to attempt — which fails with
        // `nothing_to_publish` and would look like the credential assertion
        // was simply wrong.
        //
        // The server's chain has advanced past this device's persisted head,
        // so every mint is refused, and the account JWT is dead exactly as in
        // production.
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let (chain, _remote_head) = chain_with_remote_advance(&ks);
        cloud.set_chain(chain);
        cloud.set_generation(1);
        cloud.expire_account_jwt();
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);

        let (code, detail) = state
            .backup_publish(&cloud.params())
            .expect_err("a stale head must block publication");
        assert_eq!(code, "publish_cloud_credential_failed", "detail={detail}");
        assert!(
            detail.contains("mint refused"),
            "the mint's own refusal must be named, not just the JWT's: {detail}"
        );
        drop(cloud);

        // The SECOND composite site: the chain read above 401s only because
        // the JWT is dead. When the chain read SUCCEEDS but the mint is still
        // refused, publication stops at the terminal gate instead — a
        // different line, needing its own proof that it names the mint.
        // Here the JWT works, so the fallback read returns a non-empty chain
        // and control reaches that gate with the mint still refused.
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let (chain, _) = chain_with_remote_advance(&ks);
        cloud.set_chain(chain);
        cloud.set_generation(1);
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);

        let (code, detail) = state
            .backup_publish(&cloud.params())
            .expect_err("a refused mint must block publication even with a live JWT");
        assert_eq!(code, "publish_cloud_credential_failed", "detail={detail}");
        assert!(
            detail.contains("mint refused"),
            "the terminal gate must name the mint refusal too: {detail}"
        );
        drop(cloud);

        // Control: same staged generation, current head, live JWT. The
        // credential gate is passed, so whatever happens next is not a
        // credential failure. Without this arm the treatment arm would pass
        // on a publish broken for any unrelated reason.
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);
        let control_code = state
            .backup_publish(&cloud.params())
            .err()
            .map(|(code, _)| code);
        assert_ne!(
            control_code.as_deref(),
            Some("publish_cloud_credential_failed"),
            "control arm: a current head must pass the credential gate"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Mid-stream PUT read: metadata/intent bind while every wire is present,
    /// then one upload-set object file is yanked at reserve time. Publish must
    /// surface typed `staging_missing` from the on-disk read (not panic / not
    /// a generic cloud failure).
    #[test]
    fn publish_missing_one_upload_wire_is_staging_missing() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        let manifest_name = hex16(&generation.manifest_object_id);
        // Pick one content-addressed wire that is not the manifest; yank it
        // only when reserve (/op) runs so local metadata binding still succeeds.
        let victim = std::fs::read_dir(&staging_dir)
            .unwrap()
            .map(|e| e.unwrap())
            .find(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.len() == 32
                    && name.chars().all(|c| c.is_ascii_hexdigit())
                    && name != manifest_name
                    && e.file_type().unwrap().is_file()
            })
            .expect("staged capture must leave at least one non-manifest wire");
        cloud.set_delete_on_first_op(victim.path());
        cloud.set_head(ks.device_pseudonym, generation.commit_hash);

        let (code, detail) = state.backup_publish(&cloud.params()).unwrap_err();
        assert_eq!(code, "staging_missing", "detail={detail}");
        assert!(
            detail.contains("re-run backup.run"),
            "expected recapture guidance, got: {detail}"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Load the store's dedup map as a `DedupMap` (open the sealed blob under
    /// epoch-0's BMK, the same way the capture path does). Returns None when
    /// the map is absent (cleared or never written).
    fn load_dedup_map(
        state: &EngramState,
        ks: &keystore::Keystore,
    ) -> Option<engram_core::dedup::DedupMap> {
        let store = state.store.as_ref()?;
        let (object_id, blob) = store.get_dedup_map().ok().flatten()?;
        let ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id,
            object_type: engram_core::envelope::ObjectType::DedupMap,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let bmk = ks.bmk_for_epoch(0)?;
        let body = engram_core::envelope::open(&bmk, &ctx, &blob).ok()?;
        serde_json::from_slice::<engram_core::dedup::DedupMap>(&body).ok()
    }

    fn make_staged_generation_stale(
        path: &std::path::Path,
        state: &EngramState,
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
    ) -> engram_core::staging::Journal {
        let published = state
            .store
            .as_ref()
            .unwrap()
            .newest_published_generation()
            .unwrap()
            .unwrap();
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: path.join("staging").join(hex16(&generation.pub_id)),
        };
        let mut journal = staging.resume().unwrap();
        let mut mismatched_object_id = published.manifest_object_id;
        mismatched_object_id[0] ^= 0xff;
        journal
            .publication
            .as_mut()
            .expect("captured generation must have a publication plan")
            .expected_head = Some(engram_core::staging::StagedCommitRef {
            object_id: mismatched_object_id,
            commit_hash: published.commit_hash,
            key_epoch: published.key_epoch,
            encoding_id: 1,
        });
        assert!(EngramState::generation_is_stale(
            Some(&journal),
            Some(&published)
        ));
        let mut mint = || {
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).expect("OS CSPRNG");
            id
        };
        staging.write_journal(&journal, &mut mint, &[]).unwrap();
        journal
    }

    fn staged_successor_after_published_head() -> (
        std::path::PathBuf,
        EngramState,
        SimCloud,
        keystore::Keystore,
        engram_store::GenerationRow,
    ) {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        state.backup_run(&capture).unwrap();
        let published = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        cloud.set_head(ks.device_pseudonym, published.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": published.device_seq,
            }))
            .unwrap();

        state.backup_run(&capture).unwrap();
        let successor = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        (path, state, cloud, ks, successor)
    }

    /// Test 1 (Bug 1): a successful publish sweeps a stale sibling — its
    /// generations row is gone, its staging dir is gone — while the
    /// published generation stays warm (its staging dir remains).
    #[test]
    fn publish_sweeps_stale_sibling_generation() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        // Gen 1: staged, unpublished, expected_head = None (no published gen).
        state.backup_run(&params).unwrap();
        let gen1 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        // Gen 2: staged, unpublished, expected_head = None (gen 1 is still
        // unpublished, so published_generation_before(2) = None). This is the
        // stranded shape: gen 2 was captured while publish was blocked.
        state.backup_run(&params).unwrap();
        let gen2 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(Some(gen1.device_seq + 1))
            .unwrap()
            .unwrap();
        let gen2_staging = path.join("staging").join(hex16(&gen2.pub_id));
        assert!(
            gen2_staging.is_dir(),
            "gen 2 staging dir exists before sweep"
        );

        // Publish gen 1. The post-publish sweep re-evaluates gen 2: its
        // expected_head (None) no longer matches the new published head
        // (gen 1's manifest) → stale → swept.
        cloud.set_head(ks.device_pseudonym, gen1.commit_hash);
        let published = state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen1.device_seq,
            }))
            .unwrap();
        assert_eq!(published["published"], json!(true));

        // Gen 2's row is gone and its staging dir is removed.
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(gen2.device_seq))
                .unwrap()
                .is_none(),
            "stale sibling generation row must be swept"
        );
        assert!(
            !gen2_staging.exists(),
            "stale sibling staging dir must be removed"
        );
        // Gen 1 (published) remains warm.
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(gen1.device_seq))
                .unwrap()
                .is_some(),
            "published generation row must remain"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Test 2 (Bug 1): a staged generation whose plan chains onto the
    /// just-published head (expected_head == its manifest) SURVIVES the
    /// sweep.
    #[test]
    fn sweep_keeps_chaining_sibling_generation() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        // Gen 1: staged + published. After this, the published head is
        // gen 1's manifest.
        state.backup_run(&capture).unwrap();
        let gen1 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        cloud.set_head(ks.device_pseudonym, gen1.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen1.device_seq,
            }))
            .unwrap();

        // Gen 2: captured AFTER gen 1 published. Its expected_head chains
        // onto gen 1's manifest (published_generation_before(2) = gen 1).
        state.backup_run(&capture).unwrap();
        let gen2 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let gen2_staging = path.join("staging").join(hex16(&gen2.pub_id));
        assert!(gen2_staging.is_dir());

        // Re-run the sweep directly. Gen 2 chains onto the current published
        // head (gen 1's manifest) → NOT stale → survives.
        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(gen2.device_seq))
                .unwrap()
                .is_some(),
            "chaining sibling must survive the sweep"
        );
        assert!(
            gen2_staging.is_dir(),
            "chaining sibling staging dir must remain"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn published_head_read_failure_preserves_staged_row_and_directory() {
        let (path, state, cloud, ks, generation) = staged_successor_after_published_head();
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: staging_dir.clone(),
        };
        let journal = staging.resume().unwrap();
        assert!(
            journal
                .publication
                .as_ref()
                .and_then(|plan| plan.expected_head.as_ref())
                .is_some(),
            "the fixture must become stale if a published head is mistaken for absence"
        );
        assert!(
            EngramState::generation_is_stale(Some(&journal), None),
            "the false-absence input must reach the destructive predicate"
        );

        let mut fault = PublishedHeadReadFault::new(&path.join("store.db"));
        let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
        let unreadable_head: rusqlite::Result<Option<i64>> = connection.query_row(
            "SELECT MAX(device_seq) FROM generations WHERE published = 1",
            [],
            |row| row.get(0),
        );
        assert!(
            unreadable_head.is_err(),
            "the populated store must expose the planted published-head read failure"
        );
        drop(connection);
        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        fault.restore();

        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some(),
            "an unknown published head must not authorize durable row deletion"
        );
        assert!(
            staging_dir.is_dir(),
            "an unknown published head must not authorize staging directory deletion"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_staging_defers_sweep_and_resumes_same_journal_after_permissions_return() {
        let (path, state, cloud, ks, generation) = staged_successor_after_published_head();
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: staging_dir.clone(),
        };
        let expected_journal = staging.resume().unwrap();
        let mut unreadable = UnreadablePathGuard::new(&staging_dir);
        let fault = std::fs::read_dir(&staging_dir)
            .expect_err("mode 000 must make the staging directory unreadable");
        assert_eq!(fault.kind(), std::io::ErrorKind::PermissionDenied);

        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some(),
            "an unknown journal state must not authorize durable row deletion"
        );

        unreadable.restore();
        let resumed = staging
            .resume()
            .expect("restoring access must make the deferred generation resumable");
        assert_eq!(
            resumed, expected_journal,
            "deferral must preserve the exact publishable journal"
        );
        assert!(
            resumed.publication.is_some(),
            "the journal must decode its plan"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn incomplete_staging_with_absent_journal_bin_is_still_swept() {
        let (path, state, cloud, ks, generation) = staged_successor_after_published_head();
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        std::fs::remove_file(staging_dir.join("journal.bin")).unwrap();
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: staging_dir.clone(),
        };
        assert!(matches!(
            staging.resume(),
            Err(engram_core::staging::StageError::Incomplete)
        ));

        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_none(),
            "a definitely incomplete staging journal must still be swept"
        );
        assert!(
            !staging_dir.exists(),
            "the incomplete generation's staging directory must be removed"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn captures_without_deletion_sign_consecutive_sequences_with_latest_parent() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });

        state.backup_run(&capture).unwrap();
        state.backup_run(&capture).unwrap();
        let generations = state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap();
        assert_eq!(generations.len(), 2);
        let first_commit = staged_manifest_commit(&state, &generations[0]);
        let second_commit = staged_manifest_commit(&state, &generations[1]);

        assert_eq!(
            first_commit.header.writer_device_seq,
            generations[0].device_seq
        );
        assert_eq!(
            second_commit.header.writer_device_seq,
            generations[1].device_seq
        );
        assert_eq!(
            generations[1].device_seq,
            generations[0].device_seq + 1,
            "ordinary captures must reserve consecutive identities"
        );
        assert!(first_commit.header.parents.is_empty());
        assert_eq!(second_commit.header.parents.len(), 1);
        assert_eq!(
            second_commit.header.parents[0].commit_hash, generations[0].commit_hash,
            "the next capture must parent the latest surviving commit"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn recapture_after_sweep_signs_fresh_reserved_sequence_and_surviving_parent() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        state.backup_run(&capture).unwrap();
        state.backup_run(&capture).unwrap();
        let staged = state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap();
        assert_eq!(staged.len(), 2);
        let published = staged[0].clone();
        let swept = staged[1].clone();
        let swept_commit = staged_manifest_commit(&state, &swept);
        assert_eq!(swept_commit.header.writer_device_seq, swept.device_seq);

        cloud.set_head(ks.device_pseudonym, published.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": published.device_seq,
            }))
            .unwrap();
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(swept.device_seq))
                .unwrap()
                .is_none(),
            "publishing the first generation must sweep its stale sibling"
        );

        state.backup_run(&capture).unwrap();
        let recaptured = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let recaptured_commit = staged_manifest_commit(&state, &recaptured);

        assert_eq!(
            recaptured_commit.header.writer_device_seq, recaptured.device_seq,
            "the signed identity must equal the explicitly inserted ledger sequence"
        );
        assert_ne!(
            recaptured_commit.header.writer_device_seq, swept_commit.header.writer_device_seq,
            "a swept generation's signed identity must remain consumed"
        );
        assert_ne!(
            recaptured.device_seq, swept_commit.header.writer_device_seq,
            "the inserted row must not reuse a previously signed identity"
        );
        assert_eq!(recaptured_commit.header.parents.len(), 1);
        assert_eq!(
            recaptured_commit.header.parents[0].commit_hash, published.commit_hash,
            "after a sweep the newest surviving commit remains the parent"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Test 3 (Bug 1, boot sweep): with a published generation present and a
    /// stale unpublished sibling on disk, the sweep helper retires it; with
    /// NO published generation, nothing is swept (fail-safe).
    #[test]
    fn boot_sweep_retires_stale_only_when_published_head_exists() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        // --- Case A: NO published generation. Two staged gens, both with
        // expected_head = None. Nothing is swept (fail-safe: no destruction
        // on a box that never proved cloud contact).
        state.backup_run(&capture).unwrap();
        let gen1 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        state.backup_run(&capture).unwrap();
        let gen2 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(Some(gen1.device_seq + 1))
            .unwrap()
            .unwrap();
        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(gen1.device_seq))
                .unwrap()
                .is_some(),
            "no published head → gen 1 must NOT be swept"
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(gen2.device_seq))
                .unwrap()
                .is_some(),
            "no published head → gen 2 must NOT be swept"
        );

        // --- Case B: publish gen 1, leaving gen 2 stranded (expected_head
        // = None ≠ gen 1's manifest). The boot sweep (called directly, as
        // the boot path does) retires gen 2.
        cloud.set_head(ks.device_pseudonym, gen1.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen1.device_seq,
            }))
            .unwrap();
        // After the publish, the post-publish sweep already retired gen 2.
        // Stage a fresh stale sibling to exercise the boot path directly:
        // capture gen 3 (expected_head = gen 1's manifest, since gen 1 is
        // now published) — this one chains and survives. Then corrupt its
        // journal to make it unreadable, simulating the stranded shape (a
        // journal that fails to open counts as stale when a published head
        // exists).
        state.backup_run(&capture).unwrap();
        let gen3 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let gen3_staging = path.join("staging").join(hex16(&gen3.pub_id));
        // Make the journal unreadable (wrong epoch key) by re-sealing under
        // a foreign BMK — resume() will fail, so the sweep treats it as
        // stale (a published head exists).
        let foreign_bmk = [0x99u8; 32];
        let foreign_staging = engram_core::staging::Staging {
            bmk: &foreign_bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: ks.write_key().unwrap().0,
            dir: gen3_staging.clone(),
        };
        let mut mint = || {
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).expect("OS CSPRNG");
            id
        };
        // Re-write the journal under the foreign key so the real key can't
        // open it (resume fails → stale).
        let journal = engram_core::staging::Journal {
            module_id: "fleet".into(),
            complete: true,
            publication: Some(engram_core::staging::PublicationPlan {
                upload_ids: vec![],
                pin_ids: vec![],
                expected_head: Some(engram_core::staging::StagedCommitRef {
                    object_id: [0xFF; 16],
                    commit_hash: [0xFF; 32],
                    key_epoch: 0,
                    encoding_id: 1,
                }),
            }),
            ..Default::default()
        };
        foreign_staging
            .write_journal(&journal, &mut mint, &[])
            .unwrap();

        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(gen3.device_seq))
                .unwrap()
                .is_none(),
            "unreadable journal + published head → gen 3 must be swept"
        );
        assert!(!gen3_staging.exists(), "swept gen 3 staging dir removed");

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Test 4 (Bug 2a): post-publish map truth. A digest present only in a
    /// swept (never-published) generation no longer resolves in the map; a
    /// digest in the published generation does.
    #[test]
    fn post_publish_dedup_map_reflects_only_published_generation() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        // Gen 1: staged, unpublished. Its chunk digests get warmed into the
        // dedup map at capture time (the pre-fix behavior).
        state.backup_run(&capture).unwrap();
        let gen1 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let gen1_journal = {
            let bmk = ks.bmk_for_epoch(gen1.key_epoch).unwrap();
            let staging = engram_core::staging::Staging {
                bmk: &bmk,
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch: gen1.key_epoch,
                dir: path.join("staging").join(hex16(&gen1.pub_id)),
            };
            staging.resume().unwrap()
        };
        // A digest from gen 1's staged items.
        let gen1_digest = gen1_journal
            .entries
            .values()
            .flatten()
            .next()
            .unwrap()
            .digest;

        // Gen 2: staged, unpublished. Its expected_head = None (gen 1 is
        // still unpublished). This is the stranded sibling. Capture
        // DIFFERENT content so gen 2's digest is distinct from gen 1's
        // (otherwise the rebuilt map would resolve the shared digest).
        std::fs::write(source.join("tree/data.bin"), vec![0xA5; 64_000]).unwrap();
        state.backup_run(&capture).unwrap();
        let gen2 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(Some(gen1.device_seq + 1))
            .unwrap()
            .unwrap();
        let gen2_journal = {
            let bmk = ks.bmk_for_epoch(gen2.key_epoch).unwrap();
            let staging = engram_core::staging::Staging {
                bmk: &bmk,
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch: gen2.key_epoch,
                dir: path.join("staging").join(hex16(&gen2.pub_id)),
            };
            staging.resume().unwrap()
        };
        let gen2_digest = gen2_journal
            .entries
            .values()
            .flatten()
            .next()
            .unwrap()
            .digest;

        // Before publish: the map was warmed from BOTH generations at capture
        // time, so both digests resolve.
        let map_before = load_dedup_map(&state, &ks).unwrap_or_default();
        assert!(
            map_before.lookup(&gen1_digest).is_some(),
            "gen 1 digest in map before publish"
        );
        assert!(
            map_before.lookup(&gen2_digest).is_some(),
            "gen 2 digest in map before publish (warmed from staged gen)"
        );

        // Publish gen 1. The post-publish sweep retires gen 2 (stale), and
        // the dedup map is rebuilt from EXACTLY gen 1's manifest entries.
        cloud.set_head(ks.device_pseudonym, gen1.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen1.device_seq,
            }))
            .unwrap();

        let map_after = load_dedup_map(&state, &ks).unwrap_or_default();
        assert!(
            map_after.lookup(&gen1_digest).is_some(),
            "gen 1 (published) digest must resolve after publish"
        );
        assert!(
            map_after.lookup(&gen2_digest).is_none(),
            "gen 2 (swept, never-published) digest must NOT resolve after publish"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A published manifest may resolve successfully without naming any reusable
    /// data objects. The readable and unreadable arms share one published head
    /// and one source tree; only manifest availability changes between them.
    #[test]
    fn zero_object_manifest_resolves_while_unreadable_manifest_refuses() {
        let (path, state, source, descriptor) = backup_test_fixture();
        std::fs::remove_file(source.join("tree/data.bin")).unwrap();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        let first = state.backup_run(&capture).unwrap();
        assert_eq!(
            first["totalChunks"].as_u64(),
            Some(0),
            "the published fixture must contain no data objects"
        );
        let gen1 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        cloud.set_head(ks.device_pseudonym, gen1.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen1.device_seq,
            }))
            .unwrap();
        assert!(
            load_dedup_map(&state, &ks)
                .unwrap_or_default()
                .rows
                .is_empty(),
            "a readable zero-object manifest authoritatively rebuilds an empty map"
        );

        let staging_dir = path.join("staging").join(hex16(&gen1.pub_id));
        let manifest = staging_dir.join(hex16(&gen1.manifest_object_id));
        assert!(
            manifest.exists(),
            "published manifest retained as warm cache"
        );

        // Add data after the empty generation was published, then hold the
        // published head, source, and empty map fixed across both arms.
        std::fs::write(source.join("tree/data.bin"), vec![0xA5; 96_000]).unwrap();
        let manifest_wire = std::fs::read(&manifest).unwrap();
        state.store.as_ref().unwrap().clear_dedup_map().unwrap();
        std::fs::remove_file(&manifest).unwrap();
        cloud.forget_object(&gen1.manifest_object_id);
        let error = state
            .backup_run(&capture)
            .expect_err("unreadable published manifest must refuse capture");
        assert_eq!(error.0, "dedup_map_unreadable", "typed refusal code");
        assert!(
            error.1.contains(&gen1.device_seq.to_string()),
            "refusal names the published generation it could not read: {}",
            error.1
        );

        // Restoring that same manifest is the only changed input. A successful
        // return is not enough: the new ledger row and chunk prove capture ran.
        std::fs::write(&manifest, manifest_wire).unwrap();
        let captured = state
            .backup_run(&capture)
            .expect("readable zero-object manifest must permit the next capture");
        let captured_seq = captured["generation"].as_u64().unwrap();
        assert!(captured_seq > gen1.device_seq);
        assert!(
            captured["totalChunks"].as_u64().unwrap() > 0,
            "the second capture must stage the newly added data"
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(captured_seq))
                .unwrap()
                .is_some(),
            "capture must commit a generation row"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A normal manifest still resolves to a populated map from either the
    /// retained staging copy or the cloud copy and allows capture to proceed.
    #[test]
    fn normal_manifest_resolves_and_warms_a_nonempty_map() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        state.backup_run(&capture).unwrap();
        let gen1 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        cloud.set_head(ks.device_pseudonym, gen1.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen1.device_seq,
            }))
            .unwrap();

        state.store.as_ref().unwrap().clear_dedup_map().unwrap();
        let captured = state
            .backup_run(&capture)
            .expect("staging-held normal manifest must permit capture");
        assert!(
            captured["generation"].as_u64().unwrap() > gen1.device_seq,
            "control capture must commit a newer generation"
        );
        assert!(
            !load_dedup_map(&state, &ks)
                .unwrap_or_default()
                .rows
                .is_empty(),
            "normal manifest must warm a populated map"
        );

        let manifest = path
            .join("staging")
            .join(hex16(&gen1.pub_id))
            .join(hex16(&gen1.manifest_object_id));
        let cloud_capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
        });
        state.store.as_ref().unwrap().clear_dedup_map().unwrap();
        std::fs::remove_file(&manifest).unwrap();
        let outcome = state.backup_run(&cloud_capture);
        if let Err((code, detail)) = &outcome {
            assert_ne!(
                code, "dedup_map_unreadable",
                "cloud-held normal manifest must satisfy resolution: {detail}"
            );
        }
        assert!(
            !load_dedup_map(&state, &ks)
                .unwrap_or_default()
                .rows
                .is_empty(),
            "cloud-held normal manifest must warm a populated map"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn due_capture_inputs() -> engram_core::scheduler::SchedulerInputs {
        engram_core::scheduler::SchedulerInputs {
            now_ms: 1,
            on_ac: true,
            network_metered: true,
            metered_upload_optin: false,
            last_full_capture_ms: 0,
            last_any_capture_ms: 0,
            event_trigger_pending: false,
        }
    }

    fn append_upload_progress_line(sidecar: &std::path::Path, marker: u8) {
        use std::io::Write as _;

        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(sidecar)
            .unwrap();
        writeln!(file, "{}", hex16(&[marker; 16])).unwrap();
        file.sync_data().unwrap();
    }

    #[tokio::test]
    async fn an_advancing_staged_upload_keeps_a_scheduler_tick_from_creating_a_second_generation() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        state.backup_run(&capture).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let mut upload_progress = StagedUploadProgress::default();
        assert!(!upload_progress.should_defer_capture(&state));
        std::fs::write(
            upload_progress_path(state.keystore.as_ref().unwrap(), &generation.pub_id, 0),
            format!("{}\n", hex16(&[0xa5; 16])),
        )
        .unwrap();

        let state = Arc::new(state);
        capture_scheduler_tick(
            Arc::clone(&state),
            &due_capture_inputs(),
            false,
            &mut upload_progress,
            move |_| capture,
        )
        .await;

        assert_eq!(
            state.store.as_ref().unwrap().unpublished_count().unwrap(),
            1,
            "an upload that added a confirmed-object line since the prior tick must keep its sole staged generation"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn a_healthy_but_slow_upload_that_advances_one_object_per_tick_never_triggers_capture() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        state.backup_run(&capture).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let sidecar = upload_progress_path(state.keystore.as_ref().unwrap(), &generation.pub_id, 0);
        let mut upload_progress = StagedUploadProgress::default();
        assert!(!upload_progress.should_defer_capture(&state));
        let state = Arc::new(state);

        for tick in 1..=40 {
            append_upload_progress_line(&sidecar, tick);
            let capture = capture.clone();
            capture_scheduler_tick(
                Arc::clone(&state),
                &due_capture_inputs(),
                false,
                &mut upload_progress,
                move |_| capture,
            )
            .await;

            assert_eq!(
                state.store.as_ref().unwrap().unpublished_count().unwrap(),
                1,
                "tick {tick}: steady progress must keep the sole staged generation even beyond the removed total-time ceiling"
            );
        }

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn one_confirmed_object_per_scheduler_tick_releases_capture_at_the_absolute_backstop() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        state.backup_run(&capture).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let sidecar = upload_progress_path(state.keystore.as_ref().unwrap(), &generation.pub_id, 0);
        let mut upload_progress = StagedUploadProgress::default();
        assert!(!upload_progress.should_defer_capture(&state));
        let state = Arc::new(state);

        for tick in 1..=MAX_CONTINUOUS_UPLOAD_SUPPRESSION_TICKS {
            append_upload_progress_line(&sidecar, tick as u8);
            let capture = capture.clone();
            capture_scheduler_tick(
                Arc::clone(&state),
                &due_capture_inputs(),
                false,
                &mut upload_progress,
                move |_| capture,
            )
            .await;

            let expected = if tick < MAX_CONTINUOUS_UPLOAD_SUPPRESSION_TICKS {
                1
            } else {
                2
            };
            assert_eq!(
                state.store.as_ref().unwrap().unpublished_count().unwrap(),
                expected,
                "tick {tick}: one confirmed object per tick must release capture exactly at the absolute backstop"
            );
        }

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn a_stalled_upload_releases_capture_at_the_idle_tick_ceiling() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        state.backup_run(&capture).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let sidecar = upload_progress_path(state.keystore.as_ref().unwrap(), &generation.pub_id, 0);
        let mut upload_progress = StagedUploadProgress::default();
        assert!(!upload_progress.should_defer_capture(&state));
        append_upload_progress_line(&sidecar, 1);
        let state = Arc::new(state);

        let capture_after_progress = capture.clone();
        capture_scheduler_tick(
            Arc::clone(&state),
            &due_capture_inputs(),
            false,
            &mut upload_progress,
            move |_| capture_after_progress,
        )
        .await;
        assert_eq!(
            state.store.as_ref().unwrap().unpublished_count().unwrap(),
            1,
            "an advancing upload must suppress capture before it stalls"
        );

        for idle_tick in 1..=MAX_CONSECUTIVE_STALLED_UPLOAD_TICKS {
            let capture = capture.clone();
            capture_scheduler_tick(
                Arc::clone(&state),
                &due_capture_inputs(),
                false,
                &mut upload_progress,
                move |_| capture,
            )
            .await;

            let expected = if idle_tick < MAX_CONSECUTIVE_STALLED_UPLOAD_TICKS {
                1
            } else {
                2
            };
            assert_eq!(
                state.store.as_ref().unwrap().unpublished_count().unwrap(),
                expected,
                "idle tick {idle_tick}: capture must resume exactly at the stalled-tick ceiling"
            );
        }

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn a_trickle_that_pauses_and_resumes_does_not_reset_the_reached_stall_ceiling() {
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let sidecar = upload_progress_path(state.keystore.as_ref().unwrap(), &generation.pub_id, 0);
        let mut upload_progress = StagedUploadProgress::default();
        assert!(!upload_progress.should_defer_capture(&state));

        append_upload_progress_line(&sidecar, 1);
        assert!(upload_progress.should_defer_capture(&state));
        for idle_tick in 1..MAX_CONSECUTIVE_STALLED_UPLOAD_TICKS {
            assert!(
                upload_progress.should_defer_capture(&state),
                "idle tick {idle_tick} must remain inside the stall budget"
            );
        }
        assert!(
            !upload_progress.should_defer_capture(&state),
            "the last allowed idle tick must open capture"
        );
        assert!(
            !upload_progress.should_defer_capture(&state),
            "a further idle tick must not clear the reached ceiling"
        );

        append_upload_progress_line(&sidecar, 2);
        assert!(
            !upload_progress.should_defer_capture(&state),
            "resumed trickle progress must not buy a fresh suppression window before publication"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn a_stationary_staged_upload_does_not_keep_a_scheduler_tick_from_capturing() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        state.backup_run(&capture).unwrap();
        let mut upload_progress = StagedUploadProgress::default();
        assert!(!upload_progress.should_defer_capture(&state));

        let state = Arc::new(state);
        capture_scheduler_tick(
            Arc::clone(&state),
            &due_capture_inputs(),
            false,
            &mut upload_progress,
            move |_| capture,
        )
        .await;

        assert_eq!(
            state.store.as_ref().unwrap().unpublished_count().unwrap(),
            2,
            "a staged upload with an unchanged sidecar must not suppress a due capture"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn an_empty_staged_queue_leaves_scheduler_capture_unchanged() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        let state = Arc::new(state);
        let mut upload_progress = StagedUploadProgress::default();

        capture_scheduler_tick(
            Arc::clone(&state),
            &due_capture_inputs(),
            false,
            &mut upload_progress,
            move |_| capture,
        )
        .await;

        assert_eq!(
            state.store.as_ref().unwrap().unpublished_count().unwrap(),
            1,
            "a due tick with no staged generation must still capture"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn terminal_reservation_deletes_staged_generation_and_fresh_capture_replans_once() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "accountJwt": "sim-test-jwt",
            "captureOnly": true,
        });

        state.backup_run(&capture).unwrap();
        let terminal = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let terminal_dir = path.join("staging").join(hex16(&terminal.pub_id));
        cloud.queue_reservation_state(3);

        let error = state.backup_publish(&cloud.params()).unwrap_err();
        assert_eq!(error.0, "stale_dedup_plan", "typed self-heal: {error:?}");
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(terminal.device_seq))
                .unwrap()
                .is_none(),
            "the terminal generation's durable row must be deleted"
        );
        assert!(
            !terminal_dir.exists(),
            "the terminal generation's staging directory must be deleted"
        );
        assert_eq!(
            cloud.reservation_request_count(),
            1,
            "a terminal response must stop before any same-generation retry loop"
        );

        let replanned = state.backup_run(&capture).unwrap();
        assert!(
            replanned["generation"].as_u64().unwrap() > terminal.device_seq,
            "the next capture must mint a fresh generation plan"
        );
        assert_eq!(
            cloud.reservation_request_count(),
            1,
            "capture-only re-planning must not retry the terminal reservation"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn scheduler_drain_skips_terminal_newest_and_publishes_next_newest_viable_snapshot() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        for _ in 0..3 {
            state.backup_run(&capture).unwrap();
            state.store.as_ref().unwrap().clear_dedup_map().unwrap();
        }
        let generations = state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap();
        assert_eq!(generations.len(), 3, "the drain starts at backpressure");

        cloud.queue_reservation_state(3);
        cloud.set_head(ks.device_pseudonym, generations[1].commit_hash);
        let state = Arc::new(state);
        drain_staged_backlog(Arc::clone(&state), cloud.params()).await;

        let reservations = cloud.reservations.lock().unwrap();
        assert_eq!(
            reservations.rows.get(&(generations[2].pub_id, 0)),
            Some(&3),
            "the newest generation must be the terminal reservation"
        );
        assert_eq!(
            reservations.rows.get(&(generations[1].pub_id, 0)),
            Some(&0),
            "the drain must continue to the next-newest viable generation"
        );
        assert!(
            !reservations.rows.contains_key(&(generations[0].pub_id, 0)),
            "the drain must stop after the first successful publish"
        );
        drop(reservations);

        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generations[2].device_seq))
                .unwrap()
                .is_none(),
            "the terminal newest generation must self-delete"
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generations[1].device_seq))
                .unwrap()
                .is_some_and(|generation| generation.published),
            "the next-newest viable generation must become the published head"
        );
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generations[0].device_seq))
                .unwrap()
                .is_none(),
            "the older sibling must be swept after publication"
        );
        assert_eq!(
            state.store.as_ref().unwrap().unpublished_count().unwrap(),
            0,
            "the terminal skip and successful publish must release backpressure"
        );
        assert_eq!(
            cloud.reservation_request_count(),
            2,
            "the drain must reserve the generation after the terminal one"
        );

        drop(state);
        drop(cloud);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn reservation_state_zero_still_publishes_end_to_end() {
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        cloud.queue_reservation_state(0);
        cloud.set_head(pseudonym, generation.commit_hash);

        let published = state.backup_publish(&publish).unwrap();
        assert_eq!(published["published"], json!(true));
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some_and(|generation| generation.published),
            "state 0 is the open reservation and must remain publishable"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn interrupted_open_reservation_resumes_without_retransferring_confirmed_objects() {
        let (path, state, cloud, publish, generation, pseudonym) = staged_sim_publication();
        cloud.reject_operation(
            engram_core::signed_req::Operation::ManifestHeadCas as u8,
            500,
            r#"{"code":"simulated_interruption"}"#,
        );

        let first = state.backup_publish(&publish).unwrap_err();
        assert_eq!(first.0, "publish_cloud_publish_failed");
        assert_eq!(cloud.reservation_request_count(), 1);

        let ks = state.enrollment().unwrap();
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: staging_dir.clone(),
        };
        let journal = staging.resume().unwrap();
        let mut upload_ids = journal.publication.unwrap().upload_ids;
        upload_ids.push(generation.manifest_object_id);
        for object_id in upload_ids {
            let wire_path = staging_dir.join(hex16(&object_id));
            let mut changed = std::fs::read(&wire_path).unwrap();
            assert!(!changed.is_empty());
            changed[0] ^= 0xff;
            std::fs::write(wire_path, changed).unwrap();
        }

        cloud.clear_reject_operation();
        cloud.set_head(pseudonym, generation.commit_hash);
        let resumed = state.backup_publish(&publish).unwrap();
        assert_eq!(resumed["published"], json!(true));
        assert_eq!(
            cloud.reservation_request_count(),
            2,
            "the retry must receive the recorded open state"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Test 5 (Bug 2b): pin-refusal self-heal. SimCloud returns 409 "pin
    /// refused" at reserve → publish returns error code `stale_dedup_plan`
    /// AND the local dedup map is gone from the store.
    #[test]
    fn pin_refusal_self_heal_clears_map_and_returns_typed_error() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        // Stage gen 1. The capture warms the dedup map.
        state.backup_run(&params).unwrap();
        let gen1 = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        assert!(
            load_dedup_map(&state, &ks).is_some(),
            "map exists after capture"
        );

        // Configure the cloud to refuse the reserve with "pin refused".
        cloud.set_op_reject(409, "pin refused: object not found");
        cloud.set_head(ks.device_pseudonym, gen1.commit_hash);

        let error = state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen1.device_seq,
            }))
            .unwrap_err();
        assert_eq!(error.0, "stale_dedup_plan", "typed error code");
        assert!(
            error.1.to_ascii_lowercase().contains("re-run backup.run"),
            "operator guidance to re-run backup.run: {}",
            error.1
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The stale-dedup self-heal recapture is bounded: a dedup map that stays
    /// stale across MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS capture attempts
    /// stops recapturing and surfaces a loud degraded state instead of
    /// livelocking, and a successful publish resets the count so the next stale
    /// plan starts its bound from zero. The cloud refuses every reserve (sticky
    /// "pin refused") so each inline publish fails stale_dedup_plan; one
    /// recapture per backup.run is the self-heal under test. Non-vacuous:
    /// remove the bound and every attempt returns the typed stale_dedup_plan
    /// (recapture forever) and the degraded code never appears.
    #[test]
    fn stale_dedup_self_heal_is_bounded_and_resets_on_successful_publish() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
        });
        // Every reserve refuses the pin → every inline publish fails
        // stale_dedup_plan, across as many capture attempts as we drive.
        cloud.set_op_reject_sticky(409, "pin refused: object not found");

        let max = MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS;
        // The first `max` attempts each recapture once and return the typed
        // error; the count climbs toward the bound.
        for attempt in 1..=max {
            let error = state.backup_run(&params).unwrap_err();
            assert_eq!(
                error.0, "stale_dedup_plan",
                "attempt {attempt} must recapture and stay typed, got {error:?}"
            );
        }
        // Past the bound: no recapture, a loud degraded state carrying the
        // reason instead of another silent recapture.
        let degraded = state.backup_run(&params).unwrap_err();
        assert_eq!(
            degraded.0, "stale_dedup_plan_degraded",
            "past the bound the module must degrade, not recapture: {degraded:?}"
        );
        assert!(
            degraded.1.contains("livelock"),
            "degraded detail names the failure: {}",
            degraded.1
        );
        // The degraded state persists while the map stays stale.
        let still = state.backup_run(&params).unwrap_err();
        assert_eq!(still.0, "stale_dedup_plan_degraded");

        // A successful publish resets the bound. Stage one generation without
        // publishing, then publish it against an accepting cloud.
        cloud.clear_op_reject_sticky();
        let mut capture_only = params.clone();
        capture_only["captureOnly"] = json!(true);
        state.backup_run(&capture_only).unwrap();
        let gen = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        cloud.set_head(ks.device_pseudonym, gen.commit_hash);
        let published = state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": gen.device_seq,
            }))
            .unwrap();
        assert_eq!(published["published"], json!(true));
        assert_eq!(
            state
                .consecutive_stale_dedup_self_heals
                .load(std::sync::atomic::Ordering::Acquire),
            0,
            "a successful publish resets the self-heal count, so the next stale plan starts its bound from zero"
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Every staged sibling is a complete snapshot. A successful drain may sweep
    /// siblings, but only when the published snapshot covers every entry they did.
    #[tokio::test]
    async fn drain_never_deletes_staged_coverage_absent_from_the_published_head() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![ks.genesis_wire.clone()]);
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });

        state.backup_run(&capture).unwrap();
        state.store.as_ref().unwrap().clear_dedup_map().unwrap();

        std::fs::create_dir_all(source.join("second-tree")).unwrap();
        std::fs::write(source.join("second-tree/data.bin"), vec![0x6b; 64_000]).unwrap();
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/second-tree","class":"portable","mechanism":"filetree","path":"second-tree"}
            ]}"#,
        )
        .unwrap();
        state.backup_run(&capture).unwrap();
        state.store.as_ref().unwrap().clear_dedup_map().unwrap();

        std::fs::create_dir_all(source.join("third-tree")).unwrap();
        std::fs::write(source.join("third-tree/data.bin"), vec![0x7c; 32_000]).unwrap();
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/second-tree","class":"portable","mechanism":"filetree","path":"second-tree"},
                {"entry_id":"configs/third-tree","class":"portable","mechanism":"filetree","path":"third-tree"}
            ]}"#,
        )
        .unwrap();
        state.backup_run(&capture).unwrap();

        let store = state.store.as_ref().unwrap();
        let generations = store.list_unpublished_generations().unwrap();
        assert_eq!(generations.len(), 3, "the drain starts at backpressure");
        assert_eq!(
            generations
                .iter()
                .map(|generation| generation.entry_count)
                .collect::<Vec<_>>(),
            vec![1, 2, 3],
            "the staged snapshots must have distinguishable coverage"
        );

        let mut staged_coverage = std::collections::BTreeMap::new();
        for generation in &generations {
            let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
            let staging = engram_core::staging::Staging {
                bmk: &bmk,
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch: generation.key_epoch,
                dir: path.join("staging").join(hex16(&generation.pub_id)),
            };
            staged_coverage.insert(
                generation.device_seq,
                staging
                    .resume()
                    .unwrap()
                    .entries
                    .into_keys()
                    .collect::<std::collections::BTreeSet<_>>(),
            );
        }

        cloud.follow_manifest_cas_head();
        let state = Arc::new(state);
        drain_staged_backlog(Arc::clone(&state), cloud.params()).await;

        let store = state.store.as_ref().unwrap();
        let published = store
            .newest_published_generation()
            .unwrap()
            .expect("the viable backlog must publish one snapshot");
        let published_coverage = staged_coverage
            .get(&published.device_seq)
            .expect("the published generation came from the staged backlog");
        let mut swept = 0;
        for generation in &generations {
            if store
                .generation(Some(generation.device_seq))
                .unwrap()
                .is_some()
            {
                continue;
            }
            swept += 1;
            let deleted_coverage = staged_coverage.get(&generation.device_seq).unwrap();
            let absent = deleted_coverage
                .difference(published_coverage)
                .cloned()
                .collect::<Vec<_>>();
            assert!(
                absent.is_empty(),
                "swept generation {} covered entries absent from published generation {}: {absent:?}",
                generation.device_seq,
                published.device_seq
            );
        }
        assert_eq!(swept, 2, "the successful publish must sweep both siblings");
        assert_eq!(
            store.unpublished_count().unwrap(),
            0,
            "the safe sweep must release scheduler backpressure"
        );

        drop(state);
        drop(cloud);
        let _ = std::fs::remove_dir_all(path);
    }

    fn sweeper_test_keystore() -> keystore::Keystore {
        keystore::Keystore {
            account_id: [1; 16],
            keyset_id: [2; 16],
            device_pseudonym: [3; 16],
            device_seed: [4; 32],
            pending_device_seed: None,
            bmks: vec![(1, [5; 32])],
            wrapper_locator: [6; 32],
            control_head: [7; 32],
            control_seq: 1,
            genesis_wire: Vec::new(),
            wrapper_wire: Vec::new(),
            roster_devices: Vec::new(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
        }
    }

    #[test]
    fn sweeper_aborts_after_three_unreadable_live_session_attempts() {
        let ks = sweeper_test_keystore();
        let session_ref = [0xA1; 16];
        let sessions = vec![json!({
            "sessionRef": hex16(&session_ref),
            "state": "live",
        })];
        let mut attempts = 0;
        let error = add_indexed_session_roots(
            &mut std::collections::BTreeSet::new(),
            &ks,
            &sessions,
            |_| {
                attempts += 1;
                Err("simulated unreadable token".into())
            },
            |_| Ok(json!({"cumulativeArchiveIndex": []})),
        )
        .unwrap_err();

        assert_eq!(attempts, 3);
        assert!(error.contains(&hex16(&session_ref)));
        assert!(error.contains("after 3 retries"));
    }

    #[test]
    fn sweeper_ignores_unreadable_retired_session_after_three_attempts() {
        let ks = sweeper_test_keystore();
        let session_ref = [0xB2; 16];
        let sessions = vec![json!({
            "sessionRef": hex16(&session_ref),
            "state": "retired",
        })];
        let mut attempts = 0;
        let mut live = std::collections::BTreeSet::from([[0xCC; 16]]);
        add_indexed_session_roots(
            &mut live,
            &ks,
            &sessions,
            |_| {
                attempts += 1;
                Err("simulated unreadable token".into())
            },
            |_| Ok(json!({"cumulativeArchiveIndex": []})),
        )
        .unwrap();

        assert_eq!(attempts, 3);
        assert_eq!(live, std::collections::BTreeSet::from([[0xCC; 16]]));
    }

    #[test]
    fn run_guard_serializes_gc_and_restore_runs() {
        // The guard's contract is a TYPED IMMEDIATE REFUSAL, never a
        // blocking wait: every dispatch site propagates "busy" to the
        // caller (the scheduler retries next tick). The original guard
        // held the mutex for the whole run, which silently BLOCKED
        // concurrent acquirers for minutes — parking whatever thread
        // they ran on (a tokio worker, in the production teardown).
        let state = Arc::new(EngramState::default());
        let guard = RunGuard::acquire(&state, RunKind::GarbageCollection).unwrap();

        // Concurrent acquire refuses immediately with the typed error.
        let refused_state = Arc::clone(&state);
        let refused = std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let result = RunGuard::acquire(&refused_state, RunKind::Restore);
            (result.err().map(|(code, _)| code), started.elapsed())
        });
        let (code, waited) = refused.join().unwrap();
        assert_eq!(code.as_deref(), Some("busy"));
        assert!(
            waited < std::time::Duration::from_millis(100),
            "refusal must be immediate, not run-length blocking ({waited:?})"
        );

        // Releasing the slot admits the next run.
        drop(guard);
        let _next = RunGuard::acquire(&state, RunKind::Restore).unwrap();
    }

    #[test]
    fn subc_arg_parsing() {
        let ok = parse_subc_arg(vec![
            OsString::from("--subc"),
            OsString::from("/tmp/c.json"),
        ]);
        assert_eq!(ok.unwrap(), PathBuf::from("/tmp/c.json"));
        let eq = parse_subc_arg(vec![OsString::from("--subc=/tmp/d.json")]);
        assert_eq!(eq.unwrap(), PathBuf::from("/tmp/d.json"));
        assert!(parse_subc_arg(vec![OsString::from("--other")]).is_err());
        assert!(parse_subc_arg(vec![]).is_err());
    }

    #[test]
    fn restore_durability_label_marks_only_non_head_generations() {
        let heads = vec![cloud::GcSnapshotHead {
            object_id: "01".repeat(16),
            commit_hash: "02".repeat(32),
            key_epoch: 0,
            encoding_id: 1,
        }];
        assert_eq!(restore_durability_label(([1; 16], [2; 32]), &heads), None);
        assert_eq!(
            restore_durability_label(([3; 16], [4; 32]), &heads),
            Some(RestoreDurabilityLabel {
                historical_restore: true,
                durability: "best-effort: non-head generations may be partially garbage-collected",
            })
        );
    }

    #[test]
    fn backup_verify_with_references_and_zero_sample_is_inconclusive_not_successful() {
        let (path, state, generation, total_chunks) = backup_verification_fixture();

        let zero_sample = state
            .backup_verify(&json!({
                "generation": generation,
                "sample": 0,
                "captureOnly": true,
            }))
            .unwrap();
        let full = state
            .backup_verify(&json!({
                "generation": generation,
                "captureOnly": true,
            }))
            .unwrap();

        assert_eq!(zero_sample["ok"], json!(false));
        assert_eq!(zero_sample["manifestVerified"], json!(true));
        assert_eq!(zero_sample["chunksChecked"], json!(0));
        assert_eq!(zero_sample["chunksSkipped"], json!(total_chunks));
        assert_eq!(zero_sample["failures"], json!([]));
        assert!(zero_sample["scope"]
            .as_str()
            .unwrap()
            .starts_with("INCONCLUSIVE:"));

        assert_eq!(full["ok"], json!(true));
        assert_eq!(full["chunksChecked"], json!(total_chunks));
        assert_eq!(full["chunksSkipped"], json!(0));
        assert_eq!(full["failures"], json!([]));
        assert!(full["scope"].as_str().unwrap().starts_with("FULL:"));
        assert_ne!(zero_sample["scope"], full["scope"]);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn backup_verify_empty_generation_with_zero_sample_is_successful() {
        let fixture = historical_manifest_fixture(false);
        let mut params = fixture.cloud_params();
        params["sample"] = json!(0);

        let result = fixture.state.backup_verify(&params).unwrap();

        assert_eq!(result["ok"], json!(true));
        assert_eq!(result["manifestVerified"], json!(true));
        assert_eq!(result["chunksChecked"], json!(0));
        assert_eq!(result["chunksSkipped"], json!(0));
        assert_eq!(result["failures"], json!([]));
        assert_eq!(
            result["scope"],
            json!("EMPTY: generation contains no data references")
        );
        fixture.cleanup();
    }

    #[test]
    fn backup_verify_positive_sample_stays_successful() {
        let (path, state, generation, total_chunks) = backup_verification_fixture();

        let sampled = state
            .backup_verify(&json!({
                "generation": generation,
                "sample": 1,
                "captureOnly": true,
            }))
            .unwrap();

        assert_eq!(sampled["ok"], json!(true));
        assert!(sampled["chunksChecked"].as_u64().unwrap() > 0);
        assert_eq!(
            sampled["chunksChecked"].as_u64().unwrap() + sampled["chunksSkipped"].as_u64().unwrap(),
            total_chunks
        );
        assert_eq!(sampled["failures"], json!([]));
        assert!(sampled["scope"].as_str().unwrap().starts_with("SAMPLED:"));

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn backup_verify_authorizes_revoked_signer_at_manifest_control_head() {
        let fixture = historical_manifest_fixture(false);

        let result = fixture
            .state
            .backup_verify(&fixture.cloud_params())
            .unwrap();

        assert_eq!(result["ok"], json!(true));
        assert_eq!(result["manifestVerified"], json!(true));
        fixture.cleanup();
    }

    #[test]
    fn restore_unit_authorizes_revoked_signer_at_manifest_control_head() {
        let fixture = historical_manifest_fixture(false);

        let (generation, entries, source) = fixture
            .state
            .restore_unit_generation(&fixture.cloud_params())
            .unwrap();

        assert_eq!(generation.device_seq, fixture.generation.device_seq);
        assert!(entries.is_empty());
        drop(source);
        fixture.cleanup();
    }

    #[test]
    fn revoked_manifest_without_chain_reports_authorization_unavailable_offline() {
        let fixture = historical_manifest_fixture(false);

        let backup_error = fixture
            .state
            .backup_verify(&fixture.offline_params())
            .unwrap_err();
        let restore_error = fixture
            .state
            .restore_unit_generation(&fixture.offline_params())
            .err()
            .expect("offline restore.unit must refuse an unverifiable signer");

        assert_eq!(backup_error.0, "authorization_unavailable_offline");
        assert_eq!(restore_error.0, "authorization_unavailable_offline");
        assert_ne!(backup_error.0, "object_corrupt");
        assert_ne!(restore_error.0, "object_corrupt");
        fixture.cleanup();
    }

    #[test]
    fn historical_authorization_does_not_soften_wrong_manifest_commit_hash() {
        let fixture = historical_manifest_fixture(true);
        assert_ne!(
            fixture.generation.commit_hash, fixture.manifest_commit_hash,
            "the control arm must present the wrong expected commit hash"
        );

        let backup_error = fixture
            .state
            .backup_verify(&fixture.cloud_params())
            .unwrap_err();
        let restore_error = fixture
            .state
            .restore_unit_generation(&fixture.cloud_params())
            .err()
            .expect("restore.unit must reject the wrong manifest commit hash");

        assert_eq!(backup_error.0, "object_corrupt");
        assert_eq!(restore_error.0, "object_corrupt");
        fixture.cleanup();
    }

    #[test]
    fn historical_restore_uses_generation_epoch_after_key_rotation() {
        let old_bmk = [0x10; 32];
        let new_bmk = [0x20; 32];
        let ks = keystore::Keystore {
            account_id: [1; 16],
            keyset_id: [2; 16],
            device_pseudonym: [3; 16],
            device_seed: [4; 32],
            pending_device_seed: None,
            bmks: vec![(0, old_bmk), (1, new_bmk)],
            wrapper_locator: [5; 32],
            control_head: [6; 32],
            control_seq: 1,
            genesis_wire: Vec::new(),
            wrapper_wire: Vec::new(),
            roster_devices: Vec::new(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
        };
        let generation = engram_store::GenerationRow {
            device_seq: 7,
            pub_id: [7; 16],
            commit_hash: [8; 32],
            manifest_object_id: [9; 16],
            key_epoch: 0,
            chunk_policy: engram_store::ChunkPolicy::ContentDefined,
            entry_count: 1,
            staged_bytes: 1,
            uploaded_bytes: None,
            uploaded_objects: None,
            created_at: 1,
            published: false,
        };
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let wire =
            engram_core::envelope::seal(&old_bmk, &context, &[0xA; 24], b"epoch-zero").unwrap();
        let (epoch, bmk) = EngramState::restore_generation_key(&ks, &generation).unwrap();
        assert_eq!(epoch, 0);
        assert_eq!(
            engram_core::envelope::open(&bmk, &context, &wire).unwrap(),
            b"epoch-zero"
        );
        let current_bmk = ks.write_key().unwrap().1;
        assert!(engram_core::envelope::open(&current_bmk, &context, &wire).is_err());
    }

    #[test]
    fn mixed_epoch_deduplicated_generation_restores_and_verifies_after_rotation() {
        let (path, state, source_root, descriptor) = backup_test_fixture();
        let epoch_zero = state.enrollment().unwrap();
        let cloud = SimCloud::new(vec![epoch_zero.genesis_wire.clone()]);
        let jwt_path = path.join("account.jwt");
        std::fs::write(&jwt_path, "fresh-jwt").unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source_root,
            "workerUrl": cloud.base_url,
            "jwtPath": jwt_path,
            "captureOnly": true,
        });

        state.backup_run(&capture).unwrap();
        let generation_zero = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        cloud.set_head(epoch_zero.device_pseudonym, generation_zero.commit_hash);
        state
            .backup_publish(&json!({
                "workerUrl": cloud.base_url,
                "jwtPath": jwt_path,
                "generation": generation_zero.device_seq,
            }))
            .unwrap();

        let control_target = path.join("single-epoch-restore");
        state
            .restore_run(&json!({
                "generation": generation_zero.device_seq,
                "targetRoot": control_target,
                "captureOnly": true,
            }))
            .unwrap();
        assert_eq!(
            std::fs::read(control_target.join("configs_tree/data.bin")).unwrap(),
            vec![0x5a; 96_000],
            "the single-epoch control must still restore the original bytes"
        );

        let epoch_one_bmk = [0x91; 32];
        state
            .keystore
            .as_ref()
            .unwrap()
            .update_after_rotation(
                1,
                epoch_one_bmk,
                epoch_zero.wrapper_locator,
                epoch_zero.wrapper_wire.clone(),
                epoch_zero.control_head,
                epoch_zero.control_seq,
                epoch_zero.roster_devices.clone(),
            )
            .unwrap();

        state.backup_run(&capture).unwrap();
        let generation_one = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        assert_eq!(generation_one.key_epoch, 1);

        let generation_one_dir = path.join("staging").join(hex16(&generation_one.pub_id));
        let manifest_wire =
            std::fs::read(generation_one_dir.join(hex16(&generation_one.manifest_object_id)))
                .unwrap();
        let manifest_context = engram_core::envelope::ObjectContext {
            account_id: epoch_zero.account_id,
            keyset_id: epoch_zero.keyset_id,
            object_id: generation_one.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: 1,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let manifest_plaintext =
            engram_core::envelope::open(&epoch_one_bmk, &manifest_context, &manifest_wire).unwrap();
        let (_, entries) =
            engram_core::commit::decode_manifest_plaintext(&manifest_plaintext).unwrap();
        assert!(
            entries.iter().flat_map(|entry| &entry.items).any(|item| {
                item.data.iter().any(|data| {
                    matches!(
                        data,
                        engram_core::commit::DataRef::Whole { obj } if obj.key_epoch == 0
                    )
                })
            }),
            "the epoch-1 generation must actually reuse an epoch-0 object"
        );

        let verification = state
            .backup_verify(&json!({
                "generation": generation_one.device_seq,
                "captureOnly": true,
            }))
            .unwrap();
        assert_eq!(verification["ok"], json!(true));

        let mixed_target = path.join("mixed-epoch-restore");
        state
            .restore_run(&json!({
                "generation": generation_one.device_seq,
                "targetRoot": mixed_target,
                "captureOnly": true,
            }))
            .unwrap();
        assert_eq!(
            std::fs::read(mixed_target.join("configs_tree/data.bin")).unwrap(),
            vec![0x5a; 96_000]
        );

        drop(cloud);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn staging_source_refuses_an_object_epoch_missing_from_the_keyring() {
        use engram_core::restore::ChunkSource;

        let path = ceremony_test_dir();
        let object_id = [0xA4; 16];
        let old_bmk = [0x44; 32];
        let object_context = engram_core::envelope::ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id,
            object_type: engram_core::envelope::ObjectType::Chunk,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let wire =
            engram_core::envelope::seal(&old_bmk, &object_context, &[0x24; 24], b"old epoch")
                .unwrap();
        std::fs::write(path.join(hex16(&object_id)), wire).unwrap();
        let keystore = keystore::Keystore {
            account_id: object_context.account_id,
            keyset_id: object_context.keyset_id,
            device_pseudonym: [3; 16],
            device_seed: [4; 32],
            pending_device_seed: None,
            bmks: vec![(1, [0x55; 32])],
            wrapper_locator: [5; 32],
            control_head: [6; 32],
            control_seq: 1,
            genesis_wire: Vec::new(),
            wrapper_wire: Vec::new(),
            roster_devices: Vec::new(),
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            account_generation: 0,
        };
        let source = StagingSource {
            staging_dir: path.clone(),
            staging_root: path.clone(),
            cloud: None,
            restore_pin: None,
            keystore: Arc::new(keystore),
            missing_cloud_objects: Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
        };
        let object = engram_core::commit::ObjRef {
            object_id,
            digest: *blake3::hash(b"old epoch").as_bytes(),
            encoding_id: engram_core::envelope::Encoding::Zstd as u8,
            key_epoch: 0,
            raw_len: 9,
        };

        assert!(matches!(
            source.fetch(&object, engram_core::envelope::ObjectType::Chunk),
            Err(engram_core::restore::RestoreError::KeyUnavailable(0))
        ));
        let _ = std::fs::remove_dir_all(path);
    }

    fn restore_test_entry(entry_id: &str, object_id: [u8; 16]) -> engram_core::commit::Entry {
        engram_core::commit::Entry {
            entry_id: entry_id.to_string(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![engram_core::commit::Item {
                path: "payload".to_string(),
                kind: engram_core::commit::ItemKind::File,
                mode: 0o644,
                raw_len: 1,
                digest: [0; 32],
                data: vec![engram_core::commit::DataRef::Whole {
                    obj: engram_core::commit::ObjRef {
                        object_id,
                        digest: [0; 32],
                        encoding_id: 1,
                        key_epoch: 0,
                        raw_len: 1,
                    },
                }],
                symlink_target: String::new(),
            }],
        }
    }

    #[test]
    fn restore_paths_select_exact_entries_and_pin_refs() {
        let entries = vec![
            restore_test_entry("wal/one.wal", [1; 16]),
            restore_test_entry("wal/two.wal", [2; 16]),
        ];
        let requested = vec!["wal/one.wal".to_string()];
        let selected = select_restore_entries(entries, Some(&requested), None).unwrap();
        assert_eq!(
            selected
                .iter()
                .map(|entry| entry.entry_id.as_str())
                .collect::<Vec<_>>(),
            vec!["wal/one.wal"]
        );

        let verified_refs = vec![
            engram_core::commit::ManifestRef {
                object_id: [2; 16],
                object_type: engram_core::envelope::ObjectType::Chunk,
                digest: [0; 32],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 1,
            },
            engram_core::commit::ManifestRef {
                object_id: [9; 16],
                object_type: engram_core::envelope::ObjectType::HeaderArchive,
                digest: [0; 32],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 1,
            },
        ];
        let closure = restore_pin_closure([0; 16], &verified_refs, &selected, true);
        assert_eq!(
            closure,
            std::collections::BTreeSet::from([[0; 16], [1; 16]])
        );
    }

    #[test]
    fn restore_paths_fail_closed_for_unmatched_and_empty_requests() {
        let entries = vec![restore_test_entry("wal/one.wal", [1; 16])];
        let unmatched = vec!["wal/missing.wal".to_string()];
        let error = select_restore_entries(entries.clone(), Some(&unmatched), None).unwrap_err();
        assert_eq!(error.0, "restore_paths_unmatched");
        assert!(error.1.contains("wal/missing.wal"));

        let empty = Vec::new();
        let error = select_restore_entries(entries, Some(&empty), None).unwrap_err();
        assert_eq!(error.0, "restore_paths_unmatched");
        assert!(error.1.contains("[]"));
    }

    #[test]
    fn restore_paths_are_echoed_only_when_requested() {
        let requested = vec!["wal/one.wal".to_string()];
        let result = echo_restore_paths(json!({ "restored": ["wal/one.wal"] }), Some(&requested));
        assert_eq!(result["paths"], json!(requested));
        assert!(echo_restore_paths(json!({}), None).get("paths").is_none());
    }

    fn ceremony_test_dir_path(at_micros: u64) -> std::path::PathBuf {
        // Parallel test threads share a PID and can observe one clock tick.
        // The counter removes that race; entropy also avoids stale-path reuse.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let mut entropy = [0u8; 8];
        getrandom::getrandom(&mut entropy).expect("OS CSPRNG");
        std::env::temp_dir().join(format!(
            "engram-ceremony-test-{}-{}-{}-{}",
            std::process::id(),
            at_micros,
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            hex_bytes(&entropy),
        ))
    }

    fn ceremony_test_dir() -> std::path::PathBuf {
        let path = ceremony_test_dir_path(now_micros());
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn ceremony_test_dirs_are_unique_under_parallel_allocation() {
        use std::collections::BTreeSet;
        use std::sync::{Arc, Barrier};

        const THREADS: usize = 16;
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    ceremony_test_dir()
                })
            })
            .collect();
        let parallel: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("fixture allocation thread panicked"))
            .collect();
        assert!(parallel.iter().all(|path| path.is_dir()));
        assert_eq!(parallel.iter().collect::<BTreeSet<_>>().len(), THREADS);

        let first_same_tick = ceremony_test_dir_path(0);
        let second_same_tick = ceremony_test_dir_path(0);
        assert_ne!(first_same_tick, second_same_tick);
        let sequential: Vec<_> = (0..10_000).map(|_| ceremony_test_dir_path(0)).collect();
        assert_eq!(
            sequential.iter().collect::<BTreeSet<_>>().len(),
            sequential.len(),
            "fixture directory allocator must not reuse a same-tick path"
        );

        for path in parallel {
            let _ = std::fs::remove_dir_all(path);
        }
    }

    fn ceremony_test_storage_descriptor(
        path: &std::path::Path,
    ) -> cortexkit_store_types::StorageDescriptor {
        use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

        StorageDescriptor {
            module_id: "engram-ceremony-test".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.join("store.db").to_string_lossy().into_owned(),
            },
        }
    }

    /// Opens a test store and keystore under one isolated fixture directory.
    fn ceremony_test_state() -> (std::path::PathBuf, EngramState) {
        ceremony_test_state_at(ceremony_test_dir())
    }

    fn ceremony_test_state_at(path: std::path::PathBuf) -> (std::path::PathBuf, EngramState) {
        std::fs::create_dir_all(&path).unwrap();
        let store =
            engram_store::EngramStore::open(&ceremony_test_storage_descriptor(&path)).unwrap();
        let keystore = keystore::KeystoreFile::new(&path);
        let connection_file_path = path.join("subc-conn.json");
        (
            path,
            EngramState {
                store: Some(store),
                keystore: Some(keystore),
                connection_file_path,
                run_slot: Default::default(),
                active_run: Default::default(),
                health_cache: Default::default(),
                in_flight_ops: Default::default(),
                consecutive_stale_dedup_self_heals: Default::default(),
                last_drain_skip_log: Default::default(),
                gc_d_task: Default::default(),
            },
        )
    }

    /// A minimal mock cloud for driving `resolve_live_set` directly. It serves
    /// only the three endpoints the resolver touches: the control chain
    /// (`/account/<id>/chain`), the account state (`/account/<id>/state`,
    /// answered with no sessions so the session superset walk is skipped), and
    /// object GETs (`/o/<id>`, 200 with the registered wire or 404 when
    /// absent). Auth is ignored — the resolver presents the account JWT and the
    /// mock never checks it.
    struct LiveSetMock {
        base_url: String,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
        /// Object GETs served, so a test can assert that a code path answers a
        /// question without transferring object bytes.
        object_gets: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl LiveSetMock {
        fn served_objects(&self) -> usize {
            self.object_gets.load(std::sync::atomic::Ordering::Acquire)
        }

        fn new(chain: Vec<Vec<u8>>, objects: Vec<([u8; 16], Vec<u8>)>) -> Self {
            use std::io::{Read, Write};
            use std::net::TcpListener;
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let chain = std::sync::Arc::new(std::sync::Mutex::new(chain));
            let objects = std::sync::Arc::new(std::sync::Mutex::new(
                objects
                    .into_iter()
                    .collect::<std::collections::HashMap<[u8; 16], Vec<u8>>>(),
            ));
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let thread_stop = std::sync::Arc::clone(&stop);
            let object_gets = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let thread_object_gets = std::sync::Arc::clone(&object_gets);
            let thread = std::thread::spawn(move || {
                while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                    let (mut stream, _) = match listener.accept() {
                        Ok(pair) => pair,
                        Err(_) => {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                            continue;
                        }
                    };
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    // These are all GETs, so once the header terminator is seen
                    // there is no body left to drain.
                    let mut request = Vec::new();
                    let header_end = loop {
                        let mut chunk = [0u8; 4096];
                        match stream.read(&mut chunk) {
                            Ok(0) => break None,
                            Err(_) => break None,
                            Ok(count) => request.extend_from_slice(&chunk[..count]),
                        }
                        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(end + 4);
                        }
                    };
                    let Some(header_end) = header_end else {
                        continue;
                    };
                    let header = String::from_utf8_lossy(&request[..header_end]);
                    let path = header
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_string();
                    let (status, body) = if path.contains("/chain") {
                        let mut body = Vec::new();
                        for record in chain.lock().unwrap().iter() {
                            body.extend_from_slice(&(record.len() as u32).to_le_bytes());
                            body.extend_from_slice(record);
                        }
                        (200, body)
                    } else if path.contains("/state") {
                        // No "sessions" key, so the resolver skips the session
                        // superset walk and the live set is exactly the manifest
                        // head plus its references.
                        (200, br#"{}"#.to_vec())
                    } else if path.contains("/o/") {
                        thread_object_gets.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                        let id = path
                            .trim_start_matches('/')
                            .strip_prefix("o/")
                            .and_then(|rest| rest.split('?').next())
                            .and_then(hex_to_16);
                        match id.and_then(|id| objects.lock().unwrap().get(&id).cloned()) {
                            Some(wire) => (200, wire),
                            None => (404, Vec::new()),
                        }
                    } else {
                        (404, Vec::new())
                    };
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.write_all(&body);
                }
            });
            Self {
                base_url: format!("http://{address}"),
                stop,
                thread: Some(thread),
                object_gets,
            }
        }
    }

    impl Drop for LiveSetMock {
        fn drop(&mut self) {
            use std::net::TcpStream;
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            let _ = TcpStream::connect(self.base_url.trim_start_matches("http://"));
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }

    /// Everything needed to point `resolve_live_set` at one authenticated
    /// manifest: a real enrolled keystore, the control chain that authorizes
    /// it, the sealed manifest envelope, and the referenced chunk objects.
    struct LiveSetFixture {
        ks: keystore::Keystore,
        chain: Vec<Vec<u8>>,
        manifest_id: [u8; 16],
        manifest_wire: Vec<u8>,
        commit_hash: [u8; 32],
        key_epoch: u32,
        /// (object_id, sealed chunk wire) for every reference, in order.
        ref_wires: Vec<([u8; 16], Vec<u8>)>,
    }

    impl LiveSetFixture {
        fn ref_ids(&self) -> Vec<[u8; 16]> {
            self.ref_wires.iter().map(|(id, _)| *id).collect()
        }

        /// Build a manifest that references `ref_ids`, sealing each referenced
        /// chunk under the account's current BMK so the fixture is a genuinely
        /// healthy account: the pre-fix resolver would have fetched, opened and
        /// digest-checked every one of these objects and accepted them, then
        /// produced exactly the head-plus-reference id set this fixture asserts.
        fn build(ref_ids: &[[u8; 16]]) -> Self {
            use engram_core::commit::{
                CommitHeader, DataRef, Entry, Item, ItemKind, ObjRef, SignedCommit,
            };
            use engram_core::envelope::{Encoding, ObjectContext, ObjectType};

            let (_path, state) = ceremony_test_state();
            state.enroll(&json!({"localOnly": true})).unwrap();
            let ks = state.enrollment().unwrap();

            let genesis = engram_core::control::record_from_bytes(&ks.genesis_wire).unwrap();
            let control_head = engram_core::control::record_hash(&genesis);
            let genesis_wire = ks.genesis_wire.clone();
            let (epoch, bmk) = ks.write_key().unwrap();
            let signing = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);

            // Seal every referenced chunk and record its plaintext digest and
            // length in the manifest reference, exactly as a real publish does.
            let mut ref_wires = Vec::new();
            let mut data = Vec::new();
            for (index, id) in ref_ids.iter().enumerate() {
                let plaintext = format!("referenced chunk {index}").into_bytes();
                let digest = *blake3::hash(&plaintext).as_bytes();
                let raw_len = plaintext.len() as u64;
                let ctx = ObjectContext {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    key_epoch: epoch,
                    object_type: ObjectType::Chunk,
                    object_id: *id,
                    encoding: Encoding::Raw,
                };
                let wire = engram_core::envelope::seal(&bmk, &ctx, &[index as u8; 24], &plaintext)
                    .unwrap();
                ref_wires.push((*id, wire));
                data.push(DataRef::Whole {
                    obj: ObjRef {
                        object_id: *id,
                        digest,
                        encoding_id: Encoding::Raw as u8,
                        key_epoch: epoch,
                        raw_len,
                    },
                });
            }

            let entries = vec![Entry {
                entry_id: "e/live".into(),
                adapter_version: 1,
                class: 0,
                capture_stamp: 1,
                cursor_authority: 1,
                items: vec![Item {
                    path: "f".into(),
                    kind: ItemKind::File,
                    mode: 0o644,
                    raw_len: 0,
                    digest: [0; 32],
                    data,
                    symlink_target: String::new(),
                }],
            }];
            let header = CommitHeader {
                fmt_features: 0,
                writer_device_id: ks.device_pseudonym,
                writer_device_seq: 1,
                control_head,
                parents: Vec::new(),
                key_epoch: epoch,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: false,
                checkpoint_anchors: Vec::new(),
                header_archives: Vec::new(),
            };
            let signed = SignedCommit::build(header, &entries, &signing);
            let commit_hash = signed.commit_hash();
            let plaintext = signed.to_manifest_plaintext(&entries);

            let manifest_id = [0x77; 16];
            let ctx = ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch: epoch,
                object_type: ObjectType::Manifest,
                object_id: manifest_id,
                encoding: Encoding::Raw,
            };
            let manifest_wire =
                engram_core::envelope::seal(&bmk, &ctx, &[0x5A; 24], &plaintext).unwrap();

            Self {
                ks,
                chain: vec![genesis_wire],
                manifest_id,
                manifest_wire,
                commit_hash,
                key_epoch: epoch,
                ref_wires,
            }
        }

        /// The snapshot page whose single head points at the manifest.
        fn page(&self) -> cloud::GcSnapshotPage {
            let mut heads = std::collections::BTreeMap::new();
            heads.insert(
                "h0".to_string(),
                cloud::GcSnapshotHead {
                    object_id: hex16(&self.manifest_id),
                    commit_hash: hex32(&self.commit_hash),
                    key_epoch: self.key_epoch,
                    encoding_id: engram_core::envelope::Encoding::Raw as u8,
                },
            );
            cloud::GcSnapshotPage {
                pin_generation: 0,
                gc_protection_generation: 0,
                session_protection_generation: 0,
                sweep_epoch: 1,
                inventory_cutoff: 0,
                server_now_ms: 0,
                heads,
                rows: Vec::new(),
                next_cursor: None,
                terminal: true,
                total_count: 0,
                page_digest: String::new(),
                snapshot_digest: String::new(),
            }
        }

        fn target(&self, mock: &LiveSetMock) -> cloud::CloudTarget {
            cloud::CloudTarget::new(mock.base_url.clone(), "live-set-test-jwt".into(), None)
        }
    }

    /// The live set is exactly the manifest head id plus every reference id the
    /// authenticated manifest carries — nothing more, nothing less. For a
    /// healthy account this is the very set the pre-fix resolver produced (it
    /// inserted the same head id and the same reference ids); the fix only
    /// stops it from downloading, decrypting and hashing each referenced object
    /// to learn ids the manifest had already authenticated.
    #[test]
    fn live_set_is_head_plus_authenticated_manifest_references() {
        let refs = [[0x11; 16], [0x22; 16], [0x33; 16]];
        let fixture = LiveSetFixture::build(&refs);
        // A healthy account: the chain, the manifest, and every referenced
        // chunk are all present and valid.
        let mut objects = vec![(fixture.manifest_id, fixture.manifest_wire.clone())];
        objects.extend(fixture.ref_wires.clone());
        let mock = LiveSetMock::new(fixture.chain.clone(), objects);
        let target = fixture.target(&mock);
        let page = fixture.page();

        let live =
            resolve_live_set(&target, &fixture.ks, &page).expect("a healthy account resolves");

        let expected: std::collections::BTreeSet<[u8; 16]> = std::iter::once(fixture.manifest_id)
            .chain(fixture.ref_ids())
            .collect();
        assert_eq!(live, expected, "live set is exactly head + references");
    }

    /// A referenced object that is absent from cloud storage no longer aborts
    /// the GC pass, and its id stays in the live set so a subsequent plan can
    /// never target it. Against the pre-fix resolver this exact run returned
    /// Err("referenced object is unavailable"): it GETted every referenced
    /// object and treated a miss as fatal. That is the regression this test
    /// pins down.
    #[test]
    fn missing_referenced_object_stays_live_and_does_not_abort_gc() {
        let refs = [[0x11; 16], [0x22; 16], [0x33; 16]];
        let fixture = LiveSetFixture::build(&refs);
        let missing = fixture.ref_wires[1].0;
        // Serve the chain, the manifest, and every referenced chunk EXCEPT the
        // missing one — the cloud simply no longer has it.
        let mut objects = vec![(fixture.manifest_id, fixture.manifest_wire.clone())];
        objects.extend(
            fixture
                .ref_wires
                .iter()
                .filter(|(id, _)| *id != missing)
                .cloned(),
        );
        let mock = LiveSetMock::new(fixture.chain.clone(), objects);
        let target = fixture.target(&mock);
        let page = fixture.page();

        let live = resolve_live_set(&target, &fixture.ks, &page)
            .expect("a missing referenced object must not abort the pass");

        assert!(
            live.contains(&missing),
            "the missing object's id stays live so GC can never target it"
        );
        let expected: std::collections::BTreeSet<[u8; 16]> = std::iter::once(fixture.manifest_id)
            .chain(fixture.ref_ids())
            .collect();
        assert_eq!(live, expected, "every referenced id stays live");
    }

    /// The migration walker decides whether a published generation's closure is
    /// intact from the account's object inventory, without transferring any
    /// referenced object. Testing existence with a full object GET per
    /// reference meant one generation of a few thousand chunks downloaded the
    /// whole generation, and a walk over every published generation downloaded
    /// the account's entire history — on the publish path, which the scheduler
    /// retries every tick.
    ///
    /// The served-object count is the load-bearing assertion: the mock serves
    /// only the manifest, so if the closure loop ever fetches references again
    /// this test fails instead of quietly getting slower.
    #[test]
    fn migration_closure_membership_never_fetches_referenced_objects() {
        let refs = [[0x11; 16], [0x22; 16], [0x33; 16]];
        let fixture = LiveSetFixture::build(&refs);
        // Serve ONLY the manifest. Its bytes are genuinely needed (they are
        // AEAD-opened and signature-verified to read the reference list); the
        // references themselves must never be requested.
        let mock = LiveSetMock::new(
            fixture.chain.clone(),
            vec![(fixture.manifest_id, fixture.manifest_wire.clone())],
        );
        let target = fixture.target(&mock);
        let chain: Vec<engram_core::control::ControlRecord> = fixture
            .chain
            .iter()
            .map(|wire| engram_core::control::record_from_bytes(wire).expect("chain decodes"))
            .collect();
        let generation = engram_store::GenerationRow {
            device_seq: 1,
            pub_id: [0xA1; 16],
            commit_hash: fixture.commit_hash,
            manifest_object_id: fixture.manifest_id,
            key_epoch: fixture.key_epoch,
            chunk_policy: engram_store::ChunkPolicy::ContentDefined,
            entry_count: 1,
            staged_bytes: 1,
            uploaded_bytes: Some(1),
            uploaded_objects: Some(1),
            created_at: 1,
            published: true,
        };

        // Every reference present in the inventory: the generation registers
        // with its full closure.
        let complete: std::collections::BTreeSet<[u8; 16]> = std::iter::once(fixture.manifest_id)
            .chain(fixture.ref_ids())
            .collect();
        let entry = historical_entry(
            &target,
            &fixture.ks,
            &chain,
            &generation,
            [0; 16],
            &complete,
        )
        .expect("an intact generation resolves")
        .expect("an intact generation registers");
        assert_eq!(entry.manifest_id, fixture.manifest_id);
        assert_eq!(
            entry
                .closure
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            complete,
            "closure is the manifest plus every reference"
        );

        // One reference absent: the generation is OMITTED as honest pre-spec
        // exposure rather than registered with a member that does not exist.
        let mut incomplete = complete.clone();
        incomplete.remove(&refs[1]);
        assert!(
            historical_entry(
                &target,
                &fixture.ks,
                &chain,
                &generation,
                [0; 16],
                &incomplete
            )
            .expect("a gapped generation resolves")
            .is_none(),
            "a generation missing a closure member is omitted"
        );

        // The manifest was fetched (twice, once per call); no reference ever
        // was. A per-reference fetch would have 404'd against this mock and
        // surfaced as an error above, and this count pins it regardless.
        assert_eq!(
            mock.served_objects(),
            2,
            "only the manifest is transferred: {} object GETs served",
            mock.served_objects()
        );
    }

    type SimPublishedHead = std::sync::Arc<std::sync::Mutex<Option<([u8; 16], [u8; 32])>>>;
    type SimReject = std::sync::Arc<std::sync::Mutex<Option<(u16, String)>>>;
    type SimGeneration = std::sync::Arc<std::sync::atomic::AtomicU32>;

    type SimDeleteOnOp = std::sync::Arc<std::sync::Mutex<Option<std::path::PathBuf>>>;
    type SimObjects = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>;
    type SimRejectOperation = std::sync::Arc<std::sync::Mutex<Option<(u8, u16, String)>>>;

    #[derive(Default)]
    struct SimReservationState {
        rows: std::collections::HashMap<([u8; 16], u32), u8>,
        forced_states: std::collections::VecDeque<u8>,
        request_count: usize,
        follow_manifest_cas_head: bool,
    }

    type SimReservations = std::sync::Arc<std::sync::Mutex<SimReservationState>>;

    /// Journal intent chain: seq -> bound object id, mirroring the gateway's
    /// gapless per-device chain. Modelled rather than blanket-accepted
    /// because the binding rule is exactly what a retry must satisfy, and a
    /// harness that accepts any (seq, object) pair certifies a
    /// never-converging retry as correct.
    type SimIntents = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<u64, [u8; 16]>>>;

    #[derive(Default)]
    struct SimJournalFaultState {
        drop_after_commit_kind: Option<u8>,
        conflict_next_kind: Option<u8>,
        rejection: Option<(u8, u16, String, bool)>,
    }

    type SimJournalFaults = std::sync::Arc<std::sync::Mutex<SimJournalFaultState>>;
    type SimProjection = std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>;
    type SimLeaseGenerations = std::sync::Arc<std::sync::Mutex<Vec<u32>>>;
    type SimSessionStatuses =
        std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<(u16, serde_json::Value)>>>;

    #[derive(Clone, Copy)]
    enum SimPurgeBehavior {
        Clean,
        DropBeforeCommit,
        DropAfterCommit,
    }

    struct SimPurgeState {
        behavior: SimPurgeBehavior,
        authorized: bool,
        account_present: bool,
    }

    type SimPurge = std::sync::Arc<std::sync::Mutex<SimPurgeState>>;

    struct SimCloud {
        base_url: String,
        chain: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        state_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        session_reseed_status_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        session_reseed_status_available: std::sync::Arc<std::sync::atomic::AtomicBool>,
        session_index_incomplete: std::sync::Arc<std::sync::atomic::AtomicBool>,
        session_roots_attests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        lease_generations: SimLeaseGenerations,
        session_statuses: SimSessionStatuses,
        session_status_requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        /// Worker-token mints served, incremented on every `/device-auth` hit.
        mints: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        bearers: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        head: SimPublishedHead,
        generation: SimGeneration,
        /// When set, the next `/op` POST (the reserve call) returns this
        /// (status, body) instead of 200. Cleared after one use so subsequent
        /// ops in the same ceremony succeed. Used to simulate the cloud DO
        /// refusing a pin on a stale dedup map ("pin refused").
        op_reject: SimReject,
        /// When set, EVERY `/op` POST returns this (status, body) until
        /// cleared — unlike `op_reject`, it is not consumed by one use.
        /// Used to simulate a dedup map that stays stale across repeated
        /// capture attempts (every reserve refuses the pin), which drives
        /// the consecutive-self-heal bound.
        op_reject_sticky: SimReject,
        /// When set, the first `/op` POST also deletes this path (one-shot).
        /// Used to yank a staged wire after intent/metadata binding but
        /// before the PUT loop reads it — the mid-stream staging_missing path.
        delete_on_first_op: SimDeleteOnOp,
        /// When set, every bearer-gated route refuses a non-worker bearer,
        /// modelling this account's real deployment: the account JWT on disk
        /// expired long ago and only the self-minted worker token works.
        jwt_expired: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// Uploaded object and wrapper bodies, keyed by their path segment.
        /// PUTs store, GETs return the stored body or 404 — R2's contract.
        objects: SimObjects,
        /// Reservation rows keyed by (pub_id, attempt). The harness does not
        /// run a TTL clock, but tests can queue the terminal state expiry would
        /// have persisted and retries receive the recorded state.
        reservations: SimReservations,
        /// Reject exactly one operation byte, admitting all others.
        op_reject_operation: SimRejectOperation,
        drop_key_rotate_response: std::sync::Arc<std::sync::atomic::AtomicBool>,
        drop_revoke_response: std::sync::Arc<std::sync::atomic::AtomicBool>,
        drop_recovery_reset_response: std::sync::Arc<std::sync::atomic::AtomicBool>,
        drop_recovery_rekey_response: std::sync::Arc<std::sync::atomic::AtomicBool>,
        purge: SimPurge,
        intents: SimIntents,
        journal_faults: SimJournalFaults,
        /// Rows the authenticated registry projection serves.
        projection: SimProjection,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl SimCloud {
        fn new(chain: Vec<Vec<u8>>) -> Self {
            use std::net::TcpListener;
            use std::sync::atomic::AtomicBool;
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let chain = std::sync::Arc::new(std::sync::Mutex::new(chain));
            let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let state_requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let session_reseed_status_requests =
                std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let session_reseed_status_available = std::sync::Arc::new(AtomicBool::new(true));
            let session_index_incomplete = std::sync::Arc::new(AtomicBool::new(false));
            let session_roots_attests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let lease_generations: SimLeaseGenerations =
                std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let session_statuses: SimSessionStatuses =
                std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
            let session_status_requests =
                std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mints = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let bearers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let head = std::sync::Arc::new(std::sync::Mutex::new(None));
            let generation = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let op_reject = std::sync::Arc::new(std::sync::Mutex::new(None));
            let op_reject_sticky = std::sync::Arc::new(std::sync::Mutex::new(None));
            let delete_on_first_op = std::sync::Arc::new(std::sync::Mutex::new(None));
            let jwt_expired = std::sync::Arc::new(AtomicBool::new(false));
            let objects: SimObjects =
                std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
            let reservations: SimReservations =
                std::sync::Arc::new(std::sync::Mutex::new(SimReservationState::default()));
            let op_reject_operation: SimRejectOperation =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            let drop_key_rotate_response =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drop_revoke_response =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drop_recovery_reset_response =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drop_recovery_rekey_response =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let drop_next_chain_response =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let purge = std::sync::Arc::new(std::sync::Mutex::new(SimPurgeState {
                behavior: SimPurgeBehavior::Clean,
                authorized: false,
                account_present: true,
            }));
            let intents: SimIntents =
                std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
            let journal_faults: SimJournalFaults =
                std::sync::Arc::new(std::sync::Mutex::new(SimJournalFaultState::default()));
            let projection: SimProjection = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let stop = std::sync::Arc::new(AtomicBool::new(false));
            let thread_chain = std::sync::Arc::clone(&chain);
            let thread_requests = std::sync::Arc::clone(&requests);
            let thread_state_requests = std::sync::Arc::clone(&state_requests);
            let thread_session_reseed_status_requests =
                std::sync::Arc::clone(&session_reseed_status_requests);
            let thread_session_reseed_status_available =
                std::sync::Arc::clone(&session_reseed_status_available);
            let thread_session_index_incomplete = std::sync::Arc::clone(&session_index_incomplete);
            let thread_session_roots_attests = std::sync::Arc::clone(&session_roots_attests);
            let thread_lease_generations = std::sync::Arc::clone(&lease_generations);
            let thread_session_statuses = std::sync::Arc::clone(&session_statuses);
            let thread_session_status_requests = std::sync::Arc::clone(&session_status_requests);
            let thread_mints = std::sync::Arc::clone(&mints);
            let thread_bearers = std::sync::Arc::clone(&bearers);
            let thread_head = std::sync::Arc::clone(&head);
            let thread_generation = std::sync::Arc::clone(&generation);
            let thread_reject = std::sync::Arc::clone(&op_reject);
            let thread_reject_sticky = std::sync::Arc::clone(&op_reject_sticky);
            let thread_delete = std::sync::Arc::clone(&delete_on_first_op);
            let thread_jwt_expired = std::sync::Arc::clone(&jwt_expired);
            let thread_objects = std::sync::Arc::clone(&objects);
            let thread_reservations = std::sync::Arc::clone(&reservations);
            let thread_reject_operation = std::sync::Arc::clone(&op_reject_operation);
            let thread_drop_key_rotate_response = std::sync::Arc::clone(&drop_key_rotate_response);
            let thread_drop_revoke_response = std::sync::Arc::clone(&drop_revoke_response);
            let thread_drop_recovery_reset_response =
                std::sync::Arc::clone(&drop_recovery_reset_response);
            let thread_drop_recovery_rekey_response =
                std::sync::Arc::clone(&drop_recovery_rekey_response);
            let thread_drop_next_chain_response = std::sync::Arc::clone(&drop_next_chain_response);
            let thread_purge = std::sync::Arc::clone(&purge);
            let thread_projection = std::sync::Arc::clone(&projection);
            let thread_intents = std::sync::Arc::clone(&intents);
            let thread_journal_faults = std::sync::Arc::clone(&journal_faults);
            let thread_stop = std::sync::Arc::clone(&stop);
            let thread = std::thread::spawn(move || {
                while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => sim_cloud_serve(
                            stream,
                            &thread_chain,
                            &thread_requests,
                            &thread_state_requests,
                            &thread_session_reseed_status_requests,
                            &thread_session_reseed_status_available,
                            &thread_session_index_incomplete,
                            &thread_session_roots_attests,
                            &thread_lease_generations,
                            &thread_session_statuses,
                            &thread_session_status_requests,
                            &thread_mints,
                            &thread_bearers,
                            &thread_head,
                            &thread_generation,
                            &thread_reject,
                            &thread_reject_sticky,
                            &thread_reject_operation,
                            &thread_drop_key_rotate_response,
                            &thread_drop_revoke_response,
                            &thread_drop_recovery_reset_response,
                            &thread_drop_recovery_rekey_response,
                            &thread_drop_next_chain_response,
                            &thread_purge,
                            &thread_projection,
                            &thread_delete,
                            &thread_jwt_expired,
                            &thread_objects,
                            &thread_reservations,
                            &thread_intents,
                            &thread_journal_faults,
                        ),
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        // A transient accept error (e.g. ECONNABORTED on a
                        // nonblocking listener) must not kill the server for
                        // the rest of the ceremony's sequential requests.
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
                    }
                }
            });
            Self {
                base_url: format!("http://{address}"),
                chain,
                requests,
                state_requests,
                session_reseed_status_requests,
                session_reseed_status_available,
                session_index_incomplete,
                session_roots_attests,
                lease_generations,
                session_statuses,
                session_status_requests,
                mints,
                bearers,
                head,
                generation,
                op_reject,
                op_reject_sticky,
                delete_on_first_op,
                jwt_expired,
                objects,
                reservations,
                op_reject_operation,
                drop_key_rotate_response,
                drop_revoke_response,
                drop_recovery_reset_response,
                drop_recovery_rekey_response,
                purge,
                intents,
                journal_faults,
                projection,
                stop,
                thread: Some(thread),
            }
        }

        fn params(&self) -> serde_json::Value {
            json!({"workerUrl": self.base_url, "accountJwt": "sim-test-jwt"})
        }

        fn chain(&self) -> Vec<Vec<u8>> {
            self.chain.lock().unwrap().clone()
        }

        /// Serve one retirement-eligible registry row, so a retirement sweep
        /// finds a candidate and proceeds past its early empty-set return.
        fn set_projection_eligible(&self, device: [u8; 16], manifest_id: [u8; 16]) {
            *self.projection.lock().unwrap() = vec![json!({
                "device": hex16(&device),
                "rank": 1,
                "manifestId": hex16(&manifest_id),
                "parentManifest": hex16(&[0; 16]),
                "state": "retirement_eligible",
                "closureBytes": 0,
                "registeredAtMs": 0,
                "quarantinedAtMs": null,
                "qPlanDigest": null,
                "deleteCompletion": null,
                "registryGeneration": 1,
            })];
        }

        /// Refuse one specific operation byte while admitting every other.
        fn reject_operation(&self, operation: u8, status: u16, body: &str) {
            *self.op_reject_operation.lock().unwrap() = Some((operation, status, body.to_string()));
        }

        fn object_wire(&self, object_id: &[u8; 16]) -> Option<Vec<u8>> {
            self.objects.lock().unwrap().get(&hex16(object_id)).cloned()
        }

        fn replace_object(&self, object_id: [u8; 16], wire: Vec<u8>) {
            self.objects.lock().unwrap().insert(hex16(&object_id), wire);
        }

        /// Drop one stored object, modelling an R2 miss (the store then
        /// answers 404 for it, as R2 does).
        fn forget_object(&self, object_id: &[u8; 16]) {
            self.objects.lock().unwrap().remove(&hex16(object_id));
        }

        /// Refuse every non-worker bearer from here on, as the production
        /// edge does once the account JWT expires.
        fn expire_account_jwt(&self) {
            self.jwt_expired
                .store(true, std::sync::atomic::Ordering::Release);
        }

        fn set_chain(&self, chain: Vec<Vec<u8>>) {
            *self.chain.lock().unwrap() = chain;
        }

        fn set_generation(&self, generation: u32) {
            self.generation
                .store(generation, std::sync::atomic::Ordering::Release);
        }

        fn request_count(&self) -> usize {
            self.requests.load(std::sync::atomic::Ordering::Acquire)
        }

        /// Make the next distinct ObjectReserve return a recorded state. The
        /// state is retained for retries of that exact publication attempt.
        fn queue_reservation_state(&self, state: u8) {
            self.reservations
                .lock()
                .unwrap()
                .forced_states
                .push_back(state);
        }

        fn reservation_request_count(&self) -> usize {
            self.reservations.lock().unwrap().request_count
        }

        /// Make an accepted manifest compare-and-swap advance the simulated
        /// published head. Tests with a predetermined head can still seed the
        /// readback, while ordering tests can compare coverage without choosing
        /// the winning generation in advance.
        fn follow_manifest_cas_head(&self) {
            self.reservations.lock().unwrap().follow_manifest_cas_head = true;
        }

        fn state_request_count(&self) -> usize {
            self.state_requests
                .load(std::sync::atomic::Ordering::Acquire)
        }

        fn session_reseed_status_request_count(&self) -> usize {
            self.session_reseed_status_requests
                .load(std::sync::atomic::Ordering::Acquire)
        }

        fn set_session_reseed_status_available(&self, available: bool) {
            self.session_reseed_status_available
                .store(available, std::sync::atomic::Ordering::Release);
        }

        fn set_session_index_incomplete(&self, incomplete: bool) {
            self.session_index_incomplete
                .store(incomplete, std::sync::atomic::Ordering::Release);
        }

        fn session_roots_attest_count(&self) -> usize {
            self.session_roots_attests
                .load(std::sync::atomic::Ordering::Acquire)
        }

        fn lease_generations(&self) -> Vec<u32> {
            self.lease_generations.lock().unwrap().clone()
        }

        fn queue_session_status(&self, status: u16, body: serde_json::Value) {
            self.session_statuses
                .lock()
                .unwrap()
                .push_back((status, body));
        }

        fn session_status_request_count(&self) -> usize {
            self.session_status_requests
                .load(std::sync::atomic::Ordering::Acquire)
        }

        /// Worker-token mints served. Each `CloudTarget` construction mints
        /// once, so this counts how many targets an operation built.
        fn mint_count(&self) -> usize {
            self.mints.load(std::sync::atomic::Ordering::Acquire)
        }

        fn bearers(&self) -> Vec<String> {
            self.bearers.lock().unwrap().clone()
        }

        fn set_head(&self, device: [u8; 16], commit: [u8; 32]) {
            *self.head.lock().unwrap() = Some((device, commit));
        }

        /// Make the next `/op` POST return `(status, body)` instead of 200.
        /// Cleared after one use. Used to simulate a reserve-time pin refusal.
        fn set_op_reject(&self, status: u16, body: &str) {
            *self.op_reject.lock().unwrap() = Some((status, body.to_string()));
        }

        /// Make EVERY `/op` POST return `(status, body)` until cleared (not
        /// consumed by one use). Used to simulate a dedup map that stays
        /// stale across repeated capture attempts.
        fn set_op_reject_sticky(&self, status: u16, body: &str) {
            *self.op_reject_sticky.lock().unwrap() = Some((status, body.to_string()));
        }

        /// Clear a sticky `/op` rejection so subsequent ops succeed.
        fn clear_op_reject_sticky(&self) {
            *self.op_reject_sticky.lock().unwrap() = None;
        }

        /// Stop refusing the operation set by `reject_operation`.
        fn clear_reject_operation(&self) {
            *self.op_reject_operation.lock().unwrap() = None;
        }

        fn drop_next_key_rotate_response(&self) {
            self.drop_key_rotate_response
                .store(true, std::sync::atomic::Ordering::Release);
        }

        fn drop_revoke_response_and_reconciliation(&self) {
            self.drop_revoke_response
                .store(true, std::sync::atomic::Ordering::Release);
        }

        fn drop_recovery_reset_response_and_reconciliation(&self) {
            self.drop_recovery_reset_response
                .store(true, std::sync::atomic::Ordering::Release);
        }

        fn drop_recovery_rekey_response_and_reconciliation(&self) {
            self.drop_recovery_rekey_response
                .store(true, std::sync::atomic::Ordering::Release);
        }

        fn put_wrapper(&self, locator: [u8; 32], wire: Vec<u8>) {
            self.objects.lock().unwrap().insert(hex32(&locator), wire);
        }

        fn set_purge_behavior(&self, behavior: SimPurgeBehavior) {
            self.purge.lock().unwrap().behavior = behavior;
        }

        fn remove_account(&self) {
            let mut purge = self.purge.lock().unwrap();
            purge.account_present = false;
            purge.authorized = false;
            self.chain.lock().unwrap().clear();
        }

        /// The journal intent chain the harness has accepted: seq -> object id.
        fn intent_bindings(&self) -> std::collections::HashMap<u64, [u8; 16]> {
            self.intents.lock().unwrap().clone()
        }

        fn drop_next_journal_response(&self, kind: u8) {
            self.journal_faults.lock().unwrap().drop_after_commit_kind = Some(kind);
        }

        fn conflict_next_journal_record(&self, kind: u8) {
            self.journal_faults.lock().unwrap().conflict_next_kind = Some(kind);
        }

        fn reject_journal_record(&self, kind: u8, status: u16, body: &str, sticky: bool) {
            self.journal_faults.lock().unwrap().rejection =
                Some((kind, status, body.to_string(), sticky));
        }

        /// Delete `path` when the first `/op` arrives (after local metadata
        /// binding, before object PUTs). One-shot.
        fn set_delete_on_first_op(&self, path: std::path::PathBuf) {
            *self.delete_on_first_op.lock().unwrap() = Some(path);
        }
    }

    impl Drop for SimCloud {
        fn drop(&mut self) {
            use std::net::TcpStream;
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            let _ = TcpStream::connect(self.base_url.trim_start_matches("http://"));
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }

    #[allow(clippy::too_many_arguments)] // test-harness plumbing, not an API
    fn sim_cloud_serve(
        mut stream: std::net::TcpStream,
        chain: &std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        requests: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        state_requests: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        session_reseed_status_requests: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        session_reseed_status_available: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        session_index_incomplete: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        session_roots_attests: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        lease_generations: &SimLeaseGenerations,
        session_statuses: &SimSessionStatuses,
        session_status_requests: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        mints: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        bearers: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        head: &SimPublishedHead,
        generation: &SimGeneration,
        op_reject: &SimReject,
        op_reject_sticky: &SimReject,
        op_reject_operation: &SimRejectOperation,
        drop_key_rotate_response: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        drop_revoke_response: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        drop_recovery_reset_response: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        drop_recovery_rekey_response: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        drop_next_chain_response: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        purge: &SimPurge,
        projection: &SimProjection,
        delete_on_first_op: &SimDeleteOnOp,
        jwt_expired: &std::sync::Arc<std::sync::atomic::AtomicBool>,
        objects: &SimObjects,
        reservations: &SimReservations,
        intents: &SimIntents,
        journal_faults: &SimJournalFaults,
    ) {
        use std::io::{Read, Write};
        // BSD-family sockets inherit the listener's non-blocking flag on
        // accept; served reads must block or they intermittently see
        // EWOULDBLOCK and drop the connection mid-ceremony.
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut request = Vec::new();
        let header_end = loop {
            let mut chunk = [0u8; 4096];
            let count = match stream.read(&mut chunk) {
                Ok(0) => return,
                Err(_) => return,
                Ok(count) => count,
            };
            request.extend_from_slice(&chunk[..count]);
            if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                let end = end + 4;
                let header = String::from_utf8_lossy(&request[..end]);
                let content_length = header
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("Content-Length:")
                            .or_else(|| line.strip_prefix("content-length:"))
                    })
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if request.len() >= end + content_length {
                    break end;
                }
            }
        };
        let header = String::from_utf8_lossy(&request[..header_end]);
        requests.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if header
            .lines()
            .next()
            .is_some_and(|line| line.contains("/device-auth"))
        {
            mints.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        }
        if let Some(bearer) = header.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.trim().strip_prefix("Bearer ").map(str::to_string))
                .flatten()
        }) {
            bearers.lock().unwrap().push(bearer);
        }
        let path = header
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .unwrap_or("");
        let method = header
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().next())
            .unwrap_or("");
        let method_is_put = method.eq_ignore_ascii_case("PUT");
        let method_is_delete = method.eq_ignore_ascii_case("DELETE");
        if let Some(bearer) = header.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.trim().strip_prefix("Bearer ").map(str::to_string))
                .flatten()
        }) {
            let signing = ed25519_dalek::SigningKey::from_bytes(&[0xD1; 32]);
            let key = signing.verifying_key();
            let jwks = [engram_core::jwt::JwksKey {
                kid: format!(
                    "ewt-{}",
                    blake3::hash(&key.to_bytes()).as_bytes()[..4]
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                ),
                key,
            }];
            let typ = bearer
                .split('.')
                .next()
                .and_then(engram_core::jwt::b64url_decode)
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                .and_then(|header| header["typ"].as_str().map(str::to_string));
            if typ.as_deref() == Some(engram_core::worker_token::WORKER_TOKEN_TYP)
                && engram_core::worker_token::verify(&jwks, &bearer, now_micros() / 1_000).is_err()
            {
                let body = br#"{\"code\":\"invalid_worker_token\"}"#;
                let response = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(body);
                return;
            }
        }
        let has_worker_bearer = header
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim().strip_prefix("Bearer ").map(str::to_string))
                    .flatten()
            })
            .and_then(|bearer| {
                bearer
                    .split('.')
                    .next()
                    .and_then(engram_core::jwt::b64url_decode)
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .and_then(|header| header["typ"].as_str().map(str::to_string))
            })
            .as_deref()
            == Some(engram_core::worker_token::WORKER_TOKEN_TYP);
        // A non-worker bearer stands in for the account JWT. `jwt_expired`
        // models the real deployment this account has run in since bootstrap:
        // the JWT on disk is long expired and only the self-minted worker
        // token authenticates. Bearer-gated reads must then refuse it.
        let jwt_ok = !jwt_expired.load(std::sync::atomic::Ordering::Acquire)
            && header.lines().any(|line| {
                line.split_once(':').is_some_and(|(name, value)| {
                    name.eq_ignore_ascii_case("authorization")
                        && value
                            .trim()
                            .strip_prefix("Bearer ")
                            .is_some_and(|token| !token.is_empty())
                })
            });
        // ONE GATE FOR EVERY ROUTE, because a per-route check is what let a
        // credential-ordering defect hide: a harness route that answers 200
        // to an unauthenticated caller does not merely skip testing auth, it
        // certifies BOTH orderings as equivalent, so ordering tests written
        // against it pass forever in either direction. Verified against prod
        // 2026-07-26: /state, /chain, /gc-preview, /registry-projection,
        // /inventory, /op, /o/<id> and /wrapper/<loc> all answer 401
        // "missing bearer token" with no Authorization header.
        //
        // /device-auth is the one deliberate exception: it is the bearer-less
        // mint route, authenticated by the signed device request in its body.
        if !path.contains("/device-auth") && !jwt_ok && !has_worker_bearer {
            let body = br#"{"code":"invalid_token"}"#;
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.write_all(body);
            return;
        }
        let (status, body) = if method_is_delete && path.ends_with("/purge") {
            let mut purge_state = purge.lock().unwrap();
            match purge_state.behavior {
                SimPurgeBehavior::DropBeforeCommit => {
                    purge_state.behavior = SimPurgeBehavior::Clean;
                    return;
                }
                SimPurgeBehavior::DropAfterCommit => {
                    purge_state.behavior = SimPurgeBehavior::Clean;
                    purge_state.account_present = false;
                    purge_state.authorized = false;
                    chain.lock().unwrap().clear();
                    return;
                }
                SimPurgeBehavior::Clean
                    if purge_state.account_present && purge_state.authorized =>
                {
                    purge_state.account_present = false;
                    purge_state.authorized = false;
                    chain.lock().unwrap().clear();
                    (200, br#"{"ok":"purged","objectsDeleted":0}"#.to_vec())
                }
                SimPurgeBehavior::Clean => {
                    (412, br#"{"code":"account_not_marked_for_purge"}"#.to_vec())
                }
            }
        } else if path.contains("/device-auth") {
            let account_id = path
                .trim_matches('/')
                .split('/')
                .nth(1)
                .and_then(hex_to_16)
                .unwrap_or([0; 16]);
            let current = chain.lock().unwrap();
            let expected_head = current
                .last()
                .and_then(|wire| engram_core::control::record_from_bytes(wire))
                .map(|record| engram_core::control::record_hash(&record));
            let signed = request
                .get(header_end..)
                .and_then(|body| body.get(..4))
                .and_then(|prefix| prefix.try_into().ok())
                .map(u32::from_le_bytes)
                .map(|length| length as usize)
                .and_then(|length| request.get(header_end + 4..header_end + 4 + length))
                .and_then(engram_core::signed_req::req_from_bytes);
            let valid = signed.is_some_and(|request| {
                Some(request.control_head) == expected_head
                    && request.account_generation
                        == generation.load(std::sync::atomic::Ordering::Acquire)
            });
            if current.is_empty() {
                (409, br#"{"code":"account_not_bootstrapped"}"#.to_vec())
            } else if !valid {
                (403, br#"{"code":"stale_device_auth"}"#.to_vec())
            } else {
                let mut jti = [0u8; 16];
                jti[0] = 1;
                let token = engram_core::worker_token::mint(
                    [0xD1; 32],
                    account_id,
                    [0; 16],
                    generation.load(std::sync::atomic::Ordering::Acquire),
                    now_micros() / 1_000,
                    900,
                    jti,
                );
                (
                    200,
                    serde_json::to_vec(&json!({"ok":"token_minted","token":token})).unwrap(),
                )
            }
        } else if path.contains("/registry-projection") {
            if !has_worker_bearer {
                (401, br#"{"code":"worker_token_required"}"#.to_vec())
            } else {
                let entries = projection.lock().unwrap().clone();
                (
                    200,
                    serde_json::to_vec(&json!({"entries": entries, "nextRank": null})).unwrap(),
                )
            }
        } else if path.contains("/session-reseed-status") {
            session_reseed_status_requests.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if session_reseed_status_available.load(std::sync::atomic::Ordering::Acquire) {
                (
                    200,
                    serde_json::to_vec(&json!({
                        "generation": generation.load(std::sync::atomic::Ordering::Acquire),
                        "sessionIndexIncomplete": session_index_incomplete
                            .load(std::sync::atomic::Ordering::Acquire),
                    }))
                    .unwrap(),
                )
            } else {
                (404, br#"{"code":"not_found"}"#.to_vec())
            }
        } else if path.contains("/state") {
            state_requests.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            if !purge.lock().unwrap().account_present {
                (404, br#"{"code":"account_not_found"}"#.to_vec())
            } else {
                let heads = head
                    .lock()
                    .unwrap()
                    .map(|(device, commit)| json!({ hex16(&device): { "commitHash": hex32(&commit) } }))
                    .unwrap_or_else(|| json!({}));
                let registry_entries = projection.lock().unwrap().len();
                (
                    200,
                    serde_json::to_vec(&json!({
                        "generation": generation.load(std::sync::atomic::Ordering::Acquire),
                        "sessionIndexIncomplete": session_index_incomplete
                            .load(std::sync::atomic::Ordering::Acquire),
                        "registryEntries": registry_entries,
                        "heads": heads,
                        // Production /state carries the GC status fields and the
                        // module deserializes them from this same document.
                        // Omitting them made every gc_status() call fail, so
                        // every test asserting on status["gc"] silently read the
                        // ERROR arm -- coverage that named the success path and
                        // could never reach it.
                        "gcAlert": false,
                        "quarantines": [],
                        "pendingR2Deletes": 0,
                    }))
                    .unwrap(),
                )
            }
        } else if path.contains("/session/") && path.contains("/status") {
            session_status_requests.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            let (status, value) = session_statuses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or((503, json!({"code":"session_status_unavailable"})));
            (status, serde_json::to_vec(&value).unwrap())
        } else if path.contains("/chain") {
            if drop_next_chain_response.swap(false, std::sync::atomic::Ordering::AcqRel) {
                return;
            }
            let mut body = Vec::new();
            for record in chain.lock().unwrap().iter() {
                body.extend_from_slice(&(record.len() as u32).to_le_bytes());
                body.extend_from_slice(record);
            }
            (200, body)
        } else if path.contains("/authorize-session-op") {
            let signed = request
                .get(header_end..)
                .and_then(|body| body.get(..4))
                .and_then(|prefix| prefix.try_into().ok())
                .map(u32::from_le_bytes)
                .map(|length| length as usize)
                .and_then(|length| request.get(header_end + 4..header_end + 4 + length))
                .and_then(engram_core::signed_req::req_from_bytes);
            if let Some(signed) = signed
                .filter(|signed| signed.operation == engram_core::signed_req::Operation::LeaseRenew)
            {
                lease_generations
                    .lock()
                    .unwrap()
                    .push(signed.account_generation);
                let session_ref = path
                    .split("sessionRef=")
                    .nth(1)
                    .and_then(|value| value.split('&').next())
                    .and_then(hex_to_16)
                    .unwrap_or([0; 16]);
                let handle = engram_core::cloud::session_gateway::SessionHandle {
                    handle_id: [0xA1; 16],
                    authorization_seq: 1,
                    signer_pseudonym: [0; 16],
                    account_generation: signed.account_generation,
                    op_class: signed.operation as u8,
                    session_ref,
                    request_digest: [0; 32],
                    expiry_do_ms: u64::MAX / 4,
                    handle_key_generation: 0,
                    sig: [0; 64],
                };
                (
                    200,
                    serde_json::to_vec(&json!({"handle": hex_bytes(&handle.to_bytes())})).unwrap(),
                )
            } else {
                (409, br#"{"code":"simulated_lease_stop"}"#.to_vec())
            }
        } else if path.contains("/session/") && path.ends_with("/op") {
            // The queued status is the durable post-mutation state; dropping
            // this response reproduces a renewal that landed at the Session DO
            // but whose caller sees only a transport failure.
            (503, br#"{"code":"simulated_lease_response_lost"}"#.to_vec())
        } else if path.contains("/op") {
            // Test injection: yank a staged wire after intent binding so the
            // subsequent PUT loop exercises mid-stream staging_missing.
            if let Some(path) = delete_on_first_op.lock().unwrap().take() {
                let _ = std::fs::remove_file(path);
            }
            // Test injection: a configured STICKY rejection (e.g. a 409 "pin
            // refused" that persists across every reserve) surfaces first and
            // is NOT consumed, so repeated capture attempts all fail the same
            // way — driving the consecutive-self-heal bound.
            if let Some((status, body)) = op_reject_sticky.lock().unwrap().clone() {
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                return;
            }
            // Test injection: reject only ONE operation byte, letting every
            // other op through. A blanket reject cannot reproduce a failure
            // that lands AFTER an earlier op has already mutated durable
            // server state, which is the interleaving that stranded the
            // control head in production.
            if let Some((operation, status, body)) = op_reject_operation.lock().unwrap().clone() {
                let signed = request
                    .get(header_end..)
                    .and_then(|body| body.get(..4))
                    .and_then(|prefix| prefix.try_into().ok())
                    .map(u32::from_le_bytes)
                    .map(|length| length as usize)
                    .and_then(|length| request.get(header_end + 4..header_end + 4 + length))
                    .and_then(engram_core::signed_req::req_from_bytes);
                if signed.is_some_and(|request| request.operation as u8 == operation) {
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.write_all(body.as_bytes());
                    return;
                }
            }
            // Test injection: a configured one-shot rejection (e.g. a 409
            // "pin refused" at reserve) surfaces before the normal 200 path.
            if let Some((status, body)) = op_reject.lock().unwrap().take() {
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(body.as_bytes());
                return;
            }
            let body = &request[header_end..];
            let mut drop_response_after_commit = false;
            if body.len() >= 4 {
                let signed_len = u32::from_le_bytes(body[..4].try_into().unwrap()) as usize;
                if let Some(record) = body
                    .get(4 + signed_len..)
                    .filter(|wire| engram_core::control::record_from_bytes(wire).is_some())
                {
                    let parsed = engram_core::control::record_from_bytes(record).unwrap();
                    let mut current = chain.lock().unwrap();
                    if !current.iter().any(|existing| existing == record) {
                        current.push(record.to_vec());
                    }
                    if matches!(
                        parsed.body,
                        engram_core::control::RecordBody::KeyRotate { .. }
                    ) && drop_key_rotate_response
                        .swap(false, std::sync::atomic::Ordering::AcqRel)
                    {
                        drop_response_after_commit = true;
                    }
                    if matches!(
                        parsed.body,
                        engram_core::control::RecordBody::RosterRevoke { .. }
                    ) && drop_revoke_response.swap(false, std::sync::atomic::Ordering::AcqRel)
                    {
                        drop_next_chain_response.store(true, std::sync::atomic::Ordering::Release);
                        drop_response_after_commit = true;
                    }
                    if matches!(
                        parsed.body,
                        engram_core::control::RecordBody::RecoveryReset { .. }
                    ) && drop_recovery_reset_response
                        .swap(false, std::sync::atomic::Ordering::AcqRel)
                    {
                        drop_next_chain_response.store(true, std::sync::atomic::Ordering::Release);
                        drop_response_after_commit = true;
                    }
                    if matches!(
                        parsed.body,
                        engram_core::control::RecordBody::RosterRekey { .. }
                    ) && drop_recovery_rekey_response
                        .swap(false, std::sync::atomic::Ordering::AcqRel)
                    {
                        drop_next_chain_response.store(true, std::sync::atomic::Ordering::Release);
                        drop_response_after_commit = true;
                    }
                }
            }
            if drop_response_after_commit {
                return;
            }
            // Operation-aware response. A single blanket body would answer
            // every op with fields it never earned, which is the permissive
            // shape that hides ordering and state defects; each op gets only
            // what its real handler returns.
            let operation = body
                .get(..4)
                .and_then(|prefix| prefix.try_into().ok())
                .map(u32::from_le_bytes)
                .map(|length| length as usize)
                .and_then(|length| body.get(4..4 + length))
                .and_then(engram_core::signed_req::req_from_bytes)
                .map(|request| request.operation as u8);
            if operation == Some(engram_core::signed_req::Operation::AccountPurgeRequest as u8) {
                purge.lock().unwrap().authorized = true;
            }
            if operation == Some(engram_core::signed_req::Operation::SessionRootsAttest as u8) {
                session_roots_attests.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                generation.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                session_index_incomplete.store(false, std::sync::atomic::Ordering::Release);
            }
            let mut drop_journal_response_after_commit = false;
            let response = match operation {
                // ObjectReserve: first admission is open, while an idempotent
                // retry reports the recorded state in the Worker's exact JSON
                // shape. Tests may force a terminal state for one new key to
                // model an expired reservation without implementing a clock.
                Some(operation)
                    if operation == engram_core::signed_req::Operation::ObjectReserve as u8 =>
                {
                    let signed_len = body
                        .get(..4)
                        .and_then(|prefix| prefix.try_into().ok())
                        .map(u32::from_le_bytes)
                        .map(|length| length as usize)
                        .unwrap_or(0);
                    let op = body.get(4 + signed_len..).unwrap_or_default();
                    if op.len() < 20 {
                        (400, br#"{"code":"malformed"}"#.to_vec())
                    } else {
                        let pub_id: [u8; 16] = op[..16].try_into().unwrap();
                        let attempt = u32::from_le_bytes(op[16..20].try_into().unwrap());
                        let key = (pub_id, attempt);
                        let mut reservations = reservations.lock().unwrap();
                        reservations.request_count += 1;
                        let recorded = if let Some(state) = reservations.forced_states.pop_front() {
                            reservations.rows.insert(key, state);
                            Some(state)
                        } else if let Some(state) = reservations.rows.get(&key).copied() {
                            Some(state)
                        } else {
                            reservations.rows.insert(key, 0);
                            None
                        };
                        match recorded {
                            Some(state) => (
                                200,
                                serde_json::to_vec(
                                    &json!({"ok":"reservation_state","state":state}),
                                )
                                .unwrap(),
                            ),
                            None => (200, br#"{"ok":"reserved"}"#.to_vec()),
                        }
                    }
                }
                // LeaseAcquire: the sweeper needs an epoch and a cutoff.
                Some(7) => (
                    200,
                    serde_json::to_vec(&json!({"sweepEpoch": 1, "inventoryCutoff": 0})).unwrap(),
                ),
                // ControlHeadCas: the caller reads the new head back and
                // persists it, which is the reconciliation under test.
                // JournalIntentAppend: the gapless per-device chain. A seq
                // below `next` is idempotent ONLY when the object id matches;
                // anything else is refused exactly as the gateway refuses it.
                // Body = pseudonym[16] || intent_seq u64 || object_id[16] || kind.
                Some(11) => {
                    let op_len = body
                        .get(..4)
                        .and_then(|prefix| prefix.try_into().ok())
                        .map(u32::from_le_bytes)
                        .map(|length| length as usize)
                        .unwrap_or(0);
                    let op = body.get(4 + op_len..).unwrap_or_default();
                    if op.len() < 41 {
                        (400, br#"{"code":"malformed"}"#.to_vec())
                    } else {
                        let seq = u64::from_le_bytes(op[16..24].try_into().unwrap());
                        let object_id: [u8; 16] = op[24..40].try_into().unwrap();
                        let kind = op[40];
                        let rejection = {
                            let mut faults = journal_faults.lock().unwrap();
                            match faults.rejection.clone() {
                                Some((reject_kind, status, body, sticky))
                                    if reject_kind == kind =>
                                {
                                    if !sticky {
                                        faults.rejection = None;
                                    }
                                    Some((status, body.into_bytes()))
                                }
                                _ => None,
                            }
                        };
                        if let Some(rejection) = rejection {
                            rejection
                        } else {
                            let force_conflict = {
                                let mut faults = journal_faults.lock().unwrap();
                                if faults.conflict_next_kind == Some(kind) {
                                    faults.conflict_next_kind = None;
                                    true
                                } else {
                                    false
                                }
                            };
                            let mut chain = intents.lock().unwrap();
                            let next = chain.keys().max().map(|s| s + 1).unwrap_or(0);
                            if force_conflict && seq == next {
                                let conflict_id = if object_id == [0xED; 16] {
                                    [0xEC; 16]
                                } else {
                                    [0xED; 16]
                                };
                                chain.insert(seq, conflict_id);
                            }
                            // PLAIN-TEXT bodies, because that is what production
                            // sends: the gateway's typed refusals reach the client
                            // through `Response::error(message, status)`, whose
                            // body is the bare reason string with no JSON around
                            // it. Wrapping them in `{"code": ...}` here would let a
                            // client matcher that parses JSON pass in test and fail
                            // in production against the same condition.
                            let response = match chain.get(&seq) {
                                Some(bound) if *bound == object_id => {
                                    (200, br#"{"ok":"intent_registered"}"#.to_vec())
                                }
                                Some(_) => (409, b"intent seq already bound differently".to_vec()),
                                None if seq == next => {
                                    chain.insert(seq, object_id);
                                    (200, br#"{"ok":"intent_registered"}"#.to_vec())
                                }
                                None => (409, b"intent seq gap (chain is gapless)".to_vec()),
                            };
                            drop(chain);
                            if response.0 == 200 {
                                let mut faults = journal_faults.lock().unwrap();
                                if faults.drop_after_commit_kind == Some(kind) {
                                    faults.drop_after_commit_kind = None;
                                    drop_journal_response_after_commit = true;
                                }
                            }
                            response
                        }
                    }
                }
                Some(operation)
                    if operation == engram_core::signed_req::Operation::ManifestHeadCas as u8 =>
                {
                    let signed_len = body
                        .get(..4)
                        .and_then(|prefix| prefix.try_into().ok())
                        .map(u32::from_le_bytes)
                        .map(|length| length as usize)
                        .unwrap_or(0);
                    let op = body.get(4 + signed_len..).unwrap_or_default();
                    if reservations.lock().unwrap().follow_manifest_cas_head {
                        let expected_ref_len = match op.get(36) {
                            Some(0) => Some(0),
                            Some(1) => Some(53),
                            _ => None,
                        };
                        if let Some(new_ref_start) =
                            expected_ref_len.map(|length| 37usize.saturating_add(length))
                        {
                            let device = op.get(..16).and_then(|value| value.try_into().ok());
                            let commit = op
                                .get(new_ref_start + 16..new_ref_start + 48)
                                .and_then(|value| value.try_into().ok());
                            if let (Some(device), Some(commit)) = (device, commit) {
                                *head.lock().unwrap() = Some((device, commit));
                            }
                        }
                    }
                    (200, br#"{"ok":"head_cas"}"#.to_vec())
                }
                Some(1) => {
                    let head = chain
                        .lock()
                        .unwrap()
                        .last()
                        .and_then(|wire| engram_core::control::record_from_bytes(wire))
                        .map(|record| engram_core::control::record_hash(&record))
                        .unwrap_or([0; 32]);
                    (
                        200,
                        serde_json::to_vec(&json!({"head": hex32(&head)})).unwrap(),
                    )
                }
                _ => (200, br#"{"ok":"head_cas"}"#.to_vec()),
            };
            if drop_journal_response_after_commit {
                return;
            }
            response
        } else if path.contains("/wrapper/") || path.contains("/o/") {
            // A real object store, not a blanket 200. Answering every GET with
            // a body that cannot decode meant the CLOUD-PRIMARY manifest read
            // always fell through to the local staging fallback, so the branch
            // that reads the published manifest from R2 — the fix for the quota
            // wall — had no coverage at all while looking covered. Object-or-404
            // is also what R2 does, so a missing object now fails as a miss
            // instead of as an undecodable body.
            let key = path.rsplit('/').next().unwrap_or_default();
            let key = key.split('?').next().unwrap_or_default().to_string();
            if method_is_put {
                // WRITE-ONCE AND CONTENT-BOUND, as R2 plus the worker's
                // conditional PUT is: re-sending identical bytes succeeds,
                // re-sending DIFFERENT bytes under the same id is refused.
                // Overwriting instead would certify a retry that reuses an
                // object id while re-sealing under a fresh nonce -- which
                // produces different ciphertext and is refused in production.
                let body = request[header_end..].to_vec();
                let mut store = objects.lock().unwrap();
                match store.get(&key) {
                    Some(existing) if *existing != body => {
                        // Match the account gateway's actual object-binding
                        // refusal. This module has distinct recovery rules for
                        // an object-binding conflict and an intent-sequence
                        // conflict.
                        (409, b"object id already has another binding".to_vec())
                    }
                    Some(_) => (200, br#"{"ok":"stored"}"#.to_vec()),
                    None => {
                        store.insert(key, body);
                        (200, br#"{"ok":"stored"}"#.to_vec())
                    }
                }
            } else {
                match objects.lock().unwrap().get(&key) {
                    Some(wire) => (200, wire.clone()),
                    None => (404, br#"{"code":"not_found"}"#.to_vec()),
                }
            }
        } else {
            (404, br#"{}"#.to_vec())
        };
        let response = format!(
            "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.write_all(&body);
    }

    struct CeremonyFixture {
        approver_path: std::path::PathBuf,
        approver: EngramState,
        new_path: std::path::PathBuf,
        new: EngramState,
        challenge: serde_json::Value,
        cloud: SimCloud,
    }

    impl CeremonyFixture {
        fn cleanup(self) {
            drop(self.approver);
            drop(self.new);
            drop(self.cloud);
            let _ = std::fs::remove_dir_all(self.approver_path);
            let _ = std::fs::remove_dir_all(self.new_path);
        }
    }

    struct RecoveryFixture {
        source_path: std::path::PathBuf,
        source: EngramState,
        recovery_path: std::path::PathBuf,
        recovery: EngramState,
        account_id: [u8; 16],
        account_hex: String,
        code: String,
        cloud: SimCloud,
    }

    impl RecoveryFixture {
        fn params(&self) -> serde_json::Value {
            json!({
                "workerUrl": self.cloud.base_url,
                "accountJwt": "sim-test-jwt",
                "accountId": self.account_hex,
                "recoveryCode": self.code,
            })
        }

        fn cleanup(self) {
            drop(self.source);
            drop(self.recovery);
            drop(self.cloud);
            let _ = std::fs::remove_dir_all(self.source_path);
            let _ = std::fs::remove_dir_all(self.recovery_path);
        }
    }

    fn recovery_ceremony_fixture() -> RecoveryFixture {
        let (source_path, source) = ceremony_test_state();
        let enrolled = source.enroll(&json!({"localOnly": true})).unwrap();
        let account_hex = enrolled["account"].as_str().unwrap().to_string();
        let account_id = hex_to_16(&account_hex).unwrap();
        let code = enrolled["recoveryCode"].as_str().unwrap().to_string();
        source
            .recovery_confirm(&json!({"recoveryCode": code}))
            .unwrap();
        let source_keystore = source.enrollment().unwrap();
        let cloud = SimCloud::new(vec![source_keystore.genesis_wire.clone()]);
        cloud.put_wrapper(
            source_keystore.wrapper_locator,
            source_keystore.wrapper_wire.clone(),
        );
        drop(source_keystore);
        let (recovery_path, recovery) = ceremony_test_state();
        RecoveryFixture {
            source_path,
            source,
            recovery_path,
            recovery,
            account_id,
            account_hex,
            code,
            cloud,
        }
    }

    fn ceremony_fixture() -> CeremonyFixture {
        let (approver_path, approver) = ceremony_test_state();
        let enrolled = approver.enroll(&json!({"localOnly": true})).unwrap();
        let account_id = enrolled["account"].as_str().unwrap().to_string();
        approver
            .recovery_confirm(&json!({"recoveryCode": enrolled["recoveryCode"]}))
            .unwrap();
        let genesis = approver.enrollment().unwrap().genesis_wire.clone();
        let (new_path, new) = ceremony_test_state();
        let request = new
            .enroll_request(&json!({"accountId": account_id}))
            .unwrap();
        let challenge = approver
            .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
            .unwrap();
        let displayed = new
            .enroll_complete(&json!({"challengeBlob": challenge["challengeBlob"]}))
            .unwrap();
        assert_eq!(displayed["sas"], challenge["sas"]);
        CeremonyFixture {
            approver_path,
            approver,
            new_path,
            new,
            challenge,
            cloud: SimCloud::new(vec![genesis]),
        }
    }

    fn challenge_id(challenge: &serde_json::Value) -> [u8; 32] {
        engram_core::jwt::b64url_decode(challenge["challengeId"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn intended_row(fixture: &CeremonyFixture) -> (engram_store::EnrollmentIntentRow, Vec<u8>) {
        let id = challenge_id(&fixture.challenge);
        let challenge_row = fixture
            .approver
            .store
            .as_ref()
            .unwrap()
            .enrollment_challenge(id)
            .unwrap()
            .unwrap();
        let request =
            engram_core::enrollment::EnrollmentRequest::decode(&challenge_row.request_blob)
                .unwrap();
        let chain = fixture.cloud.chain();
        let records = chain
            .iter()
            .map(|wire| engram_core::control::record_from_bytes(wire).unwrap())
            .collect::<Vec<_>>();
        let roster = engram_core::control::verify_chain(&records).unwrap();
        let keystore = fixture.approver.enrollment().unwrap();
        let device_key = ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed);
        let pseudonym = fresh_pseudonym(&roster.devices);
        let add = engram_core::control::sign_record(
            roster.head,
            roster.head_seq + 1,
            &device_key,
            engram_core::control::RecordBody::RosterAdd {
                new_pubkey: request.initiator_signing_public,
                device_pseudonym: pseudonym,
                ts: now_micros(),
            },
        );
        let record_wire = engram_core::control::record_to_bytes(&add);
        let now = (now_micros() / 1_000_000) as i64;
        (
            engram_store::EnrollmentIntentRow {
                challenge_id: id,
                account_id: challenge_row.account_id,
                request_digest: challenge_row.request_digest,
                request_blob: challenge_row.request_blob.clone(),
                challenge_blob: challenge_row.challenge_blob.clone(),
                responder_ephemeral_secret: challenge_row.responder_ephemeral_secret,
                transcript_hash: challenge_row.transcript_hash,
                responder_signing_public: challenge_row.responder_signing_public,
                initiator_signing_public: request.initiator_signing_public,
                initiator_ephemeral_public: request.initiator_ephemeral_public,
                expected_head: roster.head,
                expected_seq: roster.head_seq,
                new_pseudonym: pseudonym,
                record_wire: record_wire.clone(),
                created_at: now,
                expires_at: now + 900,
            },
            record_wire,
        )
    }

    fn roster_add_count(chain: &[Vec<u8>]) -> usize {
        chain
            .iter()
            .filter_map(|wire| engram_core::control::record_from_bytes(wire))
            .filter(|record| {
                matches!(
                    record.body,
                    engram_core::control::RecordBody::RosterAdd { .. }
                )
            })
            .count()
    }

    fn key_rotate_count(chain: &[Vec<u8>]) -> usize {
        chain
            .iter()
            .filter_map(|wire| engram_core::control::record_from_bytes(wire))
            .filter(|record| {
                matches!(
                    record.body,
                    engram_core::control::RecordBody::KeyRotate { .. }
                )
            })
            .count()
    }

    fn roster_revoke_count(chain: &[Vec<u8>]) -> usize {
        chain
            .iter()
            .filter_map(|wire| engram_core::control::record_from_bytes(wire))
            .filter(|record| {
                matches!(
                    record.body,
                    engram_core::control::RecordBody::RosterRevoke { .. }
                )
            })
            .count()
    }

    fn recovery_reset_count(chain: &[Vec<u8>]) -> usize {
        chain
            .iter()
            .filter_map(|wire| engram_core::control::record_from_bytes(wire))
            .filter(|record| {
                matches!(
                    record.body,
                    engram_core::control::RecordBody::RecoveryReset { .. }
                )
            })
            .count()
    }

    fn recovery_rekey_count(chain: &[Vec<u8>]) -> usize {
        chain
            .iter()
            .filter_map(|wire| engram_core::control::record_from_bytes(wire))
            .filter(|record| {
                matches!(
                    record.body,
                    engram_core::control::RecordBody::RosterRekey { .. }
                )
            })
            .count()
    }

    fn approved_ceremony_fixture() -> CeremonyFixture {
        let fixture = ceremony_fixture();
        let mut approve = fixture.cloud.params();
        approve["challengeId"] = fixture.challenge["challengeId"].clone();
        approve["confirm"] = json!(true);
        let approval = fixture.approver.enroll_approve(&approve).unwrap();
        let mut complete = fixture.cloud.params();
        complete["challengeBlob"] = fixture.challenge["challengeBlob"].clone();
        complete["approveBlob"] = approval["approveBlob"].clone();
        fixture.new.enroll_complete(&complete).unwrap();
        fixture
    }

    fn rotation_params(fixture: &CeremonyFixture) -> serde_json::Value {
        let mut params = fixture.cloud.params();
        params["confirm"] = json!(true);
        params["devicePseudonym"] =
            json!(hex16(&fixture.new.enrollment().unwrap().device_pseudonym));
        params
    }

    #[test]
    fn enroll_complete_rejects_shadow_chain_and_accepts_cloud_prefix() {
        let happy = ceremony_fixture();
        let mut params = happy.cloud.params();
        params["challengeId"] = happy.challenge["challengeId"].clone();
        params["confirm"] = json!(true);
        let approval = happy.approver.enroll_approve(&params).unwrap();
        let mut complete = happy.cloud.params();
        complete["challengeBlob"] = happy.challenge["challengeBlob"].clone();
        complete["approveBlob"] = approval["approveBlob"].clone();
        assert_eq!(
            happy.new.enroll_complete(&complete).unwrap()["enrolled"],
            true
        );
        assert_eq!(roster_add_count(&happy.cloud.chain()), 1);
        happy.cleanup();

        let fork = ceremony_fixture();
        let (intent, record_wire) = intended_row(&fork);
        let challenge_row = fork
            .approver
            .store
            .as_ref()
            .unwrap()
            .enrollment_challenge(intent.challenge_id)
            .unwrap()
            .unwrap();
        let keystore = fork.approver.enrollment().unwrap();
        let chain = fork.cloud.chain();
        let transfer_roster = engram_core::control::verify_chain(
            &chain
                .iter()
                .map(|wire| engram_core::control::record_from_bytes(wire).unwrap())
                .chain(std::iter::once(
                    engram_core::control::record_from_bytes(&record_wire).unwrap(),
                ))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let transfer = engram_core::enrollment::EnrollmentTransfer {
            account_id: keystore.account_id,
            keyset_id: keystore.keyset_id,
            bmks: keystore.bmks.clone(),
            genesis_wire: chain[0].clone(),
            control_records: vec![chain[0].clone(), record_wire],
            last_data_root: engram_core::roots::RootSet::default()
                .canonical_bytes()
                .unwrap(),
            last_control_root: transfer_roster.head,
            token_roots: Vec::new(),
            retired_terminal_roots: Vec::new(),
        };
        let request = fork
            .new
            .store
            .as_ref()
            .unwrap()
            .pending_enrollment()
            .unwrap()
            .unwrap();
        let approval = engram_core::enrollment::seal_approve_blob(
            &request.request_blob,
            &challenge_row.challenge_blob,
            challenge_row.responder_ephemeral_secret,
            &transfer,
        )
        .unwrap();
        let mut complete = fork.cloud.params();
        complete["challengeBlob"] = fork.challenge["challengeBlob"].clone();
        complete["approveBlob"] = json!(engram_core::jwt::b64url_encode(&approval));
        let error = fork.new.enroll_complete(&complete).unwrap_err();
        assert_eq!(error.0, "chain_fork");
        fork.cleanup();
    }

    #[test]
    fn enroll_approve_resumes_after_append_without_double_roster_add() {
        let fixture = ceremony_fixture();
        let (intent, record_wire) = intended_row(&fixture);
        fixture
            .approver
            .store
            .as_ref()
            .unwrap()
            .put_enrollment_intent(&intent)
            .unwrap();
        let mut cloud_chain = fixture.cloud.chain();
        cloud_chain.push(record_wire);
        fixture.cloud.set_chain(cloud_chain);

        let mut params = fixture.cloud.params();
        params["challengeId"] = fixture.challenge["challengeId"].clone();
        params["confirm"] = json!(true);
        let approval = fixture.approver.enroll_approve(&params).unwrap();
        assert!(approval["approveBlob"].as_str().is_some());
        assert_eq!(roster_add_count(&fixture.cloud.chain()), 1);

        let mut complete = fixture.cloud.params();
        complete["challengeBlob"] = fixture.challenge["challengeBlob"].clone();
        complete["approveBlob"] = approval["approveBlob"].clone();
        assert!(fixture.new.enroll_complete(&complete).is_ok());
        let retry = fixture.approver.enroll_approve(&params).unwrap();
        assert!(retry["approveBlob"].as_str().is_some());
        assert_eq!(roster_add_count(&fixture.cloud.chain()), 1);
        fixture.cleanup();
    }

    #[test]
    fn enroll_approve_does_not_resume_from_roster_membership_alone() {
        let fixture = ceremony_fixture();
        let (_intent, record_wire) = intended_row(&fixture);
        let mut cloud_chain = fixture.cloud.chain();
        cloud_chain.push(record_wire);
        fixture.cloud.set_chain(cloud_chain);
        let mut params = fixture.cloud.params();
        params["challengeId"] = fixture.challenge["challengeId"].clone();
        params["confirm"] = json!(true);
        let error = fixture.approver.enroll_approve(&params).unwrap_err();
        // Refused before any append: the key is rostered but no persisted
        // intent proves THIS ceremony authored it (amendment E).
        assert_eq!(error.0, "already_enrolled");
        assert_eq!(roster_add_count(&fixture.cloud.chain()), 1);
        fixture.cleanup();
    }

    #[test]
    fn enrollment_challenge_expiry_and_concurrent_cap_are_enforced() {
        let (path, state) = ceremony_test_state();
        let store = state.store.as_ref().unwrap();
        let now = (now_micros() / 1_000_000) as i64;
        let expired = engram_store::EnrollmentChallengeRow {
            challenge_id: [90; 32],
            account_id: [91; 16],
            request_digest: [92; 32],
            request_blob: vec![1],
            challenge_blob: vec![2],
            responder_ephemeral_secret: [93; 32],
            transcript_hash: [94; 32],
            responder_signing_public: [95; 32],
            created_at: now - 901,
            expires_at: now - 1,
        };
        store.put_enrollment_challenge(&expired).unwrap();
        assert!(store
            .enrollment_challenge(expired.challenge_id)
            .unwrap()
            .is_none());
        for index in 0..4u8 {
            store
                .put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
                    challenge_id: [index; 32],
                    account_id: [1; 16],
                    request_digest: [2; 32],
                    request_blob: vec![3],
                    challenge_blob: vec![4],
                    responder_ephemeral_secret: [5; 32],
                    transcript_hash: [6; 32],
                    responder_signing_public: [7; 32],
                    created_at: now,
                    expires_at: now + 900,
                })
                .unwrap();
        }
        let cap_error = store.put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
            challenge_id: [8; 32],
            account_id: [1; 16],
            request_digest: [2; 32],
            request_blob: vec![3],
            challenge_blob: vec![4],
            responder_ephemeral_secret: [5; 32],
            transcript_hash: [6; 32],
            responder_signing_public: [7; 32],
            created_at: now,
            expires_at: now + 900,
        });
        assert!(cap_error.is_err());
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn enrollment_ops_require_challenge_reference_and_explicit_confirmation() {
        let (path, state) = ceremony_test_state();
        let requested = state
            .enroll_request(&json!({ "accountId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }))
            .unwrap();
        assert!(requested.get("sas").is_none());
        let request_blob = requested["requestBlob"].as_str().unwrap().to_string();
        let no_confirm = state.enroll_approve(&json!({
            "requestBlob": request_blob,
        }));
        assert_eq!(no_confirm.unwrap_err().0, "confirmation_required");

        // The former request-only approval shape has no downgrade path.  A
        // caller must name a persisted challenge session instead.
        let legacy_shape = state.enroll_approve(&json!({
            "confirm": true,
            "requestBlob": requested["requestBlob"],
        }));
        assert_eq!(legacy_shape.unwrap_err().0, "not_enrolled");
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn enrollment_freeze_refusal_keeps_gateway_message_verbatim() {
        let detail = "account writes are frozen pending post-reseed head confirmation";
        let (code, message) = cloud_route_error(cloud::CloudError::Rejected(412, detail.into()));
        assert_eq!(code, "gateway_refused");
        assert!(message.ends_with(detail));
    }

    #[test]
    fn purge_wrong_phrase_names_the_required_confirmation() {
        let error = EngramState::default()
            .purge(&json!({ "confirmPhrase": "no" }))
            .unwrap_err();
        assert_eq!(error.0, "confirmation_required");
        assert!(error.1.contains("delete my cloud backups permanently"));
    }

    fn purge_params(cloud: &SimCloud) -> serde_json::Value {
        let mut params = cloud.params();
        params["confirmPhrase"] = json!("delete my cloud backups permanently");
        params
    }

    #[test]
    fn purge_response_lost_after_commit_finalizes_both_local_markers_and_status() {
        let fixture = ceremony_fixture();
        fixture
            .cloud
            .set_purge_behavior(SimPurgeBehavior::DropAfterCommit);

        let result = fixture
            .approver
            .purge(&purge_params(&fixture.cloud))
            .unwrap();
        assert_eq!(result["purged"], json!(true));
        assert_eq!(result["job"]["reconciled"], json!(true));
        assert!(fixture.approver.enrollment().unwrap().cloud_purged);
        let store = fixture.approver.store.as_ref().unwrap();
        assert!(store.cloud_purged().unwrap());
        assert!(store.pending_purge().unwrap().is_none());
        assert_eq!(
            fixture.approver.status(&fixture.cloud.params())["cloudPurged"],
            json!(true)
        );

        fixture.cleanup();
    }

    #[test]
    fn purge_response_lost_before_commit_keeps_markers_clear_and_retryable() {
        let fixture = ceremony_fixture();
        fixture
            .cloud
            .set_purge_behavior(SimPurgeBehavior::DropBeforeCommit);

        let error = fixture
            .approver
            .purge(&purge_params(&fixture.cloud))
            .unwrap_err();
        assert_eq!(error.0, "cloud_unreachable");
        assert!(!fixture.approver.enrollment().unwrap().cloud_purged);
        let store = fixture.approver.store.as_ref().unwrap();
        assert!(!store.cloud_purged().unwrap());
        assert!(store.pending_purge().unwrap().is_some());

        let retry = fixture
            .approver
            .purge(&purge_params(&fixture.cloud))
            .unwrap();
        assert_eq!(retry["purged"], json!(true));
        assert!(fixture.approver.enrollment().unwrap().cloud_purged);
        assert!(store.cloud_purged().unwrap());
        assert!(store.pending_purge().unwrap().is_none());

        fixture.cleanup();
    }

    #[test]
    fn absent_account_without_dispatched_purge_is_not_marked_purged() {
        let fixture = ceremony_fixture();
        fixture.cloud.remove_account();

        assert!(fixture
            .approver
            .purge(&purge_params(&fixture.cloud))
            .is_err());
        assert!(!fixture.approver.enrollment().unwrap().cloud_purged);
        let store = fixture.approver.store.as_ref().unwrap();
        assert!(!store.cloud_purged().unwrap());
        assert!(store.pending_purge().unwrap().is_none());

        fixture.cleanup();
    }

    #[test]
    fn clean_purge_still_marks_both_local_markers() {
        let fixture = ceremony_fixture();

        let result = fixture
            .approver
            .purge(&purge_params(&fixture.cloud))
            .unwrap();
        assert_eq!(result["purged"], json!(true));
        assert_eq!(result["complete"], json!(true));
        assert_eq!(result["job"]["ok"], json!("purged"));
        assert!(fixture.approver.enrollment().unwrap().cloud_purged);
        let store = fixture.approver.store.as_ref().unwrap();
        assert!(store.cloud_purged().unwrap());
        assert!(store.pending_purge().unwrap().is_none());

        fixture.cleanup();
    }

    #[test]
    fn lost_recovery_reset_response_retries_with_all_identity_material_and_wire_equal() {
        let fixture = recovery_ceremony_fixture();
        let source_keystore = fixture.source.enrollment().unwrap();
        let genesis_chain = decode_verified_chain(&fixture.cloud.chain()).unwrap();
        let expected = engram_core::account::recover_account(
            &genesis_chain,
            &source_keystore.wrapper_wire,
            &fixture.code,
            fixture.account_id,
            None,
            1,
        )
        .unwrap();
        let expected_private = expected.device_key.to_bytes();
        let expected_public = expected.device_key.verifying_key().to_bytes();
        let expected_pseudonym = expected.device_pseudonym;
        drop(source_keystore);

        fixture
            .cloud
            .drop_recovery_reset_response_and_reconciliation();
        let lost = fixture.recovery.recover(&fixture.params()).unwrap_err();
        assert_eq!(lost.0, "recovery_reset_reconcile_failed");
        assert_eq!(recovery_reset_count(&fixture.cloud.chain()), 1);
        assert!(fixture.recovery.enrollment().is_none());
        let store = fixture.recovery.store.as_ref().unwrap();
        let pending = store.pending_control_appends().unwrap();
        assert_eq!(pending.len(), 1);
        let first_wire = pending[0].1.clone();
        assert!(fixture.cloud.chain().contains(&first_wire));
        let first_record = engram_core::control::record_from_bytes(&first_wire).unwrap();
        let (first_public, first_pseudonym) = match first_record.body {
            engram_core::control::RecordBody::RecoveryReset {
                new_device_pubkey,
                device_pseudonym,
                ..
            } => (new_device_pubkey, device_pseudonym),
            _ => panic!("pending witness must be RECOVERY_RESET"),
        };
        assert_eq!(first_public, expected_public);
        assert_eq!(first_pseudonym, expected_pseudonym);

        let retry = fixture.recovery.recover(&fixture.params()).unwrap();
        let recovered = fixture.recovery.enrollment().unwrap();
        assert_eq!(recovered.device_seed, expected_private);
        assert_eq!(
            ed25519_dalek::SigningKey::from_bytes(&recovered.device_seed)
                .verifying_key()
                .to_bytes(),
            expected_public
        );
        assert_eq!(recovered.device_pseudonym, expected_pseudonym);
        assert_eq!(
            store.pending_control_appends().unwrap()[0].1,
            first_wire,
            "retry must retain the first attempt's exact signed bytes"
        );
        assert_eq!(retry["devicePseudonym"], json!(hex16(&expected_pseudonym)));
        assert!(!retry["complete"].as_bool().unwrap());
        drop(recovered);

        // Positional settlement is deliberately unable to clear the recovery
        // witness while explicit code confirmation remains pending.
        settle_pending_control_appends(store, u64::MAX).unwrap();
        assert_eq!(store.pending_control_appends().unwrap()[0].1, first_wire);
        let before_confirmation_retry = fixture.recovery.recover(&fixture.params()).unwrap();
        assert_eq!(
            before_confirmation_retry["devicePseudonym"],
            retry["devicePseudonym"]
        );

        // Portable arm: no keystore and no SQLite witness. The verified chain
        // and wrapper alone reproduce the same private/public identity.
        let (portable_path, portable) = ceremony_test_state();
        let portable_result = portable.recover(&fixture.params()).unwrap();
        let portable_keystore = portable.enrollment().unwrap();
        assert_eq!(portable_keystore.device_seed, expected_private);
        assert_eq!(
            ed25519_dalek::SigningKey::from_bytes(&portable_keystore.device_seed)
                .verifying_key()
                .to_bytes(),
            expected_public
        );
        assert_eq!(portable_keystore.device_pseudonym, expected_pseudonym);
        assert_eq!(
            portable
                .store
                .as_ref()
                .unwrap()
                .pending_control_appends()
                .unwrap()[0]
                .1,
            first_wire
        );
        assert_eq!(portable_result["devicePseudonym"], retry["devicePseudonym"]);

        drop(portable_keystore);
        drop(portable);
        let _ = std::fs::remove_dir_all(portable_path);
        fixture.cleanup();
    }

    #[test]
    fn absent_exact_recovery_reset_is_not_treated_as_landed() {
        let fixture = recovery_ceremony_fixture();
        fixture.cloud.reject_operation(
            engram_core::signed_req::Operation::ControlHeadCas as u8,
            503,
            r#"{"code":"reset_not_committed"}"#,
        );
        let error = fixture.recovery.recover(&fixture.params()).unwrap_err();
        assert_eq!(error.0, "recovery_reset_not_committed");
        assert_eq!(recovery_reset_count(&fixture.cloud.chain()), 0);
        assert!(fixture.recovery.enrollment().is_none());
        assert_eq!(
            fixture
                .recovery
                .store
                .as_ref()
                .unwrap()
                .pending_control_appends()
                .unwrap()
                .len(),
            1,
            "an absent exact record remains witnessed for an identical retry"
        );
        fixture.cleanup();
    }

    #[test]
    fn foreign_record_at_witnessed_recovery_sequence_is_refused() {
        let fixture = recovery_ceremony_fixture();
        let source_keystore = fixture.source.enrollment().unwrap();
        let genesis_chain = decode_verified_chain(&fixture.cloud.chain()).unwrap();
        let prepared = engram_core::account::recover_account(
            &genesis_chain,
            &source_keystore.wrapper_wire,
            &fixture.code,
            fixture.account_id,
            None,
            1,
        )
        .unwrap();
        let prepared_wire = engram_core::control::record_to_bytes(&prepared.reset_record);
        fixture
            .recovery
            .store
            .as_ref()
            .unwrap()
            .put_pending_control_append(prepared.reset_record.seq, &prepared_wire)
            .unwrap();
        let foreign = engram_core::control::sign_record(
            engram_core::control::record_hash(&genesis_chain[0]),
            1,
            &ed25519_dalek::SigningKey::from_bytes(&source_keystore.device_seed),
            engram_core::control::RecordBody::GcPlan {
                plan_digest: [0x91; 32],
                sweep_epoch: 7,
                ts: 2,
            },
        );
        fixture.cloud.set_chain(vec![
            source_keystore.genesis_wire.clone(),
            engram_core::control::record_to_bytes(&foreign),
        ]);
        drop(source_keystore);

        let error = fixture.recovery.recover(&fixture.params()).unwrap_err();
        assert_eq!(error.0, "recovery_rejected");
        assert!(error.1.contains("ResetConflict"));
        assert_eq!(recovery_reset_count(&fixture.cloud.chain()), 0);
        assert_eq!(
            fixture
                .recovery
                .store
                .as_ref()
                .unwrap()
                .pending_control_appends()
                .unwrap()[0]
                .1,
            prepared_wire
        );
        fixture.cleanup();
    }

    #[test]
    fn interrupted_recovery_rekey_reuses_exact_random_key_and_confirmation_clears_witnesses() {
        let fixture = recovery_ceremony_fixture();
        fixture.recovery.recover(&fixture.params()).unwrap();
        let bootstrap = fixture.recovery.enrollment().unwrap();
        let bootstrap_seed = bootstrap.device_seed;
        let pseudonym = bootstrap.device_pseudonym;
        drop(bootstrap);

        fixture
            .cloud
            .drop_recovery_rekey_response_and_reconciliation();
        let interrupted = fixture
            .recovery
            .recovery_confirm(&fixture.params())
            .unwrap_err();
        assert_eq!(interrupted.0, "recovery_rekey_reconcile_failed");
        assert_eq!(recovery_reset_count(&fixture.cloud.chain()), 1);
        assert_eq!(recovery_rekey_count(&fixture.cloud.chain()), 1);
        let stranded = fixture.recovery.enrollment().unwrap();
        let operational_seed = stranded
            .pending_device_seed
            .expect("fresh operational seed remains in keystore custody");
        assert_eq!(stranded.device_seed, bootstrap_seed);
        assert_ne!(operational_seed, bootstrap_seed);
        drop(stranded);
        let store = fixture.recovery.store.as_ref().unwrap();
        let rekey_wire = store
            .pending_control_appends()
            .unwrap()
            .into_iter()
            .find_map(|(_, wire)| {
                engram_core::control::record_from_bytes(&wire)
                    .is_some_and(|record| {
                        matches!(
                            record.body,
                            engram_core::control::RecordBody::RosterRekey { .. }
                        )
                    })
                    .then_some(wire)
            })
            .unwrap();
        assert!(fixture.cloud.chain().contains(&rekey_wire));

        let confirmed = fixture
            .recovery
            .recovery_confirm(&fixture.params())
            .unwrap();
        assert_eq!(confirmed["complete"], json!(true));
        let final_keystore = fixture.recovery.enrollment().unwrap();
        assert_eq!(final_keystore.device_seed, operational_seed);
        assert_eq!(final_keystore.device_pseudonym, pseudonym);
        assert!(final_keystore.pending_device_seed.is_none());
        let final_pubkey = ed25519_dalek::SigningKey::from_bytes(&operational_seed)
            .verifying_key()
            .to_bytes();
        let final_chain = decode_verified_chain(&fixture.cloud.chain()).unwrap();
        let final_roster = engram_core::control::verify_chain(&final_chain).unwrap();
        assert_eq!(final_roster.devices.get(&final_pubkey), Some(&pseudonym));
        assert!(!final_roster.devices.contains_key(
            &ed25519_dalek::SigningKey::from_bytes(&bootstrap_seed)
                .verifying_key()
                .to_bytes()
        ));
        assert_eq!(recovery_rekey_count(&fixture.cloud.chain()), 1);
        assert!(fixture.cloud.chain().contains(&rekey_wire));
        assert!(store.pending_control_appends().unwrap().is_empty());
        assert!(store.pending_recovery_confirm().unwrap().is_none());

        drop(final_keystore);
        fixture.cleanup();
    }

    #[test]
    fn lost_genesis_response_retries_with_identical_recovery_code() {
        let (path, state) = ceremony_test_state();
        let params = json!({ "localOnly": true });

        // Treat the first successful return as the response that was lost after
        // the keystore commit. A retry must reproduce that wrapper's exact code.
        let first = state.enroll(&params).unwrap();
        let first_code = first["recoveryCode"].as_str().unwrap().to_string();
        let pending = state
            .store
            .as_ref()
            .unwrap()
            .pending_recovery_confirm()
            .unwrap()
            .unwrap();
        assert_eq!(pending.key_epoch, 0);
        assert!(pending.derivation_seed.is_some());
        let retry = state.enroll(&params).unwrap();
        assert_eq!(retry["recoveryCode"], json!(first_code));
        assert_eq!(retry["engramBinding"], first["engramBinding"]);

        let ks = state.enrollment().unwrap();
        engram_core::wrapper::open_wrapper(
            &first_code,
            &ks.account_id,
            &ks.keyset_id,
            &ks.wrapper_wire,
        )
        .unwrap();
        let confirmed = state
            .recovery_confirm(&json!({ "recoveryCode": first_code }))
            .unwrap();
        assert_eq!(confirmed["complete"], json!(true));
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .pending_recovery_confirm()
            .unwrap()
            .is_none());
        assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
        assert_eq!(state.enroll(&params).unwrap_err().0, "already_enrolled");

        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn legacy_genesis_without_a_pending_seed_reports_confirmation_pending() {
        let (path, state) = ceremony_test_state();
        let params = json!({ "localOnly": true });
        let enrolled = state.enroll(&params).unwrap();
        let code = enrolled["recoveryCode"].as_str().unwrap().to_string();
        state
            .recovery_confirm(&json!({ "recoveryCode": code }))
            .unwrap();

        // Removing the newly added defaulted marker reproduces a pre-change
        // keystore. No pending row remains, so there is no seed from which the
        // module could honestly fabricate and redisplay the old code.
        let keystore_path = state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("keystore.json");
        let mut stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&keystore_path).unwrap()).unwrap();
        stored
            .as_object_mut()
            .unwrap()
            .remove("genesis_recovery_confirmed");
        std::fs::write(&keystore_path, serde_json::to_vec_pretty(&stored).unwrap()).unwrap();
        assert!(!state.enrollment().unwrap().genesis_recovery_confirmed);

        let retry = state.enroll(&params).unwrap_err();
        assert_eq!(retry.0, "recovery_confirmation_pending");
        assert!(retry.1.contains("cannot be displayed again"));
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .pending_recovery_confirm()
            .unwrap()
            .is_none());

        // A user who retained the original code can still confirm it against
        // the durable wrapper; no absent derivation seed is invented.
        let confirmed = state
            .recovery_confirm(&json!({ "recoveryCode": code }))
            .unwrap();
        assert_eq!(confirmed["complete"], json!(true));
        assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
        assert_eq!(state.enroll(&params).unwrap_err().0, "already_enrolled");

        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn lost_roster_revoke_response_with_failed_readback_resumes_rotation_from_pending_witness() {
        let _rotation_guard = ROTATION_TEST_LOCK.lock().unwrap();
        let fixture = approved_ceremony_fixture();
        let params = rotation_params(&fixture);
        let before = fixture.approver.enrollment().unwrap();
        let before_head = before.control_head;
        let before_seq = before.control_seq;
        drop(before);

        fixture.cloud.drop_revoke_response_and_reconciliation();
        let error = fixture.approver.revoke(&params).unwrap_err();
        assert_eq!(error.0, "revoke_reconcile_failed");
        assert!(error.1.contains("ROSTER_REVOKE send was uncertain"));
        assert!(error.1.contains("chain readback failed"));
        assert_eq!(roster_revoke_count(&fixture.cloud.chain()), 1);
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 0);
        let stranded = fixture.approver.enrollment().unwrap();
        assert_eq!(stranded.control_head, before_head);
        assert_eq!(stranded.control_seq, before_seq);
        drop(stranded);
        let store = fixture.approver.store.as_ref().unwrap();
        assert_eq!(store.pending_control_appends().unwrap().len(), 1);
        assert!(store.rotation_wal().unwrap().is_none());

        let resumed = fixture.approver.revoke(&params).unwrap();
        assert!(resumed["recoveryCode"].as_str().is_some());
        let cloud_chain = decode_verified_chain(&fixture.cloud.chain()).unwrap();
        let cloud_roster = engram_core::control::verify_chain(&cloud_chain).unwrap();
        let keystore = fixture.approver.enrollment().unwrap();
        assert_eq!(keystore.control_head, cloud_roster.head);
        assert_eq!(keystore.control_seq, cloud_roster.head_seq);
        assert!(keystore.bmk_for_epoch(cloud_roster.key_epoch).is_some());
        assert_eq!(roster_revoke_count(&fixture.cloud.chain()), 1);
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 1);
        assert!(store.pending_control_appends().unwrap().is_empty());
        assert!(store.rotation_wal().unwrap().is_none());
        fixture.cleanup();
    }

    #[test]
    fn revoke_transport_failure_without_server_commit_does_not_rotate() {
        let _rotation_guard = ROTATION_TEST_LOCK.lock().unwrap();
        let fixture = approved_ceremony_fixture();
        fixture.cloud.reject_operation(
            engram_core::signed_req::Operation::ControlHeadCas as u8,
            503,
            "revoke did not land",
        );

        let error = fixture
            .approver
            .revoke(&rotation_params(&fixture))
            .unwrap_err();
        assert_eq!(error.0, "revoke_not_committed");
        assert!(error
            .1
            .contains("verified chain readback confirms it did not land"));
        assert_eq!(roster_revoke_count(&fixture.cloud.chain()), 0);
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 0);
        let store = fixture.approver.store.as_ref().unwrap();
        assert!(store.rotation_wal().unwrap().is_none());
        fixture.cleanup();
    }

    #[test]
    fn absent_device_without_pending_revoke_remains_device_not_found() {
        let _rotation_guard = ROTATION_TEST_LOCK.lock().unwrap();
        let fixture = approved_ceremony_fixture();
        let params = rotation_params(&fixture);
        let keystore = fixture.approver.enrollment().unwrap();
        let mut chain = decode_verified_chain(&fixture.cloud.chain()).unwrap();
        let roster = engram_core::control::verify_chain(&chain).unwrap();
        let pseudonym = fixture.new.enrollment().unwrap().device_pseudonym;
        let revoked_pubkey = roster
            .devices
            .iter()
            .find(|(_, bound)| **bound == pseudonym)
            .map(|(pubkey, _)| *pubkey)
            .unwrap();
        chain.push(engram_core::control::sign_record(
            roster.head,
            roster.head_seq + 1,
            &ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed),
            engram_core::control::RecordBody::RosterRevoke {
                revoked_pubkey,
                reason_class: 1,
                ts: now_micros(),
            },
        ));
        fixture.cloud.set_chain(
            chain
                .iter()
                .map(engram_core::control::record_to_bytes)
                .collect(),
        );
        assert!(fixture
            .approver
            .store
            .as_ref()
            .unwrap()
            .pending_control_appends()
            .unwrap()
            .is_empty());

        let error = fixture.approver.revoke(&params).unwrap_err();
        assert_eq!(error.0, "device_not_found");
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 0);
        assert!(fixture
            .approver
            .store
            .as_ref()
            .unwrap()
            .rotation_wal()
            .unwrap()
            .is_none());
        fixture.cleanup();
    }

    #[test]
    fn uninterrupted_rotation_returns_one_code_and_clears_its_wal() {
        let _rotation_guard = ROTATION_TEST_LOCK.lock().unwrap();
        let fixture = approved_ceremony_fixture();
        let params = rotation_params(&fixture);
        let result = fixture.approver.revoke(&params).unwrap();
        let code = result["recoveryCode"].as_str().unwrap().to_string();
        let keystore = fixture.approver.enrollment().unwrap();
        let (epoch, bmk) = keystore.write_key().unwrap();
        assert_eq!(epoch, 1);
        let (_, payload) = engram_core::wrapper::open_wrapper(
            &code,
            &keystore.account_id,
            &keystore.keyset_id,
            &keystore.wrapper_wire,
        )
        .unwrap();
        assert!(engram_core::account::parse_wrapper_payload(&payload)
            .unwrap()
            .bmks
            .contains(&(epoch, bmk)));
        let store = fixture.approver.store.as_ref().unwrap();
        assert!(store.rotation_wal().unwrap().is_none());
        let pending = store.pending_recovery_confirm().unwrap().unwrap();
        assert!(pending.derivation_seed.is_some());
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 1);

        let retry = fixture.approver.revoke(&params).unwrap();
        assert_eq!(retry["recoveryCode"], json!(code));
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 1);
        fixture.cleanup();
    }

    #[test]
    fn rotation_resume_after_append_reproduces_identical_bmk_and_code() {
        let _rotation_guard = ROTATION_TEST_LOCK.lock().unwrap();
        let fixture = approved_ceremony_fixture();
        let params = rotation_params(&fixture);
        let account_id = fixture.approver.enrollment().unwrap().account_id;
        inject_rotation_crash_after_append(account_id);
        let error = fixture.approver.revoke(&params).unwrap_err();
        assert_eq!(error.0, "injected_rotation_crash");

        let store = fixture.approver.store.as_ref().unwrap();
        let wal = store.rotation_wal().unwrap().unwrap();
        assert_eq!(wal.state, engram_store::RotationWalState::RecordCommitted);
        let before_resume = fixture.approver.enrollment().unwrap();
        assert!(before_resume.bmk_for_epoch(wal.new_epoch).is_none());
        let chain = decode_verified_chain(&fixture.cloud.chain()).unwrap();
        let expected = rotation_material_from_wal(&before_resume, &chain, &wal).unwrap();
        let expected_bmk = expected.bmk;
        let expected_code = expected.code.clone();
        assert!(!wal
            .control_record
            .windows(expected_bmk.len())
            .any(|window| window == expected_bmk));
        assert!(!wal
            .control_record
            .windows(expected_code.len())
            .any(|window| window == expected_code.as_bytes()));

        let resumed = fixture.approver.revoke(&params).unwrap();
        assert_eq!(resumed["recoveryCode"], json!(expected_code));
        let after_resume = fixture.approver.enrollment().unwrap();
        assert_eq!(
            after_resume.bmk_for_epoch(wal.new_epoch),
            Some(expected_bmk)
        );
        let pending = store.pending_recovery_confirm().unwrap().unwrap();
        assert_eq!(pending.derivation_seed, Some(wal.derivation_seed));
        assert_eq!(pending.key_epoch, wal.new_epoch);
        assert!(store.rotation_wal().unwrap().is_none());
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 1);
        fixture.cleanup();
    }

    #[test]
    fn lost_key_rotate_response_reconciles_and_persists_the_advanced_head() {
        let _rotation_guard = ROTATION_TEST_LOCK.lock().unwrap();
        let fixture = approved_ceremony_fixture();
        fixture.cloud.drop_next_key_rotate_response();
        let result = fixture.approver.revoke(&rotation_params(&fixture)).unwrap();
        assert!(result["recoveryCode"].as_str().is_some());
        let cloud_chain = decode_verified_chain(&fixture.cloud.chain()).unwrap();
        let cloud_roster = engram_core::control::verify_chain(&cloud_chain).unwrap();
        let keystore = fixture.approver.enrollment().unwrap();
        assert_eq!(keystore.control_head, cloud_roster.head);
        assert_eq!(keystore.control_seq, cloud_roster.head_seq);
        assert!(keystore.bmk_for_epoch(cloud_roster.key_epoch).is_some());
        assert!(fixture
            .approver
            .store
            .as_ref()
            .unwrap()
            .rotation_wal()
            .unwrap()
            .is_none());
        assert_eq!(key_rotate_count(&fixture.cloud.chain()), 1);
        fixture.cleanup();
    }

    #[test]
    fn recovery_confirm_is_resumable_until_typed_reentry_matches() {
        let (path, state) = ceremony_test_state();
        let code = engram_core::wrapper::generate_code(&[0xA5; 16]);
        let normalized = engram_core::wrapper::normalize_code(&code).unwrap();
        let store = state.store.as_ref().unwrap();
        store
            .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                account_id: [0xAA; 16],
                code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
                key_epoch: 4,
                derivation_seed: None,
            })
            .unwrap();
        let wrong = state.recovery_confirm(&json!({ "code": "00000000" }));
        assert_eq!(wrong.unwrap_err().0, "recovery_code_invalid");
        assert!(store.pending_recovery_confirm().unwrap().is_some());
        let right = state.recovery_confirm(&json!({ "code": code }));
        assert_eq!(right.unwrap()["complete"], json!(true));
        assert!(store.pending_recovery_confirm().unwrap().is_none());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn declined_rotation_status_uses_persistent_exact_blocker_and_clears_after_rotate() {
        let device = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let genesis = engram_core::control::sign_record(
            [0; 32],
            0,
            &device,
            engram_core::control::RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [0x01; 16],
                recovery_authority_pubkey: device.verifying_key().to_bytes(),
                bmk_commitment: [0xCC; 32],
                wrapper_locator: [0xDD; 32],
                ts: 1,
            },
        );
        let revoke = engram_core::control::sign_record(
            engram_core::control::record_hash(&genesis),
            1,
            &device,
            engram_core::control::RecordBody::RosterRevoke {
                revoked_pubkey: [0x22; 32],
                reason_class: 1,
                ts: 2,
            },
        );
        let blocker = degraded_rotation_blocker(&[genesis.clone(), revoke.clone()]).unwrap();
        assert_eq!(
            blocker["message"],
            json!("revoked device may retain pre-rotation keys; rotate to restore full protection")
        );
        let rotate = engram_core::control::sign_record(
            engram_core::control::record_hash(&revoke),
            2,
            &device,
            engram_core::control::RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [0xEE; 32],
                new_wrapper_ct_hash: [0xEF; 32],
                new_recovery_authority_pubkey: device.verifying_key().to_bytes(),
                bmk_commitment: [0xF0; 32],
                ts: 3,
            },
        );
        assert!(degraded_rotation_blocker(&[genesis, revoke, rotate]).is_none());
    }

    #[test]
    fn fold_staging_archives_prior_interval_and_resets_writer_trigger() {
        use engram_core::cloud::session_gateway::TokenCasRequest;
        use engram_core::cloud::token::{
            AncestryHeader, FoldMarker, TokenBody, TokenHints, TOKEN_FMT,
        };
        use engram_core::envelope::{Encoding, ObjectContext, ObjectType};
        use session::writer::{
            TailUpload, TailUploader, TokenCasPublisher, UploadError, WalSource,
        };

        struct Wal;
        impl WalSource for Wal {
            type Error = String;

            fn fsync_watermark(&mut self) -> Result<u64, Self::Error> {
                Ok(1)
            }

            fn read_sealed(
                &self,
                from_seq: u64,
                through_seq: u64,
            ) -> Result<session::writer::SealedIncrement, Self::Error> {
                Ok(session::writer::SealedIncrement {
                    first_seq: from_seq,
                    last_seq: through_seq,
                    bytes: vec![7; session::writer::FOLD_TAIL_BYTES as usize],
                })
            }
        }

        #[derive(Default)]
        struct RecordingUploader {
            uploads: Vec<TailUpload>,
        }
        impl TailUploader for RecordingUploader {
            fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
                self.uploads.push(upload);
                Ok(())
            }
        }

        #[derive(Default)]
        struct RecordingPublisher {
            requests: Vec<TokenCasRequest>,
        }
        impl TokenCasPublisher for RecordingPublisher {
            fn cas(&mut self, request: TokenCasRequest, _: u64) -> Result<u64, UploadError> {
                self.requests.push(request);
                Ok(1)
            }
        }

        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let body = TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: [2; 16],
            term: 1,
            account_generation: 1,
            holder: [3; 16],
            token_seq: 1,
            predecessor_token_hash: [0; 32],
            control_head: [4; 32],
            lineage_id: [2; 16],
            last_seq: 1,
            fence_epoch: 1,
            folded_commit: None,
            tails: Vec::new(),
            hints: TokenHints {
                segment_id: [5; 16],
                end_offset: 1,
                end_hash: [6; 32],
            },
        };
        let previous_headers: Vec<Vec<u8>> = [0u64, 1]
            .into_iter()
            .map(|token_seq| {
                AncestryHeader::sign(
                    TokenBody {
                        token_seq,
                        ..body.clone()
                    }
                    .header_body()
                    .unwrap(),
                    [token_seq as u8; 32],
                    None,
                    &key,
                )
                .unwrap()
                .canonical_bytes()
                .unwrap()
            })
            .collect();
        let archive = engram_core::cloud::token::encode_header_archive(&previous_headers);
        let (upload, first_ref) =
            prepare_header_archive_upload([1; 16], [2; 16], 1, [3; 32], [2; 16], 2, &archive)
                .unwrap();
        let opened = engram_core::envelope::open(
            &[3; 32],
            &ObjectContext {
                account_id: [1; 16],
                keyset_id: [2; 16],
                object_id: upload.object_id,
                object_type: ObjectType::TokenHeaderArchive,
                key_epoch: 1,
                encoding: Encoding::Raw,
            },
            &upload.bytes,
        )
        .unwrap();
        assert_eq!(
            engram_core::cloud::token::decode_header_archive(&opened).unwrap(),
            previous_headers
        );

        let (_, second_ref) = prepare_header_archive_upload(
            [1; 16],
            [2; 16],
            1,
            [3; 32],
            [2; 16],
            3,
            &engram_core::cloud::token::encode_header_archive(&[previous_headers[0].clone()]),
        )
        .unwrap();
        let mut cumulative_index = vec![first_ref.clone(), second_ref];
        cumulative_index.sort_by_key(|reference| reference.object_id);
        let marker = FoldMarker::new(first_ref.clone(), cumulative_index.clone()).unwrap();
        assert_eq!(marker.cumulative_index.len(), 2);

        let now = std::time::Instant::now();
        let mut writer =
            session::writer::WriterLoop::new([2; 16], Wal, RecordingUploader::default(), now);
        writer.barrier().unwrap();
        assert_eq!(writer.upload_after_barrier(now).unwrap(), 1);
        assert!(writer.fold_due(now));
        let token = session::writer::build_checkpoint_token(
            &session::writer::TokenBuildContext {
                account_id: [1; 16],
                session_ref: [2; 16],
                keyset_id: [2; 16],
                key_epoch: 1,
                bmk: [3; 32],
                holder: [3; 16],
                predecessor_header_hash: [0; 32],
            },
            body,
            &key,
            Some(&marker),
        )
        .unwrap();
        let protected_union =
            TokenCasRequest::protected_union_for(&token.body, Some(&marker)).unwrap();
        let request =
            session::writer::token_cas_request(1, [0; 32], token, Some(marker), protected_union);
        let mut publisher = RecordingPublisher::default();
        writer.cas_token(&mut publisher, request, 0, now).unwrap();
        assert_eq!(publisher.requests.len(), 1);
        assert!(publisher.requests[0].fold_marker.is_some());
        writer.mark_fold_published(now);
        assert!(!writer.fold_due(now));
    }

    #[test]
    fn manifest_shape() {
        let m = manifest("engram");
        assert_eq!(m.trust_tier, TrustTier::FirstParty);
        let ProviderRole::ManagementSurface {
            operations,
            identity_scope,
            ..
        } = &m.provides[0]
        else {
            panic!("expected ManagementSurface");
        };
        let names: Vec<_> = operations.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                BACKUP_STATUS_OP,
                BACKUP_RUN_OP,
                BACKUP_PUBLISH_OP,
                RESTORE_RUN_OP,
                RESTORE_UNIT_OP,
                GC_UNQUARANTINE_OP,
                GC_RUN_OP,
                RETENTION_SET_OP,
                RETIRE_OP,
                RESCUE_OP,
                ENROLL_OP,
                RECOVER_OP,
                ENROLL_REQUEST_OP,
                ENROLL_CHALLENGE_OP,
                ENROLL_APPROVE_OP,
                ENROLL_COMPLETE_OP,
                REVOKE_OP,
                RECOVERY_CONFIRM_OP,
                PURGE_OP,
                VERIFY_OP,
                SESSION_ADMIT_OP,
                SESSION_STOP_EVAL_OP,
                SESSION_SEED_FENCE_OP,
                SESSION_STATUS_OP,
                SESSION_REGISTER_OP,
                SESSION_HANDOFF_OP,
                SESSION_FORCE_TAKE_OP,
                SESSION_PARK_REPAIR_OP,
                SESSION_FORK_PUBLISH_OP,
                SESSION_RETIRE_OP,
                ROOTS_OP,
            ]
        );
        assert!(matches!(operations[0].kind, ManagementOperationKind::Query));
        assert!(matches!(
            operations[1].kind,
            ManagementOperationKind::Mutate
        ));
        assert_eq!(identity_scope, &vec![IdentityScope::Project]);
        assert!(m.bindings.storage.owns_schema);
    }

    fn projected(
        rank: u64,
        state: &str,
        quarantined_at_ms: Option<u64>,
        q_plan_digest: Option<&str>,
    ) -> cloud::RegistryProjectionEntry {
        cloud::RegistryProjectionEntry {
            device: "11".repeat(16),
            rank,
            manifest_id: format!("{rank:032x}"),
            parent_manifest: "00".repeat(16),
            state: state.into(),
            closure_bytes: 1,
            registered_at_ms: rank,
            quarantined_at_ms,
            q_plan_digest: q_plan_digest.map(str::to_owned),
            delete_completion: None,
            registry_generation: 7,
        }
    }

    #[test]
    fn registry_retirement_selection_is_oldest_first_and_projection_driven() {
        let mut entries = vec![
            projected(4, "active_retained", None, None),
            projected(2, "retirement_eligible", None, None),
            projected(1, "retirement_eligible", None, None),
        ];
        let candidates = select_retire_candidates(&mut entries, 1, wall_now_ms()).unwrap();
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| candidate.rank)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(candidates[0].registry_generation, 7);
    }

    #[test]
    fn registry_d_selection_waits_for_grace_and_keeps_one_q_digest_per_batch() {
        let q_one = "aa".repeat(32);
        let q_two = "bb".repeat(32);
        let now = engram_core::cloud::gateway::GC_GRACE_MS + 1_000;
        let mut entries = vec![
            projected(3, "quarantined", Some(100), Some(&q_two)),
            projected(0, "quarantined", Some(100), Some(&q_one)),
            projected(2, "quarantined", Some(100), Some(&q_one)),
            projected(
                1,
                "quarantined",
                Some(now.saturating_sub(engram_core::cloud::gateway::GC_GRACE_MS - 1)),
                Some(&q_one),
            ),
        ];
        let candidates = select_retire_candidates(&mut entries, 2, now).unwrap();
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| candidate.rank)
                .collect::<Vec<_>>(),
            vec![0, 2]
        );
        assert!(candidates
            .iter()
            .all(|candidate| candidate.q_plan_digest == [0xaa; 32]));
    }
}
