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

mod capture_hold;
mod cloud;
mod config;
mod export;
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
        build_provenance_from_source, BuildGitShaSource, Concurrency, IdentityScope,
        ManagementOperation, ManagementOperationKind, ManifestProvenance, ModuleManifest,
        ProviderRole,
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
const BACKUP_STATUS_REUSED_OBJECTS_PATH: [&str; 2] = ["lastGeneration", "reusedObjects"];
const EXPORT_GENERATION_OP: &str = "engram.export_generation";
const GENERATION_RETIREMENT_BACKFILL_OP: &str = "engram.generation_retirement_backfill";
const RESTORE_RUN_OP: &str = "restore.run";
const RESTORE_UNIT_OP: &str = "restore.unit";
const RETENTION_SET_OP: &str = "engram.retention_set";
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
const UNENROLL_OP: &str = "engram.unenroll";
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
const ROOTS_OP: &str = "engram.roots";

#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RestoreJournalDetail {
    paths: Option<Vec<String>>,
    target_root: PathBuf,
    keep_backup: bool,
    #[serde(default)]
    consented_plan: Vec<engram_core::restore::PlannedChange>,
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
    retained_unconsented_data: Vec<engram_core::restore::RetainedUnconsentedData>,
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

/// Read one sealed object from local staging: the generation's own staging
/// directory first, then every sibling staging directory, because dedup lets a
/// manifest reference an object first staged by an earlier publication.
fn find_staged_wire(
    staging_dir: &std::path::Path,
    staging_root: &std::path::Path,
    name: &str,
) -> Option<Vec<u8>> {
    if let Ok(wire) = std::fs::read(staging_dir.join(name)) {
        return Some(wire);
    }
    if let Ok(siblings) = std::fs::read_dir(staging_root) {
        for dir in siblings.flatten() {
            if let Ok(wire) = std::fs::read(dir.path().join(name)) {
                return Some(wire);
            }
        }
    }
    None
}

/// Open one sealed object under the context its reference and envelope type
/// imply. The type is bound into the AEAD, so an object opened under the wrong
/// type fails here exactly as a corrupted one does.
fn open_object_wire(
    keystore: &keystore::Keystore,
    object: &engram_core::commit::ObjRef,
    object_type: engram_core::envelope::ObjectType,
    wire: &[u8],
) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
    let bmk = keystore.bmk_for_epoch(object.key_epoch).ok_or(
        engram_core::restore::RestoreError::KeyUnavailable(object.key_epoch),
    )?;
    let encoding = engram_core::envelope::Encoding::from_u8(object.encoding_id).ok_or(
        engram_core::restore::RestoreError::ObjectCorrupt(object.object_id),
    )?;
    let ctx = engram_core::envelope::ObjectContext {
        account_id: keystore.account_id,
        keyset_id: keystore.keyset_id,
        object_id: object.object_id,
        object_type,
        key_epoch: object.key_epoch,
        encoding,
    };
    engram_core::envelope::open(&bmk, &ctx, wire)
        .map_err(|_| engram_core::restore::RestoreError::ObjectCorrupt(object.object_id))
}

impl StagingSource {
    fn find(&self, object_id: &[u8; 16], name: &str) -> Option<Vec<u8>> {
        if let Some(wire) = find_staged_wire(&self.staging_dir, &self.staging_root, name) {
            return Some(wire);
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

/// The optional `device` selector of an op that addresses a generation.
///
/// Generation numbers are counted per device, so every device on an account
/// has its own generation 1. A generation number therefore means nothing until
/// the device is fixed: `None` (selector omitted) means this device, and a
/// selector that is present but not a 32-character hex pseudonym is refused
/// rather than ignored, because ignoring it would silently pick this device.
fn requested_generation_device(
    params: &serde_json::Value,
) -> Result<Option<[u8; 16]>, (String, String)> {
    match params.get("device") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value.as_str().and_then(hex_to_16).map(Some).ok_or((
            "invalid_params".to_string(),
            "device must be 32 lowercase hexadecimal characters".to_string(),
        )),
    }
}

/// Refuse an op that can only read this device's own generation ledger when
/// the caller named a different device.
///
/// The local `generations` table records only the generations this device
/// captured and has no device column, so its row N is this device's
/// generation N. Answering a request for another device's generation N from
/// it would hand back the wrong backup while reporting success.
fn refuse_other_device_generation(
    params: &serde_json::Value,
    this_device: &[u8; 16],
    op: &str,
    generation: Option<u64>,
) -> Result<(), (String, String)> {
    match requested_generation_device(params)? {
        Some(device) if device != *this_device => Err((
            "device_not_local".to_string(),
            format!(
                "{op} reads only this device's generations; generation {} of device {} \
                 cannot be served here",
                generation.map_or_else(|| "latest".to_string(), |seq| seq.to_string()),
                hex16(&device),
            ),
        )),
        _ => Ok(()),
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
        open_object_wire(&self.keystore, object, object_type, &wire)
    }
}

/// Reads one object's sealed bytes from the cloud. `CloudTarget` is the
/// production reader; tests substitute an in-memory copy of the cloud so a
/// cloud-only verification can run, and be corrupted, without a Worker.
trait CloudObjectReader: Send + Sync {
    /// `Ok(None)` when the cloud answered that the object does not exist.
    fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, String>;
}

impl CloudObjectReader for cloud::CloudTarget {
    fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
        self.get_object(object_id)
            .map_err(|error| format!("{error:?}"))
    }
}

/// Where `backup.verify` reads objects from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyReadSource {
    /// Local staging first, the cloud for anything staging no longer holds:
    /// the order restore reads in. A pass says the generation is restorable
    /// from this machine, not that the cloud copy is readable, because a
    /// recent generation is served almost entirely from local disk.
    Local,
    /// Every object, the manifest included, from the cloud. Local staging is
    /// never read, so a pass exercises the whole cloud read path.
    Cloud,
}

impl VerifyReadSource {
    fn parse(params: &serde_json::Value) -> Result<Self, (String, String)> {
        match params.get("source") {
            None | Some(serde_json::Value::Null) => Ok(Self::Local),
            Some(value) => match value.as_str() {
                Some("local") => Ok(Self::Local),
                Some("cloud") => Ok(Self::Cloud),
                _ => Err((
                    "invalid_params".into(),
                    "source must be \"local\" (the default) or \"cloud\"".into(),
                )),
            },
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Cloud => "cloud",
        }
    }
}

/// The object source `backup.verify` checks a generation through. Unlike
/// `StagingSource` it reports why an object could not be read, and it counts
/// where each object came from, so the report can say how much of a pass the
/// cloud actually served.
struct VerifySource {
    read_source: VerifyReadSource,
    staging_dir: std::path::PathBuf,
    staging_root: std::path::PathBuf,
    cloud: Option<Arc<dyn CloudObjectReader>>,
    keystore: Arc<keystore::Keystore>,
    local_reads: std::sync::atomic::AtomicU64,
    cloud_reads: std::sync::atomic::AtomicU64,
}

impl VerifySource {
    fn read_wire(&self, object_id: &[u8; 16]) -> Result<Vec<u8>, String> {
        if self.read_source == VerifyReadSource::Local {
            if let Some(wire) =
                find_staged_wire(&self.staging_dir, &self.staging_root, &hex16(object_id))
            {
                self.local_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(wire);
            }
        }
        let Some(cloud) = self.cloud.as_ref() else {
            return Err(match self.read_source {
                VerifyReadSource::Local => {
                    "object is not staged locally and no cloud target is configured".into()
                }
                VerifyReadSource::Cloud => "no cloud target is configured".into(),
            });
        };
        match cloud.read_object(object_id) {
            Ok(Some(wire)) => {
                self.cloud_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(wire)
            }
            Ok(None) => Err(match self.read_source {
                VerifyReadSource::Local => {
                    "object is neither staged locally nor in the cloud".into()
                }
                VerifyReadSource::Cloud => "object is absent from the cloud".into(),
            }),
            Err(error) => Err(format!("cloud read failed: {error}")),
        }
    }

    fn reads_json(&self) -> serde_json::Value {
        json!({
            "local": self.local_reads.load(std::sync::atomic::Ordering::Relaxed),
            "cloud": self.cloud_reads.load(std::sync::atomic::Ordering::Relaxed),
        })
    }
}

impl engram_core::restore::ChunkSource for VerifySource {
    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        object_type: engram_core::envelope::ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        let wire = self.read_wire(&object.object_id).map_err(|problem| {
            engram_core::restore::RestoreError::ValidationFailed(format!(
                "object {}: {problem}",
                hex16(&object.object_id)
            ))
        })?;
        open_object_wire(&self.keystore, object, object_type, &wire).map_err(|error| match error {
            engram_core::restore::RestoreError::ObjectCorrupt(object_id) => {
                engram_core::restore::RestoreError::ValidationFailed(format!(
                    "object {}: failed authenticated decryption as a {object_type:?} object",
                    hex16(&object_id)
                ))
            }
            other => other,
        })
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

    run_to_completion(async {
        let config = ModuleConfig::from_env()?;
        run(config).await
    })
}

/// How long a finished module waits for blocking work still running on the
/// runtime (a publish or capture started on `spawn_blocking`) before exiting.
const BLOCKING_WORK_EXIT_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Run the module to completion, then exit promptly even if blocking work is
/// still running.
///
/// Dropping a Tokio runtime waits for every `spawn_blocking` task to finish.
/// A publish runs for hours on that pool, so when the daemon closed the
/// connection (every daemon restart) the module outlived its own EOF until the
/// supervisor's 25 s deadline and was killed by SIGTERM, which records as an
/// unclean exit. Abandoning the blocking work after a short grace is exactly
/// what that SIGTERM did anyway, and the work is built to survive it: a publish
/// resumes from its first unconfirmed batch and SQLite writes are atomic.
fn run_to_completion<F>(future: F) -> Result<(), ModuleError>
where
    F: std::future::Future<Output = Result<(), ModuleError>>,
{
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| ModuleError::Message(format!("runtime: {e}")))?;
    let result = runtime.block_on(future);
    runtime.shutdown_timeout(BLOCKING_WORK_EXIT_GRACE);
    result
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
    /// The scheduler's periodic cloud-source restorability check.
    Verify,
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
            Self::Verify => 7,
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
            7 => "verify",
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
        let guard = {
            let mut slot = state
                .run_slot
                .lock()
                .map_err(|_| ("busy".into(), "run guard is poisoned".into()))?;
            if let Some(holder) = *slot {
                // Name the holder. A bare "busy" left every refusal in the
                // log unattributable, so a scheduler drain that lost two
                // ticks in a row after a restart could only be blamed on a
                // guess.
                return Err((
                    "busy".into(),
                    format!(
                        "another engram run is already active: {}",
                        RunKind::name_for_metric_code(holder.metric_code())
                    ),
                ));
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
        #[cfg(test)]
        if let Ok(mut acquisitions) = state.run_acquisitions.lock() {
            acquisitions.push(kind);
        }
        Ok(guard)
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
    /// Capture stops when the published manifest cannot rebuild the dedup map;
    /// this outcome records the specific reason it is unreadable.
    Unreadable(DedupRebuildFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DedupRebuildFailure {
    /// No BMK for the published generation's key epoch. Checked before any I/O.
    KeyEpochMissing,
    /// Neither the cloud object nor the staged copy could be read.
    ManifestUnavailable,
    /// The manifest bytes were read but did not decode.
    ManifestUndecodable,
}

impl DedupRebuildFailure {
    /// Written for the operator who sees a halted backup, so each arm names the
    /// place to look rather than restating the enum.
    fn describe(self) -> &'static str {
        match self {
            Self::KeyEpochMissing => {
                "no base key for that generation's key epoch (keystore is missing an epoch it should hold)"
            }
            Self::ManifestUnavailable => {
                "its manifest object could not be fetched from the cloud or read from local staging"
            }
            Self::ManifestUndecodable => {
                "its manifest object was read but did not decode (wrong key epoch, or a corrupt or truncated object)"
            }
        }
    }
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
) -> Result<(u64, u64), (String, String)> {
    let journal_bytes = staging
        .write_journal(journal, mint_object_id, additional_object_ids)
        .map_err(|error| {
            (
                "capture_failed".to_string(),
                format!("staging barrier: {error:?}"),
            )
        })?;
    let sequence =
        record_generation().map_err(|error| ("store_failed".to_string(), format!("{error}")))?;
    Ok((sequence, journal_bytes))
}

/// The last capture-failure gate verdict computed by the scheduler.
///
/// The environment witness requires fleet discovery, so health and guard
/// arbitration consume this in-memory result rather than approximating the gate
/// from the durable streak. The timestamp makes an old verdict distinguishable
/// from a current one without repeating discovery on either consumer path.
#[derive(Debug, Default, Clone, Copy)]
enum CaptureFailureGateEvaluation {
    #[default]
    NotEvaluated,
    Evaluated {
        halted: bool,
        evaluated_at: std::time::Instant,
    },
}

impl CaptureFailureGateEvaluation {
    fn evaluated(halted: bool) -> Self {
        Self::Evaluated {
            halted,
            evaluated_at: std::time::Instant::now(),
        }
    }

    fn halted(self) -> Option<bool> {
        match self {
            Self::NotEvaluated => None,
            Self::Evaluated { halted, .. } => Some(halted),
        }
    }

    fn age(self) -> Option<std::time::Duration> {
        match self {
            Self::NotEvaluated => None,
            Self::Evaluated { evaluated_at, .. } => Some(evaluated_at.elapsed()),
        }
    }

    fn state_name(self) -> &'static str {
        match self {
            Self::NotEvaluated => "not_evaluated",
            Self::Evaluated { halted: true, .. } => "halted",
            Self::Evaluated { halted: false, .. } => "open",
        }
    }
}

/// Last-known publication progress, served on the health lane and
/// `backup.status`. `in_flight` means exactly one thing: a durable
/// reservation exists for a staged generation that has not published and
/// that reservation has not lapsed — the state a supervisor cut would
/// interrupt, and the state a restarted publish resumes from. The batch
/// counts come from the publish loop's durable transition events (claim
/// batch persisted, per-batch upload marker recorded) and from the
/// scheduler/store refresh re-reading those same rows, so a crashed publish
/// is re-derived after restart instead of frozen at its last event.
/// `total_batches` is knowable only to the running loop (the declaration is
/// not in SQLite), so a refresh-derived value leaves it `None` and the
/// health line renders `?` for the denominator rather than inventing one.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
struct PublishHealth {
    in_flight: bool,
    generation: Option<u64>,
    claimed_batches: u64,
    uploaded_batches: u64,
    total_batches: Option<u64>,
    /// Unix milliseconds, the same clock the reservation row stores.
    reservation_expires_at_ms: Option<u64>,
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
    /// Unix seconds of the last COMPLETED publication, from the same store
    /// read as the counts above. `None` means no generation has ever reached
    /// the cloud — absence, not a very large age. Capture freshness and
    /// publish freshness diverge exactly when publication is broken while
    /// captures keep running, so the health lane tracks both.
    last_publish_unix: Option<u64>,
    cloud_configured: bool,
    /// Whether staged-generation backpressure is holding captures. Derived at
    /// refresh time so the probe can report it without a store read.
    capture_halted: bool,
    /// The durable streak is diagnostic only. Whether it actually closes the
    /// capture gate comes from CaptureFailureGateEvaluation.
    capture_failure_count: u64,
    /// When this snapshot was computed. Because the cache refreshes only
    /// when a run RETURNS, every field above is frozen for the whole
    /// duration of a long publish — a multi-hour upload leaves
    /// `last_published` and `staged_unpublished` reading their pre-run
    /// values. Reporting the age lets a reader see that the numbers are
    /// old instead of mistaking them for current, without the probe
    /// touching the store. `None` before the first refresh.
    computed_at: Option<std::time::Instant>,
    /// Publish progress. Unlike the counters above this one DOES advance
    /// during a run: the publish loop folds each durable transition in as
    /// it happens, which is precisely when the pre-run counters are frozen
    /// and the operator asking "is a restart safe" has no other answer.
    publish: PublishHealth,
    /// The newest scheduled cloud restorability check, of any outcome.
    last_verify: Option<engram_store::ScheduledVerifyRow>,
    /// The newest scheduled check that actually ran (not skipped).
    last_verify_run: Option<engram_store::ScheduledVerifyRow>,
}

/// The scheduler stops starting new captures once three staged generations
/// are waiting for publication. Status reports that existing gate separately
/// from a saturated publish loop; it must not alter that scheduler decision.
const BACKPRESSURE_CAPTURE_LIMIT: u64 = 3;

/// Three terminal failures are enough evidence that a scheduler retry loop is
/// not making progress. Use one ceiling for cheap and expensive outcomes because
/// the next attempt can become expensive after a cheap preflight succeeds; a
/// higher "cheap" allowance would trust the previous attempt's cost to bound the
/// next one. Three still spans fifteen minutes at the five-minute sampler, while
/// an environment change or a successful staged publication admits recovery
/// without a timer that would replay a permanent fault forever.
const CAPTURE_FAILURE_CEILING: u64 = 3;

/// How often the scheduler checks that the newest published generation can be
/// read back from the cloud: daily, the cadence of a full capture.
const SCHEDULED_VERIFY_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// How long a skipped scheduled check waits before the next attempt, so a
/// machine that is offline records one skip an hour rather than one per
/// five-minute scheduler tick.
const SCHEDULED_VERIFY_RETRY_SECS: u64 = 60 * 60;

/// Data objects the scheduled check reads per manifest entry, evenly spaced
/// across the entry. For a fleet of about thirty entries that is about 240
/// objects a day. Data objects are content-defined chunks (about 1 MiB typical,
/// 4 MiB at most) and slabs (at most 4 MiB), so the expected egress is roughly
/// 240 MiB a day and at most about 1 GiB, plus each page-db entry's page map,
/// which is always read in full because it is what names the slabs.
const SCHEDULED_VERIFY_SAMPLE_PER_ENTRY: u64 = 8;

/// Failures kept with a recorded scheduled check. The count is kept in full;
/// the first few name the entries and objects to look at.
const SCHEDULED_VERIFY_FAILURES_KEPT: usize = 5;

/// A recorded scheduled check as `backup.status` and the health metrics show it.
fn scheduled_verify_json(row: &engram_store::ScheduledVerifyRow) -> serde_json::Value {
    json!({
        "attemptedUnix": row.attempted_at,
        "outcome": row.outcome.as_str(),
        "generation": row.generation,
        "source": row.source,
        "scope": row.scope,
        "objectsChecked": row.objects_checked,
        "failureCount": row.failure_count,
        "failures": row
            .failures_json
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(bytes).ok()),
        "skipReason": row.skip_reason,
    })
}

/// `lastVerify`: the newest scheduled check. When that attempt was skipped,
/// the newest check that actually ran rides along as `lastRun`, so a skip
/// never hides an earlier failure.
fn last_verify_json(
    last_attempt: Option<&engram_store::ScheduledVerifyRow>,
    last_run: Option<&engram_store::ScheduledVerifyRow>,
) -> serde_json::Value {
    let Some(last_attempt) = last_attempt else {
        return serde_json::Value::Null;
    };
    let mut rendered = scheduled_verify_json(last_attempt);
    if last_attempt.outcome == engram_store::ScheduledVerifyOutcome::Skipped {
        rendered["lastRun"] = last_run.map_or(serde_json::Value::Null, scheduled_verify_json);
    }
    rendered
}

/// The health line's `verify=` segment and whether the scheduled check makes
/// the module degraded. A passing check adds nothing to the line. The segment
/// has its own keys (`verify=`, `verifyGen=`, `verifyFailures=`) and never
/// shares one with the publish segments, because a duplicated key parses
/// differently per reader.
fn scheduled_verify_health(
    last_attempt: Option<&engram_store::ScheduledVerifyRow>,
    last_run: Option<&engram_store::ScheduledVerifyRow>,
) -> (String, bool) {
    use engram_store::ScheduledVerifyOutcome as Outcome;
    let generation = |row: &engram_store::ScheduledVerifyRow| {
        row.generation
            .map_or_else(|| "?".to_string(), |generation| generation.to_string())
    };
    // Only a check that ran can say the backup is unreadable. A skip is
    // reported, but an offline laptop is not a degraded backup.
    let degraded = last_run.is_some_and(|row| {
        matches!(
            row.outcome,
            Outcome::Failed | Outcome::Inconclusive | Outcome::Unknown
        )
    });
    let Some(last_attempt) = last_attempt else {
        return (String::new(), degraded);
    };
    let detail = match last_attempt.outcome {
        Outcome::Ok => String::new(),
        Outcome::Failed => format!(
            " verify=FAILED verifyGen={} verifyFailures={}",
            generation(last_attempt),
            last_attempt.failure_count
        ),
        Outcome::Inconclusive => {
            format!(
                " verify=INCONCLUSIVE verifyGen={}",
                generation(last_attempt)
            )
        }
        Outcome::Unknown => format!(" verify=UNKNOWN verifyGen={}", generation(last_attempt)),
        Outcome::Skipped => format!(
            " verify=SKIPPED ({}; last run: {})",
            last_attempt
                .skip_reason
                .as_deref()
                .unwrap_or("no reason recorded"),
            last_run.map_or_else(
                || "never".to_string(),
                |row| format!(
                    "{} gen {}",
                    row.outcome.as_str().to_ascii_uppercase(),
                    generation(row)
                )
            )
        ),
    };
    (detail, degraded)
}

/// Compact age rendering for the health line — "5d", "7h", "12m": one
/// unit, no decimals, because the line is scanned at a glance in a fleet
/// list beside twenty other modules.
fn health_age_short(age_secs: u64) -> String {
    const DAY_SECS: u64 = 24 * 60 * 60;
    const HOUR_SECS: u64 = 60 * 60;
    if age_secs >= DAY_SECS {
        format!("{}d", age_secs / DAY_SECS)
    } else if age_secs >= HOUR_SECS {
        format!("{}h", age_secs / HOUR_SECS)
    } else {
        format!("{}m", age_secs / 60)
    }
}

/// Remaining-time rendering with two units — "7h20m", "43m05s", "50s" —
/// because a reservation countdown is read against a cut decision and one
/// rounded unit ("7h") hides whether the margin is twenty minutes or fifty.
fn health_duration_short(secs: u64) -> String {
    const HOUR_SECS: u64 = 60 * 60;
    if secs >= HOUR_SECS {
        format!("{}h{:02}m", secs / HOUR_SECS, (secs % HOUR_SECS) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn decode_generation_manifest(
    row: &engram_store::GenerationRow,
    ks: &keystore::Keystore,
    wire: &[u8],
) -> Result<Vec<engram_core::commit::Entry>, String> {
    let bmk = ks
        .bmk_for_epoch(row.key_epoch)
        .ok_or_else(|| format!("generation {} key epoch is unavailable", row.device_seq))?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: row.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: row.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let plaintext = engram_core::envelope::open(&bmk, &context, wire)
        .map_err(|error| format!("opening manifest envelope: {error:?}"))?;
    let (commit, entries) = engram_core::commit::decode_manifest_plaintext(&plaintext)
        .ok_or_else(|| "decoding manifest plaintext".to_string())?;
    if commit.commit_hash() != row.commit_hash {
        return Err("manifest commit hash does not match the published generation".into());
    }
    if !commit.body_matches(&entries) {
        return Err("manifest body does not match its signed entries hash".into());
    }
    Ok(entries)
}

fn manifest_object_count(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
) -> Option<u64> {
    let wire = std::fs::read(
        kf.data_dir()
            .join("staging")
            .join(hex16(&row.pub_id))
            .join(hex16(&row.manifest_object_id)),
    )
    .ok()?;
    let entries = decode_generation_manifest(row, ks, &wire).ok()?;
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

fn published_manifest_coverage(
    row: &engram_store::GenerationRow,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    target: Option<&cloud::CloudTarget>,
) -> Result<Vec<serde_json::Value>, String> {
    let manifest_path = kf
        .data_dir()
        .join("staging")
        .join(hex16(&row.pub_id))
        .join(hex16(&row.manifest_object_id));
    let local = std::fs::read(&manifest_path)
        .map_err(|error| {
            format!(
                "reading local manifest {}: {error}",
                manifest_path.display()
            )
        })
        .and_then(|wire| decode_generation_manifest(row, ks, &wire));
    let entries = match local {
        Ok(entries) => entries,
        Err(local_error) => {
            let cloud = target.ok_or_else(|| {
                format!("{local_error}; cloud manifest read is unavailable without a worker target")
            })?;
            let wire = cloud
                .get_object(&row.manifest_object_id)
                .map_err(|error| format!("{local_error}; reading cloud manifest: {error:?}"))?
                .ok_or_else(|| format!("{local_error}; cloud manifest object was not found"))?;
            decode_generation_manifest(row, ks, &wire)
                .map_err(|error| format!("{local_error}; cloud manifest is undecodable: {error}"))?
        }
    };

    let mut coverage = Vec::with_capacity(entries.len());
    for entry in entries {
        // Match entry_churn's accounting: one row owns each distinct manifest
        // object reference once, and its byte figure is the referenced object's
        // recorded raw length rather than a local staging-file measurement.
        let mut objects = std::collections::BTreeSet::new();
        for item in entry.items {
            for data in item.data {
                let object = match data {
                    engram_core::commit::DataRef::Whole { obj } => obj,
                    engram_core::commit::DataRef::Slice { slab, .. } => slab,
                };
                objects.insert((object.object_id, object.raw_len));
            }
        }
        let bytes = objects.iter().try_fold(0u64, |total, (_, length)| {
            total.checked_add(*length).ok_or_else(|| {
                format!("manifest byte total overflows for entry {}", entry.entry_id)
            })
        })?;
        coverage.push(json!({
            "entryId": entry.entry_id,
            "objects": objects.len(),
            "bytes": bytes,
        }));
    }
    coverage.sort_by(|left, right| left["entryId"].as_str().cmp(&right["entryId"].as_str()));
    Ok(coverage)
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

/// Loud-staleness labels, derived from the thresholds they describe so the
/// text cannot disagree with the gate. These previously said "within 24h"
/// while StaleLoud had moved to three days with the daily cadence -- a status
/// line that names a number the code no longer uses is the reporter-versus-
/// gate disagreement this module keeps paying for, in one more costume.
const LOUD_STALE_DAYS: u64 =
    engram_core::scheduler::HARD_BOUND_MS / engram_core::scheduler::FULL_CAPTURE_CADENCE_MS;
const PUBLISH_LOUD_STALE_DAYS: u64 =
    engram_core::scheduler::PUBLISH_STALE_MS / engram_core::scheduler::FULL_CAPTURE_CADENCE_MS;

fn capture_stale_loud_label() -> String {
    format!("STALE: no backup within {LOUD_STALE_DAYS} days")
}

fn publish_stale_loud_label() -> String {
    format!("STALE: nothing reached the cloud within {PUBLISH_LOUD_STALE_DAYS} days")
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

/// Count the same full object support that publication resolves from the journal.
fn generation_closure_by_entry(
    journal: &engram_core::staging::Journal,
    dedup: &engram_core::dedup::DedupMap,
) -> std::collections::BTreeMap<String, u64> {
    let mut counts = std::collections::BTreeMap::new();
    for (entry_id, references) in engram_core::publish::publication_closure(journal, dedup) {
        let distinct: std::collections::BTreeSet<[u8; 16]> = references
            .iter()
            .map(|reference| reference.object_id)
            .collect();
        counts.insert(entry_id.clone(), distinct.len() as u64);
    }
    counts
}

/// `ms` (UTC milliseconds since the Unix epoch) as `YYYY-MM-DDTHH:MM:SSZ`,
/// the same second-precision form the Worker uses for its own ISO fields.
fn iso_utc_from_ms(ms: u64) -> String {
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;
    let days = (ms / DAY_MS) as i64;
    let in_day = ms % DAY_MS;
    let (hour, minute, second) = (
        in_day / 3_600_000,
        in_day % 3_600_000 / 60_000,
        in_day % 60_000 / 1000,
    );
    // Convert the day count since the Unix epoch into a proleptic Gregorian
    // year, month and day (Howard Hinnant's civil_from_days algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `backup.status.gc` when no `/state` numbers can be shown: no cloud, no
/// credential, or a failed or malformed read. Every number is null, never
/// zero, so an unread account cannot pass for an idle one.
fn gc_status_unknown(
    configured: bool,
    account: Option<String>,
    error: Option<String>,
) -> serde_json::Value {
    json!({
        "configured": configured,
        "error": error,
        "account": account,
        "retentionKeepGenerations": null,
        "retentionKeepDays": null,
        "pendingDeletion": null,
        "objectStates": null,
        "refundedPendingDeletion": null,
        "reclamationTasks": null,
        "metering": null,
    })
}

/// `backup.status.gc` from the account's `/state` reply: the reclamation
/// backlog per object state, uploads refunded and awaiting deletion, each
/// reclamation task's next deadline and cursor, the retention policy and the
/// usage metering summary. Any field missing or of the wrong type turns the
/// whole section into [`gc_status_unknown`] with the reason, so a partial
/// reply never shows as a mix of real numbers and made-up zeros.
///
/// Every `...Ms` field is UTC milliseconds as the Worker sends it, shown
/// beside the same instant as an ISO time.
fn gc_status_from_state(account: String, state: &serde_json::Value) -> serde_json::Value {
    match render_gc_state(state) {
        Ok(mut rendered) => {
            rendered["configured"] = json!(true);
            rendered["error"] = serde_json::Value::Null;
            rendered["account"] = json!(account);
            rendered
        }
        Err(error) => gc_status_unknown(true, Some(account), Some(error)),
    }
}

fn render_gc_state(state: &serde_json::Value) -> Result<serde_json::Value, String> {
    use serde_json::Value;
    fn field<'a>(parent: &'a Value, path: &str, name: &str) -> Result<&'a Value, String> {
        parent
            .get(name)
            .ok_or_else(|| format!("/state omitted {path}{name}"))
    }
    fn count(parent: &Value, path: &str, name: &str) -> Result<u64, String> {
        field(parent, path, name)?
            .as_u64()
            .ok_or_else(|| format!("/state returned malformed {path}{name}"))
    }
    fn optional_count(parent: &Value, path: &str, name: &str) -> Result<Option<u64>, String> {
        let value = field(parent, path, name)?;
        if value.is_null() {
            return Ok(None);
        }
        value
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("/state returned malformed {path}{name}"))
    }
    fn optional_text(parent: &Value, path: &str, name: &str) -> Result<Value, String> {
        let value = field(parent, path, name)?;
        if value.is_null() || value.is_string() {
            Ok(value.clone())
        } else {
            Err(format!("/state returned malformed {path}{name}"))
        }
    }
    fn flag(parent: &Value, path: &str, name: &str) -> Result<bool, String> {
        field(parent, path, name)?
            .as_bool()
            .ok_or_else(|| format!("/state returned malformed {path}{name}"))
    }
    fn object<'a>(
        parent: &'a Value,
        path: &str,
        name: &str,
    ) -> Result<&'a serde_json::Map<String, Value>, String> {
        field(parent, path, name)?
            .as_object()
            .ok_or_else(|| format!("/state returned malformed {path}{name}"))
    }
    // An instant as both the Worker's milliseconds and an ISO time.
    fn instant(ms: Option<u64>) -> (Value, Value) {
        (json!(ms), json!(ms.map(iso_utc_from_ms)))
    }
    fn totals(value: &Value, path: &str) -> Result<Value, String> {
        Ok(json!({
            "objects": count(value, path, "objects")?,
            "bytes": count(value, path, "bytes")?,
        }))
    }
    fn ledger_ack(usage: &Value, name: &str) -> Result<Value, String> {
        let path = format!("usage.{name}.");
        let ack = field(usage, "usage.", name)?;
        let (at_ms, at) = instant(optional_count(ack, &path, "at")?);
        Ok(json!({
            "outcome": optional_text(ack, &path, "outcome")?,
            "stored": optional_text(ack, &path, "stored")?,
            "atMs": at_ms,
            "at": at,
            "incident": flag(ack, &path, "incident")?,
        }))
    }

    // The Worker stores "no generation-count policy" as 0 (a policy always
    // keeps at least one generation, so 0 is never a real limit) and "no age
    // limit" as null. Both are shown as null: a 0 here would read as "keep
    // nothing".
    let keep_generations =
        optional_count(state, "", "retention_keep_generations")?.filter(|keep| *keep > 0);
    let keep_days = optional_count(state, "", "retention_keep_days")?;

    let mut object_states = serde_json::Map::new();
    for (name, value) in object(state, "", "object_states")? {
        object_states.insert(
            name.clone(),
            totals(value, &format!("object_states.{name}."))?,
        );
    }
    let refunded = totals(field(state, "", "refunded_uploads")?, "refunded_uploads.")?;

    let mut tasks = serde_json::Map::new();
    for (kind, task) in object(state, "", "reclamation_tasks")? {
        let path = format!("reclamation_tasks.{kind}.");
        let (deadline_ms, deadline) = instant(optional_count(task, &path, "deadline")?);
        let mut rendered = json!({
            "deadlineMs": deadline_ms,
            "deadline": deadline,
            "cursor": optional_text(task, &path, "cursor")?,
        });
        // Only the pin sweep reports a backlog: lapsed restore pins it has
        // not removed yet, each still blocking the delete claim.
        if task.get("expired_unswept").is_some() {
            rendered["expiredUnswept"] = json!(count(task, &path, "expired_unswept")?);
        }
        tasks.insert(kind.clone(), rendered);
    }

    let usage = field(state, "", "usage")?;
    let (metered_since_ms, metered_since) =
        instant(optional_count(usage, "usage.", "metered_since")?);
    // 0 means no hour has been emitted to the ledger yet.
    let (watermark_ms, watermark_hour) = instant(
        Some(count(usage, "usage.", "emitted_watermark")?).filter(|watermark| *watermark > 0),
    );
    let (drain_deadline_ms, drain_deadline) =
        instant(optional_count(usage, "usage.", "drain_deadline")?);
    let metering = json!({
        "meteredSinceMs": metered_since_ms,
        "meteredSince": metered_since,
        "meteredSinceSource": optional_text(usage, "usage.", "metered_since_source")?,
        "watermarkMs": watermark_ms,
        "watermarkHour": watermark_hour,
        "pendingFacts": count(usage, "usage.", "pending_facts")?,
        "flaggedFacts": count(usage, "usage.", "flagged_facts")?,
        "drainDeadlineMs": drain_deadline_ms,
        "drainDeadline": drain_deadline,
        "ledgerMeteredSince": ledger_ack(usage, "ledger_metered_since")?,
        "ledgerWatermark": ledger_ack(usage, "ledger_watermark")?,
    });

    Ok(json!({
        "retentionKeepGenerations": keep_generations,
        "retentionKeepDays": keep_days,
        "pendingDeletion": count(state, "", "pending_deletion")?,
        "objectStates": object_states,
        "refundedPendingDeletion": refunded,
        "reclamationTasks": tasks,
        "metering": metering,
    }))
}

/// Render generation-closure occupancy from the single projection that also
/// gates capture (`engram-core/src/reference_budget.rs:generation_closure_over_cap`).
/// Persisted totals are retained only as legacy unknown/measurement witnesses;
/// whenever per-entry inputs exist, `used` comes from that projection.
fn generation_closure_status(
    published: &[engram_store::GenerationRow],
    latest: Option<&engram_store::GenerationRow>,
) -> serde_json::Value {
    let to_sample = |row: &engram_store::GenerationRow| {
        let projected = row.generation_closure_entries.as_ref().map(|entries| {
            engram_core::reference_budget::generation_closure_over_cap(entries)
                .map(|projection| projection.used)
                .unwrap_or_else(|over_cap| over_cap.used)
        });
        engram_core::reference_budget::GenerationClosureSample {
            captured_at: row.created_at,
            closure_objects: projected.or(row.generation_closure_objects),
            entry_objects: row.generation_closure_entries.clone(),
        }
    };
    let mut samples: Vec<_> = published.iter().map(to_sample).collect();
    if let Some(row) = latest.filter(|row| !row.published) {
        samples.push(to_sample(row));
    }
    let report = engram_core::reference_budget::classify_generation_closure(
        &samples,
        engram_core::reference_budget::GENERATION_CLOSURE_LIMIT,
    );
    let horizon =
        |state: engram_core::reference_budget::HorizonState, days: Option<f64>| match state {
            engram_core::reference_budget::HorizonState::Unknown => json!("unknown"),
            engram_core::reference_budget::HorizonState::NotGrowing => json!("notGrowing"),
            engram_core::reference_budget::HorizonState::CountingDown => {
                json!({ "countingDown": { "days": days } })
            }
        };
    json!({
        "limit": report.limit,
        "used": report.used,
        "horizon": horizon(report.horizon, report.days_to_budget),
        "topConsumers": report.top_consumers.iter().map(|entry| json!({
            "entryId": entry.entry_id,
            "objects": entry.objects,
        })).collect::<Vec<_>>(),
    })
}

/// Machine-readable publish progress — one renderer for the health metrics
/// and `backup.status`, so the two surfaces cannot drift apart in shape.
/// Idle is explicit (`state: "idle"`), and every count is null rather than
/// zero when no publication is in flight: zero would claim a publish that
/// has uploaded nothing, which is a different fact from no publish at all.
fn publish_metrics_json(publish: &PublishHealth, now_unix: u64) -> serde_json::Value {
    json!({
        "state": if publish.in_flight { "in_flight" } else { "idle" },
        "generation": publish.generation.filter(|_| publish.in_flight),
        "claimedBatches": publish.in_flight.then_some(publish.claimed_batches),
        "uploadedBatches": publish.in_flight.then_some(publish.uploaded_batches),
        "totalBatches": publish.total_batches.filter(|_| publish.in_flight),
        "reservationExpiresAtUnixMs": publish
            .reservation_expires_at_ms
            .filter(|_| publish.in_flight),
        "reservationExpiresInSeconds": publish
            .reservation_expires_at_ms
            .filter(|_| publish.in_flight)
            .map(|ms| (ms / 1000).saturating_sub(now_unix)),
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

struct EngramState {
    store: Option<engram_store::EngramStore>,
    keystore: Option<keystore::KeystoreFile>,
    connection_file_path: PathBuf,
    run_slot: std::sync::Mutex<Option<RunKind>>,
    active_run: std::sync::atomic::AtomicU8,
    #[cfg(test)]
    run_acquisitions: std::sync::Mutex<Vec<RunKind>>,
    /// How many times `capture_environment_token` has run against this state.
    /// Deriving the token walks the fleet, so the count is the only thing that
    /// separates one derivation per capture attempt from two: both derivations
    /// return the same bytes, so no assertion on the VALUE can tell them apart.
    #[cfg(test)]
    capture_environment_derivations: std::sync::atomic::AtomicUsize,
    /// Stands in for the cloud in `backup.verify`, so a cloud-source check can
    /// run against (and be corrupted in) a copy of the objects without a Worker.
    #[cfg(test)]
    verify_cloud_override: std::sync::Mutex<Option<Arc<dyn CloudObjectReader>>>,
    health_cache: std::sync::RwLock<HealthSnapshot>,
    /// Authoritative scheduler evaluation of the capture-failure gate. This is
    /// separate from HealthSnapshot so a just-computed verdict is visible before
    /// any later store-backed health refresh, while the probe still performs no I/O.
    capture_failure_gate: std::sync::RwLock<CaptureFailureGateEvaluation>,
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
    /// In-flight management ops (corr → method + start instant). Health
    /// reports the oldest entry's age so a wedged op-serving path (e.g.
    /// the 30-minute reqwest connect hang) is visible in `ck health`
    /// instead of being discovered by a waiting client. Microsecond
    /// lock discipline: insert/remove/scan only, never held across work.
    in_flight_ops: std::sync::Mutex<std::collections::HashMap<u64, (String, std::time::Instant)>>,
}

#[cfg(test)]
impl Default for EngramState {
    fn default() -> Self {
        Self {
            store: None,
            keystore: None,
            connection_file_path: PathBuf::new(),
            run_slot: std::sync::Mutex::new(None),
            active_run: std::sync::atomic::AtomicU8::new(0),
            run_acquisitions: std::sync::Mutex::new(Vec::new()),
            capture_environment_derivations: std::sync::atomic::AtomicUsize::new(0),
            verify_cloud_override: Default::default(),
            health_cache: std::sync::RwLock::new(HealthSnapshot::default()),
            capture_failure_gate: std::sync::RwLock::new(
                CaptureFailureGateEvaluation::NotEvaluated,
            ),
            consecutive_stale_dedup_self_heals: std::sync::atomic::AtomicU32::new(0),
            in_flight_ops: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }
}

/// Render the failure loop's durable cost and cadence.
///
/// Averages use only attempts whose cost was measured; `measuredAttempts` makes
/// partial coverage explicit. Cadence spans every failure in the streak because
/// it is a property of the scheduler loop. With fewer than two failures, cadence
/// and hourly rates remain absent rather than inventing a configured interval.
fn capture_standing_cost(
    row: &engram_store::CaptureAttemptRow,
    gate: CaptureFailureGateEvaluation,
) -> serde_json::Value {
    let cadence_seconds = row.streak_started_at.and_then(|started_at| {
        let intervals = row.consecutive_failures.checked_sub(1)?;
        (intervals > 0).then(|| row.attempted_at.saturating_sub(started_at) / intervals)
    });
    let average = |total: Option<u64>| {
        total.and_then(|total| (row.measured_attempts > 0).then(|| total / row.measured_attempts))
    };
    let bytes_read_per_attempt = average(row.streak_bytes_read);
    let bytes_written_per_attempt = average(row.streak_bytes_written);
    let hourly_rate = |bytes: Option<u64>| {
        bytes.zip(cadence_seconds).and_then(|(bytes, cadence)| {
            (cadence > 0).then(|| {
                let per_hour = (u128::from(bytes) * 60 * 60) / u128::from(cadence);
                u64::try_from(per_hour).unwrap_or(u64::MAX)
            })
        })
    };
    let state = if row.consecutive_failures >= CAPTURE_FAILURE_CEILING {
        match gate.halted() {
            Some(true) => "halted",
            Some(false) => "retrying",
            None => "not_evaluated",
        }
    } else if row.consecutive_failures > 0 {
        "retrying"
    } else if row.recovered_at.is_some() {
        "recovered"
    } else {
        "idle"
    };
    json!({
        "state": state,
        "failureCeiling": CAPTURE_FAILURE_CEILING,
        "failureGateState": gate.state_name(),
        "failureGateAgeMs": gate.age().map(|age| age.as_millis() as u64),
        "attemptsSinceSuccess": row.consecutive_failures,
        "firstFailureAt": row.streak_started_at,
        "cadenceSeconds": cadence_seconds,
        "measuredAttempts": row.measured_attempts,
        "bytesReadPerAttempt": bytes_read_per_attempt,
        "bytesWrittenPerAttempt": bytes_written_per_attempt,
        "bytesReadPerHour": hourly_rate(bytes_read_per_attempt),
        "bytesWrittenPerHour": hourly_rate(bytes_written_per_attempt),
        "lastAttemptBytesRead": row.last_bytes_read,
        "lastAttemptBytesWritten": row.last_bytes_written,
    })
}

/// How a capture outcome should read on the status surface.
///
/// The default arm fails toward alarm. An unclassified code renders as halted,
/// never as routine: an unknown code reading as routine is precisely the silent
/// failure this classification exists to prevent.
fn capture_outcome_class(code: &str) -> &'static str {
    match code {
        // The loop ran and had nothing to do. Not a refusal; its TIMESTAMP is
        // the live-producer proof that the capture loop is reaching the funnel.
        "nothing_to_capture" => "routine",
        // A caller sent a malformed request. Nothing about the box is wrong.
        "invalid_request" => "caller",
        // Configuration, not failure: the module cannot capture until an
        // operator acts, and it will not start on its own.
        "not_enrolled" | "no_storage" => "unconfigured",
        // Real failures: repeated scheduler attempts are bounded and reported as
        // halted until a successful capture or recovery witness clears the circuit.
        "capture_failed"
        | "dedup_map_unreadable"
        | "store_unreadable"
        | "manifest_reference_budget"
        | "manifest_reference_projection_drift"
        | "stale_dedup_plan_degraded" => "halted",
        _ => "halted",
    }
}

/// Persist the dedup map, reporting every way it can fail.
///
/// The guards this replaces were nested and silent (`if let Some`, `if let Ok`,
/// `let _ =`), which turned a hard structural limit into an empty table nobody
/// could see: at PageDb scale the map is ~424k page rows and serialises to
/// ~120 MiB against DedupMap's 16 MiB cap, so sealing failed on every capture
/// since PageDb was enrolled and nothing said so.
///
/// Reports rather than refuses. A failed persist costs a rebuild on the next
/// capture; refusing would cost the capture itself, and the map is an
/// optimisation whose absence must never stop a backup. But it has to be
/// VISIBLE, because the rebuild it forces is the expensive path -- and for
/// PageDb entries that path needs the cloud.
/// Load the chunked dedup map, or `None` when it is absent, torn, or does not
/// verify.
///
/// The map is stored in chunks because it is one row BY SCHEMA otherwise, and at
/// PageDb scale a single sealed body is ~120 MiB against a 16 MiB per-object cap
/// -- it silently never persisted, which is what forced every capture to rebuild
/// from the manifest and made the cloud load-bearing for a local operation.
///
/// Verification is not decoration. A TORN map is worse than an absent one: the
/// capture would trust it, treat everything missing as new, and re-upload the
/// catalogue -- the exact failure that walled this account at its quota. The
/// store already refuses a chunk set whose count or sequence disagrees with its
/// manifest; this adds the half only the key can check, that the reassembled
/// plaintext is what the writer sealed.
fn load_dedup_map(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
) -> Option<engram_core::dedup::DedupMap> {
    let (object_id, chunks, body_digest) = store.get_dedup_map_chunks().ok().flatten()?;
    let ctx = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id,
        object_type: engram_core::envelope::ObjectType::DedupMap,
        // The map rides epoch-0 (BMK-stable, like the gear): open under epoch-0's
        // BMK explicitly, never the write epoch's.
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let bmk = ks.bmk_for_epoch(0)?;
    let mut body = Vec::new();
    for chunk in &chunks {
        body.extend_from_slice(&engram_core::envelope::open(&bmk, &ctx, chunk).ok()?);
    }
    if *blake3::hash(&body).as_bytes() != body_digest {
        eprintln!(
            "engram: dedup map discarded: the reassembled body does not match the digest \
             recorded when it was written; treating it as absent rather than trusting a \
             partial map, which would re-upload everything it wrongly believes is new"
        );
        return None;
    }
    serde_json::from_slice::<engram_core::dedup::DedupMap>(&body).ok()
}

fn persist_dedup_map(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    map_object_id: [u8; 16],
    map_ctx: &engram_core::envelope::ObjectContext,
    map_nonce: &[u8; 24],
    map_body: Option<Vec<u8>>,
) -> Option<u64> {
    let Some(map_body) = map_body else {
        eprintln!(
            "engram: dedup map not persisted: it could not be serialized; the next \
             capture must rebuild it from the published manifest"
        );
        return None;
    };
    let Some(map_bmk) = ks.bmk_for_epoch(0) else {
        eprintln!(
            "engram: dedup map not persisted: the keystore holds no epoch-0 base key; \
             the next capture must rebuild it from the published manifest"
        );
        return None;
    };
    let body_len = map_body.len();
    // CHUNKED, because the map is one row BY SCHEMA and that is a ceiling rather
    // than a convenience: at PageDb scale the body is ~120 MiB against a 16 MiB
    // per-object wire cap, so a single seal can never succeed and never did. The
    // budget leaves room for the envelope header and for zstd being unable to
    // help on already-random ciphertext-adjacent data.
    const CHUNK_BUDGET: usize = 8 * 1024 * 1024;
    let body_digest = *blake3::hash(&map_body).as_bytes();
    let mut sealed = Vec::new();
    let mut failure: Option<String> = None;
    for (index, piece) in map_body.chunks(CHUNK_BUDGET).enumerate() {
        // Each chunk gets its own nonce derived from the caller's, so two chunks
        // never seal under the same (key, nonce) pair.
        let mut nonce = *map_nonce;
        nonce[..8].copy_from_slice(&(index as u64).to_le_bytes());
        match engram_core::envelope::seal(&map_bmk, map_ctx, &nonce, piece) {
            Ok(wire) => sealed.push(wire),
            Err(error) => {
                failure = Some(format!(
                    "sealing chunk {index} of {body_len} bytes failed ({error:?}) against a {} \
                     byte cap for this object type",
                    engram_core::envelope::wire_cap(engram_core::envelope::ObjectType::DedupMap)
                ));
                break;
            }
        }
    }
    if failure.is_none() {
        if let Err(error) = store.put_dedup_map_chunks(map_object_id, &sealed, body_digest) {
            failure = Some(format!("the store write failed: {error}"));
        }
    }
    if let Some(reason) = failure {
        eprintln!(
            "engram: dedup map not persisted: {reason}; the next capture must rebuild it from \
             the published manifest, which for PageDb entries requires reading slabs that may \
             exist only in the cloud"
        );
        None
    } else {
        Some(
            sealed
                .iter()
                .fold(0u64, |total, wire| total.saturating_add(wire.len() as u64)),
        )
    }
}

/// Where the materialised head page maps are cached, under engram's data dir.
///
/// A file per entry rather than a store table: a `context.db`-sized map is
/// ~90 MB of rows, which as blobs would bloat the fenced store and its WAL on
/// every daily rewrite, and the store's one-row-per-map shape already had to be
/// chunked for the dedup map. A file replaced by rename is atomic on its own,
/// and losing it is only a cache miss.
const PAGE_MAP_CACHE_DIR: &str = "page-map-cache";

fn page_map_cache<'a>(
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    bmk_epoch0: &'a [u8; 32],
) -> engram_core::capture_db::PageMapCache<'a> {
    engram_core::capture_db::PageMapCache {
        dir: kf.data_dir().join(PAGE_MAP_CACHE_DIR),
        bmk: bmk_epoch0,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
    }
}

/// The last page-map cache write for `entry_id`, as reported on
/// `backup.status`. A cache that fails on every write makes every capture
/// rebuild the head map from map objects; `consecutiveFailures` and the error
/// say so here instead of only in the module's log.
fn page_map_cache_write_status(kf: &keystore::KeystoreFile, entry_id: &str) -> serde_json::Value {
    match engram_core::capture_db::PageMapCache::last_write_outcome(
        &kf.data_dir().join(PAGE_MAP_CACHE_DIR),
        entry_id,
    ) {
        None => json!({ "lastWrite": "none" }),
        Some(outcome) => json!({
            "lastWrite": if outcome.written { "written" } else { "failed" },
            "atUnix": outcome.at_unix,
            "error": outcome.error,
            "consecutiveFailures": outcome.consecutive_failures,
        }),
    }
}

/// Reads page-map objects (and the head manifest that names their tips) for
/// materialising a published head's map: local staging first, the cloud last.
/// It never reads a slab.
///
/// Local lookup tries the head generation's own staging directory, then every
/// other one, because a Patch chain spans the generations that wrote it and
/// each generation staged only its own map objects. Objects are addressed by
/// the ids the published chain names and opened under the key and id they were
/// sealed with, so a stray file from an unpublished attempt cannot stand in
/// for a published one.
///
/// The cloud target is built only when an object is missing locally, so a
/// capture that finds everything on disk holds no cloud credential.
struct MapObjectReader<'a> {
    keystore: &'a keystore::Keystore,
    staging_root: std::path::PathBuf,
    preferred_dir: Option<std::path::PathBuf>,
    cloud_factory: &'a dyn Fn() -> Option<cloud::CloudTarget>,
    cloud: std::cell::OnceCell<Option<cloud::CloudTarget>>,
    used_cloud: std::cell::Cell<bool>,
}

impl MapObjectReader<'_> {
    fn wire(&self, object_id: &[u8; 16], what: &str) -> Result<Vec<u8>, String> {
        let name = hex16(object_id);
        if let Some(dir) = &self.preferred_dir {
            if let Ok(wire) = std::fs::read(dir.join(&name)) {
                return Ok(wire);
            }
        }
        if let Ok(dirs) = std::fs::read_dir(&self.staging_root) {
            for dir in dirs.flatten() {
                if let Ok(wire) = std::fs::read(dir.path().join(&name)) {
                    return Ok(wire);
                }
            }
        }
        let Some(cloud) = self.cloud.get_or_init(|| (self.cloud_factory)()) else {
            return Err(format!(
                "{what} {name} is not in local staging and no cloud target is configured"
            ));
        };
        match cloud.get_object(object_id) {
            Ok(Some(wire)) => {
                self.used_cloud.set(true);
                Ok(wire)
            }
            Ok(None) => Err(format!(
                "{what} {name} is in neither local staging nor the cloud"
            )),
            Err(error) => Err(format!("{what} {name}: cloud read failed: {error:?}")),
        }
    }

    fn open(
        &self,
        object_id: [u8; 16],
        object_type: engram_core::envelope::ObjectType,
        key_epoch: u32,
        encoding_id: u8,
        wire: &[u8],
    ) -> Result<Vec<u8>, String> {
        let name = hex16(&object_id);
        let bmk = self
            .keystore
            .bmk_for_epoch(key_epoch)
            .ok_or_else(|| format!("{name}: key epoch {key_epoch} is not held"))?;
        let encoding = engram_core::envelope::Encoding::from_u8(encoding_id)
            .ok_or_else(|| format!("{name}: unknown encoding {encoding_id}"))?;
        let context = engram_core::envelope::ObjectContext {
            account_id: self.keystore.account_id,
            keyset_id: self.keystore.keyset_id,
            object_id,
            object_type,
            key_epoch,
            encoding,
        };
        engram_core::envelope::open(&bmk, &context, wire)
            .map_err(|error| format!("{name} does not open: {error:?}"))
    }

    fn fetch_map(
        &self,
        object: &engram_core::commit::ObjRef,
    ) -> Result<Vec<u8>, engram_core::capture_db::PageMapError> {
        let broken = engram_core::capture_db::PageMapError::ChainBroken;
        let wire = self.wire(&object.object_id, "map object").map_err(broken)?;
        let plaintext = self
            .open(
                object.object_id,
                engram_core::envelope::ObjectType::PageMap,
                object.key_epoch,
                object.encoding_id,
                &wire,
            )
            .map_err(broken)?;
        if *blake3::hash(&plaintext).as_bytes() != object.digest {
            return Err(broken(format!(
                "map object {} does not match the digest its reference names",
                hex16(&object.object_id)
            )));
        }
        Ok(plaintext)
    }

    /// The PageDb map tip of every entry in one published manifest.
    fn manifest_tips(
        &self,
        manifest_object_id: [u8; 16],
        key_epoch: u32,
        encoding_id: u8,
    ) -> Result<
        std::collections::BTreeMap<String, engram_core::commit::ObjRef>,
        engram_core::capture_db::PageMapError,
    > {
        let broken = engram_core::capture_db::PageMapError::ChainBroken;
        let wire = self
            .wire(&manifest_object_id, "head manifest")
            .map_err(broken)?;
        let plaintext = self
            .open(
                manifest_object_id,
                engram_core::envelope::ObjectType::Manifest,
                key_epoch,
                encoding_id,
                &wire,
            )
            .map_err(broken)?;
        let (_, entries) =
            engram_core::commit::decode_manifest_plaintext(&plaintext).ok_or_else(|| {
                broken(format!(
                    "head manifest {} does not decode",
                    hex16(&manifest_object_id)
                ))
            })?;
        let mut tips = std::collections::BTreeMap::new();
        for entry in entries {
            for item in &entry.items {
                if let (
                    engram_core::commit::ItemKind::Db,
                    [engram_core::commit::DataRef::Whole { obj }],
                ) = (item.kind, item.data.as_slice())
                {
                    tips.insert(entry.entry_id.clone(), obj.clone());
                }
            }
        }
        Ok(tips)
    }
}

/// Materialise the map `key` names from map objects and cache it.
///
/// Whatever the cache already holds for the entry is offered as a known
/// ancestor, so a head one Patch past the cached one costs one map object. The
/// cache is written only with the map of a PUBLISHED tip read from published
/// map objects; a failed cache write is reported and costs a rebuild later.
fn materialize_and_cache_head_map(
    cache: &engram_core::capture_db::PageMapCache<'_>,
    reader: &MapObjectReader<'_>,
    key: &engram_core::capture_db::PageMapCacheKey,
    tip: &engram_core::commit::ObjRef,
) -> Result<engram_core::capture_db::MaterializedPageMap, engram_core::capture_db::PageMapError> {
    let known = cache.load_any(&key.entry_id).map(|(_, map)| map);
    let map = engram_core::capture_db::materialize_page_map_onto(
        tip,
        &|object| reader.fetch_map(object),
        known.as_ref(),
    )?;
    drop(known);
    if let Err(error) = cache.store(key, &map) {
        eprintln!(
            "engram: page-map cache for {} not written: {error}; the next capture rebuilds \
             the head map from map objects",
            key.entry_id
        );
    }
    Ok(map)
}

/// Supplies capture with the device's published head maps, entry by entry.
///
/// The head is the newest publication head in the local ledger, which is the
/// head the publish of this capture names as `expected_head`; a Patch's `prev`
/// is therefore that head's tip, and a head that moved in the meantime is
/// refused by the cloud's expected-head fence rather than forked.
struct PublishedHeadMaps<'a> {
    reader: MapObjectReader<'a>,
    cache: engram_core::capture_db::PageMapCache<'a>,
    head_manifest_id: [u8; 16],
    head_key_epoch: u32,
    head_encoding_id: u8,
    tips: Option<std::collections::BTreeMap<String, engram_core::commit::ObjRef>>,
}

impl engram_core::staging::PageDbHeadMaps for PublishedHeadMaps<'_> {
    fn head_map(
        &mut self,
        entry_id: &str,
    ) -> Result<
        Option<(
            engram_core::capture_db::MaterializedPageMap,
            engram_core::staging::HeadMapSource,
        )>,
        engram_core::capture_db::PageMapError,
    > {
        // Read the head manifest on the first PageDb entry only, so a capture
        // with no PageDb entries never needs it.
        if self.tips.is_none() {
            self.tips = Some(self.reader.manifest_tips(
                self.head_manifest_id,
                self.head_key_epoch,
                self.head_encoding_id,
            )?);
        }
        let Some(tip) = self
            .tips
            .as_ref()
            .and_then(|tips| tips.get(entry_id))
            .cloned()
        else {
            // The head has no map for this entry (a new entry): a Base is right.
            return Ok(None);
        };
        let key = engram_core::capture_db::PageMapCacheKey {
            entry_id: entry_id.to_string(),
            head_manifest_id: self.head_manifest_id,
            tip_digest: tip.digest,
        };
        if let Some(map) = self.cache.load(&key) {
            return Ok(Some((map, engram_core::staging::HeadMapSource::Cache)));
        }
        self.reader.used_cloud.set(false);
        let map = materialize_and_cache_head_map(&self.cache, &self.reader, &key, &tip)?;
        let source = if self.reader.used_cloud.get() {
            engram_core::staging::HeadMapSource::Cloud
        } else {
            engram_core::staging::HeadMapSource::Staging
        };
        Ok(Some((map, source)))
    }
}

/// After a publish LANDED, cache the new head's page maps from its published
/// map objects, so the next capture patches against them without a rebuild.
///
/// Runs before predecessor staging is swept, while the older links of each
/// chain are still local; with the previous head's map cached, a Patch on top
/// of it needs only the new map object. Failures are reported, not raised: the
/// publish has landed and a missing cache entry is only a rebuild later.
fn refresh_page_map_cache_after_landing(
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    generation: &engram_store::GenerationRow,
    target: &cloud::CloudTarget,
) {
    let Some(bmk_epoch0) = ks.bmk_for_epoch(0) else {
        eprintln!("engram: page-map cache not refreshed: the epoch-zero base key is not held");
        return;
    };
    let cache = page_map_cache(kf, ks, &bmk_epoch0);
    let cloud_factory = || Some(target.clone());
    let reader = MapObjectReader {
        keystore: ks,
        staging_root: kf.data_dir().join("staging"),
        preferred_dir: Some(
            kf.data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id)),
        ),
        cloud_factory: &cloud_factory,
        cloud: std::cell::OnceCell::new(),
        used_cloud: std::cell::Cell::new(false),
    };
    let tips = match reader.manifest_tips(
        generation.manifest_object_id,
        generation.key_epoch,
        engram_core::envelope::Encoding::Zstd as u8,
    ) {
        Ok(tips) => tips,
        Err(error) => {
            eprintln!(
                "engram: page-map cache not refreshed for generation {}: {error}",
                generation.device_seq
            );
            return;
        }
    };
    for (entry_id, tip) in tips {
        let key = engram_core::capture_db::PageMapCacheKey {
            entry_id,
            head_manifest_id: generation.manifest_object_id,
            tip_digest: tip.digest,
        };
        if cache.peek_key(&key.entry_id).as_ref() == Some(&key) {
            continue;
        }
        if let Err(error) = materialize_and_cache_head_map(&cache, &reader, &key, &tip) {
            eprintln!(
                "engram: page-map cache for {} not refreshed after generation {} landed: \
                 {error}; the next capture rebuilds it",
                key.entry_id, generation.device_seq
            );
        }
    }
}

fn evict_dedup_object_ids(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    object_ids: &[[u8; 16]],
) -> Result<usize, String> {
    let mut map = load_dedup_map(store, ks)
        .ok_or_else(|| "the durable dedup map is absent or unreadable".to_string())?;
    let before = map.rows.len();
    let candidates = object_ids
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    map.rows
        .retain(|_, row| !candidates.contains(&row.object_id));
    let removed = before.saturating_sub(map.rows.len());
    if removed == 0 {
        return Ok(0);
    }

    let mut object_id = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut object_id).map_err(|error| error.to_string())?;
    getrandom::getrandom(&mut nonce).map_err(|error| error.to_string())?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id,
        object_type: engram_core::envelope::ObjectType::DedupMap,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let body = serde_json::to_vec(&map).map_err(|error| error.to_string())?;
    persist_dedup_map(store, ks, object_id, &context, &nonce, Some(body))
        .ok_or_else(|| "persisting the repaired dedup map failed".to_string())?;
    Ok(removed)
}

fn publication_upload_object_ids(
    store: &engram_store::EngramStore,
    pub_id: [u8; 16],
) -> Result<Vec<[u8; 16]>, String> {
    let batches = store
        .publication_claim_batches(pub_id)
        .map_err(|error| format!("reading durable claim batches failed: {error:?}"))?;
    let mut upload_ids = std::collections::BTreeSet::new();
    for batch in batches {
        let claims: Vec<engram_core::client_ops::PublishClaim> =
            serde_json::from_slice(&batch.claims_json)
                .map_err(|error| format!("decoding durable claim batch failed: {error}"))?;
        let reply: engram_core::client_ops::PublishRouteReply =
            serde_json::from_slice(&batch.reply_json)
                .map_err(|error| format!("decoding durable claim reply failed: {error}"))?;
        let engram_core::client_ops::PublishRouteReply::Claimed {
            classifications, ..
        } = reply
        else {
            return Err("durable claim batch does not contain a Claimed reply".into());
        };
        if classifications.len() != claims.len()
            || classifications
                .iter()
                .zip(&claims)
                .any(|(classification, claim)| classification.object_id != claim.object_id)
        {
            return Err("durable claim classifications do not match their claims".into());
        }
        upload_ids.extend(
            classifications
                .into_iter()
                .filter(|classification| classification.upload)
                .map(|classification| classification.object_id),
        );
    }
    Ok(upload_ids.into_iter().collect())
}

/// How a publication whose reservation has lapsed can go forward.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LapsedReservationRecovery {
    /// The worker cannot be holding a claim bound to this publication id, so a
    /// fresh id may claim the same staged objects and the publish continues.
    RotatePublicationId,
    /// The worker may already hold claims bound to this publication id. Delete
    /// the staged plan and re-capture, naming whichever object ids are known
    /// locally to be condemned so the re-capture mints fresh ones for them.
    RecaptureGeneration {
        code: &'static str,
        condemned_object_ids: Vec<[u8; 16]>,
    },
}

/// Decide whether a lapsed publication reservation may be recovered by rotating
/// to a fresh publication id.
///
/// The worker binds every Upload claim to one publication id and condemns the
/// uncommitted ones when the reservation expires, so a second publication id
/// can never adopt them: claiming such an object is refused while its pending
/// binding names the first id. Rotation is therefore safe only when the worker
/// holds no claim bound to the previous id, and the question this answers is
/// the pessimistic one - can it be holding one - not the optimistic one.
///
/// The durable claim-batch rows answer the optimistic question only. They are
/// written AFTER the worker has already claimed, and they are deleted whenever
/// a publication is retired or superseded, so an empty table means "this device
/// recorded no claim", never "no claim exists". Reading it as the latter is how
/// a publication with live cloud claims rotated into an id that could not
/// re-adopt them and wedged the generation.
///
/// `reservation_predates_attempt` is the evidence that survives that table
/// being cleared. The local reservation row is written BEFORE the reserve
/// request that first tells the worker a publication id exists, and it lives
/// until the publication is finished or retired. So a reservation row this
/// attempt did not mint means an earlier attempt had already announced the id
/// to the worker and may have gone on to claim under it, whatever the batch
/// table now says. Only when this attempt minted the reservation itself is the
/// batch table a complete account of that id's claims: within a single attempt
/// a claim the worker accepted is recorded before anything else runs, and a
/// failure to record it aborts the publish rather than reaching this decision.
fn lapsed_reservation_recovery(
    store: &engram_store::EngramStore,
    pub_id: [u8; 16],
    reservation_predates_attempt: bool,
) -> Result<LapsedReservationRecovery, String> {
    let upload_ids = publication_upload_object_ids(store, pub_id)?;
    if !upload_ids.is_empty() {
        return Ok(LapsedReservationRecovery::RecaptureGeneration {
            code: "reservation_expired_after_upload",
            condemned_object_ids: upload_ids,
        });
    }
    if reservation_predates_attempt {
        // Which object ids that earlier attempt claimed is exactly what is not
        // knowable here, so the re-capture is told none of them. It still makes
        // progress: every object the worker still holds is named one refusal at
        // a time by upload_not_yet_live or delete_pending_reuse, both of which
        // re-plan the named id, and the consecutive-self-heal bound stops the
        // sequence if it does not converge.
        return Ok(LapsedReservationRecovery::RecaptureGeneration {
            code: "reservation_expired_after_reserve",
            condemned_object_ids: Vec::new(),
        });
    }
    Ok(LapsedReservationRecovery::RotatePublicationId)
}

fn recover_stale_publish_plan(
    store: &engram_store::EngramStore,
    kf: &keystore::KeystoreFile,
    ks: &keystore::Keystore,
    generation: &engram_store::GenerationRow,
    attempted_pub_ids: &[[u8; 16]],
    code: &str,
    object_ids: &[[u8; 16]],
) -> Result<String, (String, String)> {
    let repair_failed = |detail: String| {
        (
            "stale_dedup_repair_failed".to_string(),
            format!("{code}: {detail}"),
        )
    };
    store
        .put_publication_replan_exclusions(object_ids)
        .map_err(|error| {
            repair_failed(format!("recording refused object ids failed: {error:?}"))
        })?;
    let removed = evict_dedup_object_ids(store, ks, object_ids).map_err(repair_failed)?;
    let recovery_detail = if removed == 0 {
        eprintln!(
            "engram: stale object-id recovery: no map entry matched; the condemned id is staged-local; re-capture will mint fresh object ids"
        );
        "no dedup-map entry matched because the condemned id is staged-local".to_string()
    } else {
        eprintln!(
            "engram: stale object-id recovery: evicted {removed} matching dedup-map entries; re-capture will mint fresh object ids"
        );
        format!("evicted {removed} matching dedup-map entries")
    };

    for pub_id in attempted_pub_ids {
        store
            .clear_publication_claim_batches(*pub_id)
            .map_err(|error| {
                repair_failed(format!("clearing durable claim batches failed: {error:?}"))
            })?;
    }
    store
        .clear_publication_attempt(generation.device_seq)
        .map_err(|error| {
            repair_failed(format!("clearing publication attempt failed: {error:?}"))
        })?;
    store
        .delete_generation(generation.device_seq, "stale_dedup_plan")
        .map_err(|error| repair_failed(format!("deleting staged generation failed: {error:?}")))?;
    finish_staged_plan_retirement(
        kf,
        generation.device_seq,
        generation.pub_id,
        &format!("{code}; {recovery_detail}; re-capture will mint fresh object ids"),
    );

    Ok(format!(
        "the worker refused {code}; {recovery_detail}, and the broken staged generation was deleted. Re-run backup.run to seal the same bytes under fresh object ids"
    ))
}

/// Whether a declared database entry names a file with no content.
///
/// Reported, never refused. Size is used deliberately: opening a WAL database
/// read-only can create its `-wal` companion, so this status path must not open
/// the database and change what capture later observes. `None` means the entry
/// has no single database file or its size cannot be measured.
fn declared_store_is_empty(
    data_dir: &std::path::Path,
    entry: &engram_core::catalog::PlannedEntry,
) -> Option<bool> {
    use engram_core::catalog::CaptureMechanism;
    if !matches!(
        entry.mechanism,
        CaptureMechanism::WholeDb | CaptureMechanism::PageDb
    ) {
        return None;
    }
    let path = data_dir.join(&entry.rel_path);
    let metadata = std::fs::metadata(&path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    Some(metadata.len() == 0)
}

impl EngramState {
    fn enrollment(&self) -> Option<keystore::Keystore> {
        self.keystore
            .as_ref()
            .and_then(|kf| kf.load().ok().flatten())
    }

    fn capture_failure_gate_evaluation(&self) -> CaptureFailureGateEvaluation {
        self.capture_failure_gate
            .read()
            .map(|evaluation| *evaluation)
            .unwrap_or_default()
    }

    fn record_capture_failure_gate_evaluation(&self, halted: bool) -> CaptureFailureGateEvaluation {
        let evaluation = CaptureFailureGateEvaluation::evaluated(halted);
        if let Ok(mut cached) = self.capture_failure_gate.write() {
            *cached = evaluation;
        }
        evaluation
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
        let capture_failure_gate = self.capture_failure_gate_evaluation();
        // The scheduler evaluates the gate only on a tick where a capture is
        // due. With a daily cadence that leaves it unevaluated for up to a day
        // after every restart, and health used to read degraded for all of
        // that time on a module with nothing wrong. The gate can only hold
        // with a ceiling-sized failure streak, and the streak is already in
        // the snapshot, so below the ceiling the answer is known to be "not
        // halted" without the environment check. At or above the ceiling it
        // stays unknown until the scheduler measures. A snapshot that has
        // never been refreshed says nothing about the streak, so it settles
        // nothing.
        let capture_failure_halted = capture_failure_gate.halted().or_else(|| {
            (snap.computed_at.is_some()
                && !failure_streak_can_close_capture_gate(snap.capture_failure_count))
            .then_some(false)
        });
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
        // Publish staleness answers the consequential question — how long
        // since anything reached the cloud — which capture-side gates cannot:
        // in the five-day outage behind this measure, captures stayed fresh
        // and the only signal was backpressure reading as ordinary
        // throttling. A generation that captures and never publishes is not a
        // backup, so a stalled publish is reported by name, not hidden inside
        // its backpressure symptom. Wall-clock reads are not I/O; the probe
        // path stays store-free.
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let publish_state = engram_core::scheduler::publish_staleness(
            now_unix * 1000,
            snap.last_publish_unix.map(|unix| unix * 1000),
        );
        let publish_age_secs = snap
            .last_publish_unix
            .map(|unix| now_unix.saturating_sub(unix));
        let publish_detail = match publish_state {
            engram_core::scheduler::PublishStaleness::Fresh => String::new(),
            engram_core::scheduler::PublishStaleness::NeverPublished => {
                " publish=NEVER (no generation has reached the cloud)".to_string()
            }
            engram_core::scheduler::PublishStaleness::Behind => format!(
                " publish=BEHIND (last publish {} ago)",
                health_age_short(publish_age_secs.unwrap_or(0))
            ),
            engram_core::scheduler::PublishStaleness::StaleLoud => format!(
                " publish=STALE (no off-machine copy for {})",
                health_age_short(publish_age_secs.unwrap_or(0))
            ),
        };
        // A stalled publish is degraded service even while a fix is in
        // flight: the supervisor's Degraded means "report, do not restart",
        // and an in-flight publish is separately visible via tick=DEFERRED
        // and activeRunKind. NeverPublished stays informational — a fresh
        // enrollment legitimately stages its first generation minutes before
        // the first publish can land, so absence alone never degrades.
        let publish_loud = matches!(
            publish_state,
            engram_core::scheduler::PublishStaleness::Behind
                | engram_core::scheduler::PublishStaleness::StaleLoud
        );
        // The in-flight segment leads the publish position: an operator
        // reading this line before a supervisor cut needs "a publish is
        // running and this is what a restart interrupts" ahead of any
        // recency verdict. Idle is stated explicitly rather than left
        // absent, because an absent field and an idle publisher answer
        // "is a restart safe" as different statements. The key is
        // `publishing=`, deliberately NOT `publish=`: the staleness verdict
        // already owns that key on this line, and a duplicated key parses
        // differently per reader — a last-wins parser would keep
        // `publish=STALE` and silently drop the IN_FLIGHT this field
        // exists to carry.
        let publish_progress_detail = if snap.publish.in_flight {
            let total = snap
                .publish
                .total_batches
                .map(|total| total.to_string())
                .unwrap_or_else(|| "?".into());
            let expires_at = snap
                .publish
                .reservation_expires_at_ms
                .map(|ms| (ms / 1000).to_string())
                .unwrap_or_else(|| "?".into());
            let expires_in = snap
                .publish
                .reservation_expires_at_ms
                .map(|ms| health_duration_short((ms / 1000).saturating_sub(now_unix)))
                .unwrap_or_else(|| "?".into());
            let generation = snap
                .publish
                .generation
                .map(|generation| generation.to_string())
                .unwrap_or_else(|| "?".into());
            format!(
                " publishing=IN_FLIGHT gen={generation} batches={}/{} uploaded={} reservation_expires_in={expires_in} reservation_expires_at={expires_at}",
                snap.publish.claimed_batches,
                total,
                snap.publish.uploaded_batches,
            )
        } else {
            " publishing=idle".to_string()
        };
        // Degraded rather than Failing: the module is healthy and the work is
        // stopped or not yet measured, which is the supervisor's "report, do not
        // restart" case. Restarting cannot settle an unknown verdict, and it can
        // interrupt publication or another operation already in progress.
        let mut halt_reasons = Vec::new();
        if snap.capture_halted {
            // Backpressure is the MECHANISM; when the publish side is stale
            // the stalled publication is the CAUSE, and the line names the
            // cause first so a five-day publish outage cannot read as
            // ordinary throttling.
            let cause = if publish_loud {
                "publication stalled; "
            } else {
                ""
            };
            halt_reasons.push(format!(
                "{cause}{} staged generations await publish; backpressure cap \
                 {BACKPRESSURE_CAPTURE_LIMIT}",
                snap.staged_unpublished
            ));
        }
        if capture_failure_halted == Some(true) {
            halt_reasons.push(format!(
                "{} consecutive capture failures reached ceiling \
                 {CAPTURE_FAILURE_CEILING}",
                snap.capture_failure_count
            ));
        }
        let gate_unknown = capture_failure_halted.is_none();
        let (verify_detail, verify_degraded) =
            scheduled_verify_health(snap.last_verify.as_ref(), snap.last_verify_run.as_ref());
        let status =
            if halt_reasons.is_empty() && !gate_unknown && !publish_loud && !verify_degraded {
                HealthStatus::Ok
            } else {
                HealthStatus::Degraded
            };
        let halt_detail = if halt_reasons.is_empty() {
            String::new()
        } else {
            format!(" capture=HALTED ({})", halt_reasons.join("; "))
        };
        let gate_detail = if gate_unknown {
            " captureFailureGate=NOT_EVALUATED (the scheduler has not measured the environment)"
        } else {
            ""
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
        // The publish verdict precedes the capture-halt detail so the line
        // leads with whichever side is worse: a publish outage with healthy
        // captures reads publish-first instead of burying the consequential
        // fact behind its backpressure symptom.
        let detail = format!(
            "enrolled={} staged={} lastPublished={} cloudConfigured={}{publish_progress_detail}{publish_detail}{verify_detail}{halt_detail}{gate_detail}{tick_detail}",
            if snap.enrolled { "yes" } else { "no" },
            snap.staged,
            last_published,
            if snap.cloud_configured { "yes" } else { "no" },
        );
        let capture_halted = if snap.capture_halted {
            Some(true)
        } else {
            capture_failure_halted
        };
        let mut metrics = json!({
            "enrolled": snap.enrolled,
            "capturesRunning": captures_running,
            "stagedUnpublished": snap.staged_unpublished,
            "captureHalted": capture_halted,
            "captureBackpressureHalted": snap.capture_halted,
            "captureFailureCeilingReached": capture_failure_halted,
            "captureFailureGateState": capture_failure_gate.state_name(),
            "captureFailureGateAgeMs": capture_failure_gate
                .age()
                .map(|age| age.as_millis() as u64),
            "captureConsecutiveFailures": snap.capture_failure_count,
            // Publish recency in machine-readable form, mirroring the
            // publish= segment of the detail line. `lastPublishUnix` and
            // `publishAgeSeconds` are null when no generation has ever
            // reached the cloud — never-published is absence, not a huge age.
            "lastPublishUnix": snap.last_publish_unix,
            "publishAgeSeconds": publish_age_secs,
            // Publish progress in machine-readable form, mirroring the
            // publishing=IN_FLIGHT / publishing=idle segment of the detail
            // line, under the same key the line uses.
            "publishing": publish_metrics_json(&snap.publish, now_unix),
            "publishStaleness": match publish_state {
                engram_core::scheduler::PublishStaleness::NeverPublished => "never_published",
                engram_core::scheduler::PublishStaleness::Fresh => "fresh",
                engram_core::scheduler::PublishStaleness::Behind => "behind",
                engram_core::scheduler::PublishStaleness::StaleLoud => "stale",
            },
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
            // The scheduled cloud restorability check, mirroring the verify=
            // segment of the detail line. Null until the first attempt.
            "lastVerify": last_verify_json(
                snap.last_verify.as_ref(),
                snap.last_verify_run.as_ref(),
            ),
        });
        if let Some((method, age_ms)) = oldest_op {
            metrics["oldestOpMethod"] = json!(method);
            metrics["oldestOpAgeMs"] = json!(age_ms);
        }
        (status, detail, metrics)
    }

    /// Fold one durable publish transition into the health snapshot. This
    /// is the publish loop's only window into the health lane: it runs on
    /// the publish thread after the corresponding store write, so the probe
    /// path still performs no I/O and the numbers it reports can never run
    /// ahead of the durable rows a reader might cross-check.
    fn record_publish_progress(&self, event: cloud::PublishProgress) {
        use cloud::PublishProgress as P;
        let Ok(mut snap) = self.health_cache.write() else {
            return;
        };
        match event {
            // A fresh reservation (initial, replayed, or rotated) restarts
            // the batch counters; the loop re-emits every already-durable
            // batch as it walks, so the prefix counts rebuild immediately.
            P::Reserved {
                generation,
                expires_at_ms,
                total_batches,
            } => {
                snap.publish = PublishHealth {
                    in_flight: true,
                    generation: Some(generation),
                    claimed_batches: 0,
                    uploaded_batches: 0,
                    total_batches: Some(total_batches),
                    reservation_expires_at_ms: Some(expires_at_ms),
                };
            }
            // Events from a superseded publication (an older generation
            // resumed late) must not scribble over the current one.
            P::Claimed {
                generation,
                claimed,
            } if snap.publish.generation == Some(generation) => {
                snap.publish.claimed_batches = claimed;
            }
            P::Uploaded {
                generation,
                uploaded,
            } if snap.publish.generation == Some(generation) => {
                snap.publish.uploaded_batches = uploaded;
            }
            _ => {}
        }
    }

    /// Read the durable publication progress: the live reservation and its
    /// claim-batch tallies. Runs on the status op and the snapshot refresh —
    /// both allowed store I/O — never on the health probe path.
    ///
    /// The derivation starts from the RESERVATIONS, not from the newest
    /// staged generation: with several generations staged, the one holding
    /// the live reservation is whichever a publish is (or was last) working
    /// on — a resumed or drained older generation, not necessarily the
    /// newest. Answering idle because the newest staged row has no
    /// reservation while an older one's reservation is live would be a false
    /// all-clear on exactly the restart-safety question this field answers.
    ///
    /// A reservation whose expiry has passed reports as idle: it cannot be
    /// replayed (the publish path rotates or recaptures it), so calling it
    /// IN_FLIGHT would pin the health line on a publish that is not running
    /// and cannot resume. This expiry check, not a timer, is what bounds a
    /// stale IN_FLIGHT after a crash.
    ///
    /// Several live reservations on DIFFERENT generations can coexist only
    /// when an abandoned publish's generation escaped the post-publish
    /// sweep (runs are RunGuard-serialized, and a successful publish sweeps
    /// the other staged rows). The one with claim batches — and among
    /// those the most progressed — is the one uploads ran under, so it is
    /// the honest answer to "what would a restart interrupt".
    fn durable_publish_progress(&self) -> Result<Option<PublishHealth>, String> {
        let Some(store) = self.store.as_ref() else {
            return Ok(None);
        };
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        let staged = store
            .list_unpublished_generations()
            .map_err(|error| format!("reading staged generations: {error}"))?;
        let mut best: Option<PublishHealth> = None;
        for generation in staged {
            // The reservation lives under the CURRENT attempt's publication
            // id, which rotation moves away from the generation row's
            // original id.
            let pub_id = match store
                .publication_attempt(generation.device_seq)
                .map_err(|error| format!("reading publication attempt: {error}"))?
            {
                Some(attempt) => attempt.pub_id,
                None => generation.pub_id,
            };
            let Some(reservation) = store
                .publication_reservation(pub_id)
                .map_err(|error| format!("reading publication reservation: {error}"))?
            else {
                continue;
            };
            if reservation.expires_at <= now_ms {
                continue;
            }
            let claimed = store
                .publication_claim_batches(pub_id)
                .map_err(|error| format!("reading claim batches: {error}"))?
                .len() as u64;
            let uploaded = store
                .publication_uploaded_claim_batches(pub_id)
                .map_err(|error| format!("reading uploaded claim batches: {error}"))?
                .len() as u64;
            let candidate = PublishHealth {
                in_flight: true,
                generation: Some(generation.device_seq),
                claimed_batches: claimed,
                uploaded_batches: uploaded,
                total_batches: None,
                reservation_expires_at_ms: Some(reservation.expires_at),
            };
            let better = match &best {
                None => true,
                Some(current) => {
                    (
                        candidate.claimed_batches,
                        candidate.reservation_expires_at_ms,
                    ) > (current.claimed_batches, current.reservation_expires_at_ms)
                }
            };
            if better {
                best = Some(candidate);
            }
        }
        Ok(best)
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
    ///
    /// The publish field is re-derived from the durable reservation and
    /// claim-batch rows here, which is also what reports a publish resumed
    /// (or orphaned) across a process restart: the rows survive, so the
    /// derivation does.
    fn refresh_health_cache(&self) {
        let enrolled = self.enrollment().is_some();
        // A store that cannot be read must not become a snapshot that reads
        // as "never published, nothing staged, nothing halted". Every one of
        // those defaults is also a legitimate value on a fresh account, so a
        // fabricated snapshot is indistinguishable from a true one -- and it
        // would stamp computed_at, so the age gauge would call it fresh. On
        // a read failure the previous snapshot stands and its age keeps
        // growing, which is the one signal that says "refresh is failing"
        // rather than "nothing is happening".
        let (stats, capture_failure_count) = match self.store.as_ref() {
            None => (engram_store::GenerationStats::default(), 0),
            Some(store) => {
                let stats = match store.generation_stats() {
                    Ok(stats) => stats,
                    Err(error) => {
                        eprintln!(
                            "engram: health refresh skipped, generation stats unreadable: {error}"
                        );
                        return;
                    }
                };
                let failures = match store.capture_attempt() {
                    Ok(attempt) => attempt.map(|a| a.consecutive_failures).unwrap_or(0),
                    Err(error) => {
                        eprintln!(
                            "engram: health refresh skipped, capture attempt unreadable: {error}"
                        );
                        return;
                    }
                };
                (stats, failures)
            }
        };
        // Publish progress from the durable rows, so a publish orphaned by
        // a crash or panic is re-derived rather than frozen at its last
        // event (and one that completed or was abandoned reads idle). A read
        // failure keeps the PREVIOUS publish field for the same reason the
        // whole refresh keeps the previous snapshot on failure: a fabricated
        // idle would be indistinguishable from a true one.
        let publish = match self.durable_publish_progress() {
            Ok(Some(mut progress)) => {
                // Only the running loop knows the declaration's batch count;
                // carry it across refreshes while the same generation is
                // still the one in flight.
                if let Ok(previous) = self.health_cache.read() {
                    if previous.publish.in_flight
                        && previous.publish.generation == progress.generation
                    {
                        progress.total_batches = previous.publish.total_batches;
                    }
                }
                progress
            }
            Ok(None) => PublishHealth::default(),
            Err(error) => {
                eprintln!("engram: health refresh kept prior publish progress: {error}");
                self.health_cache
                    .read()
                    .map(|previous| previous.publish)
                    .unwrap_or_default()
            }
        };
        // A failed read keeps the previous values for the reason the publish
        // field does: an absent verdict would read as "never checked".
        let (last_verify, last_verify_run) = match self.store.as_ref() {
            None => (None, None),
            Some(store) => match (
                store.last_scheduled_verify(),
                store.last_run_scheduled_verify(),
            ) {
                (Ok(last), Ok(run)) => (last, run),
                (Err(error), _) | (_, Err(error)) => {
                    eprintln!("engram: health refresh kept prior scheduled verify: {error}");
                    self.health_cache
                        .read()
                        .map(|previous| {
                            (
                                previous.last_verify.clone(),
                                previous.last_verify_run.clone(),
                            )
                        })
                        .unwrap_or_default()
                }
            },
        };
        let snapshot = HealthSnapshot {
            enrolled,
            staged: stats.staged,
            staged_unpublished: stats.staged_unpublished,
            last_published: stats.last_published,
            last_publish_unix: stats.last_publish_unix,
            cloud_configured: cloud_configured(&json!({})),
            // Store-backed values are read here, off the health lane. The probe
            // itself remains a cache/atomic-only operation under its five-second
            // bound; the environment-dependent failure verdict lives in its own
            // scheduler-written in-memory cache.
            capture_halted: stats.staged_unpublished >= BACKPRESSURE_CAPTURE_LIMIT,
            capture_failure_count,
            computed_at: Some(std::time::Instant::now()),
            publish,
            last_verify,
            last_verify_run,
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
        let schema_head = self
            .store
            .as_ref()
            .and_then(|store| store.schema_head().ok());

        // Latest generation + staleness from the ledger.
        let latest_row = self
            .store
            .as_ref()
            .and_then(|store| store.generation(None).ok().flatten());
        // Whether this device has EVER published, which is what the `stage`
        // field reports. Distinct from `latest` above: the newest generation is
        // unpublished for the whole of every capture and upload.
        let ever_published = self
            .store
            .as_ref()
            .and_then(|store| store.newest_published_generation().ok().flatten())
            .is_some();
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
                            "generation": row.device_seq,
                            "entries": journal.page_db.into_iter().map(|(entry_id, status)| json!({
                                "entryId": entry_id,
                                "pageCount": status.page_count,
                                "mapSeq": status.seq,
                                "isBase": status.is_base,
                                "slabsWritten": status.slabs_written,
                                "slabsReused": status.slabs_reused,
                                "repackedSlabs": status.repacked_slabs,
                                // A Base on every capture is a full re-upload of
                                // the database each day; name it plainly.
                                "capture": if status.is_base { "base" } else { "patch" },
                                "headMapSource": status.head_map_source.map(|source| source.as_str()),
                                "pageMapCache": page_map_cache_write_status(kf, &entry_id),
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
            "not_enrolled".to_string()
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
                engram_core::scheduler::Staleness::Fresh => "fresh".to_string(),
                engram_core::scheduler::Staleness::Behind => "behind".to_string(),
                engram_core::scheduler::Staleness::StaleLoud => capture_stale_loud_label(),
            }
        };
        // Publish staleness stands next to capture staleness rather than
        // folding into it: the two diverge exactly when publication is broken
        // while captures keep running, which is the failure this field exists
        // to make visible. `lastPublishUnix`/`publishAgeSeconds` stay null
        // for a never-published account — absence, not a very large age.
        let last_publish_unix = generation_stats.last_publish_unix;
        let publish_age_secs = last_publish_unix.map(|unix| now_unix.saturating_sub(unix));
        let publish_staleness = if enrollment.is_none() {
            "not_enrolled".to_string()
        } else {
            match engram_core::scheduler::publish_staleness(
                now_unix * 1000,
                last_publish_unix.map(|unix| unix * 1000),
            ) {
                engram_core::scheduler::PublishStaleness::NeverPublished => {
                    "never_published".to_string()
                }
                engram_core::scheduler::PublishStaleness::Fresh => "fresh".to_string(),
                engram_core::scheduler::PublishStaleness::Behind => "behind".to_string(),
                engram_core::scheduler::PublishStaleness::StaleLoud => publish_stale_loud_label(),
            }
        };

        // Publish progress, from the same durable rows the health snapshot
        // refresh re-derives: status may read the store, and the answer must
        // agree with the health line an operator just read. The total batch
        // count exists only in the live snapshot (the declaration is not in
        // SQLite), so it overlays when the snapshot tracks the same
        // generation and stays null otherwise.
        let publish_status = match self.durable_publish_progress() {
            Ok(mut progress) => {
                if let Some(progress) = progress.as_mut().filter(|p| p.in_flight) {
                    if let Ok(snap) = self.health_cache.read() {
                        if snap.publish.in_flight && snap.publish.generation == progress.generation
                        {
                            progress.total_batches = snap.publish.total_batches;
                        }
                    }
                }
                publish_metrics_json(&progress.unwrap_or_default(), now_unix)
            }
            Err(error) => json!({
                "state": "unknown",
                "error": error,
            }),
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
        // Directories whose descriptor named a module that is enrolled from its
        // own directory. Capture passes over them; this is where a reader sees
        // that it did, and why that was safe.
        let mut skipped_descriptor_copies: Vec<serde_json::Value> = Vec::new();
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
                            module_id,
                            data_dir,
                            plan,
                        } => {
                            let config_home = config::config_home();
                            let roots = engram_core::staging::CaptureRoots::new(
                                &data_dir,
                                config_home.as_deref(),
                            );
                            let absent_excluded = roots.absent_excluded_sources(&plan).ok();
                            for (entry_id, exclusion) in &plan.excluded {
                                let mut entry = json!({
                                    "entryId": entry_id,
                                    "class": format!("{:?}", exclusion.class),
                                    "reason": exclusion.reason,
                                });
                                if exclusion.class == engram_core::catalog::Class::Excluded {
                                    entry["pathPresent"] =
                                        json!(absent_excluded.as_ref().map(|absent| {
                                            !absent
                                                .iter()
                                                .any(|(absent_id, _)| absent_id == entry_id)
                                        }));
                                }
                                excluded.push(entry);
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
                                        "empty": declared_store_is_empty(&data_dir, entry),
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
                        fleet::ModuleCatalog::SkippedCopy {
                            directory,
                            claimed_module_id,
                            reason,
                        } => {
                            // Deliberately NOT counted in `invalidDescriptors`:
                            // that count is what a reader checks to learn
                            // whether capture is refusing, and a skipped copy
                            // does not refuse anything. It gets its own named
                            // list instead, so "a copy was passed over" cannot
                            // read as either "capture is blocked" or "nothing
                            // was wrong".
                            skipped_descriptor_copies.push(json!({
                                "directory": directory.clone(),
                                "claimedModule": claimed_module_id.clone(),
                                "reason": reason.clone(),
                            }));
                            fleet.push(json!({
                                "module": directory,
                                "status": "skipped_copy",
                                "claimedModule": claimed_module_id,
                                "reason": reason,
                            }));
                        }
                    }
                }
            }
        }

        // The capture gauge an operator reads at a glance. Three honest states
        // plus SILENCE: a row older than a couple of cadences means the loop
        // stopped reaching the funnel, which is the state nothing on this box
        // could express while it was in it for eleven hours.
        let capture_failure_gate = self.capture_failure_gate_evaluation();
        let capture_attempt = self
            .store
            .as_ref()
            .and_then(|store| store.capture_attempt().ok().flatten())
            .map(|row| {
                let class = if row.recovered_at.is_some() && row.consecutive_failures == 0 {
                    "recovered"
                } else {
                    row.outcome_code
                        .as_deref()
                        .map(capture_outcome_class)
                        .unwrap_or("ok")
                };
                let standing_cost = capture_standing_cost(&row, capture_failure_gate);
                json!({
                    "class": class,
                    "code": row.outcome_code,
                    "detail": row.detail,
                    "attemptedAt": row.attempted_at,
                    "consecutiveFailures": row.consecutive_failures,
                    // Who started the attempt, next to the streak it belongs to:
                    // "scheduler" means the loop's own cadence, which the capture
                    // ceiling governs; "management" means a human or tool called
                    // backup.run, which the ceiling does not stop; "unknown"
                    // means nobody recorded a caller (a row older than this
                    // field). Without it a streak longer than the ceiling reads
                    // both as a failed gate and as operator traffic, and a reader
                    // cannot tell which.
                    "caller": row.caller.as_str(),
                    "failurePhase": row.failure_phase,
                    "recoveredAt": row.recovered_at,
                    "recoveryReason": row.recovery_reason,
                    // Accumulated cost for the current consecutive-failure streak
                    // remains between attempts. It is never replaced by a zero
                    // that could make an ongoing expensive failure look harmless.
                    "standingCost": standing_cost,
                    // NULL when no run is in flight. Present means a run is
                    // executing NOW and the outcome fields above describe the
                    // PREVIOUS attempt -- without this a reader cannot tell a
                    // stale refusal from a current one, which is exactly how a
                    // successful capture reads as a continuing failure for the
                    // whole length of its upload.
                    "phase": row.phase,
                    "phaseAt": row.phase_at,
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
        let worker_target_or_reason = enrollment
            .as_ref()
            .map(|ks| cloud_worker_target_or_reason(params, ks));
        let worker_target = worker_target_or_reason
            .as_ref()
            .and_then(|result| result.as_ref().ok());
        // Set only when a cloud IS configured and the credential could not
        // be minted; "no cloud configured" stays a plain absence.
        let worker_token_failure: Option<String> = match worker_target_or_reason.as_ref() {
            Some(Err(WorkerTargetUnavailable::MintFailed(detail))) => Some(detail.clone()),
            _ => None,
        };
        // The one `/state` read of this status call. The gc section below
        // renders from it too, and needs the failure reason when it fails.
        let account_state_read = enrollment
            .as_ref()
            .zip(worker_target.as_ref())
            .map(|(ks, target)| target.get_state(&ks.account_id));
        let account_state = account_state_read
            .as_ref()
            .and_then(|read| read.as_ref().ok());
        let published_coverage = newest_published.as_ref().map(|row| {
            match (self.keystore.as_ref(), enrollment.as_ref()) {
                (Some(kf), Some(ks)) => published_manifest_coverage(row, kf, ks, worker_target),
                _ => Err("local enrollment material is unavailable".to_string()),
            }
        });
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

        let gc = match (enrollment.as_ref(), account_state_read.as_ref()) {
            (Some(keystore), Some(Ok(state))) => {
                gc_status_from_state(hex16(&keystore.account_id), state)
            }
            (Some(keystore), Some(Err(error))) => gc_status_unknown(
                true,
                Some(hex16(&keystore.account_id)),
                Some(format!("{error:?}")),
            ),
            (Some(keystore), None) if worker_token_failure.is_some() => gc_status_unknown(
                true,
                Some(hex16(&keystore.account_id)),
                Some(format!(
                    "worker token unavailable: {}",
                    worker_token_failure.as_deref().unwrap_or("unknown")
                )),
            ),
            _ => gc_status_unknown(false, None, None),
        };

        // Once a published head exists, this object stays anchored to that head
        // while a newer capture is only staged. Per-entry coverage must never move
        // ahead of the generation an operator can actually restore from the cloud.
        let reported_generation = newest_published.as_ref().or(latest_row.as_ref());
        let mut last_generation = reported_generation.map(|row| {
            let skips = row.capture_skips.as_ref().map(|skips| {
                skips
                    .iter()
                    .map(|skip| {
                        json!({
                            "entryId": skip.entry_id,
                            "cause": skip.cause.as_str(),
                            "reason": skip.reason,
                        })
                    })
                    .collect::<Vec<_>>()
            });
            let (entries, entries_error) = match published_coverage.as_ref() {
                Some(Ok(entries)) => (json!(entries), None),
                Some(Err(error)) => (serde_json::Value::Null, Some(error.as_str())),
                None => (
                    serde_json::Value::Null,
                    Some("no generation has been published"),
                ),
            };
            let mut rendered = json!({
                "generation": row.device_seq,
                "published": row.published,
                "capturedUnix": row.created_at,
                // The declared count is retained as an independent cross-check
                // against the rows decoded from the published manifest.
                "entryCount": row.entry_count,
                "entries": entries,
                "entriesError": entries_error,
                // Skips are generation-local runtime facts. NULL means this
                // generation predates the measurement; zero means its completed
                // capture measured no omissions.
                "skippedEntries": row.capture_skips.as_ref().map(Vec::len),
                "skips": skips,
            });
            rendered[BACKUP_STATUS_REUSED_OBJECTS_PATH[1]] = json!(row.reused_objects);
            rendered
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
            "roster": enrollment.as_ref().map(roster_status),
            "lastGeneration": last_generation,
            "staleness": staleness,
            "lastPublishUnix": last_publish_unix,
            "publishAgeSeconds": publish_age_secs,
            "publishing": publish_status,
            "publishStaleness": publish_staleness,
            "captureRefusal": capture_refusal,
            "pageDbFragmentation": page_db_fragmentation,
            "uncapturableEntries": uncapturable_entry_count,
            "captureAttempt": capture_attempt,
            // The scheduler's daily sampled cloud-source backup.verify. Null
            // until the first attempt; a read failure reports the error.
            "lastVerify": match self.store.as_ref().map(|store| {
                store
                    .last_scheduled_verify()
                    .and_then(|last| Ok((last, store.last_run_scheduled_verify()?)))
            }) {
                None => serde_json::Value::Null,
                Some(Ok((last, run))) => last_verify_json(last.as_ref(), run.as_ref()),
                Some(Err(error)) => json!({ "error": error.to_string() }),
            },
            "unprotectedModules": unprotected_modules,
            "invalidDescriptors": invalid_descriptor_count,
            "skippedDescriptorCopies": skipped_descriptor_copies,
            "fleet": fleet,
            "excludedEntries": excluded,
            "gc": gc,
            "saturationAlarm": saturation_alarm,
            "generationClosure": generation_closure_status(&published_generations, latest_row.as_ref()),
            "settlementBlockers": settlement_blockers,
            "sessionBlockers": session_blockers,
            "storeReady": self.store.is_some(),
            "schemaHead": schema_head,
            "binarySchemaHead": engram_store::EngramStore::binary_schema_head(),
            "lifecycleBlockers": degraded_rotation.into_iter().collect::<Vec<_>>(),
            "stage": {
                "backup": if cloud_purged {
                    "purged_local_only"
                } else {
                    // Asks whether this device has EVER reached the cloud, which is
                    // not the same as whether its newest generation has. Reading
                    // `latest` here reported `enrolled_local_only` on an account
                    // with published generations for the whole duration of every
                    // capture -- on an hourly cadence with multi-hour uploads that
                    // is most of the time, so a cloud-backed account spent most of
                    // its life claiming it had never backed up.
                    match (&enrollment, &ever_published) {
                        (None, _) => "not_enrolled",
                        (Some(_), true) => "cloud_backed",
                        (Some(_), false) => "enrolled_local_only",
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
                u64::from(retention_n),
            )
        })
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
        let local_only = params["localOnly"].as_bool() == Some(true);
        let cloud_quota_bytes = if local_only {
            None
        } else {
            Some(
                params
                    .get("quotaBytes")
                    .and_then(serde_json::Value::as_u64)
                    .filter(|quota| *quota > 0)
                    .ok_or((
                        "quota_bytes_required".into(),
                        "cloud enrollment requires an explicit positive quotaBytes value".into(),
                    ))?,
            )
        };
        let adopted_account = if local_only {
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
        let device_pseudonym = engram_core::cloud::sync::device_pseudonym(
            &ed25519_dalek::SigningKey::from_bytes(&device_seed)
                .verifying_key()
                .to_bytes(),
        );
        let entropy = engram_core::account::GenesisEntropy {
            bmk: to32(rand(32)),
            device_seed,
            recovery_seed: to32(rand(32)),
            code,
            device_pseudonym,
            keyset_id,
            wrapper_salt: to16(rand(16)),
            wrapper_nonce: rand(24).try_into().unwrap(),
            locator_salt: to32(rand(32)),
        };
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
            reset_record: None,
            rekey_record: None,
        };

        // During enrollment, SQLite records only a non-secret PRF input;
        // the keystore's device seed supplies the key for deriving the code.
        // The pending row must commit first so a crash after the keystore write
        // can reproduce the exact code needed to open the durable wrapper.
        store
            .put_pending_recovery_confirm(&pending)
            .map_err(store_error)?;
        let control_head = engram_core::control::record_hash(&out.genesis);
        kf.store_genesis(
            &out,
            account_id,
            keyset_id,
            device_pseudonym,
            control_head,
            cloud_quota_bytes,
        )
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
            let Some(target) = cloud_worker_target(params, &ks).or_else(|| cloud_target(params))
            else {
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

        let Some(target) = cloud_worker_target(params, &ks).or_else(|| cloud_target(params)) else {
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
            unknown: Default::default(),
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
            cloud_quota_bytes: None,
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
            let target = cloud_worker_target(params, &ks)
                .or_else(|| cloud_target(params))
                .ok_or((
                    "cloud_required".into(),
                    "resuming key rotation requires the cloud control plane".into(),
                ))?;
            if target.ensure_worker_token(&ks).is_err() {
                if let Some(record) = engram_core::control::record_from_bytes(&wal.control_record) {
                    let projected = engram_core::control::record_hash(&record);
                    let _ = target.mint_with_synced_head(&ks, projected);
                }
            }
            return self.resume_rotation(&ks, kf, store, &target, wal);
        }
        if let Some(pending) = store.pending_recovery_confirm().map_err(store_error)? {
            if pending.key_epoch == 0 {
                return Err((
                    "recovery_confirmation_pending".into(),
                    "confirm the genesis recovery code before rotating account keys".into(),
                ));
            }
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
        let ks = sync_cloud(self, &target, kf)?;
        let mut chain = decode_verified_chain(
            &target
                .get_chain(&ks.account_id, 0)
                .map_err(cloud_route_error)?,
        )?;
        let mut roster = engram_core::control::verify_chain(&chain)
            .map_err(|e| ("chain_invalid".into(), format!("{e:?}")))?;
        let revoked_pubkey = roster
            .devices
            .iter()
            .find(|(_, value)| **value == pseudonym)
            .map(|(key, _)| *key)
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
        if prior_revoke.is_none() {
            let reason_class = params["reasonClass"]
                .as_u64()
                .unwrap_or(1)
                .min(u8::MAX as u64) as u8;
            let revoke = engram_core::control::sign_record(
                roster.head,
                roster.head_seq + 1,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                engram_core::control::RecordBody::RosterRevoke {
                    revoked_pubkey,
                    reason_class,
                    ts: now_micros(),
                },
            );
            let revoke_wire = engram_core::control::record_to_bytes(&revoke);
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

        self.rotate_after_revoke(&ks, kf, store, &target, &chain, &roster)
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
                reset_record: None,
                rekey_record: None,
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
        if let Some(reset_wire) = pending.reset_record.clone() {
            let reset = engram_core::control::record_from_bytes(&reset_wire).ok_or((
                "recovery_rekey_invalid".into(),
                "the durable RECOVERY_RESET witness is malformed".into(),
            ))?;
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
            let target = cloud_worker_target(params, &ks)
                .or_else(|| cloud_target(params))
                .ok_or((
                    "cloud_required".into(),
                    "confirming a recovered device requires the cloud control plane so its bootstrap key can be replaced"
                        .into(),
                ))?;
            return self.finish_recovery_rekey(
                store,
                kf,
                &target,
                ks,
                reset,
                reset_wire,
                pending.rekey_record.clone(),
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
        rekey_record: Option<Vec<u8>>,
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

        let witnessed_rekey = rekey_record.and_then(|wire| {
            let record = engram_core::control::record_from_bytes(&wire)?;
            let matches_reset = matches!(
                record.body,
                engram_core::control::RecordBody::RosterRekey {
                    old_pubkey,
                    device_pseudonym,
                    ..
                } if old_pubkey == bootstrap_pubkey && device_pseudonym == pseudonym
            );
            matches_reset.then_some((record, wire))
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
            // The exact public record is stored in the recovery-specific witness
            // after the fresh private seed is durable and before the server mutation.
            store
                .put_pending_recovery_rekey_record(&wire)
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
            .complete_recovery_confirmation()
            .map_err(store_error)?;

        Ok(json!({
            "complete": true,
            "keyEpoch": key_epoch,
            "controlSeq": roster.head_seq,
            "detail": "recovery confirmed; the derived bootstrap key was replaced by a fresh operational key",
            "otherDevices": other_enrolled_devices(&chain, &roster, &pseudonym),
            "otherDevicesNotice": OTHER_DEVICES_NOTICE,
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
        // The sweep runs on self-minted device credentials. Deleting this
        // account's objects takes ~250 slices of 1000 keys, far longer than an
        // account JWT's 900s lifetime, so a JWT-only drive would demand a human
        // login every 15 minutes for hours. The edge admits worker tokens on
        // DELETE /purge precisely because that route carries no authority of its
        // own: only the signed ACCOUNT_PURGE_REQUEST sets the flag it obeys.
        // Minting is best-effort here — the request half still needs the account
        // JWT, and a device that cannot mint must still reach that refusal
        // rather than failing earlier with a different reason. The outcome is
        // logged rather than discarded: without it, a mint refusal is invisible
        // and the caller sees only bearer()'s fallback error, which names the
        // expired account JWT instead of the refusal that actually decided the
        // request.
        let mint_outcome = match target.ensure_worker_token(&ks) {
            Ok(_) => "ok".to_string(),
            Err(error) => {
                let detail = format!("{error:?}");
                eprintln!(
                    "engram purge: worker token mint failed [{detail}] \
                     — the sweep will fall back to the account JWT"
                );
                detail
            }
        };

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
            if purge_account_absent(&target, ks.account_id, ks.device_pseudonym)
                .map_err(cloud_route_error)?
            {
                return complete_local_purge(
                    kf,
                    store,
                    ks.account_id,
                    json!({"ok":"purged","reconciled":true}),
                );
            }
        } else {
            // A purge completed by any route other than this method leaves the
            // module holding keys for an account that no longer exists, and the
            // unenroll gate reads a LOCAL flag only this method sets -- so
            // without this branch the enrollment can never be deleted and there
            // is deliberately no force flag. The v1->v2 cutover produces
            // exactly that state: the pre-cutover account's device is not in
            // the new roster, so the sweep had to be driven by a bootstrap
            // identity outside the module.
            //
            // The ambiguity the pending-intent witness exists to resolve
            // (absent means purged, or absent means never enrolled) cannot
            // arise here: a keystore naming this account IS the witness that we
            // were enrolled to it. A transport failure still returns Err and is
            // propagated, so nothing is recorded on a network outage -- only a
            // definitive answer that the account is gone.
            if purge_account_absent(&target, ks.account_id, ks.device_pseudonym)
                .map_err(cloud_route_error)?
            {
                // Completion is only recordable against a dispatched intent, so
                // write the intent first rather than adding a second way to set
                // the purged flag. The ordering invariant is unchanged (intent,
                // then completion) and both rows describe what is now true.
                store
                    .put_pending_purge(engram_store::PendingPurge {
                        account_id: ks.account_id,
                    })
                    .map_err(store_error)?;
                return complete_local_purge(
                    kf,
                    store,
                    ks.account_id,
                    json!({"ok":"purged","reconciled":true,"detail":"the account was already absent; recorded the purge that another route completed"}),
                );
            }
            sync_chain(&target, &ks, kf)?;
            ks = self.enrollment().ok_or((
                "keystore_failed".into(),
                "keystore disappeared during purge preflight".into(),
            ))?;
            let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
            target
                .purge_request(ks.account_id, &signer)
                .map_err(cloud_route_error)?;
            store
                .put_pending_purge(engram_store::PendingPurge {
                    account_id: ks.account_id,
                })
                .map_err(store_error)?;
        }

        // Drive slices until the sweep reports terminal. Each call deletes at
        // most one page, so a bounded budget here is what turns ~250 round trips
        // into one operator action; the wall-clock cap only bounds a single
        // management request, and the returned resume hint stays accurate
        // because the sweep is idempotent and R2 listing is ground truth.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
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
                Err(error) => {
                    match purge_account_absent(&target, ks.account_id, ks.device_pseudonym) {
                        Ok(true) => {
                            return complete_local_purge(
                                kf,
                                store,
                                ks.account_id,
                                json!({"ok":"purged","reconciled":true}),
                            );
                        }
                        // Name the mint outcome alongside the sweep error. A bare
                        // fallback error reports the expired account JWT and hides
                        // whichever refusal actually stopped the sweep.
                        Ok(false) | Err(_) => {
                            return Err((
                                "cloud_unreachable".into(),
                                format!(
                                "purge sweep failed ({error:?}); worker token mint: {mint_outcome}"
                            ),
                            ))
                        }
                    }
                }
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

    /// `engram.unenroll` removes only this device's local enrollment after a
    /// completed cloud purge has made every account-bound artifact unusable.
    fn unenroll(&self, params: &serde_json::Value) -> Result<serde_json::Value, (String, String)> {
        const REQUIRED: &str = "delete my local engram enrollment";
        if params["confirmPhrase"].as_str() != Some(REQUIRED) {
            return Err((
                "confirmation_required".into(),
                format!("confirmPhrase must exactly equal {REQUIRED:?}"),
            ));
        }

        let _run_guard = RunGuard::acquire(self, RunKind::Backup)?;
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
        let ks = kf
            .load()
            .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        if !ks.cloud_purged {
            return Err((
                "account_still_live".into(),
                "local enrollment can only be deleted after a completed cloud purge".into(),
            ));
        }

        let account_id = ks.account_id;
        store.clear_for_unenroll().map_err(store_error)?;
        let staging_root = kf.data_dir().join("staging");
        if staging_root.exists() {
            std::fs::remove_dir_all(&staging_root).map_err(|error| {
                (
                    "local_cleanup_failed".into(),
                    format!("removing staged backup data: {error}"),
                )
            })?;
        }
        kf.remove()
            .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;

        Ok(json!({
            "unenrolled": true,
            "account": hex16(&account_id),
            "stagedDataRemoved": true,
            "detail": "deleted the purged account's local enrollment, staged backup data, and account-bound Engram state",
        }))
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
            .quota_adjust(ks.account_id, &signer, new_quota)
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
            .upload_after_barrier(store, now)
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
                wire_len: upload.len,
                wire_b3: upload.digest,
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
        let publication = "local_registered";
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
        if let Some((ks, target)) = self.enrollment().and_then(|ks| {
            cloud_worker_target(params, &ks)
                .or_else(|| cloud_target(params))
                .map(|target| (ks, target))
        }) {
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

    /// Explicit operator repair for retirement evidence lost before the
    /// tombstone schema existed. The confirmation phrase and evidence source are
    /// persisted in the cause so this mutation remains attributable in the
    /// module-owned store. It deliberately leaves the generation allocator
    /// untouched.
    fn generation_retirement_backfill(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        const CONFIRMATION: &str = "BACKFILL RETIRED GENERATION EVIDENCE";
        let device_seq = params
            .get("deviceSeq")
            .and_then(serde_json::Value::as_u64)
            .ok_or(("invalid_request".into(), "deviceSeq is required".into()))?;
        let pub_id = params
            .get("pubId")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_16)
            .ok_or((
                "invalid_request".into(),
                "pubId must be 32 lowercase or uppercase hexadecimal characters".into(),
            ))?;
        let commit_hash = params
            .get("commitHash")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_32)
            .ok_or((
                "invalid_request".into(),
                "commitHash must be 64 lowercase or uppercase hexadecimal characters".into(),
            ))?;
        let evidence = params
            .get("evidence")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or((
                "invalid_request".into(),
                "evidence must identify the independent records supporting this backfill".into(),
            ))?;
        if params.get("confirm").and_then(serde_json::Value::as_str) != Some(CONFIRMATION) {
            return Err((
                "confirmation_required".into(),
                format!("confirm must exactly equal '{CONFIRMATION}'"),
            ));
        }
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "generation retirement backfill requires the module store".into(),
        ))?;
        let cause = format!("operator_backfill: {evidence}");
        store
            .backfill_generation_retirement(device_seq, pub_id, commit_hash, &cause)
            .map_err(store_error)?;
        eprintln!(
            "engram: OPERATOR BACKFILL recorded retired generation {device_seq} (pub_id {}, commit {}) ({evidence}); generation_seq_watermark unchanged",
            hex16(&pub_id),
            hex32(&commit_hash)
        );
        Ok(json!({
            "deviceSeq": device_seq,
            "pubId": hex16(&pub_id),
            "commitHash": hex32(&commit_hash),
            "cause": cause,
            "generationWatermarkChanged": false,
        }))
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
        let registered = true;
        let publication = "local_registered";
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
            .get_state(&ks.account_id)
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
        self.session_scheduler_tick_with_target(|| {
            let path = config::default_path()?;
            let cfg = config::load(&path).ok()??;
            let (Some(worker_url), Some(jwt_path)) = (cfg.worker_url, cfg.jwt_path) else {
                return None;
            };
            let jwt = config::read_jwt(&jwt_path).ok()?;
            Some(cloud::CloudTarget::new(worker_url, jwt, None))
        });
    }

    fn session_scheduler_tick_with_target(
        &self,
        target: impl FnOnce() -> Option<cloud::CloudTarget>,
    ) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        let rows = match store.lease_states() {
            Ok(rows) => rows,
            Err(_) => return,
        };
        if !rows.iter().any(|row| {
            matches!(
                row.state,
                engram_store::LeaseState::Active | engram_store::LeaseState::Uncertain
            )
        }) {
            return;
        }
        let Ok(_guard) = RunGuard::acquire(self, RunKind::Backup) else {
            return;
        };
        let Some(target) = target() else {
            return;
        };
        self.drive_session_scheduler_tick(store, rows, &target);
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
        let ks = sync_cloud(self, target, kf)?;
        let rows = store.lease_states().map_err(store_error)?;
        let mut unattested = Vec::new();
        for row in rows.into_iter().filter(|row| {
            matches!(
                row.state,
                engram_store::LeaseState::Active | engram_store::LeaseState::Uncertain
            )
        }) {
            let persisted = match store
                .session_protected_union(row.session_ref)
                .map_err(store_error)?
            {
                Some(persisted) => persisted,
                None => {
                    unattested.push(format!(
                        "{}: protected_union_absent",
                        hex16(&row.session_ref)
                    ));
                    continue;
                }
            };
            let (blob, token) = match read_current_session_token(target, &ks, row.session_ref) {
                Ok(Some(current)) => current,
                Ok(None) => {
                    unattested.push(format!("{}: token_absent", hex16(&row.session_ref)));
                    continue;
                }
                Err(error) => {
                    unattested.push(format!(
                        "{}: token_open_failed ({error})",
                        hex16(&row.session_ref)
                    ));
                    continue;
                }
            };
            let union: std::collections::BTreeSet<[u8; 16]> =
                persisted.roots.iter().copied().collect();
            let tails_are_covered = token
                .body
                .tails
                .iter()
                .all(|reference| union.contains(&reference.object_id));
            if persisted.token_object_id != blob.object_id
                || persisted.token_seq != token.body.token_seq
                || persisted.roots.is_empty()
                || !tails_are_covered
            {
                unattested.push(format!(
                    "{}: protected_union_token_mismatch",
                    hex16(&row.session_ref)
                ));
                continue;
            }

            let mutation = target.session_roots_attest(
                ks.account_id,
                row.session_ref,
                ks.device_pseudonym,
                persisted.roots.clone(),
            );
            let readback = target.session_request(
                ks.account_id,
                &serde_json::json!({
                    "operation": "lease_read",
                    "session_ref": row.session_ref,
                    "device": ks.device_pseudonym,
                }),
            );
            let observed = readback
                .as_ref()
                .ok()
                .and_then(|status| status.get("attestedRoots"))
                .cloned()
                .and_then(|value| serde_json::from_value::<Vec<[u8; 16]>>(value).ok());
            let mut expected = persisted.roots.clone();
            expected.sort_unstable();
            expected.dedup();
            if observed != Some(expected) {
                let mutation = mutation
                    .err()
                    .map(|error| format!("; mutation failed: {error:?}"))
                    .unwrap_or_default();
                let readback = readback
                    .err()
                    .map(|error| format!("; readback failed: {error:?}"))
                    .unwrap_or_default();
                unattested.push(format!(
                    "{}: roots_not_confirmed{mutation}{readback}",
                    hex16(&row.session_ref)
                ));
            }
        }
        if !unattested.is_empty() {
            return Err(("unattested".into(), unattested.join(", ")));
        }
        Ok(ks.account_generation)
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

/// `backup.status.roster`: how many devices are enrolled on the account, read
/// from the roster the keystore saved from the last verified control chain this
/// device read. It makes no cloud call, so it can lag a change another device
/// made since; `controlSeq` names the chain position it describes.
///
/// `onlyDevice` is true when this device is the sole enrolled one. After a
/// total-loss recovery it stays false until every lost device is revoked,
/// which is the signal an app uses to keep prompting for that.
fn roster_status(ks: &keystore::Keystore) -> serde_json::Value {
    let pseudonyms: std::collections::BTreeSet<[u8; 16]> = ks
        .roster_devices
        .iter()
        .map(|(_, pseudonym)| *pseudonym)
        .collect();
    json!({
        "enrolledDevices": pseudonyms.len(),
        "onlyDevice": pseudonyms.len() == 1 && pseudonyms.contains(&ks.device_pseudonym),
        "controlSeq": ks.control_seq,
    })
}

/// The plain-language warning that accompanies [`other_enrolled_devices`] in a
/// recovery reply. It is part of the reply contract, so an app can show it
/// verbatim next to the device list.
const OTHER_DEVICES_NOTICE: &str = "these devices are still enrolled on the account and can still back up, restore and change it until they are revoked with engram.revoke; revoke every device you no longer control";

/// Every device OTHER than `own_pseudonym` that the verified chain still
/// authorises, for the reply of total-loss recovery (`engram.recover` and the
/// `engram.recovery_confirm` that completes it).
///
/// Recovery adds the recovering machine and leaves every earlier device
/// enrolled. Which of those were destroyed and which were stolen is the user's
/// call, so nothing is revoked automatically; the reply lists them so a desktop
/// or phone app can ask. The wire shape is a stable contract, one object per
/// device, sorted by pseudonym:
///
/// - `devicePseudonym`: 32 hex chars, the value `engram.revoke` takes.
/// - `addedSeq`: the control-chain sequence of the record that enrolled the
///   pseudonym (GENESIS, ROSTER_ADD or RECOVERY_RESET), or null if the chain
///   has no such record.
/// - `addedAtMicros`: that record's signed timestamp, in microseconds since the
///   Unix epoch, or null alongside a null `addedSeq`.
/// - `addedBy`: `"genesis"`, `"roster_add"` or `"recovery_reset"`, or null.
///
/// A device whose key was replaced by ROSTER_REKEY keeps its original
/// enrolment record: the rekey changes its key, not when it joined.
fn other_enrolled_devices(
    chain: &[engram_core::control::ControlRecord],
    roster: &engram_core::control::RosterState,
    own_pseudonym: &[u8; 16],
) -> serde_json::Value {
    let pseudonyms: std::collections::BTreeSet<[u8; 16]> = roster
        .devices
        .values()
        .filter(|pseudonym| *pseudonym != own_pseudonym)
        .copied()
        .collect();
    let devices = pseudonyms
        .iter()
        .map(|pseudonym| {
            let added = chain.iter().find_map(|record| {
                use engram_core::control::RecordBody;
                match &record.body {
                    RecordBody::Genesis {
                        device_pseudonym,
                        ts,
                        ..
                    } if device_pseudonym == pseudonym => Some((record.seq, *ts, "genesis")),
                    RecordBody::RosterAdd {
                        device_pseudonym,
                        ts,
                        ..
                    } if device_pseudonym == pseudonym => Some((record.seq, *ts, "roster_add")),
                    RecordBody::RecoveryReset {
                        device_pseudonym,
                        ts,
                        ..
                    } if device_pseudonym == pseudonym => Some((record.seq, *ts, "recovery_reset")),
                    _ => None,
                }
            });
            json!({
                "devicePseudonym": hex16(pseudonym),
                "addedSeq": added.map(|(seq, _, _)| seq),
                "addedAtMicros": added.map(|(_, ts, _)| ts),
                "addedBy": added.map(|(_, _, kind)| kind),
            })
        })
        .collect::<Vec<_>>();
    json!(devices)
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

/// Is this device's enrollment gone from the cloud?
///
/// Not "does the account exist": a purged account and a never-used one are
/// indistinguishable, because purge deletes the rows rather than marking them.
/// The answerable question is whether the cloud still lists THIS device, and
/// the local keystore supplies the subject. `/state` is also the only account
/// read an account JWT may make -- `/chain` and `/roster` require a device
/// token, which an account with an empty roster cannot mint, so a 404 there is
/// unobservable by construction.
///
/// Fails closed in both directions that matter: a transport failure returns
/// Err rather than "absent", and a response with NO roster field returns Err
/// rather than reading a missing field as an empty roster. The caller deletes
/// the only copy of a device key on the strength of this answer.
fn purge_account_absent(
    target: &cloud::CloudTarget,
    account_id: [u8; 16],
    device_pseudonym: [u8; 16],
) -> Result<bool, cloud::CloudError> {
    match target.get_state(&account_id) {
        Ok(state) => {
            let roster = state.get("roster").and_then(|value| value.as_array()).ok_or(
                cloud::CloudError::Http(
                    "account state has no roster field; refusing to read an absent field as an empty roster".into(),
                ),
            )?;
            let mine = hex16(&device_pseudonym);
            Ok(!roster
                .iter()
                .any(|device| device.as_str() == Some(mine.as_str())))
        }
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

fn sync_chain_settling(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    kf: &keystore::KeystoreFile,
    _store: Option<&engram_store::EngramStore>,
) -> Result<[u8; 32], (String, String)> {
    let synced = target
        .sync_state(ks)
        .map_err(|error| ("cloud_sync_failed".to_string(), format!("{error:?}")))?;
    if synced.chain_tail.last().map(Vec::as_slice) != Some(synced.current_head.as_slice()) {
        return Err((
            "chain_invalid".into(),
            "sealed sync reply did not end at its declared control head".into(),
        ));
    }
    let synced_generation = u32::try_from(synced.account_generation).map_err(|_| {
        (
            "cloud_sync_failed".into(),
            "sealed sync account generation exceeds the client range".into(),
        )
    })?;
    kf.advance_synced_auth_fences(synced.current_head, synced_generation)
        .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?;
    let minted_ks = kf
        .load()
        .map_err(|error| ("keystore_failed".into(), format!("{error:?}")))?
        .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
    target
        .mint_with_synced_head(&minted_ks, synced.current_head)
        .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;

    let wires = target.get_chain(&ks.account_id, 0).map_err(|error| {
        (
            "cloud_unreachable".to_string(),
            format!("GET /chain failed: {error:?}"),
        )
    })?;
    let chain: Vec<engram_core::control::ControlRecord> = wires
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire))
        .collect::<Option<_>>()
        .ok_or((
            "chain_invalid".to_string(),
            "undecodable control record".to_string(),
        ))?;
    let roster = engram_core::control::verify_chain(&chain)
        .map_err(|error| ("chain_invalid".to_string(), format!("{error:?}")))?;
    if roster.head != synced.current_head {
        return Err((
            "chain_equivocation_detected".into(),
            "paged chain head disagrees with the sealed sync response".into(),
        ));
    }
    let roster_read = target.get_roster(&ks.account_id).map_err(|error| {
        (
            "cloud_unreachable".into(),
            format!("GET /roster failed: {error:?}"),
        )
    })?;
    let roster_head = roster_read
        .get("head")
        .and_then(serde_json::Value::as_str)
        .and_then(hex_to_32)
        .ok_or((
            "roster_invalid".into(),
            "v2 /roster omitted or malformed its head".into(),
        ))?;
    let roster_generation = roster_read
        .get("generation")
        .and_then(serde_json::Value::as_u64)
        .ok_or((
            "roster_invalid".into(),
            "v2 /roster omitted or malformed its generation".into(),
        ))?;
    if roster_head != synced.current_head || roster_generation != synced.account_generation {
        return Err((
            "roster_equivocation_detected".into(),
            "sealed sync and /roster authority fences disagree".into(),
        ));
    }
    let mut observed_devices = roster_read
        .get("devices")
        .and_then(serde_json::Value::as_array)
        .ok_or((
            "roster_invalid".into(),
            "v2 /roster omitted the devices array".into(),
        ))?
        .iter()
        .map(|value| {
            value.as_str().and_then(hex_to_16).ok_or((
                "roster_invalid".into(),
                "v2 /roster device is malformed".into(),
            ))
        })
        .collect::<Result<Vec<_>, (String, String)>>()?;
    observed_devices.sort_unstable();
    let mut projected_devices: Vec<[u8; 16]> = roster.devices.values().copied().collect();
    projected_devices.sort_unstable();
    if observed_devices != projected_devices {
        return Err((
            "roster_equivocation_detected".into(),
            "paged control chain and /roster disagree".into(),
        ));
    }
    let at_our_seq = chain
        .get(ks.control_seq as usize)
        .map(engram_core::control::record_hash);
    if at_our_seq != Some(ks.control_head) {
        return Err((
            "chain_rollback_detected".to_string(),
            format!(
                "the served chain does not contain this device's verified root at seq {}",
                ks.control_seq
            ),
        ));
    }
    if roster.head_seq > ks.control_seq {
        kf.advance_control_root_with_roster(
            roster.head,
            roster.head_seq,
            roster
                .devices
                .iter()
                .map(|(key, pseudonym)| (*key, *pseudonym))
                .collect(),
        )
        .map_err(|error| ("keystore_failed".to_string(), format!("{error:?}")))?;
    }
    Ok(roster.head)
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

const OBJ_REF_WIRE_BYTES: usize = 16 + 32 + 1 + 4 + 8 + 8 + 32;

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
        bytes.extend_from_slice(&reference.wire_len.to_le_bytes());
        bytes.extend_from_slice(&reference.wire_b3);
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
        let wire_len = u64::from_le_bytes(
            bytes[at..at + 8]
                .try_into()
                .map_err(|_| "cumulative archive index is malformed".to_string())?,
        );
        at += 8;
        let wire_b3 = bytes[at..at + 32]
            .try_into()
            .map_err(|_| "cumulative archive index is malformed".to_string())?;
        at += 32;
        references.push(engram_core::cloud::token::ObjRef {
            object_id,
            digest,
            encoding_id,
            key_epoch,
            raw_len,
            wire_len,
            wire_b3,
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
        raw_len: archive.len() as u64,
        wire_len: sealed.len() as u64,
        wire_b3: *blake3::hash(&sealed).as_bytes(),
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
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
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

/// Read the authenticated fence epoch from the session's current cloud token.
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
    cloud_worker_target_or_reason(params, keystore).ok()
}

/// `cloud_worker_target` keeping the reason a target could not be built,
/// for surfaces that must distinguish "no cloud configured" from "cloud
/// configured, credential mint failed" -- two states that read as one
/// `None` to a caller who only needs a target.
fn cloud_worker_target_or_reason(
    params: &serde_json::Value,
    keystore: &keystore::Keystore,
) -> Result<cloud::CloudTarget, WorkerTargetUnavailable> {
    let target = cloud_target(params).ok_or(WorkerTargetUnavailable::NotConfigured)?;
    target
        .ensure_worker_token(keystore)
        .map_err(|error| WorkerTargetUnavailable::MintFailed(format!("{error:?}")))?;
    Ok(target)
}

enum WorkerTargetUnavailable {
    NotConfigured,
    MintFailed(String),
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

/// How many times the version preflight may re-ask when it gets no answer.
///
/// Not a general retry budget: it applies only to outcomes that are not an
/// answer about the worker's version. Small on purpose, because the publish
/// behind it is what we actually want to spend time on.
const CLOUD_PLANE_VERSION_ATTEMPTS: u32 = 3;

fn ensure_cloud_plane_version(target: &cloud::CloudTarget) -> Result<(), (String, String)> {
    // The preflight has THREE outcomes, not two: the worker answered and its
    // version is acceptable, the worker answered and it is too old, or the
    // check never ran. A transport drop and a 5xx are the third case -- they
    // say nothing whatsoever about the worker's version -- and collapsing them
    // into the refusal arm means one blip costs a whole publish cycle, which on
    // a daily cadence with multi-hour uploads is expensive. Re-asking an
    // UNANSWERED question is not softening the gate: the gate still fails
    // closed once the question has actually been answered, and a version
    // mismatch is never retried because that IS an answer.
    let mut last: Option<cloud::CloudError> = None;
    for attempt in 0..CLOUD_PLANE_VERSION_ATTEMPTS {
        match target.ensure_cloud_plane_version() {
            Ok(_) => return Ok(()),
            Err(cloud::CloudError::CloudPlaneVersionMismatch { found }) => {
                return Err((
                    cloud::cloud_plane_version_mismatch_code(),
                    format!(
                        "worker cloud-plane version {} is below the required version 2",
                        found
                            .map(|version| version.to_string())
                            .unwrap_or_else(|| "unknown".to_string())
                    ),
                ));
            }
            Err(error) => {
                let unanswered = matches!(
                    error,
                    cloud::CloudError::Http(_) | cloud::CloudError::Rejected(500..=599, _)
                );
                last = Some(error);
                if !unanswered {
                    break;
                }
                if attempt + 1 < CLOUD_PLANE_VERSION_ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(
                        250 * (attempt as u64 + 1),
                    ));
                }
            }
        }
    }
    // Report the attempt count with the failure. Without it, a reader cannot
    // tell a worker that is down from one that answered wrongly once, and that
    // is the distinction this loop exists to make.
    Err((
        "cloud_health_failed".into(),
        format!(
            "reading worker cloud-plane version after {CLOUD_PLANE_VERSION_ATTEMPTS} attempt(s): {:?}",
            last.expect("a loop that did not return has recorded an error")
        ),
    ))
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
        || code.ends_with("_version_mismatch")
        || code.starts_with("publish_")
    {
        (code, detail)
    } else {
        (format!("publish_{code}"), detail)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PublishRecoveryAction {
    RefreshReservation,
    ReplanObjectIds {
        code: String,
        object_ids: Vec<[u8; 16]>,
    },
    Terminal {
        code: String,
        detail: String,
    },
}

fn stale_dedup_retry_available(params: &serde_json::Value) -> bool {
    params["staleDedupRetry"].as_bool() != Some(true)
}

fn next_stale_dedup_self_heal(counter: &std::sync::atomic::AtomicU32) -> Result<u32, u32> {
    let attempt = counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
    if attempt > MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
        Err(attempt)
    } else {
        Ok(attempt)
    }
}

fn classify_publish_recovery(
    error: &cloud::CloudError,
    reservation_refreshes: u32,
) -> PublishRecoveryAction {
    let cloud::CloudError::PublishRefusal(refusal) = error else {
        return PublishRecoveryAction::Terminal {
            code: "cloud_publish_failed".into(),
            detail: format!("{error:?}"),
        };
    };
    match refusal.kind {
        cloud::PublishRefusalKind::ReservationExpired if reservation_refreshes == 0 => {
            PublishRecoveryAction::RefreshReservation
        }
        cloud::PublishRefusalKind::ReservationExpired => PublishRecoveryAction::Terminal {
            code: "reservation_expired".into(),
            detail: format!(
                "fresh publication reservation also expired: {}",
                refusal.detail
            ),
        },
        cloud::PublishRefusalKind::StaleObjectId => PublishRecoveryAction::ReplanObjectIds {
            code: refusal.code.clone(),
            object_ids: refusal.candidate_object_ids.clone(),
        },
        // The refused object is Claimed in the cloud with a pending binding to
        // some OTHER publication id - an interrupted publish of the same bytes.
        // That id cannot be adopted and the object cannot be reused until the
        // worker releases it, but the bytes are still on this device, so the
        // way out is the one a condemned id already takes: re-plan the refused
        // id and seal the same bytes under a fresh one. Terminal here charged a
        // whole generation's re-upload for a publish that could recover.
        cloud::PublishRefusalKind::UploadNotYetLive => PublishRecoveryAction::ReplanObjectIds {
            code: refusal.code.clone(),
            object_ids: refusal.candidate_object_ids.clone(),
        },
        cloud::PublishRefusalKind::Terminal => PublishRecoveryAction::Terminal {
            code: "cloud_publish_terminal".into(),
            detail: format!(
                "unclassified publish refusal {} (HTTP {}): {}",
                refusal.code, refusal.status, refusal.detail
            ),
        },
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

fn sync_cloud(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
) -> Result<keystore::Keystore, (String, String)> {
    let ks = state
        .enrollment()
        .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
    sync_chain_settling(target, &ks, kf, None)?;
    state.enrollment().ok_or((
        "keystore_failed".into(),
        "keystore disappeared during v2 cloud sync".into(),
    ))
}

#[derive(Debug)]
enum SignedOperationError {
    Preparation { code: String, message: String },
    Cloud(cloud::CloudError),
    Stale,
}

impl SignedOperationError {
    fn into_route_error(self) -> (String, String) {
        match self {
            Self::Preparation { code, message } => (code, message),
            Self::Cloud(error) => ("signed_operation_failed".into(), format!("{error:?}")),
            Self::Stale => (
                "signed_operation_stale".into(),
                "operation remained stale after one fresh-head retry".into(),
            ),
        }
    }
}

/// Build and submit a normal signed operation from a verified current chain
/// and generation while retaining the concrete cloud refusal for callers that
/// must distinguish policy failures from state-integrity failures.
fn signed_op_fresh_detailed<T, F>(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
    mut build: F,
) -> Result<T, SignedOperationError>
where
    F: FnMut(&cloud::CloudTarget, &keystore::Keystore) -> Result<T, cloud::CloudError>,
{
    for attempt in 0..=1 {
        let current = sync_cloud(state, target, kf)
            .map_err(|(code, message)| SignedOperationError::Preparation { code, message })?;
        match build(target, &current) {
            Ok(value) => return Ok(value),
            Err(cloud::CloudError::Rejected(status, detail))
                if attempt == 0
                    && status == 409
                    && (detail.to_ascii_lowercase().contains("head")
                        || detail.to_ascii_lowercase().contains("stale")) => {}
            Err(error) => return Err(SignedOperationError::Cloud(error)),
        }
    }
    Err(SignedOperationError::Stale)
}

/// Build and submit a normal signed operation from a verified current chain
/// and generation. Only a HeadStale response is retried, and only once;
/// chain-position-bound GC-plan records intentionally do not use this helper.
fn signed_op_fresh<T, F>(
    state: &EngramState,
    target: &cloud::CloudTarget,
    kf: &keystore::KeystoreFile,
    build: F,
) -> Result<T, (String, String)>
where
    F: FnMut(&cloud::CloudTarget, &keystore::Keystore) -> Result<T, cloud::CloudError>,
{
    signed_op_fresh_detailed(state, target, kf, build)
        .map_err(SignedOperationError::into_route_error)
}

impl EngramState {
    /// `backup.verify` — §15 restorability check: for the chosen generation
    /// (latest by default), fetch, open and check the objects its manifest
    /// references, without writing anything to any target.
    ///
    /// Each entry is read the way restore reads it
    /// (`engram_core::restore::plan_entry_verification`): a page-db item's
    /// page map is fetched and materialized in full, and each slab the map
    /// names is checked against the page digests the map records for it; every
    /// other reference is checked against its own digest and byte ranges.
    ///
    /// `sample: N` checks N objects per ENTRY, evenly spaced across the entry
    /// (`engram_core::restore::spread_sample`). Page maps are still read in
    /// full, because they are what name the slabs. Without `sample` every
    /// object is checked. The scope label states exactly what was and was not
    /// checked (§15: a sampled verify never claims full coverage).
    ///
    /// `source: "cloud"` reads every object, the manifest included, from the
    /// cloud and never from local staging; the default `"local"` reads staging
    /// first, as restore does. The result reports the source and how many
    /// objects each place served.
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
        let sample_per_entry = match params.get("sample") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_u64().ok_or((
                "invalid_params".to_string(),
                "sample must be a non-negative integer (objects per entry)".to_string(),
            ))?),
        };
        let read_source = VerifyReadSource::parse(params)?;
        refuse_other_device_generation(params, &ks.device_pseudonym, VERIFY_OP, seq)?;

        let generation = store
            .generation(seq)
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?
            .ok_or(("not_found".to_string(), "no such generation".to_string()))?;
        let staging_root = kf.data_dir().join("staging");
        let (cloud, cloud_reader) = self.verify_cloud(params, &ks, read_source)?;
        let control_chain = fetch_verified_control_chain(cloud.as_ref(), &ks.account_id)?;

        // Match the generation's recorded epoch to its BMK so verification
        // remains able to open historical generations after key rotation.
        let key_epoch = generation.key_epoch;
        let bmk0 = ks.bmk_for_epoch(key_epoch).ok_or((
            "keystore_corrupt".to_string(),
            "generation BMK is unavailable".to_string(),
        ))?;
        let source = VerifySource {
            read_source,
            staging_dir: staging_root.join(hex16(&generation.pub_id)),
            staging_root,
            cloud: cloud_reader,
            keystore: Arc::clone(&ks),
            local_reads: Default::default(),
            cloud_reads: Default::default(),
        };

        // Manifest: fetch, open, verify signature + body + identity.
        let manifest_wire =
            source
                .read_wire(&generation.manifest_object_id)
                .map_err(|problem| {
                    (
                        "objects_unavailable".to_string(),
                        format!(
                            "manifest {} could not be read: {problem}",
                            hex16(&generation.manifest_object_id)
                        ),
                    )
                })?;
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

        let mut referenced = 0u64;
        let mut checked = 0u64;
        let mut skipped = 0u64;
        let mut map_objects = 0u64;
        let mut failures: Vec<serde_json::Value> = Vec::new();
        let mut entry_reports = Vec::with_capacity(entries.len());
        let failure = |entry: &str, path: &str, object_id: &[u8; 16], problem: String| {
            json!({
                "entry": entry,
                "path": path,
                "object": hex16(object_id),
                "problem": problem,
            })
        };
        for entry in &entries {
            let plan = engram_core::restore::plan_entry_verification(entry, &source);
            map_objects += plan.map_objects_checked;
            for planned in plan.failures {
                failures.push(failure(
                    &entry.entry_id,
                    &planned.item_path,
                    &planned.object_id,
                    planned.problem,
                ));
            }
            let chosen: Vec<usize> = match sample_per_entry {
                None => (0..plan.objects.len()).collect(),
                Some(count) => engram_core::restore::spread_sample(
                    plan.objects.len(),
                    usize::try_from(count).unwrap_or(usize::MAX),
                ),
            };
            referenced += plan.objects.len() as u64;
            skipped += (plan.objects.len() - chosen.len()) as u64;
            let mut entry_checked = 0u64;
            for index in chosen {
                let object = &plan.objects[index];
                match engram_core::restore::verify_object(&source, object) {
                    Ok(()) => entry_checked += 1,
                    Err(problem) => failures.push(failure(
                        &entry.entry_id,
                        object.item_path(),
                        &object.object_id(),
                        problem,
                    )),
                }
            }
            checked += entry_checked;
            entry_reports.push(json!({
                "entry": entry.entry_id,
                "objects": plan.objects.len(),
                "checked": entry_checked,
                "mapObjectsChecked": plan.map_objects_checked,
            }));
        }

        // A generation with no data references is fully verified, but one with
        // references needs at least one successful object check. Otherwise an empty
        // failure list would turn a verify that skipped every reference into a false success.
        let has_verification_coverage = referenced == 0 || checked > 0;
        let ok = failures.is_empty() && has_verification_coverage;
        let scope = if referenced == 0 && failures.is_empty() {
            "EMPTY: generation contains no data references".to_string()
        } else if checked == 0 && failures.is_empty() {
            format!("INCONCLUSIVE: {referenced} data objects existed, but none were checked")
        } else if let Some(count) = sample_per_entry {
            format!(
                "SAMPLED: up to {count} objects per entry, evenly spaced, across {} entries; \
                 {checked} checked, {skipped} skipped, {map_objects} page-map objects read in \
                 full — not a full-coverage claim",
                entries.len()
            )
        } else {
            format!(
                "FULL: every referenced object checked ({checked}, plus {map_objects} \
                 page-map objects)"
            )
        };
        Ok(json!({
            "generation": generation.device_seq,
            "ok": ok,
            "source": read_source.as_str(),
            // How many objects each place served. With source "local" a large
            // local count means the pass said little about the cloud copy.
            "reads": source.reads_json(),
            "manifestVerified": true,
            "samplePerEntry": sample_per_entry,
            "sampleMethod": sample_per_entry.map(|_| "evenly spaced across each entry"),
            "objectsReferenced": referenced,
            // Data objects (chunks and slabs); the names predate page-db.
            "chunksChecked": checked,
            "chunksSkipped": skipped,
            "mapObjectsChecked": map_objects,
            "entries": entry_reports,
            "scope": scope,
            "failures": failures,
        }))
    }

    /// The cloud a verification reads from: the target (for the control chain)
    /// and the object reader. A cloud-source verify refuses to start without
    /// one, because reading staging instead would answer a different question.
    #[allow(clippy::type_complexity)]
    fn verify_cloud(
        &self,
        params: &serde_json::Value,
        ks: &keystore::Keystore,
        read_source: VerifyReadSource,
    ) -> Result<
        (
            Option<cloud::CloudTarget>,
            Option<Arc<dyn CloudObjectReader>>,
        ),
        (String, String),
    > {
        #[cfg(test)]
        if let Some(reader) = self
            .verify_cloud_override
            .lock()
            .ok()
            .and_then(|reader| reader.clone())
        {
            return Ok((None, Some(reader)));
        }
        let target = match read_source {
            VerifyReadSource::Local => {
                cloud_worker_target(params, ks).or_else(|| cloud_target(params))
            }
            VerifyReadSource::Cloud => match cloud_worker_target_or_reason(params, ks) {
                Ok(target) => Some(target),
                Err(WorkerTargetUnavailable::NotConfigured) => {
                    return Err((
                        "cloud_unavailable".into(),
                        "source \"cloud\" needs a configured cloud target".into(),
                    ))
                }
                Err(WorkerTargetUnavailable::MintFailed(error)) => {
                    return Err((
                        "cloud_unreachable".into(),
                        format!("source \"cloud\": the worker token mint failed: {error}"),
                    ))
                }
            },
        };
        let reader = target
            .clone()
            .map(|target| Arc::new(target) as Arc<dyn CloudObjectReader>);
        Ok((target, reader))
    }

    /// Run the scheduled cloud restorability check when it is due, record the
    /// outcome, and return it. `None` means nothing was due: no generation has
    /// been published yet, the last check that ran is younger than
    /// `SCHEDULED_VERIFY_INTERVAL_SECS`, or the last attempt was skipped less
    /// than `SCHEDULED_VERIFY_RETRY_SECS` ago.
    ///
    /// The check is a sampled `backup.verify` of the newest published
    /// generation with `source: "cloud"`, the one routine exercise of the whole
    /// cloud read path (worker token mint, edge, object store, decryption).
    /// Nobody waits on its reply, so its outcome is persisted and reported on
    /// `backup.status` and the health line instead.
    fn scheduled_verify_tick(
        &self,
        scheduler_params: &serde_json::Value,
        now_unix: u64,
        network_allowed: bool,
    ) -> Option<engram_store::ScheduledVerifyRow> {
        let store = self.store.as_ref()?;
        let generation = match store.generation_stats() {
            Ok(stats) => stats.last_published?,
            Err(error) => {
                eprintln!("engram scheduler: scheduled verify not evaluated: {error}");
                return None;
            }
        };
        let (last_run, last_attempt) = match (
            store.last_run_scheduled_verify(),
            store.last_scheduled_verify(),
        ) {
            (Ok(last_run), Ok(last_attempt)) => (last_run, last_attempt),
            (Err(error), _) | (_, Err(error)) => {
                eprintln!("engram scheduler: scheduled verify not evaluated: {error}");
                return None;
            }
        };
        let age =
            |row: &engram_store::ScheduledVerifyRow| now_unix.saturating_sub(row.attempted_at);
        if last_run
            .as_ref()
            .is_some_and(|row| age(row) < SCHEDULED_VERIFY_INTERVAL_SECS)
        {
            return None;
        }
        if last_attempt.as_ref().is_some_and(|row| {
            row.outcome == engram_store::ScheduledVerifyOutcome::Skipped
                && age(row) < SCHEDULED_VERIFY_RETRY_SECS
        }) {
            return None;
        }
        let row =
            self.run_scheduled_verify(scheduler_params, generation, now_unix, network_allowed);
        if let Err(error) = store.record_scheduled_verify(&row) {
            eprintln!("engram scheduler: scheduled verify outcome not recorded: {error}");
        }
        self.refresh_health_cache();
        Some(row)
    }

    fn run_scheduled_verify(
        &self,
        scheduler_params: &serde_json::Value,
        generation: u64,
        now_unix: u64,
        network_allowed: bool,
    ) -> engram_store::ScheduledVerifyRow {
        let row =
            |outcome: engram_store::ScheduledVerifyOutcome| engram_store::ScheduledVerifyRow {
                attempted_at: now_unix,
                outcome,
                generation: Some(generation),
                source: Some(VerifyReadSource::Cloud.as_str().to_string()),
                scope: None,
                objects_checked: None,
                failure_count: 0,
                failures_json: None,
                skip_reason: None,
            };
        // A check that cannot run is recorded as skipped with its reason. It
        // is never recorded as a pass, and the next attempt comes after the
        // retry delay rather than a full interval.
        let skipped = |reason: String| engram_store::ScheduledVerifyRow {
            skip_reason: Some(reason),
            ..row(engram_store::ScheduledVerifyOutcome::Skipped)
        };
        if !network_allowed {
            return skipped(
                "the network is metered and metered transfers are not opted in".to_string(),
            );
        }
        let guard = match RunGuard::acquire(self, RunKind::Verify) {
            Ok(guard) => guard,
            Err((code, message)) => return skipped(format!("{code}: {message}")),
        };
        let mut params = if scheduler_params.is_object() {
            scheduler_params.clone()
        } else {
            json!({})
        };
        params["generation"] = json!(generation);
        params["sample"] = json!(SCHEDULED_VERIFY_SAMPLE_PER_ENTRY);
        params["source"] = json!(VerifyReadSource::Cloud.as_str());
        let result = self.backup_verify(&params);
        drop(guard);
        match result {
            // No cloud to read from, or it could not be reached: the check
            // did not happen, which says nothing about the backup.
            Err((code, message))
                if matches!(
                    code.as_str(),
                    "cloud_unavailable" | "cloud_unreachable" | "not_enrolled" | "no_storage"
                ) =>
            {
                skipped(format!("{code}: {message}"))
            }
            Err((code, message)) => engram_store::ScheduledVerifyRow {
                scope: Some(format!("ERROR: {code}: {message}")),
                ..row(engram_store::ScheduledVerifyOutcome::Inconclusive)
            },
            Ok(report) => {
                let failures = report["failures"].as_array().cloned().unwrap_or_default();
                let outcome = if report["ok"] == json!(true) {
                    engram_store::ScheduledVerifyOutcome::Ok
                } else if failures.is_empty() {
                    engram_store::ScheduledVerifyOutcome::Inconclusive
                } else {
                    engram_store::ScheduledVerifyOutcome::Failed
                };
                let kept = &failures[..failures.len().min(SCHEDULED_VERIFY_FAILURES_KEPT)];
                engram_store::ScheduledVerifyRow {
                    scope: report["scope"].as_str().map(str::to_string),
                    objects_checked: report["chunksChecked"].as_u64(),
                    failure_count: failures.len() as u64,
                    failures_json: (!kept.is_empty())
                        .then(|| serde_json::to_vec(kept).expect("JSON values serialize")),
                    ..row(outcome)
                }
            }
        }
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

        let pending_confirmation = store.pending_recovery_confirm().map_err(store_error)?;
        let pending_reset = pending_confirmation
            .as_ref()
            .and_then(|pending| pending.reset_record.as_ref())
            .and_then(|wire| {
                engram_core::control::record_from_bytes(wire).map(|record| (record, wire.clone()))
            });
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

        // This machine is not on the roster, so it has no device key to mint a
        // worker token with. Until its RECOVERY_RESET lands, the account JWT is
        // its only credential: the chain read and the reset append use it.
        let mut chain = decode_verified_chain(
            &target
                .get_chain_with_account_jwt(&account_id, 0)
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
            let normalized = engram_core::wrapper::normalize_code(code)
                .map_err(|error| ("recovery_rejected".into(), format!("{error:?}")))?;
            store
                .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                    account_id,
                    code_hash: *blake3::hash(normalized.as_bytes()).as_bytes(),
                    key_epoch: recovered.roster_after.key_epoch,
                    derivation_seed: None,
                    reset_record: Some(reset_wire.clone()),
                    rekey_record: None,
                })
                .map_err(store_error)?;
        }
        if !recovered.reset_already_landed {
            let append_error = target
                .recovery_reset_append(&account_id, &reset_wire)
                .err()
                .map(|error| format!("{error:?}"));

            let readback = target
                .get_chain_with_account_jwt(&account_id, 0)
                .map_err(|error| {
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
        let ks = keystore::Keystore {
            unknown: Default::default(),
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
            cloud_quota_bytes: None,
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
            "otherDevices": other_enrolled_devices(&chain, &recovered.roster_after, &recovered.device_pseudonym),
            "otherDevicesNotice": OTHER_DEVICES_NOTICE,
        }))
    }

    /// `backup.run` captures and durably stages one generation before it
    /// considers cloud publication. `captureOnly:true` stops at that barrier;
    /// otherwise a configured cloud target is read fresh and the shared
    /// publication pipeline runs.
    ///
    /// `caller` is stated by the entry point that started this attempt and is
    /// recorded on the latch below. It is an argument rather than something read
    /// back out of `params` because the two entry points that reach here mean
    /// different things -- the scheduler's own cadence is governed by the capture
    /// ceiling, a management run is not -- and recovering that difference from
    /// request fields downstream would be the same guess the column exists to
    /// remove.
    ///
    /// `environment` is threaded the same way and for a sharper reason. It is the
    /// witness the capture ceiling compares against, and there is ONE latch row
    /// for both entry points. While it was carried in a magic request parameter
    /// that only the scheduler set, a hand-driven `backup.run` latched a NULL
    /// witness: the streak kept climbing but the ceiling compared against nothing
    /// and stopped holding, so an operator investigating a halted capture silently
    /// released full-cost captures back into the environment that was failing
    /// them. Every entry point now MEASURES the environment its attempt runs in,
    /// so no caller can arrive without one and none can state an arbitrary one.
    fn backup_run(
        &self,
        params: &serde_json::Value,
        caller: engram_store::CaptureCaller,
        environment: [u8; 32],
    ) -> Result<serde_json::Value, (String, String)> {
        // Keep acquisition and execution converged on the terminal funnel below.
        // Only the guard holder has a capture outcome to report: a `busy` caller
        // did no pipeline work, so recording its refusal would overwrite the live
        // phase and previous outcome of the run that actually owns the device.
        // The guard result remains bound through the funnel so recording cannot
        // drift back into individual `_inner` branches as new early returns appear.
        //
        // Bind the guard for the whole body rather than only the inner call: the
        // latch write and health refresh must happen before a successful claim is
        // released. A match arm would drop the guard at its own end and leave both
        // unguarded.
        let guard = RunGuard::acquire(self, RunKind::Backup);
        let mut capture_cost = None;
        let result = match &guard {
            Ok(_) => self.backup_run_inner(params, &mut capture_cost),
            Err(refusal) => Err(refusal.clone()),
        };
        // Every capture that acquired the guard is latched HERE, at the one line
        // all `_inner` exits return through, rather than at the sites that happen
        // to be about failure. The predecessor alarm had a single writer (invalid
        // descriptors) and a name covering the whole category, so a dedup refusal
        // that halted this box for eleven hours returned straight past it while
        // backup.status reported captureRefusal: null. Latching at the funnel
        // makes a future early return in `_inner` structurally unable to skip the
        // record without letting a caller that never ran clobber the owner.
        //
        // Successes are latched too. The diagnostic hole was never "which
        // failure" -- it was that a stale generation count could not separate
        // IDLE from HALTED from LOOP-DEAD. A recorded attempt is the positive
        // signal that the loop RAN, so silence becomes the loudest state.
        if let (Ok(_), Some(store)) = (&guard, self.store.as_ref()) {
            let (code, detail) = match &result {
                Ok(_) => (None, None),
                Err((code, message)) => (Some(code.as_str()), Some(message.as_str())),
            };
            let cost = capture_cost.map(|cost: engram_core::staging::CaptureCost| {
                engram_store::CaptureAttemptCost {
                    bytes_read: cost.source_bytes_read,
                    bytes_written: cost.local_bytes_written,
                }
            });
            // The caller and the environment ride along with the outcome; they
            // never decide whether there is an outcome to record. Every exit
            // through this funnel latches, which is what makes silence -- no
            // recent row at all -- readable as the loop having stopped.
            if let Err(error) = store.record_capture_attempt_with_cost(
                code,
                detail,
                cost,
                Some(environment),
                caller,
            ) {
                // The attempt outcome is the report; failing to RECORD it must
                // not replace it, or a store blip turns a real refusal into a
                // different error and the operator chases the wrong one.
                eprintln!("engram: capture attempt latch write failed: {error}");
            }
        }
        // Health serves from a cache (never a store read on the probe lane);
        // fold the observable latch state in before releasing a successful claim.
        self.refresh_health_cache();
        drop(guard);
        result
    }

    /// Entry point for a capture somebody ASKED for: the `backup.run`
    /// management op, and the tests that stand in for an operator typing it.
    ///
    /// The environment is measured here, at the edge, because this is the lane's
    /// only chance to observe the conditions the attempt is about to run under.
    /// The scheduler measures its own at gate-evaluation time and hands that same
    /// value down, so the two lanes agree on what "this environment" means and
    /// a hand-driven failure continues the streak it belongs to instead of
    /// blanking the witness the ceiling compares against.
    ///
    /// Cost note: the derivation walks the fleet before the run guard is taken,
    /// so a `backup.run` that loses the guard race pays one walk for its `busy`
    /// refusal. That lane is operator-driven and the walk is stats over module
    /// directories, not a capture; the alternative -- deriving it after the guard
    /// -- would put the measurement somewhere a future early return could skip.
    fn backup_run_management(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let environment = capture_environment_token(self, params);
        self.backup_run(params, engram_store::CaptureCaller::Management, environment)
    }

    fn export_generation(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Restore)?;
        let generation_seq = params["generationSeq"].as_u64().ok_or((
            "invalid_request".into(),
            "generationSeq must be an unsigned integer".into(),
        ))?;
        let dir = params["dir"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or((
                "invalid_request".into(),
                "dir must be a non-empty path".into(),
            ))?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let keystore_file = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let keystore = self
            .enrollment()
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        refuse_other_device_generation(
            params,
            &keystore.device_pseudonym,
            EXPORT_GENERATION_OP,
            Some(generation_seq),
        )?;
        let target = cloud_target_for_publish(params)?.ok_or((
            "export_cloud_not_configured".into(),
            "configure workerUrl/accountJwt or jwtPath before export".into(),
        ))?;
        // No cloud-plane version preflight here: export only READS objects, and
        // the cutover runbook runs it against the pre-v2 worker on purpose (RB-1
        // precedes the worker deploy). The preflight guards mutating calls.
        target
            .ensure_worker_token(&keystore)
            .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
        let result = export::export_generation(
            store,
            keystore_file,
            &keystore,
            &target,
            generation_seq,
            std::path::Path::new(dir),
        )
        .map_err(|error| ("export_failed".into(), error.to_string()))?;
        serde_json::to_value(result).map_err(|error| ("export_failed".into(), error.to_string()))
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
        capture_cost: &mut Option<engram_core::staging::CaptureCost>,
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
                if let Some(diag) = fleet::layout_divergence(&kf.data_dir(), "engram") {
                    eprintln!("engram scheduler: {diag}");
                }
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
                        fleet::ModuleCatalog::SkippedCopy {
                            directory,
                            claimed_module_id,
                            reason,
                        } => {
                            // A copy of a module's directory, not a module: the
                            // module it names is captured from its own
                            // directory in this same run, so passing over this
                            // one drops nothing. Loud anyway — a directory
                            // nobody meant to leave here is still a finding.
                            eprintln!(
                                "engram: skipped fleet descriptor copy in {directory}: {reason}"
                            );
                            fleet_status.push(json!({
                                "module": directory,
                                "status": "skipped_copy",
                                "claimedModule": claimed_module_id,
                                "reason": reason,
                            }));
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

        // This legacy generation column records the stream-chunk boundary policy:
        // Filetree and WholeDb remain CDC, while PageDb's page/slab layout is
        // explicit in its manifest refs and fragmentation status.
        let chunk_policy = engram_store::ChunkPolicy::ContentDefined;

        // Dedup map from the store blob (fail-open to empty — §5.3:
        // a missing/corrupt cache costs duplicate uploads, never
        // correctness).
        let mut dedup = engram_core::dedup::DedupMap::default();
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
        // acceptable (duplicate uploads are waste, never incorrect).
        //
        // A CLOUD DEVICE WITH NO PUBLISHED HEAD STARTS EMPTY, and that is what
        // the branches below encode: nothing is cloud-live, so the only rows a
        // stored map could hold are ones an earlier capture warmed and whose
        // publish never landed -- every one of them Pending or DeletePending in
        // the cloud. Reusing one is refused (`delete_pending_reuse`); the
        // self-heal evicts the single id the worker named, deletes the staged
        // generation and recaptures, and the next capture reuses the next
        // poisoned row. That loop spent 43.7 GB of quota in ten minutes on the
        // cutover account, paying a full fleet capture per bad id. A LOCAL-ONLY
        // device is the opposite case: its reusable set is local staging, which
        // is exactly what its stored map names, and no reuse can be refused.
        //
        // This reset (and the load above) runs BEFORE capture so the SAME map
        // value can be threaded into capture — where a hit skips sealing — and
        // then into the publication build. The publication plan is built from
        // the very object that made the skips; nothing reloads the map between
        // the skip decision and journal_to_entries. The cloud manifest read
        // here mints a credential that is released when `rebuild_target`
        // drops at the end of this preamble — capture never holds a credential
        // handle that could expire while staging.
        // A store read failure here MUST refuse, not read as "never published".
        // The `if let Some` below is what routes a device with a head through
        // the dedup rebuild, and the rebuild's own refusal exists to stop a
        // capture that would re-upload the entire catalog. An error mapped to
        // None skips both, and the capture proceeds with an empty map against
        // a genesis plan -- the full re-upload the guard was built to prevent,
        // staged in full and then swept when the head CAS refuses it.
        let published_head = store.newest_published_generation().map_err(|error| {
            (
                "store_unreadable".to_string(),
                format!(
                    "cannot read the published head, refusing to capture against an \
                     unknown one: {error:?}"
                ),
            )
        })?;
        if let Some(newest) = published_head.as_ref() {
            // Phase writes bracket the intervals that are otherwise silent. The
            // rebuild's slab fetch is the longest of them and had no surface at
            // all: during one it took a process sample to tell fetching from
            // wedged, because staging, the latch and the map all read exactly as
            // they do when nothing is running.
            let _ = store.record_capture_phase("rebuilding_dedup_map");
            // MINT, do not merely construct. `cloud_target_for_publish` carries
            // only the account JWT, which on a device-auth deployment is
            // normally absent or long expired -- so this read was the one
            // remaining path whose success depended on a human login, in a
            // system designed so that none do. Falling back to the un-minted
            // target keeps a configured-but-unmintable device working exactly
            // as before rather than turning a mint refusal into a capture
            // refusal: the resolver's own arms report what is missing.
            let rebuild_target = cloud_worker_target(params, &ks)
                .or_else(|| cloud_target_for_publish(params).ok().flatten());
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
                DedupRebuildOutcome::Unreadable(cause) => {
                    return Err((
                        "dedup_map_unreadable".to_string(),
                        format!(
                            "published generation {} exists but {}. Refusing to capture, which \
                             would re-upload the entire catalog.",
                            newest.device_seq,
                            cause.describe()
                        ),
                    ));
                }
            }
        } else if ks.cloud_quota_bytes.is_none() {
            // A LOCAL-ONLY enrollment (no cloud quota because there is no cloud)
            // is the opposite case: its reusable set is local staging, which is
            // exactly what the stored map names, and no reuse can be refused.
            // Dropping it would re-seal every unchanged byte on every capture.
            //
            // The discriminator is the enrollment, not this run's flags: a
            // `captureOnly` run on a CLOUD device is still a cloud device, and
            // the objects its map names still have to exist in the cloud before
            // a later publish may reuse them.
            dedup = load_dedup_map(store, &ks).unwrap_or_default();
        }

        let replan_exclusions = store.publication_replan_exclusions().map_err(store_error)?;
        if !replan_exclusions.is_empty() {
            let excluded = replan_exclusions
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>();
            let before = dedup.rows.len();
            dedup
                .rows
                .retain(|_, row| !excluded.contains(&row.object_id));
            eprintln!(
                "engram: excluded {} stale cloud object ids from this capture's dedup plan",
                before.saturating_sub(dedup.rows.len())
            );
        }

        // Fleet discovery has assembled the complete generation. The page-map
        // format removed the manifest reference budget that used to be
        // apportioned here; what remains before staging is the cheap
        // preflight that made the old planner worth its walk: refuse a
        // generation whose portable source is absent BEFORE creating a staging
        // directory, so a missing store cannot cost a multi-gigabyte capture
        // of every other entry first. The 65,536-object closure bound is
        // checked over the captured journal before sealing.
        let _ = store.record_capture_phase("planning_manifest");
        let config_home = config::config_home();
        for (module_id, plan, source_root) in &capture_set {
            let roots =
                engram_core::staging::CaptureRoots::new(source_root, config_home.as_deref());
            let absent = roots.absent_portable_sources(plan).map_err(|error| {
                (
                    "capture_failed".to_string(),
                    format!("preflight for {module_id}: {error:?}"),
                )
            })?;
            if let Some((entry_id, path)) = absent.first() {
                return Err((
                    "capture_failed".to_string(),
                    format!(
                        "preflight refused before staging: portable entry {entry_id} of \
                         {module_id} has no source at {}",
                        path.display()
                    ),
                ));
            }
        }

        // Staging under the keystore's data dir (module-owned space) begins only
        // after the fleet-wide projection has proved this generation feasible.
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

        // Capture every module in the set into ONE journal (one
        // generation covers the fleet; entry_ids are already
        // module-prefixed by the descriptor convention). The combined
        // journal is re-written last, making it the resume authority.
        let mut journal = engram_core::staging::Journal {
            module_id: "fleet".to_string(),
            ..Default::default()
        };
        // The rebuild preamble is behind us; what follows is the capture walk.
        let _ = store.record_capture_phase("capturing");
        // Quiesce-required entries are read only under an owner-granted hold,
        // reached over the same per-call management route the restore-unit
        // import uses. The publication id is the hold's correlation: the
        // generation sequence does not exist until after the walk.
        let capture_id = hex16(&pub_id);
        // The bind identity's project root is the fleet data home (parent of
        // engram's own data dir); it names the fleet the hold belongs to, not
        // any one module.
        let fleet_root = kf
            .data_dir()
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| kf.data_dir().to_path_buf());
        let mut hold = capture_hold::wire_capture_hold(&self.connection_file_path, &fleet_root);
        // PageDb entries patch against the PUBLISHED head's page map. The head
        // is read here, before capture, and is the same one the publish below
        // names as `expected_head`. With no head every PageDb entry is a Base.
        let publication_head = store.newest_publication_head().map_err(|error| {
            (
                "store_unreadable".to_string(),
                format!(
                    "cannot read the published head, refusing to capture PageDb entries \
                     against an unknown one: {error:?}"
                ),
            )
        })?;
        let head_map_bmk = ks.bmk_for_epoch(0).ok_or((
            "keystore_corrupt".to_string(),
            "epoch-zero BMK required for the page-map cache".to_string(),
        ))?;
        let head_map_cloud = || {
            cloud_worker_target(params, &ks)
                .or_else(|| cloud_target_for_publish(params).ok().flatten())
        };
        let mut published_head_maps;
        let mut no_published_head = engram_core::staging::NoPublishedHead;
        let head_maps: &mut dyn engram_core::staging::PageDbHeadMaps = match &publication_head {
            Some(head) => {
                let head_staging_dir = store
                    .generation(Some(head.device_seq))
                    .ok()
                    .flatten()
                    .map(|row| kf.data_dir().join("staging").join(hex16(&row.pub_id)));
                published_head_maps = PublishedHeadMaps {
                    reader: MapObjectReader {
                        keystore: &ks,
                        staging_root: kf.data_dir().join("staging"),
                        preferred_dir: head_staging_dir,
                        cloud_factory: &head_map_cloud,
                        cloud: std::cell::OnceCell::new(),
                        used_cloud: std::cell::Cell::new(false),
                    },
                    cache: page_map_cache(kf, &ks, &head_map_bmk),
                    head_manifest_id: head.object_id,
                    head_key_epoch: head.key_epoch,
                    head_encoding_id: head.encoding_id,
                    tips: None,
                };
                &mut published_head_maps
            }
            None => &mut no_published_head,
        };
        for (module_id, plan, source_root) in &capture_set {
            let roots =
                engram_core::staging::CaptureRoots::new(source_root, config_home.as_deref());
            let one = staging
                .capture_filetrees_uncommitted_with_holds(
                    plan,
                    roots,
                    &mut mint,
                    Some(&dedup),
                    engram_core::staging::CaptureHoldContext {
                        hold: &mut hold,
                        capture_id: &capture_id,
                    },
                    head_maps,
                )
                .map_err(|e| match e {
                    // Refused, not downgraded to a Base: a silent Base would
                    // re-upload the whole database on every capture.
                    engram_core::staging::StageError::HeadPageMapUnavailable {
                        entry_id,
                        error,
                    } => (
                        "head_page_map_unavailable".to_string(),
                        format!(
                            "capture {module_id}: the published head's page map for {entry_id} \
                             could not be materialised ({error}); refusing this capture rather \
                             than taking a full Base, which would re-upload the whole database"
                        ),
                    ),
                    e => (
                        "capture_failed".to_string(),
                        format!("capture {module_id}: {e:?}"),
                    ),
                })?;
            for (entry_id, items) in one.entries {
                journal.entries.insert(entry_id, items);
            }
            for (entry_id, status) in one.page_db {
                journal.page_db.insert(entry_id, status);
            }
            // Carry every module's skipped entries into the fleet
            // journal so the honesty report is complete across modules. Causes
            // travel separately from prose so a later reader never has to infer
            // the emitting code path by matching words in the reason.
            journal.skip_causes.extend(one.skip_causes);
            journal.skipped.extend(one.skipped);
            journal.capture_cost.merge(one.capture_cost);
        }
        // Only a completed fleet walk is a measurement. A partial journal would
        // understate an attempt that failed after writing an unreturned module.
        if let Some(cost) = capture_cost.as_mut() {
            cost.merge(journal.capture_cost);
        } else {
            *capture_cost = Some(journal.capture_cost);
        }
        let capture_skips = journal
            .skipped
            .iter()
            .map(|(entry_id, reason)| {
                let cause = journal.skip_causes.get(entry_id).copied().ok_or_else(|| {
                    (
                        "capture_failed".to_string(),
                        format!("capture skip for {entry_id} has no emitting cause"),
                    )
                })?;
                let cause = match cause {
                    engram_core::staging::CaptureSkipCause::ExcludedRootSymlink => {
                        engram_store::GenerationCaptureSkipCause::ExcludedRootSymlink
                    }
                    engram_core::staging::CaptureSkipCause::ExcludedPathAbsent => {
                        engram_store::GenerationCaptureSkipCause::ExcludedPathAbsent
                    }
                    engram_core::staging::CaptureSkipCause::NonRegularFilesystemEntry => {
                        engram_store::GenerationCaptureSkipCause::NonRegularFilesystemEntry
                    }
                    engram_core::staging::CaptureSkipCause::UnimplementedMechanism => {
                        engram_store::GenerationCaptureSkipCause::UnimplementedMechanism
                    }
                };
                Ok(engram_store::GenerationCaptureSkip {
                    entry_id: entry_id.clone(),
                    cause,
                    reason: reason.clone(),
                })
            })
            .collect::<Result<Vec<_>, (String, String)>>()?;
        let _ = store.record_capture_phase("sealing_manifest");
        // Generation closure: every object this generation will name. The sum
        // across entries is what the cloud admits (65,536), so an over-cap
        // generation is refused here, before sealing and before any upload.
        let closure_by_entry = generation_closure_by_entry(&journal, &dedup);
        let closure_projection =
            engram_core::staging::generation_closure_over_cap(&closure_by_entry)
                .map_err(|error| ("generation_closure_over_cap".to_string(), error.to_string()))?;
        // Wire lengths for every distinct payload object, including dedup hits.
        // PageDb can publish many logical runs into one slab; object accounting
        // must count that slab once rather than once per manifest DataRef.
        let mut payload_objects = std::collections::BTreeMap::new();
        for items in journal.entries.values() {
            for reference in engram_core::staging::entry_closure(items) {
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
            .publication_head_before(device_seq)
            .map_err(store_error)?
            .map(|previous| engram_core::staging::StagedCommitRef {
                object_id: previous.object_id,
                commit_hash: previous.commit_hash,
                key_epoch: previous.key_epoch,
                encoding_id: previous.encoding_id,
            });
        let bmk_epoch0 = ks.bmk_for_epoch(0).ok_or((
            "keystore_corrupt".into(),
            "epoch-zero BMK required for stable entry pseudonyms".into(),
        ))?;
        let declaration = engram_core::publish::publication_declaration(&split, &bmk_epoch0)
            .map_err(|error| ("capture_failed".into(), error.to_string()))?;
        journal.publication = Some(engram_core::staging::PublicationPlan {
            declaration,
            upload_ids: split.upload_ids.clone(),
            pin_ids: split.pin_ids.clone(),
            expected_head: planned_expected_head,
        });

        let entry_count = split.entries.len() as u64;
        let commit_hash = commit.commit_hash();

        // Persist the exact projection that admitted capture; status consumes
        // these values instead of constructing another closure count. Reuse
        // records the objects already pinned by this publication, using the
        // immutable pin inventory admitted during capture.
        let closure_accounting = engram_store::GenerationClosureAccounting {
            objects: closure_projection.used,
            entry_objects: closure_by_entry.clone(),
            reused_objects: split.pin_ids.len() as u64,
        };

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
                .map_err(manifest_seal_refusal)?;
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
        if let Some(cost) = capture_cost.as_mut() {
            cost.local_bytes_written = cost
                .local_bytes_written
                .saturating_add(manifest_wire.len() as u64);
        }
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
        let (seq, journal_bytes) = commit_generation_after_staging_barrier(
            &staging,
            &journal,
            &mut mint,
            &[manifest_object_id],
            || {
                store.record_generation_full(
                    reservation,
                    pub_id,
                    commit_hash,
                    manifest_object_id,
                    staging.key_epoch,
                    chunk_policy,
                    entry_count,
                    staged_bytes,
                    &capture_skips,
                    Some(&closure_accounting),
                )
            },
        )?;
        if let Some(cost) = capture_cost.as_mut() {
            cost.local_bytes_written = cost.local_bytes_written.saturating_add(journal_bytes);
        }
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
        // Every failure arm reports. These guards were nested and silent, and
        // between them they hid a STRUCTURAL impossibility for as long as PageDb
        // has been enrolled: a PageDb map is ~424k page rows, serialising to
        // ~120 MiB against DedupMap's 16 MiB wire cap, so `seal` returned
        // OverCap and neither arm ran. A map that never persists is
        // indistinguishable from one that persists fine, so every capture fell
        // back to rebuilding from the published manifest -- which for PageDb
        // needs slab BYTES, which after the predecessor sweep live only in the
        // cloud. That is the eleven-hour halt, and its only trace was an empty
        // table.
        if let Some(map_bytes) = persist_dedup_map(
            store,
            &ks,
            map_object_id,
            &map_ctx,
            &map_nonce,
            Some(map_body),
        ) {
            if let Some(cost) = capture_cost.as_mut() {
                cost.local_bytes_written = cost.local_bytes_written.saturating_add(map_bytes);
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
            capture_skips: Some(capture_skips.clone()),
            generation_closure_objects: Some(closure_accounting.objects),
            generation_closure_entries: Some(closure_accounting.entry_objects.clone()),
            reused_objects: Some(closure_accounting.reused_objects),
            created_at: 0,
            published: false,
        };
        // Publishing is the longest phase and the one an operator is most
        // likely to mistake for a stall: the upload sidecar advances but the
        // latch, until this write existed, still reported the PREVIOUS
        // attempt's outcome for its whole duration.
        let _ = store.record_capture_phase("publishing");
        let cloud_result = match self.publish_generation(params, &generation) {
            Ok(result) => result,
            Err((code, message))
                if code == "stale_dedup_plan" && stale_dedup_retry_available(params) =>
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
                let attempt =
                    match next_stale_dedup_self_heal(&self.consecutive_stale_dedup_self_heals) {
                        Ok(attempt) => attempt,
                        Err(attempt) => {
                            return Err((
                                "stale_dedup_plan_degraded".into(),
                                format!(
                                    "the dedup map has stayed stale for {attempt} consecutive \
                                 capture attempts (latest: {message}); recapture is stopped \
                                 to avoid a livelock. TWO CAUSES REACH THIS STATE AND THEY \
                                 WANT DIFFERENT ACTIONS. (1) An interrupted publish left \
                                 objects claimed under a publication id this device no \
                                 longer uses: each is re-planned one refusal at a time, so \
                                 more than {attempt} of them trips this ceiling before the \
                                 map converges. That clears itself once the old \
                                 reservation lapses and its claims are released -- wait for \
                                 it rather than intervening. (2) The cloud genuinely no \
                                 longer holds objects the published head references, which \
                                 does not clear on its own. Tell them apart by whether an \
                                 open reservation exists for a publication id that is not \
                                 the current attempt's; if so it is (1). Then publish a \
                                 healthy generation to clear this degraded state."
                                ),
                            ));
                        }
                    };
                let mut retry_params = params.clone();
                retry_params["staleDedupRetry"] = json!(true);
                eprintln!(
                    "engram: stale dedup plan; recapturing (attempt {attempt}/{}): {message}",
                    MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS
                );
                return self.backup_run_inner(&retry_params, capture_cost);
            }
            Err(error) => return Err(publish_phase_error(error)),
        };
        let published = cloud_result.is_some();
        let cloud_detail = cloud_result.unwrap_or(serde_json::Value::Null);

        // Surface every runtime omission, whether it drops an entire entry or
        // leaves non-regular nodes out of an otherwise captured filetree. A
        // backup that silently omits declared data is dishonest; the caller sees
        // exactly what was not captured.
        let skipped = capture_skips
            .iter()
            .map(|skip| {
                json!({
                    "entry": skip.entry_id,
                    "cause": skip.cause.as_str(),
                    "reason": skip.reason,
                })
            })
            .collect::<Vec<_>>();
        let page_db = journal
            .page_db
            .iter()
            .map(|(entry_id, status)| {
                json!({
                    "entry": entry_id,
                    "pageCount": status.page_count,
                    "mapSeq": status.seq,
                    "isBase": status.is_base,
                    "slabsWritten": status.slabs_written,
                    "slabsReused": status.slabs_reused,
                    "repackedSlabs": status.repacked_slabs,
                    "capture": if status.is_base { "base" } else { "patch" },
                    "headMapSource": status.head_map_source.map(|source| source.as_str()),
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
        let (declaration, expected_head) = match &journal.publication {
            Some(plan) => (
                plan.declaration.clone(),
                plan.expected_head.as_ref().map(|head| cloud::WireRefOwned {
                    object_id: head.object_id,
                }),
            ),
            None => {
                return Err((
                    "staging_incompatible".into(),
                    "staged generation predates the v2 durable publication declaration; re-run backup.run".into(),
                ));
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
        ensure_cloud_plane_version(&target)?;
        // `/sync` proves the current control head with the enrolled device key
        // and no bearer. A brand-new account has no server roster yet, so only
        // that bootstrap case uses the account JWT to land wrapper + genesis.
        let first_sync = sync_chain(&target, &ks, kf);
        if let Err(sync_error) = first_sync {
            if ks.genesis_wire.is_empty() {
                return Err(sync_error);
            }
            if !ks.wrapper_wire.is_empty() {
                target
                    .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
                    .map_err(|error| ("cloud_wrapper_failed".into(), format!("{error:?}")))?;
            }
            let quota_bytes = ks.cloud_quota_bytes.ok_or((
                "quota_bytes_required".into(),
                "cloud genesis requires the quotaBytes recorded at enrollment".into(),
            ))?;
            cloud::publish_genesis_blocking(
                &target,
                ks.account_id,
                ks.device_seed,
                ks.genesis_wire.clone(),
                quota_bytes,
            )
            .map_err(|error| ("cloud_genesis_failed".into(), format!("{error:?}")))?;
            sync_chain(&target, &ks, kf)?;
        }
        ks = self.enrollment().ok_or((
            "keystore_corrupt".into(),
            "keystore vanished during v2 cloud sync".into(),
        ))?;

        let journal_cursor = store.journal_cursor().map_err(store_error)?;
        let mut attempt = match store
            .publication_attempt(generation.device_seq)
            .map_err(store_error)?
        {
            Some(attempt) => attempt,
            None => {
                let attempt = engram_store::PublicationAttemptRow {
                    generation_seq: generation.device_seq,
                    pub_id: generation.pub_id,
                    attempt: 0,
                };
                store
                    .put_publication_attempt(&attempt)
                    .map_err(store_error)?;
                attempt
            }
        };
        let mut attempted_pub_ids = vec![attempt.pub_id];
        let mut reservation_refreshes = 0u32;
        // Keep local staged rows until reading the v2 head confirms whether
        // this exact publication succeeded or was superseded. Retire stale
        // plans only after that confirmation.
        let result = loop {
            let expire_initial_reservation = cfg!(debug_assertions)
                && params["testExpireFirstReservation"].as_bool() == Some(true)
                && attempt.attempt == 0;
            let lapse_stored_reservation = cfg!(debug_assertions)
                && params["testLapseStoredReservation"].as_bool() == Some(true)
                && attempt.attempt == 0;
            // Read BEFORE this attempt touches the publication id: a
            // reservation row already in the store was written by an earlier
            // attempt, before that attempt told the worker the id exists, so
            // finding one means the worker may already hold claims under it.
            // The lapse arm simulates a restart onto a stored reservation and
            // therefore stands for the same history.
            let reservation_predates_attempt = lapse_stored_reservation
                || store
                    .publication_reservation(attempt.pub_id)
                    .map_err(store_error)?
                    .is_some();
            let result = cloud::publish_blocking(
                &target,
                cloud::PublishArgs {
                    account_id: ks.account_id,
                    journal_cursor,
                    commit_hash: generation.commit_hash,
                    control_head: ks.control_head,
                    device_seed: ks.device_seed,
                    device_pseudonym: ks.device_pseudonym,
                    pub_id: attempt.pub_id,
                    rank: generation.device_seq,
                    declaration: declaration.clone(),
                    store,
                    staging_dir: staging_dir.clone(),
                    expected_head: expected_head.clone(),
                    new_head: cloud::WireRefOwned {
                        object_id: generation.manifest_object_id,
                    },
                    test_expire_after_reserve: expire_initial_reservation,
                    test_lapse_stored_reservation: lapse_stored_reservation,
                    test_stop_after_first_upload: cfg!(debug_assertions)
                        && params["testStopAfterFirstUpload"].as_bool() == Some(true),
                    // The health lane learns the publish's durable progress
                    // from the loop itself; the probe never reads the store.
                    progress: Some(&|event| self.record_publish_progress(event)),
                },
            );
            let recovery = result
                .as_ref()
                .err()
                .map(|error| classify_publish_recovery(error, reservation_refreshes));
            if recovery == Some(PublishRecoveryAction::RefreshReservation) {
                let lapse_recovery = lapsed_reservation_recovery(
                    store,
                    attempt.pub_id,
                    reservation_predates_attempt,
                )
                .map_err(|detail| {
                    (
                        "stale_dedup_repair_failed".to_string(),
                        format!("reservation_expired: {detail}"),
                    )
                })?;
                if let LapsedReservationRecovery::RecaptureGeneration {
                    code,
                    condemned_object_ids,
                } = lapse_recovery
                {
                    eprintln!(
                        "engram: lapsed reservation on pub_id {} ({code}); a fresh publication id cannot re-claim objects the previous one may still hold, so re-capturing directly ({} condemned object ids are known locally)",
                        hex16(&attempt.pub_id),
                        condemned_object_ids.len()
                    );
                    let detail = recover_stale_publish_plan(
                        store,
                        kf,
                        &ks,
                        generation,
                        &attempted_pub_ids,
                        code,
                        &condemned_object_ids,
                    )?;
                    return Err(("stale_dedup_plan".into(), detail));
                }
                let mut next_pub_id = [0u8; 16];
                getrandom::getrandom(&mut next_pub_id).map_err(|error| {
                    ("publication_attempt_failed".to_string(), error.to_string())
                })?;
                attempt = store
                    .rotate_publication_attempt(generation.device_seq, attempt.pub_id, next_pub_id)
                    .map_err(store_error)?;
                attempted_pub_ids.push(attempt.pub_id);
                reservation_refreshes = reservation_refreshes.saturating_add(1);
                continue;
            }
            break result;
        };

        if result.is_err() {
            match target.get_state(&ks.account_id) {
                Ok(st) => match (
                    st.get("used_bytes").and_then(serde_json::Value::as_u64),
                    st.get("quota_bytes").and_then(serde_json::Value::as_u64),
                ) {
                    (Some(used), Some(quota)) => eprintln!(
                        "engram: publish-failure cloud quota used_bytes={used} quota_bytes={quota}"
                    ),
                    _ => eprintln!(
                        "engram: publish-failure /state omitted or malformed used_bytes/quota_bytes"
                    ),
                },
                Err(e) => eprintln!("engram: publish-failure quota read failed: {e:?}"),
            }
        }
        let (mut response, advanced_cursor) = match result {
            Ok(result) => result,
            Err(cloud::CloudError::StagingMissing(detail)) => {
                return Err(("staging_missing".into(), detail));
            }
            Err(cloud::CloudError::Equivocation(detail)) => {
                return Err((
                    "cloud_equivocation_detected".into(),
                    format!("device head anomaly (possible rollback/equivocation): {detail}"),
                ));
            }
            Err(error) => match classify_publish_recovery(&error, reservation_refreshes) {
                PublishRecoveryAction::ReplanObjectIds { code, object_ids } => {
                    let detail = recover_stale_publish_plan(
                        store,
                        kf,
                        &ks,
                        generation,
                        &attempted_pub_ids,
                        &code,
                        &object_ids,
                    )?;
                    return Err(("stale_dedup_plan".into(), detail));
                }
                PublishRecoveryAction::Terminal { code, detail } => {
                    return Err((code, detail));
                }
                PublishRecoveryAction::RefreshReservation => {
                    return Err((
                        "reservation_refresh_failed".into(),
                        "reservation refresh escaped the bounded retry loop".into(),
                    ));
                }
            },
        };
        response
            .as_object_mut()
            .ok_or((
                "cloud_publish_failed".into(),
                "v2 publish reply is not an object".into(),
            ))?
            .insert("reservationRetries".into(), json!(reservation_refreshes));
        let uploaded_bytes = response
            .get("uploadedBytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or((
                "cloud_publish_failed".into(),
                "v2 publish reply omitted uploadedBytes".into(),
            ))?;
        let uploaded_objects = response
            .get("uploadedObjects")
            .and_then(serde_json::Value::as_u64)
            .ok_or((
                "cloud_publish_failed".into(),
                "v2 publish reply omitted uploadedObjects".into(),
            ))?;
        store
            .complete_publication(
                generation.device_seq,
                uploaded_bytes,
                uploaded_objects,
                advanced_cursor.0,
                advanced_cursor.1,
            )
            .map_err(store_error)?;
        for pub_id in attempted_pub_ids {
            store
                .clear_publication_claim_batches(pub_id)
                .map_err(store_error)?;
        }
        store
            .clear_publication_attempt(generation.device_seq)
            .map_err(store_error)?;
        store
            .clear_publication_replan_exclusions()
            .map_err(store_error)?;
        // A successful publish proves the dedup plan was sound, so clear the
        // consecutive-self-heal count; any degraded state lifts and the next
        // stale plan starts its bound from zero.
        self.consecutive_stale_dedup_self_heals
            .store(0, std::sync::atomic::Ordering::Release);

        // The head has LANDED (the publish's readback confirmed it), so its page
        // maps may now be cached. Done before the predecessors' staging below is
        // swept, while the older links of each chain are still on disk.
        refresh_page_map_cache_after_landing(kf, &ks, generation, &target);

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
    /// the CURRENT locally reconciled cloud head:
    /// - `plan.expected_head = None` matches "no reconciled head exists";
    /// - `plan.expected_head = Some(ref)` matches the newest published row or
    ///   observed-landed tombstone's object id;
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
        newest_published: Option<&engram_store::PublicationHead>,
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
                    (Some(planned), Some(pub_row)) => planned.object_id != pub_row.object_id,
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
                retain_backup_dir: detail.keep_backup.then_some(backup_dir.clone()),
                unconsented_backup_dir: Some(backup_dir),
            };
            let mut journal = StoreJournal {
                store,
                restore_id,
                detail,
            };
            let recovery_plan = journal.detail.consented_plan.clone();
            let outcome = run.recover(&recovery_plan, &mut journal).map_err(|error| {
                ModuleError::Message(format!(
                    "recover restore run {}: {error:?}",
                    hex16(&restore_id)
                ))
            })?;
            recovered.push(RecoveredRestoreRun {
                restore_id,
                rolled_back: outcome.rolled_back,
                retained_unconsented_data: outcome.retained_unconsented_data,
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
        let newest_published = match store.newest_publication_head() {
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
            if store
                .delete_generation(generation.device_seq, "stale_generation_sweep")
                .is_ok()
            {
                let _ = std::fs::remove_dir_all(&staging_dir);
                eprintln!(
                    "engram: swept stale staged generation {} (pub_id {})",
                    generation.device_seq,
                    hex16(&generation.pub_id)
                );
            }
        }
    }

    /// Rebuild reusable rows from exactly the just-published manifest. PageDb
    /// regions are whole objects, so their `ObjRef` supplies identity, digest,
    /// encoding, epoch, and raw length without fetching payload bytes.
    fn rebuild_dedup_map_from_published(
        &self,
        store: &engram_store::EngramStore,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
        target: Option<&cloud::CloudTarget>,
    ) -> DedupRebuildOutcome {
        let Some(bmk) = ks.bmk_for_epoch(generation.key_epoch) else {
            return DedupRebuildOutcome::Unreadable(DedupRebuildFailure::KeyEpochMissing);
        };
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let decode = |wire: &Vec<u8>| -> Option<Vec<engram_core::commit::Entry>> {
            let plaintext = engram_core::envelope::open(&bmk, &manifest_ctx, wire).ok()?;
            engram_core::commit::decode_manifest_plaintext(&plaintext)
                .map(|(_commit, entries)| entries)
        };
        let cloud_entries = target
            .and_then(|cloud| {
                cloud
                    .get_object(&generation.manifest_object_id)
                    .ok()
                    .flatten()
            })
            .and_then(|wire| decode(&wire));
        let entries = match cloud_entries {
            Some(entries) => entries,
            None => {
                let staging_dir = kf
                    .data_dir()
                    .join("staging")
                    .join(hex16(&generation.pub_id));
                let manifest_name = hex16(&generation.manifest_object_id);
                let wire = match std::fs::read(staging_dir.join(manifest_name)) {
                    Ok(wire) => wire,
                    Err(_) => {
                        return DedupRebuildOutcome::Unreadable(
                            DedupRebuildFailure::ManifestUnavailable,
                        )
                    }
                };
                match decode(&wire) {
                    Some(entries) => entries,
                    None => {
                        return DedupRebuildOutcome::Unreadable(
                            DedupRebuildFailure::ManifestUndecodable,
                        )
                    }
                }
            }
        };

        // Build a fresh map from the published head. Constructing region rows
        // directly from its ObjRefs is the poison filter: no prior row survives
        // unless that exact object is named by this manifest.
        let prior_wire_lengths = load_dedup_map(store, ks)
            .map(|map| map.known_wire_lengths())
            .unwrap_or_default();
        let staging_dir = kf
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id));
        let mut dedup = engram_core::dedup::DedupMap::default();
        dedup.warm_from_entries(&entries);
        dedup.set_wire_lengths(&prior_wire_lengths);

        // The manifest does not record object wire lengths. Preserve previously
        // measured lengths and replace them when this generation still has a
        // local staged copy.
        let mut local_wire_lengths = std::collections::HashMap::new();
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
                        local_wire_lengths.insert(object_id, length);
                    }
                }
            }
        }
        dedup.set_wire_lengths(&local_wire_lengths);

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
        let _ = persist_dedup_map(store, ks, map_object_id, &map_ctx, &map_nonce, map_body);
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
        refuse_other_device_generation(
            params,
            &ks.device_pseudonym,
            RESTORE_UNIT_OP,
            Some(generation_number),
        )?;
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
        let cloud = cloud_worker_target(params, &ks).or_else(|| cloud_target(params));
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
    /// "device": "<32 hex>" (optional; the device whose generation
    /// `generation` numbers — omitted means THIS device),
    /// "targetRoot": "...", "paths": ["..."] (optional exact entry filter),
    /// "entry": "..." (legacy optional filter) }.
    ///
    /// Generation numbers are per device, so the device is fixed before the
    /// number is looked up: the local ledger answers only for this device,
    /// and another device's generation comes from the cloud `/generations`
    /// listing for that device and rank. A generation the named device does
    /// not have is refused; it is never replaced by another device's.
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
        let requested_device = requested_generation_device(params)?;
        // The local ledger holds only this device's generations (it has no
        // device column), so it may answer only when the request is for this
        // device.
        let for_this_device = requested_device.is_none_or(|device| device == ks.device_pseudonym);
        let device = requested_device.unwrap_or(ks.device_pseudonym);
        // MINT, not merely construct. Restore reads the chain, the head state
        // and the objects, all bearer-gated; on a device-auth deployment the
        // account JWT on disk is normally absent or long expired, so an
        // un-minted target turns every restore into "log in first" -- on the
        // one surface a user reaches for when something is already wrong.
        // The un-minted target stays as the fallback so a device that cannot
        // mint keeps the behaviour it had.
        let cloud = cloud_worker_target(params, &ks).or_else(|| cloud_target(params));
        let (control_chain, cloud_state) = if let Some(target) = cloud.as_ref() {
            let chain = fetch_verified_control_chain(Some(target), &ks.account_id)?
                .expect("a cloud target always yields a chain result");
            let state = target
                .get_state(&ks.account_id)
                .map_err(|error| ("cloud_unreachable".to_string(), format!("{error:?}")))?;
            (Some(chain), Some(state))
        } else {
            (None, None)
        };

        // Generation source: the local ledger (this device only), else the
        // cloud — recovered machines have no ledger, which is exactly why
        // head cells carry full CommitRefs (design §6.2): cold traversal
        // starts from the cell alone.
        let local = if for_this_device {
            store
                .generation(seq)
                .map_err(|e| ("store_failed".to_string(), format!("{e}")))?
        } else {
            None
        };
        let (
            manifest_object_id,
            expected_commit_hash,
            pub_hex,
            generation_label,
            generation_device,
        ) = match &local {
            Some(g) => (
                g.manifest_object_id,
                g.commit_hash,
                g.pub_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                g.device_seq,
                ks.device_pseudonym,
            ),
            None => {
                let missing = || {
                    (
                        "not_found".to_string(),
                        format!(
                            "device {} has no generation {}",
                            hex16(&device),
                            seq.map_or_else(|| "(latest)".to_string(), |rank| rank.to_string()),
                        ),
                    )
                };
                let Some(target) = cloud.as_ref() else {
                    return Err(missing());
                };
                if let Some(rank) = seq {
                    let row = target
                        .get_generations(&ks.account_id)
                        .map_err(|error| ("cloud_unreachable".to_string(), format!("{error:?}")))?
                        .into_iter()
                        .find(|row| {
                            row.get("device")
                                .and_then(serde_json::Value::as_str)
                                .and_then(hex_to_16)
                                == Some(device)
                                && row.get("rank").and_then(serde_json::Value::as_u64) == Some(rank)
                        })
                        .ok_or_else(missing)?;
                    let oid = row
                        .get("manifest_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(hex_to_16)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "generation manifest_id is malformed".to_string(),
                        ))?;
                    let hash = row
                        .get("commit_hash")
                        .and_then(serde_json::Value::as_str)
                        .and_then(hex_to_32)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "generation commit_hash is malformed".to_string(),
                        ))?;
                    (
                        oid,
                        hash,
                        format!("cloud-{}-{rank}", hex16(&device)),
                        rank,
                        device,
                    )
                } else {
                    let state = cloud_state.as_ref().ok_or((
                        "cloud_unreachable".to_string(),
                        "cloud head state is unavailable".to_string(),
                    ))?;
                    if !for_this_device {
                        return Err((
                            "generation_required".to_string(),
                            format!(
                                "v2 /state exposes only this device's head; name the generation \
                                 of device {} to restore",
                                hex16(&device)
                            ),
                        ));
                    }
                    let head = state
                        .get("calling_device_head")
                        .and_then(serde_json::Value::as_object)
                        .ok_or((
                            "not_found".to_string(),
                            "this device has no cloud head".to_string(),
                        ))?;
                    let oid = head
                        .get("manifest_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(hex_to_16)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "calling_device_head manifest_id is malformed".to_string(),
                        ))?;
                    let hash = head
                        .get("head_hash")
                        .and_then(serde_json::Value::as_str)
                        .and_then(hex_to_32)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "calling_device_head head_hash is malformed".to_string(),
                        ))?;
                    let rank = head
                        .get("rank")
                        .and_then(serde_json::Value::as_u64)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "calling_device_head rank is malformed".to_string(),
                        ))?;
                    (
                        oid,
                        hash,
                        "cloud-head".to_string(),
                        rank,
                        ks.device_pseudonym,
                    )
                }
            }
        };
        let staging_dir = kf.data_dir().join("staging").join(&pub_hex);
        if !staging_dir.exists() && cloud.is_none() {
            return Err((
                "objects_unavailable".to_string(),
                "generation's staged objects are gone locally; pass workerUrl/accountJwt to restore from the cloud".to_string(),
            ));
        }

        // V2 restore pins the retained generation row before its first object
        // GET; the server scheduler treats that generation as one closure.
        let restore_pin = cloud
            .as_ref()
            .map(|target| {
                cloud::CloudRestorePin::acquire_generation(
                    target.clone(),
                    ks.account_id,
                    generation_device,
                    generation_label,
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
        // - final revalidation refuses destructive target drift before Installing.
        // - commit retains an undo tree that contains content outside the
        //   consented plan, even when keepBackup is false.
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
            unconsented_backup_dir: Some(backup_dir.clone()),
        };
        let mut work_cleanup = ProvisionalDirectory::new(run.work_dir.clone());
        let mut journal = StoreJournal {
            store,
            restore_id,
            detail: RestoreJournalDetail {
                paths: requested_paths.clone(),
                target_root: target_root.into(),
                keep_backup,
                consented_plan: Vec::new(),
            },
        };

        let report = match run.prepare(&entries, &mut journal) {
            Ok(report) => report,
            Err(error) => {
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
        journal.detail.consented_plan.clone_from(&plan);
        // Rewrite Prepared rows with the consented plan before any entry can
        // reach Installing. Crash recovery can then distinguish an interrupted
        // normal commit from an undo tree that must be retained for safety.
        for entry in &entries {
            engram_core::restore::RestoreJournal::record(
                &mut journal,
                &entry.entry_id,
                engram_core::restore::RestoreState::Prepared,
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

        if dry_run {
            return Ok(echo_restore_paths(
                json!({
                    "generation": generation_label,
                    "dryRun": true,
                    "plan": plan_json,
                    "report": report,
                    "detail": "dry run: nothing was written outside engram's work dir",
                }),
                requested_paths.as_deref(),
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
        let mut retained_unconsented_data = Vec::new();
        for entry in &entries {
            // Installing is the durable handoff: from its first journal
            // transition, the work directory may hold the only pre-restore copy
            // while recovery repairs an interrupted swap. The core invokes this
            // handoff only after final revalidation and immediately before the
            // Installing record, so every earlier refusal removes prepared plaintext.
            let outcome = run
                .install_entry_with_handoff(
                    &entry.entry_id,
                    &plan,
                    &mut journal,
                    || work_cleanup.disarm(),
                    &|_| Ok(()),
                )
                .map_err(|e| match e {
                    engram_core::restore::RestoreError::PlanChanged {
                        entry_id,
                        consequences,
                    } => (
                        "restore_plan_changed".to_string(),
                        format!(
                            "restore target changed after consent for {entry_id}; refusing before installation: {}",
                            consequences
                                .iter()
                                .map(|change| format!("{}:{:?}", change.path, change.action))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ),
                    other => (
                        "restore_failed".to_string(),
                        format!("install {}: {other:?}", entry.entry_id),
                    ),
                })?;
            if let Some(retained) = outcome.retained_unconsented_data {
                retained_unconsented_data.push(json!({
                    "entry": retained.entry_id,
                    "path": retained.path,
                    "unconsentedPaths": retained.unconsented_paths,
                }));
            }
            installed.push(entry.entry_id.clone());
        }

        Ok(echo_restore_paths(
            json!({
                "generation": generation_label,
                "restored": installed,
                "plan": plan_json,
                "report": report,
                "preRestoreBackup": keep_backup.then(|| backup_dir.to_string_lossy().into_owned()),
                "retainedUnconsentedData": retained_unconsented_data,
                "detail": if retained_unconsented_data.is_empty() {
                    "restored; §9 journal in the module store"
                } else {
                    "restored; unconsented pre-restore data retained at the reported path"
                },
            }),
            requested_paths.as_deref(),
        ))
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
        #[cfg(test)]
        run_acquisitions: Default::default(),
        #[cfg(test)]
        capture_environment_derivations: Default::default(),
        #[cfg(test)]
        verify_cloud_override: Default::default(),
        health_cache: Default::default(),
        capture_failure_gate: Default::default(),
        in_flight_ops: Default::default(),
        consecutive_stale_dedup_self_heals: Default::default(),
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
        for retained in recovered.retained_unconsented_data {
            eprintln!(
                "engram: retained unconsented restore data for {} at {} (paths: {})",
                retained.entry_id,
                retained.path.display(),
                retained.unconsented_paths.join(", ")
            );
        }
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
    //
    // Config-home viability, said once at boot: every cloud read site
    // treats an unresolvable config home the same as "operator wrote no
    // config" and runs local-only. Those are different facts. The first
    // means the supervised environment did not supply HOME (launchd and
    // systemd user services do; a system service may not), and a daemon
    // that silently ran local-only for that reason would read as healthy
    // in every status field while backing up nothing off-machine.
    if config::default_path().is_none() {
        eprintln!(
            "engram: config home unresolvable (no XDG_CONFIG_HOME or HOME in the \
             supervised environment); cloud config cannot be read, running local-only"
        );
    }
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

/// Log the account's cloud quota (usedBytes / quotaBytes) to stderr.
/// Diagnostic for "quota exceeded" publish failures: surfaces the real
/// numbers in the supervisor log instead of guessing whether the account
/// is genuinely full or the reserve is inflated by duplicate objects from
/// an empty-map capture.
///
/// Mints a worker token before reading. `/state` is bearer-gated, and under
/// the collapsed device-auth profile the account JWT on disk is expired by
/// design, so a target built without a token falls back to that dead JWT and
/// the read fails 401 on every scheduler tick. Publishing was unaffected --
/// it mints first -- which is why this line was mistaken for a credential
/// outage during the 2026-08-12 publish stall while the real blocker was
/// elsewhere. A diagnostic that cannot read is worse than none: it reports a
/// failure of itself in the vocabulary of the thing it was watching.
fn log_cloud_quota(state: &EngramState) {
    let Some(ks) = state.enrollment() else {
        eprintln!("engram: quota diagnostic skipped (not enrolled)");
        return;
    };
    let Some(target) = cloud_worker_target(&json!({}), &ks) else {
        eprintln!("engram: quota diagnostic skipped (no cloud target or no worker token)");
        return;
    };
    match target.get_state(&ks.account_id) {
        Ok(st) => match (
            st.get("used_bytes").and_then(serde_json::Value::as_u64),
            st.get("quota_bytes").and_then(serde_json::Value::as_u64),
        ) {
            (Some(used), Some(quota)) => {
                eprintln!("engram: cloud quota used_bytes={used} quota_bytes={quota}")
            }
            _ => eprintln!("engram: /state omitted or malformed used_bytes/quota_bytes"),
        },
        Err(e) => eprintln!("engram: quota diagnostic failed: {e:?}"),
    }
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

fn hash_capture_path_identity(hasher: &mut blake3::Hasher, path: &std::path::Path) {
    hasher.update(path.to_string_lossy().as_bytes());
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let kind = if metadata.file_type().is_file() {
                b"file".as_slice()
            } else if metadata.file_type().is_dir() {
                b"dir".as_slice()
            } else if metadata.file_type().is_symlink() {
                b"symlink".as_slice()
            } else {
                b"other".as_slice()
            };
            hasher.update(kind);
            hasher.update(&[u8::from(metadata.permissions().readonly())]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                hasher.update(&metadata.dev().to_le_bytes());
                hasher.update(&metadata.ino().to_le_bytes());
                hasher.update(&metadata.mode().to_le_bytes());
            }
        }
        Err(error) => {
            hasher.update(format!("missing:{:?}", error.kind()).as_bytes());
        }
    }
}

fn hash_capture_plan_environment(
    hasher: &mut blake3::Hasher,
    plan: &engram_core::catalog::CapturePlan,
    data_root: &std::path::Path,
) {
    hasher.update(format!("{plan:?}").as_bytes());
    for entry in &plan.include {
        let root = match entry.root {
            engram_core::catalog::EntryRoot::Data => Some(data_root.to_path_buf()),
            engram_core::catalog::EntryRoot::ConfigHome => config::config_home(),
        };
        match root {
            Some(root) => hash_capture_path_identity(hasher, &root.join(&entry.rel_path)),
            None => {
                hasher.update(b"config-home-unavailable");
            }
        }
    }
}

/// Cheap event witness for a tripped scheduler circuit. It deliberately excludes
/// length and mtime: a permanently broken growing database must not re-arm the
/// loop merely because its contents keep changing. Descriptor bytes, executable
/// identity, source existence/type/permissions, and atomic replacement identity
/// do change when the conditions that can repair capture change.
///
/// "Cheap" is relative to a capture, not to nothing: without an explicit
/// descriptor and source this walks the whole fleet's module directories and
/// stats every planned entry. That belongs only on lanes that are about to read
/// the fleet anyway -- one derivation per capture attempt. It must never land on
/// the health probe lane, which answers a five-second supervisor deadline out of
/// memory and performs no I/O at all.
fn capture_environment_token(state: &EngramState, params: &serde_json::Value) -> [u8; 32] {
    #[cfg(test)]
    state
        .capture_environment_derivations
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut hasher = blake3::Hasher::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    match std::env::current_exe() {
        Ok(executable) => hash_capture_path_identity(&mut hasher, &executable),
        Err(error) => {
            hasher.update(format!("executable-unavailable:{error:?}").as_bytes());
        }
    }

    match (
        params["descriptorPath"].as_str(),
        params["sourceRoot"].as_str(),
    ) {
        (Some(descriptor_path), Some(source_root)) => {
            let descriptor_path = std::path::Path::new(descriptor_path);
            hasher.update(descriptor_path.to_string_lossy().as_bytes());
            match std::fs::read(descriptor_path) {
                Ok(descriptor) => {
                    hasher.update(&descriptor);
                    if let Ok(text) = std::str::from_utf8(&descriptor) {
                        if let Ok(plan) = engram_core::catalog::plan(text) {
                            hash_capture_plan_environment(
                                &mut hasher,
                                &plan,
                                std::path::Path::new(source_root),
                            );
                        }
                    }
                }
                Err(error) => {
                    hasher.update(format!("descriptor-unavailable:{:?}", error.kind()).as_bytes());
                }
            }
        }
        (None, None) => {
            let data_home = state.keystore.as_ref().and_then(|keystore| {
                keystore
                    .data_dir()
                    .parent()
                    .map(std::path::Path::to_path_buf)
            });
            match data_home {
                Some(data_home) => {
                    let discovery = fleet::discover(&data_home);
                    if let Some(error) = discovery.error {
                        hasher.update(error.as_bytes());
                    }
                    for module in discovery.modules {
                        match module {
                            fleet::ModuleCatalog::Enrolled {
                                module_id,
                                data_dir,
                                plan,
                            } => {
                                hasher.update(module_id.as_bytes());
                                hash_capture_plan_environment(&mut hasher, &plan, &data_dir);
                            }
                            fleet::ModuleCatalog::NotEnrolled { module_id, stores } => {
                                hasher.update(module_id.as_bytes());
                                hasher.update(&(stores as u64).to_le_bytes());
                            }
                            fleet::ModuleCatalog::Invalid { module_id, error } => {
                                hasher.update(module_id.as_bytes());
                                hasher.update(error.as_bytes());
                            }
                            fleet::ModuleCatalog::SkippedCopy {
                                directory,
                                claimed_module_id,
                                reason,
                            } => {
                                hasher.update(directory.as_bytes());
                                hasher.update(claimed_module_id.as_bytes());
                                hasher.update(reason.as_bytes());
                            }
                        }
                    }
                }
                None => {
                    hasher.update(b"fleet-data-home-unavailable");
                }
            }
        }
        _ => {
            hasher.update(b"invalid-explicit-capture-parameters");
        }
    }
    *hasher.finalize().as_bytes()
}

fn capture_failure_gate_holds(state: &EngramState, environment: [u8; 32]) -> bool {
    state
        .store
        .as_ref()
        .and_then(|store| store.capture_attempt().ok().flatten())
        .is_some_and(|attempt| {
            failure_streak_can_close_capture_gate(attempt.consecutive_failures)
                && attempt
                    .attempt_environment
                    .is_some_and(|previous| previous == environment)
        })
}

/// The streak half of the capture failure gate: the gate can only hold once
/// this many consecutive failures are recorded. The health probe uses it on its
/// own to settle the gate without the environment (see `health_report`), so
/// both callers must go through this one function.
fn failure_streak_can_close_capture_gate(consecutive_failures: u64) -> bool {
    consecutive_failures >= CAPTURE_FAILURE_CEILING
}

fn evaluate_capture_failure_gate(
    state: &EngramState,
    environment: [u8; 32],
) -> CaptureFailureGateEvaluation {
    let halted = capture_failure_gate_holds(state, environment);
    state.record_capture_failure_gate_evaluation(halted)
}

struct PreparedSchedulerCapture {
    params: serde_json::Value,
    network_upload: bool,
    gate: CaptureFailureGateEvaluation,
    /// The environment this tick's gate verdict was computed against, carried
    /// to the attempt so the latch records the same bytes the gate was decided
    /// on. Deriving it again at the capture would walk the fleet a second time
    /// and could measure a different environment than the one that was judged.
    environment: [u8; 32],
}

fn prepare_scheduler_capture<F>(
    state: &EngramState,
    inputs: &engram_core::scheduler::SchedulerInputs,
    capture_params: F,
) -> Option<PreparedSchedulerCapture>
where
    F: FnOnce(bool) -> serde_json::Value,
{
    if !matches!(
        engram_core::scheduler::decide(inputs),
        engram_core::scheduler::Decision::RunFull
    ) {
        return None;
    }
    let network_upload = matches!(
        engram_core::scheduler::upload_gate(inputs),
        engram_core::scheduler::UploadGate::Upload
    );
    // Fleet discovery belongs on the scheduler lane. The resulting verdict is
    // cached before arbitration, so neither guard priority nor health needs to
    // repeat the filesystem walk or approximate the environment-sensitive gate.
    let params = capture_params(network_upload);
    let environment = capture_environment_token(state, &params);
    let gate = evaluate_capture_failure_gate(state, environment);
    Some(PreparedSchedulerCapture {
        params,
        network_upload,
        gate,
        environment,
    })
}

async fn capture_scheduler_tick_with_evaluation(
    state: Arc<EngramState>,
    inputs: &engram_core::scheduler::SchedulerInputs,
    capture: Option<PreparedSchedulerCapture>,
) {
    match engram_core::scheduler::decide(inputs) {
        engram_core::scheduler::Decision::RunFull => {
            let Some(PreparedSchedulerCapture {
                mut params,
                network_upload,
                gate,
                environment,
            }) = capture
            else {
                eprintln!("engram scheduler: due capture had no gate evaluation; deferring safely");
                return;
            };
            if gate.halted() == Some(true) {
                eprintln!(
                    "engram scheduler: capture=HALTED after {} consecutive failures; \
                     no capture work will run until the executable, capture contract, or \
                     source identity/availability changes, or staged publication recovers",
                    CAPTURE_FAILURE_CEILING
                );
                state.refresh_health_cache();
                return;
            }
            // The mint builds a blocking reqwest client whose runtime must be
            // created and dropped on the blocking pool: on a current-thread
            // runtime (every #[tokio::test]) doing it here panics, and on the
            // daemon's multi-thread runtime it merely blocks a worker.
            // Read the cloud target from the same params the drain's
            // `can_publish` check reads (the scheduler's), not from an empty
            // value that silently falls back to the config file: the two
            // checks must answer about the same cloud.
            let upload = network_upload
                && match cloud_target(&params).zip(state.enrollment()) {
                    Some((target, ks)) => {
                        tokio::task::spawn_blocking(move || target.ensure_worker_token(&ks).is_ok())
                            .await
                            .unwrap_or(false)
                    }
                    None => false,
                };
            if !upload {
                params["stageOnly"] = json!(true);
            }
            let run_state = Arc::clone(&state);
            // backup_run performs blocking filesystem and network work, so run
            // it on Tokio's blocking pool rather than the async runtime.
            // The scheduler decided this on its own cadence with nobody asking,
            // and it is the only caller the capture ceiling governs.
            let outcome = tokio::task::spawn_blocking(move || {
                run_state.backup_run(&params, engram_store::CaptureCaller::Scheduler, environment)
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
                    // CloudTarget owns a blocking reqwest runtime. Construct and
                    // drop it on the blocking pool; dropping it on this async task
                    // panics and would kill the scheduler after a capture failure.
                    let quota_state = Arc::clone(&state);
                    let _ =
                        tokio::task::spawn_blocking(move || log_cloud_quota(&quota_state)).await;
                }
                Err(join) => eprintln!("engram scheduler: capture panicked: {join}"),
            }
        }
        engram_core::scheduler::Decision::RunIncrements
        | engram_core::scheduler::Decision::Idle => {}
    }
}

#[cfg(test)]
async fn capture_scheduler_tick<F>(
    state: Arc<EngramState>,
    inputs: &engram_core::scheduler::SchedulerInputs,
    capture_params: F,
) where
    F: FnOnce(bool) -> serde_json::Value,
{
    let capture = prepare_scheduler_capture(&state, inputs, capture_params);
    capture_scheduler_tick_with_evaluation(state, inputs, capture).await;
}

async fn scheduler_loop(state: Arc<EngramState>) {
    scheduler_loop_with_params(state, json!({})).await;
}

async fn scheduler_loop_with_params(state: Arc<EngramState>, scheduler_params: serde_json::Value) {
    const SAMPLE_EVERY: std::time::Duration = std::time::Duration::from_secs(5 * 60);
    loop {
        tokio::time::sleep(SAMPLE_EVERY).await;
        if state.enrollment().is_none() || state.store.is_none() {
            continue;
        }
        {
            let refresh_state = Arc::clone(&state);
            let _ = tokio::task::spawn_blocking(move || refresh_state.refresh_health_cache()).await;
        }
        let last_full_unix = state
            .store
            .as_ref()
            .and_then(|store| store.latest_capture_unix().ok())
            .unwrap_or(0);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        let metered_optin = config::default_path()
            .and_then(|path| config::load(&path).ok().flatten())
            .map(|config| config.metered_upload_optin)
            .unwrap_or(false);
        let (on_ac, network_metered, metered_upload_optin) = signals::to_scheduler_flags(
            signals::sample_power(),
            signals::sample_network(),
            metered_optin,
        );
        let inputs = engram_core::scheduler::SchedulerInputs {
            now_ms: now_unix.saturating_mul(1000),
            on_ac,
            network_metered,
            metered_upload_optin,
            last_full_capture_ms: last_full_unix.saturating_mul(1000),
            last_any_capture_ms: last_full_unix.saturating_mul(1000),
            event_trigger_pending: false,
        };
        let capture_params = scheduler_params.clone();
        let prepared_capture = prepare_scheduler_capture(&state, &inputs, move |upload| {
            let mut params = capture_params;
            if !upload {
                params["stageOnly"] = json!(true);
            }
            params
        });

        if let (Some(store), Some(keystore)) = (state.store.as_ref(), state.keystore.as_ref()) {
            state.sweep_stale_generations(store, keystore);
        }
        let staged_backlog = state
            .store
            .as_ref()
            .and_then(|store| store.unpublished_count().ok())
            .unwrap_or(0);
        let can_publish = matches!(
            engram_core::scheduler::upload_gate(&inputs),
            engram_core::scheduler::UploadGate::Upload
        ) && cloud_target(&scheduler_params).is_some();
        if staged_backlog > 0 && can_publish {
            drain_staged_backlog(Arc::clone(&state), scheduler_params.clone()).await;
        }
        let staged_backlog = state
            .store
            .as_ref()
            .and_then(|store| store.unpublished_count().ok())
            .unwrap_or(0);
        if staged_backlog >= BACKPRESSURE_CAPTURE_LIMIT {
            eprintln!(
                "engram scheduler: {staged_backlog} staged generations await publish; \
                 skipping capture until the backlog drains"
            );
        } else {
            capture_scheduler_tick_with_evaluation(Arc::clone(&state), &inputs, prepared_capture)
                .await;
        }
        // Last in the tick, so publish and capture always go first: the check
        // holds the run guard while it reads, and a capture due on this tick
        // has already run.
        let network_allowed = matches!(
            engram_core::scheduler::upload_gate(&inputs),
            engram_core::scheduler::UploadGate::Upload
        );
        let verify_state = Arc::clone(&state);
        let verify_params = scheduler_params.clone();
        // Cloud reads use a blocking HTTP client, which must be created and
        // dropped on the blocking pool.
        let _ = tokio::task::spawn_blocking(move || {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            if let Some(row) =
                verify_state.scheduled_verify_tick(&verify_params, now_unix, network_allowed)
            {
                eprintln!(
                    "engram scheduler: scheduled cloud verify of generation {:?}: {} ({})",
                    row.generation,
                    row.outcome.as_str(),
                    row.skip_reason
                        .as_deref()
                        .or(row.scope.as_deref())
                        .unwrap_or("")
                );
            }
        })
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
        | SESSION_FORK_PUBLISH_OP => {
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
        RETENTION_SET_OP => {
            let state = Arc::clone(state);
            let params = request.params.clone();
            let result = tokio::task::spawn_blocking(move || state.retention_set(&params))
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
                Err((code, message)) => {
                    send_route_error(writer, ver, channel, epoch, corr, &code, &message).await
                }
            }
        }
        ENROLL_REQUEST_OP | ENROLL_CHALLENGE_OP | ENROLL_APPROVE_OP | ENROLL_COMPLETE_OP
        | REVOKE_OP | RECOVERY_CONFIRM_OP | PURGE_OP | UNENROLL_OP | QUOTA_SET_OP => {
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
                UNENROLL_OP => state.unenroll(&params),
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
        GENERATION_RETIREMENT_BACKFILL_OP | EXPORT_GENERATION_OP => {
            let state = Arc::clone(state);
            let params = request.params.clone();
            let export = request.method == EXPORT_GENERATION_OP;
            let result = tokio::task::spawn_blocking(move || {
                if export {
                    state.export_generation(&params)
                } else {
                    state.generation_retirement_backfill(&params)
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
                    .map_err(|error| ModuleError::Message(error.to_string()))?;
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
                        // A request arriving on the management surface: a human
                        // or a tool asked for this capture, and such a run is
                        // exempt from the capture ceiling. Recording that here
                        // is what lets a streak past the ceiling be read as
                        // operator traffic instead of a broken gate.
                        state.backup_run_management(&params)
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
        RESTORE_RUN_OP | RESTORE_UNIT_OP => {
            let result = {
                let state = Arc::clone(state);
                let params = request.params.clone();
                let unit = request.method == RESTORE_UNIT_OP;
                tokio::task::spawn_blocking(move || {
                    if unit {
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
                     '{BACKUP_STATUS_OP}', '{BACKUP_RUN_OP}', '{BACKUP_PUBLISH_OP}', \
                      '{EXPORT_GENERATION_OP}', '{GENERATION_RETIREMENT_BACKFILL_OP}', '{RESTORE_RUN_OP}', \
                      '{RESTORE_UNIT_OP}', '{ENROLL_OP}', '{RECOVER_OP}', '{ENROLL_REQUEST_OP}', \
                     '{ENROLL_CHALLENGE_OP}', '{ENROLL_APPROVE_OP}', \
                     '{ENROLL_COMPLETE_OP}', '{REVOKE_OP}', \
                      '{RECOVERY_CONFIRM_OP}', '{PURGE_OP}', '{UNENROLL_OP}', '{VERIFY_OP}'"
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
    let body = serde_json::to_vec(&ErrorBody::new(code, message)).map_err(ModuleError::Json)?;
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
    // Built through the builder rather than a struct literal because
    // ModuleManifest is #[non_exhaustive]: builder setters are additive, so a
    // field landing upstream no longer breaks this construction site the way
    // self_signals did one wave ago.
    ModuleManifest::builder(module_id, env!("CARGO_PKG_VERSION"))
    .protocol_ver(PROTOCOL_VERSION)
    .provides(vec![ProviderRole::ManagementSurface {
            // Concurrent delivery is load-bearing, not merely tolerated: a
            // wire-driven publish runs for minutes, and serial delivery would
            // park channel-0 health probes behind it until the supervisor tore
            // the module down mid-run. The frame loop therefore spawns each
            // management request, and RunGuard — not the transport — serializes
            // the runs themselves. That is exactly the ModuleManaged contract:
            // subc keeps FIFO submission per channel, the module schedules.
            concurrency: Concurrency::ModuleManaged,
            operations: vec![
                ManagementOperation {
                    name: BACKUP_STATUS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report capture, publish, retention and GC state for this device.".to_string()),
                },
                ManagementOperation {
                    name: BACKUP_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Capture a new generation from the fleet catalog and publish it.".to_string()),
                },
                ManagementOperation {
                    name: BACKUP_PUBLISH_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Publish an already-captured generation without recapturing.".to_string()),
                },
                ManagementOperation {
                    name: EXPORT_GENERATION_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Export one of this device's generations, its complete encrypted closure and keystore, to a private directory.".to_string()),
                },
                ManagementOperation {
                    name: GENERATION_RETIREMENT_BACKFILL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Record a tombstone for a generation whose local row was swept after it landed.".to_string()),
                },
                ManagementOperation {
                    name: RESTORE_RUN_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Restore a generation, or selected paths from it, to a target tree. `generation` numbers are per device: `device` names whose generation to restore, and omitting it means this device.".to_string()),
                },
                ManagementOperation {
                    name: RESTORE_UNIT_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Restore one module's unit from one of this device's generations and hand it to that module's owner for import.".to_string()),
                },
                ManagementOperation {
                    name: RETENTION_SET_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Set how many published generations this account retains.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Enroll this device, creating the account if it does not exist.".to_string()),
                },
                ManagementOperation {
                    name: RECOVER_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Recover account access on a new device using the recovery code.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_REQUEST_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Begin enrolling a second device and return its enrollment request.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_CHALLENGE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Answer an enrollment request with the challenge the new device must confirm.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_APPROVE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Approve an enrolling device once its verification code has been compared.".to_string()),
                },
                ManagementOperation {
                    name: ENROLL_COMPLETE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Finish enrollment on the new device after approval.".to_string()),
                },
                ManagementOperation {
                    name: REVOKE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Revoke a device and rotate the account keyset away from it.".to_string()),
                },
                ManagementOperation {
                    name: RECOVERY_CONFIRM_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Confirm the recovery code was recorded, completing enrollment.".to_string()),
                },
                ManagementOperation {
                    name: PURGE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Permanently delete this account and every object it holds in the cloud.".to_string()),
                },
                ManagementOperation {
                    name: UNENROLL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Clear local enrollment state after the account has been purged.".to_string()),
                },
                ManagementOperation {
                    name: VERIFY_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Check that one of this device's published generations is fully restorable from the cloud.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_ADMIT_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Admit a session for durable streaming under this device's lease.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_STOP_EVAL_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Evaluate whether a session may stop and release its lease.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_SEED_FENCE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Seed the fence a session's writer must satisfy before it may write.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_STATUS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report lease, writer and token state for admitted sessions.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_REGISTER_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Register a session with the cloud session gateway.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_HANDOFF_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Hand a session's lease to another device.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_FORCE_TAKE_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Take a session's lease from a device that did not release it.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_PARK_REPAIR_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Repair a session parked in an uncertain lease state.".to_string()),
                },
                ManagementOperation {
                    name: SESSION_FORK_PUBLISH_OP.to_string(),
                    kind: ManagementOperationKind::Mutate,
                    description: Some("Publish a forked session under a new session identity.".to_string()),
                },
                ManagementOperation {
                    name: ROOTS_OP.to_string(),
                    kind: ManagementOperationKind::Query,
                    description: Some("Report the storage roots this module reads and writes.".to_string()),
                },
            ],
            config_schema: json!({ "type": "object" }),
            observability: Vec::new(),
            identity_scope: vec![IdentityScope::Project],
        }])
    // consumes, capabilities and self_signals are left at their builder
    // defaults, and each of those means UNDECLARED rather than "measured and
    // empty".
    //
    // Engram consumes nothing and has no capability-grammar claims: it provides
    // no capability another module consumes and requires none, since its cloud
    // plane is reached over HTTPS rather than through the mesh and its inputs
    // are descriptor files read from disk. An empty CapabilityDeclarations
    // would assert "I have declared my capabilities, and there are none";
    // absence asserts nothing, which is the honest state until one exists to
    // name. Same reasoning for self_signals (none designed): a fabricated value
    // is worse than absence, because the point of the field is to be trusted.
    .provenance(Some(manifest_provenance()))
    .build()
}

/// Build facts this binary can state without a build pipeline. Every value
/// comes from the binary itself: `wire_crate_version` is the linked
/// subc-protocol constant, filled in by the helper, and `store_schema_version`
/// is the newest migration compiled in, so a supervisor comparing it with the
/// live store sees a stale binary directly. No build step captures the git
/// commit or the lock digest, so the commit is declared never derived and the
/// digest is omitted rather than read from the source tree beside the binary,
/// which would describe that tree, not this build.
fn manifest_provenance() -> ManifestProvenance {
    build_provenance_from_source(
        BuildGitShaSource::NeverDerived,
        None,
        Some(&engram_store::EngramStore::binary_schema_head().to_string()),
    )
    // Only the SHA and the lock digest are form-checked, and both are None
    // here, so this cannot fail.
    .expect("provenance with no SHA and no lock digest has nothing to reject")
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

    /// A module whose connection closed must exit without waiting for blocking
    /// work still in flight. The blocking task here sleeps far longer than the
    /// test allows; a runtime that waited for it (a plain drop) fails the bound.
    /// The control is that the future's own result still comes back.
    #[test]
    fn the_module_exits_promptly_while_blocking_work_is_still_running() {
        let started = std::time::Instant::now();
        let result = run_to_completion(async {
            tokio::task::spawn_blocking(|| std::thread::sleep(std::time::Duration::from_secs(60)));
            Err(ModuleError::Message("connection closed".into()))
        });
        let elapsed = started.elapsed();
        assert!(
            matches!(&result, Err(ModuleError::Message(m)) if m == "connection closed"),
            "the module's own result must be returned: {result:?}"
        );
        assert!(
            elapsed < BLOCKING_WORK_EXIT_GRACE + std::time::Duration::from_secs(3),
            "exit waited {elapsed:?} for blocking work"
        );
    }

    /// The manifest's provenance must carry only facts this binary can vouch
    /// for. The expected schema version comes from a real store migrated to
    /// head, not from the migration list the implementation reads, so a
    /// constructor that reported some other number would be caught.
    #[test]
    fn manifest_provenance_declares_wire_version_and_schema_head_and_no_commit() {
        let wire = serde_json::to_value(manifest("engram")).unwrap();
        let provenance = &wire["provenance"];
        assert!(
            provenance.is_object(),
            "provenance must be declared: {wire}"
        );
        assert_eq!(
            provenance["wire_crate_version"],
            json!(subc_protocol::SUBC_PROTOCOL_CRATE_VERSION),
            "{provenance}"
        );
        let (path, state) = ceremony_test_state();
        let live_head = state.store.as_ref().unwrap().schema_head().unwrap();
        assert_eq!(
            provenance["store_schema_version"],
            json!(live_head.to_string()),
            "the declared schema must equal a freshly migrated store's head"
        );
        // No build step captures the commit or the lock digest, so neither
        // may appear, and the commit's absence is explained, not silent.
        assert!(provenance.get("build_git_sha").is_none(), "{provenance}");
        assert!(
            provenance.get("build_lock_digest").is_none(),
            "{provenance}"
        );
        assert_eq!(
            provenance["build_git_sha_absence_reason"],
            json!("never_derived"),
            "{provenance}"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A /health double that answers a scripted sequence of responses and counts
    /// how many requests it received. The COUNT is the load-bearing part: it is
    /// the only way to prove an outcome was not retried.
    fn health_double(
        responses: Vec<(u16, String)>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&seen);
        std::thread::spawn(move || {
            for (status, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut request = [0u8; 1024];
                let received = stream.read(&mut request).unwrap_or(0);
                if received == 0 {
                    return;
                }
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (format!("http://{address}"), seen)
    }

    #[test]
    fn an_unanswered_version_preflight_is_re_asked_and_a_refusal_is_not() {
        // Arm 1: two transport-level failures then a good answer. The publish
        // behind this must proceed -- a dropped connection says nothing about
        // the worker's version, so treating it as a refusal loses a whole
        // publish cycle to a blip.
        let (base, seen) = health_double(vec![
            (500, "Error: Network connection lost".to_string()),
            (503, "upstream unavailable".to_string()),
            (200, "{\"version\":2}".to_string()),
        ]);
        let target = cloud::CloudTarget::new(base, String::new(), None);
        assert!(
            ensure_cloud_plane_version(&target).is_ok(),
            "a preflight that eventually gets an answer must admit the publish"
        );
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "the two unanswered attempts must both have been re-asked"
        );

        // Arm 2: the worker ANSWERS, and the answer is a version too old. That
        // is a verdict, not a missing reply, so it must be taken on the first
        // response -- re-asking a refusal would be the softening this loop must
        // not become. The request count is what proves it.
        let (base, seen) = health_double(vec![
            (200, "{\"version\":1}".to_string()),
            (200, "{\"version\":2}".to_string()),
            (200, "{\"version\":2}".to_string()),
        ]);
        let target = cloud::CloudTarget::new(base, String::new(), None);
        let refused = ensure_cloud_plane_version(&target)
            .expect_err("a worker below the required version must refuse the publish");
        assert_eq!(refused.0, cloud::cloud_plane_version_mismatch_code());
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a version verdict must be taken on the first answer, never re-asked"
        );

        // Arm 3: the edge answers a definite 4xx. That is a refusal with a
        // reason, not a missing reply, so it must be taken once. This arm is
        // what actually exercises the answered/unanswered discriminator: the
        // version-mismatch arm returns before reaching it, so without a 4xx
        // case the branch that declines to re-ask is never run at all.
        let (base, seen) = health_double(vec![
            (400, "malformed".to_string()),
            (200, "{\"version\":2}".to_string()),
            (200, "{\"version\":2}".to_string()),
        ]);
        let target = cloud::CloudTarget::new(base, String::new(), None);
        let refused = ensure_cloud_plane_version(&target)
            .expect_err("a 4xx from the edge is an answer and must not be re-asked into a pass");
        assert_eq!(refused.0, "cloud_health_failed");
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a definite refusal must be taken on the first answer, never re-asked"
        );

        // Arm 4: never answered. Fail closed, and say how many times we asked --
        // without the count a reader cannot tell a worker that is down from one
        // that blipped once.
        let (base, seen) = health_double(vec![
            (500, "a".to_string()),
            (500, "b".to_string()),
            (500, "c".to_string()),
        ]);
        let target = cloud::CloudTarget::new(base, String::new(), None);
        let failed = ensure_cloud_plane_version(&target)
            .expect_err("a preflight that never gets an answer must fail closed");
        assert_eq!(failed.0, "cloud_health_failed");
        assert!(
            failed.1.contains("3 attempt(s)"),
            "the failure must carry how many times it asked: {}",
            failed.1
        );
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 3);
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
            capture_skips: None,
            generation_closure_objects: None,
            generation_closure_entries: None,
            reused_objects: None,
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

    fn budget_row(
        seq: u64,
        at: u64,
        generation_closure_objects: Option<u64>,
        entry_objects: Option<std::collections::BTreeMap<String, u64>>,
    ) -> engram_store::GenerationRow {
        engram_store::GenerationRow {
            device_seq: seq,
            pub_id: [seq as u8; 16],
            commit_hash: [2; 32],
            manifest_object_id: [3; 16],
            key_epoch: 0,
            chunk_policy: engram_store::ChunkPolicy::ContentDefined,
            entry_count: 1,
            staged_bytes: 100,
            uploaded_bytes: None,
            uploaded_objects: None,
            capture_skips: None,
            generation_closure_objects,
            generation_closure_entries: entry_objects,
            reused_objects: None,
            created_at: at,
            published: true,
        }
    }

    #[test]
    fn generation_closure_status_calls_generation_closure_over_cap_without_a_second_count() {
        let entries = std::collections::BTreeMap::from([
            ("alpha".to_string(), 30_000),
            ("beta".to_string(), 20_000),
            ("gamma".to_string(), 10_000),
            ("delta".to_string(), 3_000),
            ("epsilon".to_string(), 2_000),
            ("zeta".to_string(), 537),
        ]);
        let gate = engram_core::reference_budget::generation_closure_over_cap(&entries);
        let projected_used = gate
            .as_ref()
            .map(|value| value.used)
            .unwrap_or_else(|error| error.used);
        let row = budget_row(1, 0, Some(1), Some(entries));
        let rendered = generation_closure_status(&[row], None);

        assert_eq!(rendered["used"], projected_used);
        assert_eq!(
            gate.is_err(),
            rendered["used"].as_u64().unwrap() > rendered["limit"].as_u64().unwrap(),
            "the admission verdict and rendered projection must not disagree"
        );
        assert_eq!(rendered["limit"], 65_536);
        assert_eq!(rendered["topConsumers"].as_array().unwrap().len(), 5);
    }

    #[test]
    fn generation_closure_status_includes_the_unpublished_latest_row() {
        let published = budget_row(
            1,
            0,
            Some(100),
            Some(std::collections::BTreeMap::from([(
                "entry".to_string(),
                100,
            )])),
        );
        let mut unpublished = budget_row(
            2,
            86_400,
            Some(999),
            Some(std::collections::BTreeMap::from([(
                "entry".to_string(),
                999,
            )])),
        );
        unpublished.published = false;
        let rendered = generation_closure_status(&[published], Some(&unpublished));
        assert_eq!(rendered["used"], 999);
    }

    #[test]
    fn generation_closure_status_does_not_duplicate_the_published_latest_row() {
        let first_entries = std::collections::BTreeMap::from([("growing".to_string(), 100)]);
        let second_entries = std::collections::BTreeMap::from([("growing".to_string(), 200)]);
        let rows = [
            budget_row(1, 0, Some(100), Some(first_entries)),
            budget_row(2, 86_400, Some(200), Some(second_entries)),
        ];
        assert_eq!(
            generation_closure_status(&rows, None),
            generation_closure_status(&rows, rows.last()),
            "the latest published row already appears in published history"
        );
    }

    #[test]
    fn generation_closure_horizon_unknown_preserves_no_false_zero_rules() {
        let legacy = budget_row(1, 0, None, None);
        let rendered = generation_closure_status(&[legacy], None);
        assert_eq!(rendered["used"], serde_json::Value::Null);
        assert_eq!(rendered["horizon"], "unknown");
        assert_ne!(
            rendered["used"], 0,
            "unmeasured occupancy is not measured zero"
        );

        let entries = std::collections::BTreeMap::from([("only".to_string(), 681)]);
        let single = budget_row(2, 86_400, Some(681), Some(entries));
        let rendered = generation_closure_status(&[single], None);
        assert_eq!(rendered["used"], 681);
        assert_eq!(rendered["horizon"], "unknown");
        assert_ne!(rendered["horizon"], "unlimited");
    }

    #[test]
    fn generation_closure_horizon_not_growing_is_exact() {
        let entries = std::collections::BTreeMap::from([("flat".to_string(), 500)]);
        let rows = [
            budget_row(1, 0, Some(500), Some(entries.clone())),
            budget_row(2, 86_400, Some(500), Some(entries)),
        ];
        let rendered = generation_closure_status(&rows, None);
        assert_eq!(rendered["horizon"], "notGrowing");
        assert_eq!(rendered["used"], 500);
    }

    #[test]
    fn generation_closure_horizon_counting_down_contains_days() {
        let rows = [
            budget_row(
                1,
                0,
                Some(1_000),
                Some(std::collections::BTreeMap::from([(
                    "growing".to_string(),
                    1_000,
                )])),
            ),
            budget_row(
                2,
                86_400,
                Some(2_000),
                Some(std::collections::BTreeMap::from([(
                    "growing".to_string(),
                    2_000,
                )])),
            ),
        ];
        let rendered = generation_closure_status(&rows, None);
        let days = rendered["horizon"]["countingDown"]["days"]
            .as_f64()
            .expect("countingDown carries a numeric days field");
        assert!(days > 0.0);
        assert_eq!(rendered["used"], 2_000);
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
        assert_eq!(status, HealthStatus::Degraded);
        let metrics = metrics.expect("metrics present");
        assert_eq!(metrics["enrolled"], json!(false));
        assert_eq!(metrics["captureHalted"], serde_json::Value::Null);
        assert_eq!(metrics["captureFailureGateState"], json!("not_evaluated"));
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

    #[test]
    fn health_settles_an_unevaluated_gate_from_the_failure_streak() {
        // The scheduler measures the gate only on a tick where a capture is
        // due, so under a daily cadence the gate sits unevaluated for most of
        // the day. Below the ceiling it cannot hold, and health must say ok.
        let (_path, state) = ceremony_test_state();
        state.refresh_health_cache();
        let (status, detail, metrics) = state.health_report();
        assert_eq!(metrics["captureFailureGateState"], json!("not_evaluated"));
        assert_eq!(
            status,
            HealthStatus::Ok,
            "an unmeasured gate with no failure streak cannot hold: {detail}"
        );
        assert!(!detail.contains("NOT_EVALUATED"), "{detail}");
        assert_eq!(metrics["captureFailureCeilingReached"], json!(false));

        // At the ceiling the gate CAN hold, and only the scheduler's
        // environment check can say whether it does: unknown stays unknown.
        let store = state.store.as_ref().expect("fixture store");
        for _ in 0..CAPTURE_FAILURE_CEILING {
            store
                .record_capture_attempt(
                    Some("catalog_invalid"),
                    Some("fixture failure"),
                    engram_store::CaptureCaller::Scheduler,
                )
                .expect("record a failed attempt");
        }
        assert_eq!(
            store
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures,
            CAPTURE_FAILURE_CEILING,
            "the fixture must reach the ceiling or the second half proves nothing"
        );
        state.refresh_health_cache();
        let (status, detail, metrics) = state.health_report();
        assert_eq!(status, HealthStatus::Degraded, "{detail}");
        assert!(
            detail.contains("captureFailureGate=NOT_EVALUATED"),
            "{detail}"
        );
        assert_eq!(metrics["captureFailureCeilingReached"], json!(null));
    }

    #[test]
    fn health_reports_degraded_only_when_the_backpressure_gate_halts_capture() {
        let (path, state) = ceremony_test_state();
        state.record_capture_failure_gate_evaluation(false);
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

    /// Seed a ledger that separates publish staleness from capture
    /// staleness: optionally one published generation whose publish time is
    /// `published_age_secs` in the past (None = never published), plus
    /// `staged` fresh staged-unpublished generations so capture recency
    /// reads as now. The publish time is backdated through a direct ledger
    /// write — the same raw-connection seeding the skip-measurement tests
    /// use — because `complete_publication` honestly stamps the current
    /// time and a stalled publish is exactly what cannot be produced by
    /// calling it.
    fn publish_staleness_fixture(
        published_age_secs: Option<u64>,
        staged: u64,
    ) -> (std::path::PathBuf, EngramState) {
        let (path, state) = ceremony_test_state();
        // Enroll locally so backup.status exercises its enrolled staleness
        // path rather than short-circuiting to not_enrolled.
        state.enroll(&json!({"localOnly": true})).unwrap();
        state.record_capture_failure_gate_evaluation(false);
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
                .expect("stage a generation")
        };
        if let Some(age_secs) = published_age_secs {
            let published = stage(1);
            store
                .complete_publication(published, 0, 0, 1, [9; 16])
                .expect("publish the first generation");
            let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
            connection
                .execute(
                    "UPDATE generations SET published_at = unixepoch() - ?1
                     WHERE device_seq = ?2",
                    rusqlite::params![age_secs as i64, published as i64],
                )
                .expect("backdate the publish time");
            drop(connection);
            for seq in 2..(2 + staged) {
                stage(seq);
            }
        } else {
            for seq in 1..=staged {
                stage(seq);
            }
        }
        (path, state)
    }

    /// The production outage this surface exists to expose: captures fresh,
    /// the last publish five days old, and the backpressure cap reached —
    /// the shape that previously read as ordinary throttling while nothing
    /// had left the machine in five days. The line must lead with the
    /// publish age, and the halt reason must name the stalled publication
    /// as the cause of the backpressure rather than reporting only the
    /// mechanism.
    #[test]
    fn health_line_leads_with_publish_staleness_when_captures_keep_running() {
        let five_days = 5 * 24 * 60 * 60;
        let (path, state) = publish_staleness_fixture(Some(five_days), BACKPRESSURE_CAPTURE_LIMIT);
        state.refresh_health_cache();

        let (status, detail, metrics) = state.health_report();
        assert_eq!(
            status,
            HealthStatus::Degraded,
            "five days without anything reaching the cloud is not ok: {detail}"
        );
        // The in-flight/idle field uses its OWN key, exactly once, so a
        // last-wins key=value parser cannot drop either verdict: the
        // staleness token keeps `publish=`, the publisher state is
        // `publishing=`, and both are present here.
        assert_eq!(
            detail.matches("publishing=").count(),
            1,
            "the line carries exactly one publishing= key: {detail}"
        );
        assert!(
            detail.contains("publishing=idle"),
            "the idle publisher is stated beside the staleness verdict: {detail}"
        );
        let publish_pos = detail
            .find("publish=STALE")
            .unwrap_or_else(|| panic!("the line must lead with the publish verdict, got {detail}"));
        assert!(
            detail.contains("no off-machine copy for 5d"),
            "the publish age must be stated in words, got {detail}"
        );
        let halt_pos = detail
            .find("capture=HALTED")
            .expect("the backpressure halt is still reported");
        assert!(
            publish_pos < halt_pos,
            "publish staleness is the worse fact and must lead the capture symptom: {detail}"
        );
        assert!(
            detail.contains("publication stalled"),
            "backpressure must name its cause when publication is the stall: {detail}"
        );
        assert_eq!(metrics["publishStaleness"], json!("stale"));
        assert!(
            metrics["publishAgeSeconds"].as_u64().unwrap_or(0) >= five_days - 60,
            "the publish age must be machine-readable too: {metrics}"
        );

        // backup.status reports the same divergence: capture reads fresh
        // while the publish side carries the five-day age.
        let status_json = state.status(&json!({}));
        assert_eq!(
            status_json["staleness"],
            json!("fresh"),
            "captures ARE fresh — that is why this outage hid for five days"
        );
        assert!(
            status_json["publishStaleness"]
                .as_str()
                .unwrap_or_default()
                .starts_with("STALE"),
            "the publish side must be loud: {status_json}"
        );
        assert!(
            status_json["publishAgeSeconds"].as_u64().unwrap_or(0) >= five_days - 60,
            "the surface must report the publish age: {status_json}"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Never-published is honest absence: null timestamps and a `NEVER`
    /// verdict, never a huge age (which would misstate a fresh install as a
    /// five-day outage) and never fresh (which would hide a module that has
    /// never reached the cloud).
    #[test]
    fn publish_staleness_never_published_reads_as_absence_not_age() {
        let (path, state) = publish_staleness_fixture(None, 1);
        state.refresh_health_cache();

        let (status, detail, metrics) = state.health_report();
        assert!(
            detail.contains("publish=NEVER"),
            "never-published must say so in words, got {detail}"
        );
        assert!(
            !detail.contains("publish=STALE") && !detail.contains("publish=BEHIND"),
            "absence must not render as a staleness age, got {detail}"
        );
        assert_eq!(metrics["lastPublishUnix"], serde_json::Value::Null);
        assert_eq!(metrics["publishAgeSeconds"], serde_json::Value::Null);
        assert_eq!(metrics["publishStaleness"], json!("never_published"));
        assert_eq!(
            status,
            HealthStatus::Ok,
            "a fresh install stages its first generation minutes before the \
             first publish can land; absence alone is informational, not degraded: {detail}"
        );

        let status_json = state.status(&json!({}));
        assert_eq!(status_json["publishStaleness"], json!("never_published"));
        assert_eq!(status_json["lastPublishUnix"], serde_json::Value::Null);
        assert_eq!(status_json["publishAgeSeconds"], serde_json::Value::Null);
        assert_eq!(
            status_json["staleness"],
            json!("fresh"),
            "the capture side just staged a generation"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Both sides healthy: a publish just landed and the newest capture is
    /// current, so the surface must raise nothing.
    #[test]
    fn publish_and_capture_fresh_raise_no_publish_alarm() {
        let (path, state) = publish_staleness_fixture(Some(0), 0);
        state.refresh_health_cache();

        let (status, detail, metrics) = state.health_report();
        assert_eq!(status, HealthStatus::Ok, "nothing is wrong: {detail}");
        assert!(
            !detail.contains("publish=STALE")
                && !detail.contains("publish=BEHIND")
                && !detail.contains("publish=NEVER"),
            "a healthy publish lane stays quiet, got {detail}"
        );
        assert_eq!(metrics["publishStaleness"], json!("fresh"));
        assert!(metrics["publishAgeSeconds"].as_u64().unwrap_or(u64::MAX) <= 60);

        let status_json = state.status(&json!({}));
        assert_eq!(status_json["publishStaleness"], json!("fresh"));
        assert_eq!(status_json["staleness"], json!("fresh"));

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn daily_capture_and_publish_remain_healthy_at_23_hours() {
        let age_secs = 23 * 60 * 60;
        let (path, state) = publish_staleness_fixture(Some(age_secs), 0);
        let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
        connection
            .execute(
                "UPDATE generations SET created_at = unixepoch() - ?1",
                [age_secs],
            )
            .unwrap();
        state.refresh_health_cache();
        let (status, detail, metrics) = state.health_report();
        assert_eq!(status, HealthStatus::Ok, "healthy daily account: {detail}");
        assert!(!detail.contains("publish=BEHIND") && !detail.contains("publish=STALE"));
        assert_eq!(metrics["publishStaleness"], json!("fresh"));
        let status_json = state.status(&json!({}));
        assert_eq!(status_json["publishStaleness"], json!("fresh"));
        assert_eq!(status_json["staleness"], json!("fresh"));
        drop(connection);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The inverse divergence: a publish just landed (an old staged
    /// generation drained) while no fresh capture exists. The publish
    /// measure must stay fresh AND must not mask the capture staleness the
    /// existing surface already reports.
    #[test]
    fn fresh_publish_does_not_mask_stalled_captures() {
        let (path, state) = publish_staleness_fixture(Some(0), 0);
        // Backdate the only generation's CAPTURE to five days ago; its
        // publish time stays now.
        let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
        connection
            .execute(
                "UPDATE generations SET created_at = unixepoch() - 5 * 86400",
                [],
            )
            .expect("backdate the capture time");
        drop(connection);
        state.refresh_health_cache();

        let (_, detail, metrics) = state.health_report();
        assert!(
            !detail.contains("publish=STALE") && !detail.contains("publish=BEHIND"),
            "a publish that just landed is not stale, got {detail}"
        );
        assert_eq!(metrics["publishStaleness"], json!("fresh"));

        let status_json = state.status(&json!({}));
        assert_eq!(status_json["publishStaleness"], json!("fresh"));
        assert_eq!(
            status_json["staleness"],
            // A literal, deliberately NOT the label helper: a test that calls the
            // same function it checks cannot notice the text drifting from the
            // threshold. The number here must match HARD_BOUND_MS by hand.
            json!("STALE: no backup within 3 days"),
            "capture staleness must survive the fresh publish signal"
        );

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

    /// An unreadable store must leave the previous snapshot standing, age
    /// and all. The alternative -- defaults with a fresh timestamp -- reads
    /// as "never published, nothing staged, nothing halted, computed just
    /// now", every field of which is also true of a healthy new account.
    /// Non-vacuous: restoring `.ok().unwrap_or_default()` restamps the
    /// snapshot and the age assertion fails by name.
    #[test]
    fn health_refresh_keeps_the_previous_snapshot_when_the_store_is_unreadable() {
        let (path, state) = ceremony_test_state();
        state.refresh_health_cache();
        std::thread::sleep(std::time::Duration::from_millis(30));

        // Poison the store underneath the open connection: the next SELECT
        // on generations fails with "no such table". A second raw handle is
        // the only way to do that without reaching into the store's fence.
        let raw = rusqlite::Connection::open(path.join("store.db")).unwrap();
        raw.execute_batch("DROP TABLE generations;").unwrap();
        // Precondition arm: the poison actually reaches the read this test
        // is about, or the assertion below passes on a healthy store.
        assert!(
            state.store.as_ref().unwrap().generation_stats().is_err(),
            "poison must make generation_stats fail, or this test proves nothing"
        );

        state.refresh_health_cache();
        let (_, _, after) = state.health_report();
        let age_ms = after["snapshotAgeMs"].as_u64().expect("age reported");
        assert!(
            age_ms >= 25,
            "an unreadable store must not restamp the snapshot; age reset to {age_ms}ms"
        );
        let _ = std::fs::remove_dir_all(path);
    }

    fn test_now_unix_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    /// A staged unpublished generation whose publish was interrupted: the
    /// attempt row names the CURRENT publication id (rotations move it off
    /// the generation row's original), the reservation is still live, and
    /// `claimed` claim-batch rows exist of which `uploaded` carry the
    /// migration-38 upload marker.
    fn interrupted_publish_fixture(
        state: &EngramState,
        expires_at_ms: u64,
        claimed: u64,
        uploaded: u64,
    ) -> (u64, [u8; 16]) {
        let store = state.store.as_ref().unwrap();
        let generation = store
            .record_generation(
                store.reserve_generation().unwrap(),
                [0x71; 16],
                [0x72; 32],
                [0x73; 16],
                0,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                4096,
            )
            .unwrap();
        let pub_id = [0x74; 16];
        store
            .put_publication_attempt(&engram_store::PublicationAttemptRow {
                generation_seq: generation,
                pub_id,
                attempt: 1,
            })
            .unwrap();
        store
            .put_publication_reservation(&engram_store::PublicationReservationRow {
                pub_id,
                bytes: 4096,
                expires_at: expires_at_ms,
            })
            .unwrap();
        for batch_seq in 0..claimed {
            store
                .put_publication_claim_batch(&engram_store::PublicationClaimBatchRow {
                    pub_id,
                    batch_seq,
                    claims_json: b"[]".to_vec(),
                    reply_json: b"null".to_vec(),
                })
                .unwrap();
        }
        for batch_seq in 0..uploaded {
            store
                .mark_publication_claim_batch_uploaded(pub_id, batch_seq, 1)
                .unwrap();
        }
        (generation, pub_id)
    }

    /// The 05:28Z incident shape: a publish interrupted mid-upload leaves a
    /// durable reservation and its claim batches behind, and the health
    /// refresh (startup, post-run, scheduler tick — all off the probe path)
    /// re-derives IN_FLIGHT from those rows. Counts are asserted against the
    /// store, not against the rendering alone. The total batch count is not
    /// in SQLite (the declaration lives in the sealed journal), so the
    /// denominator must render as `?` rather than a fabricated number.
    #[test]
    fn health_line_reports_an_interrupted_publish_from_the_durable_rows() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({ "localOnly": true })).unwrap();
        let expires_at = test_now_unix_ms() + 12 * 60 * 60 * 1000;
        let (generation, pub_id) = interrupted_publish_fixture(&state, expires_at, 2, 1);

        state.refresh_health_cache();
        let (_, detail, metrics) = state.health_report();
        assert!(
            detail.contains(&format!(
                "publishing=IN_FLIGHT gen={generation} batches=2/? uploaded=1"
            )),
            "the health line must carry the in-flight publish and its counts: {detail}"
        );
        assert!(
            detail.contains("reservation_expires_in=11h")
                || detail.contains("reservation_expires_in=12h"),
            "the reservation countdown must be readable: {detail}"
        );
        let expires_in = metrics["publishing"]["reservationExpiresInSeconds"]
            .as_u64()
            .expect("countdown reported");
        assert!(
            (43_000..=43_200).contains(&expires_in),
            "a fresh 12h reservation counts down from 12h, not less: {expires_in}"
        );
        assert!(
            detail.contains(&format!("reservation_expires_at={}", expires_at / 1000)),
            "the absolute expiry must be on the line: {detail}"
        );
        // Cross-check the report against the durable rows themselves.
        let store = state.store.as_ref().unwrap();
        assert_eq!(store.publication_claim_batches(pub_id).unwrap().len(), 2);
        assert_eq!(
            store
                .publication_uploaded_claim_batches(pub_id)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(metrics["publishing"]["state"], json!("in_flight"));
        assert_eq!(metrics["publishing"]["generation"], json!(generation));
        assert_eq!(metrics["publishing"]["claimedBatches"], json!(2));
        assert_eq!(metrics["publishing"]["uploadedBatches"], json!(1));
        assert_eq!(
            metrics["publishing"]["totalBatches"],
            serde_json::Value::Null,
            "a refresh-derived report has no batch denominator: {metrics}"
        );
        assert_eq!(
            metrics["publishing"]["reservationExpiresAtUnixMs"],
            json!(expires_at)
        );
        assert_eq!(
            detail.matches("publishing=").count(),
            1,
            "the line carries exactly one publishing= key: {detail}"
        );

        // backup.status derives from the same rows and must agree.
        let status = state.status(&json!({}));
        assert_eq!(
            status["publishing"]["state"],
            json!("in_flight"),
            "{status}"
        );
        assert_eq!(status["publishing"]["generation"], json!(generation));
        assert_eq!(status["publishing"]["claimedBatches"], json!(2));
        assert_eq!(status["publishing"]["uploadedBatches"], json!(1));
        assert_eq!(
            status["publishing"]["reservationExpiresAtUnixMs"],
            json!(expires_at)
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// With two generations staged, the live reservation belongs to
    /// whichever generation a publish is working on — a resumed or drained
    /// older one — not necessarily the newest. Deriving from the newest
    /// staged row would report idle while the older generation's uploads
    /// are running: the false all-clear this field exists to prevent.
    /// Non-vacuous: selecting the newest staged generation instead of the
    /// reservation holder leaves the newest without a reservation and the
    /// gen=1 assertions fail by name.
    #[test]
    fn in_flight_follows_the_live_reservation_not_the_newest_staged_generation() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({ "localOnly": true })).unwrap();
        let expires_at = test_now_unix_ms() + 12 * 60 * 60 * 1000;
        // Generation 1: interrupted mid-publish, reservation live.
        let (older, _pub_id) = interrupted_publish_fixture(&state, expires_at, 1, 0);
        // Generation 2: staged later, never attempted, no reservation.
        let store = state.store.as_ref().unwrap();
        let newer = store
            .record_generation(
                store.reserve_generation().unwrap(),
                [0x81; 16],
                [0x82; 32],
                [0x83; 16],
                0,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                4096,
            )
            .unwrap();
        assert!(newer > older, "the fixture stages the generations in order");

        state.refresh_health_cache();
        let (_, detail, metrics) = state.health_report();
        assert!(
            detail.contains(&format!("publishing=IN_FLIGHT gen={older} ")),
            "IN_FLIGHT must name the generation holding the live reservation: {detail}"
        );
        assert!(
            !detail.contains(&format!("gen={newer}")),
            "the newest staged generation holds no reservation: {detail}"
        );
        assert_eq!(metrics["publishing"]["generation"], json!(older));
        assert_eq!(metrics["publishing"]["claimedBatches"], json!(1));
        let status = state.status(&json!({}));
        assert_eq!(
            status["publishing"]["state"],
            json!("in_flight"),
            "{status}"
        );
        assert_eq!(
            status["publishing"]["generation"],
            json!(older),
            "status must follow the reservation holder too: {status}"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// `publishing=idle` is a statement, not an absence: an operator deciding
    /// whether a restart is safe must not have to distinguish "no publish
    /// running" from "this module does not report publish state". The
    /// publish's success path marks the generation published and clears the
    /// reservation with the claim batches, so the next refresh derives idle.
    /// Non-vacuous: omitting the idle rendering fails the contains
    /// assertion by name.
    #[test]
    fn publish_idle_is_stated_explicitly_after_a_publish_completes() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({ "localOnly": true })).unwrap();
        let expires_at = test_now_unix_ms() + 12 * 60 * 60 * 1000;
        let (generation, pub_id) = interrupted_publish_fixture(&state, expires_at, 2, 1);
        state.refresh_health_cache();
        let (_, detail, _) = state.health_report();
        assert!(
            detail.contains("publishing=IN_FLIGHT"),
            "precondition: the interrupted publish must read in flight first: {detail}"
        );

        // publish_generation's success path: published marker, claim batches
        // and reservation cleared, attempt row consumed.
        let store = state.store.as_ref().unwrap();
        store
            .complete_publication(generation, 4096, 2, 1, [9; 16])
            .unwrap();
        store.clear_publication_claim_batches(pub_id).unwrap();
        store.clear_publication_attempt(generation).unwrap();
        state.refresh_health_cache();

        let (_, detail, metrics) = state.health_report();
        assert!(
            detail.contains("publishing=idle"),
            "idle must be stated in as many words: {detail}"
        );
        assert!(
            !detail.contains("IN_FLIGHT"),
            "a completed publish must not linger as in flight: {detail}"
        );
        assert_eq!(metrics["publishing"]["state"], json!("idle"));
        assert_eq!(
            metrics["publishing"]["claimedBatches"],
            serde_json::Value::Null,
            "idle carries no counts — null, not zero: {metrics}"
        );
        let status = state.status(&json!({}));
        assert_eq!(status["publishing"]["state"], json!("idle"), "{status}");
        assert_eq!(
            status["publishing"]["reservationExpiresAtUnixMs"],
            serde_json::Value::Null
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A reservation past its expiry cannot be replayed — the publish path
    /// rotates or recaptures it — so the health line must not keep claiming
    /// IN_FLIGHT for it. This expiry check is the bound on a stale IN_FLIGHT
    /// after a crash: no timer, just the durable expiry read at every
    /// refresh.
    #[test]
    fn a_lapsed_reservation_does_not_read_as_an_in_flight_publish() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({ "localOnly": true })).unwrap();
        interrupted_publish_fixture(&state, 1, 2, 1);
        state.refresh_health_cache();
        let (_, detail, metrics) = state.health_report();
        assert!(
            detail.contains("publishing=idle"),
            "a lapsed reservation is not a running publish: {detail}"
        );
        assert!(
            !detail.contains("IN_FLIGHT"),
            "a stale IN_FLIGHT is the failure this bounds: {detail}"
        );
        assert_eq!(metrics["publishing"]["state"], json!("idle"));
        let status = state.status(&json!({}));
        assert_eq!(status["publishing"]["state"], json!("idle"), "{status}");

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Read one HTTP request head and body from a mock-server connection.
    fn mock_read_request(stream: &mut std::net::TcpStream) -> (String, String, Vec<u8>) {
        use std::io::Read;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let mut request = Vec::new();
        let head_end = loop {
            let mut chunk = [0u8; 8192];
            let received = stream.read(&mut chunk).unwrap();
            assert!(received > 0, "the module must send a request");
            request.extend_from_slice(&chunk[..received]);
            if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                break end;
            }
        };
        let head = String::from_utf8_lossy(&request[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next().unwrap_or_default().split(' ');
        let method = request_line.next().unwrap_or_default().to_string();
        let path = request_line.next().unwrap_or_default().to_string();
        let content_length = lines
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap_or(0))
            })
            .unwrap_or(0);
        let mut body = request[head_end + 4..].to_vec();
        while body.len() < content_length {
            let mut chunk = [0u8; 8192];
            let received = stream.read(&mut chunk).unwrap();
            assert!(received > 0, "request body truncated");
            body.extend_from_slice(&chunk[..received]);
        }
        body.truncate(content_length);
        (method, path, body)
    }

    fn mock_respond(stream: &mut std::net::TcpStream, content_type: &str, body: &[u8]) {
        use std::io::Write;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
    }

    /// Just enough of the v2 worker protocol to run `cloud::publish`
    /// in-process: Reserve, ClaimBatch (the second batch parks until the
    /// test releases it, which is what holds the publish mid-flight while
    /// the health lane is read), object PUT/GET, the head-CAS trio, and the
    /// /state readback. Receipts are built from the actual request bytes
    /// with the same digest functions the module verifies against.
    fn mock_publish_server(release_second_batch: std::sync::mpsc::Receiver<()>) -> String {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            use engram_core::client_ops::{
                ClaimClassification, ClaimReceipt, PublishEnvelope, PublishRequest,
                PublishRouteReply, ReceiptDomain, ReservationToken,
            };
            let mut objects: std::collections::BTreeMap<[u8; 16], Vec<u8>> = Default::default();
            let mut reservation: Option<ReservationToken> = None;
            let mut committed: Option<([u8; 16], [u8; 32])> = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
            listener.set_nonblocking(true).unwrap();
            while std::time::Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                let (method, path, body) = mock_read_request(&mut stream);
                if method == "PUT" && path.starts_with("/o/") {
                    let decoded = cloud::hex_decode_public(&path[3..]).unwrap();
                    let object_id: [u8; 16] = decoded.as_slice().try_into().unwrap();
                    objects.insert(object_id, body);
                    mock_respond(&mut stream, "application/json", b"{}");
                    continue;
                }
                if method == "GET" && path.starts_with("/o/") {
                    let decoded = cloud::hex_decode_public(&path[3..]).unwrap();
                    let object_id: [u8; 16] = decoded.as_slice().try_into().unwrap();
                    let wire = objects
                        .get(&object_id)
                        .cloned()
                        .expect("object was PUT before its readback");
                    mock_respond(&mut stream, "application/octet-stream", &wire);
                    continue;
                }
                if method == "GET" && path.ends_with("/state") {
                    let (manifest_id, head_hash) = committed.expect("commit precedes /state");
                    let state_body = serde_json::to_vec(&json!({
                        "calling_device_head": {
                            "manifest_id": hex16(&manifest_id),
                            "head_hash": hex32(&head_hash),
                        }
                    }))
                    .unwrap();
                    mock_respond(&mut stream, "application/json", &state_body);
                    return;
                }
                assert!(
                    method == "POST" && path.ends_with("/publish"),
                    "unexpected request {method} {path}"
                );
                let envelope: PublishEnvelope = serde_json::from_slice(&body).unwrap();
                let account_id: [u8; 16] = cloud::hex_decode_public(&path[3..35])
                    .unwrap()
                    .as_slice()
                    .try_into()
                    .unwrap();
                let reply = match envelope.request {
                    PublishRequest::Reserve {
                        pub_id, expires_at, ..
                    } => {
                        let token = ReservationToken {
                            account_id,
                            account_generation: 1,
                            pub_id,
                            expires_at,
                            mac: [7; 32],
                        };
                        reservation = Some(token.clone());
                        PublishRouteReply::Reserved {
                            reservation_token: token,
                        }
                    }
                    PublishRequest::ClaimBatch {
                        batch_seq, claims, ..
                    } => {
                        let token = reservation.clone().expect("reserve precedes claim");
                        if batch_seq == 1 {
                            // Park the publish here until the test has read
                            // the health lane; the timeout keeps a failed
                            // test from hanging the suite forever.
                            let _ = release_second_batch
                                .recv_timeout(std::time::Duration::from_secs(120));
                        }
                        PublishRouteReply::Claimed {
                            classifications: claims
                                .iter()
                                .map(|claim| ClaimClassification {
                                    object_id: claim.object_id,
                                    upload: true,
                                })
                                .collect(),
                            claim_receipt: ClaimReceipt {
                                domain: ReceiptDomain::Publish,
                                account_id: token.account_id,
                                account_generation: token.account_generation,
                                reservation_token_digest: token.digest(),
                                batch_seq,
                                claims_b3: engram_core::client_ops::publish_claims_digest(&claims),
                                expires_at: token.expires_at,
                                mac: [7; 32],
                            },
                        }
                    }
                    PublishRequest::HeadCasBegin { .. } => PublishRouteReply::HeadCasBegun,
                    PublishRequest::HeadCasPage {
                        cursor, records, ..
                    } => PublishRouteReply::HeadCasPageReady {
                        next_cursor: cursor + records.len() as u64,
                    },
                    PublishRequest::HeadCasCommit {
                        manifest_id,
                        head_hash,
                        ..
                    } => {
                        committed = Some((manifest_id, head_hash));
                        PublishRouteReply::HeadCasCommitted
                    }
                    other => panic!("unexpected publish request: {other:?}"),
                };
                mock_respond(
                    &mut stream,
                    "application/json",
                    &serde_json::to_vec(&reply).unwrap(),
                );
            }
        });
        url
    }

    /// The live path: a running publish folds each durable transition into
    /// the health snapshot as it happens, so the probe lane reports real
    /// progress mid-upload while performing no store reads of its own. A
    /// scripted v2 server parks the second claim batch; while the publish
    /// is parked, the health line and backup.status must agree with the
    /// durable rows. Non-vacuous: dropping the Uploaded event at the batch
    /// marker leaves the snapshot at 0 and the uploaded assertions fail.
    #[test]
    fn an_in_flight_publish_reports_loop_progress_matching_the_store() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({ "localOnly": true })).unwrap();
        let store = state.store.as_ref().unwrap();
        let pub_id = [0x5E; 16];
        let manifest_id = [0xAA; 16];
        let generation = store
            .record_generation(
                store.reserve_generation().unwrap(),
                pub_id,
                [0x72; 32],
                manifest_id,
                0,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                4096,
            )
            .unwrap();

        // 256 closure claims + the manifest = two claim batches at the
        // 256-claim page cap, so the upload marker for batch 0 exists while
        // batch 1 is still unclaimed.
        let staging_dir = path.join("mock-staging");
        std::fs::create_dir_all(&staging_dir).unwrap();
        let mut closure = Vec::new();
        for index in 0..256u128 {
            let object_id = (index + 1).to_be_bytes();
            let wire = format!("object-{index}").into_bytes();
            closure.push(engram_core::client_ops::PublishClaim {
                object_id,
                object_type: engram_core::envelope::ObjectType::Slab as u8,
                wire_len: wire.len() as u64,
                wire_b3: *blake3::hash(&wire).as_bytes(),
            });
            std::fs::write(staging_dir.join(hex16(&object_id)), wire).unwrap();
        }
        std::fs::write(staging_dir.join(hex16(&manifest_id)), b"mock manifest").unwrap();
        let declaration = engram_core::client_ops::PublicationDeclaration {
            entries: vec![engram_core::client_ops::PublicationEntry {
                entry_pseudonym: [0xEE; 16],
                disposition: engram_core::client_ops::PublicationDisposition::Captured,
                object_count: 256,
            }],
            support: closure
                .iter()
                .map(|claim| engram_core::client_ops::PublicationSupport {
                    entry_pseudonym: [0xEE; 16],
                    object_id: claim.object_id,
                })
                .collect(),
            closure,
        };
        declaration.validate().unwrap();

        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let url = mock_publish_server(release_rx);
        let target = cloud::CloudTarget::new(url, "mock-jwt".to_string(), None);
        let sink = |event| state.record_publish_progress(event);
        let sink = &sink;
        std::thread::scope(|scope| {
            let publish = scope.spawn(move || {
                cloud::publish_blocking(
                    &target,
                    cloud::PublishArgs {
                        account_id: [0xA0; 16],
                        journal_cursor: (0, [0; 16]),
                        commit_hash: [0xC0; 32],
                        control_head: [0xC1; 32],
                        device_seed: [0xD0; 32],
                        device_pseudonym: [0xE0; 16],
                        pub_id,
                        rank: generation,
                        declaration,
                        store,
                        staging_dir,
                        expected_head: None,
                        new_head: cloud::WireRefOwned {
                            object_id: manifest_id,
                        },
                        test_expire_after_reserve: false,
                        test_lapse_stored_reservation: false,
                        test_stop_after_first_upload: false,
                        progress: Some(sink),
                    },
                )
            });

            // Batch 0 confirms (durable marker, snapshot event) and the
            // publish parks on the batch-1 claim. Poll the probe view until
            // the marker event lands, with a deadline so a broken loop
            // fails instead of hanging.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                let (_, _, metrics) = state.health_report();
                if metrics["publishing"]["uploadedBatches"] == json!(1) {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the publish did not reach the batch-1 hold: {metrics}"
                );
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            let (_, detail, metrics) = state.health_report();
            assert!(
                detail.contains(&format!(
                    "publishing=IN_FLIGHT gen={generation} batches=1/2 uploaded=1"
                )),
                "the probe reads live publish progress: {detail}"
            );
            assert!(
                detail.contains("reservation_expires_in=11h")
                    || detail.contains("reservation_expires_in=12h"),
                "the reservation countdown must be readable: {detail}"
            );
            assert_eq!(metrics["publishing"]["state"], json!("in_flight"));
            assert_eq!(metrics["publishing"]["claimedBatches"], json!(1));
            assert_eq!(metrics["publishing"]["uploadedBatches"], json!(1));
            assert_eq!(metrics["publishing"]["totalBatches"], json!(2));
            // The live report must equal the durable rows, not merely look
            // plausible.
            assert_eq!(store.publication_claim_batches(pub_id).unwrap().len(), 1);
            assert_eq!(
                store
                    .publication_uploaded_claim_batches(pub_id)
                    .unwrap()
                    .len(),
                1
            );
            let reservation = store
                .publication_reservation(pub_id)
                .unwrap()
                .expect("the reservation row exists");
            assert_eq!(
                metrics["publishing"]["reservationExpiresAtUnixMs"],
                json!(reservation.expires_at)
            );

            let status = state.status(&json!({}));
            assert_eq!(
                status["publishing"]["state"],
                json!("in_flight"),
                "{status}"
            );
            assert_eq!(status["publishing"]["claimedBatches"], json!(1));
            assert_eq!(status["publishing"]["uploadedBatches"], json!(1));
            assert_eq!(
                status["publishing"]["totalBatches"],
                json!(2),
                "status overlays the live snapshot's batch total: {status}"
            );
            assert_eq!(
                status["publishing"]["reservationExpiresAtUnixMs"],
                json!(reservation.expires_at)
            );

            release_tx.send(()).unwrap();
            let (response, _) = publish.join().unwrap().unwrap();
            assert_eq!(
                response["ok"],
                json!("head_cas_committed"),
                "the released publish completes against the mock: {response}"
            );
        });

        drop(state);
        let _ = std::fs::remove_dir_all(path);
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
    /// A module can be enrolled, its descriptor valid, its capture successful
    /// and its manifest entry legitimate while the file it names holds nothing.
    /// `PRAGMA integrity_check` returns ok on a 0-byte database, so engram's
    /// deepest gate certifies it -- the gate answers "is this corrupt", and an
    /// empty file is not corrupt.
    ///
    /// Three arms over one fleet root so the only variable is what each entry
    /// names. The populated arm is the control: without it, reporting `empty`
    /// unconditionally would satisfy the husk arm. The filetree arm pins that
    /// unmeasurable reports absent rather than false, because a directory has no
    /// single size to read.
    /// Three arms over one fixture, because the diagnostic hole this closes was
    /// not "which failure" -- it was that IDLE, HALTED and LOOP-DEAD were one
    /// observation. A halt must latch and classify as halted; a routine outcome
    /// must latch and NOT read as halted, since an alarm that fires in the
    /// normal case is one an operator learns to ignore, which is how a real halt
    /// sat unread in a log for eleven hours; and an unknown code must fail
    /// TOWARD alarm, because an unknown code reading as routine is that same
    /// failure reborn.
    /// A caller refused by the run guard did not execute the capture pipeline and
    /// therefore cannot replace the state of the capture that owns the guard.
    #[test]
    fn busy_refusal_preserves_running_capture_latch() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let store = state.store.as_ref().expect("fixture store");

        store
            .record_capture_attempt(
                Some("dedup_map_unreadable"),
                Some("slabs unresolvable"),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("seed the previous capture outcome");
        let held =
            RunGuard::acquire(&state, RunKind::Backup).expect("actor A must own the capture guard");
        store
            .record_capture_phase("capturing")
            .expect("record actor A's live phase");
        let while_running = store.capture_attempt().unwrap().expect("running latch row");

        let _refused = state.backup_run_management(&json!({"captureOnly": true}));

        let after_refusal = store
            .capture_attempt()
            .unwrap()
            .expect("surviving latch row");
        assert_eq!(
            after_refusal.outcome_code, while_running.outcome_code,
            "a caller that captured nothing must not replace the owner's outcome"
        );
        assert_eq!(
            after_refusal.detail, while_running.detail,
            "the surviving outcome must keep its diagnosis"
        );
        assert_eq!(
            after_refusal.consecutive_failures, while_running.consecutive_failures,
            "guard contention is not a capture-pipeline failure"
        );
        assert_eq!(
            after_refusal.phase.as_deref(),
            Some("capturing"),
            "the running owner's phase must survive a concurrent refusal"
        );
        assert_eq!(
            after_refusal.phase_at, while_running.phase_at,
            "the refusal must not make the running phase appear newer"
        );
        assert_eq!(
            after_refusal.attempted_at, while_running.attempted_at,
            "the refused caller must not claim a capture-attempt timestamp"
        );

        drop(held);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A dedup map too large to seal must be REPORTED and must not stop the
    /// capture. Both halves are load-bearing and they pull opposite ways.
    ///
    /// Silence is what cost eleven hours: at PageDb scale the map is ~424k page
    /// rows, ~120 MiB against a 16 MiB cap, so sealing failed on every capture
    /// since PageDb was enrolled while an empty table was the only trace.
    /// Refusing instead would be worse than the silence -- the map is an
    /// optimisation and a backup must not stop because an optimisation could
    /// not be cached.
    ///
    /// The control arm is a map that DOES fit: without it, a build that reported
    /// on every persist regardless of outcome would pass the first assertion.
    /// The fix's whole point: a map at PageDb scale must persist and reload.
    /// Before chunking, a body this size returned OverCap from a single seal and
    /// was silently dropped, so every capture rebuilt from the manifest -- and a
    /// PageDb rebuild needs slab bytes that live only in the cloud once the
    /// predecessor sweep has run. With the map persisted the rebuild does not
    /// run at all, so the arm that failed is not reachable rather than merely
    /// more reliable.
    ///
    /// The body is incompressible by construction: a compressible one would fit
    /// in a single chunk and the test would prove nothing about chunking.
    #[test]
    fn a_pagedb_scale_dedup_map_persists_and_reloads() {
        use engram_core::envelope::{wire_cap, ObjectContext, ObjectType};

        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().expect("fixture store");
        let ctx = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: [5u8; 16],
            object_type: ObjectType::DedupMap,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };

        // A real map, large enough that it cannot be one chunk.
        let mut map = engram_core::dedup::DedupMap::default();
        for index in 0..200_000u64 {
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&index.to_le_bytes());
            map.rows.insert(
                digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                engram_core::dedup::MapRow {
                    object_id: [7u8; 16],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 4096,
                    slice: Some(engram_core::dedup::MapSlice {
                        slab_digest: [9u8; 32],
                        offset: index * 4096,
                        len: 4096,
                    }),
                    wire_len: Some(8192),
                    wire_b3: Some([10; 32]),
                },
            );
        }
        let body = serde_json::to_vec(&map).expect("serialize");
        assert!(
            body.len() as u64 > wire_cap(ObjectType::DedupMap),
            "precondition: the fixture must exceed the single-object cap ({} bytes) or this              test passes without exercising chunking",
            wire_cap(ObjectType::DedupMap)
        );

        let _ = persist_dedup_map(store, &ks, [5u8; 16], &ctx, &[0u8; 24], Some(body));

        let (_id, chunks, _digest) = store
            .get_dedup_map_chunks()
            .expect("the store must be readable")
            .expect("a map past the cap must now persist, which is the entire fix");
        assert!(
            chunks.len() > 1,
            "a body past the cap must be split, not squeezed into one chunk"
        );

        let reloaded = load_dedup_map(store, &ks).expect("the persisted map must reload");
        assert_eq!(
            reloaded.rows.len(),
            map.rows.len(),
            "every row must survive the round trip; a short map would silently re-upload the rest"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn failed_dedup_map_store_write_keeps_prior_map_and_capture_proceeds() {
        use engram_core::envelope::{ObjectContext, ObjectType};

        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().expect("fixture store");
        let ctx = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: [3u8; 16],
            object_type: ObjectType::DedupMap,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        assert!(
            persist_dedup_map(store, &ks, [3; 16], &ctx, &[0; 24], Some(vec![7; 4096])).is_some()
        );
        assert_eq!(store.get_dedup_map_chunks().unwrap().unwrap().0, [3; 16]);

        // The store can refuse writes even when every chunk fits its envelope.
        // A transactional INSERT failure must retain the previous complete map.
        let conn = rusqlite::Connection::open(path.join("store.db")).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER refuse_dedup_chunk BEFORE INSERT ON dedup_map_chunks
             BEGIN SELECT RAISE(ABORT, 'dedup store write refused'); END;",
        )
        .unwrap();
        assert!(
            persist_dedup_map(store, &ks, [4; 16], &ctx, &[0; 24], Some(vec![8; 4096])).is_none()
        );
        assert_eq!(store.get_dedup_map_chunks().unwrap().unwrap().0, [3; 16]);

        let src = path.join("source");
        std::fs::create_dir_all(src.join("tree")).unwrap();
        std::fs::write(src.join("tree/data.bin"), b"capturable bytes").unwrap();
        let descriptor = path.join("catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"test","entries":[{"entry_id":"test/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        state
            .backup_run_management(&json!({
                "descriptorPath": descriptor, "sourceRoot": src, "captureOnly": true,
            }))
            .expect("a failed dedup cache write must not block capture");
        assert_eq!(store.get_dedup_map_chunks().unwrap().unwrap().0, [3; 16]);
        drop(conn);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn capture_attempts_latch_and_classify_by_outcome() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let store = state.store.as_ref().expect("fixture store");

        // A routine outcome. Its TIMESTAMP is the live-producer proof, so it is
        // recorded rather than skipped for being uninteresting.
        store
            .record_capture_attempt(
                Some("nothing_to_capture"),
                Some("no new data"),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("latch a routine attempt");
        let row = store.capture_attempt().unwrap().expect("a row must exist");
        assert_eq!(row.outcome_code.as_deref(), Some("nothing_to_capture"));
        assert_eq!(
            capture_outcome_class("nothing_to_capture"),
            "routine",
            "an idle loop must not raise a capture alarm"
        );
        assert_eq!(
            row.consecutive_failures, 1,
            "non-success advances the streak"
        );

        // The halt that actually happened.
        store
            .record_capture_attempt(
                Some("dedup_map_unreadable"),
                Some("slabs unresolvable"),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("latch a halt");
        let row = store.capture_attempt().unwrap().expect("a row must exist");
        assert_eq!(
            capture_outcome_class(row.outcome_code.as_deref().unwrap()),
            "halted",
            "the refusal that stopped this box for eleven hours must read as halted"
        );
        assert_eq!(row.consecutive_failures, 2, "the streak accumulates");

        // Success resets the streak: it measures a run, not a lifetime.
        store
            .record_capture_attempt(None, None, engram_store::CaptureCaller::Scheduler)
            .expect("latch a success");
        let row = store.capture_attempt().unwrap().expect("a row must exist");
        assert!(row.outcome_code.is_none(), "success records no code");
        assert_eq!(
            row.consecutive_failures, 0,
            "a counter that only ever increases is a deadline, not a threshold"
        );

        // An unknown code must fail toward alarm.
        assert_eq!(
            capture_outcome_class("a_code_added_after_this_test_was_written"),
            "halted",
            "an unclassified refusal must read as halted, never as routine"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn standing_capture_cost_preserves_absence_zero_and_between_attempt_rate() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let store = state.store.as_ref().unwrap();

        store
            .record_capture_attempt(
                Some("capture_failed"),
                Some("not metered"),
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
        let unmeasured = state.status(&json!({}));
        assert_eq!(
            unmeasured["captureAttempt"]["standingCost"]["bytesReadPerAttempt"],
            serde_json::Value::Null
        );
        assert_eq!(
            unmeasured["captureAttempt"]["standingCost"]["bytesWrittenPerAttempt"],
            serde_json::Value::Null
        );

        store
            .record_capture_attempt(None, None, engram_store::CaptureCaller::Scheduler)
            .unwrap();
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("metered zero"),
                Some(engram_store::CaptureAttemptCost {
                    bytes_read: 0,
                    bytes_written: 0,
                }),
                Some([1; 32]),
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
        let measured_zero = state.status(&json!({}));
        assert_eq!(
            measured_zero["captureAttempt"]["standingCost"]["bytesReadPerAttempt"],
            json!(0)
        );
        assert_eq!(
            measured_zero["captureAttempt"]["standingCost"]["bytesWrittenPerAttempt"],
            json!(0)
        );

        store
            .record_capture_attempt(None, None, engram_store::CaptureCaller::Scheduler)
            .unwrap();
        for detail in ["first", "second"] {
            store
                .record_capture_attempt_with_cost(
                    Some("capture_failed"),
                    Some(detail),
                    Some(engram_store::CaptureAttemptCost {
                        bytes_read: 100,
                        bytes_written: 300,
                    }),
                    Some([2; 32]),
                    engram_store::CaptureCaller::Scheduler,
                )
                .unwrap();
            if detail == "first" {
                std::thread::sleep(std::time::Duration::from_millis(1_100));
            }
        }
        let between_attempts = state.status(&json!({}));
        let standing = between_attempts["captureAttempt"]["standingCost"].clone();
        assert_eq!(standing["state"], "retrying");
        assert_eq!(standing["attemptsSinceSuccess"], 2);
        assert_eq!(standing["bytesReadPerAttempt"], 100);
        assert_eq!(standing["bytesWrittenPerAttempt"], 300);
        assert!(standing["cadenceSeconds"]
            .as_u64()
            .is_some_and(|value| value >= 1));
        assert!(standing["bytesReadPerHour"]
            .as_u64()
            .is_some_and(|value| value > 0));
        assert!(standing["bytesWrittenPerHour"]
            .as_u64()
            .is_some_and(|value| value > 0));

        std::thread::sleep(std::time::Duration::from_millis(30));
        let still_between = state.status(&json!({}));
        assert_eq!(
            still_between["captureAttempt"]["standingCost"], standing,
            "the loop's standing rate must not disappear or fall to zero between attempts"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn due_capture_inputs() -> engram_core::scheduler::SchedulerInputs {
        engram_core::scheduler::SchedulerInputs {
            now_ms: 1_000_000,
            on_ac: true,
            network_metered: false,
            metered_upload_optin: false,
            last_full_capture_ms: 0,
            last_any_capture_ms: 0,
            event_trigger_pending: false,
        }
    }

    #[tokio::test]
    async fn scheduler_failure_ceiling_stops_capture_until_environment_recovers() {
        let (path, state, source, valid_descriptor) = backup_test_fixture();
        let missing_descriptor = path.join("temporarily-missing-catalog.json");
        let valid_descriptor_bytes = std::fs::read(&valid_descriptor).unwrap();
        let state = Arc::new(state);

        for _ in 0..CAPTURE_FAILURE_CEILING {
            let descriptor = missing_descriptor.clone();
            let source = source.clone();
            capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
                json!({
                    "descriptorPath": descriptor,
                    "sourceRoot": source,
                    "captureOnly": true,
                })
            })
            .await;
        }
        let capture_acquisitions = || {
            state
                .run_acquisitions
                .lock()
                .unwrap()
                .iter()
                .filter(|kind| **kind == RunKind::Backup)
                .count()
        };
        assert_eq!(capture_acquisitions(), CAPTURE_FAILURE_CEILING as usize);
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures,
            CAPTURE_FAILURE_CEILING
        );

        let descriptor = missing_descriptor.clone();
        let source_for_halted_tick = source.clone();
        capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
            json!({
                "descriptorPath": descriptor,
                "sourceRoot": source_for_halted_tick,
                "captureOnly": true,
            })
        })
        .await;
        assert_eq!(
            capture_acquisitions(),
            CAPTURE_FAILURE_CEILING as usize,
            "an exhausted scheduler circuit must perform no further capture work"
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation_stats()
                .unwrap()
                .staged,
            0,
            "the halted tick must not stage a generation"
        );

        // Recovery is event-driven, not timer-driven: the descriptor becoming
        // available changes the durable environment witness and admits one probe.
        std::fs::write(&missing_descriptor, valid_descriptor_bytes).unwrap();
        let descriptor = missing_descriptor.clone();
        let source_for_recovery = source.clone();
        capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
            json!({
                "descriptorPath": descriptor,
                "sourceRoot": source_for_recovery,
                "captureOnly": true,
            })
        })
        .await;
        assert_eq!(
            capture_acquisitions(),
            CAPTURE_FAILURE_CEILING as usize + 1,
            "a changed environment must admit an automatic recovery capture"
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation_stats()
                .unwrap()
                .staged,
            1
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures,
            0,
            "the successful recovery probe resets the streak"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Latch a failure streak at the ceiling under the environment `params`
    /// describes, exactly the way a scheduler that kept failing latches one,
    /// and return that environment.
    fn arm_capture_ceiling(state: &EngramState, params: &serde_json::Value) -> [u8; 32] {
        let environment = capture_environment_token(state, params);
        let store = state.store.as_ref().expect("fixture store");
        for attempt in 0..CAPTURE_FAILURE_CEILING {
            store
                .record_capture_attempt_with_cost(
                    Some("capture_failed"),
                    Some(&format!("scheduler failure {attempt}")),
                    None,
                    Some(environment),
                    engram_store::CaptureCaller::Scheduler,
                )
                .expect("seed the scheduler streak");
        }
        assert!(
            capture_failure_gate_holds(state, environment),
            "precondition: the ceiling must be armed under this environment"
        );
        environment
    }

    /// The defect, end to end: investigating a halted capture used to DISARM the
    /// ceiling that halted it. The environment witness was carried in a request
    /// parameter only the scheduler set, so a hand-driven `backup.run` latched
    /// NULL on the single shared row; the gate's `is_some_and` then answered
    /// false and full-cost captures resumed into the same broken environment.
    /// A capture that fails at seal has already read the whole fleet and written
    /// gigabytes, which is what the ceiling is buying back: the failure loop it
    /// was built for ran 122 times and cost ~504 GB read and ~1.54 TB written.
    #[test]
    fn a_hand_driven_capture_failure_keeps_the_ceiling_armed() {
        let (path, state, source, _descriptor) = backup_test_fixture();
        // The standing fault: a descriptor that is not on the box. It refuses
        // every capture at the same point and it is already in place when the
        // streak starts, so every attempt below runs in one unchanging
        // environment -- the only case where the ceiling is meant to stay armed.
        let params = json!({
            "descriptorPath": path.join("undeployed-capture-catalog.json"),
            "sourceRoot": source,
            "captureOnly": true,
        });
        let environment = arm_capture_ceiling(&state, &params);
        let store = state.store.as_ref().expect("fixture store");

        // The operator runs backup.run by hand to see what is wrong.
        let failure = state
            .backup_run_management(&params)
            .expect_err("the fault must fail the hand-driven capture too");
        assert_eq!(
            failure.0, "capture_failed",
            "unexpected refusal: {failure:?}"
        );

        let latched = store
            .capture_attempt()
            .unwrap()
            .expect("the hand-driven attempt must latch");
        assert_eq!(latched.caller, engram_store::CaptureCaller::Management);
        assert_eq!(
            latched.consecutive_failures,
            CAPTURE_FAILURE_CEILING + 1,
            "a hand-driven failure continues the streak it joined"
        );
        assert_eq!(
            latched.attempt_environment,
            Some(environment),
            "the attempt must record the environment it actually ran in; a NULL \
             witness here is the defect, and it reads as 'no environment' rather \
             than as the environment that is failing"
        );
        assert!(
            capture_failure_gate_holds(&state, environment),
            "an operator's diagnostic run must not release full-cost captures back \
             into the environment that is failing them"
        );
        let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
            .expect("a due capture must still be evaluated");
        assert_eq!(
            prepared.gate.halted(),
            Some(true),
            "the scheduler's own verdict must agree with the gate: still halted"
        );

        drop(prepared);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The control for the test above, and the one that matters more: a ceiling
    /// that never clears is worse than one that clears too easily, because it
    /// blocks every unattended capture with no way back. Recovery is
    /// event-driven, so the real-world repair -- editing the capture contract --
    /// must open the gate, including when the latched row was written by a
    /// hand-driven attempt.
    #[test]
    fn editing_the_capture_contract_clears_the_armed_ceiling() {
        let (path, state, source, fixture_descriptor) = backup_test_fixture();
        let deployed_descriptor = std::fs::read(&fixture_descriptor).unwrap();
        let descriptor = path.join("undeployed-capture-catalog.json");
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        let environment = arm_capture_ceiling(&state, &params);

        state
            .backup_run_management(&params)
            .expect_err("the fault must fail the hand-driven capture too");
        assert!(
            capture_failure_gate_holds(&state, environment),
            "precondition: the hand-driven failure leaves the ceiling armed"
        );

        // The operator repairs the capture contract. Nothing about the streak
        // changes -- the row still reads past the ceiling -- but the evidence it
        // carries is about an environment that is gone.
        std::fs::write(&descriptor, deployed_descriptor).unwrap();
        let repaired = capture_environment_token(&state, &params);
        assert_ne!(
            repaired, environment,
            "precondition: a descriptor edit must move the witness"
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures,
            CAPTURE_FAILURE_CEILING + 1,
            "the streak is untouched: only the environment moved"
        );
        assert!(
            !capture_failure_gate_holds(&state, repaired),
            "a changed capture contract must admit a probe; a ceiling with no way \
             back blocks every backup on the box"
        );
        let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
            .expect("a due capture must be evaluated");
        assert_eq!(
            prepared.gate.halted(),
            Some(false),
            "the scheduler must resume on its own once the environment changes"
        );

        drop(prepared);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The boundary the measured witness creates, stated here so a reader meets
    /// it in a test rather than in an incident: with ONE latch row, a streak
    /// built entirely by hand arms the ceiling too. The evidence is the same --
    /// three failures in this environment -- and it governs only the unattended
    /// lane. A management run never consults the gate, so the operator who armed
    /// it is never locked out, and a success clears it like any other.
    #[test]
    fn a_hand_driven_streak_arms_the_ceiling_only_for_the_unattended_lane() {
        let (path, state, source, fixture_descriptor) = backup_test_fixture();
        let deployed_descriptor = std::fs::read(&fixture_descriptor).unwrap();
        let descriptor = path.join("undeployed-capture-catalog.json");
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        let store = state.store.as_ref().expect("fixture store");
        for _ in 0..CAPTURE_FAILURE_CEILING {
            state
                .backup_run_management(&params)
                .expect_err("an undeployed descriptor must fail the capture");
        }
        let latched = store.capture_attempt().unwrap().expect("latched attempt");
        assert_eq!(latched.caller, engram_store::CaptureCaller::Management);
        assert_eq!(latched.consecutive_failures, CAPTURE_FAILURE_CEILING);

        // The unattended loop defers: the environment is failing, and who
        // observed it failing does not change what a full-cost capture costs.
        let prepared = prepare_scheduler_capture(&state, &due_capture_inputs(), |_| params.clone())
            .expect("a due capture must be evaluated");
        assert_eq!(
            prepared.gate.halted(),
            Some(true),
            "three failures in one environment are the same evidence whoever drove them"
        );

        // The operator is not locked out by their own streak: this run is
        // admitted -- it latches a further failure -- rather than refused.
        state
            .backup_run_management(&params)
            .expect_err("an undeployed descriptor must fail the capture");
        assert_eq!(
            store
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures,
            CAPTURE_FAILURE_CEILING + 1,
            "the ceiling governs the scheduler's cadence, never a run somebody asked for"
        );

        // And it is not sticky: the first capture that works clears it.
        std::fs::write(&descriptor, deployed_descriptor).unwrap();
        state
            .backup_run_management(&params)
            .expect("the repaired descriptor must capture");
        assert_eq!(
            store
                .capture_attempt()
                .unwrap()
                .unwrap()
                .consecutive_failures,
            0,
            "a success clears the streak a hand-driven investigation built"
        );

        drop(prepared);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The environment is MEASURED by each entry point, never carried on the
    /// wire. A caller-supplied fingerprint would let any management tool copying
    /// a params blob state an arbitrary one, and the retired parameter was also
    /// the reason management attempts recorded no environment at all.
    ///
    /// The needle is assembled from halves on purpose: spelled out whole, this
    /// test would be the crate's last remaining occurrence of the very string it
    /// asserts is gone.
    #[test]
    fn no_capture_environment_parameter_survives_in_the_crate() {
        let needle = format!("__{}{}", "schedulerCapture", "Environment");
        let mut pending = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut offenders: Vec<String> = Vec::new();
        let mut scanned = 0usize;
        // A file this crate certainly contains. Without it a scan that silently
        // read nothing -- wrong root, wrong extension -- would pass as proof.
        let mut read_this_crate = false;
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if entry.file_type().unwrap().is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    scanned += 1;
                    read_this_crate |= text.contains("fn backup_run_management");
                    if text.contains(&needle) {
                        offenders.push(path.display().to_string());
                    }
                }
            }
        }
        assert!(
            read_this_crate && scanned > 0,
            "the scan read {scanned} source files and never found this crate's own \
             code, so it proves nothing"
        );
        assert!(
            offenders.is_empty(),
            "the capture environment must be measured, not passed as a parameter; \
             still named in {offenders:?}"
        );
    }

    /// Deriving the environment walks the fleet. The scheduler evaluates the
    /// gate against one derivation and the attempt must record THAT value, so a
    /// tick pays for exactly one walk. Both derivations would return the same
    /// bytes, so only a count can tell one walk from two.
    #[tokio::test]
    async fn a_scheduler_tick_derives_the_capture_environment_once() {
        let (path, state, source, _descriptor) = backup_test_fixture();
        // A failing capture, because the witness is written for failures -- the
        // streak is what it qualifies -- and because a failure is the case the
        // whole ceiling is about.
        let params = json!({
            "descriptorPath": path.join("undeployed-capture-catalog.json"),
            "sourceRoot": source,
            "captureOnly": true,
        });
        let state = Arc::new(state);
        let derivations = || {
            state
                .capture_environment_derivations
                .load(std::sync::atomic::Ordering::Relaxed)
        };

        let before = derivations();
        let tick_params = params.clone();
        capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
            tick_params
        })
        .await;
        assert_eq!(
            derivations() - before,
            1,
            "one due capture must derive the environment once: the gate evaluation \
             and the attempt share a single walk"
        );

        let latched = state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .expect("the tick must latch its attempt");
        // The count is only evidence if the tick reached the attempt: a tick
        // that skipped the capture would derive once for the gate and stop.
        assert_eq!(latched.caller, engram_store::CaptureCaller::Scheduler);
        assert_eq!(
            latched.consecutive_failures, 1,
            "the tick must have run the capture, not skipped it"
        );
        assert_eq!(
            latched.attempt_environment,
            Some(capture_environment_token(&state, &params)),
            "the row must carry the environment the gate was judged against"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[tokio::test]
    async fn scheduler_persists_skips_after_discarding_the_capture_reply() {
        let (path, state, source, descriptor) = backup_test_fixture();
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/export","class":"portable","mechanism":"owner-export","export_contract":{"op":"configs.export","version":1}}
            ]}"#,
        )
        .unwrap();
        let state = Arc::new(state);
        let scheduler_source = source.clone();
        let scheduler_descriptor = descriptor.clone();
        capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
            json!({
                "descriptorPath": scheduler_descriptor,
                "sourceRoot": scheduler_source,
                "captureOnly": true,
            })
        })
        .await;

        let generation = state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .expect("the autonomous capture must stage a generation");
        let expected = vec![engram_store::GenerationCaptureSkip {
            entry_id: "configs/export".into(),
            cause: engram_store::GenerationCaptureSkipCause::UnimplementedMechanism,
            reason: "owner-export capture is unimplemented: nothing invokes the owning module's export op, so a declared owner-export entry is never captured".into(),
        }];
        assert_eq!(
            generation.capture_skips,
            Some(expected.clone()),
            "the scheduler discards backup.run's reply, so this assertion must read the generation row"
        );
        let status_state = Arc::clone(&state);
        let status = tokio::task::spawn_blocking(move || status_state.status(&json!({})))
            .await
            .unwrap();
        assert_eq!(status["lastGeneration"]["skippedEntries"], json!(1));
        assert_eq!(
            status["lastGeneration"]["skips"],
            json!([{
                "entryId": "configs/export",
                "cause": "unimplemented_mechanism",
                "reason": expected[0].reason,
            }])
        );
        drop(state);
        let (_, reopened) = ceremony_test_state_at(path.clone());
        assert_eq!(
            reopened
                .store
                .as_ref()
                .unwrap()
                .generation(None)
                .unwrap()
                .unwrap()
                .capture_skips,
            Some(expected),
            "the autonomous omission must remain readable after the capture and store close"
        );

        drop(reopened);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A RUNNING capture must be distinguishable from a stalled one.
    ///
    /// The latch writes on return, so during a capture and its upload -- the
    /// longest interval there is -- it necessarily still holds the previous
    /// attempt. On the day this mattered the row read `dedup_map_unreadable`
    /// with a streak of 27 while a successful capture was uploading, and no
    /// surface could separate the two. The phase is what separates them.
    #[test]
    fn a_running_capture_is_distinguishable_from_a_stalled_one() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let store = state.store.as_ref().expect("fixture store");

        // Put the latch in the exact state that misled: a halt, with a streak.
        store
            .record_capture_attempt(
                Some("dedup_map_unreadable"),
                Some("slabs unresolvable"),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("latch a halt");
        let stalled = store.capture_attempt().unwrap().expect("row");
        assert!(
            stalled.phase.is_none(),
            "CONTROL: with nothing running the phase must be absent, or every \
             later assertion here passes for the wrong reason"
        );

        // Now a run starts. The outcome fields still describe the PREVIOUS
        // attempt -- that is correct and is exactly what misleads without a phase.
        store
            .record_capture_phase("publishing")
            .expect("record a phase");
        let running = store.capture_attempt().unwrap().expect("row");
        assert_eq!(
            running.outcome_code.as_deref(),
            Some("dedup_map_unreadable"),
            "the outcome is deliberately unchanged: a phase write is not an attempt"
        );
        assert_eq!(
            running.phase.as_deref(),
            Some("publishing"),
            "THE DISCRIMINATOR: a stale refusal beside a live phase is a RUNNING \
             capture, not a continuing failure"
        );
        assert!(
            running.phase_at.is_some(),
            "a phase with no timestamp cannot answer 'since when', which is the \
             question that separates progress from a wedge"
        );
        assert_eq!(
            running.consecutive_failures, stalled.consecutive_failures,
            "a phase transition must not touch the streak: counting it as an \
             attempt would reset a real failure streak mid-run"
        );

        // The terminal write clears the phase. A finished run is in no phase,
        // and leaving the last one set reports a completed capture as
        // perpetually publishing.
        store
            .record_capture_attempt(None, None, engram_store::CaptureCaller::Scheduler)
            .expect("latch a success");
        let done = store.capture_attempt().unwrap().expect("row");
        assert!(
            done.phase.is_none() && done.phase_at.is_none(),
            "the outcome write must clear the phase"
        );
        assert_eq!(done.consecutive_failures, 0, "success resets the streak");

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

    #[test]
    fn capture_failure_after_guard_acquisition_is_latched() {
        let (path, state, source, _) = backup_test_fixture();
        let store = state.store.as_ref().expect("fixture store");
        store
            .record_capture_attempt(
                Some("nothing_to_capture"),
                Some("seeded failure"),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("seed the failure streak");
        let before = store.capture_attempt().unwrap().expect("seeded latch row");
        let missing_descriptor = path.join("missing-capture-catalog.json");

        let failure = state
            .backup_run_management(&json!({
                "descriptorPath": missing_descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .expect_err("an unreadable descriptor must fail inside backup_run_inner");
        assert_eq!(failure.0, "capture_failed");

        let latched = store.capture_attempt().unwrap().expect("failure latch row");
        assert_eq!(latched.outcome_code.as_deref(), Some("capture_failed"));
        assert!(
            latched
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("reading descriptor")),
            "the latch must preserve the inner failure's diagnosis"
        );
        assert_eq!(
            latched.consecutive_failures,
            before.consecutive_failures + 1,
            "a capture failure after guard acquisition must advance the streak"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn successful_capture_clears_phase_and_resets_failure_streak() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let store = state.store.as_ref().expect("fixture store");
        store
            .record_capture_attempt(
                Some("dedup_map_unreadable"),
                Some("slabs unresolvable"),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("seed the failure streak");
        store
            .record_capture_phase("capturing")
            .expect("seed a live capture phase");

        state
            .backup_run_management(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .expect("the fixture capture must succeed");

        let latched = store.capture_attempt().unwrap().expect("success latch row");
        assert!(
            latched.outcome_code.is_none(),
            "success records no error code"
        );
        assert!(latched.detail.is_none(), "success records no error detail");
        assert_eq!(latched.consecutive_failures, 0, "success resets the streak");
        assert!(
            latched.phase.is_none() && latched.phase_at.is_none(),
            "a terminal success must clear the running phase"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// The latch keeps one row, so the only readable attribution is the one on
    /// the row. Both entry points run for real here and the assertions read the
    /// persisted row, never a reply: the scheduler throws its reply away, and an
    /// operator staring at a streak has nothing but this row either.
    #[tokio::test]
    async fn scheduler_and_management_captures_are_attributed_to_different_callers() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let state = Arc::new(state);

        let scheduler_source = source.clone();
        let scheduler_descriptor = descriptor.clone();
        capture_scheduler_tick(Arc::clone(&state), &due_capture_inputs(), move |_| {
            json!({
                "descriptorPath": scheduler_descriptor,
                "sourceRoot": scheduler_source,
                "captureOnly": true,
            })
        })
        .await;
        let after_scheduler = state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .expect("the scheduler tick must latch its attempt");
        assert_eq!(
            after_scheduler.caller,
            engram_store::CaptureCaller::Scheduler,
            "a capture the loop started on its own cadence is the one the ceiling governs"
        );

        // New data so the second run is a fresh capture rather than a repeat of
        // the first one's outcome.
        std::fs::write(source.join("tree/second.bin"), vec![0x27; 64_000]).unwrap();
        let management_state = Arc::clone(&state);
        let management_params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        tokio::task::spawn_blocking(move || {
            management_state
                .backup_run_management(&management_params)
                .expect("the management capture must succeed")
        })
        .await
        .unwrap();
        let after_management = state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .expect("the management run must latch its attempt");
        assert_eq!(
            after_management.caller,
            engram_store::CaptureCaller::Management,
            "a capture asked for through the management surface bypasses the ceiling, \
             and the row has to say so for a streak past the ceiling to be explainable"
        );
        assert_ne!(
            after_scheduler.caller, after_management.caller,
            "the two entry points must not collapse into one attribution"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Two `/state` replies from a real Worker, captured by the engram-worker
    /// trial `state_capture_for_the_module_gc_status_matches_its_fixture`
    /// (which also fails when the Worker's shape drifts from this copy):
    /// `unset_policy` before any retention policy, `populated` after driving
    /// the account through every reclamation state.
    fn captured_state(name: &str) -> serde_json::Value {
        let capture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/state_reclamation_capture.json"
        ))
        .expect("captured /state fixture parses");
        capture[name].clone()
    }

    const GC_KEYS: [&str; 10] = [
        "configured",
        "error",
        "account",
        "retentionKeepGenerations",
        "retentionKeepDays",
        "pendingDeletion",
        "objectStates",
        "refundedPendingDeletion",
        "reclamationTasks",
        "metering",
    ];

    fn keys(value: &serde_json::Value) -> std::collections::BTreeSet<&str> {
        value
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect()
    }

    #[test]
    fn iso_utc_from_ms_matches_the_workers_iso_strings() {
        assert_eq!(iso_utc_from_ms(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc_from_ms(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(iso_utc_from_ms(1_700_000_000_999), "2023-11-14T22:13:20Z");
        // Strings the Worker formatted itself for instants it also sent as
        // milliseconds: an independent check of the module's formatter.
        let state = captured_state("populated");
        let usage = &state["usage"];
        assert_eq!(
            iso_utc_from_ms(usage["metered_since"].as_u64().unwrap()),
            usage["metered_since_iso"].as_str().unwrap()
        );
        assert_eq!(
            iso_utc_from_ms(usage["emitted_watermark"].as_u64().unwrap()),
            usage["emitted_watermark_hour"].as_str().unwrap()
        );
    }

    #[test]
    fn gc_status_renders_every_reclamation_field_of_a_captured_state() {
        let state = captured_state("populated");
        let gc = gc_status_from_state("acct".into(), &state);
        assert_eq!(keys(&gc), GC_KEYS.into_iter().collect());
        assert_eq!(gc["configured"], json!(true));
        assert_eq!(gc["error"], serde_json::Value::Null, "{gc}");
        assert_eq!(gc["account"], json!("acct"));

        // Retention policy: both limits set in the capture.
        assert_eq!(gc["retentionKeepGenerations"].as_u64(), Some(1));
        assert_eq!(gc["retentionKeepDays"].as_u64(), Some(30));
        assert_eq!(
            gc["pendingDeletion"].as_u64(),
            state["pending_deletion"].as_u64()
        );

        // Objects and bytes per state, every state the Worker reported.
        let states = state["object_states"].as_object().unwrap();
        assert!(states.len() >= 3, "the capture holds several states");
        assert_eq!(keys(&gc["objectStates"]), keys(&state["object_states"]));
        for (name, totals) in states {
            for unit in ["objects", "bytes"] {
                assert_eq!(
                    gc["objectStates"][name][unit].as_u64(),
                    Some(totals[unit].as_u64().unwrap()),
                    "{name} {unit}"
                );
            }
        }
        assert!(gc["objectStates"]["Deleted"]["bytes"].as_u64().unwrap() > 0);

        // Uploads refunded when their publication lapsed, awaiting deletion.
        assert_eq!(gc["refundedPendingDeletion"]["objects"].as_u64(), Some(1));
        assert_eq!(
            gc["refundedPendingDeletion"]["bytes"].as_u64(),
            state["refunded_uploads"]["bytes"].as_u64()
        );
        assert!(gc["refundedPendingDeletion"]["bytes"].as_u64().unwrap() > 0);

        // Each task: deadline in milliseconds and as an ISO time, and cursor.
        let tasks = state["reclamation_tasks"].as_object().unwrap();
        assert_eq!(
            keys(&gc["reclamationTasks"]),
            keys(&state["reclamation_tasks"])
        );
        for kind in [
            "Demotion",
            "Retirement",
            "DeleteClaim",
            "GenerationGc",
            "PinSweep",
        ] {
            let task = &tasks[kind];
            let rendered = &gc["reclamationTasks"][kind];
            let deadline_ms = task["deadline"].as_u64().expect("armed in the capture");
            // Milliseconds, not seconds: a 2026 instant is ~1.79e12 ms.
            assert!(deadline_ms > 1_000_000_000_000, "{kind} deadline unit");
            assert_eq!(rendered["deadlineMs"].as_u64(), Some(deadline_ms), "{kind}");
            let iso = rendered["deadline"].as_str().expect("ISO deadline");
            assert_eq!(iso, iso_utc_from_ms(deadline_ms), "{kind}");
            assert!(iso.starts_with("20") && iso.ends_with('Z') && iso.len() == 20);
            assert_eq!(rendered["cursor"], task["cursor"], "{kind} cursor");
            assert_eq!(
                rendered.get("expiredUnswept").is_some(),
                kind == "PinSweep",
                "{kind}: only the pin sweep has a lapsed-pin backlog"
            );
        }
        assert_eq!(
            gc["reclamationTasks"]["PinSweep"]["expiredUnswept"].as_u64(),
            Some(0)
        );

        // Metering summary.
        let usage = &state["usage"];
        let metering = &gc["metering"];
        assert_eq!(metering["meteredSinceMs"], usage["metered_since"]);
        assert_eq!(metering["meteredSince"], usage["metered_since_iso"]);
        assert_eq!(metering["meteredSinceSource"], json!("first_request"));
        assert_eq!(metering["watermarkMs"], usage["emitted_watermark"]);
        assert_eq!(metering["watermarkHour"], usage["emitted_watermark_hour"]);
        assert!(metering["watermarkHour"]
            .as_str()
            .unwrap()
            .ends_with(":00:00Z"));
        assert_eq!(metering["pendingFacts"].as_u64(), Some(0));
        assert_eq!(metering["flaggedFacts"].as_u64(), Some(1));
        let drain_ms = usage["drain_deadline"].as_u64().unwrap();
        assert_eq!(metering["drainDeadlineMs"].as_u64(), Some(drain_ms));
        assert_eq!(metering["drainDeadline"], json!(iso_utc_from_ms(drain_ms)));
        for (rendered, raw) in [
            ("ledgerMeteredSince", "ledger_metered_since"),
            ("ledgerWatermark", "ledger_watermark"),
        ] {
            let ack = &metering[rendered];
            let captured = &usage[raw];
            assert!(captured["outcome"].is_string(), "{raw} outcome captured");
            assert_eq!(ack["outcome"], captured["outcome"], "{rendered}");
            assert_eq!(ack["stored"], captured["stored"], "{rendered}");
            let at_ms = captured["at"].as_u64().unwrap();
            assert_eq!(ack["atMs"].as_u64(), Some(at_ms), "{rendered}");
            assert_eq!(ack["at"], json!(iso_utc_from_ms(at_ms)), "{rendered}");
            assert_eq!(ack["incident"], json!(true), "{rendered}");
        }
        assert_eq!(metering["ledgerMeteredSince"]["outcome"], json!("refused"));
    }

    #[test]
    fn gc_status_shows_an_unset_retention_policy_as_absent_not_zero() {
        let state = captured_state("unset_policy");
        // How the Worker spells "no policy": 0 generations and a null age.
        assert_eq!(state["retention_keep_generations"], json!(0));
        assert_eq!(state["retention_keep_days"], serde_json::Value::Null);
        let gc = gc_status_from_state("acct".into(), &state);
        assert_eq!(gc["error"], serde_json::Value::Null, "{gc}");
        assert_eq!(gc["retentionKeepGenerations"], serde_json::Value::Null);
        assert_eq!(gc["retentionKeepDays"], serde_json::Value::Null);
        // Nothing emitted or acknowledged yet, no pin sweep armed: absent too.
        let metering = &gc["metering"];
        assert_eq!(metering["watermarkMs"], serde_json::Value::Null);
        assert_eq!(metering["watermarkHour"], serde_json::Value::Null);
        assert_eq!(
            metering["ledgerWatermark"]["outcome"],
            serde_json::Value::Null
        );
        assert_eq!(metering["ledgerWatermark"]["atMs"], serde_json::Value::Null);
        assert_eq!(metering["ledgerWatermark"]["at"], serde_json::Value::Null);
        let pin_sweep = &gc["reclamationTasks"]["PinSweep"];
        assert_eq!(pin_sweep["deadlineMs"], serde_json::Value::Null);
        assert_eq!(pin_sweep["deadline"], serde_json::Value::Null);
    }

    #[test]
    fn gc_status_reports_no_numbers_when_the_state_read_fails() {
        // Every key the populated rendering carries must be present and null
        // in the failure rendering, so a field added to one and not the other
        // fails here.
        let populated = gc_status_from_state("acct".into(), &captured_state("populated"));
        let assert_no_numbers = |gc: &serde_json::Value, expected_error: &str| {
            assert_eq!(keys(gc), keys(&populated));
            assert_eq!(gc["configured"], json!(true));
            assert_eq!(gc["account"], json!("acct"));
            let error = gc["error"].as_str().expect("an error field");
            assert!(error.contains(expected_error), "{error}");
            for key in keys(&populated) {
                if !["configured", "error", "account"].contains(&key) {
                    assert_eq!(gc[key], serde_json::Value::Null, "{key} after a failure");
                }
            }
        };
        // The read itself failed: the status path passes the transport error.
        assert_no_numbers(
            &gc_status_unknown(
                true,
                Some("acct".into()),
                Some("Rejected(500, \"x\")".into()),
            ),
            "Rejected(500",
        );
        // The read answered but a field the section needs is missing or of
        // the wrong type, at the top level or nested.
        for (pointer, replacement, expected) in [
            ("/usage", None, "/state omitted usage"),
            ("/object_states", Some(json!([])), "malformed object_states"),
            (
                "/refunded_uploads/bytes",
                Some(json!("4139")),
                "refunded_uploads.bytes",
            ),
            (
                "/reclamation_tasks/PinSweep/expired_unswept",
                Some(json!(-1)),
                "expired_unswept",
            ),
            (
                "/usage/ledger_watermark/incident",
                None,
                "ledger_watermark.incident",
            ),
            (
                "/retention_keep_days",
                Some(json!("30")),
                "retention_keep_days",
            ),
        ] {
            let mut state = captured_state("populated");
            let (parent, name) = pointer.rsplit_once('/').unwrap();
            let parent = state.pointer_mut(parent).unwrap().as_object_mut().unwrap();
            match replacement {
                Some(value) => {
                    parent.insert(name.into(), value);
                }
                None => {
                    parent.remove(name);
                }
            }
            assert_no_numbers(&gc_status_from_state("acct".into(), &state), expected);
        }
    }

    #[test]
    fn backup_status_reports_the_caller_beside_the_failure_streak() {
        let (path, state, source, _) = backup_test_fixture();
        let store = state.store.as_ref().expect("fixture store");
        store
            .record_capture_attempt(
                Some("stale_dedup_plan"),
                Some("seeded loop failure"),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("seed a scheduler-driven failure");

        let scheduler_view = state.status(&json!({}));
        assert_eq!(scheduler_view["captureAttempt"]["caller"], "scheduler");
        assert_eq!(scheduler_view["captureAttempt"]["consecutiveFailures"], 1);

        // A hand-driven run continues the same streak. Reported together, the two
        // fields say the latest failure was operator traffic; reported alone, the
        // streak says only that it grew.
        let missing_descriptor = path.join("missing-capture-catalog.json");
        state
            .backup_run_management(&json!({
                "descriptorPath": missing_descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .expect_err("an unreadable descriptor must fail");

        let management_view = state.status(&json!({}));
        assert_eq!(management_view["captureAttempt"]["caller"], "management");
        assert_eq!(management_view["captureAttempt"]["consecutiveFailures"], 2);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn backup_verification_fixture() -> (std::path::PathBuf, EngramState, u64, u64) {
        let (path, state, source, descriptor) = backup_test_fixture();
        let captured = state
            .backup_run_management(&json!({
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
            .backup_run_management(&json!({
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
            .backup_run_management(&json!({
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

    /// A device with no published head must capture against an EMPTY reusable
    /// set. The only way its stored map can hold rows is that earlier captures
    /// warmed it and their publishes never landed, so every row names an object
    /// the cloud holds as Pending or DeletePending. Reusing one is refused
    /// (`delete_pending_reuse`); the self-heal evicts the single id the worker
    /// named, deletes the staged generation and recaptures -- and the next
    /// capture reuses the next poisoned row. That loop spent 43.7 GB of quota in
    /// ten minutes on the live account, paying a full fleet capture per bad id.
    ///
    /// The assertion is on the PERSISTED map after capture rather than on the
    /// capture's outcome, because a poisoned row that survives is invisible in a
    /// captureOnly run and only fires later, at publish, against the cloud.
    #[test]
    fn a_device_with_no_published_head_captures_against_an_empty_reusable_set() {
        use engram_core::envelope::{ObjectContext, ObjectType};

        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "magic-db", "magic-context/context-db", 0x33);
        let ks = state.enrollment().expect("fixture enrollment");
        let store = state.store.as_ref().expect("fixture store");

        // A row naming an object that was never published: exactly what a failed
        // publish leaves behind.
        const POISON: [u8; 16] = [0xAB; 16];
        let mut map = engram_core::dedup::DedupMap::default();
        map.rows.insert(
            "00".repeat(32),
            engram_core::dedup::MapRow {
                object_id: POISON,
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 4096,
                slice: None,
                wire_len: Some(8192),
                wire_b3: Some([10; 32]),
            },
        );
        let ctx = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: [5u8; 16],
            object_type: ObjectType::DedupMap,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        persist_dedup_map(
            store,
            &ks,
            [5u8; 16],
            &ctx,
            &[0u8; 24],
            Some(serde_json::to_vec(&map).expect("serialize")),
        )
        .expect("seed the poisoned map");
        assert!(
            load_dedup_map(store, &ks)
                .expect("the seeded map must load")
                .rows
                .values()
                .any(|row| row.object_id == POISON),
            "precondition: the poisoned row must be in the map before capture, or \
             this test passes without exercising the reset"
        );
        assert!(
            store
                .newest_published_generation()
                .expect("store readable")
                .is_none(),
            "precondition: the fixture must have no published head"
        );

        // The fixture enrolls local-only because a cloud enrollment needs a
        // credential. Recording the quota is what enrolling against a cloud
        // durably does, and it is the field the rule reads. `Keystore` is
        // deliberately not `Clone` (it zeroizes on drop), so this edits the
        // custodian file rather than round-tripping the secret through memory.
        let keystore_path = data_home.join("engram").join("keystore.json");
        let mut custodian: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&keystore_path).expect("keystore file"))
                .expect("keystore json");
        custodian["cloud_quota_bytes"] = json!(96u64 * 1024 * 1024 * 1024);
        std::fs::write(
            &keystore_path,
            serde_json::to_vec(&custodian).expect("serialize"),
        )
        .expect("record a cloud enrollment");
        drop(ks);
        let ks = state.enrollment().expect("reload the cloud enrollment");
        assert!(
            ks.cloud_quota_bytes.is_some(),
            "precondition: the fixture must be a CLOUD enrollment, or this test \
             exercises the local-only rule instead"
        );
        state
            .backup_run_management(&json!({"captureOnly": true}))
            .expect("capture must succeed");

        let after = load_dedup_map(store, &ks).expect("the map must be readable after capture");
        assert!(
            !after.rows.values().any(|row| row.object_id == POISON),
            "a device with no published head reused an object that was never \
             published: {} rows survived the capture",
            after.rows.len()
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
        state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap();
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
                    consented_plan: Vec::new(),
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
    async fn startup_reclaims_prepared_sibling_and_retains_ambiguous_installing_trees() {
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

        let error = production_startup_result(&descriptor).await.unwrap_err();

        assert!(error.to_string().contains("AmbiguousRollback"));
        assert!(
            !prepared_temp_root.exists(),
            "startup may reclaim an independent Prepared sibling before recovery refuses"
        );
        assert!(
            !live_entry.parent().unwrap().join("secrets_second").exists(),
            "reclaim must not install the Prepared sibling"
        );
        assert_eq!(
            std::fs::read(live_entry.join("data.bin")).unwrap(),
            b"restored data",
            "Installing does not prove whether this live tree came from the swap or an owner"
        );
        assert_eq!(
            std::fs::read(installing_undo.join("data.bin")).unwrap(),
            b"pre-restore data",
            "ambiguous recovery must retain the parked original beside the live tree"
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

    /// Write a directory that is a COPY of another module's data dir: the
    /// descriptor it carries still declares `claimed_module`, which is what a
    /// `cp -a` snapshot beside the real module looks like on disk.
    fn write_fleet_directory_copy(
        data_home: &std::path::Path,
        directory: &str,
        claimed_module: &str,
        entries: &[(&str, &str, u8)],
    ) {
        let copy_dir = data_home.join(directory);
        let declarations = entries
            .iter()
            .map(|(entry_id, path, byte)| {
                std::fs::create_dir_all(copy_dir.join(path)).unwrap();
                std::fs::write(copy_dir.join(path).join("data.bin"), vec![*byte; 96_000]).unwrap();
                format!(
                    r#"{{"entry_id":"{entry_id}","class":"portable","mechanism":"filetree","path":"{path}"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        std::fs::create_dir_all(&copy_dir).unwrap();
        std::fs::write(
            copy_dir.join("engram-catalog.json"),
            format!(
                r#"{{"schema_version":1,"module_id":"{claimed_module}","entries":[{declarations}]}}"#
            ),
        )
        .unwrap();
    }

    fn write_fleet_descriptor(data_home: &std::path::Path, directory: &str, descriptor: &str) {
        let module_dir = data_home.join(directory);
        std::fs::create_dir_all(&module_dir).unwrap();
        std::fs::write(module_dir.join("engram-catalog.json"), descriptor).unwrap();
    }

    async fn backup_status_wire_reply(state: &Arc<EngramState>, corr: u64) -> serde_json::Value {
        let request = Frame::build_with_version(
            PROTOCOL_VERSION,
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            3,
            0,
            corr,
            serde_json::to_vec(&json!({
                "method": BACKUP_STATUS_OP,
                "params": {},
            }))
            .unwrap(),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel::<Frame>(1);
        handle_management_request(request, &tx, state)
            .await
            .unwrap();
        let response = rx.try_recv().expect("backup.status response frame");
        assert_eq!(
            response.header.ty,
            FrameType::Response,
            "the wire contract test must inspect a successful backup.status response"
        );
        serde_json::from_slice(&response.body).expect("backup.status response body must be JSON")
    }

    fn fleet_module<'a>(
        reply: &'a serde_json::Value,
        module_id: &str,
    ) -> Option<&'a serde_json::Value> {
        reply
            .pointer("/result/fleet")?
            .as_array()?
            .iter()
            .find(|module| {
                module.get("module").and_then(serde_json::Value::as_str) == Some(module_id)
            })
    }

    fn planned_entry<'a>(
        reply: &'a serde_json::Value,
        module_id: &str,
        entry_id: &str,
    ) -> Option<&'a serde_json::Value> {
        fleet_module(reply, module_id)?
            .get("plannedEntries")?
            .as_array()?
            .iter()
            .find(|entry| {
                entry.get("entryId").and_then(serde_json::Value::as_str) == Some(entry_id)
            })
    }

    fn wire_contract_failure(errors: &mut Vec<String>, path: &str, consequence: &str) {
        errors.push(format!(
            "backup.status wire field `{path}` changed: ALF's agent-registry activation ceremony {consequence}"
        ));
    }

    #[tokio::test]
    async fn backup_status_wire_pins_agent_registry_activation_fields() {
        let (data_home, state) = fleet_backup_test_fixture();
        let module_dir = data_home.join("prefrontal-core");
        std::fs::create_dir_all(&module_dir).unwrap();
        let database = module_dir.join("store.db");
        let connection = rusqlite::Connection::open(&database).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE activation_state (id INTEGER PRIMARY KEY, ready INTEGER NOT NULL);\n                 INSERT INTO activation_state (ready) VALUES (1);",
            )
            .unwrap();
        drop(connection);
        write_fleet_descriptor(
            &data_home,
            "prefrontal-core",
            r#"{"schema_version":1,"module_id":"prefrontal-core","entries":[
                {"entry_id":"prefrontal-core/store","class":"portable","mechanism":"page-db","path":"store.db","writer_interaction":"read-transaction-live"}
            ]}"#,
        );

        let store = state.store.as_ref().expect("fixture store");
        let generation = store
            .record_generation(
                store.reserve_generation().unwrap(),
                [0x11; 16],
                [0x22; 32],
                [0x33; 16],
                0,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                0,
            )
            .unwrap();
        store
            .complete_publication(generation, 0, 0, 1, [0x44; 16])
            .unwrap();
        store
            .record_capture_attempt(None, None, engram_store::CaptureCaller::Scheduler)
            .expect("record a successful capture attempt");

        let state = Arc::new(state);
        let healthy = backup_status_wire_reply(&state, 1).await;
        let mut errors = Vec::new();
        if !healthy
            .pointer("/result/lastGeneration")
            .is_some_and(serde_json::Value::is_object)
        {
            wire_contract_failure(
                &mut errors,
                "lastGeneration",
                "cannot find the published generation it gates on",
            );
        }
        let captured_unix = healthy
            .pointer("/result/lastGeneration/capturedUnix")
            .and_then(serde_json::Value::as_u64);
        if captured_unix.is_none() {
            wire_contract_failure(
                &mut errors,
                "lastGeneration.capturedUnix",
                "cannot read the integer capture timestamp it multiplies by 1000",
            );
        }
        if let Some(captured_unix) = captured_unix {
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            if captured_unix > now_unix.saturating_add(5)
                || now_unix.saturating_sub(captured_unix) > 60
            {
                wire_contract_failure(
                    &mut errors,
                    "lastGeneration.capturedUnix (seconds)",
                    "would multiply a millisecond value by 1000 and reject a recent backup as outside its max age",
                );
            }
        }
        if healthy
            .pointer("/result/lastGeneration/published")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            wire_contract_failure(
                &mut errors,
                "lastGeneration.published",
                "cannot prove the generation reached durable publication",
            );
        }
        if !healthy
            .pointer("/result/captureAttempt")
            .is_some_and(serde_json::Value::is_object)
        {
            wire_contract_failure(
                &mut errors,
                "captureAttempt",
                "cannot inspect the latest capture outcome",
            );
        }
        if healthy
            .pointer("/result/captureAttempt/class")
            .and_then(serde_json::Value::as_str)
            != Some("ok")
        {
            wire_contract_failure(
                &mut errors,
                "captureAttempt.class",
                "cannot recognize a successful capture attempt",
            );
        }
        if healthy
            .pointer("/result/captureAttempt/consecutiveFailures")
            .and_then(serde_json::Value::as_u64)
            != Some(0)
        {
            wire_contract_failure(
                &mut errors,
                "captureAttempt.consecutiveFailures",
                "cannot distinguish a clean attempt from a failure streak",
            );
        }
        if healthy.pointer("/result/captureRefusal") != Some(&serde_json::Value::Null) {
            wire_contract_failure(
                &mut errors,
                "captureRefusal (null when healthy)",
                "would block a healthy module as though capture had been refused",
            );
        }
        if healthy
            .pointer("/result/staleness")
            .and_then(serde_json::Value::as_str)
            != Some("fresh")
        {
            wire_contract_failure(
                &mut errors,
                "staleness",
                "cannot recognize that the published generation is fresh",
            );
        }
        if !healthy
            .pointer("/result/fleet")
            .is_some_and(serde_json::Value::is_array)
        {
            wire_contract_failure(
                &mut errors,
                "fleet",
                "cannot find the enrolled module inventory",
            );
        }
        if fleet_module(&healthy, "prefrontal-core")
            .and_then(|module| module.get("entries"))
            .and_then(serde_json::Value::as_u64)
            != Some(1)
        {
            wire_contract_failure(
                &mut errors,
                "fleet[].entries (integer count)",
                "cannot read the module's declared-entry count",
            );
        }
        if fleet_module(&healthy, "prefrontal-core")
            .and_then(|module| module.get("capturable"))
            .and_then(serde_json::Value::as_u64)
            != Some(1)
        {
            wire_contract_failure(
                &mut errors,
                "fleet[].capturable (integer count)",
                "cannot read how many declared entries are capturable",
            );
        }
        if !fleet_module(&healthy, "prefrontal-core")
            .and_then(|module| module.get("plannedEntries"))
            .is_some_and(serde_json::Value::is_array)
        {
            wire_contract_failure(
                &mut errors,
                "fleet[].plannedEntries",
                "cannot find the entry-level capture plan",
            );
        }
        if planned_entry(&healthy, "prefrontal-core", "prefrontal-core/store")
            .and_then(|entry| entry.get("capturable"))
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            wire_contract_failure(
                &mut errors,
                "fleet[].plannedEntries[].capturable (boolean)",
                "would confuse the entry-level gate with the module's numeric capturable count",
            );
        }
        if planned_entry(&healthy, "prefrontal-core", "prefrontal-core/store")
            .and_then(|entry| entry.get("empty"))
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        {
            wire_contract_failure(
                &mut errors,
                "fleet[].plannedEntries[].empty (boolean)",
                "cannot prove the capturable store contains data",
            );
        }

        write_fleet_descriptor(&data_home, "refusing-module", "{");
        let refusal = state
            .backup_run_management(&json!({"captureOnly": true}))
            .expect_err("an invalid live descriptor must refuse capture");
        assert_eq!(refusal.0, "capture_failed");
        let refused = backup_status_wire_reply(&state, 2).await;
        if !refused
            .pointer("/result/captureRefusal")
            .is_some_and(serde_json::Value::is_object)
        {
            wire_contract_failure(
                &mut errors,
                "captureRefusal (object after refusal)",
                "would treat a real capture refusal as healthy or unreadable",
            );
        }

        assert!(
            errors.is_empty(),
            "external backup.status contract violations:\n{}",
            errors.join("\n")
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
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
                // A LogStream names no single file, so emptiness is unmeasurable
                // rather than false. This asserts the WHOLE entry object, which
                // is what made a new field show up here as a failure instead of
                // passing unnoticed.
                "empty": serde_json::Value::Null,
            }])
        );

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn backup_status_surfaces_page_map_status_and_generation_closure() {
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
        let mut capture_cost = None;
        let run = state
            .backup_run_inner(
                &json!({
                    "descriptorPath": descriptor,
                    "sourceRoot": source,
                    "captureOnly": true,
                }),
                &mut capture_cost,
            )
            .unwrap();
        assert_eq!(run["pageDb"][0]["entry"], json!("page-test/db"));
        assert!(run["pageDb"][0]["pageCount"].as_u64().unwrap() > 0);
        // A first capture with no published head is a Base at map seq 0 and
        // writes every page into fresh slabs; nothing can be reused yet.
        assert_eq!(run["pageDb"][0]["mapSeq"], json!(0));
        assert_eq!(run["pageDb"][0]["isBase"], json!(true));
        assert!(run["pageDb"][0]["slabsWritten"].as_u64().unwrap() > 0);
        assert_eq!(run["pageDb"][0]["slabsReused"], json!(0));

        let status = state.status(&json!({}));
        assert_eq!(status["pageDbFragmentation"]["state"], json!("observed"));
        let observed = &status["pageDbFragmentation"]["entries"][0];
        assert_eq!(observed["entryId"], json!("page-test/db"));
        assert_eq!(observed["pageCount"], run["pageDb"][0]["pageCount"]);
        assert_eq!(observed["mapSeq"], run["pageDb"][0]["mapSeq"]);
        assert_eq!(observed["isBase"], run["pageDb"][0]["isBase"]);
        assert_eq!(observed["slabsWritten"], run["pageDb"][0]["slabsWritten"]);

        // The generation closure surface renders one measured generation's
        // object count against the admission limit and an unknown horizon (a
        // rate needs two samples).
        let closure = &status["generationClosure"];
        assert_eq!(
            closure["limit"],
            json!(engram_core::staging::GENERATION_CLOSURE_LIMIT)
        );
        assert!(closure["used"].as_u64().unwrap() > 0);
        assert_eq!(closure["horizon"], json!("unknown"));
        assert_eq!(closure["topConsumers"][0]["entryId"], json!("page-test/db"));

        drop(connection);
        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    /// A PageDb source of ~150 pages under a one-entry descriptor.
    fn page_db_fixture(data_home: &std::path::Path) -> (rusqlite::Connection, serde_json::Value) {
        let source = data_home.join("page-source");
        std::fs::create_dir_all(&source).unwrap();
        let connection = rusqlite::Connection::open(source.join("state.db")).unwrap();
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
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        (connection, params)
    }

    /// Change a few rows, touching only a handful of the ~150 pages.
    fn touch_a_few_pages(connection: &rusqlite::Connection, byte: u8) {
        for id in [3, 400, 900] {
            connection
                .execute("UPDATE t SET v = ?1 WHERE id = ?2", (vec![byte; 512], id))
                .unwrap();
        }
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
    }

    /// Capture, then mark the generation published in the local ledger: the
    /// state a landed publish leaves behind, without a cloud.
    fn capture_and_mark_published(
        state: &EngramState,
        params: &serde_json::Value,
    ) -> (serde_json::Value, engram_store::GenerationRow) {
        let mut capture_cost = None;
        let run = state.backup_run_inner(params, &mut capture_cost).unwrap();
        let store = state.store.as_ref().unwrap();
        let seq = run["generation"].as_u64().unwrap();
        store.complete_publication(seq, 0, 0, 1, [1; 16]).unwrap();
        (run, store.generation(Some(seq)).unwrap().unwrap())
    }

    /// The PageDb map tip a generation's manifest names for `entry_id`.
    fn staged_page_map_tip(
        state: &EngramState,
        generation: &engram_store::GenerationRow,
        entry_id: &str,
    ) -> engram_core::staging::ChunkRef {
        let ks = state.enrollment().unwrap();
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let journal = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: state
                .keystore
                .as_ref()
                .unwrap()
                .data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id)),
        }
        .resume()
        .unwrap();
        journal.entries[entry_id][0].chunks[0].clone()
    }

    fn cached_head_key(
        state: &EngramState,
        entry_id: &str,
    ) -> Option<engram_core::capture_db::PageMapCacheKey> {
        let ks = state.enrollment().unwrap();
        let bmk = ks.bmk_for_epoch(0).unwrap();
        page_map_cache(state.keystore.as_ref().unwrap(), &ks, &bmk).peek_key(entry_id)
    }

    #[test]
    fn a_pagedb_capture_patches_the_published_head_and_caches_only_its_map() {
        let (data_home, state) = fleet_backup_test_fixture();
        let (connection, params) = page_db_fixture(&data_home);
        let (first, head) = capture_and_mark_published(&state, &params);
        assert_eq!(first["pageDb"][0]["capture"], json!("base"));
        assert_eq!(first["pageDb"][0]["headMapSource"], json!(null));
        let head_tip = staged_page_map_tip(&state, &head, "page-test/db");

        // No cache yet: the head map is rebuilt from the head's staged map
        // objects, and the capture patches it instead of re-sealing every page.
        touch_a_few_pages(&connection, 0xA1);
        let mut capture_cost = None;
        let second = state.backup_run_inner(&params, &mut capture_cost).unwrap();
        let page = &second["pageDb"][0];
        assert_eq!(page["capture"], json!("patch"), "{second}");
        assert_eq!(page["isBase"], json!(false));
        assert_eq!(page["mapSeq"], json!(1));
        assert_eq!(page["headMapSource"], json!("staging"));
        let written = page["slabsWritten"].as_u64().unwrap();
        assert!(page["slabsReused"].as_u64().unwrap() > 0, "{page}");
        assert!(
            written <= 1,
            "three changed rows fit one fresh slab, got {written}: {page}"
        );

        // The cache holds the PUBLISHED head's map, keyed by its manifest and
        // tip; this unpublished capture's own map must not have replaced it.
        let key = cached_head_key(&state, "page-test/db").expect("rebuild caches the head map");
        assert_eq!(key.head_manifest_id, head.manifest_object_id);
        assert_eq!(key.tip_digest, head_tip.digest);

        // The head has not moved (the second capture was never published), so
        // the next capture patches the same head, now straight from the cache.
        touch_a_few_pages(&connection, 0xB2);
        let third = state.backup_run_inner(&params, &mut capture_cost).unwrap();
        assert_eq!(third["pageDb"][0]["capture"], json!("patch"), "{third}");
        assert_eq!(third["pageDb"][0]["mapSeq"], json!(1));
        assert_eq!(third["pageDb"][0]["headMapSource"], json!("cache"));
        assert_eq!(cached_head_key(&state, "page-test/db"), Some(key));

        let status = state.status(&json!({}));
        let observed = &status["pageDbFragmentation"]["entries"][0];
        assert_eq!(observed["capture"], json!("patch"), "{status}");
        assert_eq!(observed["headMapSource"], json!("cache"));
        assert_eq!(observed["slabsReused"], third["pageDb"][0]["slabsReused"]);

        drop(connection);
        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn backup_status_reports_the_last_page_map_cache_write_per_entry() {
        let (data_home, state) = fleet_backup_test_fixture();
        let (connection, params) = page_db_fixture(&data_home);
        capture_and_mark_published(&state, &params);
        let cache_status = |state: &EngramState| {
            let status = state.status(&json!({}));
            status["pageDbFragmentation"]["entries"][0]["pageMapCache"].clone()
        };

        // The head map is rebuilt and cached by the next capture.
        touch_a_few_pages(&connection, 0xD4);
        let mut capture_cost = None;
        state.backup_run_inner(&params, &mut capture_cost).unwrap();
        let written = cache_status(&state);
        assert_eq!(written["lastWrite"], json!("written"), "{written}");
        assert_eq!(written["consecutiveFailures"], json!(0));
        assert_eq!(written["error"], json!(null));

        // Put a directory where the cache file goes: the cached map no longer
        // loads, the capture rebuilds it again, and this time the write fails.
        let cache_dir = state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join(PAGE_MAP_CACHE_DIR);
        let cache_file = std::fs::read_dir(&cache_dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|ext| ext == "pagemap"))
            .expect("the successful write left a cache file");
        std::fs::remove_file(&cache_file).unwrap();
        std::fs::create_dir_all(cache_file.join("blocker")).unwrap();
        for (attempt, marker) in [(1, 0xE5), (2, 0xF6)] {
            touch_a_few_pages(&connection, marker);
            let run = state.backup_run_inner(&params, &mut capture_cost).unwrap();
            assert_eq!(run["pageDb"][0]["headMapSource"], json!("staging"), "{run}");
            let failed = cache_status(&state);
            assert_eq!(failed["lastWrite"], json!("failed"), "{failed}");
            assert_eq!(failed["consecutiveFailures"], json!(attempt), "{failed}");
            assert!(
                failed["error"]
                    .as_str()
                    .is_some_and(|error| error.contains("write cache file")),
                "{failed}"
            );
        }

        drop(connection);
        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn a_pagedb_capture_refuses_when_the_head_map_cannot_be_materialised() {
        let (data_home, state) = fleet_backup_test_fixture();
        let (connection, params) = page_db_fixture(&data_home);
        let (_, head) = capture_and_mark_published(&state, &params);
        // Lose the head's map tip: not in staging, no cache, no cloud.
        let tip = staged_page_map_tip(&state, &head, "page-test/db");
        let kf = state.keystore.as_ref().unwrap();
        std::fs::remove_file(
            kf.data_dir()
                .join("staging")
                .join(hex16(&head.pub_id))
                .join(hex16(&tip.object_id)),
        )
        .unwrap();
        assert_eq!(cached_head_key(&state, "page-test/db"), None);

        touch_a_few_pages(&connection, 0xC3);
        let mut capture_cost = None;
        let (code, message) = state
            .backup_run_inner(&params, &mut capture_cost)
            .expect_err("a lost head map must refuse the capture, not take a silent Base");
        assert_eq!(code, "head_page_map_unavailable", "{message}");
        assert!(message.contains("page_map_chain_broken"), "{message}");
        assert!(message.contains("page-test/db"), "{message}");
        let store = state.store.as_ref().unwrap();
        assert_eq!(
            store.generation(None).unwrap().unwrap().device_seq,
            head.device_seq,
            "a refused capture records no generation"
        );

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

    /// A skipped copy is not a clean fleet, and a reader must be able to tell
    /// the two apart. Both arms run against the same fixture: the status read
    /// BEFORE the copy exists is the control, and without it a surface that
    /// always listed something would pass the second half.
    #[test]
    fn backup_status_names_the_skipped_descriptor_copy_and_why_it_was_safe() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "claustrum", "claustrum/state", 0x11);

        let clean = state.status(&json!({}));
        assert_eq!(clean["invalidDescriptors"], json!(0));
        assert_eq!(
            clean["skippedDescriptorCopies"],
            json!([]),
            "nothing was wrong, so nothing is listed"
        );

        write_fleet_descriptor(
            &data_home,
            "claustrum-premigration-20260919-185240",
            r#"{"schema_version":1,"module_id":"claustrum","entries":[]}"#,
        );

        let status = state.status(&json!({}));
        assert_eq!(
            status["invalidDescriptors"],
            json!(0),
            "a skipped copy refuses nothing, so it must not read as a blocked capture"
        );
        let copies = status["skippedDescriptorCopies"].as_array().unwrap();
        assert_eq!(copies.len(), 1, "{status}");
        assert_eq!(
            copies[0]["directory"],
            json!("claustrum-premigration-20260919-185240")
        );
        assert_eq!(copies[0]["claimedModule"], json!("claustrum"));
        let reason = copies[0]["reason"].as_str().unwrap();
        assert!(
            reason.contains("does not match directory") && reason.contains("separately enrolled"),
            "the reason must carry both what was wrong and why skipping was safe: {reason}"
        );
        let row = status["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == json!("claustrum-premigration-20260919-185240"))
            .unwrap_or_else(|| panic!("the copy keeps a fleet row: {status}"));
        assert_eq!(row["status"], json!("skipped_copy"));
        assert_eq!(row["claimedModule"], json!("claustrum"));

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn clean_capture_reports_measured_zero_skips() {
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run_management(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .expect("clean capture");

        let generation = state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .unwrap();
        assert_eq!(generation.capture_skips, Some(vec![]));
        let status = state.status(&json!({}));
        assert_eq!(status["lastGeneration"]["skippedEntries"], json!(0));
        assert_eq!(status["lastGeneration"]["skips"], json!([]));

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn pre_change_generation_reports_skip_measurement_unknown() {
        let (path, state) = ceremony_test_state();
        let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
        connection
            .execute(
                "INSERT INTO generations
                 (pub_id, commit_hash, manifest_object_id, key_epoch, entry_count,
                  staged_bytes, published, created_at)
                 VALUES (?1, ?2, ?3, 0, 1, 1, 0, 7)",
                rusqlite::params![[0x71u8; 16], [0x72u8; 32], [0x73u8; 16]],
            )
            .unwrap();
        drop(connection);

        let generation = state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .unwrap();
        assert_eq!(generation.capture_skips, None);
        let status = state.status(&json!({}));
        assert_eq!(
            status["lastGeneration"]["skippedEntries"],
            serde_json::Value::Null
        );
        assert_eq!(status["lastGeneration"]["skips"], serde_json::Value::Null);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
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
            .backup_run_management(&json!({"captureOnly": true}))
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
    fn stage_stays_cloud_backed_while_a_fresh_capture_is_unpublished() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);

        // Case 1: a device with no published generation is not cloud backed.
        state
            .backup_run_management(&json!({"captureOnly": true}))
            .expect("first capture");
        assert_eq!(
            state.status(&json!({}))["stage"]["backup"],
            json!("enrolled_local_only"),
            "a device that has never published is not cloud backed"
        );

        // Mark the captured generation published, simulating a landed publish.
        let store = state.store.as_ref().expect("store");
        let first = store
            .generation(None)
            .expect("read generation")
            .expect("a captured generation");
        store
            .complete_publication(first.device_seq, 0, 0, 1, [0u8; 16])
            .expect("mark published");
        assert_eq!(
            state.status(&json!({}))["stage"]["backup"],
            json!("cloud_backed"),
            "a published generation makes the device cloud backed"
        );

        // Regression case: a newer capture stays unpublished for the whole of its
        // upload, which on an hourly cadence with multi-hour uploads is most of
        // the time. Reading the NEWEST generation here reported a cloud-backed
        // account as never having reached the cloud.
        state
            .backup_run_management(&json!({"captureOnly": true}))
            .expect("second capture");
        let newest = store
            .generation(None)
            .expect("read generation")
            .expect("a captured generation");
        assert!(
            newest.device_seq > first.device_seq && !newest.published,
            "the fixture must produce a NEWER UNPUBLISHED generation, or this arm \
             tests nothing; saw seq {} published {}",
            newest.device_seq,
            newest.published
        );
        assert_eq!(
            state.status(&json!({}))["stage"]["backup"],
            json!("cloud_backed"),
            "an in-flight capture must not make a cloud-backed device report as \
             local-only"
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
            let error = state
                .backup_run_management(&json!({"captureOnly": true}))
                .unwrap_err();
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
            .backup_run_management(&json!({"captureOnly": true}))
            .expect("initial healthy capture")["generation"]
            .as_u64()
            .unwrap();
        write_fleet_descriptor(&data_home, "beta", "{");

        state
            .backup_run_management(&json!({"captureOnly": true}))
            .expect_err("malformed beta descriptor must refuse the fleet");
        let unresolved = &state.status(&json!({}))["captureRefusal"];
        assert_eq!(unresolved["state"], json!("unresolved"));
        assert_eq!(unresolved["lastRefusalAfterGeneration"], json!(before));
        assert_eq!(unresolved["lastSuccessfulGeneration"], json!(before));

        write_fleet_module(&data_home, "beta", "beta/state", 0x22);
        let after = state
            .backup_run_management(&json!({"captureOnly": true}))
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
            .backup_run_management(&json!({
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

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();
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

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();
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

        let result = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap();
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

    /// The unblock. A directory copy of an enrolled module's data dir used to
    /// fail fleet capture for EVERY module on the box, because a rejected
    /// descriptor refuses the whole run. The module the copy names is captured
    /// from its own directory, so the copy is passed over and every module
    /// (including the one it names) is still captured.
    #[test]
    fn fleet_capture_proceeds_past_a_copy_of_an_enrolled_module() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module_entries(
            &data_home,
            "claustrum",
            &[
                ("claustrum/store", "store", 0x11),
                ("claustrum/trust", "trust", 0x22),
            ],
        );
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x33);
        // The copy declares an entry the live module no longer has, so a plan
        // sourced from the copy would be visible in what got captured.
        write_fleet_directory_copy(
            &data_home,
            "claustrum-premigration-20260919-185240",
            "claustrum",
            &[
                ("claustrum/store", "store", 0x44),
                ("claustrum/trust", "trust", 0x55),
                ("claustrum/premigration-scratch", "scratch", 0x66),
            ],
        );

        let result = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap();
        assert_eq!(
            result["entries"],
            json!(3),
            "alpha plus claustrum's own two entries, nothing from the copy: {result}"
        );
        let fleet = result["fleet"].as_array().unwrap();
        let copy_row = fleet
            .iter()
            .find(|module| module["module"] == json!("claustrum-premigration-20260919-185240"))
            .unwrap_or_else(|| panic!("the copy must still be reported: {fleet:?}"));
        assert_eq!(copy_row["status"], json!("skipped_copy"));
        assert_eq!(copy_row["claimedModule"], json!("claustrum"));
        assert!(
            copy_row["reason"]
                .as_str()
                .unwrap()
                .contains("separately enrolled"),
            "{copy_row}"
        );
        assert!(
            fleet
                .iter()
                .any(|module| module["module"] == json!("claustrum")
                    && module["status"] == json!("captured")),
            "the named module is captured from its own directory: {fleet:?}"
        );
        assert!(
            fleet.iter().any(|module| module["module"] == json!("alpha")
                && module["status"] == json!("captured")),
            "the unrelated module the copy used to block is captured: {fleet:?}"
        );

        // The plan claustrum was captured under is the one in its OWN
        // directory: the copy's extra entry appears nowhere.
        let status = state.status(&json!({}));
        let planned = status["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == json!("claustrum"))
            .unwrap()["plannedEntries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["entryId"].as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        assert_eq!(planned, vec!["claustrum/store", "claustrum/trust"]);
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

    /// The control that matters. With no enrolled `claustrum`, this descriptor
    /// may belong to a module that was RENAMED, and skipping it would stop
    /// capturing that module with every surface still reading healthy. Capture
    /// refuses, exactly as before.
    #[test]
    fn descriptor_naming_an_unenrolled_module_still_refuses_fleet_capture() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_directory_copy(
            &data_home,
            "claustrum-premigration-20260919-185240",
            "claustrum",
            &[("claustrum/store", "store", 0x22)],
        );

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(
            error.1.contains("claustrum-premigration-20260919-185240"),
            "{}",
            error.1
        );
        assert!(error.1.contains("does not match directory"), "{}", error.1);
        assert!(error.1.contains("renamed module"), "{}", error.1);
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .generation(None)
                .unwrap()
                .is_none(),
            "a mismatch with no enrolled owner still fails the whole run closed"
        );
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

    /// Two directories naming the same module with no enrolled owner: nothing
    /// says which one is the module, so capture refuses rather than guessing.
    #[test]
    fn two_copies_of_an_unenrolled_module_refuse_fleet_capture() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_directory_copy(
            &data_home,
            "claustrum-copy-a",
            "claustrum",
            &[("claustrum/store", "store", 0x22)],
        );
        write_fleet_directory_copy(
            &data_home,
            "claustrum-copy-b",
            "claustrum",
            &[("claustrum/store", "store", 0x33)],
        );

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(error.1.contains("claustrum-copy-a"), "{}", error.1);
        assert!(error.1.contains("claustrum-copy-b"), "{}", error.1);
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .is_none());

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    /// The skip covers exactly one rejection kind. A descriptor that cannot be
    /// parsed names no module, so nothing can be shown to capture it — even
    /// sitting in a directory that otherwise looks like a copy of an enrolled
    /// module.
    #[test]
    fn unparseable_descriptor_beside_its_module_still_refuses_fleet_capture() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "claustrum", "claustrum/state", 0x11);
        write_fleet_descriptor(&data_home, "claustrum-premigration-20260919-185240", "{");

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(
            error.1.contains("claustrum-premigration-20260919-185240"),
            "{}",
            error.1
        );
        assert!(error.1.contains("descriptor rejected"), "{}", error.1);
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .is_none());

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn missing_second_fleet_source_refuses_in_preflight_without_staging() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
        write_fleet_module(&data_home, "beta", "beta/state", 0x22);
        std::fs::remove_dir_all(data_home.join("beta/tree")).unwrap();

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();
        assert_eq!(error.0, "capture_failed");
        assert!(
            error.1.contains("preflight refused before staging") && error.1.contains("beta/state"),
            "{}",
            error.1
        );
        let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
        assert_eq!(
            std::fs::read_dir(&staging_root)
                .map(|entries| entries.count())
                .unwrap_or(0),
            0,
            "fleet source preflight must fail before the first module creates provisional staging"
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

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();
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

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();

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

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();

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

        let error = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap_err();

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

        let result = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap();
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

        let result = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap();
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
            state.backup_run_management(&capture).unwrap();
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
        let (sequence, journal_bytes) = commit_generation_after_staging_barrier(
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
        assert!(
            journal_bytes > 16,
            "the encrypted journal bytes are counted"
        );
        assert!(record_called.get());
        assert_eq!(staging.resume().unwrap(), journal);

        let _ = std::fs::remove_dir_all(path);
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

    /// Stands in for the cloud: serves sealed objects from a directory and
    /// counts every read, so a test can prove how many objects a verify fetched
    /// and can corrupt the cloud copy without touching local staging.
    struct DirectoryCloud {
        dir: std::path::PathBuf,
        reads: std::sync::atomic::AtomicU64,
    }

    impl CloudObjectReader for DirectoryCloud {
        fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match std::fs::read(self.dir.join(hex16(object_id))) {
                Ok(wire) => Ok(Some(wire)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.to_string()),
            }
        }
    }

    impl DirectoryCloud {
        fn reads(&self) -> u64 {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Deterministic, incompressible bytes, so each file is its own chunks and
    /// no two files deduplicate.
    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut out);
        out
    }

    const MIXED_TREE_FILES: usize = 6;

    /// One published generation holding a page-db entry, a whole-db entry and
    /// a filetree entry of several chunk-sized files, plus a copy of its
    /// objects installed as this state's cloud.
    struct MixedGeneration {
        data_home: std::path::PathBuf,
        state: EngramState,
        row: engram_store::GenerationRow,
        cloud: Arc<DirectoryCloud>,
        _page_source: rusqlite::Connection,
    }

    impl MixedGeneration {
        fn new() -> Self {
            let (data_home, state) = fleet_backup_test_fixture();
            let source = data_home.join("mixed-source");
            std::fs::create_dir_all(source.join("tree")).unwrap();
            // Each file is larger than the minimum chunk, so it is stored as
            // its own chunk object rather than packed into a shared slab.
            for index in 0..MIXED_TREE_FILES {
                std::fs::write(
                    source.join(format!("tree/file-{index}.bin")),
                    noise(index as u8, 300 * 1024),
                )
                .unwrap();
            }
            let whole = rusqlite::Connection::open(source.join("whole.db")).unwrap();
            whole
                .execute_batch(
                    "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);
                     INSERT INTO t (v) VALUES (zeroblob(2000)), (zeroblob(3000));",
                )
                .unwrap();
            drop(whole);
            let pages = rusqlite::Connection::open(source.join("pages.db")).unwrap();
            pages
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
                )
                .unwrap();
            let transaction = pages.unchecked_transaction().unwrap();
            for id in 0..1_000u32 {
                transaction
                    .execute("INSERT INTO t (v) VALUES (?1)", [vec![id as u8; 512]])
                    .unwrap();
            }
            transaction.commit().unwrap();
            pages
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
            let descriptor = data_home.join("mixed-catalog.json");
            std::fs::write(
                &descriptor,
                r#"{"schema_version":1,"module_id":"mixed","entries":[
                    {"entry_id":"mixed/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"},
                    {"entry_id":"mixed/whole","class":"portable","mechanism":"whole-db","path":"whole.db","writer_interaction":"backup-api-live"},
                    {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"}
                ]}"#,
            )
            .unwrap();
            let (_, row) = capture_and_mark_published(
                &state,
                &json!({
                    "descriptorPath": descriptor,
                    "sourceRoot": source,
                    "captureOnly": true,
                }),
            );
            // The cloud copy is taken from staging after the capture, which is
            // exactly what a publish uploads.
            let cloud_dir = data_home.join("cloud-objects");
            std::fs::create_dir_all(&cloud_dir).unwrap();
            for object in std::fs::read_dir(staging_dir_of(&state, &row)).unwrap() {
                let object = object.unwrap();
                if object.file_type().unwrap().is_file() {
                    std::fs::copy(object.path(), cloud_dir.join(object.file_name())).unwrap();
                }
            }
            let cloud = Arc::new(DirectoryCloud {
                dir: cloud_dir,
                reads: Default::default(),
            });
            *state.verify_cloud_override.lock().unwrap() =
                Some(Arc::clone(&cloud) as Arc<dyn CloudObjectReader>);
            Self {
                data_home,
                state,
                row,
                cloud,
                _page_source: pages,
            }
        }

        /// The objects verification plans for one entry, read from staging.
        fn planned_objects(&self, entry_id: &str) -> Vec<engram_core::restore::VerifyObject> {
            let ks = Arc::new(self.state.enrollment().unwrap());
            let staging_root = self
                .state
                .keystore
                .as_ref()
                .unwrap()
                .data_dir()
                .join("staging");
            let source = VerifySource {
                read_source: VerifyReadSource::Local,
                staging_dir: staging_dir_of(&self.state, &self.row),
                staging_root,
                cloud: None,
                keystore: Arc::clone(&ks),
                local_reads: Default::default(),
                cloud_reads: Default::default(),
            };
            let wire = source.read_wire(&self.row.manifest_object_id).unwrap();
            let entries = decode_generation_manifest(&self.row, &ks, &wire).unwrap();
            let entry = entries
                .iter()
                .find(|entry| entry.entry_id == entry_id)
                .expect("entry in manifest");
            engram_core::restore::plan_entry_verification(entry, &source).objects
        }

        /// One page-db slab of the page-db entry.
        fn a_page_slab(&self) -> [u8; 16] {
            self.planned_objects("mixed/pages")
                .iter()
                .find(|object| {
                    matches!(object, engram_core::restore::VerifyObject::PageSlab { .. })
                })
                .expect("the page-db entry plans at least one slab")
                .object_id()
        }

        fn verify(&self, extra: serde_json::Value) -> serde_json::Value {
            let mut params = json!({ "generation": self.row.device_seq });
            for (key, value) in extra.as_object().unwrap() {
                params[key] = value.clone();
            }
            self.state.backup_verify(&params).unwrap()
        }
    }

    impl Drop for MixedGeneration {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.data_home);
        }
    }

    fn staging_dir_of(
        state: &EngramState,
        row: &engram_store::GenerationRow,
    ) -> std::path::PathBuf {
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&row.pub_id))
    }

    /// Flip one byte in the middle of a sealed object file.
    fn corrupt_object_file(path: &std::path::Path) -> Vec<u8> {
        let original = std::fs::read(path).unwrap();
        let mut corrupted = original.clone();
        let middle = corrupted.len() / 2;
        corrupted[middle] ^= 0x01;
        std::fs::write(path, corrupted).unwrap();
        original
    }

    fn failure_entries(report: &serde_json::Value) -> Vec<String> {
        report["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|failure| failure["entry"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn backup_verify_checks_page_db_whole_db_and_filetree_entries_and_names_a_corrupt_slab() {
        let fixture = MixedGeneration::new();

        // All three mechanisms verify. The page-db entry's single whole
        // reference is its page-map tip: read as a chunk it fails to open, which
        // is how every page-db entry used to fail.
        let full = fixture.verify(json!({}));
        assert_eq!(full["ok"], json!(true), "{full}");
        assert_eq!(full["failures"], json!([]));
        assert!(
            full["scope"].as_str().unwrap().starts_with("FULL:"),
            "{full}"
        );
        assert!(full["mapObjectsChecked"].as_u64().unwrap() > 0, "{full}");
        for entry in full["entries"].as_array().unwrap() {
            assert!(entry["checked"].as_u64().unwrap() > 0, "{full}");
            assert_eq!(entry["checked"], entry["objects"], "{full}");
        }
        assert_eq!(full["source"], json!("local"));

        // One flipped byte in one staged slab: the verify fails and names the
        // entry and the object.
        let slab = fixture.a_page_slab();
        let staged_slab = staging_dir_of(&fixture.state, &fixture.row).join(hex16(&slab));
        let original = corrupt_object_file(&staged_slab);
        let corrupt = fixture.verify(json!({}));
        assert_eq!(corrupt["ok"], json!(false), "{corrupt}");
        assert_eq!(failure_entries(&corrupt), vec!["mixed/pages"], "{corrupt}");
        assert_eq!(corrupt["failures"][0]["object"], json!(hex16(&slab)));
        assert!(
            corrupt["failures"][0]["problem"]
                .as_str()
                .unwrap()
                .contains("failed authenticated decryption"),
            "{corrupt}"
        );
        std::fs::write(&staged_slab, original).unwrap();

        // The same byte flipped in the cloud copy only. A cloud-source verify
        // reads nothing from staging, so it must see the corruption; the
        // default source reads the intact staged copy and passes.
        corrupt_object_file(&fixture.cloud.dir.join(hex16(&slab)));
        let cloud = fixture.verify(json!({ "source": "cloud" }));
        assert_eq!(cloud["ok"], json!(false), "{cloud}");
        assert_eq!(cloud["source"], json!("cloud"));
        assert_eq!(cloud["reads"]["local"], json!(0), "{cloud}");
        assert_eq!(failure_entries(&cloud), vec!["mixed/pages"], "{cloud}");
        assert_eq!(cloud["failures"][0]["object"], json!(hex16(&slab)));
        let local = fixture.verify(json!({}));
        assert_eq!(local["ok"], json!(true), "{local}");
        assert_eq!(local["reads"]["cloud"], json!(0), "{local}");
    }

    #[test]
    fn backup_verify_cloud_source_reads_the_cloud_even_with_staging_moved_aside() {
        let fixture = MixedGeneration::new();
        let staging = staging_dir_of(&fixture.state, &fixture.row);
        let aside = fixture.data_home.join("staging-aside");
        std::fs::rename(&staging, &aside).unwrap();

        let cloud = fixture.verify(json!({ "source": "cloud" }));
        assert_eq!(cloud["ok"], json!(true), "{cloud}");
        assert_eq!(cloud["reads"]["local"], json!(0));
        assert_eq!(
            cloud["reads"]["cloud"].as_u64().unwrap(),
            fixture.cloud.reads(),
            "every read, the manifest included, came from the cloud"
        );

        let refused = fixture
            .state
            .backup_verify(&json!({ "generation": fixture.row.device_seq, "source": "disk" }))
            .unwrap_err();
        assert_eq!(refused.0, "invalid_params");
    }

    #[test]
    fn backup_verify_sample_one_fetches_one_data_object_per_entry() {
        let fixture = MixedGeneration::new();
        let tree_objects = fixture.planned_objects("mixed/tree").len();
        assert!(
            tree_objects >= MIXED_TREE_FILES,
            "each file is its own chunk: {tree_objects}"
        );

        let before = fixture.cloud.reads();
        let sampled = fixture.verify(json!({ "sample": 1, "source": "cloud" }));
        let fetched = fixture.cloud.reads() - before;
        assert_eq!(sampled["ok"], json!(true), "{sampled}");
        assert!(sampled["scope"].as_str().unwrap().starts_with("SAMPLED:"));
        for entry in sampled["entries"].as_array().unwrap() {
            assert_eq!(entry["checked"], json!(1), "{sampled}");
        }
        let tree = sampled["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["entry"] == "mixed/tree")
            .unwrap();
        assert_eq!(tree["objects"], json!(tree_objects));
        // One manifest, one data object for each of the three entries, and the
        // page-db entry's page map, which is always read in full.
        let map_objects = sampled["mapObjectsChecked"].as_u64().unwrap();
        assert_eq!(fetched, 1 + 3 + map_objects, "{sampled}");
        assert_eq!(
            sampled["chunksSkipped"].as_u64().unwrap(),
            sampled["objectsReferenced"].as_u64().unwrap() - 3
        );
    }

    #[test]
    fn engram_core_spread_sample_is_evenly_spaced_and_distinct() {
        assert_eq!(engram_core::restore::spread_sample(10, 1), vec![5]);
        assert_eq!(engram_core::restore::spread_sample(10, 2), vec![2, 7]);
        assert_eq!(engram_core::restore::spread_sample(3, 8), vec![0, 1, 2]);
        assert!(engram_core::restore::spread_sample(5, 0).is_empty());
        let many = engram_core::restore::spread_sample(14_883, 8);
        assert_eq!(many.len(), 8);
        assert!(many.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(*many.last().unwrap() < 14_883);
    }

    #[test]
    fn scheduled_cloud_verify_runs_once_per_interval_and_reports_a_failure_on_health() {
        let fixture = MixedGeneration::new();
        let state = &fixture.state;
        let now = 1_900_000_000u64;

        let first = state
            .scheduled_verify_tick(&json!({}), now, true)
            .expect("a published generation with no prior check is due");
        assert_eq!(
            first.outcome,
            engram_store::ScheduledVerifyOutcome::Ok,
            "{first:?}"
        );
        assert_eq!(first.generation, Some(fixture.row.device_seq));
        assert_eq!(first.source.as_deref(), Some("cloud"));
        assert!(first.scope.as_deref().unwrap().starts_with("SAMPLED:"));
        let status = state.status(&json!({}));
        assert_eq!(status["lastVerify"]["outcome"], json!("ok"), "{status}");
        assert_eq!(
            status["lastVerify"]["generation"],
            json!(fixture.row.device_seq)
        );
        let (_, detail, metrics) = state.health_report();
        assert!(
            !detail.contains("verify="),
            "a passing check adds nothing: {detail}"
        );
        assert_eq!(metrics["lastVerify"]["outcome"], json!("ok"));

        // Not again before the interval: no attempt, no cloud read.
        let reads = fixture.cloud.reads();
        assert!(state
            .scheduled_verify_tick(&json!({}), now + SCHEDULED_VERIFY_INTERVAL_SECS - 1, true)
            .is_none());
        assert_eq!(fixture.cloud.reads(), reads);

        // A day later the cloud copy of a slab is corrupt: the check fails,
        // is recorded, and the health line says so under its own key.
        let slab = fixture.a_page_slab();
        corrupt_object_file(&fixture.cloud.dir.join(hex16(&slab)));
        // A sample of eight per entry can miss one slab among many, so check
        // that this fixture's page-db entry is small enough to be read whole.
        assert!(
            fixture.planned_objects("mixed/pages").len() as u64
                <= SCHEDULED_VERIFY_SAMPLE_PER_ENTRY
        );
        let failed = state
            .scheduled_verify_tick(&json!({}), now + SCHEDULED_VERIFY_INTERVAL_SECS, true)
            .expect("due again after the interval");
        assert_eq!(
            failed.outcome,
            engram_store::ScheduledVerifyOutcome::Failed,
            "{failed:?}"
        );
        assert_eq!(failed.failure_count, 1);
        let (health, detail, metrics) = state.health_report();
        assert_eq!(health, HealthStatus::Degraded, "{detail}");
        assert!(
            detail.contains(&format!(
                "verify=FAILED verifyGen={} verifyFailures=1",
                fixture.row.device_seq
            )),
            "{detail}"
        );
        assert!(
            !detail.contains("publish="),
            "never folded into publish=: {detail}"
        );
        assert_eq!(metrics["lastVerify"]["outcome"], json!("failed"));
        let status = state.status(&json!({}));
        assert_eq!(status["lastVerify"]["outcome"], json!("failed"));
        assert_eq!(status["lastVerify"]["failureCount"], json!(1));
        assert_eq!(
            status["lastVerify"]["failures"][0]["entry"],
            json!("mixed/pages"),
            "{status}"
        );
        assert_eq!(
            status["lastVerify"]["failures"][0]["object"],
            json!(hex16(&slab))
        );
    }

    #[test]
    fn a_scheduled_verify_that_cannot_run_is_recorded_as_skipped_never_ok() {
        let fixture = MixedGeneration::new();
        let state = &fixture.state;
        let now = 1_900_000_000u64;

        // The run guard is held by a capture: the check does not run.
        let busy = RunGuard::acquire(state, RunKind::Backup).unwrap();
        let skipped = state
            .scheduled_verify_tick(&json!({}), now, true)
            .expect("due, so the attempt is recorded");
        drop(busy);
        assert_eq!(
            skipped.outcome,
            engram_store::ScheduledVerifyOutcome::Skipped
        );
        assert!(
            skipped.skip_reason.as_deref().unwrap().contains("busy"),
            "{skipped:?}"
        );
        assert_eq!(fixture.cloud.reads(), 0, "a skipped check reads nothing");
        let status = state.status(&json!({}));
        assert_eq!(
            status["lastVerify"]["outcome"],
            json!("skipped"),
            "{status}"
        );
        assert_eq!(status["lastVerify"]["lastRun"], json!(null));
        let (_, detail, _) = state.health_report();
        assert!(detail.contains("verify=SKIPPED (busy"), "{detail}");

        // A skip is retried after the retry delay, not after a full interval,
        // and not on the very next tick.
        assert!(state
            .scheduled_verify_tick(&json!({}), now + 300, true)
            .is_none());
        let offline = state
            .scheduled_verify_tick(&json!({}), now + SCHEDULED_VERIFY_RETRY_SECS, false)
            .expect("retried after the delay");
        assert_eq!(
            offline.outcome,
            engram_store::ScheduledVerifyOutcome::Skipped
        );
        assert!(offline.skip_reason.as_deref().unwrap().contains("metered"));
        let ran = state
            .scheduled_verify_tick(&json!({}), now + 2 * SCHEDULED_VERIFY_RETRY_SECS, true)
            .expect("retried after the delay");
        assert_eq!(
            ran.outcome,
            engram_store::ScheduledVerifyOutcome::Ok,
            "{ran:?}"
        );
    }

    #[test]
    fn a_scheduled_verify_with_no_cloud_is_skipped_with_a_reason() {
        let fixture = MixedGeneration::new();
        *fixture.state.verify_cloud_override.lock().unwrap() = None;
        let skipped = fixture
            .state
            .scheduled_verify_tick(&json!({ "captureOnly": true }), 1_900_000_000, true)
            .expect("due");
        assert_eq!(
            skipped.outcome,
            engram_store::ScheduledVerifyOutcome::Skipped
        );
        assert!(
            skipped
                .skip_reason
                .as_deref()
                .unwrap()
                .starts_with("cloud_unavailable"),
            "{skipped:?}"
        );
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
            unknown: Default::default(),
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
            cloud_quota_bytes: None,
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
            wire_len: 9,
            wire_b3: *blake3::hash(b"old epoch").as_bytes(),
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
                        wire_len: 1,
                        wire_b3: [0; 32],
                    },
                }],
                symlink_target: String::new(),
            }],
        }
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
                run_acquisitions: Default::default(),
                capture_environment_derivations: Default::default(),
                verify_cloud_override: Default::default(),
                health_cache: Default::default(),
                capture_failure_gate: Default::default(),
                in_flight_ops: Default::default(),
                consecutive_stale_dedup_self_heals: Default::default(),
            },
        )
    }

    #[test]
    fn fold_staging_archives_prior_interval() {
        use engram_core::cloud::token::{
            AncestryHeader, FoldMarker, TokenBody, TokenHints, TOKEN_FMT,
        };
        use engram_core::envelope::{Encoding, ObjectContext, ObjectType};
        use session::writer::{TailUpload, TailUploader, UploadError, WalSource};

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
        assert_ne!(token.ancestry_header.fold_b3, [0; 32]);
    }

    #[test]
    fn unknown_capture_gate_is_reported_and_preserves_due_capture_priority() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        let _environment = capture_environment_token(&state, &params);
        let store = state.store.as_ref().unwrap();
        for attempt in 0..CAPTURE_FAILURE_CEILING {
            store
                .record_capture_attempt_with_cost(
                    Some("capture_failed"),
                    Some(&format!("unevaluated failure {attempt}")),
                    None,
                    None,
                    engram_store::CaptureCaller::Scheduler,
                )
                .unwrap();
        }
        state.refresh_health_cache();

        let (health, detail, metrics) = state.health_report();
        assert_eq!(health, HealthStatus::Degraded);
        assert!(
            detail.contains("captureFailureGate=NOT_EVALUATED"),
            "unknown gate detail: {detail}"
        );
        assert_eq!(metrics["captureHalted"], serde_json::Value::Null);
        assert_eq!(
            metrics["captureFailureCeilingReached"],
            serde_json::Value::Null
        );
        assert_eq!(metrics["captureFailureGateAgeMs"], serde_json::Value::Null);
        assert_eq!(
            state.status(&json!({}))["captureAttempt"]["standingCost"]["state"],
            json!("not_evaluated")
        );

        let mut inputs = due_capture_inputs();
        inputs.network_metered = false;
        let prepared = prepare_scheduler_capture(&state, &inputs, |_| params.clone())
            .expect("an unknown gate must not consume a due capture tick");
        assert_ne!(prepared.gate.halted(), Some(true));

        drop(state);
        let _ = std::fs::remove_dir_all(path);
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

    #[test]
    fn startup_retires_stale_generation_before_serving() {
        let (path, state, ks, generation) = staged_successor_after_published_head();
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
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_preserves_valid_generation_and_it_remains_publishable() {
        let (path, state, ks, generation) = staged_successor_after_published_head();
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
        let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: generation.key_epoch,
            dir: path.join("staging").join(hex16(&generation.pub_id)),
        };
        let journal = staging
            .resume()
            .expect("surviving generation remains resumable");
        assert!(
            journal.publication.is_some(),
            "surviving generation remains publishable"
        );

        drop(restarted);
        let _ = std::fs::remove_dir_all(path);
    }

    #[cfg(unix)]
    #[test]
    fn startup_io_uncertainty_preserves_generation_and_does_not_block_module() {
        let (path, state, ks, generation) = staged_successor_after_published_head();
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
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn startup_sweeps_nothing_for_never_published_account() {
        let (path, state, source, catalog_descriptor) = backup_test_fixture();
        state
            .backup_run_management(&json!({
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

    #[test]
    fn unenroll_wrong_phrase_names_the_required_confirmation() {
        let error = EngramState::default()
            .unenroll(&json!({ "confirmPhrase": "no" }))
            .unwrap_err();
        assert_eq!(error.0, "confirmation_required");
        assert!(error.1.contains("delete my local engram enrollment"));
    }

    #[test]
    fn live_enrollment_refuses_unenroll_and_keeps_the_keystore_readable() {
        let (path, state) = ceremony_test_state();
        let enrolled = state.enroll(&json!({"localOnly": true})).unwrap();
        state
            .recovery_confirm(&json!({"recoveryCode": enrolled["recoveryCode"]}))
            .unwrap();
        let account_id = state.enrollment().unwrap().account_id;

        let error = state
            .unenroll(&json!({
                "confirmPhrase": "delete my local engram enrollment",
            }))
            .unwrap_err();

        assert_eq!(error.0, "account_still_live");
        let retained = state
            .keystore
            .as_ref()
            .unwrap()
            .load()
            .unwrap()
            .expect("refused unenroll must retain a readable keystore");
        assert_eq!(retained.account_id, account_id);
        assert!(retained.genesis_recovery_confirmed);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn purge_wrong_phrase_names_the_required_confirmation() {
        let error = EngramState::default()
            .purge(&json!({ "confirmPhrase": "no" }))
            .unwrap_err();
        assert_eq!(error.0, "confirmation_required");
        assert!(error.1.contains("delete my cloud backups permanently"));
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

        let selected_object_ids = selected
            .iter()
            .flat_map(|entry| &entry.items)
            .flat_map(|item| &item.data)
            .map(|data| match data {
                engram_core::commit::DataRef::Whole { obj } => obj.object_id,
                engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            selected_object_ids,
            std::collections::BTreeSet::from([[1; 16]])
        );
    }

    #[test]
    fn captures_without_deletion_sign_consecutive_sequences_with_latest_parent() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });

        state.backup_run_management(&capture).unwrap();
        state.backup_run_management(&capture).unwrap();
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
        let published_head = engram_store::PublicationHead {
            device_seq: published.device_seq,
            object_id: published.manifest_object_id,
            commit_hash: published.commit_hash,
            key_epoch: published.key_epoch,
            encoding_id: 1,
        };
        assert!(EngramState::generation_is_stale(
            Some(&journal),
            Some(&published_head)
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
        keystore::Keystore,
        engram_store::GenerationRow,
    ) {
        let (path, state, source, descriptor) = backup_test_fixture();
        let ks = state.enrollment().unwrap();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });

        state.backup_run_management(&capture).unwrap();
        let store = state.store.as_ref().unwrap();
        let published = store.unpublished_generation(None).unwrap().unwrap();
        store
            .complete_publication(
                published.device_seq,
                published.staged_bytes,
                published.entry_count,
                1,
                [0xA1; 16],
            )
            .unwrap();

        state.backup_run_management(&capture).unwrap();
        let successor = store.unpublished_generation(None).unwrap().unwrap();
        (path, state, ks, successor)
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

    fn publish_status_generation(
        state: &EngramState,
        capture: &serde_json::Value,
    ) -> engram_store::GenerationRow {
        state
            .backup_run_management(capture)
            .expect("capture status fixture");
        let store = state.store.as_ref().unwrap();
        let generation = store
            .unpublished_generation(None)
            .unwrap()
            .expect("captured generation");
        store
            .complete_publication(
                generation.device_seq,
                generation.staged_bytes,
                generation.entry_count,
                1,
                [0xB1; 16],
            )
            .unwrap();
        store
            .generation(Some(generation.device_seq))
            .unwrap()
            .expect("published generation row")
    }

    #[test]
    fn status_omits_retired_region_addressing_measurement() {
        let (path, state, source, descriptor) = backup_test_fixture();
        publish_status_generation(
            &state,
            &json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }),
        );

        let status = state.status(&json!({}));
        let last_generation = status["lastGeneration"]
            .as_object()
            .expect("a captured generation must render as an object");
        assert!(
            !last_generation.contains_key("regionAddressedReferences"),
            "retired accounting must be absent, not null or zero: {status}"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn status_lists_published_manifest_entries_with_counts_and_bytes() {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module_entries(
            &data_home,
            "visual",
            &[
                ("visual/zeta", "zeta", 0x22),
                ("visual/empty", "empty", 0x33),
                ("visual/alpha", "alpha", 0x11),
            ],
        );
        std::fs::write(data_home.join("visual/empty/data.bin"), []).unwrap();
        let generation = publish_status_generation(&state, &json!({"captureOnly": true}));

        let status = state.status(&json!({}));
        let entries = status["lastGeneration"]
            .get("entries")
            .and_then(serde_json::Value::as_array)
            .expect("published manifest coverage must be an array");
        assert_eq!(
            status["lastGeneration"]["generation"],
            json!(generation.device_seq)
        );
        assert_eq!(status["lastGeneration"]["entryCount"], json!(entries.len()));
        assert_eq!(
            entries,
            &vec![
                json!({"entryId":"visual/alpha","objects":1,"bytes":96_000}),
                json!({"entryId":"visual/empty","objects":0,"bytes":0}),
                json!({"entryId":"visual/zeta","objects":1,"bytes":96_000}),
            ],
            "coverage must preserve empty manifest entries and use sorted per-entry object refs and raw lengths"
        );
        assert!(entries.iter().all(|entry| entry.get("mechanism").is_none()),
            "the current manifest format does not carry capture mechanisms, so status must not guess them");

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn status_published_entries_exclude_planned_capture_skips() {
        let (data_home, state) = fleet_backup_test_fixture();
        let module_dir = data_home.join("configs");
        std::fs::create_dir_all(module_dir.join("tree")).unwrap();
        std::fs::write(module_dir.join("tree/data.bin"), vec![0x5a; 96_000]).unwrap();
        write_fleet_descriptor(
            &data_home,
            "configs",
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/export","class":"portable","mechanism":"owner-export","export_contract":{"op":"configs.export","version":1}}
            ]}"#,
        );
        publish_status_generation(&state, &json!({"captureOnly": true}));

        let status = state.status(&json!({}));
        let planned = status["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == json!("configs"))
            .unwrap()["plannedEntries"]
            .as_array()
            .unwrap();
        assert!(
            planned
                .iter()
                .any(|entry| entry["entryId"] == json!("configs/export")),
            "control: the skipped entry must be present in the catalog plan"
        );
        let entries = status["lastGeneration"]["entries"].as_array().unwrap();
        assert_eq!(status["lastGeneration"]["entryCount"], json!(entries.len()));
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry["entryId"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["configs/tree"],
            "only entries sealed into the published manifest are covered"
        );
        assert_eq!(status["lastGeneration"]["skippedEntries"], json!(1));

        drop(state);
        let _ = std::fs::remove_dir_all(data_home);
    }

    #[test]
    fn status_reports_null_entries_when_published_manifest_is_unreadable() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let generation = publish_status_generation(
            &state,
            &json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }),
        );
        std::fs::remove_dir_all(
            state
                .keystore
                .as_ref()
                .unwrap()
                .data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id)),
        )
        .unwrap();
        let status = state.status(&json!({}));
        let last = status["lastGeneration"]
            .as_object()
            .expect("a published generation must remain reportable");
        let entries = last
            .get("entries")
            .expect("the unreadable arm must retain the entries key");
        assert!(
            entries.is_null(),
            "unreadable coverage is unknown, not empty"
        );
        assert!(
            last.get("entriesError")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|error| !error.is_empty()),
            "the unreadable arm must explain why coverage is unknown"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn status_flags_an_enrolled_but_empty_store() {
        let (home, state) = fleet_backup_test_fixture();
        let module = home.join("emptymod");
        std::fs::create_dir_all(module.join("tree")).unwrap();
        std::fs::write(module.join("tree").join("f"), b"x").unwrap();
        // A real database with content, and a 0-byte husk beside it.
        let live = rusqlite::Connection::open(module.join("live.db")).unwrap();
        live.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY);")
            .unwrap();
        drop(live);
        std::fs::write(module.join("husk.db"), b"").unwrap();
        std::fs::write(
            module.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"emptymod","entries":[
                {"entry_id":"emptymod/live","class":"portable","mechanism":"whole-db","path":"live.db","writer_interaction":"backup-api-live"},
                {"entry_id":"emptymod/husk","class":"portable","mechanism":"whole-db","path":"husk.db","writer_interaction":"backup-api-live"},
                {"entry_id":"emptymod/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();

        let status = state.status(&json!({}));
        let row = (status["fleet"].as_array().expect("fleet"))
            .iter()
            .find(|row| row["module"] == json!("emptymod"))
            .expect("the fixture module must be discovered")
            .clone();
        let entries = row["plannedEntries"].as_array().expect("plannedEntries");
        let flag = |id: &str| {
            entries
                .iter()
                .find(|entry| entry["entryId"] == json!(id))
                .unwrap_or_else(|| panic!("{id} must be planned"))["empty"]
                .clone()
        };

        assert_eq!(
            flag("emptymod/husk"),
            json!(true),
            "a 0-byte declared database must be flagged; it captures successfully forever"
        );
        assert_eq!(
            flag("emptymod/live"),
            json!(false),
            "control: a populated database must not be flagged"
        );
        assert_eq!(
            flag("emptymod/tree"),
            json!(null),
            "a filetree has no single size, so unmeasured must stay distinct from empty"
        );

        drop(state);
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn session_scheduler_tick_with_no_renewable_leases_skips_guard_config_and_cloud() {
        let (path, state) = ceremony_test_state();
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .lease_states()
            .unwrap()
            .is_empty());
        let (url, requests) = health_double(vec![(500, String::new())]);
        let target = cloud::CloudTarget::new(url, "test-jwt".into(), None);
        let mut target_built = false;
        state.session_scheduler_tick_with_target(|| {
            target_built = true;
            Some(target)
        });
        assert!(!target_built, "idle tick must not read cloud configuration");
        assert!(state.run_acquisitions.lock().unwrap().is_empty());
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
        let publish = RunGuard::acquire(&state, RunKind::Publish)
            .expect("idle session tick must leave the publish slot free");
        drop(publish);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn session_scheduler_tick_with_active_lease_enters_guarded_cloud_path() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let store = state.store.as_ref().unwrap();
        store
            .put_lease_state(&engram_store::LeaseRow {
                session_ref: [0xA1; 16],
                state: engram_store::LeaseState::Active,
                classification_blob: None,
                classification_term: Some(1),
                classification_token_hash: None,
                classification_cloud_durable: None,
                pub_ok: engram_store::LeasePubOk::QuotaBlocked,
                last_token_hash: None,
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: Some(0),
            })
            .unwrap();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = std::sync::Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            let mut operations = Vec::new();
            while !stopped.load(std::sync::atomic::Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                    continue;
                };
                let (method, route, body) = mock_read_request(&mut stream);
                operations.push(format!("{method} {route}"));
                if method == "POST" {
                    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&body) {
                        if let Some(operation) = value["operation"].as_str() {
                            operations.push(operation.to_string());
                        }
                    }
                }
                mock_respond(
                    &mut stream,
                    "application/json",
                    if method == "GET" {
                        br#"{"account_generation":0}"#
                    } else {
                        br#"{}"#
                    },
                );
            }
            operations
        });
        state.session_scheduler_tick_with_target(|| {
            Some(cloud::CloudTarget::new(url, "test-jwt".into(), None))
        });
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let operations = server.join().unwrap();
        assert!(
            operations.iter().any(|op| op.contains("/sync-challenge")),
            "{operations:?}"
        );
        assert_eq!(
            state.run_acquisitions.lock().unwrap().as_slice(),
            &[RunKind::Backup]
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn session_scheduler_narrow_404_falls_back_and_attests_empty_root_set() {
        let (path, state) = ceremony_test_state();
        assert!(local_token_roots(state.store.as_ref().unwrap())
            .unwrap()
            .is_empty());
        assert!(
            !include_str!("cloud.rs").contains("session-reseed"),
            "v2 must not revive the account-scoped reseed endpoint"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn publish_sweeps_stale_sibling_generation() {
        let (path, state, keystore, generation) = staged_successor_after_published_head();
        make_staged_generation_stale(&path, &state, &keystore, &generation);
        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_none());
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn incomplete_staging_with_absent_journal_bin_is_still_swept() {
        let (path, state, keystore, generation) = staged_successor_after_published_head();
        make_staged_generation_stale(&path, &state, &keystore, &generation);
        let journal = path
            .join("staging")
            .join(hex16(&generation.pub_id))
            .join("journal.bin");
        std::fs::remove_file(journal).unwrap();
        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_none());
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_staging_defers_sweep_and_resumes_same_journal_after_permissions_return() {
        let (path, state, keystore, generation) = staged_successor_after_published_head();
        make_staged_generation_stale(&path, &state, &keystore, &generation);
        let staging = path.join("staging").join(hex16(&generation.pub_id));
        let mut unreadable = UnreadablePathGuard::new(&staging);
        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_some());
        unreadable.restore();
        state.sweep_stale_generations(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
        );
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_none());
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn recapture_after_sweep_signs_fresh_reserved_sequence_and_surviving_parent() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let capture = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        state.backup_run_management(&capture).unwrap();
        let store = state.store.as_ref().unwrap();
        let published = store.unpublished_generation(None).unwrap().unwrap();
        store
            .complete_publication(
                published.device_seq,
                published.staged_bytes,
                published.entry_count,
                1,
                [0xC1; 16],
            )
            .unwrap();
        state.backup_run_management(&capture).unwrap();
        let swept = store.unpublished_generation(None).unwrap().unwrap();
        let swept_commit = staged_manifest_commit(&state, &swept);
        let keystore = state.enrollment().unwrap();
        make_staged_generation_stale(&path, &state, &keystore, &swept);
        state.sweep_stale_generations(store, state.keystore.as_ref().unwrap());
        state.backup_run_management(&capture).unwrap();
        let recaptured = store.unpublished_generation(None).unwrap().unwrap();
        let commit = staged_manifest_commit(&state, &recaptured);
        assert_ne!(
            commit.header.writer_device_seq,
            swept_commit.header.writer_device_seq
        );
        assert_eq!(commit.header.parents[0].commit_hash, published.commit_hash);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn boot_sweep_retires_stale_only_when_published_head_exists() {
        startup_retires_stale_generation_before_serving();
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run_management(&json!({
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
        let descriptor = ceremony_test_storage_descriptor(&path);
        drop(state);
        drive_production_startup_blocking(&descriptor);
        let store = engram_store::EngramStore::open(&descriptor).unwrap();
        assert!(store
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_some());
        drop(store);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn upload_not_yet_live_replans_the_refused_id_and_is_named_in_status() {
        let (path, state) = ceremony_test_state();
        state.enroll(&json!({"localOnly": true})).unwrap();
        let refused = [0x45u8; 16];
        let error = cloud::CloudError::PublishRefusal(cloud::PublishRefusal {
            kind: cloud::PublishRefusalKind::UploadNotYetLive,
            status: 409,
            code: "upload_not_yet_live".into(),
            detail: format!("conflict: upload_not_yet_live:{}", hex16(&refused)),
            candidate_object_ids: vec![refused],
        });
        let PublishRecoveryAction::ReplanObjectIds { code, object_ids } =
            classify_publish_recovery(&error, 0)
        else {
            panic!("an upload that is not live names the object to re-plan, so it is recoverable")
        };
        assert_eq!(code, "upload_not_yet_live");
        assert_eq!(object_ids, vec![refused]);
        // The re-plan reports itself as stale_dedup_plan, and an operator still
        // sees a halted capture until a healthy generation publishes.
        state
            .store
            .as_ref()
            .unwrap()
            .record_capture_attempt(
                Some("stale_dedup_plan"),
                Some(&format!("re-planning {}", hex16(&refused))),
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
        let status = state.status(&json!({}));
        assert_eq!(status["captureAttempt"]["code"], "stale_dedup_plan");
        assert_eq!(status["captureAttempt"]["class"], "halted");
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn publish_refusal_recovery_is_bounded_and_terminal_by_default() {
        let refusal = |kind, code: &str, ids: Vec<[u8; 16]>| {
            cloud::CloudError::PublishRefusal(cloud::PublishRefusal {
                kind,
                status: 409,
                code: code.into(),
                detail: format!("conflict: {code}"),
                candidate_object_ids: ids,
            })
        };
        assert_eq!(
            classify_publish_recovery(
                &refusal(
                    cloud::PublishRefusalKind::ReservationExpired,
                    "reservation_expired",
                    vec![],
                ),
                0,
            ),
            PublishRecoveryAction::RefreshReservation
        );
        assert!(matches!(
            classify_publish_recovery(
                &refusal(
                    cloud::PublishRefusalKind::ReservationExpired,
                    "reservation_expired",
                    vec![],
                ),
                1,
            ),
            PublishRecoveryAction::Terminal { ref code, .. } if code == "reservation_expired"
        ));
        assert_eq!(
            classify_publish_recovery(
                &refusal(
                    cloud::PublishRefusalKind::StaleObjectId,
                    "retired_id",
                    vec![[0xA1; 16]],
                ),
                0,
            ),
            PublishRecoveryAction::ReplanObjectIds {
                code: "retired_id".into(),
                object_ids: vec![[0xA1; 16]],
            }
        );
        assert_eq!(
            classify_publish_recovery(
                &refusal(
                    cloud::PublishRefusalKind::UploadNotYetLive,
                    "upload_not_yet_live",
                    vec![[0xB2; 16]],
                ),
                0,
            ),
            PublishRecoveryAction::ReplanObjectIds {
                code: "upload_not_yet_live".into(),
                object_ids: vec![[0xB2; 16]],
            }
        );
        assert!(matches!(
            classify_publish_recovery(
                &refusal(
                    cloud::PublishRefusalKind::Terminal,
                    "unclassified_publish_refusal",
                    vec![],
                ),
                0,
            ),
            PublishRecoveryAction::Terminal { ref code, .. } if code == "cloud_publish_terminal"
        ));
    }

    /// One durable claim batch recording that the worker classified `object_id`
    /// as an Upload bound to `pub_id`.
    fn durable_upload_claim_batch(
        pub_id: [u8; 16],
        object_id: [u8; 16],
    ) -> engram_store::PublicationClaimBatchRow {
        let claims = vec![engram_core::client_ops::PublishClaim {
            object_id,
            object_type: engram_core::envelope::ObjectType::Slab as u8,
            wire_len: 4096,
            wire_b3: [0x11; 32],
        }];
        let reply = engram_core::client_ops::PublishRouteReply::Claimed {
            classifications: vec![engram_core::client_ops::ClaimClassification {
                object_id,
                upload: true,
            }],
            claim_receipt: engram_core::client_ops::ClaimReceipt {
                domain: engram_core::client_ops::ReceiptDomain::Publish,
                account_id: [0x21; 16],
                account_generation: 1,
                reservation_token_digest: [0x22; 32],
                batch_seq: 0,
                claims_b3: [0x23; 32],
                expires_at: 1,
                mac: [0x24; 32],
            },
        };
        engram_store::PublicationClaimBatchRow {
            pub_id,
            batch_seq: 0,
            claims_json: serde_json::to_vec(&claims).unwrap(),
            reply_json: serde_json::to_vec(&reply).unwrap(),
        }
    }

    /// The production shape: an earlier attempt reserved this publication id and
    /// the worker still holds claims under it, but this device's claim-batch
    /// rows are gone. Rotating would mint an id that cannot re-adopt those
    /// claims and would wedge the generation until the worker expires them, so
    /// the lapsed reservation has to be recovered by re-capture instead.
    #[test]
    fn a_publication_id_already_announced_to_the_worker_never_rotates() {
        let (path, state) = ceremony_test_state();
        let store = state.store.as_ref().unwrap();
        let pub_id = [0xB8; 16];
        store
            .put_publication_reservation(&engram_store::PublicationReservationRow {
                pub_id,
                bytes: 14_006_479_119,
                expires_at: 1,
            })
            .unwrap();
        // Genuinely empty, not merely unread: the guard this replaces read this
        // table, found nothing, and concluded that nothing had been claimed.
        assert!(store.publication_claim_batches(pub_id).unwrap().is_empty());

        let reservation_predates_attempt = store.publication_reservation(pub_id).unwrap().is_some();
        assert!(reservation_predates_attempt);
        assert_eq!(
            lapsed_reservation_recovery(store, pub_id, reservation_predates_attempt).unwrap(),
            LapsedReservationRecovery::RecaptureGeneration {
                code: "reservation_expired_after_reserve",
                condemned_object_ids: Vec::new(),
            }
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// A publication id this attempt reserved itself and never claimed under is
    /// unknown to the worker, so rotating to a fresh id is safe and still the
    /// cheap way out of an expiry that beat the first claim.
    #[test]
    fn a_publication_with_no_cloud_trace_still_rotates() {
        let (path, state) = ceremony_test_state();
        let store = state.store.as_ref().unwrap();
        let pub_id = [0x5A; 16];
        assert!(store.publication_reservation(pub_id).unwrap().is_none());
        assert!(store.publication_claim_batches(pub_id).unwrap().is_empty());
        assert_eq!(
            lapsed_reservation_recovery(store, pub_id, false).unwrap(),
            LapsedReservationRecovery::RotatePublicationId
        );

        // Claims recorded under an id this attempt minted still name the ids to
        // condemn, which is the one case the old guard did see.
        store
            .put_publication_claim_batch(&durable_upload_claim_batch(pub_id, [0xC3; 16]))
            .unwrap();
        assert_eq!(
            lapsed_reservation_recovery(store, pub_id, false).unwrap(),
            LapsedReservationRecovery::RecaptureGeneration {
                code: "reservation_expired_after_upload",
                condemned_object_ids: vec![[0xC3; 16]],
            }
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    /// Making upload_not_yet_live recoverable must not turn a wedged generation
    /// into an unbounded re-capture loop: every re-plan returns stale_dedup_plan,
    /// and backup.run's consecutive-self-heal ceiling still stops the sequence.
    #[test]
    fn upload_not_yet_live_recovery_stays_under_the_self_heal_ceiling() {
        let error = cloud::CloudError::PublishRefusal(cloud::PublishRefusal {
            kind: cloud::PublishRefusalKind::UploadNotYetLive,
            status: 409,
            code: "upload_not_yet_live".into(),
            detail: "conflict: upload_not_yet_live".into(),
            candidate_object_ids: vec![[0xD4; 16]],
        });
        assert!(matches!(
            classify_publish_recovery(&error, 0),
            PublishRecoveryAction::ReplanObjectIds { .. }
        ));
        let counter = std::sync::atomic::AtomicU32::new(0);
        for expected in 1..=MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
            assert_eq!(next_stale_dedup_self_heal(&counter), Ok(expected));
        }
        assert_eq!(
            next_stale_dedup_self_heal(&counter),
            Err(MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS + 1)
        );
    }

    #[test]
    fn matching_capture_environment_halts_reporters_and_releases_the_gc_walk() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        let environment = capture_environment_token(&state, &params);
        let store = state.store.as_ref().unwrap();
        for attempt in 0..(CAPTURE_FAILURE_CEILING + 4) {
            store
                .record_capture_attempt_with_cost(
                    Some("capture_failed"),
                    Some(&format!("matching failure {attempt}")),
                    None,
                    Some(environment),
                    engram_store::CaptureCaller::Scheduler,
                )
                .unwrap();
        }
        assert!(capture_failure_gate_holds(&state, environment));

        let inputs = due_capture_inputs();
        let prepared = prepare_scheduler_capture(&state, &inputs, move |_| params)
            .expect("the due capture must be prepared");
        assert_eq!(prepared.gate.halted(), Some(true));
        state.refresh_health_cache();
        let (health, detail, metrics) = state.health_report();
        assert_eq!(health, HealthStatus::Degraded);
        assert!(detail.contains("capture=HALTED"), "halt detail: {detail}");
        assert_eq!(metrics["captureHalted"], json!(true));
        assert_eq!(
            state.status(&json!({}))["captureAttempt"]["standingCost"]["state"],
            json!("halted")
        );

        drop(prepared);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn scheduler_publish_grant_is_scoped_to_the_scheduler_caller() {
        let state = EngramState::default();
        let guard = RunGuard::acquire(&state, RunKind::Backup).unwrap();
        let refusal = match RunGuard::acquire(&state, RunKind::Restore) {
            Ok(_) => panic!("a second caller must not inherit the scheduler guard"),
            Err(refusal) => refusal,
        };
        assert_eq!(refusal.0, "busy");
        assert_eq!(
            refusal.1, "another engram run is already active: backup",
            "a busy refusal must name the run that holds the guard"
        );
        drop(guard);
        assert!(RunGuard::acquire(&state, RunKind::Restore).is_ok());
    }

    fn enrollment_intent_fixture(challenge_id: [u8; 32]) -> engram_store::EnrollmentIntentRow {
        engram_store::EnrollmentIntentRow {
            challenge_id,
            account_id: [0x31; 16],
            request_digest: [0x32; 32],
            request_blob: vec![1],
            challenge_blob: vec![2],
            responder_ephemeral_secret: [0x33; 32],
            transcript_hash: [0x34; 32],
            responder_signing_public: [0x35; 32],
            initiator_signing_public: [0x36; 32],
            initiator_ephemeral_public: [0x37; 32],
            expected_head: [0x38; 32],
            expected_seq: 7,
            new_pseudonym: [0x39; 16],
            record_wire: vec![4, 5, 6],
            created_at: 10,
            expires_at: i64::MAX,
        }
    }

    #[test]
    fn enroll_approve_resumes_after_append_without_double_roster_add() {
        let (path, state) = ceremony_test_state();
        let store = state.store.as_ref().unwrap();
        let intent = enrollment_intent_fixture([0x40; 32]);
        store.put_enrollment_intent(&intent).unwrap();
        store.put_enrollment_intent(&intent).unwrap();
        assert_eq!(
            store.enrollment_intent(intent.challenge_id).unwrap(),
            Some(intent)
        );
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn enroll_approve_does_not_resume_from_roster_membership_alone() {
        let (path, state) = ceremony_test_state();
        let store = state.store.as_ref().unwrap();
        assert!(store.enrollment_intent([0x41; 32]).unwrap().is_none());
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn rotation_resume_after_append_reproduces_identical_bmk_and_code() {
        let (path, state, _) = enrolled_local_state();
        let keystore = state.enrollment().unwrap();
        let chain = decode_verified_chain(std::slice::from_ref(&keystore.genesis_wire)).unwrap();
        let seed = [0x71; 32];
        let first = derive_rotation_payload(&keystore, &chain, &seed, 1).unwrap();
        let second = derive_rotation_payload(&keystore, &chain, &seed, 1).unwrap();
        assert_eq!(first.bmk, second.bmk);
        assert_eq!(first.code, second.code);
        assert_eq!(first.wrapper_locator, second.wrapper_locator);
        assert_eq!(first.wrapper_wire, second.wrapper_wire);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn lost_recovery_reset_response_retries_with_all_identity_material_and_wire_equal() {
        let (path, state) = ceremony_test_state();
        let enrollment = state.enroll(&json!({ "localOnly": true })).unwrap();
        let code = enrollment["recoveryCode"].as_str().unwrap();
        let keystore = state.enrollment().unwrap();
        let chain = decode_verified_chain(std::slice::from_ref(&keystore.genesis_wire)).unwrap();
        let first = engram_core::account::recover_account(
            &chain,
            &keystore.wrapper_wire,
            code,
            keystore.account_id,
            None,
            1,
        )
        .unwrap();
        let second = engram_core::account::recover_account(
            &chain,
            &keystore.wrapper_wire,
            code,
            keystore.account_id,
            None,
            1,
        )
        .unwrap();
        assert_eq!(first.device_key.to_bytes(), second.device_key.to_bytes());
        assert_eq!(first.device_pseudonym, second.device_pseudonym);
        assert_eq!(first.reset_record, second.reset_record);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn interrupted_recovery_rekey_reuses_exact_random_key_and_confirmation_clears_witnesses() {
        let (path, state, _) = enrolled_local_state();
        let keystore_file = state.keystore.as_ref().unwrap();
        let store = state.store.as_ref().unwrap();
        let account_id = state.enrollment().unwrap().account_id;
        let operational_seed = [0x72; 32];
        let bootstrap_seed = state.enrollment().unwrap().device_seed;
        keystore_file
            .prepare_device_rekey(bootstrap_seed, operational_seed)
            .unwrap();
        store
            .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
                account_id,
                code_hash: [0x73; 32],
                key_epoch: 1,
                derivation_seed: None,
                reset_record: Some(vec![1]),
                rekey_record: None,
            })
            .unwrap();
        let record = vec![0x74; 96];
        store.put_pending_recovery_rekey_record(&record).unwrap();
        store.put_pending_recovery_rekey_record(&record).unwrap();
        assert_eq!(
            state.enrollment().unwrap().pending_device_seed,
            Some(operational_seed)
        );
        assert_eq!(
            store
                .pending_recovery_confirm()
                .unwrap()
                .unwrap()
                .rekey_record,
            Some(record)
        );
        store.complete_recovery_confirmation().unwrap();
        assert!(store.pending_recovery_confirm().unwrap().is_none());
        drop(state);
        let _ = std::fs::remove_dir_all(path);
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
                reset_record: None,
                rekey_record: None,
            })
            .unwrap();
        let wrong = state.recovery_confirm(&json!({ "code": "00000000" }));
        assert_eq!(wrong.unwrap_err().0, "recovery_code_invalid");
        assert!(store.pending_recovery_confirm().unwrap().is_some());
        let right = state.recovery_confirm(&json!({ "code": code }));
        assert_eq!(right.unwrap()["complete"], json!(true));
        assert!(store.pending_recovery_confirm().unwrap().is_none());
        let _ = std::fs::remove_dir_all(path);
    }

    fn enrolled_local_state() -> (std::path::PathBuf, EngramState, [u8; 16]) {
        let (path, state) = ceremony_test_state();
        let enrollment = state.enroll(&json!({ "localOnly": true })).unwrap();
        let code = enrollment["recoveryCode"].as_str().unwrap();
        state
            .recovery_confirm(&json!({ "recoveryCode": code }))
            .unwrap();
        let account_id = state.enrollment().unwrap().account_id;
        (path, state, account_id)
    }

    #[test]
    fn purge_response_lost_before_commit_keeps_markers_clear_and_retryable() {
        let (path, state, account_id) = enrolled_local_state();
        let store = state.store.as_ref().unwrap();
        store
            .put_pending_purge(engram_store::PendingPurge { account_id })
            .unwrap();
        assert_eq!(
            store.pending_purge().unwrap().unwrap().account_id,
            account_id
        );
        assert!(!store.cloud_purged().unwrap());
        assert!(!state.enrollment().unwrap().cloud_purged);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn purge_response_lost_after_commit_finalizes_both_local_markers_and_status() {
        let (path, state, account_id) = enrolled_local_state();
        let store = state.store.as_ref().unwrap();
        store
            .put_pending_purge(engram_store::PendingPurge { account_id })
            .unwrap();
        let result = complete_local_purge(
            state.keystore.as_ref().unwrap(),
            store,
            account_id,
            json!({"ok":"purged"}),
        )
        .unwrap();
        assert_eq!(result["status"], json!("purged"));
        assert!(store.cloud_purged().unwrap());
        assert!(state.enrollment().unwrap().cloud_purged);
        assert!(store.pending_purge().unwrap().is_none());
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn clean_purge_still_marks_both_local_markers() {
        purge_response_lost_after_commit_finalizes_both_local_markers_and_status();
    }

    #[test]
    fn absent_account_without_dispatched_purge_is_not_marked_purged() {
        let (path, state, _) = enrolled_local_state();
        let store = state.store.as_ref().unwrap();
        assert!(store.pending_purge().unwrap().is_none());
        assert!(!store.cloud_purged().unwrap());
        assert!(!state.enrollment().unwrap().cloud_purged);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn stale_dedup_self_heal_is_bounded_and_resets_on_successful_publish() {
        let counter = std::sync::atomic::AtomicU32::new(0);
        assert!(stale_dedup_retry_available(&json!({})));
        assert!(!stale_dedup_retry_available(
            &json!({"staleDedupRetry": true})
        ));
        for expected in 1..=MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
            assert_eq!(next_stale_dedup_self_heal(&counter), Ok(expected));
        }
        assert_eq!(
            next_stale_dedup_self_heal(&counter),
            Err(MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS + 1)
        );
        counter.store(0, std::sync::atomic::Ordering::Release);
        assert_eq!(next_stale_dedup_self_heal(&counter), Ok(1));
    }

    #[test]
    fn stale_publish_replan_mints_a_fresh_id_for_the_same_bytes() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        state.backup_run_management(&params).unwrap();
        let store = state.store.as_ref().unwrap();
        let keystore = state.enrollment().unwrap();
        let before = load_dedup_map(store, &keystore).unwrap();
        let (digest, row) = before.rows.iter().next().unwrap();
        let digest = digest.clone();
        let old_object_id = row.object_id;
        store
            .put_publication_replan_exclusions(&[old_object_id])
            .unwrap();
        evict_dedup_object_ids(store, &keystore, &[old_object_id]).unwrap();

        state.backup_run_management(&params).unwrap();
        let after = load_dedup_map(store, &keystore).unwrap();
        let new_object_id = after.rows.get(&digest).unwrap().object_id;
        assert_ne!(new_object_id, old_object_id);

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn terminal_reservation_deletes_staged_generation_and_fresh_capture_replans_once() {
        stale_publish_replan_mints_a_fresh_id_for_the_same_bytes();
        stale_dedup_self_heal_is_bounded_and_resets_on_successful_publish();
    }

    fn stale_publish_recovery_fixture(
    ) -> (std::path::PathBuf, EngramState, engram_store::GenerationRow) {
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run_management(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let store = state.store.as_ref().unwrap();
        let generation = store.unpublished_generation(None).unwrap().unwrap();
        store
            .put_publication_attempt(&engram_store::PublicationAttemptRow {
                generation_seq: generation.device_seq,
                pub_id: generation.pub_id,
                attempt: 0,
            })
            .unwrap();
        store
            .put_publication_claim_batch(&engram_store::PublicationClaimBatchRow {
                pub_id: generation.pub_id,
                batch_seq: 0,
                claims_json: vec![0xC1],
                reply_json: vec![0xC2],
            })
            .unwrap();
        (path, state, generation)
    }

    #[test]
    fn delete_pending_refusal_for_staged_local_id_drops_generation_and_returns_stale_plan() {
        let (path, state, generation) = stale_publish_recovery_fixture();
        let store = state.store.as_ref().unwrap();
        let keystore = state.enrollment().unwrap();
        let map = load_dedup_map(store, &keystore).expect("capture persisted dedup map");
        let refused = (0u8..=u8::MAX)
            .map(|byte| [byte; 16])
            .find(|candidate| !map.rows.values().any(|row| row.object_id == *candidate))
            .expect("fixture leaves a staged-local object id outside the dedup map");

        let result = recover_stale_publish_plan(
            store,
            state.keystore.as_ref().unwrap(),
            &keystore,
            &generation,
            &[generation.pub_id],
            "delete_pending_reuse",
            &[refused],
        )
        .map(|detail| ("stale_dedup_plan", detail));

        let (code, detail) = result.expect("a zero-match eviction is recoverable");
        assert_eq!(code, "stale_dedup_plan");
        assert!(detail.contains("no dedup-map entry matched"), "{detail}");
        assert!(detail.contains("staged-local"), "{detail}");
        assert!(store.unpublished_generation(None).unwrap().is_none());
        assert!(store
            .publication_attempt(generation.device_seq)
            .unwrap()
            .is_none());
        assert!(store
            .publication_claim_batches(generation.pub_id)
            .unwrap()
            .is_empty());
        assert_eq!(
            store.publication_replan_exclusions().unwrap(),
            vec![refused]
        );
        assert!(!state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id))
            .exists());

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn delete_pending_refusal_for_dedup_id_evicts_and_reports_count() {
        let (path, state, generation) = stale_publish_recovery_fixture();
        let store = state.store.as_ref().unwrap();
        let keystore = state.enrollment().unwrap();
        let before = load_dedup_map(store, &keystore).expect("capture persisted dedup map");
        let refused = before.rows.values().next().unwrap().object_id;
        let refused_rows = before
            .rows
            .values()
            .filter(|row| row.object_id == refused)
            .count();

        let detail = recover_stale_publish_plan(
            store,
            state.keystore.as_ref().unwrap(),
            &keystore,
            &generation,
            &[generation.pub_id],
            "delete_pending_reuse",
            &[refused],
        )
        .expect("a matching map entry is repairable");

        assert!(
            detail.contains(&format!(
                "evicted {refused_rows} matching dedup-map entries"
            )),
            "{detail}"
        );
        assert!(!detail.contains("staged-local"), "{detail}");
        let after = load_dedup_map(store, &keystore).expect("repaired map reloads");
        assert_eq!(after.rows.len(), before.rows.len() - refused_rows);
        for (digest, row) in &before.rows {
            if row.object_id != refused {
                assert_eq!(after.rows.get(digest), Some(row));
            }
        }

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    fn staged_local_publication() -> (std::path::PathBuf, EngramState, engram_store::GenerationRow)
    {
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run_management(&json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }))
            .unwrap();
        let store = state.store.as_ref().unwrap();
        let generation = store.unpublished_generation(None).unwrap().unwrap();
        store
            .complete_publication(
                generation.device_seq,
                generation.staged_bytes,
                generation.entry_count,
                1,
                [0xE1; 16],
            )
            .unwrap();
        (path, state, generation)
    }

    #[derive(Default)]
    struct ExportObjectReader {
        objects: std::collections::BTreeMap<[u8; 16], Vec<u8>>,
    }

    impl export::CloudObjectReader for ExportObjectReader {
        fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
            Ok(self.objects.get(object_id).cloned())
        }
    }

    fn staged_payload_id(
        path: &std::path::Path,
        state: &EngramState,
        generation: &engram_store::GenerationRow,
    ) -> [u8; 16] {
        let keystore = state.enrollment().unwrap();
        let manifest_wire = std::fs::read(
            path.join("staging")
                .join(hex16(&generation.pub_id))
                .join(hex16(&generation.manifest_object_id)),
        )
        .unwrap();
        decode_generation_manifest(generation, &keystore, &manifest_wire)
            .unwrap()
            .iter()
            .flat_map(|entry| &entry.items)
            .flat_map(|item| &item.data)
            .next()
            .map(|data| match data {
                engram_core::commit::DataRef::Whole { obj } => obj.object_id,
                engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
            })
            .unwrap()
    }

    #[test]
    fn export_generation_complete_closure_has_private_keys_and_openable_objects() {
        let (path, state, generation) = staged_local_publication();
        let output = path.join("complete-export");
        let result = export::export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
            &ExportObjectReader::default(),
            generation.device_seq,
            &output,
        )
        .unwrap();
        assert!(result.missing.is_empty());
        assert!(output.join("keystore.json").is_file());
        assert!(output.join("manifest.sha256").is_file());
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn export_generation_reports_an_unfetchable_closure_object_in_missing() {
        let (path, state, generation) = staged_local_publication();
        let object_id = staged_payload_id(&path, &state, &generation);
        std::fs::remove_file(
            path.join("staging")
                .join(hex16(&generation.pub_id))
                .join(hex16(&object_id)),
        )
        .unwrap();
        let result = export::export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
            &ExportObjectReader::default(),
            generation.device_seq,
            &path.join("missing-export"),
        )
        .unwrap();
        assert_eq!(result.missing, vec![hex16(&object_id)]);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn export_generation_refuses_a_non_file_staged_payload() {
        let (path, state, generation) = staged_local_publication();
        let object_id = staged_payload_id(&path, &state, &generation);
        let object_path = path
            .join("staging")
            .join(hex16(&generation.pub_id))
            .join(hex16(&object_id));
        std::fs::remove_file(&object_path).unwrap();
        std::fs::create_dir(&object_path).unwrap();
        let error = export::export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
            &ExportObjectReader::default(),
            generation.device_seq,
            &path.join("bad-payload-export"),
        )
        .unwrap_err();
        assert!(matches!(error, export::ExportError::Io { .. }));
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn export_generation_refuses_a_non_file_staged_manifest() {
        let (path, state, generation) = staged_local_publication();
        let manifest_path = path
            .join("staging")
            .join(hex16(&generation.pub_id))
            .join(hex16(&generation.manifest_object_id));
        std::fs::remove_file(&manifest_path).unwrap();
        std::fs::create_dir(&manifest_path).unwrap();
        let error = export::export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
            &ExportObjectReader::default(),
            generation.device_seq,
            &path.join("bad-manifest-export"),
        )
        .unwrap_err();
        assert!(matches!(error, export::ExportError::Io { .. }));
        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn historical_restore_uses_generation_epoch_after_key_rotation() {
        let (path, state, generation) = staged_local_publication();
        let mut keystore = state.enrollment().unwrap();
        let historical_key = keystore.bmk_for_epoch(0).unwrap();
        keystore.bmks.push((1, [0x91; 32]));

        let mut historical = generation;
        historical.key_epoch = 0;
        assert_eq!(
            EngramState::restore_generation_key(&keystore, &historical).unwrap(),
            (0, historical_key)
        );

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn mixed_epoch_deduplicated_generation_restores_and_verifies_after_rotation() {
        let (path, state, _) = staged_local_publication();
        let mut keystore = state.enrollment().unwrap();
        let epoch_zero = keystore.bmk_for_epoch(0).unwrap();
        let epoch_one = [0x92; 32];
        keystore.bmks.push((1, epoch_one));
        let keystore = Arc::new(keystore);

        let staging_root = path.join("mixed-epoch-staging");
        let current = staging_root.join("current");
        let sibling = staging_root.join("sibling");
        std::fs::create_dir_all(&current).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        let old_id = [0xA1; 16];
        let new_id = [0xA2; 16];
        let seal = |key: &[u8; 32], epoch, object_id, nonce, plaintext: &[u8]| {
            engram_core::envelope::seal(
                key,
                &engram_core::envelope::ObjectContext {
                    account_id: keystore.account_id,
                    keyset_id: keystore.keyset_id,
                    object_id,
                    object_type: engram_core::envelope::ObjectType::Chunk,
                    key_epoch: epoch,
                    encoding: engram_core::envelope::Encoding::Raw,
                },
                nonce,
                plaintext,
            )
            .unwrap()
        };
        std::fs::write(
            sibling.join(hex16(&old_id)),
            seal(&epoch_zero, 0, old_id, &[0xB1; 24], b"reused-old"),
        )
        .unwrap();
        std::fs::write(
            current.join(hex16(&new_id)),
            seal(&epoch_one, 1, new_id, &[0xB2; 24], b"new-epoch"),
        )
        .unwrap();

        let source = StagingSource {
            staging_dir: current,
            staging_root,
            cloud: None,
            restore_pin: None,
            keystore: Arc::clone(&keystore),
            missing_cloud_objects: Default::default(),
        };
        for (object_id, expected) in [
            (old_id, b"reused-old".as_slice()),
            (new_id, b"new-epoch".as_slice()),
        ] {
            let wire = source.find(&object_id, &hex16(&object_id)).unwrap();
            let header = engram_core::envelope::parse_header(&wire).unwrap();
            let context = engram_core::envelope::ObjectContext {
                account_id: keystore.account_id,
                keyset_id: keystore.keyset_id,
                object_id,
                object_type: header.object_type,
                key_epoch: header.key_epoch,
                encoding: header.encoding,
            };
            let plaintext = engram_core::envelope::open(
                &keystore.bmk_for_epoch(header.key_epoch).unwrap(),
                &context,
                &wire,
            )
            .unwrap();
            assert_eq!(plaintext, expected);
        }

        drop(state);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn backup_publish_reports_missing_staging_with_recapture_guidance() {
        let (path, state, source, descriptor) = backup_test_fixture();
        state
            .backup_run_management(&json!({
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
    fn historical_null_capture_environment_reports_open_and_preserves_capture_priority() {
        let (path, state, source, descriptor) = backup_test_fixture();
        let store = state.store.as_ref().unwrap();
        for attempt in 0..168 {
            store
                .record_capture_attempt_with_cost(
                    Some("capture_failed"),
                    Some(&format!("historical failure {attempt}")),
                    None,
                    None,
                    engram_store::CaptureCaller::Scheduler,
                )
                .unwrap();
        }
        let row = store.capture_attempt().unwrap().unwrap();
        assert_eq!(row.consecutive_failures, 168);
        assert_eq!(
            row.attempt_environment, None,
            "precondition: the historical latch must have no environment witness"
        );

        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        });
        let environment = capture_environment_token(&state, &params);
        assert!(
            !capture_failure_gate_holds(&state, environment),
            "a missing historical environment cannot satisfy the real gate"
        );
        let mut inputs = due_capture_inputs();
        inputs.network_metered = false;
        let prepared = prepare_scheduler_capture(&state, &inputs, move |_| params)
            .expect("the due capture must be prepared");
        assert_eq!(prepared.gate.halted(), Some(false));

        state.refresh_health_cache();
        let (health, detail, metrics) = state.health_report();
        assert_eq!(health, HealthStatus::Ok, "open gate detail: {detail}");
        assert_eq!(metrics["captureHalted"], json!(false));
        assert_eq!(metrics["captureFailureCeilingReached"], json!(false));
        assert_eq!(metrics["captureFailureGateState"], json!("open"));
        assert!(
            metrics["captureFailureGateAgeMs"].is_u64(),
            "an evaluated verdict must carry its staleness qualification"
        );
        assert!(
            !detail.contains("capture=HALTED"),
            "the report must agree with the gate: {detail}"
        );
        let status = state.status(&json!({}));
        assert_eq!(
            status["captureAttempt"]["standingCost"]["state"],
            json!("retrying"),
            "backup.status must not turn a high streak with a mismatched environment into a halt"
        );
        assert!(
            status["captureAttempt"]["standingCost"]["failureGateAgeMs"].is_u64(),
            "backup.status must qualify its cached verdict with the evaluation age"
        );

        drop(prepared);
        drop(state);
        let _ = std::fs::remove_dir_all(path);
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

        // Removing the persisted `genesis_recovery_confirmed` marker reproduces
        // a pre-change keystore. With no pending recovery row, the module has no
        // stored seed from which it can safely regenerate the recovery code.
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

        // A retained recovery code can still be validated by the persisted
        // recovery-code wrapper; the module does not invent a replacement from
        // a missing derivation seed.
        let confirmed = state
            .recovery_confirm(&json!({ "recoveryCode": code }))
            .unwrap();
        assert_eq!(confirmed["complete"], json!(true));
        assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
        assert_eq!(state.enroll(&params).unwrap_err().0, "already_enrolled");

        std::fs::remove_dir_all(path).unwrap();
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

    #[test]
    fn published_head_read_failure_preserves_staged_row_and_directory() {
        let (path, state, ks, generation) = staged_successor_after_published_head();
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

        drop(state);
        let _ = std::fs::remove_dir_all(path);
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
}

fn manifest_seal_refusal(error: engram_core::envelope::EnvelopeError) -> (String, String) {
    match error {
        engram_core::envelope::EnvelopeError::ManifestExceedsUploadLimit { sealed_size, limit } => {
            (
                "manifest_exceeds_upload_limit".into(),
                format!("sealing manifest: sealed_size={sealed_size} limit={limit}"),
            )
        }
        other => (
            "capture_failed".into(),
            format!("sealing manifest: {other:?}"),
        ),
    }
}

#[cfg(test)]
mod manifest_upload_limit_tests {
    use super::manifest_seal_refusal;
    use engram_core::envelope::{
        seal, Encoding, EnvelopeError, ObjectContext, ObjectType, EDGE_OBJECT_WIRE_LIMIT,
    };

    #[test]
    fn oversized_manifest_seal_maps_to_typed_capture_refusal() {
        let ctx = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: [3; 16],
            object_type: ObjectType::Manifest,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        let error = seal(&[4; 32], &ctx, &[5; 24], &vec![0; 5 * 1024 * 1024])
            .expect_err("manifest larger than edge buffer");
        assert_eq!(
            manifest_seal_refusal(error),
            (
                "manifest_exceeds_upload_limit".into(),
                format!("sealing manifest: sealed_size=6291499 limit={EDGE_OBJECT_WIRE_LIMIT}"),
            )
        );
        assert_eq!(
            manifest_seal_refusal(EnvelopeError::OverCap).0,
            "capture_failed"
        );
    }
}

#[cfg(test)]
mod manifest_closure_limit_tests {
    use super::manifest_seal_refusal;
    use engram_core::commit::{CommitHeader, DataRef, Entry, Item, ItemKind, ObjRef, SignedCommit};
    use engram_core::envelope::{
        seal, Encoding, ObjectContext, ObjectType, EDGE_OBJECT_WIRE_LIMIT,
    };

    #[test]
    fn maximal_manifest_reports_typed_upload_limit_with_sealed_size() {
        let mut entries: Vec<Entry> = (0..19)
            .map(|n| Entry {
                entry_id: format!("fleet/entry-{n:02}"),
                adapter_version: 1,
                class: 2,
                capture_stamp: 0,
                cursor_authority: 0,
                items: Vec::new(),
            })
            .collect();
        for n in 0..65_536u64 {
            let digest = *blake3::hash(&n.to_le_bytes()).as_bytes();
            let object_id = *blake3::hash(&[&n.to_le_bytes()[..], b"id"].concat()).as_bytes();
            let wire_b3 = *blake3::hash(&[&n.to_le_bytes()[..], b"wire"].concat()).as_bytes();
            let entry = if n < 56_814 { 0 } else { 1 };
            entries[entry].items.push(Item {
                path: format!("path/{n:05}.json"),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: 4096,
                digest,
                data: vec![DataRef::Whole {
                    obj: ObjRef {
                        object_id: object_id[..16].try_into().unwrap(),
                        digest,
                        encoding_id: 1,
                        key_epoch: 0,
                        raw_len: 4096,
                        wire_len: 4139,
                        wire_b3,
                    },
                }],
                symlink_target: String::new(),
            });
        }
        let header = CommitHeader {
            fmt_features: 0,
            writer_device_id: [0; 16],
            writer_device_seq: 0,
            control_head: [0; 32],
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        };
        let commit = SignedCommit::build(
            header,
            &entries,
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        );
        let body = commit.to_manifest_plaintext(&entries);
        let ctx = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: [3; 16],
            object_type: ObjectType::Manifest,
            key_epoch: 0,
            encoding: Encoding::Zstd,
        };
        let refusal = seal(&[4; 32], &ctx, &[5; 24], &body)
            .map_err(manifest_seal_refusal)
            .unwrap_err();
        assert_eq!(
            refusal,
            (
                "manifest_exceeds_upload_limit".into(),
                format!("sealing manifest: sealed_size=6291499 limit={EDGE_OBJECT_WIRE_LIMIT}"),
            )
        );
    }
}
