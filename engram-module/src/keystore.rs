//! Device-local enrollment state and key custody for ck-engram.
//!
//! The secrets (the backup master keys, BMKs, by epoch; the device
//! Ed25519 seed; and a pending rekey seed) live in the vault as one item,
//! `keys` (see `keys_item`). The rest of
//! the enrollment (ids, control root, roster, wrapper, flags) is plain state in
//! `keystore.json`, a 0600 file in engram's own data dir. In memory the two are
//! assembled into one [`Keystore`], so every reader sees one struct.
//! Two structural protections hold for the file:
//! - it lives outside every catalog root, so it can never be captured into a
//!   backup;
//! - it is unreadable by other users (0600, checked on load — a loosened mode
//!   refuses to load rather than serve).
//!
//! Ordering: every ceremony that creates or changes the keys writes the vault
//! first and the state file second, so a crash between the two leaves vault
//! keys that are a superset of what the file needs. Unenroll is the one
//! exception: removing the file is its commit point, and the `keys` item it
//! leaves on a crash is deleted by the next enrollment.
//!
//! A file written before the keys moved still holds the secret fields. Loading
//! one migrates it: the keys are put into the vault, read back and compared
//! byte for byte, and only then is the file rewritten without them. Until that
//! has happened, nothing uses the file's keys and nothing rewrites the file.
//!
//! Serialization is serde_json (local config posture, never wire).

pub(crate) mod backup_setup;
pub(crate) mod ceremony;
mod cloud_wipe;
pub(crate) mod earlier_keys;
pub(crate) mod erasure;
mod keys_item;
#[cfg(test)]
pub(crate) mod memory_vault;
pub(crate) mod owed_change;
pub(crate) mod replacement;
mod retry;
mod roster_additions;
mod state_file;
pub(crate) use erasure::erasure_path;
pub(crate) use state_file::SECRET_FIELDS;
pub(crate) mod vault;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use engram_core::account::GenesisOutput;
use zeroize::Zeroizing;

use keys_item::{KeysItem, KEYS_ITEM_NAME};
pub(crate) use retry::KeyFailure;
use retry::VaultRetry;
use state_file::FileShape;
#[cfg(test)]
use state_file::LegacyFile;
pub(crate) use state_file::{
    CompletedRecoveryCheck, PersistedState, RecoveryMoveGate, RecoveryMoveState,
    RecoveryRenewalJournal, RecoveryRenewalState, UnknownFields, UploadLapses,
    VerifiedRecoveryCopy,
};
use vault::{KeysVault, VaultError, VaultSession};

/// Serializes this process's keystore mutations, migrations and cold vault
/// reads. Ceremonies hold it across their vault calls so that a check for an
/// existing enrollment, the vault write and the file commit happen as
/// one step that a concurrent installer cannot interleave with. Ordinary
/// state rewrites on a migrated file hold it only for a local file load and replacement. It is
/// never held across Argon2 or a cloud request. A second ck-engram process is
/// excluded by the store lease, not this mutex.
static KEYSTORE_MUTATION_LOCK: Mutex<()> = Mutex::new(());

fn mutation_guard() -> MutexGuard<'static, ()> {
    KEYSTORE_MUTATION_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct TemporaryKeystoreFile(PathBuf);

impl TemporaryKeystoreFile {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TemporaryKeystoreFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The whole enrollment as the process uses it: the state file's fields and
/// the vault's keys. It is never serialized to the state file; see
/// `PersistedState` for what `keystore.json` holds.
pub struct Keystore {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub device_pseudonym: [u8; 16],
    /// Ed25519 seed for the device key (ROSTER_REKEY rotates it).
    pub device_seed: [u8; 32],
    /// Fresh operational key held before its ROSTER_REKEY is sent. The vault
    /// is its custodian; SQLite witnesses only the public signed record and
    /// never receives this seed.
    pub pending_device_seed: Option<[u8; 32]>,
    /// BMK epochs, ascending. Never written anywhere unencrypted but the vault.
    pub bmks: Vec<(u32, [u8; 32])>,
    /// The opaque wrapper locator (non-secret, cached).
    pub wrapper_locator: [u8; 32],
    /// Last-seen control-chain head and sequence number (the persisted verified root).
    pub control_head: [u8; 32],
    pub control_seq: u64,
    /// Key epoch at the verified control root, independent of the keys held.
    pub verified_key_epoch: Option<u32>,
    /// Last-known account generation (bumped by DO_RESEED). Signed ops
    /// carry it and the executor fence demands equality, so the mint
    /// path must use the live value: a hardcoded 0 would fail-closed
    /// break unattended publish after any reseed.
    pub account_generation: u32,
    /// Human-authorized initial cloud quota sent with v2 genesis.
    pub cloud_quota_bytes: Option<u64>,
    /// This enrollment belongs to an account the cloud holds. Only the device
    /// that created the account records a quota, so a device that joined an
    /// existing account (approval ceremony or recovery) is told apart from a
    /// local-only enrollment by this field instead. It is set when such a
    /// device joins, and on any device the first time the cloud mints it a
    /// worker token, which the cloud does only for a device on an account it
    /// holds. Verified sync and successful genesis publication also set it.
    /// Read it through [`Keystore::is_cloud_enrollment`] for reuse planning.
    pub cloud_account: bool,
    /// The GENESIS record's wire bytes — kept until the cloud half
    /// publishes it (engram.cloud-init), then retained as provenance.
    pub genesis_wire: Vec<u8>,
    /// The recovery wrapper's wire bytes — uploaded at first cloud
    /// contact (total-loss recovery depends on the cloud copy).
    pub wrapper_wire: Vec<u8>,
    /// Roster devices (pubkey, pseudonym) at the persisted head —
    /// manifest signatures verify against ANY member (a recovered
    /// machine restores generations signed by the lost device).
    pub roster_devices: Vec<([u8; 32], [u8; 16])>,
    /// The account's backups were deleted for good. The data of uploaded
    /// backups went with them, because staging doesn't keep it. Nothing is
    /// backed up until the person enrolls again.
    pub cloud_purged: bool,
    /// True only after the caller explicitly re-entered the genesis recovery
    /// code. Older keystores lack this field and therefore remain honestly
    /// unconfirmed instead of pretending their unjournalled code is recoverable.
    pub genesis_recovery_confirmed: bool,
    /// Fields written by a NEWER build than this one, preserved verbatim.
    ///
    /// Every state mutation is a read-modify-REWRITE: the whole state is
    /// serialized and renamed over the file. Without this catch-all, serde's
    /// default of ignoring unknown fields means a build that predates a field
    /// DELETES it on the next ordinary write -- and the ordinary writes are the
    /// control-root advances that happen on every publish, so the loss is
    /// immediate rather than rare.
    ///
    /// SCOPE, stated because it is easy to over-read: this protects downgrades
    /// to any build carrying the catch-all. It cannot protect a downgrade to a
    /// build that predates it, since that binary has no code to preserve
    /// anything. It closes the class from here forward, not retroactively.
    /// The secret field names never land here: loading reads them as the
    /// migration input, and the state file's writer drops them.
    pub unknown: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Names the non-secret fields only. A derived `Debug` would print the device
/// seed, the pending seed and every BMK into any log line or panic message that
/// formats a keystore (an `unwrap_err` on a `Result<Keystore, _>` is enough).
impl std::fmt::Debug for Keystore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keystore")
            .field("account_id", &self.account_id)
            .field("keyset_id", &self.keyset_id)
            .field("device_pseudonym", &self.device_pseudonym)
            .field("device_seed", &"<redacted>")
            .field(
                "pending_device_seed",
                &self.pending_device_seed.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "bmk_epochs",
                &self
                    .bmks
                    .iter()
                    .map(|(epoch, _)| *epoch)
                    .collect::<Vec<_>>(),
            )
            .field("control_seq", &self.control_seq)
            .field("account_generation", &self.account_generation)
            .field("cloud_purged", &self.cloud_purged)
            .finish_non_exhaustive()
    }
}

impl Drop for Keystore {
    /// Scrub the secret key material (device seed + every epoch's BMK)
    /// from memory on drop (defense in depth: the vault is the custodian,
    /// and this closes the residual in-memory copy). Non-secret fields
    /// need no scrubbing.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device_seed.zeroize();
        if let Some(seed) = self.pending_device_seed.as_mut() {
            seed.zeroize();
        }
        for (_, bmk) in self.bmks.iter_mut() {
            bmk.zeroize();
        }
    }
}

impl Keystore {
    pub(crate) fn verified_recovery_copy(&self) -> Option<VerifiedRecoveryCopy> {
        VerifiedRecoveryCopy::read(&self.unknown)
    }

    pub(crate) fn recovery_renewal(&self) -> RecoveryRenewalState {
        RecoveryRenewalState::read(&self.unknown)
    }

    pub(crate) fn recovery_move(&self) -> RecoveryMoveState {
        RecoveryMoveState::read(&self.unknown)
    }

    pub(crate) fn cloud_wipe(&self) -> cloud_wipe::CloudWipeState {
        cloud_wipe::CloudWipeState::read(&self.unknown)
    }

    pub(crate) fn require_current_bmks(&self) -> Result<(), (String, String)> {
        // Older state files did not record the verified epoch. Until the next
        // sync, the newest held key is the best local evidence of rotation.
        let epoch = self
            .verified_key_epoch
            .unwrap_or_else(|| self.bmks.iter().map(|(epoch, _)| *epoch).max().unwrap_or(0));
        self.require_bmks_through(epoch)
    }

    pub(crate) fn require_bmks_through(&self, epoch: u32) -> Result<(), (String, String)> {
        if engram_core::account::bmks_cover_epochs(&self.bmks, epoch) {
            Ok(())
        } else {
            Err(("keys_out_of_date".into(), KEYS_OUT_OF_DATE_MESSAGE.into()))
        }
    }

    /// Whether this enrollment backs up to a cloud account, as opposed to a
    /// local-only enrollment. Reuse planning depends on it: a cloud device may
    /// reuse only objects the cloud already holds for it, while a local-only
    /// device reuses its own staged objects.
    pub fn is_cloud_enrollment(&self) -> bool {
        self.cloud_quota_bytes.is_some() || self.cloud_account
    }

    /// Whether a new backup builds on this computer's own staged objects,
    /// because no cloud holds any: there is no cloud account, or its backups
    /// were deleted.
    pub(crate) fn builds_on_staging(&self) -> bool {
        !self.is_cloud_enrollment() || self.cloud_purged
    }

    /// The newest locally held (epoch, BMK) pair for sealing new objects.
    /// Returning the pair prevents sealing with one epoch's key while
    /// stamping another. Call `require_current_bmks` first when sealing for
    /// publication, since the verified control chain can name a newer epoch.
    ///
    /// Returns a copy of the key, as `bmk_for_epoch` does, because the
    /// engram-core seal and open paths take keys by value (`open_log` asks for
    /// `Option<[u8; 32]>` per epoch); a borrowed or self-scrubbing return type
    /// would not reach them. Callers hold the copy only for the one operation.
    pub fn write_key(&self) -> Option<(u32, [u8; 32])> {
        self.bmks.iter().max_by_key(|(e, _)| *e).copied()
    }

    /// The BMK to OPEN an object stamped with `epoch`. A stamped epoch
    /// with no matching BMK is unopenable — return None, never a wrong
    /// key (which would fail AEAD anyway, but this is the honest miss).
    pub fn bmk_for_epoch(&self, epoch: u32) -> Option<[u8; 32]> {
        self.bmk_ref_for_epoch(epoch).copied()
    }

    pub(crate) fn bmk_ref_for_epoch(&self, epoch: u32) -> Option<&[u8; 32]> {
        self.bmks.iter().find(|(e, _)| *e == epoch).map(|(_, b)| b)
    }

    fn from_parts(state: PersistedState, keys: &KeysItem) -> Self {
        Self {
            account_id: state.account_id,
            keyset_id: state.keyset_id,
            device_pseudonym: state.device_pseudonym,
            device_seed: keys.device_seed,
            pending_device_seed: keys.pending_device_seed,
            bmks: keys.bmks.clone(),
            wrapper_locator: state.wrapper_locator,
            control_head: state.control_head,
            control_seq: state.control_seq,
            verified_key_epoch: state.verified_key_epoch,
            account_generation: state.account_generation,
            cloud_quota_bytes: state.cloud_quota_bytes,
            cloud_account: state.cloud_account,
            genesis_wire: state.genesis_wire,
            wrapper_wire: state.wrapper_wire,
            roster_devices: state.roster_devices,
            cloud_purged: state.cloud_purged,
            genesis_recovery_confirmed: state.genesis_recovery_confirmed,
            unknown: state.unknown.into_inner(),
        }
    }

    /// The secret-free state this enrollment writes to `keystore.json`, and
    /// that an export carries.
    pub(crate) fn persisted(&self) -> PersistedState {
        PersistedState {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            device_pseudonym: self.device_pseudonym,
            wrapper_locator: self.wrapper_locator,
            control_head: self.control_head,
            control_seq: self.control_seq,
            verified_key_epoch: self.verified_key_epoch,
            account_generation: self.account_generation,
            cloud_quota_bytes: self.cloud_quota_bytes,
            cloud_account: self.cloud_account,
            genesis_wire: self.genesis_wire.clone(),
            wrapper_wire: self.wrapper_wire.clone(),
            roster_devices: self.roster_devices.clone(),
            cloud_purged: self.cloud_purged,
            genesis_recovery_confirmed: self.genesis_recovery_confirmed,
            unknown: UnknownFields::new(self.unknown.clone()),
        }
    }

    fn keys(&self) -> KeysItem {
        let mut keys = KeysItem {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            device_seed: self.device_seed,
            pending_device_seed: self.pending_device_seed,
            bmks: self.bmks.clone(),
        };
        keys.sort_epochs();
        keys
    }

    /// The pre-vault file shape, secrets included, as a build from before the
    /// keys moved to the vault wrote both its keystore and its exports. Tests
    /// use it to stage such a file and to show the secret scan finds its keys.
    #[cfg(test)]
    pub(crate) fn legacy_json(&self) -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
        let state = self.persisted();
        serde_json::to_vec_pretty(&LegacyFile {
            state: &state,
            device_seed: &self.device_seed,
            pending_device_seed: &self.pending_device_seed,
            bmks: &self.bmks,
        })
        .map(Zeroizing::new)
    }

    /// Read the pre-vault file shape written by [`Keystore::legacy_json`].
    #[cfg(test)]
    pub(crate) fn from_legacy_json(bytes: &[u8]) -> Self {
        let file: FileShape = serde_json::from_slice(bytes).expect("a keystore file");
        let (state, keys) = file.split().expect("whole secrets");
        Self::from_parts(state, &keys.expect("the file holds keys"))
    }
}

pub(crate) const KEYS_OUT_OF_DATE_MESSAGE: &str =
    "This computer needs the new backup keys. It gets them from one of your other computers by itself.";

#[derive(Debug)]
pub enum KeystoreError {
    // Payloads surface through the Debug formatting in module error
    // strings; no field is read programmatically.
    #[allow(dead_code)]
    Io(std::io::Error),
    /// File exists with permissions other than 0600.
    #[allow(dead_code)]
    BadMode(u32),
    /// The file exists but does not parse as a keystore.
    Malformed,
    AlreadyEnrolled,
    ErasurePending,
    /// A new enrollment is taking the place of this one (see `replacement`).
    ReplacementPending,
    /// A mutation needs an enrolled keystore and none exists.
    NotEnrolled,
    /// A control root that would move the persisted one backwards, or replace
    /// it with a different head at the same sequence number. Either is
    /// rollback or equivocation evidence and is never persisted.
    ControlRootRollback {
        #[allow(dead_code)]
        held_seq: u64,
        #[allow(dead_code)]
        offered_seq: u64,
    },
    /// A mutation whose precondition disagrees with what the keystore holds
    /// (another account, another BMK at a held epoch, another pending seed).
    #[allow(dead_code)]
    Conflict(&'static str),
    /// The filesystem holding the data directory cannot create hard links,
    /// which a fresh enrollment uses as its no-clobber commit point. Nothing
    /// was installed; the data directory must move to a local filesystem
    /// that supports hard links (APFS, ext4, NTFS).
    #[allow(dead_code)]
    HardLinkUnsupported(PathBuf),
    /// The keystore, or an engram-private location startup could not repair,
    /// is readable beyond its owner. The text names the path and the remedy.
    #[allow(dead_code)]
    NotPrivate(String),
    /// The vault did not answer, refused for now, or does not admit engram.
    /// Nothing was written and no key from a file was used; retrying once the
    /// vault answers succeeds. The text says what the vault did.
    KeysUnavailable(String),
    /// The vault's keys disagree with the state file: other account or
    /// keyset ids, other key bytes than an unmigrated file holds, or a value
    /// that is not a keys item. Both copies are kept and nothing is stripped;
    /// a person has to decide which is right. The text names what differs.
    VaultConflict(String),
    /// The vault holds backup keys of an earlier setup, or its list of them, in a
    /// form that this version can't read. A new setup would have to delete them,
    /// so it can't be installed. A newer version may be able to read them.
    #[allow(dead_code)]
    KeysUnreadable(String),
    /// The state file says enrolled and the vault answered `list` without a
    /// `keys` item. Not retryable: `engram.recover` with the recovery code is
    /// the only way to restore the keys.
    KeysMissing,
    /// The vault's `keys` changed since engram last read or wrote it. The
    /// ceremony step was refused, nothing was written to the state file, and
    /// it is not retried automatically.
    VersionConflict,
}

impl From<std::io::Error> for KeystoreError {
    fn from(e: std::io::Error) -> Self {
        KeystoreError::Io(e)
    }
}

impl From<VaultError> for KeystoreError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Unavailable(detail) => Self::KeysUnavailable(detail),
            VaultError::VersionConflict => Self::VersionConflict,
        }
    }
}

/// Why no new setup can begin on this computer: see
/// `KeystoreError::KeysUnreadable`.
pub(crate) const OLD_KEYS_UNREADABLE: &str = "old_keys_unreadable";

/// The error code and detail a key failure is reported with, or `None` for a
/// failure of the state file itself. These codes pass through to callers
/// unchanged so that each one can say what to do: wait for the vault
/// (`keys_unavailable`), have a person compare the copies
/// (`keystore_vault_conflict`), update this program (`old_keys_unreadable`),
/// recover with the recovery code (`keys_missing`), or retry the ceremony deliberately
/// (`module_secret_version_conflict`).
pub(crate) fn vault_failure(error: &KeystoreError) -> Option<(String, String)> {
    let (code, detail) = match error {
        KeystoreError::KeysUnavailable(detail) => (
            "keys_unavailable",
            format!("backup keys are unavailable from the vault: {detail}"),
        ),
        KeystoreError::VaultConflict(detail) => (
            "keystore_vault_conflict",
            format!("the vault's backup keys disagree with the keystore: {detail}"),
        ),
        KeystoreError::KeysUnreadable(_) => (
            OLD_KEYS_UNREADABLE,
            "The Credential Vault holds backup keys from an earlier setup that this version can't \
             read. Update CortexKit and try again. If that doesn't help, write to \
             help@cortexkit.io."
                .to_string(),
        ),
        KeystoreError::KeysMissing => (
            "keys_missing",
            "the keystore is enrolled but the vault holds no backup keys; run engram.recover \
             with the recovery code to restore them"
                .to_string(),
        ),
        KeystoreError::VersionConflict => (
            "module_secret_version_conflict",
            "the vault's backup keys changed since engram last read them; nothing was written"
                .to_string(),
        ),
        _ => return None,
    };
    Some((code.into(), detail))
}

/// The reply for a keystore failure during a ceremony or state update: a key
/// failure keeps its own code, anything else is `keystore_failed`.
pub(crate) fn ceremony_failure(error: KeystoreError) -> (String, String) {
    if matches!(error, KeystoreError::ErasurePending) {
        return erasure::erasure_failure(error);
    }
    if matches!(error, KeystoreError::ReplacementPending) {
        return (
            "busy".into(),
            "This computer is just getting its place in the backup back.".into(),
        );
    }
    vault_failure(&error).unwrap_or_else(|| ("keystore_failed".into(), format!("{error:?}")))
}

/// The vault and the keys engram last read or wrote through it, shared by
/// every handle on one data directory.
///
/// The cache holds keys already read from or written to the vault, only in
/// memory. A vault outage does not affect warm reads: they need no vault
/// request. An observed outage schedules a fresh read to check custody when
/// the vault answers again. The cached version is the one every later put or
/// delete passes as `expected_version`; a version conflict drops the cache.
pub(crate) struct Custody {
    vault: Arc<dyn KeysVault>,
    cache: Mutex<Option<(KeysItem, u64)>>,
    retry: VaultRetry,
}

impl Custody {
    pub(crate) fn new(vault: Arc<dyn KeysVault>) -> Self {
        Self {
            vault,
            cache: Mutex::new(None),
            retry: VaultRetry::default(),
        }
    }

    fn cache(&self) -> MutexGuard<'_, Option<(KeysItem, u64)>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn cached(&self, account_id: [u8; 16], keyset_id: [u8; 16]) -> Option<(KeysItem, u64)> {
        self.cache()
            .as_ref()
            .filter(|(keys, _)| keys.account_id == account_id && keys.keyset_id == keyset_id)
            .map(|(keys, version)| (keys.duplicate(), *version))
    }

    /// Record keys read or written while holding the mutation guard.
    fn remember(&self, keys: &KeysItem, version: u64) {
        *self.cache() = Some((keys.duplicate(), version));
        self.retry.record(None);
    }

    /// Drop the cached keys.
    fn forget(&self) {
        self.cache().take();
    }

    /// Cold reads, migrations and writes share one mutation guard, so only
    /// one caller actually probes the vault at a retry deadline.
    fn attempt<T>(
        &self,
        operation: impl FnOnce() -> Result<T, KeystoreError>,
    ) -> Result<T, KeystoreError> {
        if let Some(error) = self.retry.cooling_down() {
            return Err(error);
        }
        let result = operation();
        if let Err(error) = &result {
            self.retry.record(Some(error));
        }
        result
    }
}

/// `keystore.json` as read: its state, and the keys an unmigrated file still
/// holds.
struct FileContents {
    state: PersistedState,
    legacy_keys: Option<KeysItem>,
}

/// Status can read the enrollment even when it cannot obtain the keys.
pub(crate) struct ReportedEnrollment {
    pub(crate) state: PersistedState,
    pub(crate) keys: Option<Keystore>,
    pub(crate) key_failure: Option<KeyFailure>,
}

/// A vault session opened on first use, so that one operation's `list` and the
/// reads and writes it decides on share one connection.
#[derive(Default)]
struct LazySession(Option<Box<dyn VaultSession>>);

impl LazySession {
    fn get(&mut self, vault: &dyn KeysVault) -> Result<&mut dyn VaultSession, KeystoreError> {
        if self.0.is_none() {
            self.0 = Some(vault.open()?);
        }
        Ok(self.0.as_deref_mut().expect("opened above"))
    }
}

/// Points at which a test stops an operation as a crash would: after the step
/// named, before the next one. Production never arms one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum CrashPoint {
    MigrationPut,
    MigrationStrip,
    InstallPut,
    CeremonyPut,
    CeremonyState,
    EraseCeremony,
    EraseKeys,
    RemoveFile,
    ReplacementKeys,
    ReplacementNote,
    ReplacementVault,
    ReplacementAside,
    ReplacementInstalled,
    EarlierKeys,
    EraseBegin,
    EraseMarker,
    EraseEarlierKeys,
}

#[cfg(test)]
std::thread_local! {
    static CRASH_AT: std::cell::Cell<Option<CrashPoint>> = const { std::cell::Cell::new(None) };
}

/// Stop the next operation on this thread at `point`.
#[cfg(test)]
pub(crate) fn crash_at(point: CrashPoint) {
    CRASH_AT.with(|slot| slot.set(Some(point)));
}

#[cfg_attr(not(test), allow(unused_variables))]
fn crash_point(point: CrashPoint) -> Result<(), KeystoreError> {
    #[cfg(test)]
    if CRASH_AT.with(|slot| slot.get() == Some(point)) {
        CRASH_AT.with(|slot| slot.set(None));
        return Err(std::io::Error::other(format!("injected crash {point:?}")).into());
    }
    Ok(())
}

#[derive(Clone)]
pub struct KeystoreFile {
    path: PathBuf,
    pub(crate) machine: Option<subc_protocol::machine_id::MachineId>,
    /// Engram-private locations that startup repair could not make owner-only.
    /// While any remain, loading refuses so no secret is served from a data
    /// directory another account may read.
    unrepaired_private_data: Vec<String>,
    custody: Arc<Custody>,
    enrollment_fence: Arc<std::sync::RwLock<()>>,
    enrollment_changes: tokio::sync::watch::Sender<()>,
    pub(crate) recovery_lock: Arc<crate::enrollment::recovery_lock::Runtime>,
    roster_additions: Arc<Mutex<Option<roster_additions::RosterAdditions>>>,
    cloud_wipe_waiting: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(test)]
thread_local! {
    pub(crate) static ENROLL_BEFORE_COMMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

impl KeystoreFile {
    /// A keystore whose keys live in `vault`.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn with_vault(data_dir: &Path, vault: Arc<dyn KeysVault>) -> Self {
        Self {
            path: data_dir.join("keystore.json"),
            machine: None,
            unrepaired_private_data: Vec::new(),
            custody: Arc::new(Custody::new(vault)),
            enrollment_fence: Arc::default(),
            enrollment_changes: tokio::sync::watch::channel(()).0,
            recovery_lock: Arc::default(),
            roster_additions: Arc::default(),
            cloud_wipe_waiting: Arc::default(),
        }
    }

    /// The module's keystore: its keys live in claustrum, reached over
    /// `connection_file_path`. Unit tests get the data directory's in-memory
    /// vault instead, since they run without a daemon.
    pub(crate) fn for_module(data_dir: &Path, connection_file_path: &Path) -> Self {
        #[cfg(test)]
        let keystore = {
            let _ = connection_file_path;
            Self::new(data_dir)
        };
        #[cfg(not(test))]
        let keystore = Self::with_vault(
            data_dir,
            Arc::new(vault::ClaustrumVault::new(
                connection_file_path.to_path_buf(),
            )),
        );
        keystore
    }

    /// A test keystore backed by the data directory's in-memory vault, shared
    /// with every other test handle on that directory.
    #[cfg(test)]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("keystore.json"),
            machine: None,
            unrepaired_private_data: Vec::new(),
            custody: memory_vault::custody_for(data_dir).0,
            enrollment_fence: Arc::default(),
            enrollment_changes: tokio::sync::watch::channel(()).0,
            recovery_lock: Arc::default(),
            roster_additions: Arc::default(),
            cloud_wipe_waiting: Arc::default(),
        }
    }

    /// Wake session watches after an enrollment transition. They re-read the
    /// checked keystore rather than treating the notification as authority.
    pub(crate) fn subscribe_enrollment_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.enrollment_changes.subscribe()
    }

    pub(crate) fn hold_enrollment(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.enrollment_fence
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Order the file commit against session admits. Vault work happens
    /// outside this fence so an unrelated keys request cannot block an admit.
    fn commit_enrollment_change<T>(
        &self,
        commit: impl FnOnce() -> Result<T, KeystoreError>,
    ) -> Result<T, KeystoreError> {
        let _fence = self
            .enrollment_fence
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let result = commit();
        self.recovery_lock.forget();
        // A failed directory barrier can still leave a changed file visible.
        self.enrollment_changes.send_replace(());
        result
    }

    /// The in-memory vault behind a test keystore.
    #[cfg(test)]
    pub(crate) fn test_vault(&self) -> Arc<memory_vault::MemoryVault> {
        memory_vault::custody_for(&self.data_dir()).1
    }

    /// Forget the cached keys, as a restart would.
    #[cfg(test)]
    pub(crate) fn forget_cached_keys(&self) {
        self.custody.forget();
    }

    /// Enroll with fixed test keys, for tests of callers that need an
    /// enrollment rather than a particular one.
    #[cfg(test)]
    pub(crate) fn enroll_for_test(&self) {
        let out = engram_core::account::create_account(
            [0xAA; 16],
            engram_core::account::GenesisEntropy {
                bmk: [0x42; 32],
                device_seed: [0x11; 32],
                recovery_seed: [0x99; 32],
                code: [0x07; 16],
                device_pseudonym: [0x01; 16],
                keyset_id: [0xBB; 16],
                wrapper_salt: [0x51; 16],
                wrapper_nonce: [0x52; 24],
                locator_salt: [0x53; 32],
            },
            engram_core::wrapper::ArgonParams::default(),
            1,
        )
        .unwrap();
        self.store_genesis(&out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32], None)
            .unwrap();
    }

    /// Make the vault stop answering, after a restart that dropped the cached
    /// keys, so the next key read fails as it would with the vault down.
    #[cfg(test)]
    pub(crate) fn simulate_vault_outage(&self) {
        self.forget_cached_keys();
        self.test_vault().state().unreachable = Some(VaultError::Unavailable(
            "injected: the vault is not running".into(),
        ));
    }

    /// The vault runs again, and the module's retry has just found out.
    #[cfg(test)]
    pub(crate) fn end_vault_outage(&self) {
        self.test_vault().state().unreachable = None;
        self.custody.retry.expire_cooldown();
        assert!(self.retry_keys());
    }

    /// Put `ks` back in the file in the shape a build from before the keys
    /// moved wrote, secrets included, with the vault emptied as on this
    /// build's first start, so the next load migrates it.
    #[cfg(test)]
    pub(crate) fn write_legacy_for_test(&self, ks: &Keystore) {
        self.test_vault().remove_item(KEYS_ITEM_NAME);
        self.forget_cached_keys();
        self.replace_with(&ks.legacy_json().unwrap()).unwrap();
    }

    /// Record the private locations startup repair could not fix. Each item
    /// already names its path and remedy.
    pub fn refuse_unrepaired_private_data(&mut self, unrepaired: Vec<String>) {
        self.unrepaired_private_data = unrepaired;
    }

    /// The module data dir this keystore lives in (staging lives here
    /// too — module-owned space, outside every catalog root).
    pub fn data_dir(&self) -> PathBuf {
        self.path
            .parent()
            .expect("keystore path has a parent")
            .to_path_buf()
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Persist a fresh enrollment. Refuses to overwrite an existing
    /// keystore — un-enrolling is an explicit destructive op, never a
    /// side effect.
    #[cfg(test)]
    pub fn store_genesis(
        &self,
        out: &GenesisOutput,
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        device_pseudonym: [u8; 16],
        control_head: [u8; 32],
        cloud_quota_bytes: Option<u64>,
    ) -> Result<(), KeystoreError> {
        self.install_code_genesis(
            out,
            account_id,
            keyset_id,
            device_pseudonym,
            control_head,
            (cloud_quota_bytes, false),
        )
    }

    pub(crate) fn install_code_genesis(
        &self,
        out: &GenesisOutput,
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        device_pseudonym: [u8; 16],
        control_head: [u8; 32],
        (cloud_quota_bytes, complete): (Option<u64>, bool),
    ) -> Result<(), KeystoreError> {
        let mut unknown = state_file::UnknownFields::default();
        if complete {
            unknown.record_missing_recovery_key(true);
        }
        let ks = Keystore {
            unknown: unknown.into_inner(),
            account_id,
            keyset_id,
            device_pseudonym,
            device_seed: out.device_key.to_bytes(),
            pending_device_seed: None,
            bmks: vec![(0, *out.bmk)],
            wrapper_locator: out.wrapper_locator,
            control_head,
            control_seq: 0,
            verified_key_epoch: Some(0),
            genesis_wire: crate::keystore_genesis_wire(out),
            wrapper_wire: out.wrapper_wire.clone(),
            roster_devices: vec![(out.device_key.verifying_key().to_bytes(), device_pseudonym)],
            cloud_purged: false,
            genesis_recovery_confirmed: complete,
            account_generation: 0,
            cloud_quota_bytes,
            cloud_account: false,
        };
        self.install(&ks)
    }

    /// Persist a RECOVERED enrollment (total loss: this file replaces
    /// nothing — the machine had no keystore).
    pub fn store_recovered(&self, ks: &Keystore) -> Result<(), KeystoreError> {
        self.install(ks)
    }

    /// Install a fresh enrollment: keys into the vault, then the state file.
    ///
    /// The mutation guard is held from the existence check to the file
    /// commit, so a concurrent installer in this process finds the winner's
    /// file and never touches its keys.
    ///
    /// A `keys` item with no state file can be left by an enrollment that
    /// crashed before its file was committed, but it can also belong to a setup
    /// whose data folder was lost. Archive files may need those keys, and this
    /// can be their only copy, so they go into the earlier keys before the item
    /// is deleted. If they can't be read or kept, nothing is deleted and nothing
    /// is enrolled. `check_can_keep_keys` finds that out before anything begins.
    ///
    /// The fresh `keys` is put only after a `list` on the same session shows
    /// none, and is read back and compared before the file makes the enrollment
    /// real.
    pub(crate) fn install(&self, ks: &Keystore) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        self.require_no_erasure()?;
        self.require_no_replacement()?;
        if self.exists() {
            return Err(KeystoreError::AlreadyEnrolled);
        }
        // Confirm the marker's absence before putting a new account's keys,
        // even if a previous erasure's final directory barrier failed.
        let data_dir = self.data_dir();
        if data_dir.try_exists()? {
            engram_core::durability::directory_barrier(&data_dir)?;
        }
        let keys = ks.keys();
        let encoded = keys.encode();
        let mut session = self.custody.vault.open()?;
        if listed_keys(session.as_mut())?.is_some() {
            let kept = earlier_keys::keep_stored(session.as_mut())?;
            session.delete(KEYS_ITEM_NAME, Some(kept))?;
            if listed_keys(session.as_mut())?.is_some() {
                return Err(KeystoreError::KeysUnavailable(
                    "the vault still lists the keys item it just deleted".into(),
                ));
            }
        }
        session.put(KEYS_ITEM_NAME, Zeroizing::new(encoded.to_vec()), None)?;
        crash_point(CrashPoint::InstallPut)?;
        let stored = session.get(KEYS_ITEM_NAME)?;
        if *stored.value != *encoded {
            return Err(KeystoreError::VaultConflict(
                "the vault returned other bytes than the keys just written; nothing was enrolled"
                    .into(),
            ));
        }
        #[cfg(test)]
        ENROLL_BEFORE_COMMIT.with(|hook| hook.borrow_mut().take().map(|hook| hook()));
        self.commit_enrollment_change(|| {
            self.write_new(&ks.persisted())?;
            self.custody.remember(&keys, stored.version);
            Ok(())
        })
    }

    /// Whether the data folder can take a fresh enrollment at all, which needs a
    /// hard link (see `write_new`). Asked before a person approves anything or
    /// the cloud changes, because later the attempt could no longer be undone.
    ///
    /// The probe's two names never change, so what a crash leaves behind is
    /// removed by the next probe, and nothing else reads these files.
    pub(crate) fn check_can_install(&self) -> Result<(), KeystoreError> {
        let probe = TemporaryKeystoreFile(self.path.with_extension("link-probe"));
        let link = TemporaryKeystoreFile(self.path.with_extension("link-probe-2"));
        engram_core::private_fs::create_dir_all(self.data_dir())?;
        for left_behind in [&probe, &link] {
            match fs::remove_file(left_behind.path()) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(error.into())
                }
                _ => {}
            }
        }
        engram_core::private_fs::open_options()
            .create_new(true)
            .open(probe.path())?;
        hard_link(probe.path(), link.path()).map_err(|error| {
            if hard_links_unsupported(&error) {
                KeystoreError::HardLinkUnsupported(self.data_dir())
            } else {
                error.into()
            }
        })
    }

    /// Atomically install a 0600 fresh state file without replacing an
    /// existing enrollment. The hard link is the no-clobber commit point:
    /// exactly one concurrent creator can bind the final path.
    fn write_new(&self, state: &PersistedState) -> Result<(), KeystoreError> {
        let body = serde_json::to_vec_pretty(state).expect("keystore state serializes");
        let tmp = self.write_temp(&body)?;
        match hard_link(tmp.path(), &self.path) {
            Ok(()) => self.sync_parent(),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(KeystoreError::AlreadyEnrolled)
            }
            // Without hard links there is no no-clobber commit point; renaming
            // instead could replace a concurrently created enrollment.
            Err(error) if hard_links_unsupported(&error) => {
                Err(KeystoreError::HardLinkUnsupported(self.data_dir()))
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Replace the state file through the shared durable-replace helper: write
    /// and flush a private temporary file, rename it over the keystore, then
    /// confirm the directory. An error means the change is not committed, even
    /// when the new name may already be visible.
    fn write_state(&self, state: &PersistedState) -> Result<(), KeystoreError> {
        let body = serde_json::to_vec_pretty(state).expect("keystore state serializes");
        self.replace_with(&body)?;
        self.remember_cloud_wipe(&state.unknown);
        Ok(())
    }

    fn replace_with(&self, body: &[u8]) -> Result<(), KeystoreError> {
        if let Some(parent) = self.path.parent() {
            engram_core::private_fs::create_dir_all(parent)?;
        }
        for _ in 0..16 {
            let tmp = self.temporary_path()?;
            match engram_core::durability::replace(&tmp, &self.path, |file| file.write_all(body)) {
                Ok(()) => {}
                // Another writer owns that temporary name; it was not touched.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
            #[cfg(test)]
            if FAIL_DIRECTORY_SYNC.with(|flag| flag.get()) {
                return Err(std::io::Error::other("injected directory sync failure").into());
            }
            return Ok(());
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a unique keystore temporary file",
        )
        .into())
    }

    fn sync_parent(&self) -> Result<(), KeystoreError> {
        // The file flush protects bytes; the directory barrier protects the
        // new name binding before a cloud operation relies on these keys.
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        #[cfg(test)]
        if FAIL_DIRECTORY_SYNC.with(|flag| flag.get()) {
            return Err(std::io::Error::other("injected directory sync failure").into());
        }
        engram_core::durability::directory_barrier(parent)?;
        Ok(())
    }

    fn temporary_path(&self) -> Result<PathBuf, KeystoreError> {
        let mut random = [0u8; 8];
        getrandom::getrandom(&mut random)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(self.path.with_extension(format!(
            "tmp-{}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(random)
        )))
    }

    /// Write a private temporary keystore file and keep it, for tests that
    /// inspect how it was created.
    #[cfg(all(test, windows))]
    pub(crate) fn write_temp_for_test(&self, body: &[u8]) -> PathBuf {
        let temporary = self.write_temp(body).unwrap();
        let path = temporary.0.clone();
        std::mem::forget(temporary);
        path
    }

    fn write_temp(&self, body: &[u8]) -> Result<TemporaryKeystoreFile, KeystoreError> {
        if let Some(parent) = self.path.parent() {
            engram_core::private_fs::create_dir_all(parent)?;
        }
        for _ in 0..16 {
            let tmp = self.temporary_path()?;
            let mut file = match engram_core::private_fs::open_options()
                .create_new(true)
                .open(&tmp)
            {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            };
            let tmp = TemporaryKeystoreFile(tmp);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(body)?;
            engram_core::durability::flush_writer(&file)?;
            return Ok(tmp);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a unique keystore temporary file",
        )
        .into())
    }

    /// Read the state file, refusing loosened file modes (a keystore another
    /// user can read is treated as absent-with-alarm, never silently used).
    fn read_file(&self) -> Result<Option<FileContents>, KeystoreError> {
        if self.erasure_pending()? || self.replacement_pending()? {
            return Ok(None);
        }
        if !self.unrepaired_private_data.is_empty() {
            return Err(KeystoreError::NotPrivate(
                self.unrepaired_private_data.join("; "),
            ));
        }
        #[cfg(windows)]
        {
            // A link or junction named keystore.json is refused, not followed
            // and not mistaken for an absent enrollment.
            match fs::symlink_metadata(&self.path) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error.into()),
            }
            crate::private_data::verify_private_file(&self.path)
                .map_err(KeystoreError::NotPrivate)?;
        }
        if !self.path.try_exists()? {
            return Ok(None);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&self.path)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(KeystoreError::BadMode(mode));
            }
        }
        let file = FileShape::read(&self.path)?;
        let (state, legacy_keys) = file.split().map_err(|_| KeystoreError::Malformed)?;
        self.remember_cloud_wipe(&state.unknown);
        Ok(Some(FileContents { state, legacy_keys }))
    }

    /// Load the enrollment: the state file's fields with the vault's keys.
    /// `Ok(None)` means no state file. An unmigrated file is migrated first;
    /// if the vault does not answer, the load refuses with
    /// `KeysUnavailable` and the file's own keys are not used.
    pub fn load(&self) -> Result<Option<Keystore>, KeystoreError> {
        // Do not assemble a warm keystore across the erasure marker's
        // commit. Cold reads instead recheck the marker under mutation_guard.
        let fence = self.hold_enrollment();
        let Some(file) = self.read_file()? else {
            return Ok(None);
        };
        if file.legacy_keys.is_none() {
            if let Some((keys, _)) = self
                .custody
                .cached(file.state.account_id, file.state.keyset_id)
            {
                return Ok(Some(Keystore::from_parts(file.state, &keys)));
            }
            if let Some(error) = self.custody.retry.cooling_down() {
                return Err(error);
            }
        }
        drop(file);
        drop(fence);
        // A cold read or migration must use the file as it stands under the
        // guard: a ceremony or a retry may have changed it while we waited.
        let _guard = mutation_guard();
        match self.read_file()? {
            None => Ok(None),
            Some(file) => {
                let state = self.settle(file)?;
                self.assemble(state).map(Some)
            }
        }
    }

    /// Load keys for a matching enrollment without starting a vault migration.
    pub(crate) fn load_read_only(
        &self,
        matches: impl FnOnce(&PersistedState) -> bool,
    ) -> Result<Option<Keystore>, KeystoreError> {
        let _guard = mutation_guard();
        self.require_no_erasure()?;
        let Some(FileContents { state, legacy_keys }) = self.read_file()? else {
            return Ok(None);
        };
        if legacy_keys.is_some() {
            return Err(KeystoreError::KeysUnavailable(
                "the keystore's keys have not been moved to the vault".into(),
            ));
        }
        matches(&state).then(|| self.assemble(state)).transpose()
    }

    /// Whether the vault lost this computer's keys, by its own steady answer.
    pub(crate) fn keys_lost(&self) -> bool {
        self.custody.retry.lost()
    }

    /// Empty the vault, and let it say so for long enough.
    #[cfg(test)]
    pub(crate) fn lose_keys_for_test(&self) {
        self.test_vault().state().items.clear();
        self.forget_cached_keys();
        let _ = self.load();
        self.custody.retry.backdate_missing();
        assert!(matches!(self.load(), Err(KeystoreError::KeysMissing)));
        assert!(self.keys_lost());
    }

    /// Let the vault's last empty answer be older than it is.
    #[cfg(test)]
    pub(crate) fn backdate_missing_for_test(&self) {
        self.custody.retry.backdate_missing();
    }

    pub(crate) fn key_failure(&self) -> Option<KeyFailure> {
        self.custody.retry.failure()
    }

    pub(crate) fn reporting_enrollment(
        &self,
        include_keys: bool,
    ) -> Result<Option<ReportedEnrollment>, KeystoreError> {
        let Some(FileContents { state, .. }) = self.read_file()? else {
            return Ok(None);
        };
        let mut key_failure = self.key_failure();
        if include_keys && key_failure.is_none() {
            match self.load() {
                Ok(Some(ks)) => {
                    return Ok(Some(ReportedEnrollment {
                        state: ks.persisted(),
                        keys: Some(ks),
                        key_failure: None,
                    }));
                }
                Ok(None) => return Ok(None),
                Err(error) => match KeyFailure::from_error(&error) {
                    Some(failure) => key_failure = Some(failure),
                    None => return Err(error),
                },
            }
        }
        Ok(Some(ReportedEnrollment {
            state,
            keys: None,
            key_failure,
        }))
    }

    /// Read only the identity needed to decide what may still be in the cloud.
    /// Don't assume there is no cloud copy while the account is being removed
    /// or replaced. The state file may not describe the change yet.
    pub(crate) fn repair_enrollment(
        data: &Path,
    ) -> Result<Option<engram_store::repair::EnrolledComputer>, KeystoreError> {
        let path = data.join("keystore.json");
        for marker in [erasure_path(&path), replacement::replacement_file(&path)] {
            match marker.symlink_metadata() {
                Ok(_) => return Err(KeystoreError::Malformed),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        match path.symlink_metadata() {
            Ok(meta) if meta.is_file() => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        return Err(KeystoreError::BadMode(mode));
                    }
                }
            }
            Ok(_) => return Err(KeystoreError::Malformed),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        #[cfg(windows)]
        crate::private_data::verify_private_file(&path).map_err(KeystoreError::NotPrivate)?;
        let (state, _) = FileShape::read(&path)?
            .split()
            .map_err(|_| KeystoreError::Malformed)?;
        Ok(state
            .cloud_account
            .then_some(engram_store::repair::EnrolledComputer {
                account_id: state.account_id,
                device: state.device_pseudonym,
            }))
    }

    pub(crate) async fn wait_for_key_retry(&self) {
        self.custody.retry.wait_until_due().await;
    }

    /// Retry only custody (including a waiting migration), never a failed
    /// ceremony. A successful read repopulates the cache for all callers.
    pub(crate) fn retry_keys(&self) -> bool {
        let _guard = mutation_guard();
        if !self.custody.retry.due() {
            return false;
        }
        match self.read_file() {
            Ok(Some(file)) if file.legacy_keys.is_some() => {
                let _ = self.settle(file);
            }
            Ok(Some(file)) => {
                // A ceremony may have observed an outage with the cache still
                // warm. Check the vault itself instead of reusing those keys.
                let _ = self.fetch_keys(&file.state, &mut LazySession::default());
            }
            Ok(None) | Err(_) => self.custody.retry.record(None),
        }
        // A continued outage needs no store refresh. Refresh after success
        // or a different diagnosis so journal metrics can catch up.
        !matches!(self.key_failure(), Some(KeyFailure::Unavailable(_)))
    }

    /// The state of the enrolled file for a rewrite, migrating an unmigrated
    /// file first. The caller holds the mutation guard. If migration refuses,
    /// so does the rewrite, and the file is left exactly as it was.
    fn settled_state(&self) -> Result<PersistedState, KeystoreError> {
        let file = self.read_file()?.ok_or(KeystoreError::NotEnrolled)?;
        self.settle(file)
    }

    fn settle(&self, file: FileContents) -> Result<PersistedState, KeystoreError> {
        let FileContents { state, legacy_keys } = file;
        if let Some(keys) = legacy_keys {
            self.custody.attempt(|| self.migrate(&state, keys))?;
        }
        Ok(state)
    }

    /// Move an unmigrated file's keys into the vault, then strip them from the
    /// file. The caller holds the mutation guard.
    ///
    /// 1. `list`, and `get` the `keys` item if it is listed.
    /// 2. If absent, put the file's keys, read them back and compare.
    /// 3. If present and byte-identical (a crash after an earlier put), go
    ///    straight to the strip.
    /// 4. If present and different, refuse with `VaultConflict`, keeping both.
    /// 5. Only after a matching compare, rewrite the file without the secrets.
    fn migrate(&self, state: &PersistedState, keys: KeysItem) -> Result<(), KeystoreError> {
        let encoded = keys.encode();
        let mut session = self.custody.vault.open()?;
        let stored = match listed_keys(session.as_mut())? {
            Some(_) => {
                let stored = session.get(KEYS_ITEM_NAME)?;
                if *stored.value != *encoded {
                    return Err(KeystoreError::VaultConflict(
                        "the vault already holds other keys than this unmigrated keystore; both \
                         copies are kept and the keystore was not changed"
                            .into(),
                    ));
                }
                stored
            }
            None => {
                session.put(KEYS_ITEM_NAME, Zeroizing::new(encoded.to_vec()), None)?;
                crash_point(CrashPoint::MigrationPut)?;
                let stored = session.get(KEYS_ITEM_NAME)?;
                if *stored.value != *encoded {
                    return Err(KeystoreError::VaultConflict(
                        "the vault returned other bytes than the keys just migrated; the \
                         keystore was not changed"
                            .into(),
                    ));
                }
                stored
            }
        };
        self.write_state(state)?;
        crash_point(CrashPoint::MigrationStrip)?;
        self.custody.remember(&keys, stored.version);
        Ok(())
    }

    /// The vault's keys for `state`, from the cache or the vault, with the
    /// version engram last saw them at.
    fn keys_for(
        &self,
        state: &PersistedState,
        session: &mut LazySession,
    ) -> Result<(KeysItem, u64), KeystoreError> {
        if let Some(hit) = self.custody.cached(state.account_id, state.keyset_id) {
            return Ok(hit);
        }
        self.fetch_keys(state, session)
    }

    fn fetch_keys(
        &self,
        state: &PersistedState,
        session: &mut LazySession,
    ) -> Result<(KeysItem, u64), KeystoreError> {
        let result = self
            .custody
            .attempt(|| self.read_vault_keys(state, session));
        match &result {
            Ok((keys, version)) => self.custody.remember(keys, *version),
            Err(KeystoreError::KeysMissing | KeystoreError::VaultConflict(_)) => {
                self.custody.forget();
            }
            Err(_) => {}
        }
        result
    }

    fn read_vault_keys(
        &self,
        state: &PersistedState,
        session: &mut LazySession,
    ) -> Result<(KeysItem, u64), KeystoreError> {
        let session = session.get(self.custody.vault.as_ref())?;
        if listed_keys(session)?.is_none() {
            return Err(KeystoreError::KeysMissing);
        }
        let stored = session.get(KEYS_ITEM_NAME)?;
        let keys = KeysItem::decode(&stored.value).map_err(|error| {
            KeystoreError::VaultConflict(format!(
                "the vault's keys item is not a format 1 keys value ({error:?})"
            ))
        })?;
        if keys.account_id != state.account_id || keys.keyset_id != state.keyset_id {
            return Err(KeystoreError::VaultConflict(format!(
                "the vault's keys are for account {} keyset {}, but the keystore is for account \
                 {} keyset {}",
                crate::hex16(&keys.account_id),
                crate::hex16(&keys.keyset_id),
                crate::hex16(&state.account_id),
                crate::hex16(&state.keyset_id),
            )));
        }
        Ok((keys, stored.version))
    }

    fn assemble(&self, state: PersistedState) -> Result<Keystore, KeystoreError> {
        let (keys, _) = self.keys_for(&state, &mut LazySession::default())?;
        Ok(Keystore::from_parts(state, &keys))
    }

    /// Rewrite plain state that needs no key. `change` returns whether it
    /// changed anything; an unchanged state is not rewritten.
    fn update_state(
        &self,
        change: impl FnOnce(&mut PersistedState) -> Result<bool, KeystoreError>,
    ) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut state = self.settled_state()?;
        if change(&mut state)? {
            self.write_state(&state)?;
        }
        Ok(())
    }

    /// A ceremony step that may change the keys and the state: the new keys
    /// go to the vault at the version engram last saw, then the state goes to
    /// the file. `change` makes every check before anything is written and
    /// returns whether it changed the state and the keys.
    fn update_keys(
        &self,
        change: impl FnOnce(&mut PersistedState, &mut KeysItem) -> Result<(bool, bool), KeystoreError>,
    ) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut state = self.settled_state()?;
        let mut session = LazySession::default();
        let (current, version) = self.keys_for(&state, &mut session)?;
        let mut keys = current.duplicate();
        let (state_changed, keys_changed) = change(&mut state, &mut keys)?;
        if keys_changed {
            keys.sort_epochs();
            let put = self.custody.attempt(|| {
                Ok(session.get(self.custody.vault.as_ref())?.put(
                    KEYS_ITEM_NAME,
                    keys.encode(),
                    Some(version),
                )?)
            });
            match put {
                Ok(written) => self.custody.remember(&keys, written),
                Err(error) => {
                    // A conflict proves the cached version is stale. An
                    // unavailable vault does not invalidate the cached keys.
                    if matches!(error, KeystoreError::VersionConflict) {
                        self.custody.forget();
                    }
                    return Err(error);
                }
            }
            crash_point(CrashPoint::CeremonyPut)?;
        }
        if state_changed {
            self.write_state(&state)?;
            crash_point(CrashPoint::CeremonyState)?;
        }
        Ok(())
    }

    /// `update_after_rotation_and_renew` for a copy that needs no renewal.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn update_after_rotation(
        &self,
        epoch: u32,
        bmk: [u8; 32],
        wrapper_locator: [u8; 32],
        wrapper_wire: Vec<u8>,
        control_head: [u8; 32],
        control_seq: u64,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        self.update_after_rotation_and_renew(
            epoch,
            bmk,
            (wrapper_locator, wrapper_wire),
            (control_head, control_seq),
            roster_devices,
            None,
        )
    }

    /// Persist the new epoch and wrapper after a KEY_ROTATE. The vault gets
    /// the new epoch's BMK first, then the file gets the matching control root
    /// and wrapper, so a crash between them leaves a key the state does not
    /// yet name, never a stamped epoch whose key is absent. Reapplying the
    /// exact epoch/key pair is idempotent so rotation-WAL recovery can finish
    /// after a crash; a different BMK at a held epoch, as the vault holds it,
    /// is refused.
    ///
    /// `renewal` is recorded in the same write when the new copy still has to
    /// be renewed. A crash right after it then cannot hide the renewal from
    /// health or from the daily check.
    pub(crate) fn update_after_rotation_and_renew(
        &self,
        epoch: u32,
        bmk: [u8; 32],
        (wrapper_locator, wrapper_wire): ([u8; 32], Vec<u8>),
        (control_head, control_seq): ([u8; 32], u64),
        roster_devices: Vec<([u8; 32], [u8; 16])>,
        renewal: Option<RecoveryRenewalJournal>,
    ) -> Result<(), KeystoreError> {
        self.update_keys(|state, keys| {
            let keys_changed = match keys.bmks.iter().find(|(existing, _)| *existing == epoch) {
                Some((_, existing_bmk)) if *existing_bmk != bmk => {
                    return Err(KeystoreError::Conflict(
                        "a different BMK is already held for this epoch",
                    ))
                }
                Some(_) => false,
                None => {
                    keys.bmks.push((epoch, bmk));
                    true
                }
            };
            check_control_advance(state, control_head, control_seq)?;
            state.wrapper_locator = wrapper_locator;
            state
                .unknown
                .record_verified_recovery_copy(VerifiedRecoveryCopy {
                    locator: wrapper_locator,
                    ct_hash: Some(*blake3::hash(&wrapper_wire).as_bytes()),
                });
            if let Some(id) = engram_core::wrapper::parse_wrapper_frame(&wrapper_wire)
                .ok()
                .and_then(|frame| frame.recovery_key_id)
            {
                state.genesis_recovery_confirmed = true;
                state.unknown.record_missing_recovery_key(false);
                state
                    .unknown
                    .record_recovery_renewal(state_file::RecoveryRenewalState {
                        journal: renewal,
                        ..state_file::RecoveryRenewalState::matched(id)
                    });
            }
            state.wrapper_wire = wrapper_wire;
            state.control_head = control_head;
            state.control_seq = control_seq;
            state.verified_key_epoch = Some(epoch);
            state.roster_devices = roster_devices;
            Ok((true, keys_changed))
        })
    }

    /// Add backup keys that another computer of this account sent. The caller
    /// has checked them against the account's signed history. Nothing else of
    /// the enrollment changes, and nothing is written if one of them
    /// contradicts a key that is held here.
    pub(crate) fn add_received_keys(
        &self,
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        received: &[(u32, [u8; 32])],
    ) -> Result<(), KeystoreError> {
        self.update_keys(|state, keys| {
            if state.account_id != account_id || state.keyset_id != keyset_id {
                return Err(KeystoreError::Conflict(
                    "the received keys belong to another enrollment",
                ));
            }
            let held = keys.bmks.len();
            for (epoch, bmk) in received {
                match keys.bmks.iter().find(|(held, _)| held == epoch) {
                    Some((_, held)) if held != bmk => {
                        return Err(KeystoreError::Conflict(
                            "a different backup key is already held for this epoch",
                        ))
                    }
                    Some(_) => {}
                    None => keys.bmks.push((*epoch, *bmk)),
                }
            }
            Ok((false, keys.bmks.len() > held))
        })
    }

    pub(crate) fn record_missing_recovery_key(
        &self,
        account_id: [u8; 16],
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account_id {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let changed = !state.unknown.missing_recovery_key();
            state.unknown.record_missing_recovery_key(true);
            Ok(changed)
        })
    }

    pub fn mark_cloud_purged(&self) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut state = self.settled_state()?;
        state.cloud_purged = true;
        state
            .unknown
            .remove(crate::enrollment::recovery_lock::OBSERVATION_FIELD);
        self.commit_enrollment_change(|| self.write_state(&state))
    }

    /// Record that the cloud holds this enrollment's account (see
    /// `Keystore::cloud_account`). Idempotent; a keystore enrolled in another
    /// account is refused rather than marked.
    pub fn mark_cloud_account(&self, account_id: [u8; 16]) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account_id {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let changed = !state.cloud_account;
            state.cloud_account = true;
            Ok(changed)
        })
    }

    /// Persist typed confirmation before the SQLite pending row is removed.
    /// Reapplying confirmation is idempotent so a failed row cleanup can retry.
    pub fn confirm_genesis_recovery(&self, account_id: [u8; 16]) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account_id {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let changed = !state.genesis_recovery_confirmed;
            state.genesis_recovery_confirmed = true;
            Ok(changed)
        })
    }

    /// Custody a freshly random operational device key before its public
    /// ROSTER_REKEY witness can be sent: it goes into the vault's keys.
    /// Reapplying the same seed is idempotent; replacing it would make an
    /// already witnessed public key unrecoverable.
    pub fn prepare_device_rekey(
        &self,
        bootstrap_seed: [u8; 32],
        operational_seed: [u8; 32],
    ) -> Result<(), KeystoreError> {
        self.update_keys(|_, keys| {
            if keys.device_seed != bootstrap_seed {
                return Err(KeystoreError::Conflict(
                    "the device seed is not the rekey's bootstrap seed",
                ));
            }
            match keys.pending_device_seed {
                Some(existing) if existing != operational_seed => Err(KeystoreError::Conflict(
                    "a different operational seed is already pending",
                )),
                Some(_) => Ok((false, false)),
                None => {
                    keys.pending_device_seed = Some(operational_seed);
                    Ok((false, true))
                }
            }
        })
    }

    /// Promote the prepared operational key only after exact chain readback has
    /// proved its ROSTER_REKEY landed: the vault gets the promoted keys, then
    /// the file gets the control root. The already-promoted shape is accepted
    /// so a crash between this write and SQLite cleanup can finish idempotently.
    pub fn complete_device_rekey(
        &self,
        old_pubkey: [u8; 32],
        new_seed: [u8; 32],
        head: [u8; 32],
        seq: u64,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        self.update_keys(|state, keys| {
            let current_pubkey = ed25519_dalek::SigningKey::from_bytes(&keys.device_seed)
                .verifying_key()
                .to_bytes();
            let new_pubkey = ed25519_dalek::SigningKey::from_bytes(&new_seed)
                .verifying_key()
                .to_bytes();
            let keys_changed =
                if current_pubkey == old_pubkey && keys.pending_device_seed == Some(new_seed) {
                    true
                } else if current_pubkey != new_pubkey || keys.pending_device_seed.is_some() {
                    return Err(KeystoreError::Conflict(
                        "the rekey's keys match neither the pending nor the promoted shape",
                    ));
                } else {
                    false
                };
            check_control_advance(state, head, seq)?;
            if keys_changed {
                keys.device_seed = new_seed;
                keys.pending_device_seed = None;
            }
            state.control_head = head;
            state.control_seq = seq;
            state.roster_devices = roster_devices;
            Ok((true, keys_changed))
        })
    }

    /// Advance the persisted control root without a roster in tests.
    #[cfg(test)]
    pub fn advance_control_root(&self, head: [u8; 32], seq: u64) -> Result<(), KeystoreError> {
        self.advance_control_root_with_roster(head, seq, Vec::new())
    }

    /// Persist everything one verified cloud sync learned in a single keystore
    /// write: the control head, its sequence number, the account generation,
    /// and the roster at that head.
    ///
    /// These must never be written separately. The next sync checks that the
    /// served chain holds the persisted head at the persisted sequence number,
    /// so a head saved without its sequence number looks like a rolled-back
    /// chain to it. Signed requests carry the head and the generation as a
    /// pair, so a new head saved next to an old generation is refused by the
    /// Worker. A sequence number lower than the persisted one is rollback
    /// evidence and is refused, as in `advance_control_root_with_roster`.
    pub(crate) fn advance_verified_roster(
        &self,
        roster: &engram_core::control::RosterState,
        generation: Option<u32>,
    ) -> Result<(), KeystoreError> {
        self.advance_verified_roster_with_copy(roster, generation, None, None)
    }

    pub(crate) fn advance_verified_roster_with_copy(
        &self,
        roster: &engram_core::control::RosterState,
        generation: Option<u32>,
        wrapper_wire: Option<Vec<u8>>,
        wrapper_ct_hash: Option<[u8; 32]>,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != roster.account_id
                || state.keyset_id != roster.keyset_id
                || (wrapper_wire.is_some() && state.cloud_purged)
            {
                return Err(KeystoreError::Conflict(
                    "the roster belongs to another enrollment",
                ));
            }
            check_control_advance(state, roster.head, roster.head_seq)?;
            state.control_head = roster.head;
            state.control_seq = roster.head_seq;
            state.verified_key_epoch = Some(roster.key_epoch);
            state.cloud_account = true;
            if let Some(generation) = generation {
                state.account_generation = generation;
            }
            state.roster_devices = roster.devices.iter().map(|(key, id)| (*key, *id)).collect();
            let ct_hash = wrapper_ct_hash
                .or_else(|| {
                    wrapper_wire
                        .as_ref()
                        .map(|wire| *blake3::hash(wire).as_bytes())
                })
                .or_else(|| {
                    state
                        .unknown
                        .verified_recovery_copy()
                        .filter(|copy| copy.locator == roster.wrapper_locator)
                        .and_then(|copy| copy.ct_hash)
                });
            state
                .unknown
                .record_verified_recovery_copy(VerifiedRecoveryCopy {
                    locator: roster.wrapper_locator,
                    ct_hash,
                });
            if let Some(wire) = wrapper_wire {
                if state.wrapper_locator != roster.wrapper_locator {
                    let mut recovery = state.unknown.recovery_renewal();
                    if recovery.different_key {
                        recovery.different_key = false;
                        state.unknown.record_recovery_renewal(recovery);
                    }
                }
                state.wrapper_locator = roster.wrapper_locator;
                state.wrapper_wire = wire;
            }
            Ok(true)
        })
    }

    pub(crate) fn update_recovery_renewal(
        &self,
        ks: &Keystore,
        locator: [u8; 32],
        expected: state_file::RecoveryRenewalState,
        next: state_file::RecoveryRenewalState,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != ks.account_id
                || state.keyset_id != ks.keyset_id
                || state.cloud_purged
                || state.wrapper_locator != locator
                || state.unknown.recovery_renewal() != expected
            {
                return Err(KeystoreError::Conflict(
                    "the recovery copy or journal changed",
                ));
            }
            if next != expected {
                state.unknown.record_recovery_renewal(next);
            }
            Ok(next != expected)
        })
    }

    pub(crate) fn record_completed_recovery_check(
        &self,
        account: [u8; 16],
        device: [u8; 16],
        keyset: [u8; 16],
        check: CompletedRecoveryCheck,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if (state.account_id, state.device_pseudonym, state.keyset_id)
                != (account, device, keyset)
                || state.cloud_purged
            {
                return Err(KeystoreError::Conflict(
                    "the enrollment changed during the recovery key check",
                ));
            }
            state.unknown.record_completed_recovery_check(check);
            Ok(true)
        })
    }

    pub(crate) fn record_completed_recovery_lock(
        &self,
        call: crate::enrollment::recovery_lock::CompletedCall,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if !call.belongs_to(state) || state.cloud_purged {
                return Err(KeystoreError::Conflict(
                    "the enrollment changed during the recovery lock check",
                ));
            }
            state.unknown.insert(
                crate::enrollment::recovery_lock::OBSERVATION_FIELD,
                serde_json::to_value(call).expect("fixed recovery lock observation fields"),
            );
            Ok(true)
        })
    }

    pub(crate) fn update_upload_lapses(
        &self,
        ks: &Keystore,
        change: impl FnOnce(UploadLapses) -> UploadLapses,
    ) -> Result<UploadLapses, KeystoreError> {
        let mut lapses = UploadLapses::default();
        self.update_state(|state| {
            if (state.account_id, state.device_pseudonym) != (ks.account_id, ks.device_pseudonym)
                || state.cloud_purged
            {
                return Err(KeystoreError::Conflict(
                    "the backup enrollment changed during the upload",
                ));
            }
            let before = state.unknown.upload_lapses();
            lapses = change(before);
            if before != lapses {
                state.unknown.record_upload_lapses(lapses);
            }
            Ok(before != lapses)
        })?;
        Ok(lapses)
    }
    /// Change this enrollment's recovery move record. A keystore enrolled in
    /// another account is refused rather than changed.
    pub(crate) fn update_recovery_move(
        &self,
        account_id: [u8; 16],
        change: impl FnOnce(&mut state_file::RecoveryMoveState),
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.account_id != account_id {
                return Err(KeystoreError::Conflict(
                    "the keystore is enrolled in another account",
                ));
            }
            let before = state.unknown.recovery_move();
            let mut next = before.clone();
            change(&mut next);
            if next == before {
                return Ok(false);
            }
            state.unknown.record_recovery_move(&next);
            Ok(true)
        })
    }

    #[cfg(test)]
    pub fn advance_synced_root(
        &self,
        head: [u8; 32],
        seq: u64,
        generation: u32,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            check_control_advance(state, head, seq)?;
            state.control_head = head;
            state.control_seq = seq;
            state.account_generation = generation;
            if !roster_devices.is_empty() {
                state.roster_devices = roster_devices;
            }
            Ok(true)
        })
    }

    /// Persist one account generation in keystore mutation tests.
    #[cfg(test)]
    pub fn advance_account_generation(&self, generation: u32) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            let changed = state.account_generation != generation;
            state.account_generation = generation;
            Ok(changed)
        })
    }

    #[cfg(test)]
    pub fn advance_control_root_with_roster(
        &self,
        head: [u8; 32],
        seq: u64,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            check_control_advance(state, head, seq)?;
            state.control_head = head;
            state.control_seq = seq;
            if !roster_devices.is_empty() {
                state.roster_devices = roster_devices;
            }
            Ok(true)
        })
    }
}

/// The version of the `keys` item if a `list` on this session shows it. This
/// is the only place engram learns the item is absent.
fn listed_keys(session: &mut dyn VaultSession) -> Result<Option<u64>, KeystoreError> {
    Ok(session
        .list()?
        .into_iter()
        .find(|item| item.name == KEYS_ITEM_NAME)
        .map(|item| item.version))
}

/// The one rule every control-root write obeys: a device persists its
/// last-seen head, and regression from it is rollback evidence. A lower
/// sequence number moves the root backwards. A DIFFERENT head at the SAME
/// sequence number is a fork of the chain the device already accepted, which
/// is the same evidence, so it is refused too. Rewriting the identical root
/// is an idempotent replay and is allowed.
fn check_control_advance(
    state: &PersistedState,
    head: [u8; 32],
    seq: u64,
) -> Result<(), KeystoreError> {
    if seq < state.control_seq || (seq == state.control_seq && head != state.control_head) {
        return Err(KeystoreError::ControlRootRollback {
            held_seq: state.control_seq,
            offered_seq: seq,
        });
    }
    Ok(())
}

#[cfg(test)]
mod vault_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::account::{create_account, GenesisEntropy};
    use engram_core::wrapper::ArgonParams;

    fn tempdir() -> PathBuf {
        // A per-process counter joins the name: SystemTime alone has
        // microsecond granularity on macOS, and two parallel test
        // threads minting names in the same tick collide.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-keystore-test-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    #[test]
    fn keystore_temp_and_new_data_directory_are_private() {
        let _kdf_slot = crate::test_support::kdf();
        use std::os::unix::fs::PermissionsExt;
        let root = tempdir();
        let dir = root.join("new/data");
        let file = KeystoreFile::new(&dir);
        let temp = file.write_temp(b"secret").unwrap();
        for path in [root.join("new"), dir] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(
            fs::metadata(temp.path()).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(temp);
        fs::remove_dir_all(root).unwrap();
    }

    fn genesis() -> GenesisOutput {
        create_account(
            [0xAA; 16],
            GenesisEntropy {
                bmk: [0x42; 32],
                device_seed: [0x11; 32],
                recovery_seed: [0x99; 32],
                code: [0x07; 16],
                device_pseudonym: [0x01; 16],
                keyset_id: [0xBB; 16],
                wrapper_salt: [0x51; 16],
                wrapper_nonce: [0x52; 24],
                locator_salt: [0x53; 32],
            },
            ArgonParams::default(),
            1,
        )
        .unwrap()
    }

    // Windows-only: the keystore's owner-only state is its DACL; Unix checks
    // the 0600 mode in its `BadMode` test instead.
    #[cfg(windows)]
    #[test]
    fn windows_keystore_load_refuses_widened_dacls_until_startup_repair() {
        use crate::private_windows::windowstests::{grant_users_read, set_null_dacl};
        type Widen = fn(&Path);
        let _kdf_slot = crate::test_support::kdf();
        let widen: [(&str, Widen); 3] = [
            ("BUILTIN\\Users", grant_users_read),
            ("null DACL", set_null_dacl),
            ("inherited from the parent", |path| {
                engram_core::private_fs::reset_to_inherited(path, false).unwrap()
            }),
        ];
        for (expected, widen) in widen {
            let dir = tempdir();
            let file = KeystoreFile::new(&dir);
            file.store_genesis(
                &genesis(),
                [0xAA; 16],
                [0xBB; 16],
                [0x01; 16],
                [0xC1; 32],
                None,
            )
            .unwrap();
            assert!(file.load().unwrap().is_some(), "created owner-only");
            let path = dir.join("keystore.json");
            widen(&path);
            let refusal = file.load().unwrap_err();
            let KeystoreError::NotPrivate(text) = &refusal else {
                panic!("{expected}: {refusal:?}");
            };
            assert!(
                text.contains(&path.display().to_string()) && text.contains(expected),
                "{expected}: {text}"
            );
            assert!(text.contains("restart engram"), "names the remedy: {text}");

            let repair = crate::private_data::repair_inventory(&dir, &[]).unwrap();
            assert!(repair.changed.contains(&path), "{:?}", repair.changed);
            assert!(repair.unrepairable.is_empty(), "{:?}", repair.unrepairable);
            assert!(file.load().unwrap().is_some(), "{expected}: repaired");
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_unrepaired_private_data_refuses_keystore_load_with_path_and_remedy() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let mut file = KeystoreFile::new(&dir);
        file.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();
        file.refuse_unrepaired_private_data(vec!["C:\\data\\records: remedy".into()]);
        assert!(matches!(
            file.load(),
            Err(KeystoreError::NotPrivate(text)) if text == "C:\\data\\records: remedy"
        ));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hard_link_unsupported_enrollment_refuses_by_name_without_installing() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let file = KeystoreFile::new(&dir);
        let out = genesis();
        FAIL_HARD_LINK.with(|slot| slot.set(Some(std::io::ErrorKind::Unsupported)));
        let created =
            file.store_genesis(&out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32], None);
        FAIL_HARD_LINK.with(|slot| slot.set(None));
        assert!(
            matches!(&created, Err(KeystoreError::HardLinkUnsupported(path)) if *path == dir),
            "{created:?}"
        );
        assert!(file.load().unwrap().is_none(), "nothing was enrolled");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            0,
            "the private temporary keystore was removed"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_folder_without_hard_links_is_recognised_before_anything_is_installed() {
        let dir = tempdir();
        let file = KeystoreFile::new(&dir);
        // A crash in the middle of an earlier probe.
        for name in ["keystore.link-probe", "keystore.link-probe-2"] {
            fs::write(dir.join(name), b"left behind").unwrap();
        }
        file.check_can_install().unwrap();
        FAIL_HARD_LINK.with(|slot| slot.set(Some(std::io::ErrorKind::Unsupported)));
        let checked = file.check_can_install();
        FAIL_HARD_LINK.with(|slot| slot.set(None));
        assert!(
            matches!(&checked, Err(KeystoreError::HardLinkUnsupported(path)) if *path == dir),
            "{checked:?}"
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        assert!(file.load().unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn directory_sync_failure_is_reported_after_create_and_replace() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let file = KeystoreFile::new(&dir);
        let out = genesis();
        FAIL_DIRECTORY_SYNC.with(|flag| flag.set(true));
        let created =
            file.store_genesis(&out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32], None);
        FAIL_DIRECTORY_SYNC.with(|flag| flag.set(false));
        assert!(matches!(created, Err(KeystoreError::Io(_))));
        assert!(
            file.load().unwrap().is_some(),
            "sync failure does not prove the file was not installed"
        );
        FAIL_DIRECTORY_SYNC.with(|flag| flag.set(true));
        let replaced = file.advance_account_generation(4);
        FAIL_DIRECTORY_SYNC.with(|flag| flag.set(false));
        assert!(matches!(replaced, Err(KeystoreError::Io(_))));
        assert_eq!(file.load().unwrap().unwrap().account_generation, 4);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sequential_creation_and_mutations_preserve_existing_behavior() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        assert!(kf.load().unwrap().is_none());

        let out = genesis();
        kf.store_genesis(&out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32], None)
            .unwrap();
        let ks = kf.load().unwrap().unwrap();
        assert_eq!(ks.bmks, vec![(0, [0x42; 32])]);
        assert_eq!(ks.control_head, [0xC1; 32]);

        // Second enrollment refused.
        assert!(matches!(
            kf.store_genesis(&out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32], None),
            Err(KeystoreError::AlreadyEnrolled)
        ));

        // Root advances forward, never backward.
        kf.advance_control_root([0xC2; 32], 3).unwrap();
        assert!(kf.advance_control_root([0xC1; 32], 1).is_err());
        kf.advance_account_generation(4).unwrap();
        let ks = kf.load().unwrap().unwrap();
        assert_eq!(ks.control_head, [0xC2; 32]);
        assert_eq!(ks.control_seq, 3);
        assert_eq!(ks.account_generation, 4);
    }

    /// A local-only enrollment is not a cloud enrollment until the cloud
    /// vouches for its account; once marked it stays marked, and a keystore
    /// that predates the field reads as unmarked rather than failing to load.
    #[test]
    fn cloud_account_marks_a_local_quota_less_enrollment_once() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        kf.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();
        let ks = kf.load().unwrap().unwrap();
        assert!(!ks.is_cloud_enrollment());
        let body = std::fs::read_to_string(dir.join("keystore.json")).unwrap();
        assert!(
            !body.contains("cloud_account"),
            "an unmarked keystore keeps its old shape"
        );

        assert!(matches!(
            kf.mark_cloud_account([0xAB; 16]),
            Err(KeystoreError::Conflict(_))
        ));
        assert!(!kf.load().unwrap().unwrap().is_cloud_enrollment());
        kf.mark_cloud_account([0xAA; 16]).unwrap();
        kf.mark_cloud_account([0xAA; 16]).unwrap();
        let ks = kf.load().unwrap().unwrap();
        assert!(ks.cloud_account && ks.cloud_quota_bytes.is_none());
        assert!(ks.is_cloud_enrollment());
    }

    #[test]
    fn a_synced_root_writes_head_sequence_generation_and_roster_together() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        kf.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();
        kf.advance_control_root([0xC2; 32], 3).unwrap();

        let roster = vec![([0xD1; 32], [0xD2; 16])];
        kf.advance_synced_root([0xC5; 32], 5, 2, roster.clone())
            .unwrap();
        let ks = kf.load().unwrap().unwrap();
        assert_eq!(
            (ks.control_head, ks.control_seq, ks.account_generation),
            ([0xC5; 32], 5, 2),
            "a synced root must persist head, sequence and generation atomically"
        );
        assert_eq!(ks.roster_devices, roster);

        // A lower sequence number is refused, and refusing it writes nothing.
        assert!(kf
            .advance_synced_root([0xC4; 32], 4, 3, Vec::new())
            .is_err());
        let ks = kf.load().unwrap().unwrap();
        assert_eq!(
            (ks.control_head, ks.control_seq, ks.account_generation),
            ([0xC5; 32], 5, 2)
        );
    }

    /// A head that differs from the persisted one at the SAME sequence number
    /// is a fork of the accepted chain, so every control-root writer refuses
    /// it and leaves the persisted root untouched, while an exact replay of the
    /// persisted root stays an idempotent success.
    #[test]
    fn a_different_head_at_the_persisted_sequence_is_refused_as_rollback() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        kf.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();
        kf.advance_synced_root([0xC5; 32], 5, 2, Vec::new())
            .unwrap();

        let forked = [0xF5; 32];
        assert!(matches!(
            kf.advance_synced_root(forked, 5, 2, Vec::new()),
            Err(KeystoreError::ControlRootRollback {
                held_seq: 5,
                offered_seq: 5
            })
        ));
        assert!(matches!(
            kf.advance_control_root_with_roster(forked, 5, Vec::new()),
            Err(KeystoreError::ControlRootRollback { .. })
        ));
        let held = kf.load().unwrap().unwrap();
        assert!(matches!(
            kf.update_after_rotation(
                0,
                [0x42; 32],
                held.wrapper_locator,
                held.wrapper_wire.clone(),
                forked,
                5,
                held.roster_devices.clone(),
            ),
            Err(KeystoreError::ControlRootRollback { .. })
        ));
        let ks = kf.load().unwrap().unwrap();
        assert_eq!((ks.control_head, ks.control_seq), ([0xC5; 32], 5));

        // The identical root at the same sequence is a replay, not a fork.
        kf.advance_synced_root([0xC5; 32], 5, 2, Vec::new())
            .unwrap();
        kf.advance_control_root_with_roster([0xC5; 32], 5, Vec::new())
            .unwrap();
    }

    /// The keystore's Debug form names which secrets exist, never their bytes.
    #[test]
    fn debug_output_never_contains_secret_material() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        kf.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();
        let mut ks = kf.load().unwrap().unwrap();
        ks.pending_device_seed = Some([0x5E; 32]);
        let rendered = format!("{ks:?}");
        // Each secret, as Debug would print an array of it.
        for secret in [ks.device_seed, [0x5E; 32], ks.bmks[0].1] {
            let as_debug = format!("{secret:?}");
            assert!(
                !rendered.contains(&as_debug[1..as_debug.len() - 1]),
                "Debug printed secret bytes: {rendered}"
            );
        }
        assert!(rendered.contains("redacted"), "{rendered}");
    }

    #[test]
    fn concurrent_create_has_exactly_one_winner_without_clobber() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let mut out = genesis();
        // A large payload keeps both threads between the initial existence
        // check and final installation even on a fast filesystem.
        out.wrapper_wire = vec![0xA5; 2 * 1024 * 1024];
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let (left, right) = std::thread::scope(|scope| {
            let left_file = KeystoreFile::new(&dir);
            let left_barrier = std::sync::Arc::clone(&barrier);
            let left_out = &out;
            let left = scope.spawn(move || {
                left_barrier.wait();
                left_file.store_genesis(
                    left_out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32], None,
                )
            });
            let right_file = KeystoreFile::new(&dir);
            let right_barrier = std::sync::Arc::clone(&barrier);
            let right_out = &out;
            let right = scope.spawn(move || {
                right_barrier.wait();
                right_file.store_genesis(
                    right_out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xD2; 32], None,
                )
            });
            (left.join().unwrap(), right.join().unwrap())
        });
        let winner_head = match (left, right) {
            (Ok(()), Err(KeystoreError::AlreadyEnrolled)) => [0xC1; 32],
            (Err(KeystoreError::AlreadyEnrolled), Ok(())) => [0xD2; 32],
            outcomes => panic!("expected one create winner and one refusal, got {outcomes:?}"),
        };
        assert_eq!(
            KeystoreFile::new(&dir)
                .load()
                .unwrap()
                .unwrap()
                .control_head,
            winner_head
        );
    }

    #[test]
    fn concurrent_mutations_preserve_control_head_and_account_generation() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let file = KeystoreFile::new(&dir);
        file.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();
        let mut wide = file.load().unwrap().unwrap();
        // A large serialized row widens the interval between load and replace
        // so the test exercises concurrent work even on a fast filesystem.
        wide.genesis_wire = vec![0xA5; 2 * 1024 * 1024];
        file.write_state(&wide.persisted()).unwrap();

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        std::thread::scope(|scope| {
            let generation_file = KeystoreFile::new(&dir);
            let generation_barrier = std::sync::Arc::clone(&barrier);
            let generation = scope.spawn(move || {
                generation_barrier.wait();
                generation_file.advance_account_generation(7)
            });
            let control_file = KeystoreFile::new(&dir);
            let control_barrier = std::sync::Arc::clone(&barrier);
            let control = scope.spawn(move || {
                control_barrier.wait();
                control_file.advance_control_root_with_roster(
                    [0xD2; 32],
                    9,
                    vec![([0xE1; 32], [0xE2; 16])],
                )
            });
            generation.join().unwrap().unwrap();
            control.join().unwrap().unwrap();
        });

        let persisted = file.load().unwrap().unwrap();
        assert_eq!(persisted.account_generation, 7);
        assert_eq!(persisted.control_head, [0xD2; 32]);
        assert_eq!(persisted.control_seq, 9);
        assert_eq!(persisted.roster_devices, vec![([0xE1; 32], [0xE2; 16])]);
    }

    #[cfg(unix)]
    #[test]
    fn loosened_mode_refuses_to_load() {
        let _kdf_slot = crate::test_support::kdf();
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        kf.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();
        fs::set_permissions(dir.join("keystore.json"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(kf.load(), Err(KeystoreError::BadMode(_))));
    }

    /// A newer build's field must survive an older build's ordinary write.
    ///
    /// The write path is what makes this severe: every mutation is a
    /// read-modify-REWRITE of the whole struct, and the mutations happen on
    /// every publish (control-root advances). So without the catch-all the
    /// field is not merely unread -- it is deleted within minutes of a
    /// downgrade, and `pending_device_seed` has no second copy anywhere.
    #[test]
    fn an_unknown_field_written_by_a_newer_build_survives_a_mutation_here() {
        let _kdf_slot = crate::test_support::kdf();
        let dir = tempdir();
        let file = KeystoreFile::new(&dir);
        file.store_genesis(
            &genesis(),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None,
        )
        .unwrap();

        // Simulate the newer build: add a field this build has never heard of,
        // written through the real file path rather than by hand.
        let mut body: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("keystore.json")).unwrap()).unwrap();
        body.as_object_mut().unwrap().insert(
            "a_field_from_a_newer_build".to_string(),
            serde_json::json!({"seed": "load-bearing", "epoch": 7}),
        );
        std::fs::write(
            dir.join("keystore.json"),
            serde_json::to_vec_pretty(&body).unwrap(),
        )
        .unwrap();

        // PRECONDITION: the field must remain unknown to this build. The
        // assertion below verifies it round-trips through the catch-all;
        // without that check the test still passes once someone adds the field
        // to the struct for real, at which point it proves nothing about
        // unknown-field preservation.
        let loaded = file.load().unwrap().unwrap();
        assert!(
            loaded.unknown.contains_key("a_field_from_a_newer_build"),
            "precondition: the unknown field must round-trip through the struct"
        );

        // An ORDINARY mutation -- the one that runs on every publish.
        file.advance_control_root([0xD2; 32], 9).unwrap();

        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("keystore.json")).unwrap()).unwrap();
        assert_eq!(
            after.get("a_field_from_a_newer_build"),
            Some(&serde_json::json!({"seed": "load-bearing", "epoch": 7})),
            "an older build must not delete a newer build's field on an ordinary write"
        );
        // CONTROL: the mutation actually happened, so the assertion above is
        // not satisfied by a write that never occurred.
        assert_eq!(after["control_seq"], serde_json::json!(9));
    }
}

#[cfg(test)]
std::thread_local! {
    static FAIL_DIRECTORY_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_HARD_LINK: std::cell::Cell<Option<std::io::ErrorKind>> = const { std::cell::Cell::new(None) };
}

/// Folders that tests treat as lying on a disk without hard links, whichever
/// thread asks.
#[cfg(test)]
pub(crate) static WITHOUT_HARD_LINKS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn hard_link(original: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(kind) = FAIL_HARD_LINK.with(std::cell::Cell::get) {
        return Err(std::io::Error::new(kind, "injected hard-link failure"));
    }
    #[cfg(test)]
    if WITHOUT_HARD_LINKS
        .lock()
        .unwrap()
        .iter()
        .any(|folder| link.starts_with(folder))
    {
        return Err(std::io::ErrorKind::Unsupported.into());
    }
    fs::hard_link(original, link)
}

/// Whether creating a hard link failed because the filesystem cannot hold one
/// (FAT/exFAT and some network shares), as opposed to an ordinary I/O error.
fn hard_links_unsupported(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    // link(2) reports EPERM when the filesystem does not support hard links;
    // the temporary file is our own, so ownership rules cannot be the cause.
    #[cfg(unix)]
    let unsupported = error.raw_os_error() == Some(1);
    // CreateHardLinkW reports ERROR_INVALID_FUNCTION or ERROR_NOT_SUPPORTED.
    #[cfg(windows)]
    let unsupported = matches!(error.raw_os_error(), Some(1 | 50));
    #[cfg(not(any(unix, windows)))]
    let unsupported = false;
    unsupported
}
